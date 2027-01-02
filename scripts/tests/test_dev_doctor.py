#!/usr/bin/env python3
"""Testes consumidores fail-closed para `scripts/dev_doctor.py` e caminhos do `README.md`."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dev_doctor  # noqa: E402
import verify_maturity  # noqa: E402

REQUIRED_CHECK_FIELDS = {"tool", "required", "found", "ok", "hint", "category"}
FENCED_BLOCK_RE = re.compile(r"```(?:bash|sh|shell|powershell)\s*\n(.*?)```", re.DOTALL)
PATH_PREFIXES = (
    "packages/",
    "tools/",
    "tests/",
    "scripts/",
    "crates/",
    "arkhe-t0",
    "arkhe-t1",
    "arkhe/",
    "arkhe-jules/",
    "arkhe-linux/",
    "docs/",
    "spec/",
    "archive/",
    "./",
)


def _make_fake_probe(
    responses: dict[str, tuple[int, str]] | dict[tuple[str, ...], tuple[int, str]],
):
    def _probe(cmd: list[str]) -> tuple[int, str]:
        cmd_key = tuple(cmd)
        if cmd_key in responses:
            return responses[cmd_key]  # type: ignore[index]
        return responses.get(cmd[0], (127, ""))  # type: ignore[arg-type]

    return _probe


def _healthy_responses() -> dict[str, tuple[int, str]]:
    return {
        "python3": (0, "Python 3.12.16"),
        "rustc": (0, "rustc 1.100.1 (20ddd0171 2026-11-25)"),
        "cargo": (0, "cargo 1.100.1 (3acc79c0c 2026-11-05)"),
        "uv": (0, "uv 0.13.10 (x86_64-unknown-linux-gnu)"),
        "docker": (0, "Docker version 29.10.1, build c48360f"),
        "systemctl": (0, "running"),
    }


def _healthy_env_kwargs() -> dict[str, object]:
    return {
        "platform": "linux",
        "rlimit_nofile_probe": lambda: (65536, 65536),
        "inotify_watches_probe": lambda: 524288,
        "systemd_present_probe": lambda: True,
        "localhost_probe": lambda: ["127.0.0.1"],
        "port_bind_probe": lambda _host, _port: (True, ""),
    }


def test_doctor_fails_closed_on_missing_toolchain() -> None:
    """Falha fail-closed quando ferramenta obrigatória está ausente ou fora da faixa."""
    missing_rust = _healthy_responses()
    missing_rust.pop("rustc")
    missing_rust.pop("cargo")
    report = dev_doctor.run_doctor(REPO_ROOT, probe=_make_fake_probe(missing_rust))
    assert report.ok is False
    by_tool = {c.tool: c for c in report.checks}
    assert "pnpm" not in by_tool
    assert by_tool["rustc"].required is True
    assert by_tool["rustc"].found is None
    assert by_tool["rustc"].ok is False
    assert by_tool["rustc"].hint != ""
    assert by_tool["cargo"].ok is False

    out_of_range = _healthy_responses()
    out_of_range["rustc"] = (0, "rustc 1.80.0 (051478957 2024-07-21)")
    out_of_range["python3"] = (0, "Python 3.14.0")
    report_oob = dev_doctor.run_doctor(REPO_ROOT, probe=_make_fake_probe(out_of_range))
    assert report_oob.ok is False
    by_tool_oob = {c.tool: c for c in report_oob.checks}
    assert by_tool_oob["rustc"].ok is False
    assert by_tool_oob["rustc"].found == "1.80.0"
    assert by_tool_oob["python3"].ok is False
    assert by_tool_oob["python3"].found == "3.14.0"

    with tempfile.TemporaryDirectory() as empty_dir:
        completed = subprocess.run(
            [sys.executable, str(SCRIPTS_DIR / "dev_doctor.py"), "--json"],
            env={"PATH": empty_dir},
            capture_output=True,
            text=True,
            check=False,
        )
    assert completed.returncode == 1
    payload = json.loads(completed.stdout)
    assert payload["ok"] is False
    assert payload["schema"] == dev_doctor.SCHEMA_VERSION
    assert isinstance(payload["checks"], list) and len(payload["checks"]) >= 4
    for item in payload["checks"]:
        assert REQUIRED_CHECK_FIELDS.issubset(item.keys())


def test_doctor_foundry_optional_by_default_and_required_with_flag() -> None:
    """`forge` é opcional por padrão e fail-closed com `--require-foundry`."""
    responses = _healthy_responses()
    report_default = dev_doctor.run_doctor(
        REPO_ROOT,
        require_foundry=False,
        probe=_make_fake_probe(responses),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_default.ok is True
    by_tool = {c.tool: c for c in report_default.checks}
    assert by_tool["forge"].required is False
    assert by_tool["forge"].ok is False

    report_strict = dev_doctor.run_doctor(
        REPO_ROOT,
        require_foundry=True,
        probe=_make_fake_probe(responses),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_strict.ok is False
    by_tool_strict = {c.tool: c for c in report_strict.checks}
    assert by_tool_strict["forge"].required is True
    assert by_tool_strict["forge"].ok is False


def test_doctor_fails_closed_on_linux_systemd_and_network_checks() -> None:
    """Falha fail-closed em daemon de contêiner, limites Linux, systemd degradado e portas locais."""
    # 1. Baseline saudável com todas as categorias (`toolchain`, `system`, `network`) e portas livres
    healthy = dev_doctor.run_doctor(
        REPO_ROOT,
        check_runtime_ports=True,
        probe=_make_fake_probe(_healthy_responses()),
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert healthy.ok is True
    by_tool_ok = {c.tool: c for c in healthy.checks}
    assert by_tool_ok["docker/podman"].category == "toolchain"
    assert by_tool_ok["linux:nofile"].category == "system"
    assert by_tool_ok["linux:inotify"].category == "system"
    assert by_tool_ok["linux:systemd"].category == "system"
    assert by_tool_ok["net:localhost"].category == "network"
    assert by_tool_ok["net:port-55432"].ok is True
    assert by_tool_ok["net:port-8788"].ok is True
    assert by_tool_ok["net:port-6379"].ok is True

    # 2. Binário `docker --version` presente, mas `docker info` falha (daemon inacessível)
    daemon_down: dict[object, tuple[int, str]] = dict(_healthy_responses())
    daemon_down[("docker", "--version")] = (0, "Docker version 29.10.1, build c48360f")
    daemon_down[("docker", "info")] = (1, "Cannot connect to the Docker daemon")
    report_daemon = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(daemon_down),  # type: ignore[arg-type]
        **_healthy_env_kwargs(),  # type: ignore[arg-type]
    )
    assert report_daemon.ok is False
    by_tool_daemon = {c.tool: c for c in report_daemon.checks}
    assert by_tool_daemon["docker/podman"].ok is False
    assert "daemon inacessível" in (by_tool_daemon["docker/podman"].found or "")
    assert "docker info" in by_tool_daemon["docker/podman"].hint

    # 3. `RLIMIT_NOFILE` abaixo do mínimo (4096) falha fail-closed
    low_nofile_kwargs = _healthy_env_kwargs()
    low_nofile_kwargs["rlimit_nofile_probe"] = lambda: (1024, 4096)
    report_nofile = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **low_nofile_kwargs,  # type: ignore[arg-type]
    )
    assert report_nofile.ok is False
    by_tool_nofile = {c.tool: c for c in report_nofile.checks}
    assert by_tool_nofile["linux:nofile"].required is True
    assert by_tool_nofile["linux:nofile"].ok is False

    # 4. `fs.inotify.max_user_watches` abaixo do mínimo (65536) falha fail-closed
    low_inotify_kwargs = _healthy_env_kwargs()
    low_inotify_kwargs["inotify_watches_probe"] = lambda: 8192
    report_inotify = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **low_inotify_kwargs,  # type: ignore[arg-type]
    )
    assert report_inotify.ok is False
    by_tool_inotify = {c.tool: c for c in report_inotify.checks}
    assert by_tool_inotify["linux:inotify"].required is True
    assert by_tool_inotify["linux:inotify"].ok is False

    # 5. `systemd` degradado ou em manutenção falha fail-closed
    for bad_state in ("degraded", "maintenance"):
        sys_bad = _healthy_responses()
        sys_bad["systemctl"] = (1, bad_state)
        report_sys = dev_doctor.run_doctor(
            REPO_ROOT,
            probe=_make_fake_probe(sys_bad),
            **_healthy_env_kwargs(),  # type: ignore[arg-type]
        )
        assert report_sys.ok is False
        by_tool_sys = {c.tool: c for c in report_sys.checks}
        assert by_tool_sys["linux:systemd"].required is True
        assert by_tool_sys["linux:systemd"].ok is False
        assert by_tool_sys["linux:systemd"].found == bad_state

    # 6. Contêiner sem systemd (`/run/systemd/system` ausente) marca OPCIONAL/container sem falhar
    container_kwargs = _healthy_env_kwargs()
    container_kwargs["systemd_present_probe"] = lambda: False
    report_container = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **container_kwargs,  # type: ignore[arg-type]
    )
    assert report_container.ok is True
    by_tool_container = {c.tool: c for c in report_container.checks}
    assert by_tool_container["linux:systemd"].required is False
    assert "OPCIONAL/container" in (by_tool_container["linux:systemd"].found or "")

    # 7. `--skip-system-checks` é explícito no relatório (nunca silencioso)
    report_skip = dev_doctor.run_doctor(
        REPO_ROOT,
        skip_system_checks=True,
        probe=_make_fake_probe(_healthy_responses()),
        **low_nofile_kwargs,  # type: ignore[arg-type]
    )
    assert report_skip.ok is True
    by_tool_skip = {c.tool: c for c in report_skip.checks}
    assert "system-checks" in by_tool_skip
    assert by_tool_skip["system-checks"].category == "system"
    assert by_tool_skip["system-checks"].required is False
    assert "--skip-system-checks" in (by_tool_skip["system-checks"].found or "")

    # 8. `localhost` sem resolução para `127.0.0.1` falha fail-closed
    bad_localhost_kwargs = _healthy_env_kwargs()
    bad_localhost_kwargs["localhost_probe"] = lambda: []
    report_localhost = dev_doctor.run_doctor(
        REPO_ROOT,
        probe=_make_fake_probe(_healthy_responses()),
        **bad_localhost_kwargs,  # type: ignore[arg-type]
    )
    assert report_localhost.ok is False
    by_tool_localhost = {c.tool: c for c in report_localhost.checks}
    assert by_tool_localhost["net:localhost"].required is True
    assert by_tool_localhost["net:localhost"].ok is False

    # 9. Conflito de porta loopback sob `--check-runtime-ports` falha fail-closed
    conflict_kwargs = _healthy_env_kwargs()
    conflict_kwargs["port_bind_probe"] = lambda _host, port: (
        (False, "Address already in use") if port == 55432 else (True, "")
    )
    report_port = dev_doctor.run_doctor(
        REPO_ROOT,
        check_runtime_ports=True,
        probe=_make_fake_probe(_healthy_responses()),
        **conflict_kwargs,  # type: ignore[arg-type]
    )
    assert report_port.ok is False
    by_tool_port = {c.tool: c for c in report_port.checks}
    assert by_tool_port["net:port-55432"].required is True
    assert by_tool_port["net:port-55432"].ok is False
    assert by_tool_port["net:port-8788"].ok is True
    assert by_tool_port["net:port-6379"].ok is True

    # 10. Sonda real `default_port_bind_probe` detecta socket loopback efetivamente ocupado
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = occupied.getsockname()[1]
        available, detail = dev_doctor.default_port_bind_probe("127.0.0.1", busy_port)
        assert available is False
        assert detail != ""


def _extract_readme_command_paths(readme_text: str) -> list[tuple[Path, str]]:
    """Extrai (base_dir, raw_path) de todos os comandos em blocos de código do README.md."""
    found: list[tuple[Path, str]] = []
    for block in FENCED_BLOCK_RE.findall(readme_text):
        for raw_line in block.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            cwd = REPO_ROOT
            for segment in (part.strip() for part in line.split("&&")):
                if not segment:
                    continue
                try:
                    tokens = shlex.split(segment)
                except ValueError:
                    tokens = segment.split()
                if not tokens:
                    continue
                if tokens[0] == "cd" and len(tokens) >= 2:
                    target = tokens[1]
                    found.append((cwd, target))
                    cwd = cwd / target
                    continue
                for token in tokens:
                    if token.startswith("-"):
                        continue
                    if any(token.startswith(prefix) for prefix in PATH_PREFIXES):
                        found.append((cwd, token))
    return found


def test_readme_paths_exist_in_repo() -> None:
    """Todos os caminhos de comando citados no README.md devem existir na árvore."""
    readme_path = REPO_ROOT / "README.md"
    assert readme_path.is_file(), "README.md ausente na raiz do repositório"
    readme_text = readme_path.read_text(encoding="utf-8")
    extracted = _extract_readme_command_paths(readme_text)
    assert extracted, "Nenhum caminho de comando encontrado nos blocos de código do README.md"
    missing: list[str] = []
    for base_dir, raw_path in extracted:
        candidate = (base_dir / raw_path).resolve()
        if not candidate.exists():
            missing.append(f"{raw_path} (resolvido em {candidate})")
    assert not missing, f"Caminhos inexistentes citados no README.md: {missing}"


def _extract_relative_markdown_links(markdown_text: str) -> list[str]:
    """Extrai destinos relativos de links Markdown (incluindo badges) de um documento."""
    raw_targets = MARKDOWN_LINK_RE.findall(markdown_text) + MARKDOWN_BADGE_LINK_RE.findall(
        markdown_text
    )
    relative_links: list[str] = []
    for raw_target in raw_targets:
        target = raw_target.strip()
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1].strip()
        else:
            target = target.split()[0] if target else ""
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target_path = target.split("#", 1)[0].split("?", 1)[0]
        if not target_path:
            continue
        relative_links.append(target)
    return relative_links


def test_docs_relative_links_and_no_removed_crate_paths() -> None:
    """`README.md` e `docs/ARCHITECTURE.md` têm links relativos válidos e não citam crates removidos."""
    docs_to_check = (REPO_ROOT / "README.md", REPO_ROOT / "docs" / "ARCHITECTURE.md")
    for doc_path in docs_to_check:
        rel_doc = doc_path.relative_to(REPO_ROOT)
        assert doc_path.is_file(), f"Documento obrigatório ausente no repositório: {rel_doc}"
        doc_text = doc_path.read_text(encoding="utf-8")

        forbidden_hits = [path for path in FORBIDDEN_LEGACY_DOC_PATHS if path in doc_text]
        assert not forbidden_hits, (
            f"{rel_doc} ainda referencia caminhos de crates removidos: {forbidden_hits}"
        )
        assert not FORBIDDEN_LOCAL_QAGI_RE.search(doc_text), (
            f"{rel_doc} ainda referencia caminho local removido `packages/q-agi`"
        )

        relative_links = _extract_relative_markdown_links(doc_text)
        assert relative_links, f"{rel_doc} deve conter ao menos um link Markdown relativo local"
        broken_links: list[str] = []
        for target in relative_links:
            target_path = target.split("#", 1)[0].split("?", 1)[0]
            resolved = (doc_path.parent / target_path).resolve()
            if not resolved.exists():
                broken_links.append(f"{target} (resolvido em {resolved})")
        assert not broken_links, (
            f"{rel_doc} contém links Markdown relativos quebrados: {broken_links}"
        )


RETIRED_ADR_PREFIXES = ("GLOBAL-", "VERIF-", "P2P-")
CANONICAL_ADR_ID_RE = re.compile(r"\bADR-\d{3}\b")
MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
MARKDOWN_BADGE_LINK_RE = re.compile(r"\[!\[[^\]]*\]\([^)]*(?:\([^)]*\)[^)]*)*\)\]\(([^)]+)\)")
FORBIDDEN_LEGACY_DOC_PATHS: tuple[str, ...] = (
    "arkhe/crates/arkhe-l10n",
    "arkhe/crates/arkhe-wormgraph",
    "arkhe/crates/arkhe-governance",
)
FORBIDDEN_LOCAL_QAGI_RE = re.compile(r"(?<!/)packages/q-agi\b")
CI_SCRIPTS_TESTS_CMD = "python3 -m unittest discover -s scripts/tests"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
SEVEN_STAGE_LOCAL_TARGETS = ("validate", "compile", "test", "package", "verify", "install")
SEVEN_STAGE_MAKEFILE_TARGETS = (*SEVEN_STAGE_LOCAL_TARGETS, "deploy", "pipeline-local")


def test_adr_readme_and_ci_python_conformance() -> None:
    """`docs/adr/README.md` usa numeração global `ADR-XXX`, links relativos válidos e `ci-python.yml` executa `scripts/tests`."""
    adr_readme_path = REPO_ROOT / "docs" / "adr" / "README.md"
    assert adr_readme_path.is_file(), "docs/adr/README.md ausente no repositório"
    adr_readme_text = adr_readme_path.read_text(encoding="utf-8")

    retired_hits = [prefix for prefix in RETIRED_ADR_PREFIXES if prefix in adr_readme_text]
    assert not retired_hits, (
        f"docs/adr/README.md ainda referencia prefixos ADR aposentados: {retired_hits}"
    )
    assert CANONICAL_ADR_ID_RE.search(adr_readme_text), (
        "docs/adr/README.md deve referenciar identificadores globais canônicos no formato ADR-XXX"
    )

    relative_links: list[str] = []
    broken_links: list[str] = []
    for raw_target in MARKDOWN_LINK_RE.findall(adr_readme_text):
        target = raw_target.strip()
        if target.startswith("<") and target.endswith(">"):
            target = target[1:-1].strip()
        else:
            target = target.split()[0] if target else ""
        if not target or target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        target_path = target.split("#", 1)[0].split("?", 1)[0]
        if not target_path:
            continue
        relative_links.append(target)
        resolved = (adr_readme_path.parent / target_path).resolve()
        if not resolved.exists():
            broken_links.append(f"{target} (resolvido em {resolved})")
    assert relative_links, "docs/adr/README.md deve conter ao menos um link Markdown relativo local"
    assert not broken_links, (
        f"docs/adr/README.md contém links Markdown relativos quebrados: {broken_links}"
    )

    ci_python_path = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
    assert ci_python_path.is_file(), ".github/workflows/ci-python.yml ausente no repositório"
    ci_python_text = ci_python_path.read_text(encoding="utf-8")
    assert CI_SCRIPTS_TESTS_CMD in ci_python_text, (
        f".github/workflows/ci-python.yml deve executar `{CI_SCRIPTS_TESTS_CMD}`"
    )


EXPECTED_PIPELINE_STAGES = (
    "validate",
    "compile",
    "test",
    "package",
    "verify",
    "install",
    "deploy",
)
EXPECTED_LOCAL_STAGES = ["validate", "compile", "test", "package", "verify", "install"]


def _parse_makefile(makefile_text: str) -> tuple[set[str], dict[str, tuple[list[str], str]]]:
    """Extrai alvos `.PHONY`, pré-requisitos e receitas do Makefile raiz."""
    phony: set[str] = set()
    targets: dict[str, tuple[list[str], str]] = {}
    current_target: str | None = None
    current_prereqs: list[str] = []
    current_recipe: list[str] = []

    def _flush() -> None:
        if current_target is not None:
            targets[current_target] = (current_prereqs, "\n".join(current_recipe))

    for raw_line in makefile_text.splitlines():
        if raw_line.startswith("\t"):
            if current_target is not None:
                current_recipe.append(raw_line[1:])
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith(".PHONY:"):
            phony.update(stripped.split(":", 1)[1].split())
            continue
        if "=" in stripped and (":" not in stripped or stripped.index("=") < stripped.index(":")):
            continue
        if ":" in raw_line and not raw_line.startswith(" "):
            _flush()
            lhs, rhs = raw_line.split(":", 1)
            current_target = lhs.strip()
            current_prereqs = rhs.strip().split()
            current_recipe = []

    _flush()
    return phony, targets


def test_makefile_exposes_7_stage_fail_closed_pipeline() -> None:
    """Falha imediatamente se algum estágio `validate..deploy` ou `pipeline-local` for removido."""
    makefile_path = REPO_ROOT / "Makefile"
    assert makefile_path.is_file(), "Makefile ausente na raiz de quadratic-agi"
    phony, targets = _parse_makefile(makefile_path.read_text(encoding="utf-8"))

    for stage in (*EXPECTED_PIPELINE_STAGES, "pipeline-local"):
        assert stage in phony, f"Makefile deve declarar `{stage}` em `.PHONY`"
        assert stage in targets, f"Makefile deve definir o alvo `{stage}:`"

    validate_prereqs, _ = targets["validate"]
    assert "lint" in validate_prereqs, "`validate` deve depender de `lint`"
    assert "check-abi" in validate_prereqs, "`validate` deve depender de `check-abi`"

    expected_chain = (
        ("compile", "validate"),
        ("test", "compile"),
        ("package", "test"),
        ("verify", "package"),
        ("install", "verify"),
        ("deploy", "verify"),
    )
    for stage, required_prev in expected_chain:
        prereqs, _ = targets[stage]
        assert required_prev in prereqs, (
            f"Estágio `{stage}` deve encadear fail-closed a partir de `{required_prev}` "
            f"(pré-requisitos atuais: {prereqs})"
        )

    _, deploy_recipe = targets["deploy"]
    assert "RELEASE_LEDGER_VERIFIED" in deploy_recipe, (
        "Estágio `deploy` deve exigir portão fail-closed `RELEASE_LEDGER_VERIFIED=1`"
    )
    assert "FAIL_CLOSED" in deploy_recipe, (
        "Estágio `deploy` deve emitir diagnóstico `FAIL_CLOSED` quando bloqueado"
    )

    local_prereqs, _ = targets["pipeline-local"]
    assert local_prereqs == EXPECTED_LOCAL_STAGES, (
        f"`pipeline-local` deve executar exatamente os estágios 1–6 em ordem: "
        f"esperado {EXPECTED_LOCAL_STAGES}, obtido {local_prereqs}"
    )

    dry_run = subprocess.run(
        ["make", "-n", "pipeline-local"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_run.returncode == 0, f"`make -n pipeline-local` falhou: {dry_run.stderr}"


def test_makefile_7_stage_targets() -> None:
    """Valida o contrato dos 7 estágios e `pipeline-local` no Makefile de quadratic-agi."""
    assert MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório"
    content = MAKEFILE_PATH.read_text(encoding="utf-8")

    phony_targets: set[str] = set()
    for match in re.finditer(r"^\.PHONY\s*:\s*(.+)$", content, re.MULTILINE):
        phony_targets.update(match.group(1).split())

    defined_targets: dict[str, list[str]] = {}
    for match in re.finditer(r"^([A-Za-z0-9_.-]+)\s*:(?!=)(.*)$", content, re.MULTILINE):
        name = match.group(1)
        if name.startswith("."):
            continue
        defined_targets[name] = match.group(2).split()

    for target in SEVEN_STAGE_MAKEFILE_TARGETS:
        assert target in phony_targets, f"Alvo `{target}` deve constar em .PHONY no Makefile"
        assert target in defined_targets, (
            f"Alvo `{target}` deve ser definido explicitamente no Makefile"
        )

    assert tuple(defined_targets["pipeline-local"]) == SEVEN_STAGE_LOCAL_TARGETS, (
        "`pipeline-local` deve encadear exatamente os estágios locais 1–6 em ordem canônica"
    )
    assert "verify" in defined_targets["deploy"], (
        "`deploy` deve depender explicitamente do portão `verify`"
    )

    make_bin = shutil.which("make")
    if make_bin is not None:
        dry_local = subprocess.run(
            [make_bin, "-n", "-f", str(MAKEFILE_PATH), "pipeline-local"],
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        assert dry_local.returncode == 0, f"`make -n pipeline-local` falhou: {dry_local.stderr}"
        for expected_cmd in (
            "check_pt_br_locale.py",
            "cargo build --workspace --locked",
            "cargo test --workspace --locked",
            "check_agievm_abi_drift.py",
            "verify_maturity.py",
        ):
            assert expected_cmd in dry_local.stdout, (
                f"`make -n pipeline-local` deve delegar para `{expected_cmd}`"
            )

        dry_deploy = subprocess.run(
            [make_bin, "-n", "-f", str(MAKEFILE_PATH), "deploy"],
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        assert dry_deploy.returncode == 0, f"`make -n deploy` falhou: {dry_deploy.stderr}"
        assert "check_agievm_abi_drift.py" in dry_deploy.stdout

        fail_closed_deploy = subprocess.run(
            [make_bin, "-f", str(MAKEFILE_PATH), "-o", "verify", "deploy"],
            cwd=REPO_ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        assert fail_closed_deploy.returncode != 0, (
            "`make deploy` sem DEPLOY_CONFIRM=1 deve falhar em modo fail-closed"
        )
        assert "fail-closed" in fail_closed_deploy.stderr.lower()


def test_doctor_contract_schema_category_and_cli_flags() -> None:
    """Contrato v1 preserva retrocompatibilidade, expõe `category` e registra novas flags CLI."""
    assert dev_doctor.SCHEMA_VERSION == "arkhe.dev_doctor.v1"
    assert dev_doctor.CHECK_CATEGORIES == ("toolchain", "system", "network")

    default_check = dev_doctor.ToolCheck(
        tool="python3",
        required=True,
        found="3.12.16",
        ok=True,
        hint="",
    )
    assert default_check.category == "toolchain"
    assert default_check.to_dict()["category"] == "toolchain"

    parser = dev_doctor.build_parser()
    parsed_default = parser.parse_args([])
    assert parsed_default.check_runtime_ports is False
    assert parsed_default.skip_system_checks is False

    parsed_enabled = parser.parse_args(["--check-runtime-ports", "--skip-system-checks"])
    assert parsed_enabled.check_runtime_ports is True
    assert parsed_enabled.skip_system_checks is True

    report = dev_doctor.run_doctor(
        REPO_ROOT,
        check_runtime_ports=False,
        skip_system_checks=True,
        probe=_make_fake_probe(_healthy_responses()),
    )
    payload = report.to_dict()
    assert payload["schema"] == "arkhe.dev_doctor.v1"
    for item in payload["checks"]:
        assert REQUIRED_CHECK_FIELDS.issubset(item.keys())
        assert item["category"] in dev_doctor.CHECK_CATEGORIES


REQUIRED_HARNESS_MLOPS_CONSUMER_SUITES: tuple[tuple[str, str], ...] = (
    ("agi-core-copilot", "tests/unit/test_langgraph_runner_consumer.py"),
    ("agi-n1-stages", "packages/agi-n1-stages/tests/test_runtime_sdk_boundary.py"),
)


def _parse_ci_python_matrix_tests(ci_python_text: str) -> dict[str, list[str]]:
    """Extrai o mapeamento `matrix.name -> lista de testes` do bloco `matrix.include` de `ci-python.yml`."""
    matrix_tests: dict[str, list[str]] = {}
    in_include = False
    include_indent: int | None = None
    current_name: str | None = None

    for raw_line in ci_python_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_include:
            if stripped == "include:":
                in_include = True
                include_indent = indent
            continue

        if include_indent is not None and indent <= include_indent:
            break

        name_match = re.match(r"^-\s+name:\s*(.+)$", stripped)
        if name_match:
            current_name = name_match.group(1).strip().strip("'\"")
            matrix_tests.setdefault(current_name, [])
            continue

        tests_match = re.match(r"^tests:\s*(.+)$", stripped)
        if tests_match and current_name is not None:
            matrix_tests[current_name] = tests_match.group(1).strip().strip("'\"").split()

    return matrix_tests


def test_ci_and_makefile_include_harness_and_mlops_consumer_suites() -> None:
    """Garante que as suítes consumidoras de harness e MLOps permaneçam no CI e no Makefile."""
    ci_python_path = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
    assert ci_python_path.is_file(), ".github/workflows/ci-python.yml ausente no repositório"
    matrix_tests = _parse_ci_python_matrix_tests(ci_python_path.read_text(encoding="utf-8"))
    assert matrix_tests, "Nenhuma entrada encontrada em `matrix.include` de ci-python.yml"

    assert MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório"
    _, targets = _parse_makefile(MAKEFILE_PATH.read_text(encoding="utf-8"))
    assert "test" in targets, "Makefile deve definir o alvo `test:`"
    _, test_recipe = targets["test"]
    test_recipe_tokens = set(test_recipe.replace("\\\n", " ").split())

    for matrix_name, suite_path in REQUIRED_HARNESS_MLOPS_CONSUMER_SUITES:
        assert (REPO_ROOT / suite_path).is_file(), (
            f"Suíte consumidora obrigatória ausente no repositório: {suite_path}"
        )
        assert matrix_name in matrix_tests, (
            f"Entrada de matriz `{matrix_name}` ausente em .github/workflows/ci-python.yml"
        )
        assert suite_path in matrix_tests[matrix_name], (
            f".github/workflows/ci-python.yml (matriz `{matrix_name}`) deve incluir "
            f"`{suite_path}` (atual: {matrix_tests[matrix_name]})"
        )
        assert suite_path in test_recipe_tokens, (
            f"Alvo `test:` do Makefile deve incluir `{suite_path}` na execução do pytest"
        )


def test_verify_target_runs_verify_maturity_without_error() -> None:
    """Alvo `verify:` do Makefile invoca `scripts/verify_maturity.py` resolvendo o workspace raiz."""
    assert MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório"
    _, targets = _parse_makefile(MAKEFILE_PATH.read_text(encoding="utf-8"))
    assert "verify" in targets, "Makefile deve definir o alvo `verify:`"

    _, verify_recipe = targets["verify"]
    verify_maturity_lines = [
        line.strip() for line in verify_recipe.splitlines() if "scripts/verify_maturity.py" in line
    ]
    assert verify_maturity_lines, "Alvo `verify:` deve invocar `scripts/verify_maturity.py`"

    tokens = shlex.split(verify_maturity_lines[0])
    script_idx = next(
        idx for idx, token in enumerate(tokens) if token.endswith("scripts/verify_maturity.py")
    )
    cli_args = tokens[script_idx + 1 :]

    parser = verify_maturity.build_parser()
    parsed = parser.parse_args(cli_args)
    assert parsed.workspace_dir == Path("."), (
        f"Default de `--workspace-dir` deve apontar para o workspace raiz `.`, obtido: {parsed.workspace_dir!r}"
    )

    previous_cwd = Path.cwd()
    try:
        os.chdir(REPO_ROOT)
        with (
            mock.patch.object(verify_maturity, "count_crate_tests", return_value=2),
            mock.patch.object(verify_maturity, "run_crate_tests", return_value=True),
        ):
            rc = verify_maturity.main(cli_args)
    finally:
        os.chdir(previous_cwd)

    assert rc == 0, f"`verify_maturity.main({cli_args!r})` falhou com código de saída {rc}"


EXPECTED_LINT_RUFF_CHECK_CMD = "uv run --frozen --no-sync ruff check ."
EXPECTED_LINT_RUFF_FORMAT_CMD = "uv run --frozen --no-sync ruff format --check ."
UV_LOCK_PATH = REPO_ROOT / "uv.lock"
CI_PYTHON_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
PYTHON_RUFF_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "python-ruff.yml"


def _extract_uv_lock_package_version(uv_lock_text: str, package_name: str) -> str:
    """Extrai a versão travada de um pacote específico em `uv.lock`."""
    data = tomllib.loads(uv_lock_text)
    versions = sorted(
        {
            str(pkg["version"])
            for pkg in data.get("package", [])
            if pkg.get("name") == package_name and pkg.get("version")
        }
    )
    assert len(versions) == 1, (
        f"Pacote `{package_name}` deve possuir exatamente uma versão travada em `uv.lock`, "
        f"obtido: {versions}"
    )
    return versions[0]


def _extract_ci_python_lint_run_lines(ci_python_text: str) -> list[str]:
    """Extrai linhas de comando executadas em blocos `run:` do job `lint` de `ci-python.yml`."""
    in_jobs = False
    jobs_indent: int | None = None
    in_lint_job = False
    lint_indent: int | None = None
    in_run_block = False
    run_block_indent: int | None = None
    run_lines: list[str] = []

    for raw_line in ci_python_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_jobs:
            if stripped == "jobs:":
                in_jobs = True
                jobs_indent = indent
            continue

        if jobs_indent is not None and indent <= jobs_indent:
            break

        if not in_lint_job:
            if stripped == "lint:":
                in_lint_job = True
                lint_indent = indent
            continue

        if lint_indent is not None and indent <= lint_indent:
            break

        if in_run_block:
            if run_block_indent is not None and indent > run_block_indent:
                run_lines.append(stripped)
                continue
            in_run_block = False
            run_block_indent = None

        run_match = re.match(r"^run:\s*(.*)$", stripped)
        if run_match:
            remainder = run_match.group(1).strip()
            if remainder in {"|", "|-", "|+", ">", ">-", ">+"}:
                in_run_block = True
                run_block_indent = indent
            elif remainder:
                run_lines.append(remainder)

    return run_lines


def _extract_python_ruff_workflow_versions(workflow_text: str) -> list[str]:
    """Extrai os valores de `ruff_version` em `jobs.python-ruff.with` de `python-ruff.yml`."""
    in_jobs = False
    jobs_indent: int | None = None
    in_python_ruff_job = False
    job_indent: int | None = None
    in_with_block = False
    with_indent: int | None = None
    versions: list[str] = []

    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_jobs:
            if stripped == "jobs:":
                in_jobs = True
                jobs_indent = indent
            continue

        if jobs_indent is not None and indent <= jobs_indent:
            break

        if not in_python_ruff_job:
            if stripped == "python-ruff:":
                in_python_ruff_job = True
                job_indent = indent
            continue

        if job_indent is not None and indent <= job_indent:
            break

        if not in_with_block:
            if stripped == "with:":
                in_with_block = True
                with_indent = indent
            continue

        if with_indent is not None and indent <= with_indent:
            in_with_block = False
            with_indent = None
            continue

        version_match = re.match(r"^ruff_version:\s*(.+)$", stripped)
        if version_match:
            raw_value = re.sub(r"\s+#.*$", "", version_match.group(1)).strip()
            versions.append(raw_value.strip("\"'"))

    return versions


def test_makefile_lint_uses_uv_frozen_ruff_and_passes_format_check() -> None:
    """Alvo `lint`, `uv.lock`, `ci-python.yml` e `python-ruff.yml` mantêm paridade de versão `ruff`."""
    assert MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório"
    _, targets = _parse_makefile(MAKEFILE_PATH.read_text(encoding="utf-8"))
    assert "lint" in targets, "Makefile deve definir o alvo `lint:`"

    _, lint_recipe = targets["lint"]
    recipe_lines = [line.strip() for line in lint_recipe.splitlines() if line.strip()]
    assert EXPECTED_LINT_RUFF_CHECK_CMD in recipe_lines, (
        f"Alvo `lint` deve invocar `{EXPECTED_LINT_RUFF_CHECK_CMD}`, obtido: {recipe_lines}"
    )
    assert EXPECTED_LINT_RUFF_FORMAT_CMD in recipe_lines, (
        f"Alvo `lint` deve invocar `{EXPECTED_LINT_RUFF_FORMAT_CMD}`, obtido: {recipe_lines}"
    )
    bare_ruff_lines = [line for line in recipe_lines if line.startswith("ruff ")]
    assert not bare_ruff_lines, (
        f"Alvo `lint` não deve depender de `ruff` global no PATH: {bare_ruff_lines}"
    )

    assert UV_LOCK_PATH.is_file(), "Arquivo `uv.lock` ausente na raiz do repositório"
    locked_ruff_version = _extract_uv_lock_package_version(
        UV_LOCK_PATH.read_text(encoding="utf-8"),
        "ruff",
    )

    assert CI_PYTHON_WORKFLOW_PATH.is_file(), (
        ".github/workflows/ci-python.yml ausente no repositório"
    )
    ci_lint_run_lines = _extract_ci_python_lint_run_lines(
        CI_PYTHON_WORKFLOW_PATH.read_text(encoding="utf-8")
    )
    assert ci_lint_run_lines, (
        "Nenhum comando `run:` encontrado no job `lint` de `.github/workflows/ci-python.yml`"
    )

    ci_ruff_pins = [
        match.group(1)
        for line in ci_lint_run_lines
        for match in re.finditer(r"\bruff==([^\s\"']+)", line)
    ]
    assert ci_ruff_pins == ["${RUFF_VERSION}"], (
        "Job `lint` de `.github/workflows/ci-python.yml` deve derivar `ruff==${RUFF_VERSION}` "
        f"de `uv.lock` (sem literal hardcoded), obtido: {ci_ruff_pins}"
    )
    ci_lint_joined = "\n".join(ci_lint_run_lines)
    assert (
        "RUFF_VERSION=" in ci_lint_joined
        and "uv.lock" in ci_lint_joined
        and "tomllib" in ci_lint_joined
    ), (
        "Job `lint` de `.github/workflows/ci-python.yml` deve extrair `RUFF_VERSION` de "
        "`uv.lock` usando `tomllib`"
    )
    assert "!= 1" in ci_lint_joined and (
        "sys.exit" in ci_lint_joined or "raise SystemExit" in ci_lint_joined
    ), (
        "Extração de `RUFF_VERSION` em `.github/workflows/ci-python.yml` deve ser fail-closed "
        "quando `ruff` estiver ausente ou ambíguo em `uv.lock`"
    )
    assert "ruff check ." in ci_lint_run_lines, (
        "Job `lint` de `.github/workflows/ci-python.yml` deve executar `ruff check .`, "
        f"obtido: {ci_lint_run_lines}"
    )
    assert "ruff format --check ." in ci_lint_run_lines, (
        "Job `lint` de `.github/workflows/ci-python.yml` deve executar `ruff format --check .` "
        f"em paridade com o Makefile, obtido: {ci_lint_run_lines}"
    )

    assert PYTHON_RUFF_WORKFLOW_PATH.is_file(), (
        ".github/workflows/python-ruff.yml ausente no repositório"
    )
    python_ruff_pins = _extract_python_ruff_workflow_versions(
        PYTHON_RUFF_WORKFLOW_PATH.read_text(encoding="utf-8")
    )
    assert python_ruff_pins == [locked_ruff_version], (
        "Job `python-ruff` de `.github/workflows/python-ruff.yml` deve travar "
        f'`ruff_version: "{locked_ruff_version}"` em paridade com `uv.lock`, '
        f"obtido: {python_ruff_pins}"
    )

    make_bin = shutil.which("make")
    if make_bin is not None:
        dry_lint = subprocess.run(
            [make_bin, "-n", "-f", str(MAKEFILE_PATH), "lint"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert dry_lint.returncode == 0, f"`make -n lint` falhou: {dry_lint.stderr}"
        assert EXPECTED_LINT_RUFF_CHECK_CMD in dry_lint.stdout
        assert EXPECTED_LINT_RUFF_FORMAT_CMD in dry_lint.stdout

    pyproject_path = REPO_ROOT / "pyproject.toml"
    assert pyproject_path.is_file(), "Arquivo `pyproject.toml` ausente na raiz do repositório"
    pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    ruff_cfg = pyproject_data.get("tool", {}).get("ruff", {})
    assert isinstance(ruff_cfg, dict), "Seção `[tool.ruff]` ausente ou inválida em `pyproject.toml`"
    assert ruff_cfg.get("extend-exclude") == ["genesis.md"], (
        "`[tool.ruff].extend-exclude` em `pyproject.toml` deve excluir explicitamente "
        f"apenas `genesis.md`, obtido: {ruff_cfg.get('extend-exclude')!r}"
    )
    assert "exclude" not in ruff_cfg, (
        "`[tool.ruff]` não deve redefinir `exclude` global (use `extend-exclude = "
        '["genesis.md"]` para manter o enforçamento de todos os `*.py`).'
    )
    ruff_format_cfg = ruff_cfg.get("format", {})
    assert isinstance(ruff_format_cfg, dict), (
        "Seção `[tool.ruff.format]` ausente ou inválida em `pyproject.toml`"
    )
    ruff_format_exclude = ruff_format_cfg.get("exclude", [])
    assert isinstance(ruff_format_exclude, list) and "*.md" in ruff_format_exclude, (
        "`pyproject.toml` deve declarar `[tool.ruff.format]` com `exclude` contendo `*.md` "
        "para impedir reescrita de blocos fenced em documentação Markdown, "
        f"obtido: {ruff_format_cfg!r}"
    )
    forbidden_py_excludes = {"*.py", "*.pyi", "**/*.py", "**/*.pyi"}
    overlap = forbidden_py_excludes.intersection(ruff_format_exclude)
    assert not overlap, (
        "`[tool.ruff.format].exclude` não pode excluir código Python (`.py`/`.pyi`), "
        f"encontrado: {sorted(overlap)}"
    )

    uv_bin = shutil.which("uv")
    assert uv_bin is not None, "Binário `uv` ausente no ambiente"

    with tempfile.TemporaryDirectory(prefix="ruff-format-contract-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        md_dir = tmp_path / "docs_only"
        md_dir.mkdir()
        (md_dir / "sample.md").write_text(
            "# Exemplo\n\n```python\nx={'a':1,'b':2}\n```\n",
            encoding="utf-8",
        )
        md_check = subprocess.run(
            [
                uv_bin,
                "run",
                "--frozen",
                "--no-sync",
                "ruff",
                "format",
                "--check",
                "--config",
                str(pyproject_path),
                str(md_dir),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert md_check.returncode == 0, (
            "`ruff format --check` deve ignorar arquivos Markdown (`*.md`) sob `pyproject.toml` "
            f"(exit {md_check.returncode}):\nstdout:\n{md_check.stdout}\nstderr:\n{md_check.stderr}"
        )

        py_dir = tmp_path / "py_only"
        py_dir.mkdir()
        (py_dir / "unformatted.py").write_text("x={'a':1,'b':2}\n", encoding="utf-8")
        py_check = subprocess.run(
            [
                uv_bin,
                "run",
                "--frozen",
                "--no-sync",
                "ruff",
                "format",
                "--check",
                "--config",
                str(pyproject_path),
                str(py_dir),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert py_check.returncode != 0, (
            "`ruff format --check` deve continuar reprovando arquivos `.py` fora do padrão "
            "ao excluir `*.md`"
        )

    format_check = subprocess.run(
        [uv_bin, "run", "--frozen", "--no-sync", "ruff", "format", "--check", "."],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert format_check.returncode == 0, (
        "`uv run --frozen --no-sync ruff format --check .` falhou "
        f"(exit {format_check.returncode}):\nstdout:\n{format_check.stdout}\n"
        f"stderr:\n{format_check.stderr}"
    )
    formatted_match = re.search(r"(\d+)\s+files?\s+already\s+formatted", format_check.stdout)
    assert formatted_match is not None and int(formatted_match.group(1)) > 0, (
        "`ruff format --check .` deve continuar verificando os arquivos `*.py` do repositório, "
        f"obtido stdout:\n{format_check.stdout}"
    )


DEVCONTAINER_POST_CREATE_PATH = REPO_ROOT / ".devcontainer" / "post-create.sh"
EXPECTED_WORKSPACE_PACKAGES = (
    "agi-core",
    "agi-n1-stages",
    "agievm-client",
    "agievm-verifier",
)
EXPECTED_WORKSPACE_IMPORTS = (
    "agi_core",
    "agi_n1_stages",
    "agievm_client",
    "agievm_verifier",
)
EXPECTED_BOOTSTRAP_UV_SYNC_CMD = (
    "uv sync --frozen --no-install-project "
    "--package agi-core --package agi-n1-stages "
    "--package agievm-client --package agievm-verifier "
    "--extra dev --group dev"
)


def _extract_uv_sync_lines(text: str) -> list[str]:
    """Extrai linhas de comando `uv sync ...` ignorando comentários e `echo`."""
    lines: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("echo "):
            continue
        if stripped.startswith("uv sync "):
            lines.append(stripped)
    return lines


def test_bootstrap_and_devcontainer_sync_all_workspace_packages_and_dev_tools() -> None:
    """`make bootstrap` e `.devcontainer/post-create.sh` provisionam os 4 pacotes + pytest + ruff em venv isolado."""
    assert MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório"
    assert DEVCONTAINER_POST_CREATE_PATH.is_file(), (
        ".devcontainer/post-create.sh ausente no repositório"
    )

    _, targets = _parse_makefile(MAKEFILE_PATH.read_text(encoding="utf-8"))
    assert "bootstrap" in targets, "Makefile deve definir o alvo `bootstrap:`"
    _, bootstrap_recipe = targets["bootstrap"]
    bootstrap_sync_lines = _extract_uv_sync_lines(bootstrap_recipe)
    assert len(bootstrap_sync_lines) == 1, (
        f"Alvo `bootstrap` deve possuir exatamente um comando `uv sync`, obtido: {bootstrap_sync_lines}"
    )
    bootstrap_sync_cmd = bootstrap_sync_lines[0]

    post_create_sync_lines = _extract_uv_sync_lines(
        DEVCONTAINER_POST_CREATE_PATH.read_text(encoding="utf-8")
    )
    assert len(post_create_sync_lines) == 1, (
        ".devcontainer/post-create.sh deve possuir exatamente um comando `uv sync`, "
        f"obtido: {post_create_sync_lines}"
    )
    post_create_sync_cmd = post_create_sync_lines[0]

    assert bootstrap_sync_cmd == EXPECTED_BOOTSTRAP_UV_SYNC_CMD, (
        "Alvo `bootstrap` no Makefile diverge do contrato travado de sincronização do workspace:\n"
        f"esperado: {EXPECTED_BOOTSTRAP_UV_SYNC_CMD}\n"
        f"obtido:   {bootstrap_sync_cmd}"
    )
    assert post_create_sync_cmd == EXPECTED_BOOTSTRAP_UV_SYNC_CMD, (
        ".devcontainer/post-create.sh diverge do contrato travado de sincronização do workspace:\n"
        f"esperado: {EXPECTED_BOOTSTRAP_UV_SYNC_CMD}\n"
        f"obtido:   {post_create_sync_cmd}"
    )

    uv_bin = shutil.which("uv")
    assert uv_bin is not None, "Binário `uv` ausente no ambiente"

    sync_argv = shlex.split(bootstrap_sync_cmd)
    assert sync_argv[0] == "uv"
    sync_argv[0] = uv_bin

    with tempfile.TemporaryDirectory(prefix="arkhe-bootstrap-venv-") as tmp_venv:
        sync_env = dict(os.environ)
        sync_env["UV_PROJECT_ENVIRONMENT"] = tmp_venv
        sync_env["GIT_TERMINAL_PROMPT"] = "0"
        synced = subprocess.run(
            sync_argv,
            cwd=REPO_ROOT,
            env=sync_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert synced.returncode == 0, (
            f"Falha ao executar `{bootstrap_sync_cmd}` em venv isolado (exit {synced.returncode}):\n"
            f"stdout:\n{synced.stdout}\nstderr:\n{synced.stderr}"
        )

        isolated_env = {
            "PATH": f"{tmp_venv}/bin:/usr/bin:/bin",
            "UV_PROJECT_ENVIRONMENT": tmp_venv,
        }

        ruff_check = subprocess.run(
            [uv_bin, "run", "--frozen", "--no-sync", "ruff", "--version"],
            cwd=REPO_ROOT,
            env=isolated_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert ruff_check.returncode == 0, (
            "`uv run --frozen --no-sync ruff --version` falhou no venv isolado "
            f"(exit {ruff_check.returncode}):\nstdout:\n{ruff_check.stdout}\nstderr:\n{ruff_check.stderr}"
        )

        pytest_check = subprocess.run(
            [uv_bin, "run", "--frozen", "--no-sync", "pytest", "--version"],
            cwd=REPO_ROOT,
            env=isolated_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert pytest_check.returncode == 0, (
            "`uv run --frozen --no-sync pytest --version` falhou no venv isolado "
            f"(exit {pytest_check.returncode}):\nstdout:\n{pytest_check.stdout}\nstderr:\n{pytest_check.stderr}"
        )

        imports_stmt = "; ".join(f"import {mod}" for mod in EXPECTED_WORKSPACE_IMPORTS)
        imports_check = subprocess.run(
            [uv_bin, "run", "--frozen", "--no-sync", "python", "-c", imports_stmt],
            cwd=REPO_ROOT,
            env=isolated_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert imports_check.returncode == 0, (
            f"Importação dos 4 pacotes do workspace ({EXPECTED_WORKSPACE_PACKAGES}) falhou no venv isolado "
            f"(exit {imports_check.returncode}):\nstdout:\n{imports_check.stdout}\nstderr:\n{imports_check.stderr}"
        )

        m6_check = subprocess.run(
            [
                uv_bin,
                "run",
                "--frozen",
                "--no-sync",
                "python",
                "scripts/verify_m6_compliance.py",
            ],
            cwd=REPO_ROOT,
            env=isolated_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert m6_check.returncode == 0, (
            "`uv run --frozen --no-sync python scripts/verify_m6_compliance.py` falhou no venv isolado "
            f"(exit {m6_check.returncode}):\nstdout:\n{m6_check.stdout}\nstderr:\n{m6_check.stderr}"
        )


TCB_VERIFIER_PYTEST_SUITES: frozenset[str] = frozenset(
    {
        "tools/agievm_verifier/tests/",
        "packages/agievm-client/tests/",
        "tests/test_verify_receipt.py",
    }
)
TCB_PRODUCER_PYTEST_SUITES: frozenset[str] = frozenset(
    {
        "tests/unit/test_copilot_unit.py",
        "tests/unit/test_stateful_graph_consumer.py",
        "tests/unit/test_langgraph_runner_consumer.py",
        "packages/agi-core/tests/test_langgraph_runner_c3_tool_history_poisoning.py",
        "tests/unit/test_aaca_ledger_v0616_consumer.py",
        "tests/test_agi_n1_stages_and_m6.py",
        "tests/test_agi_n1_governance_compliance.py",
        "packages/agi-n1-stages/tests/test_runtime_sdk_boundary.py",
    }
)
TCB_ISOLATED_PYTEST_GROUPS: tuple[tuple[str, ...], ...] = (
    ("tools/agievm_verifier/tests/",),
    ("packages/agievm-client/tests/",),
    ("tests/test_verify_receipt.py",),
    (
        "tests/unit/test_copilot_unit.py",
        "tests/unit/test_stateful_graph_consumer.py",
        "tests/unit/test_langgraph_runner_consumer.py",
        "packages/agi-core/tests/test_langgraph_runner_c3_tool_history_poisoning.py",
    ),
    ("tests/unit/test_aaca_ledger_v0616_consumer.py",),
    (
        "tests/test_agi_n1_stages_and_m6.py",
        "tests/test_agi_n1_governance_compliance.py",
        "packages/agi-n1-stages/tests/test_runtime_sdk_boundary.py",
    ),
)
_PYTEST_VALUE_FLAGS = frozenset({"-k", "-m", "-o", "-c", "--rootdir", "--junitxml"})
_EXPECTED_UV_PYTEST_PREFIX = ("uv", "run", "--frozen", "--no-sync", "pytest")


def _extract_pytest_invocations(recipe_text: str) -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
    """Extrai `(prefixo_tokens, alvos_teste)` de cada invocação `pytest` em uma receita."""
    unwrapped = re.sub(r"\\\s*\n\s*", " ", recipe_text)
    invocations: list[tuple[tuple[str, ...], tuple[str, ...]]] = []
    for raw_line in unwrapped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError:
            tokens = line.split()
        if "pytest" not in tokens:
            continue
        pytest_idx = tokens.index("pytest")
        prefix = tuple(tokens[: pytest_idx + 1])
        targets: list[str] = []
        skip_next = False
        for token in tokens[pytest_idx + 1 :]:
            if skip_next:
                skip_next = False
                continue
            if token in _PYTEST_VALUE_FLAGS:
                skip_next = True
                continue
            if token.startswith("-"):
                continue
            targets.append(token)
        invocations.append((prefix, tuple(targets)))
    return invocations


def _validate_tcb_pytest_isolation(
    invocations: list[tuple[tuple[str, ...], tuple[str, ...]]],
) -> list[str]:
    """Valida que suítes verificadoras nunca compartilham processo `pytest` com produtoras."""
    violations: list[str] = []
    if not invocations:
        return ["Nenhuma invocação `pytest` encontrada na receita do alvo `test:`."]

    for idx, (prefix, targets) in enumerate(invocations, start=1):
        if prefix != _EXPECTED_UV_PYTEST_PREFIX:
            violations.append(
                f"Invocação pytest #{idx} deve usar `uv run --frozen --no-sync pytest`, "
                f"obtido: {' '.join(prefix)!r}"
            )
        target_set = set(targets)
        verifiers = sorted(target_set & TCB_VERIFIER_PYTEST_SUITES)
        producers = sorted(target_set & TCB_PRODUCER_PYTEST_SUITES)
        if verifiers and producers:
            violations.append(
                f"[TCB_ISOLATION_VIOLATION] Invocação pytest #{idx} mistura suítes verificadoras "
                f"{verifiers} com suítes produtoras {producers} no mesmo processo."
            )
        if verifiers and len(target_set) > 1:
            violations.append(
                f"[TCB_ISOLATION_VIOLATION] Suíte verificadora {verifiers} na invocação #{idx} "
                f"deve executar em processo pytest isolado (alvos atuais: {list(targets)})."
            )

    observed_groups = tuple(targets for _, targets in invocations)
    if observed_groups != TCB_ISOLATED_PYTEST_GROUPS:
        violations.append(
            "Grupos isolados de pytest no alvo `test:` divergem do contrato "
            f"`TCB_ISOLATED_PYTEST_GROUPS`:\n"
            f"  esperado: {TCB_ISOLATED_PYTEST_GROUPS}\n"
            f"  obtido:   {observed_groups}"
        )

    return violations


def test_makefile_test_target_isolates_tcb_pytest_processes() -> None:
    """Alvo `test:` do Makefile deve isolar processos `pytest` por fronteira TCB em paridade com `ci-python.yml`."""
    # 1. Teste negativo: comando único misturando verificador e produtor deve ser rejeitado fail-closed
    mixed_recipe = (
        "uv run --frozen --no-sync pytest "
        "tools/agievm_verifier/tests/ tests/unit/test_copilot_unit.py -v"
    )
    mixed_violations = _validate_tcb_pytest_isolation(_extract_pytest_invocations(mixed_recipe))
    assert any("TCB_ISOLATION_VIOLATION" in msg for msg in mixed_violations), (
        "Validador TCB deve rejeitar invocação `pytest` misturando `agievm_verifier` e "
        f"`test_copilot_unit.py`, obtido: {mixed_violations}"
    )

    # 2. Paridade contratual com `.github/workflows/ci-python.yml`
    ci_python_path = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
    assert ci_python_path.is_file(), ".github/workflows/ci-python.yml ausente no repositório"
    ci_python_text = ci_python_path.read_text(encoding="utf-8")
    matrix_tests = _parse_ci_python_matrix_tests(ci_python_text)
    expected_ci_groups = {
        tuple(matrix_tests["agievm-verifier"]),
        tuple(matrix_tests["agievm-client"]),
        ("tests/test_verify_receipt.py",),
        tuple(matrix_tests["agi-core-copilot"]),
        tuple(matrix_tests["agi-core-aaca-ledger"]),
        tuple(matrix_tests["agi-n1-stages"]),
    }
    assert "pytest tests/test_verify_receipt.py" in ci_python_text, (
        ".github/workflows/ci-python.yml deve executar `tests/test_verify_receipt.py` em job isolado"
    )
    assert set(TCB_ISOLATED_PYTEST_GROUPS) == expected_ci_groups, (
        "`TCB_ISOLATED_PYTEST_GROUPS` deve espelhar exatamente os grupos isolados de "
        f"`.github/workflows/ci-python.yml`:\n"
        f"  contrato: {set(TCB_ISOLATED_PYTEST_GROUPS)}\n"
        f"  ci-python: {expected_ci_groups}"
    )

    # 3. Contrato real no alvo `test:` do Makefile
    assert MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório"
    _, targets = _parse_makefile(MAKEFILE_PATH.read_text(encoding="utf-8"))
    assert "test" in targets, "Makefile deve definir o alvo `test:`"
    _, test_recipe = targets["test"]
    invocations = _extract_pytest_invocations(test_recipe)
    violations = _validate_tcb_pytest_isolation(invocations)
    assert not violations, "Violações de isolamento TCB no alvo `test:` do Makefile:\n- " + (
        "\n- ".join(violations)
    )

    # 4. Dry-run via `make -n test` confirma as 6 invocações isoladas
    make_bin = shutil.which("make")
    if make_bin is not None:
        dry_test = subprocess.run(
            [make_bin, "-n", "-f", str(MAKEFILE_PATH), "test"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert dry_test.returncode == 0, f"`make -n test` falhou: {dry_test.stderr}"
        dry_invocations = _extract_pytest_invocations(dry_test.stdout)
        dry_violations = _validate_tcb_pytest_isolation(dry_invocations)
        assert not dry_violations, (
            "`make -n test` violou isolamento TCB entre processos `pytest`:\n- "
            + "\n- ".join(dry_violations)
        )


USF_P7_PYTEST_SUITES: tuple[str, ...] = (
    "packages/agi-core/tests/test_usf_p7_studio.py",
    "packages/agi-core/tests/test_econ_isolation_fc07.py",
    "packages/agi-core/tests/test_p2_canonical_codes_and_adv_sa_manifest.py",
    "packages/agi-core/tests/test_p9_policy_wasm.py",
    "tests/test_usf_p7_integration_consumers.py",
    "tests/test_usf_p7_agi_studio.py",
)
USF_P7_ISOLATED_TCB_PYTEST_SUITES: tuple[str, ...] = (
    "packages/agi-core/tests/test_receipt_kernel_workload_id.py",
)
USF_P7_EXPECTED_PYTEST_GROUPS: tuple[tuple[str, ...], ...] = (
    USF_P7_PYTEST_SUITES,
    USF_P7_ISOLATED_TCB_PYTEST_SUITES,
)


def _extract_ci_python_job_block(ci_python_text: str, job_name: str) -> str | None:
    """Extrai o bloco YAML de um job específico sob `jobs:` em `ci-python.yml`."""
    in_jobs = False
    in_target_job = False
    job_indent: int | None = None
    lines: list[str] = []

    for raw_line in ci_python_text.splitlines():
        stripped = raw_line.strip()
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_jobs:
            if indent == 0 and stripped == "jobs:":
                in_jobs = True
            continue

        if not stripped or stripped.startswith("#"):
            if in_target_job:
                lines.append(raw_line)
            continue

        if indent == 0:
            break

        if not in_target_job:
            if indent == 2 and stripped == f"{job_name}:":
                in_target_job = True
                job_indent = indent
                lines.append(raw_line)
            continue

        if job_indent is not None and indent <= job_indent:
            break
        lines.append(raw_line)

    return "\n".join(lines) if lines else None


def test_usf_p7_suites_isolated_in_makefile_and_ci_python() -> None:
    """Garante que `make test-usf-p7` e o job `test-usf-p7` em `ci-python.yml` isolem as suítes USF P7 e `agievm-client`."""
    all_usf_p7_suites = USF_P7_PYTEST_SUITES + USF_P7_ISOLATED_TCB_PYTEST_SUITES

    # 1. Todas as suítes USF P7 e TCB isolada devem existir no repositório
    for suite_path in all_usf_p7_suites:
        assert (REPO_ROOT / suite_path).is_file(), (
            f"Suíte USF P7 obrigatória ausente no repositório: {suite_path}"
        )

    # 2. Alvo dedicado `test-usf-p7:` no Makefile sem duplicidade em `test:` (e dry-run via `make -n test-usf-p7`)
    assert MAKEFILE_PATH.is_file(), "Makefile ausente na raiz do repositório"
    phony, targets = _parse_makefile(MAKEFILE_PATH.read_text(encoding="utf-8"))
    assert "test-usf-p7" in phony, "Makefile deve declarar `test-usf-p7` em `.PHONY`"
    assert "test-usf-p7" in targets, "Makefile deve definir o alvo dedicado `test-usf-p7:`"

    assert "test" in targets, "Makefile deve definir o alvo `test:`"
    _, test_recipe = targets["test"]
    duplicated_in_test = sorted(
        {
            target
            for _, invocation_targets in _extract_pytest_invocations(test_recipe)
            for target in invocation_targets
        }
        & set(all_usf_p7_suites)
    )
    assert not duplicated_in_test, (
        "Alvo `test:` do Makefile não deve duplicar suítes USF P7 "
        f"({duplicated_in_test}); execute-as apenas no alvo dedicado `test-usf-p7:`."
    )

    _, usf_recipe = targets["test-usf-p7"]
    usf_invocations = _extract_pytest_invocations(usf_recipe)
    assert len(usf_invocations) == len(USF_P7_EXPECTED_PYTEST_GROUPS), (
        "Alvo `test-usf-p7:` do Makefile deve conter exatamente "
        f"{len(USF_P7_EXPECTED_PYTEST_GROUPS)} invocações `pytest` "
        "(mantendo `test_receipt_kernel_workload_id.py` isolado), "
        f"obtido: {usf_invocations}"
    )
    for idx, (usf_prefix, _) in enumerate(usf_invocations, start=1):
        assert usf_prefix[-len(_EXPECTED_UV_PYTEST_PREFIX) :] == _EXPECTED_UV_PYTEST_PREFIX, (
            f"Invocação #{idx} do alvo `test-usf-p7:` deve invocar `uv run --frozen --no-sync pytest`, "
            f"obtido: {' '.join(usf_prefix)!r}"
        )
    observed_usf_groups = tuple(targets for _, targets in usf_invocations)
    assert observed_usf_groups == USF_P7_EXPECTED_PYTEST_GROUPS, (
        "Alvo `test-usf-p7:` deve executar exatamente os grupos USF P7 e TCB isolado:\n"
        f"  esperado: {USF_P7_EXPECTED_PYTEST_GROUPS}\n"
        f"  obtido:   {observed_usf_groups}"
    )

    make_bin = shutil.which("make")
    if make_bin is not None:
        dry_usf = subprocess.run(
            [make_bin, "-n", "-f", str(MAKEFILE_PATH), "test-usf-p7"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert dry_usf.returncode == 0, f"`make -n test-usf-p7` falhou: {dry_usf.stderr}"
        dry_usf_invocations = _extract_pytest_invocations(dry_usf.stdout)
        dry_usf_groups = tuple(targets for _, targets in dry_usf_invocations)
        assert dry_usf_groups == USF_P7_EXPECTED_PYTEST_GROUPS, (
            "`make -n test-usf-p7` deve executar exatamente os grupos USF P7 e TCB isolado, "
            f"esperado: {USF_P7_EXPECTED_PYTEST_GROUPS}, obtido: {dry_usf_invocations}"
        )

    # 3. Job dedicado `test-usf-p7` em `.github/workflows/ci-python.yml` com dependências de `agievm-client` isoladas
    ci_python_path = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
    assert ci_python_path.is_file(), ".github/workflows/ci-python.yml ausente no repositório"
    ci_python_text = ci_python_path.read_text(encoding="utf-8")

    # Suítes USF P7 não devem ser acopladas na matriz `test` (mantendo `agievm-client`/`web3` fora de `agi-core`)
    matrix_tests = _parse_ci_python_matrix_tests(ci_python_text)
    for matrix_name, suites in matrix_tests.items():
        coupled = sorted(set(suites) & set(all_usf_p7_suites))
        assert not coupled, (
            f"Matriz `{matrix_name}` em `.github/workflows/ci-python.yml` não deve acoplar "
            f"suítes USF P7 ({coupled}); execute-as no job isolado `test-usf-p7`."
        )

    usf_job_block = _extract_ci_python_job_block(ci_python_text, "test-usf-p7")
    assert usf_job_block is not None, (
        "`.github/workflows/ci-python.yml` deve definir o job dedicado `test-usf-p7:` "
        "espelhando `make test-usf-p7`."
    )

    for required_pkg in (
        "packages/agievm-client",
        "packages/agi-core",
        "packages/agi-n1-stages",
        "tools/agievm_verifier",
    ):
        assert required_pkg in usf_job_block, (
            f"Job `test-usf-p7` em `.github/workflows/ci-python.yml` deve instalar `{required_pkg}` "
            "de forma isolada para executar as suítes USF P7."
        )

    assert "ARKHE_FAIL_ON_SKIP" in usf_job_block, (
        "Job `test-usf-p7` em `.github/workflows/ci-python.yml` deve ativar `ARKHE_FAIL_ON_SKIP`."
    )

    ci_usf_invocations = _extract_pytest_invocations(usf_job_block)
    ci_usf_groups = tuple(targets for _, targets in ci_usf_invocations if targets)
    assert ci_usf_groups == USF_P7_EXPECTED_PYTEST_GROUPS, (
        "Job `test-usf-p7` em `.github/workflows/ci-python.yml` deve executar exatamente "
        f"os grupos USF P7 e TCB isolado {USF_P7_EXPECTED_PYTEST_GROUPS}, obtido: {ci_usf_invocations}"
    )

    # 4. Contrato explícito de `web3` nas dependências `dev` de `pyproject.toml` para `cli_agievm` em `test_usf_p7_agi_studio.py`
    pyproject_data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    opt_dev = pyproject_data.get("project", {}).get("optional-dependencies", {}).get("dev", [])
    group_dev = pyproject_data.get("dependency-groups", {}).get("dev", [])
    assert any(isinstance(dep, str) and dep.startswith("web3") for dep in opt_dev), (
        "`[project.optional-dependencies].dev` em `pyproject.toml` deve declarar explicitamente `web3` "
        f"para os testes `cli_agievm` de `tests/test_usf_p7_agi_studio.py`, obtido: {opt_dev!r}"
    )
    assert any(isinstance(dep, str) and dep.startswith("web3") for dep in group_dev), (
        "`[dependency-groups].dev` em `pyproject.toml` deve declarar explicitamente `web3` "
        f"para os testes `cli_agievm` de `tests/test_usf_p7_agi_studio.py`, obtido: {group_dev!r}"
    )


class TestDevDoctor(unittest.TestCase):
    """Integração com `python3 -m unittest discover -s scripts/tests`."""

    def test_doctor_contract_schema_category_and_cli_flags(self) -> None:
        test_doctor_contract_schema_category_and_cli_flags()

    def test_doctor_fails_closed_on_missing_toolchain(self) -> None:
        test_doctor_fails_closed_on_missing_toolchain()

    def test_doctor_foundry_optional_by_default_and_required_with_flag(self) -> None:
        test_doctor_foundry_optional_by_default_and_required_with_flag()

    def test_doctor_fails_closed_on_linux_systemd_and_network_checks(self) -> None:
        test_doctor_fails_closed_on_linux_systemd_and_network_checks()

    def test_readme_paths_exist_in_repo(self) -> None:
        test_readme_paths_exist_in_repo()

    def test_docs_relative_links_and_no_removed_crate_paths(self) -> None:
        test_docs_relative_links_and_no_removed_crate_paths()

    def test_adr_readme_and_ci_python_conformance(self) -> None:
        test_adr_readme_and_ci_python_conformance()

    def test_makefile_exposes_7_stage_fail_closed_pipeline(self) -> None:
        test_makefile_exposes_7_stage_fail_closed_pipeline()

    def test_makefile_7_stage_targets(self) -> None:
        test_makefile_7_stage_targets()

    def test_ci_and_makefile_include_harness_and_mlops_consumer_suites(self) -> None:
        test_ci_and_makefile_include_harness_and_mlops_consumer_suites()

    def test_verify_target_runs_verify_maturity_without_error(self) -> None:
        test_verify_target_runs_verify_maturity_without_error()

    def test_makefile_lint_uses_uv_frozen_ruff_and_passes_format_check(self) -> None:
        test_makefile_lint_uses_uv_frozen_ruff_and_passes_format_check()

    def test_bootstrap_and_devcontainer_sync_all_workspace_packages_and_dev_tools(self) -> None:
        test_bootstrap_and_devcontainer_sync_all_workspace_packages_and_dev_tools()

    def test_makefile_test_target_isolates_tcb_pytest_processes(self) -> None:
        test_makefile_test_target_isolates_tcb_pytest_processes()

    def test_usf_p7_suites_isolated_in_makefile_and_ci_python(self) -> None:
        test_usf_p7_suites_isolated_in_makefile_and_ci_python()


EXPECTED_VERIFY_MATURITY_CMD = "python3 scripts/verify_maturity.py --workspace-dir ."


def test_verify_target_passes_root_workspace_dir() -> None:
    """Alvo `verify` no Makefile deve passar `--workspace-dir .` e executar o comando resolvido."""
    make_bin = shutil.which("make")
    assert make_bin is not None, "Binário `make` ausente no ambiente"

    dry_verify = subprocess.run(
        [make_bin, "-n", "-f", str(MAKEFILE_PATH), "verify"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert dry_verify.returncode == 0, f"`make -n verify` falhou: {dry_verify.stderr}"

    verify_lines = [
        line.strip()
        for line in dry_verify.stdout.splitlines()
        if "scripts/verify_maturity.py" in line
    ]
    assert EXPECTED_VERIFY_MATURITY_CMD in verify_lines, (
        f"`make -n verify` deve conter `{EXPECTED_VERIFY_MATURITY_CMD}` "
        f"(alinhado a `.github/workflows/ci.yml`), obtido: {verify_lines}"
    )

    resolved_argv = shlex.split(EXPECTED_VERIFY_MATURITY_CMD)
    if resolved_argv[0] == "python3":
        resolved_argv[0] = sys.executable

    with tempfile.TemporaryDirectory() as fake_bin_dir:
        fake_cargo = Path(fake_bin_dir) / "cargo"
        fake_cargo.write_text(
            "#!/bin/sh\n"
            'if [ ! -f "Cargo.toml" ]; then\n'
            '  echo "Cargo.toml ausente em $(pwd)" >&2\n'
            "  exit 101\n"
            "fi\n"
            'for arg in "$@"; do\n'
            '  if [ "$arg" = "--list" ]; then\n'
            '    echo "smoke_test: test"\n'
            "    exit 0\n"
            "  fi\n"
            "done\n"
            "exit 0\n",
            encoding="utf-8",
        )
        fake_cargo.chmod(fake_cargo.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        env = dict(os.environ)
        env["PATH"] = f"{fake_bin_dir}{os.pathsep}{env.get('PATH', '')}"
        executed = subprocess.run(
            resolved_argv,
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    assert executed.returncode == 0, (
        f"Comando resolvido `{EXPECTED_VERIFY_MATURITY_CMD}` falhou "
        f"(exit {executed.returncode}):\nstdout:\n{executed.stdout}\nstderr:\n{executed.stderr}"
    )
    assert "Maturity verification PASSED." in executed.stdout


class DevDoctorTests(unittest.TestCase):
    """Contrato fail-closed do alvo `verify` no Makefile raiz."""

    def test_verify_target_passes_root_workspace_dir(self) -> None:
        test_verify_target_passes_root_workspace_dir()


if __name__ == "__main__":
    unittest.main()
