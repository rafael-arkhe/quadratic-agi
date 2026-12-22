#!/usr/bin/env python3
"""Testes consumidores fail-closed para `scripts/dev_doctor.py` e caminhos do `README.md`."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import dev_doctor  # noqa: E402

REQUIRED_CHECK_FIELDS = {"tool", "required", "found", "ok", "hint"}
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


def _make_fake_probe(responses: dict[str, tuple[int, str]]):
    def _probe(cmd: list[str]) -> tuple[int, str]:
        return responses.get(cmd[0], (127, ""))

    return _probe


def _healthy_responses() -> dict[str, tuple[int, str]]:
    return {
        "python3": (0, "Python 3.12.16"),
        "rustc": (0, "rustc 1.100.1 (20ddd0171 2026-11-25)"),
        "cargo": (0, "cargo 1.100.1 (3acc79c0c 2026-11-05)"),
        "uv": (0, "uv 0.13.10 (x86_64-unknown-linux-gnu)"),
        "docker": (0, "Docker version 29.10.1, build c48360f"),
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
    )
    assert report_default.ok is True
    by_tool = {c.tool: c for c in report_default.checks}
    assert by_tool["forge"].required is False
    assert by_tool["forge"].ok is False

    report_strict = dev_doctor.run_doctor(
        REPO_ROOT,
        require_foundry=True,
        probe=_make_fake_probe(responses),
    )
    assert report_strict.ok is False
    by_tool_strict = {c.tool: c for c in report_strict.checks}
    assert by_tool_strict["forge"].required is True
    assert by_tool_strict["forge"].ok is False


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


RETIRED_ADR_PREFIXES = ("GLOBAL-", "VERIF-", "P2P-")
CANONICAL_ADR_ID_RE = re.compile(r"\bADR-\d{3}\b")
CI_SCRIPTS_TESTS_CMD = "python3 -m unittest discover -s scripts/tests"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
SEVEN_STAGE_LOCAL_TARGETS = ("validate", "compile", "test", "package", "verify", "install")
SEVEN_STAGE_MAKEFILE_TARGETS = (*SEVEN_STAGE_LOCAL_TARGETS, "deploy", "pipeline-local")


def test_adr_readme_and_ci_python_conformance() -> None:
    """`docs/adr/README.md` usa numeração global `ADR-XXX` e `ci-python.yml` executa `scripts/tests`."""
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


class TestDevDoctor(unittest.TestCase):
    """Integração com `python3 -m unittest discover -s scripts/tests`."""

    def test_doctor_fails_closed_on_missing_toolchain(self) -> None:
        test_doctor_fails_closed_on_missing_toolchain()

    def test_doctor_foundry_optional_by_default_and_required_with_flag(self) -> None:
        test_doctor_foundry_optional_by_default_and_required_with_flag()

    def test_readme_paths_exist_in_repo(self) -> None:
        test_readme_paths_exist_in_repo()

    def test_adr_readme_and_ci_python_conformance(self) -> None:
        test_adr_readme_and_ci_python_conformance()

    def test_makefile_exposes_7_stage_fail_closed_pipeline(self) -> None:
        test_makefile_exposes_7_stage_fail_closed_pipeline()

    def test_makefile_7_stage_targets(self) -> None:
        test_makefile_7_stage_targets()

    def test_ci_and_makefile_include_harness_and_mlops_consumer_suites(self) -> None:
        test_ci_and_makefile_include_harness_and_mlops_consumer_suites()


if __name__ == "__main__":
    unittest.main()
