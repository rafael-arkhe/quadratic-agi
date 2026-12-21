#!/usr/bin/env python3
"""Testes consumidores fail-closed para `scripts/dev_doctor.py` e caminhos do `README.md`."""

from __future__ import annotations

import json
import re
import shlex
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


if __name__ == "__main__":
    unittest.main()
