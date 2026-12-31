"""Testes consumidores do guarda anti-skip fail-closed de pytest e CI.

Garante que:
1. O hook `pytest_sessionfinish` em `tests/conftest.py` converte `skipped > 0`
   em código de saída `1` quando `--fail-on-skip` ou `ARKHE_FAIL_ON_SKIP=1`
   estão ativos.
2. O contrato está declarado em `pyproject.toml` e ativado em
   `.github/workflows/ci-python.yml`.
3. `tests/test_copilot_path.py` utiliza o marker explícito
   `@pytest.mark.requires_arkhe_runtime` sem `@pytest.mark.skipif` silencioso.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = REPO_ROOT / "tests"
AGI_CORE_TESTS_DIR = REPO_ROOT / "packages" / "agi-core" / "tests"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
CI_PYTHON_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
COPILOT_PATH_TEST_FILE = TESTS_DIR / "test_copilot_path.py"

EXPECTED_ARKHE_RUNTIME_TESTS = frozenset(
    {
        "test_m3_approved_proposal_reaches_human_decision_and_passes_external_verifier",
        "test_m3_rejected_proposals_blocked_before_human_decision_and_receipts_verified",
        "test_m3_lgpd_blocks_cleartext_pii",
        "test_verifier_detects_tampered_receipt_hash_and_fields",
        "test_m5_latency_rejection_and_acceptance_thresholds",
        "test_live_anvil_end_to_end_with_external_verifier",
    }
)


def _run_isolated_pytest(
    test_source: str,
    *,
    extra_args: list[str] | None = None,
    env_overrides: dict[str, str | None] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Executa pytest em um arquivo temporário sob `tests/` para acionar `tests/conftest.py`."""
    env = os.environ.copy()
    env.pop("ARKHE_FAIL_ON_SKIP", None)
    if env_overrides:
        for key, value in env_overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value

    with (
        tempfile.TemporaryDirectory(dir=TESTS_DIR, prefix="_tmp_skip_guard_") as tmp_test_dir,
        tempfile.TemporaryDirectory(prefix="pytest_cache_skip_guard_") as tmp_cache_dir,
    ):
        test_file = Path(tmp_test_dir) / "test_skip_guard_probe.py"
        test_file.write_text(test_source, encoding="utf-8")
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            "-o",
            f"cache_dir={tmp_cache_dir}",
            str(test_file),
            *(extra_args or []),
        ]
        return subprocess.run(
            cmd,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )


def test_ci_pytest_gate_fails_closed_when_any_test_is_skipped() -> None:
    """Falha imediatamente se o guarda anti-skip (`--fail-on-skip` / `ARKHE_FAIL_ON_SKIP=1`) for removido."""
    marked_skip_suite = (
        "import pytest\n\n"
        "@pytest.mark.skip(reason='skip silencioso simulado')\n"
        "def test_marked_skip() -> None:\n"
        "    assert True\n"
    )
    runtime_skip_suite = (
        "import pytest\n\n"
        "def test_runtime_skip() -> None:\n"
        "    pytest.skip('skip dinâmico simulado')\n"
    )
    passing_suite = "def test_passes_without_skip() -> None:\n    assert 1 + 1 == 2\n"

    # 1. ARKHE_FAIL_ON_SKIP=1 deve converter skip por decorator em código de saída 1.
    proc_env_marked = _run_isolated_pytest(
        marked_skip_suite,
        env_overrides={"ARKHE_FAIL_ON_SKIP": "1"},
    )
    assert proc_env_marked.returncode == 1, (
        "ARKHE_FAIL_ON_SKIP=1 deve retornar código 1 quando há teste pulado por decorator.\n"
        f"STDOUT:\n{proc_env_marked.stdout}\nSTDERR:\n{proc_env_marked.stderr}"
    )
    assert "FAIL_CLOSED" in (proc_env_marked.stdout + proc_env_marked.stderr)

    # 2. ARKHE_FAIL_ON_SKIP=1 deve converter pytest.skip(...) dinâmico em código de saída 1.
    proc_env_runtime = _run_isolated_pytest(
        runtime_skip_suite,
        env_overrides={"ARKHE_FAIL_ON_SKIP": "1"},
    )
    assert proc_env_runtime.returncode == 1, (
        "ARKHE_FAIL_ON_SKIP=1 deve retornar código 1 quando há pytest.skip() em runtime.\n"
        f"STDOUT:\n{proc_env_runtime.stdout}\nSTDERR:\n{proc_env_runtime.stderr}"
    )
    assert "FAIL_CLOSED" in (proc_env_runtime.stdout + proc_env_runtime.stderr)

    # 3. Flag CLI --fail-on-skip deve funcionar mesmo sem ARKHE_FAIL_ON_SKIP no ambiente.
    proc_cli = _run_isolated_pytest(
        marked_skip_suite,
        extra_args=["--fail-on-skip"],
        env_overrides={"ARKHE_FAIL_ON_SKIP": None},
    )
    assert proc_cli.returncode == 1, (
        "--fail-on-skip deve retornar código 1 quando há teste pulado.\n"
        f"STDOUT:\n{proc_cli.stdout}\nSTDERR:\n{proc_cli.stderr}"
    )
    assert "FAIL_CLOSED" in (proc_cli.stdout + proc_cli.stderr)

    # 4. Com 0 skips e guarda ativo, a suíte deve concluir com código 0.
    proc_clean = _run_isolated_pytest(
        passing_suite,
        env_overrides={"ARKHE_FAIL_ON_SKIP": "1"},
    )
    assert proc_clean.returncode == 0, (
        "Suíte sem skips deve concluir com código 0 sob ARKHE_FAIL_ON_SKIP=1.\n"
        f"STDOUT:\n{proc_clean.stdout}\nSTDERR:\n{proc_clean.stderr}"
    )

    # 5. Sem --fail-on-skip e com ARKHE_FAIL_ON_SKIP=0, o comportamento padrão é preservado.
    proc_default = _run_isolated_pytest(
        marked_skip_suite,
        env_overrides={"ARKHE_FAIL_ON_SKIP": "0"},
    )
    assert proc_default.returncode == 0, (
        "Execução sem guarda ativo deve preservar código 0 padrão do pytest.\n"
        f"STDOUT:\n{proc_default.stdout}\nSTDERR:\n{proc_default.stderr}"
    )


def test_pyproject_and_ci_workflow_enforce_anti_skip_contract() -> None:
    """Valida a declaração do contrato em `pyproject.toml` e sua ativação em `ci-python.yml`."""
    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    markers = pyproject["tool"]["pytest"]["ini_options"]["markers"]
    assert any(marker.startswith("requires_arkhe_runtime:") for marker in markers), (
        "Marker 'requires_arkhe_runtime' deve estar declarado em pyproject.toml."
    )

    guard_cfg = pyproject["tool"]["arkhe"]["pytest_guard"]
    assert guard_cfg["cli_flag"] == "--fail-on-skip"
    assert guard_cfg["env_var"] == "ARKHE_FAIL_ON_SKIP"
    assert guard_cfg["env_enabled_value"] == "1"

    workflow_text = CI_PYTHON_WORKFLOW_PATH.read_text(encoding="utf-8")
    assert "tests/test_no_silent_skips_guard.py" in workflow_text, (
        "ci-python.yml deve executar tests/test_no_silent_skips_guard.py."
    )
    assert 'ARKHE_FAIL_ON_SKIP: "1"' in workflow_text, (
        'ci-python.yml deve ativar ARKHE_FAIL_ON_SKIP: "1" nos gates obrigatórios.'
    )
    assert "not anvil_integration and not requires_arkhe_runtime" in workflow_text, (
        "Job agi-n1-copilot-verifier deve selecionar explicitamente "
        "'not anvil_integration and not requires_arkhe_runtime'."
    )


def test_copilot_path_uses_explicit_requires_arkhe_runtime_marker_without_silent_skipif() -> None:
    """Garante ausência de `@pytest.mark.skipif` silencioso em `tests/test_copilot_path.py`."""
    source = COPILOT_PATH_TEST_FILE.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(COPILOT_PATH_TEST_FILE))

    skipif_tests: list[str] = []
    marked_runtime_tests: set[str] = set()

    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not node.name.startswith("test_"):
            continue
        for dec in node.decorator_list:
            if (
                isinstance(dec, ast.Call)
                and isinstance(dec.func, ast.Attribute)
                and dec.func.attr == "skipif"
            ):
                skipif_tests.append(node.name)
            if isinstance(dec, ast.Attribute) and dec.attr == "requires_arkhe_runtime":
                marked_runtime_tests.add(node.name)

    assert not skipif_tests, (
        f"tests/test_copilot_path.py não deve usar @pytest.mark.skipif silencioso: {skipif_tests}"
    )
    assert marked_runtime_tests == EXPECTED_ARKHE_RUNTIME_TESTS, (
        "Todos os testes dependentes de arkhe_runtime devem usar @pytest.mark.requires_arkhe_runtime. "
        f"Esperado={sorted(EXPECTED_ARKHE_RUNTIME_TESTS)}, obtido={sorted(marked_runtime_tests)}"
    )


def test_agi_core_security_suites_executed_in_ci() -> None:
    """Garante execução explícita e sem duplicação de `packages/agi-core/tests/test_*.py` em `ci-python.yml` e `Makefile`."""
    discovered_top_level = sorted(AGI_CORE_TESTS_DIR.glob("test_*.py"))
    discovered_recursive = sorted(AGI_CORE_TESTS_DIR.rglob("test_*.py"))
    assert discovered_top_level, "Nenhuma suíte encontrada em packages/agi-core/tests/test_*.py."
    assert discovered_top_level == discovered_recursive, (
        "Existem suítes aninhadas em packages/agi-core/tests/ fora do glob "
        "packages/agi-core/tests/test_*.py: "
        f"{[str(p.relative_to(REPO_ROOT)) for p in set(discovered_recursive) - set(discovered_top_level)]}"
    )

    discovered_rel_paths = {p.relative_to(REPO_ROOT).as_posix() for p in discovered_top_level}
    c3_suite = "packages/agi-core/tests/test_langgraph_runner_c3_tool_history_poisoning.py"
    p9_suite = "packages/agi-core/tests/test_p9_policy_wasm.py"
    receipt_tcb_suite = "packages/agi-core/tests/test_receipt_kernel_workload_id.py"
    usf_studio_suite = "packages/agi-core/tests/test_usf_p7_studio.py"
    expected_security_suites = {c3_suite, p9_suite, receipt_tcb_suite, usf_studio_suite}
    missing_suites = sorted(expected_security_suites - discovered_rel_paths)
    assert not missing_suites, (
        f"Suítes obrigatórias ausentes em packages/agi-core/tests/: {missing_suites}"
    )

    # 1. Contrato consolidado no workflow `.github/workflows/ci-python.yml` (sem job duplicado `test-agi-core-security`)
    workflow = yaml.safe_load(CI_PYTHON_WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict) and isinstance(workflow.get("jobs"), dict), (
        "Estrutura YAML inválida em .github/workflows/ci-python.yml."
    )
    jobs = workflow["jobs"]
    assert "test-agi-core-security" not in jobs, (
        ".github/workflows/ci-python.yml não deve duplicar execução no job `test-agi-core-security`; "
        "as suítes `packages/agi-core/tests/` devem permanecer consolidadas na lista explícita "
        "dos jobs `test` (`agi-core-copilot`) e `test-usf-p7`."
    )
    assert "test" in jobs and "test-usf-p7" in jobs, (
        ".github/workflows/ci-python.yml deve definir os jobs `test` e `test-usf-p7`."
    )

    test_job = jobs["test"]
    matrix_entries = (
        test_job.get("strategy", {}).get("matrix", {}).get("include", [])
        if isinstance(test_job, dict)
        else []
    )
    copilot_entries = [
        entry
        for entry in matrix_entries
        if isinstance(entry, dict) and entry.get("name") == "agi-core-copilot"
    ]
    assert len(copilot_entries) == 1, (
        "Matriz `test` em `.github/workflows/ci-python.yml` deve conter exatamente 1 entrada `agi-core-copilot`."
    )
    copilot_tests = str(copilot_entries[0].get("tests", "")).split()
    assert c3_suite in copilot_tests, (
        f"Entrada `agi-core-copilot` em `.github/workflows/ci-python.yml` deve executar `{c3_suite}`."
    )

    usf_job = jobs["test-usf-p7"]
    assert isinstance(usf_job, dict), "Job `test-usf-p7` deve ser um mapeamento YAML."
    usf_permissions = usf_job.get("permissions", workflow.get("permissions"))
    assert usf_permissions == {"contents": "read"}, (
        f"Job `test-usf-p7` deve manter permissões mínimas contents: read, obtido: {usf_permissions!r}"
    )

    usf_steps = usf_job.get("steps", [])
    assert isinstance(usf_steps, list) and usf_steps, (
        "Job `test-usf-p7` deve conter steps de instalação e execução."
    )
    usf_job_env = usf_job.get("env") if isinstance(usf_job.get("env"), dict) else {}
    test_path_pattern = re.compile(r"(?:[A-Za-z0-9_./-]+/)?test_[A-Za-z0-9_]+\.py")

    ci_wired_suites: set[str] = {
        p for p in copilot_tests if p.startswith("packages/agi-core/tests/")
    }
    has_isolated_tcb_ci_step = False
    for step in usf_steps:
        if not isinstance(step, dict):
            continue
        run_cmd = step.get("run")
        if not isinstance(run_cmd, str) or "pytest" not in run_cmd:
            continue
        referenced_tests = test_path_pattern.findall(run_cmd)
        if not referenced_tests:
            continue
        step_env = step.get("env") if isinstance(step.get("env"), dict) else {}
        effective_skip_guard = step_env.get(
            "ARKHE_FAIL_ON_SKIP", usf_job_env.get("ARKHE_FAIL_ON_SKIP")
        )
        assert str(effective_skip_guard) == "1" or "ARKHE_FAIL_ON_SKIP=1" in run_cmd, (
            "Todo step `pytest` em `test-usf-p7` deve ativar `ARKHE_FAIL_ON_SKIP=1` (fail-closed)."
        )
        ci_wired_suites.update(
            p for p in referenced_tests if p.startswith("packages/agi-core/tests/")
        )
        if referenced_tests == [receipt_tcb_suite]:
            has_isolated_tcb_ci_step = True

    assert has_isolated_tcb_ci_step, (
        f"Job `test-usf-p7` em `.github/workflows/ci-python.yml` deve executar `{receipt_tcb_suite}` "
        "em step `pytest` isolado para preservar a fronteira de TCB."
    )
    unwired_in_ci = sorted(discovered_rel_paths - ci_wired_suites)
    assert not unwired_in_ci, (
        "Todas as suítes `packages/agi-core/tests/test_*.py` devem estar na lista explícita "
        f"de `.github/workflows/ci-python.yml`; ausentes: {unwired_in_ci}"
    )

    # 2. Paridade consolidada no `Makefile` (sem alvo duplicado `test-agi-core-security`)
    makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")
    phony_lines = [line for line in makefile_text.splitlines() if line.startswith(".PHONY:")]
    assert not any("test-agi-core-security" in line.split() for line in phony_lines), (
        "Makefile não deve declarar o alvo duplicado `test-agi-core-security` em `.PHONY`."
    )
    assert re.search(r"^test-agi-core-security:", makefile_text, flags=re.MULTILINE) is None, (
        "Makefile não deve definir o alvo duplicado `test-agi-core-security:`."
    )

    test_target_match = re.search(
        r"^test:[^\n]*\n((?:\t.*\n?)+)",
        makefile_text,
        flags=re.MULTILINE,
    )
    usf_target_match = re.search(
        r"^test-usf-p7:[^\n]*\n((?:\t.*\n?)+)",
        makefile_text,
        flags=re.MULTILINE,
    )
    assert test_target_match is not None, "Makefile deve definir o alvo `test:`."
    assert usf_target_match is not None, "Makefile deve definir o alvo `test-usf-p7:`."

    test_recipe = re.sub(r"\\\s*\n\s*", " ", test_target_match.group(1))
    usf_recipe = re.sub(r"\\\s*\n\s*", " ", usf_target_match.group(1))
    assert c3_suite in test_recipe, (
        f"Alvo `test:` do Makefile deve executar `{c3_suite}` em paridade com `agi-core-copilot`."
    )
    assert p9_suite not in test_recipe and receipt_tcb_suite not in test_recipe, (
        "Alvo `test:` do Makefile não deve duplicar suítes já isoladas no alvo `test-usf-p7:`."
    )

    makefile_wired_suites: set[str] = {
        p
        for p in test_path_pattern.findall(test_recipe + "\n" + usf_recipe)
        if p.startswith("packages/agi-core/tests/")
    }
    unwired_in_makefile = sorted(discovered_rel_paths - makefile_wired_suites)
    assert not unwired_in_makefile, (
        "Todas as suítes `packages/agi-core/tests/test_*.py` devem estar na lista explícita "
        f"do `Makefile`; ausentes: {unwired_in_makefile}"
    )

    has_isolated_tcb_makefile_line = False
    for raw_line in usf_recipe.splitlines():
        if "pytest" not in raw_line:
            continue
        assert "uv run --frozen --no-sync pytest" in raw_line, (
            "Alvo `test-usf-p7:` do Makefile deve invocar `uv run --frozen --no-sync pytest`."
        )
        if test_path_pattern.findall(raw_line) == [receipt_tcb_suite]:
            has_isolated_tcb_makefile_line = True

    assert has_isolated_tcb_makefile_line, (
        f"Alvo `test-usf-p7:` do Makefile deve executar `{receipt_tcb_suite}` em invocação `pytest` isolada."
    )
