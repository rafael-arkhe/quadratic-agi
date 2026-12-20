"""Testes de isolamento da wheel `agi-core` fora do checkout do monorepo.

Garante que a wheel instalada de `agi-core` consiga importar `agi_core.copilot.propose`
sem depender de pacotes irmãos (`agi-n1-stages`), suporte injeção de `RuntimeHandoffPort`
e falhe fechado com `RuntimeClientError` / `REJECTED_INDETERMINATE` quando nenhum
transporte é injetado e `agi-n1-stages` não está disponível.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
AGI_CORE_DIR = REPO_ROOT / "packages" / "agi-core"


def _build_agi_core_wheel(tmp_path: Path) -> Path:
    """Constrói a wheel de `packages/agi-core` em diretório temporário sem sujar o repositório."""
    pkg_copy = tmp_path / "agi-core-src"
    shutil.copytree(
        AGI_CORE_DIR,
        pkg_copy,
        ignore=shutil.ignore_patterns("build", "*.egg-info", "__pycache__", ".pytest_cache"),
    )
    wheel_dir = tmp_path / "dist"
    wheel_dir.mkdir(parents=True, exist_ok=True)

    uv_bin = shutil.which("uv")
    if uv_bin is not None:
        proc = subprocess.run(
            [uv_bin, "build", "--wheel", "--out-dir", str(wheel_dir), str(pkg_copy)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            wheels = sorted(wheel_dir.glob("agi_core-*.whl"))
            if len(wheels) == 1:
                return wheels[0]

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "--wheel-dir",
            str(wheel_dir),
            str(pkg_copy),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Falha ao construir wheel de agi-core:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    wheels = sorted(wheel_dir.glob("agi_core-*.whl"))
    assert len(wheels) == 1, f"Esperado exatamente 1 wheel, obtido: {wheels}"
    return wheels[0]


def test_installed_agi_core_wheel_imports_propose_without_monorepo_siblings(
    tmp_path: Path,
) -> None:
    """Valida que a wheel instalada de `agi-core` importa `propose` sem `agi-n1-stages`."""
    wheel_path = _build_agi_core_wheel(tmp_path)
    site_packages = tmp_path / "isolated_site_packages"
    site_packages.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(wheel_path, "r") as zf:
        zf.extractall(site_packages)

    isolated_cwd = tmp_path / "isolated_workdir"
    isolated_cwd.mkdir(parents=True, exist_ok=True)

    probe_script = """
import sys

import agi_core.copilot as copilot
import agi_core.copilot.propose as propose
from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.schemas import REASON_REJECTED_INDETERMINATE

assert "agi_n1_stages" not in sys.modules
assert hasattr(propose, "RuntimeHandoffPort")
assert hasattr(propose, "RuntimeClientError")
assert copilot.RuntimeHandoffPort is propose.RuntimeHandoffPort
assert copilot.RuntimeClientError is propose.RuntimeClientError


class _StubPort:
    def __init__(self) -> None:
        self.calls = []

    def submit_copilot_rpc(
        self,
        method,
        params,
        *,
        actor=None,
        path="",
        timeout_secs=None,
    ):
        self.calls.append((method, params, actor, path, timeout_secs))
        return "0x7a69"


stub = _StubPort()
assert isinstance(stub, propose.RuntimeHandoffPort)

# 1. `_json_rpc` com transporte injetado funciona sem `agi_n1_stages`.
assert propose._json_rpc("http://127.0.0.1:8545", "eth_chainId", [], runtime_client=stub) == "0x7a69"
assert len(stub.calls) == 1

# 2. `_json_rpc` sem transporte injetado e sem `agi_n1_stages` falha fechado com RuntimeClientError.
try:
    propose._json_rpc("http://127.0.0.1:8545", "eth_chainId", [])
    raise AssertionError("Esperava RuntimeClientError sem transporte injetado")
except propose.RuntimeClientError as exc:
    assert "FAIL_CLOSED" in str(exc)

# 3. `ActionGateCopilotClient` sem transporte injetado falha fechado para REJECTED_INDETERMINATE.
pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
signer_addr = propose.private_key_to_address(pk)
backend = MockCopilotBackend(signer_address=signer_addr, seed=7)
client = propose.ActionGateCopilotClient(
    rpc_url="http://127.0.0.1:1",
    gate_address="0x5fbdb2315678afecb367f032d93f642f64180aa3",
    private_key=pk,
    timeout_secs=0.2,
)
outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
assert outcome.receipt.approved is False
assert outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
assert outcome.forwarded_to_attendant is False
assert outcome.human_decision is None
assert "agi_n1_stages" not in sys.modules
"""

    env = {
        "PATH": os.environ.get("PATH", ""),
        "PYTHONPATH": str(site_packages),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    proc = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            f"import sys; sys.path.insert(0, {str(site_packages)!r});\n{probe_script}",
        ],
        cwd=isolated_cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Falha ao importar/executar wheel isolada de agi-core:\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
