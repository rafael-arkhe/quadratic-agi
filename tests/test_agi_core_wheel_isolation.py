"""Teste de isolamento da wheel `agi-core` fora do monorepo (sem `agi_n1_stages`).

Garante que a wheel instalada com `--no-deps` em um `venv` limpo e executada com `cwd`
fora do checkout do monorepo consegue importar `agi_core.copilot.propose` e instanciar
`ActionGateCopilotClient` usando exclusivamente `agi_core.runtime_client` (100% stdlib).
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import venv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
AGI_CORE_PACKAGE_DIR = REPO_ROOT / "packages" / "agi-core"


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _build_agi_core_wheel(tmp_path: Path) -> Path:
    wheel_dir = tmp_path / "wheelhouse"
    wheel_dir.mkdir(parents=True, exist_ok=True)

    has_pip = importlib.util.find_spec("pip") is not None
    if has_pip:
        builder_python = Path(sys.executable)
        use_no_build_isolation = (
            importlib.util.find_spec("setuptools") is not None
            and importlib.util.find_spec("wheel") is not None
        )
    else:
        build_venv = tmp_path / "build-venv"
        venv.EnvBuilder(with_pip=True).create(build_venv)
        builder_python = _venv_python(build_venv)
        use_no_build_isolation = False

    cmd = [
        str(builder_python),
        "-m",
        "pip",
        "wheel",
        "--no-deps",
        "--wheel-dir",
        str(wheel_dir),
    ]
    if use_no_build_isolation:
        cmd.append("--no-build-isolation")
    cmd.append(str(AGI_CORE_PACKAGE_DIR))

    built = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert built.returncode == 0, (
        f"Falha ao construir wheel de agi-core:\nSTDOUT:\n{built.stdout}\nSTDERR:\n{built.stderr}"
    )

    wheels = sorted(wheel_dir.glob("agi_core-*.whl"))
    assert len(wheels) == 1, f"Esperado exatamente 1 wheel de agi-core, obtido: {wheels}"
    return wheels[0]


def test_installed_agi_core_wheel_imports_propose_without_monorepo_siblings(
    tmp_path: Path,
) -> None:
    """Valida que a wheel instalada de `agi-core` importa `propose` e `ActionGateCopilotClient` sem `agi_n1_stages`."""
    wheel_path = _build_agi_core_wheel(tmp_path)

    isolated_venv = tmp_path / "isolated-venv"
    venv.EnvBuilder(with_pip=True).create(isolated_venv)
    isolated_python = _venv_python(isolated_venv)

    install_cmd = [
        str(isolated_python),
        "-m",
        "pip",
        "install",
        "--no-cache-dir",
        "--no-deps",
        "--no-index",
        "--find-links",
        str(wheel_path.parent),
        str(wheel_path),
    ]
    installed = subprocess.run(install_cmd, capture_output=True, text=True, check=False)
    assert installed.returncode == 0, (
        f"Falha ao instalar wheel de agi-core no venv isolado:\n"
        f"STDOUT:\n{installed.stdout}\nSTDERR:\n{installed.stderr}"
    )

    outside_cwd = tmp_path / "outside-monorepo"
    outside_cwd.mkdir(parents=True, exist_ok=True)

    probe_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    probe_script = f"""
import importlib.util
from pathlib import Path

assert importlib.util.find_spec("agi_n1_stages") is None, (
    "agi_n1_stages não deveria estar disponível no venv isolado de agi-core"
)

import agi_core.copilot.propose as propose
from agi_core.copilot.propose import ActionGateCopilotClient
from agi_core.runtime_client import (
    HttpRuntimeClient,
    RuntimeClientError,
    RuntimeHandoffPort,
)

propose_path = Path(propose.__file__).resolve()
venv_root = Path({str(isolated_venv.resolve())!r}).resolve()
assert venv_root in propose_path.parents, (
    f"Esperava agi_core.copilot.propose carregado do venv isolado, obtido {{propose_path}}"
)

assert propose.HttpRuntimeClient is HttpRuntimeClient
assert propose.RuntimeClientError is RuntimeClientError
assert propose.RuntimeHandoffPort is RuntimeHandoffPort

client = ActionGateCopilotClient(
    rpc_url="http://127.0.0.1:8545",
    gate_address="0x" + "11" * 20,
    private_key="0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
)
assert isinstance(client._runtime_client, HttpRuntimeClient)
assert isinstance(client._runtime_client, RuntimeHandoffPort)
"""

    completed = subprocess.run(
        [str(isolated_python), "-c", probe_script],
        cwd=outside_cwd,
        env=probe_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, (
        f"Importação isolada da wheel agi-core falhou:\n"
        f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )
