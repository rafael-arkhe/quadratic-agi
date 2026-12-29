"""Teste de isolamento das wheels `agi-n1-stages` + `agi-core` fora do monorepo.

Garante que o par de wheels instalado com `--no-deps --require-hashes --no-index`
em ambiente isolado e executado com `cwd` fora do checkout do monorepo consegue
importar `agi_core.copilot.propose`, instanciar `ActionGateCopilotClient` usando
`agi_core.runtime_client` (100% stdlib), aceitar injeção de `CopilotRpcPort` e
falhar fechado para `REJECTED_INDETERMINATE` quando o endpoint RPC está indisponível.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import venv
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
AGI_CORE_PACKAGE_DIR = REPO_ROOT / "packages" / "agi-core"
AGI_N1_STAGES_PACKAGE_DIR = REPO_ROOT / "packages" / "agi-n1-stages"
AGIEVM_VERIFIER_PACKAGE_DIR = REPO_ROOT / "tools" / "agievm_verifier"
ROOT_DOCKERFILE = REPO_ROOT / "Dockerfile"
AGI_CORE_RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "agi-core-release.yml"
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _read_package_version(package_dir: Path) -> str:
    """Lê a versão declarada em `pyproject.toml` de um pacote local."""
    cfg = tomllib.loads((package_dir / "pyproject.toml").read_text(encoding="utf-8"))
    version = str(cfg["project"]["version"]).strip()
    assert version, f"Versão ausente em {package_dir / 'pyproject.toml'}"
    return version


def _build_package_wheel(
    package_dir: Path,
    wheel_glob: str,
    wheel_dir: Path,
    tmp_path: Path,
) -> Path:
    """Constrói a wheel de um pacote local em diretório temporário sem sujar o repositório."""
    pkg_copy = tmp_path / f"{package_dir.name}-src"
    shutil.copytree(
        package_dir,
        pkg_copy,
        ignore=shutil.ignore_patterns("build", "*.egg-info", "__pycache__", ".pytest_cache"),
    )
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
            wheels = sorted(wheel_dir.glob(wheel_glob))
            if len(wheels) == 1:
                return wheels[0]

    has_pip = importlib.util.find_spec("pip") is not None
    if has_pip:
        builder_python = Path(sys.executable)
        use_no_build_isolation = (
            importlib.util.find_spec("setuptools") is not None
            and importlib.util.find_spec("wheel") is not None
        )
    else:
        build_venv = tmp_path / "build-venv"
        if not build_venv.exists():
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
    cmd.append(str(pkg_copy))

    built = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert built.returncode == 0, (
        f"Falha ao construir wheel de {package_dir.name}:\n"
        f"STDOUT:\n{built.stdout}\nSTDERR:\n{built.stderr}"
    )

    wheels = sorted(wheel_dir.glob(wheel_glob))
    assert len(wheels) == 1, f"Esperado exatamente 1 wheel para {wheel_glob!r}, obtido: {wheels}"
    return wheels[0]


def test_installed_agi_core_and_stages_wheels_import_propose_outside_monorepo(
    tmp_path: Path,
) -> None:
    """Valida instalação hash-locked isolada de `agi-n1-stages` + `agi-core` fora do monorepo."""
    wheelhouse = tmp_path / "wheelhouse"
    verifier_wheel = _build_package_wheel(
        AGIEVM_VERIFIER_PACKAGE_DIR, "agievm_verifier-*.whl", wheelhouse, tmp_path
    )
    stages_wheel = _build_package_wheel(
        AGI_N1_STAGES_PACKAGE_DIR, "agi_n1_stages-*.whl", wheelhouse, tmp_path
    )
    core_wheel = _build_package_wheel(AGI_CORE_PACKAGE_DIR, "agi_core-*.whl", wheelhouse, tmp_path)

    verifier_version = _read_package_version(AGIEVM_VERIFIER_PACKAGE_DIR)
    stages_version = _read_package_version(AGI_N1_STAGES_PACKAGE_DIR)
    core_version = _read_package_version(AGI_CORE_PACKAGE_DIR)
    verifier_sha256 = hashlib.sha256(verifier_wheel.read_bytes()).hexdigest()
    stages_sha256 = hashlib.sha256(stages_wheel.read_bytes()).hexdigest()
    core_sha256 = hashlib.sha256(core_wheel.read_bytes()).hexdigest()

    lock_path = tmp_path / "wheels.lock"
    lock_path.write_text(
        f"agievm-verifier=={verifier_version} --hash=sha256:{verifier_sha256}\n"
        f"agi-n1-stages=={stages_version} --hash=sha256:{stages_sha256}\n"
        f"agi-core=={core_version} --hash=sha256:{core_sha256}\n",
        encoding="utf-8",
    )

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
        "--require-hashes",
        "--no-index",
        "--find-links",
        str(wheelhouse),
        "-r",
        str(lock_path),
    ]
    installed = subprocess.run(install_cmd, capture_output=True, text=True, check=False)
    assert installed.returncode == 0, (
        f"Falha ao instalar wheels hash-locked (agi-n1-stages + agi-core) no venv isolado:\n"
        f"STDOUT:\n{installed.stdout}\nSTDERR:\n{installed.stderr}"
    )

    outside_cwd = tmp_path / "outside-monorepo"
    outside_cwd.mkdir(parents=True, exist_ok=True)

    probe_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    probe_script = f"""
from pathlib import Path

import agi_core.copilot as copilot
import agi_core.copilot.propose as propose
import agi_n1_stages
import agi_n1_stages.safety as stages_safety
import agievm_verifier.agi_n1_receipt_canon as receipt_canon
from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.propose import ActionGateCopilotClient, CopilotRpcPort
from agi_core.copilot.schemas import REASON_REJECTED_INDETERMINATE
from agi_core.runtime_client import (
    HttpRuntimeClient,
    RuntimeClientError,
    RuntimeHandoffPort,
)

venv_root = Path({str(isolated_venv.resolve())!r}).resolve()
repo_root = Path({str(REPO_ROOT.resolve())!r}).resolve()
for mod in (propose, copilot, agi_n1_stages, stages_safety, receipt_canon):
    mod_path = Path(mod.__file__).resolve()
    assert venv_root in mod_path.parents, (
        f"Esperava {{mod.__name__}} carregado do venv isolado, obtido {{mod_path}}"
    )
    assert repo_root not in mod_path.parents, (
        f"Módulo {{mod.__name__}} não pode ser carregado do checkout do monorepo: {{mod_path}}"
    )

assert propose.HttpRuntimeClient is HttpRuntimeClient
assert propose.RuntimeClientError is RuntimeClientError
assert propose.RuntimeHandoffPort is RuntimeHandoffPort
assert copilot.RuntimeHandoffPort is RuntimeHandoffPort
assert copilot.RuntimeClientError is RuntimeClientError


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
assert isinstance(stub, CopilotRpcPort)

# 1. `_json_rpc` com transporte injetado funciona no venv isolado fora do monorepo.
assert propose._json_rpc("http://127.0.0.1:8545", "eth_chainId", [], runtime_client=stub) == "0x7a69"
assert len(stub.calls) == 1

# 2. `ActionGateCopilotClient` sem transporte injetado instancia `HttpRuntimeClient` canônico.
pk = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
client = ActionGateCopilotClient(
    rpc_url="http://127.0.0.1:1",
    gate_address="0x5fbdb2315678afecb367f032d93f642f64180aa3",
    private_key=pk,
    timeout_secs=0.2,
)
assert isinstance(client._runtime_client, HttpRuntimeClient)
assert isinstance(client._runtime_client, RuntimeHandoffPort)
assert isinstance(client._runtime_client, CopilotRpcPort)

# 3. Falha de transporte RPC degrada fail-closed para REJECTED_INDETERMINATE.
signer_addr = propose.private_key_to_address(pk)
backend = MockCopilotBackend(signer_address=signer_addr, seed=7)
outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
assert outcome.receipt.approved is False
assert outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
assert outcome.forwarded_to_attendant is False
assert outcome.human_decision is None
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
        f"Importação isolada das wheels agi-n1-stages + agi-core falhou:\n"
        f"STDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )


def _load_yaml_document(path: Path) -> dict[str, Any]:
    """Carrega documento YAML usando PyYAML (com fallback para /usr/bin/python3)."""
    raw = path.read_text(encoding="utf-8")
    if importlib.util.find_spec("yaml") is not None:
        import yaml

        loaded = yaml.safe_load(raw)
    else:
        proc = subprocess.run(
            [
                "/usr/bin/python3",
                "-c",
                "import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))",
            ],
            input=raw,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Falha ao interpretar YAML {path}:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
        loaded = json.loads(proc.stdout)
    assert isinstance(loaded, dict), f"Documento YAML inválido em {path}: {type(loaded)!r}"
    return loaded


def _parse_dockerfile_instructions(content: str) -> list[tuple[str, str]]:
    """Extrai instruções lógicas (DIRETORIA, argumento) resolvendo continuações com barra invertida."""
    instructions: list[tuple[str, str]] = []
    buffer: list[str] = []
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buffer.append(stripped[:-1].rstrip())
            continue
        buffer.append(stripped)
        logical = " ".join(part for part in buffer if part).strip()
        buffer.clear()
        if not logical:
            continue
        parts = logical.split(None, 1)
        directive = parts[0].upper()
        arg = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((directive, arg))
    return instructions


def test_root_dockerfile_prod_hardened_multistage_contract() -> None:
    """Verifica contrato Prod-Hardened do Dockerfile multi-stage para `agi-core` (`usf-p7-studio`)."""
    assert ROOT_DOCKERFILE.is_file(), (
        f"FAIL_CLOSED: Dockerfile prod-hardened ausente na raiz: {ROOT_DOCKERFILE}"
    )
    content = ROOT_DOCKERFILE.read_text(encoding="utf-8")
    assert content.strip(), "Dockerfile não pode estar vazio."
    assert re.search(r"\bsudo\b", content, re.IGNORECASE) is None, (
        "FAIL_CLOSED: Dockerfile de produção não pode instalar nem invocar 'sudo'."
    )

    instructions = _parse_dockerfile_instructions(content)
    from_stages = [arg for directive, arg in instructions if directive == "FROM"]
    assert len(from_stages) >= 2, (
        f"FAIL_CLOSED: Dockerfile deve ser multi-stage (>= 2 diretivas FROM), obtido: {from_stages}"
    )
    assert any(
        re.search(r"python:3\.12-slim\s+AS\s+builder\b", stage, re.IGNORECASE)
        for stage in from_stages
    ), f"Estágio 'builder' baseado em python:3.12-slim ausente: {from_stages}"
    assert re.search(r"python:3\.12-slim\s+AS\s+runtime\b", from_stages[-1], re.IGNORECASE), (
        f"Estágio final deve ser 'runtime' baseado em python:3.12-slim, obtido: {from_stages[-1]!r}"
    )

    # Verifica diretivas no estágio final (runtime).
    last_from_idx = max(i for i, (d, _) in enumerate(instructions) if d == "FROM")
    runtime_instructions = instructions[last_from_idx + 1 :]

    user_directives = [arg for d, arg in runtime_instructions if d == "USER"]
    assert user_directives, "FAIL_CLOSED: estágio runtime deve declarar diretiva USER não-root."
    final_user = user_directives[-1].strip()
    assert final_user.lower() not in {"root", "0", "0:0"}, (
        f"FAIL_CLOSED: USER final não pode ser root: {final_user!r}"
    )
    if ":" in final_user and final_user.split(":", 1)[0].isdigit():
        uid_str, gid_str = final_user.split(":", 1)
        assert int(uid_str) >= 1000 and int(gid_str) >= 1000, (
            f"FAIL_CLOSED: UID/GID não-root devem ser >= 1000, obtido: {final_user!r}"
        )
    elif final_user.isdigit():
        assert int(final_user) >= 1000, (
            f"FAIL_CLOSED: UID não-root deve ser >= 1000, obtido: {final_user!r}"
        )
    else:
        assert final_user == "appuser", (
            f"FAIL_CLOSED: USER não-root esperado 'appuser' ou UID >= 1000, obtido: {final_user!r}"
        )

    healthchecks = [arg for d, arg in runtime_instructions if d == "HEALTHCHECK"]
    assert healthchecks, "FAIL_CLOSED: estágio runtime deve definir HEALTHCHECK de import/CLI."
    healthcheck_arg = healthchecks[-1]
    assert not healthcheck_arg.upper().startswith("NONE"), (
        f"FAIL_CLOSED: HEALTHCHECK não pode ser NONE: {healthcheck_arg!r}"
    )
    assert "usf-p7-studio" in healthcheck_arg or "agi_core" in healthcheck_arg, (
        f"HEALTHCHECK deve validar import de agi_core ou CLI usf-p7-studio: {healthcheck_arg!r}"
    )

    entrypoints = [arg for d, arg in runtime_instructions if d == "ENTRYPOINT"]
    assert entrypoints, "Estágio runtime deve declarar ENTRYPOINT para 'usf-p7-studio'."
    assert "usf-p7-studio" in entrypoints[-1], (
        f"ENTRYPOINT deve invocar 'usf-p7-studio', obtido: {entrypoints[-1]!r}"
    )


def test_agi_core_release_workflow_oci_build_trivy_and_publish_contract() -> None:
    """Verifica contrato do job `build-and-publish-oci`, Trivy fail-closed e repasse OCI em `agi-core-release.yml`."""
    workflow = _load_yaml_document(AGI_CORE_RELEASE_WORKFLOW)
    jobs = workflow.get("jobs", {})
    assert isinstance(jobs, dict)

    assert "build-and-verify-wheel" in jobs, (
        "FAIL_CLOSED: job 'build-and-verify-wheel' ausente em .github/workflows/agi-core-release.yml."
    )
    wheel_job = jobs["build-and-verify-wheel"]
    assert isinstance(wheel_job, dict)
    wheel_steps = wheel_job.get("steps", [])
    assert isinstance(wheel_steps, list) and wheel_steps
    wheel_run_scripts = [
        str(step.get("run", ""))
        for step in wheel_steps
        if isinstance(step, dict) and step.get("run")
    ]
    assert any(
        "pytest" in script and "tests/test_agi_core_wheel_isolation.py" in script
        for script in wheel_run_scripts
    ), (
        "FAIL_CLOSED: job 'build-and-verify-wheel' deve executar "
        "'pytest tests/test_agi_core_wheel_isolation.py' no CI."
    )

    assert "build-and-publish-oci" in jobs, (
        "FAIL_CLOSED: job 'build-and-publish-oci' ausente em .github/workflows/agi-core-release.yml."
    )
    oci_job = jobs["build-and-publish-oci"]
    assert isinstance(oci_job, dict)

    needs = oci_job.get("needs", [])
    if isinstance(needs, str):
        needs = [needs]
    assert "build-and-verify-wheel" in needs, (
        f"Job 'build-and-publish-oci' deve depender de 'build-and-verify-wheel', obtido: {needs!r}"
    )

    permissions = oci_job.get("permissions", {})
    assert permissions == {"contents": "read", "packages": "write"}, (
        f"FAIL_CLOSED: permissions de 'build-and-publish-oci' devem ser "
        f"{{'contents': 'read', 'packages': 'write'}}, obtido: {permissions!r}"
    )

    oci_if = str(oci_job.get("if", ""))
    assert "pull_request" in oci_if and "pull_request_target" in oci_if, (
        f"FAIL_CLOSED: job 'build-and-publish-oci' deve excluir pull_request e pull_request_target: {oci_if!r}"
    )

    steps = oci_job.get("steps", [])
    assert isinstance(steps, list) and steps

    pinned_actions: dict[str, list[tuple[int, dict[str, Any]]]] = {
        "docker/setup-buildx-action": [],
        "docker/login-action": [],
        "docker/build-push-action": [],
        "aquasecurity/trivy-action": [],
    }
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        uses = str(step.get("uses", "")).strip()
        if not uses:
            continue
        action_name, sep, ref = uses.partition("@")
        if action_name in pinned_actions:
            assert sep == "@" and SHA40_RE.match(ref), (
                f"FAIL_CLOSED: ação '{action_name}' no passo {idx + 1} deve ser pinada em SHA-40: {uses!r}"
            )
            pinned_actions[action_name].append((idx, step))

    for action_name, matches in pinned_actions.items():
        assert matches, (
            f"FAIL_CLOSED: job 'build-and-publish-oci' deve usar '{action_name}' pinada em SHA-40."
        )

    # Varredura Trivy fail-closed (exit-code: "1") em modo image antes do push para GHCR.
    trivy_idx, trivy_step = pinned_actions["aquasecurity/trivy-action"][0]
    trivy_with = trivy_step.get("with", {})
    assert isinstance(trivy_with, dict)
    assert trivy_with.get("scan-type") == "image", (
        f"Trivy deve executar com scan-type: image, obtido: {trivy_with!r}"
    )
    assert str(trivy_with.get("exit-code", "")).strip() == "1", (
        f"FAIL_CLOSED: Trivy deve falhar fechado com exit-code: '1', obtido: {trivy_with!r}"
    )
    assert str(trivy_with.get("image-ref", "")).strip(), (
        "Trivy deve informar 'image-ref' apontando para a imagem construída."
    )

    # Passo de push em GHCR após Trivy, com push condicional em release.
    push_candidates = [
        (idx, step)
        for idx, step in pinned_actions["docker/build-push-action"]
        if isinstance(step.get("with"), dict)
        and isinstance(step["with"].get("push"), str)
        and "${{" in step["with"]["push"]
    ]
    assert push_candidates, (
        "Job 'build-and-publish-oci' deve conter passo docker/build-push-action com 'push: ${{ ... }}' condicional em release."
    )
    push_idx, push_step = push_candidates[-1]
    assert trivy_idx < push_idx, (
        "FAIL_CLOSED: varredura Trivy deve executar antes do push da imagem OCI para GHCR."
    )

    workflow_raw = AGI_CORE_RELEASE_WORKFLOW.read_text(encoding="utf-8")
    assert "quadratic-agi-core" in workflow_raw and "ghcr.io" in workflow_raw, (
        "Workflow deve publicar a imagem OCI em ghcr.io/<owner>/quadratic-agi-core."
    )

    oci_outputs = oci_job.get("outputs", {})
    assert isinstance(oci_outputs, dict)
    assert str(oci_outputs.get("oci_image_name", "")).strip(), (
        "Job 'build-and-publish-oci' deve exportar output 'oci_image_name'."
    )
    assert str(oci_outputs.get("oci_image_digest", "")).strip(), (
        "Job 'build-and-publish-oci' deve exportar output 'oci_image_digest'."
    )

    # Repasse de oci_image_name e oci_image_digest em publish-release.
    publish_job = jobs.get("publish-release", {})
    assert isinstance(publish_job, dict)
    publish_needs = publish_job.get("needs", [])
    if isinstance(publish_needs, str):
        publish_needs = [publish_needs]
    assert "build-and-publish-oci" in publish_needs, (
        f"Job 'publish-release' deve depender de 'build-and-publish-oci', obtido: {publish_needs!r}"
    )
    publish_with = publish_job.get("with", {})
    assert isinstance(publish_with, dict)
    assert "needs.build-and-publish-oci.outputs.oci_image_name" in str(
        publish_with.get("oci_image_name", "")
    ), f"Job 'publish-release' deve repassar oci_image_name: {publish_with!r}"
    assert "needs.build-and-publish-oci.outputs.oci_image_digest" in str(
        publish_with.get("oci_image_digest", "")
    ), f"Job 'publish-release' deve repassar oci_image_digest: {publish_with!r}"
