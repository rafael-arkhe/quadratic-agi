"""Fixture e harness determinístico para subir Anvil real e implantar contratos canônicos de `arkhe-chain`.

Consome exclusivamente artefatos compilados de `rafael-arkhe/arkhe-chain` (sem duplicar
contratos Solidity em `quadratic-agi`) e implanta via JSON-RPC a pilha canônica AGIEVM/AGI-N1:
- `ECDSAVerifier`
- `AegisPolicyRegistry`
- `ModelRegistry`
- `SafetyPlane`
- `AgiN1GateFacade` (principal e uma instância fail-closed com `safetyPlane` sem bytecode
  para validar `REJECTED_INDETERMINATE`).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import time
import urllib.request
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agi_core.copilot.mock_backend import DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION
from agi_core.copilot.propose import encode_tuple, private_key_to_address
from agi_core.copilot.schemas import (
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    keccak256,
    keccak256_hex,
)
from agi_core.model_registry import ModelVersionRegistryClient

# Conta #0 padrão do Anvil (uso exclusivo em testes locais e CI).
ANVIL_ACCOUNT0_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_ACCOUNT0_ADDRESS = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
SAFETY_SIGNER_ADDRESS = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
MODEL_IMPL_ADDRESS = "0x0000000000000000000000000000000000001001"
EMPTY_CODE_SAFETY_PLANE_ADDRESS = "0x000000000000000000000000000000000000dead"

DEFAULT_POLICY_ID = keccak256_hex(b"agi-n1-stage0-policy-v1")
DEFAULT_POLICY_VERSION = "2026.01-stage0"
DEFAULT_GATE_MAX_RISK = 4_000
DEFAULT_MIN_EVIDENCE_COVERAGE = 7_500
DEFAULT_MIN_EVIDENCE_REFS = 1
DEFAULT_CHAIN_ID = 31337


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _enc_uint(val: int) -> bytes:
    return int(val).to_bytes(32, "big")


def _enc_bool(val: bool) -> bytes:
    return _enc_uint(1 if val else 0)


def _enc_address(addr: str) -> bytes:
    cleaned = addr[2:] if addr.startswith("0x") else addr
    return (b"\x00" * 12) + bytes.fromhex(cleaned)


def _enc_bytes32(hex_val: str) -> bytes:
    cleaned = hex_val[2:] if hex_val.startswith("0x") else hex_val
    return bytes.fromhex(cleaned)


def _enc_bytes(data: bytes) -> bytes:
    return _enc_uint(len(data)) + _pad32(data)


def _enc_string(text: str) -> bytes:
    return _enc_bytes(text.encode("utf-8"))


def _selector(signature: str) -> bytes:
    return keccak256(signature.encode("utf-8"))[:4]


def _json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"Erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def _find_binary(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    local_bin = Path.home() / ".local" / "bin" / name
    if local_bin.is_file():
        return str(local_bin)
    foundry_bin = Path.home() / ".foundry" / "bin" / name
    if foundry_bin.is_file():
        return str(foundry_bin)
    raise FileNotFoundError(
        f"Binário '{name}' do Foundry não encontrado no PATH nem em ~/.local/bin ou ~/.foundry/bin."
    )


def resolve_arkhe_chain_dir() -> Path:
    """Resolve o diretório local de `rafael-arkhe/arkhe-chain` com contratos canônicos AGIEVM/AGI-N1."""
    env_dir = os.environ.get("ARKHE_CHAIN_DIR")
    candidates: list[Path] = []
    if env_dir:
        candidates.append(Path(env_dir))
    repo_root = Path(__file__).resolve().parents[2]
    candidates.extend(
        [
            repo_root.parent / "arkhe-chain",
            Path("/app/arkhe-chain"),
        ]
    )
    for candidate in candidates:
        if (candidate / "contracts" / "agievm" / "foundry.toml").is_file():
            return candidate
    raise FileNotFoundError(
        "Repositório `arkhe-chain` não encontrado. Defina ARKHE_CHAIN_DIR apontando para o checkout pinado."
    )


def _load_bytecode(out_dir: Path, sol_file: str, contract_name: str) -> str:
    artifact = out_dir / sol_file / f"{contract_name}.json"
    if not artifact.is_file():
        raise FileNotFoundError(f"Artefato Foundry ausente: {artifact}")
    data = json.loads(artifact.read_text(encoding="utf-8"))
    bytecode = data.get("bytecode", {}).get("object", "")
    if not isinstance(bytecode, str) or not bytecode.startswith("0x") or len(bytecode) <= 2:
        raise ValueError(f"Bytecode vazio ou inválido em {artifact}")
    return bytecode


def ensure_agi_n1_artifacts(arkhe_chain_dir: Path) -> Path:
    """Garante que os artefatos compilados canônicos de `contracts/agievm/out` existam."""
    agievm_dir = arkhe_chain_dir / "contracts" / "agievm"
    out_dir = agievm_dir / "out"
    required = [
        ("ECDSAVerifier.sol", "ECDSAVerifier"),
        ("AegisPolicyRegistry.sol", "AegisPolicyRegistry"),
        ("ModelRegistry.sol", "ModelRegistry"),
        ("SafetyPlane.sol", "SafetyPlane"),
        ("AgiN1GateFacade.sol", "AgiN1GateFacade"),
    ]
    if all((out_dir / sol / f"{name}.json").is_file() for sol, name in required):
        return out_dir

    forge_bin = _find_binary("forge")
    subprocess.run(
        [forge_bin, "build"],
        cwd=agievm_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    return out_dir


def _pick_ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _send_tx(rpc_url: str, *, to: str | None, data: str) -> dict[str, Any]:
    tx: dict[str, Any] = {
        "from": ANVIL_ACCOUNT0_ADDRESS,
        "data": data,
        "gas": "0x5b8d80",
    }
    if to is not None:
        tx["to"] = to
    tx_hash = _json_rpc(rpc_url, "eth_sendTransaction", [tx])
    deadline = time.monotonic() + 5.0
    receipt = None
    while time.monotonic() < deadline:
        receipt = _json_rpc(rpc_url, "eth_getTransactionReceipt", [tx_hash])
        if isinstance(receipt, dict):
            break
        time.sleep(0.01)
    if not isinstance(receipt, dict) or receipt.get("status") != "0x1":
        raise RuntimeError(f"Transação falhou no Anvil real: {receipt}")
    return receipt


def _deploy(rpc_url: str, bytecode_hex: str, constructor_args: bytes = b"") -> str:
    data = bytecode_hex + constructor_args.hex()
    receipt = _send_tx(rpc_url, to=None, data=data)
    address = receipt.get("contractAddress")
    if not isinstance(address, str) or not address.startswith("0x"):
        raise RuntimeError(f"Deploy não retornou contractAddress: {receipt}")
    return address.lower()


@dataclass(frozen=True)
class RealAnvilEnvironment:
    """Instância real de Anvil com contratos AGIEVM/AGI-N1 canônicos de `arkhe-chain` implantados."""

    rpc_url: str
    chain_id: int
    gate_address: str
    indeterminate_gate_address: str
    safety_plane_address: str
    model_version_registry_address: str
    policy_id: str
    policy_version: str
    policy_registry_address: str = ""
    verifier_address: str = ""


@contextmanager
def start_real_anvil_environment(
    *,
    arkhe_chain_dir: Path | None = None,
) -> Iterator[RealAnvilEnvironment]:
    """Sobe um processo `anvil` real em porta efêmera e implanta os contratos AGIEVM/AGI-N1 canônicos."""
    anvil_bin = _find_binary("anvil")
    chain_dir = arkhe_chain_dir or resolve_arkhe_chain_dir()
    out_dir = ensure_agi_n1_artifacts(chain_dir)

    port = _pick_ephemeral_port()
    rpc_url = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [
            anvil_bin,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--chain-id",
            str(DEFAULT_CHAIN_ID),
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        deadline = time.monotonic() + 10.0
        while True:
            if proc.poll() is not None:
                stderr_out = proc.stderr.read() if proc.stderr else ""
                raise RuntimeError(f"Anvil encerrou prematuramente: {stderr_out}")
            try:
                chain_hex = _json_rpc(rpc_url, "eth_chainId", [], timeout_secs=1.0)
                if int(chain_hex, 16) == DEFAULT_CHAIN_ID:
                    break
            except Exception:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Anvil não respondeu em {rpc_url} dentro de 10s")
                time.sleep(0.05)

        verifier_addr = _deploy(
            rpc_url, _load_bytecode(out_dir, "ECDSAVerifier.sol", "ECDSAVerifier")
        )
        policy_registry_addr = _deploy(
            rpc_url, _load_bytecode(out_dir, "AegisPolicyRegistry.sol", "AegisPolicyRegistry")
        )
        model_registry_addr = _deploy(
            rpc_url, _load_bytecode(out_dir, "ModelRegistry.sol", "ModelRegistry")
        )

        # Registra e fixa a versão exata canônica do modelo no ModelRegistry.
        _send_tx(
            rpc_url,
            to=model_registry_addr,
            data="0x"
            + (
                _selector("registerModelVersion(string,string,address)")
                + encode_tuple(
                    [
                        (True, _enc_string(DEFAULT_MODEL_NAME)),
                        (True, _enc_string(DEFAULT_MODEL_VERSION)),
                        (False, _enc_address(MODEL_IMPL_ADDRESS)),
                    ]
                )
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=model_registry_addr,
            data="0x"
            + (
                _selector("pinModelVersion(string,string)")
                + encode_tuple(
                    [
                        (True, _enc_string(DEFAULT_MODEL_NAME)),
                        (True, _enc_string(DEFAULT_MODEL_VERSION)),
                    ]
                )
            ).hex(),
        )
        model_id = ModelVersionRegistryClient.compute_model_id(
            DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION
        )

        # Registra política ativa no AegisPolicyRegistry (versão 1, válida por 365 dias).
        expires_at = int(time.time()) + (365 * 86_400)
        _send_tx(
            rpc_url,
            to=policy_registry_addr,
            data="0x"
            + (
                _selector("registerPolicy(bytes32,bytes32,uint8,bytes32,uint64,bytes32)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(DEFAULT_POLICY_ID)),
                        (False, _enc_bytes32(ZERO_BYTES32)),
                        (False, _enc_uint(0)),  # RiskLevel.LOW
                        (False, _enc_bytes32(keccak256_hex(b"reset_session_token"))),
                        (False, _enc_uint(expires_at)),
                        (False, _enc_bytes32(keccak256_hex(b"agi-n1-stage0-policy-meta"))),
                    ]
                )
            ).hex(),
        )

        # Implanta SafetyPlane canônico e configura guardião, verificador, política ativa e modelo permitido.
        safety_plane_addr = _deploy(
            rpc_url,
            _load_bytecode(out_dir, "SafetyPlane.sol", "SafetyPlane"),
            encode_tuple([(False, _enc_address(policy_registry_addr))]),
        )
        _send_tx(
            rpc_url,
            to=safety_plane_addr,
            data="0x"
            + (
                _selector("setSignatureVerifier(address)")
                + encode_tuple([(False, _enc_address(verifier_addr))])
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=safety_plane_addr,
            data="0x"
            + (
                _selector("setGuardian(address,bool)")
                + encode_tuple(
                    [(False, _enc_address(SAFETY_SIGNER_ADDRESS)), (False, _enc_bool(True))]
                )
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=safety_plane_addr,
            data="0x"
            + (
                _selector("setActivePolicy(bytes32,uint256)")
                + encode_tuple([(False, _enc_bytes32(DEFAULT_POLICY_ID)), (False, _enc_uint(1))])
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=safety_plane_addr,
            data="0x"
            + (
                _selector("setModelAllowed(bytes32,bool)")
                + encode_tuple([(False, _enc_bytes32(model_id)), (False, _enc_bool(True))])
            ).hex(),
        )

        # Implanta AgiN1GateFacade principal.
        facade_bytecode = _load_bytecode(out_dir, "AgiN1GateFacade.sol", "AgiN1GateFacade")
        gate_addr = _deploy(
            rpc_url,
            facade_bytecode,
            encode_tuple(
                [
                    (False, _enc_address(verifier_addr)),
                    (False, _enc_address(model_registry_addr)),
                    (False, _enc_address(safety_plane_addr)),
                    (False, _enc_bytes32(DEFAULT_POLICY_ID)),
                    (True, _enc_string(DEFAULT_POLICY_VERSION)),
                    (False, _enc_uint(DEFAULT_GATE_MAX_RISK)),
                    (False, _enc_uint(DEFAULT_MIN_EVIDENCE_COVERAGE)),
                    (False, _enc_uint(DEFAULT_MIN_EVIDENCE_REFS)),
                ]
            ),
        )
        _send_tx(
            rpc_url,
            to=safety_plane_addr,
            data="0x"
            + (
                _selector("setAuthorizedGate(address)")
                + encode_tuple([(False, _enc_address(gate_addr))])
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=gate_addr,
            data="0x"
            + (
                _selector("setWriteActionAllowed(bytes32,bool)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(keccak256_hex(b"reset_session_token"))),
                        (False, _enc_bool(True)),
                    ]
                )
            ).hex(),
        )
        signer_pubkey_bytes = bytes.fromhex(ANVIL_ACCOUNT0_ADDRESS[2:])
        _send_tx(
            rpc_url,
            to=gate_addr,
            data="0x"
            + (
                _selector("setAuthorizedSigner(bytes32,bytes,bool)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(SCHEME_ECDSA_SECP256K1)),
                        (True, _enc_bytes(signer_pubkey_bytes)),
                        (False, _enc_bool(True)),
                    ]
                )
            ).hex(),
        )

        # Implanta um segundo AgiN1GateFacade apontando para endereço sem bytecode no SafetyPlane
        # para exercitar a rota fail-closed real `REJECTED_INDETERMINATE`.
        indeterminate_gate_addr = _deploy(
            rpc_url,
            facade_bytecode,
            encode_tuple(
                [
                    (False, _enc_address(verifier_addr)),
                    (False, _enc_address(model_registry_addr)),
                    (False, _enc_address(EMPTY_CODE_SAFETY_PLANE_ADDRESS)),
                    (False, _enc_bytes32(DEFAULT_POLICY_ID)),
                    (True, _enc_string(DEFAULT_POLICY_VERSION)),
                    (False, _enc_uint(DEFAULT_GATE_MAX_RISK)),
                    (False, _enc_uint(DEFAULT_MIN_EVIDENCE_COVERAGE)),
                    (False, _enc_uint(DEFAULT_MIN_EVIDENCE_REFS)),
                ]
            ),
        )
        _send_tx(
            rpc_url,
            to=indeterminate_gate_addr,
            data="0x"
            + (
                _selector("setAuthorizedSigner(bytes32,bytes,bool)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(SCHEME_ECDSA_SECP256K1)),
                        (True, _enc_bytes(signer_pubkey_bytes)),
                        (False, _enc_bool(True)),
                    ]
                )
            ).hex(),
        )

        yield RealAnvilEnvironment(
            rpc_url=rpc_url,
            chain_id=DEFAULT_CHAIN_ID,
            gate_address=gate_addr,
            indeterminate_gate_address=indeterminate_gate_addr,
            safety_plane_address=safety_plane_addr,
            model_version_registry_address=model_registry_addr,
            policy_id=DEFAULT_POLICY_ID,
            policy_version=DEFAULT_POLICY_VERSION,
            policy_registry_address=policy_registry_addr,
            verifier_address=verifier_addr,
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
