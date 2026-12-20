"""Fixture e harness determinístico para subir Anvil real e implantar contratos canônicos de `arkhe-chain`.

Consome exclusivamente artefatos compilados de `rafael-arkhe/arkhe-chain` (sem duplicar
contratos Solidity em `quadratic-agi`) e implanta via JSON-RPC a pilha canônica AGIEVM/AGI-N1:
- `ECDSAVerifier`
- `AegisPolicyRegistry`
- `ModelRegistry`
- `SafetyPlane`
- `AgiN1GateFacade` (principal e uma instância fail-closed com `safetyPlane` sem bytecode
  para validar `REJECTED_INDETERMINATE`)
- Opcionalmente `WormGraphReceiptAnchor` + `WormGraphN1Anchor`.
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
from agi_core.copilot.propose import (
    encode_tuple,
    private_key_to_address,
    sign_digest_secp256k1,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_SAFETY_VETO,
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    compute_model_id_keccak256,
    keccak256_hex,
)
from agi_core.receipt_kernel import keccak256

# Conta #0 padrão do Anvil (uso exclusivo em testes locais e CI).
ANVIL_ACCOUNT0_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_ACCOUNT0_ADDRESS = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
ANVIL_ACCOUNT1_PRIVATE_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
SAFETY_SIGNER_ADDRESS = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
WARDEN2_ADDRESS = "0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc"
WARDEN3_ADDRESS = "0x90f79bf6eb2c4f870365e785982e1f101e93b906"
MODEL_IMPL_ADDRESS = "0x0000000000000000000000000000000000001001"
EMPTY_CODE_SAFETY_PLANE_ADDRESS = "0x000000000000000000000000000000000000dead"
FACADE_MODEL_ID = keccak256_hex(f"{DEFAULT_MODEL_NAME}@{DEFAULT_MODEL_VERSION}".encode())
FACADE_ACTION_READ = keccak256_hex(b"action:read:context")
FACADE_ACTION_WRITE = keccak256_hex(b"reset_session_token")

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


def _enc_bytes32_array(items: list[str]) -> bytes:
    return _enc_uint(len(items)) + b"".join(_enc_bytes32(item) for item in items)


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


def ensure_agi_n1_artifacts(arkhe_chain_dir: Path, *, include_anchor: bool = False) -> Path:
    """Garante que os artefatos compilados canônicos de `contracts/agievm/out` existam."""
    agievm_dir = arkhe_chain_dir / "contracts" / "agievm"
    out_dir = agievm_dir / "out"
    required = [
        ("ECDSAVerifier.sol", "ECDSAVerifier"),
        ("AegisPolicyRegistry.sol", "AegisPolicyRegistry"),
        ("ModelRegistry.sol", "ModelRegistry"),
        ("SafetyPlane.sol", "SafetyPlane"),
        ("SafetyPlaneStub.sol", "SeamS7Stub"),
        ("AgiN1GateFacade.sol", "AgiN1GateFacade"),
    ]
    if include_anchor:
        required.extend(
            [
                ("WormGraphReceiptAnchor.sol", "WormGraphReceiptAnchor"),
                ("WormGraphN1Anchor.sol", "WormGraphN1Anchor"),
            ]
        )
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


def ensure_agievm_artifacts(arkhe_chain_dir: Path) -> Path:
    """Garante que os artefatos compilados de `contracts/agievm/out` existam para `AgiN1GateFacade`."""
    agievm_dir = arkhe_chain_dir / "contracts" / "agievm"
    out_dir = agievm_dir / "out"
    required = [
        ("AegisPolicyRegistry.sol", "AegisPolicyRegistry"),
        ("SafetyPlane.sol", "SafetyPlane"),
        ("ECDSAVerifier.sol", "ECDSAVerifier"),
        ("ModelRegistry.sol", "ModelRegistry"),
        ("MockChatModel.sol", "MockChatModel"),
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
        "gas": "0xe4e1c0",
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


def record_signed_safety_veto(
    rpc_url: str,
    safety_plane_address: str,
    proposal_hash: str,
    *,
    reason_code: str = REASON_SAFETY_VETO,
    guardian_private_key: str = ANVIL_ACCOUNT0_PRIVATE_KEY,
    chain_id: int = DEFAULT_CHAIN_ID,
) -> str:
    """Registra um `SAFETY_VETO` assinado irreversível no `SafetyPlane` real via JSON-RPC."""
    guardian_addr = private_key_to_address(guardian_private_key)
    guardian_pubkey = bytes.fromhex(guardian_addr[2:])
    veto_digest = keccak256_hex(
        encode_tuple(
            [
                (True, _enc_string("SAFETY_VETO")),
                (False, _enc_uint(chain_id)),
                (False, _enc_address(safety_plane_address)),
                (False, _enc_bytes32(proposal_hash)),
                (False, _enc_bytes32(reason_code)),
            ]
        )
    )
    signature = sign_digest_secp256k1(guardian_private_key, veto_digest)
    calldata = (
        "0x"
        + (
            _selector("recordSignedSafetyVeto(bytes32,bytes32,bytes,bytes,bytes32)")
            + encode_tuple(
                [
                    (False, _enc_bytes32(proposal_hash)),
                    (False, _enc_bytes32(reason_code)),
                    (True, _enc_bytes(signature)),
                    (True, _enc_bytes(guardian_pubkey)),
                    (False, _enc_bytes32(SCHEME_ECDSA_SECP256K1)),
                ]
            )
        ).hex()
    )
    _send_tx(rpc_url, to=safety_plane_address, data=calldata)
    return veto_digest


@dataclass(frozen=True)
class RealAnvilEnvironment:
    """Instância real de Anvil com contratos AGIEVM/AGI-N1 canônicos de `arkhe-chain` implantados."""

    rpc_url: str
    chain_id: int
    gate_address: str
    indeterminate_gate_address: str
    safety_plane_address: str
    model_registry_address: str
    policy_registry_address: str
    verifier_address: str
    policy_id: str
    policy_version: str
    facade_address: str = ""
    facade_safety_plane_address: str = ""
    worm_graph_anchor_address: str | None = None


@contextmanager
def start_real_anvil_environment(
    *,
    arkhe_chain_dir: Path | None = None,
    deploy_worm_graph_anchor: bool = False,
) -> Iterator[RealAnvilEnvironment]:
    """Sobe um processo `anvil` real em porta efêmera e implanta os contratos AGIEVM/AGI-N1 canônicos."""
    anvil_bin = _find_binary("anvil")
    chain_dir = arkhe_chain_dir or resolve_arkhe_chain_dir()
    out_dir = ensure_agi_n1_artifacts(chain_dir, include_anchor=deploy_worm_graph_anchor)
    agievm_out_dir = ensure_agievm_artifacts(chain_dir)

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
            "--code-size-limit",
            "65536",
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

        # Registra e pina a versão exata canônica do modelo no ModelRegistry.
        _send_tx(
            rpc_url,
            to=model_registry_addr,
            data="0x"
            + (
                _selector("registerModelVersion(string,string,address,bytes32)")
                + encode_tuple(
                    [
                        (True, _enc_string(DEFAULT_MODEL_NAME)),
                        (True, _enc_string(DEFAULT_MODEL_VERSION)),
                        (False, _enc_address(MODEL_IMPL_ADDRESS)),
                        (False, _enc_bytes32(keccak256_hex(b"agi-n1-stage0-model-prereg-v1"))),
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
        model_id = compute_model_id_keccak256(DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION)

        # Registra política AEGIS ativa (expiração em +365 dias).
        expires_at = int(time.time()) + (365 * 24 * 3600)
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
                        (False, _enc_bytes32(keccak256_hex(b"agi-n1-stage0-local-policy"))),
                    ]
                )
            ).hex(),
        )

        # Implanta SafetyPlane canônico e vincula política ativa e modelo permitido.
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
                _selector("configureWardenTriumvirate(address,address,address)")
                + encode_tuple(
                    [
                        (False, _enc_address(SAFETY_SIGNER_ADDRESS)),
                        (False, _enc_address(ANVIL_ACCOUNT0_ADDRESS)),
                        (False, _enc_address(WARDEN2_ADDRESS)),
                    ]
                )
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=safety_plane_addr,
            data="0x"
            + (
                _selector(
                    "commitAtomicPolicyEpoch((uint64,bytes32,uint256,bool,bool,bytes32,uint64))"
                )
                + encode_tuple(
                    [
                        (False, _enc_uint(1)),
                        (False, _enc_bytes32(DEFAULT_POLICY_ID)),
                        (False, _enc_uint(1)),
                        (False, _enc_bool(False)),
                        (False, _enc_bool(False)),
                        (False, _enc_bytes32(keccak256_hex(b"agi-n1-stage0-policy-bundle-v1"))),
                        (False, _enc_uint(0)),
                    ]
                )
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
        seam_s7_addr = _deploy(
            rpc_url,
            _load_bytecode(out_dir, "SafetyPlaneStub.sol", "SeamS7Stub"),
        )
        _send_tx(
            rpc_url,
            to=gate_addr,
            data="0x"
            + (
                _selector("setSeamS7(address)")
                + encode_tuple([(False, _enc_address(seam_s7_addr))])
            ).hex(),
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
        signer_pubkey_bytes = bytes.fromhex(ANVIL_ACCOUNT0_ADDRESS[2:])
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

        worm_graph_anchor_addr: str | None = None
        if deploy_worm_graph_anchor:
            receipt_anchor_addr = _deploy(
                rpc_url,
                _load_bytecode(out_dir, "WormGraphReceiptAnchor.sol", "WormGraphReceiptAnchor"),
            )
            worm_graph_anchor_addr = _deploy(
                rpc_url,
                _load_bytecode(out_dir, "WormGraphN1Anchor.sol", "WormGraphN1Anchor"),
                encode_tuple(
                    [
                        (False, _enc_address(receipt_anchor_addr)),
                        (False, _enc_address(verifier_addr)),
                        (False, _enc_address(safety_plane_addr)),
                        (False, _enc_address(gate_addr)),
                    ]
                ),
            )
            _send_tx(
                rpc_url,
                to=receipt_anchor_addr,
                data="0x"
                + (
                    _selector("setActionGate(address)")
                    + encode_tuple([(False, _enc_address(worm_graph_anchor_addr))])
                ).hex(),
            )
            _send_tx(
                rpc_url,
                to=gate_addr,
                data="0x"
                + (
                    _selector("setWormGraphN1Anchor(address)")
                    + encode_tuple([(False, _enc_address(worm_graph_anchor_addr))])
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

        # Implanta pilha canônica `AgiN1GateFacade` (19 campos + `AgiN1ReceiptSealed`) de `contracts/agievm`.
        facade_policy_registry = _deploy(
            rpc_url,
            _load_bytecode(agievm_out_dir, "AegisPolicyRegistry.sol", "AegisPolicyRegistry"),
        )
        _send_tx(
            rpc_url,
            to=facade_policy_registry,
            data="0x"
            + (
                _selector("registerPolicy(bytes32,bytes32,uint8,bytes32,uint64,bytes32)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(DEFAULT_POLICY_ID)),
                        (False, _enc_bytes32(FACADE_MODEL_ID)),
                        (False, _enc_uint(1)),
                        (False, _enc_bytes32(keccak256_hex(b"scope:agi-n1:stage0"))),
                        (False, _enc_uint(2_000_000_000)),
                        (False, _enc_bytes32(keccak256_hex(b"agi-n1-policy-doc-v1"))),
                    ]
                )
            ).hex(),
        )
        facade_verifier = _deploy(
            rpc_url, _load_bytecode(agievm_out_dir, "ECDSAVerifier.sol", "ECDSAVerifier")
        )
        facade_safety_plane = _deploy(
            rpc_url,
            _load_bytecode(agievm_out_dir, "SafetyPlane.sol", "SafetyPlane"),
            encode_tuple([(False, _enc_address(facade_policy_registry))]),
        )
        for sel, args in (
            (
                "commitAtomicPolicyEpoch((uint64,bytes32,uint256,bool,bool,bytes32,uint64))",
                [
                    (False, _enc_uint(1)),
                    (False, _enc_bytes32(DEFAULT_POLICY_ID)),
                    (False, _enc_uint(1)),
                    (False, _enc_bool(False)),
                    (False, _enc_bool(False)),
                    (False, _enc_bytes32(keccak256_hex(b"agi-n1-facade-policy-bundle-v1"))),
                    (False, _enc_uint(0)),
                ],
            ),
            (
                "setModelAllowed(bytes32,bool)",
                [(False, _enc_bytes32(FACADE_MODEL_ID)), (False, _enc_bool(True))],
            ),
            (
                "setWindowConfig(uint64,uint256)",
                [(False, _enc_uint(3600)), (False, _enc_uint(100))],
            ),
            ("setSignatureVerifier(address)", [(False, _enc_address(facade_verifier))]),
            (
                "configureWardenTriumvirate(address,address,address)",
                [
                    (False, _enc_address(ANVIL_ACCOUNT0_ADDRESS)),
                    (False, _enc_address(WARDEN2_ADDRESS)),
                    (False, _enc_address(WARDEN3_ADDRESS)),
                ],
            ),
        ):
            _send_tx(
                rpc_url,
                to=facade_safety_plane,
                data="0x" + (_selector(sel) + encode_tuple(args)).hex(),
            )

        facade_model_registry = _deploy(
            rpc_url, _load_bytecode(agievm_out_dir, "ModelRegistry.sol", "ModelRegistry")
        )
        facade_mock_model = _deploy(
            rpc_url,
            _load_bytecode(agievm_out_dir, "MockChatModel.sol", "MockChatModel"),
            encode_tuple(
                [
                    (True, _enc_string("mock-agi-n1")),
                    (True, _enc_bytes(b"ok")),
                    (False, _enc_bytes32(keccak256_hex(b"salt-agi-n1"))),
                ]
            ),
        )
        _send_tx(
            rpc_url,
            to=facade_model_registry,
            data="0x"
            + (
                _selector("setModel(bytes32,address)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(FACADE_MODEL_ID)),
                        (False, _enc_address(facade_mock_model)),
                    ]
                )
            ).hex(),
        )
        facade_addr = _deploy(
            rpc_url,
            _load_bytecode(agievm_out_dir, "AgiN1GateFacade.sol", "AgiN1GateFacade"),
            encode_tuple(
                [
                    (False, _enc_address(facade_verifier)),
                    (False, _enc_address(facade_model_registry)),
                    (False, _enc_address(facade_safety_plane)),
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
            to=facade_addr,
            data="0x"
            + (
                _selector("setSeamS7(address)")
                + encode_tuple([(False, _enc_address(seam_s7_addr))])
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=facade_addr,
            data="0x"
            + (
                _selector("setWriteActionAllowed(bytes32,bool)")
                + encode_tuple(
                    [(False, _enc_bytes32(FACADE_ACTION_WRITE)), (False, _enc_bool(True))]
                )
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=facade_addr,
            data="0x"
            + (
                _selector("setAuthorizedSigner(bytes32,bytes,bool)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(SCHEME_ECDSA_SECP256K1)),
                        (True, _enc_bytes(bytes.fromhex(ANVIL_ACCOUNT0_ADDRESS[2:]))),
                        (False, _enc_bool(True)),
                    ]
                )
            ).hex(),
        )
        _send_tx(
            rpc_url,
            to=facade_safety_plane,
            data="0x"
            + (
                _selector("setAuthorizedGate(address)")
                + encode_tuple([(False, _enc_address(facade_addr))])
            ).hex(),
        )

        yield RealAnvilEnvironment(
            rpc_url=rpc_url,
            chain_id=DEFAULT_CHAIN_ID,
            gate_address=gate_addr,
            indeterminate_gate_address=indeterminate_gate_addr,
            safety_plane_address=safety_plane_addr,
            model_registry_address=model_registry_addr,
            policy_registry_address=policy_registry_addr,
            verifier_address=verifier_addr,
            policy_id=DEFAULT_POLICY_ID,
            policy_version=DEFAULT_POLICY_VERSION,
            facade_address=facade_addr,
            facade_safety_plane_address=facade_safety_plane,
            worm_graph_anchor_address=worm_graph_anchor_addr,
        )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


def _encode_facade_proposal(
    *,
    proposal_hash: str,
    context_hash: str,
    nonce: int,
    risk_score: int = 1_500,
    evidence_coverage: int = 9_000,
) -> bytes:
    pubkey_raw = bytes.fromhex(ANVIL_ACCOUNT0_ADDRESS[2:])
    return encode_tuple(
        [
            (False, _enc_bytes32(proposal_hash)),
            (False, _enc_bytes32(FACADE_MODEL_ID)),
            (True, _enc_string(DEFAULT_MODEL_NAME)),
            (True, _enc_string(DEFAULT_MODEL_VERSION)),
            (False, _enc_bytes32(context_hash)),
            (True, _enc_bytes(b"executar proposta governada agi-n1")),
            (False, _enc_bytes32(FACADE_ACTION_READ)),
            (False, _enc_uint(risk_score)),
            (False, _enc_bool(False)),
            (True, _enc_bytes32_array([keccak256_hex(b"evidence-ref-001")])),
            (False, _enc_uint(evidence_coverage)),
            (True, _enc_bytes(pubkey_raw)),
            (False, _enc_bytes32(SCHEME_ECDSA_SECP256K1)),
            (False, _enc_uint(nonce)),
        ]
    )


def submit_facade_proposal(
    env: RealAnvilEnvironment,
    *,
    scenario: str,
    nonce: int,
) -> dict[str, Any]:
    """Submete uma proposta ao `AgiN1GateFacade` real no Anvil e retorna o recibo canônico de 19 campos."""
    import sys

    agievm_src = Path(__file__).resolve().parents[2] / "tools" / "agievm_verifier" / "src"
    if agievm_src.is_dir() and str(agievm_src) not in sys.path:
        sys.path.insert(0, str(agievm_src))
    from agievm_verifier.agi_n1_receipt_canon import (
        AGI_N1_RECEIPT_SEALED_TOPIC0,
        decode_agi_n1_receipt_sealed_log,
    )

    proposal_hash = keccak256_hex(f"facade-proposal:{scenario}:{nonce}".encode())
    context_hash = keccak256_hex(f"facade-context:{scenario}:{nonce}".encode())

    if scenario == "rejected_safety_veto":
        veto_digest_call = (
            "0x"
            + (
                _selector("computeSignedVetoDigest(bytes32,bytes32)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(proposal_hash)),
                        (False, _enc_bytes32(REASON_SAFETY_VETO)),
                    ]
                )
            ).hex()
        )
        veto_digest = str(
            _json_rpc(
                env.rpc_url,
                "eth_call",
                [{"to": env.facade_safety_plane_address, "data": veto_digest_call}, "latest"],
            )
        )
        veto_sig = sign_digest_secp256k1(ANVIL_ACCOUNT0_PRIVATE_KEY, veto_digest)
        _send_tx(
            env.rpc_url,
            to=env.facade_safety_plane_address,
            data="0x"
            + (
                _selector("recordSignedSafetyVeto(bytes32,bytes32,bytes,bytes,bytes32)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(proposal_hash)),
                        (False, _enc_bytes32(REASON_SAFETY_VETO)),
                        (True, _enc_bytes(veto_sig)),
                        (True, _enc_bytes(bytes.fromhex(ANVIL_ACCOUNT0_ADDRESS[2:]))),
                        (False, _enc_bytes32(SCHEME_ECDSA_SECP256K1)),
                    ]
                )
            ).hex(),
        )

    proposal_tuple = _encode_facade_proposal(
        proposal_hash=proposal_hash,
        context_hash=context_hash,
        nonce=nonce,
    )
    prop_sig_tuple = (
        "(bytes32,bytes32,string,string,bytes32,bytes,bytes32,uint16,bool,"
        "bytes32[],uint16,bytes,bytes32,uint256)"
    )
    digest_calldata = (
        "0x"
        + (
            _selector(f"computeSigningDigest({prop_sig_tuple})")
            + encode_tuple([(True, proposal_tuple)])
        ).hex()
    )
    signing_digest = str(
        _json_rpc(
            env.rpc_url,
            "eth_call",
            [{"to": env.facade_address, "data": digest_calldata}, "latest"],
        )
    )
    signer_pk = (
        ANVIL_ACCOUNT1_PRIVATE_KEY
        if scenario == "rejected_invalid_signature"
        else ANVIL_ACCOUNT0_PRIVATE_KEY
    )
    signature = sign_digest_secp256k1(signer_pk, signing_digest)
    eval_calldata = (
        "0x"
        + (
            _selector(f"evaluateProposal({prop_sig_tuple},bytes)")
            + encode_tuple([(True, proposal_tuple), (True, _enc_bytes(signature))])
        ).hex()
    )
    tx_receipt = _send_tx(env.rpc_url, to=env.facade_address, data=eval_calldata)

    decoded: dict[str, Any] | None = None
    for log in tx_receipt.get("logs") or []:
        topics = log.get("topics") or []
        if (
            topics
            and str(log.get("address", "")).lower() == env.facade_address
            and str(topics[0]).lower() == AGI_N1_RECEIPT_SEALED_TOPIC0
        ):
            decoded = decode_agi_n1_receipt_sealed_log(log)
            break
    if decoded is None:
        raise RuntimeError("Evento AgiN1ReceiptSealed não encontrado no recibo da transação")

    is_approved = decoded["decision_code"] == REASON_APPROVED
    safety_approved = is_approved
    return {
        "schema_version": "agi-n1-receipt-v1",
        "approved": is_approved,
        "signature_valid": scenario != "rejected_invalid_signature",
        "dependency_unavailable": False,
        "evidence_refs_count": 1,
        "policy_max_risk_bps": DEFAULT_GATE_MAX_RISK,
        "policy_min_evidence_coverage_bps": DEFAULT_MIN_EVIDENCE_COVERAGE,
        "chain_id": env.chain_id,
        "gate_address": env.facade_address,
        "tx_hash": str(tx_receipt["transactionHash"]),
        "proposal_hash": decoded["proposal_hash"],
        "model_id": decoded["model_id"],
        "model_name": decoded["model_name"],
        "model_version": decoded["model_version"],
        "policy_id": decoded["policy_id"],
        "policy_version": decoded["policy_version"],
        "context_hash": context_hash,
        "evidence_coverage": decoded["evidence_coverage"],
        "risk_score": decoded["risk_score"],
        "safety_plane_decision": {
            "approved": safety_approved,
            "reason_code": decoded["safety_reason_code"],
            "veto_hash": decoded["safety_veto_hash"],
        },
        "decision_code": decoded["decision_code"],
        "consent_scope": decoded["consent_scope"],
        "pii_commitment": decoded["pii_commitment"],
        "regulatory_trail_hash": decoded["regulatory_trail_hash"],
        "pinned_model_id": decoded["pinned_model_id"],
        "receipt_hash": decoded["receipt_hash"],
    }
