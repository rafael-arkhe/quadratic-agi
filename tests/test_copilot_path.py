"""Bateria M3/M5 do copiloto AGI-N1 em Anvil local com verificador isolado.

Valida:
1. Consumo determinístico do ABI JSON `ActionGate.json` sem cópias de `.sol` no repositório.
2. Fluxo M3 ponta a ponta em JSON-RPC Anvil local até registro de `HumanDecision`.
3. Bloqueio fail-closed para rejeições (`SAFETY_VETO`, `REJECTED_INDETERMINATE`, política,
   evidência e assinatura inválida), garantindo que nenhuma proposta rejeitada chegue ao atendente.
4. Conformidade LGPD / Decreto 13.135/2026 (bloqueio de PII em texto claro e aliases mutáveis).
5. Auditoria independente via `scripts/verify_proposal_receipt.py` com
   `assert 'agi_core.copilot' not in sys.modules`.
6. Coleta e validação das métricas M5 (p50/p95/p99 <= 100ms, 0% < rejeição < 50%,
   `acceptance_rate` > 0.5).
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from agi_core.copilot.mock_backend import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    MockCopilotBackend,
)
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    encode_compute_signing_digest_calldata,
    encode_evaluate_calldata,
    encode_tuple,
    load_action_gate_abi,
    private_key_to_address,
    sign_digest_secp256k1,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    ZERO_BYTES32,
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
    keccak256,
    keccak256_hex,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_proposal_receipt.py"

# Chave privada determinística padrão da conta 0 do Anvil (uso exclusivo em testes locais).
ANVIL_ACCOUNT0_PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
GATE_ADDRESS = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
SAFETY_SIGNER_ADDRESS = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
CHAIN_ID = 31337

# Parâmetros da curva secp256k1 para verificação ECDSA real (ecrecover) no nó Anvil local.
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_HALF_N = _N >> 1
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _jacobian_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    y1_sq = (y1 * y1) % _P
    s = (4 * x1 * y1_sq) % _P
    m = (3 * x1 * x1) % _P
    x3 = (m * m - 2 * s) % _P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % _P
    z3 = (2 * y1 * z1) % _P
    return (x3, y3, z3)


def _jacobian_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % _P
    z2_sq = (z2 * z2) % _P
    u1 = (x1 * z2_sq) % _P
    u2 = (x2 * z1_sq) % _P
    s1 = (y1 * z2 * z2_sq) % _P
    s2 = (y2 * z1 * z1_sq) % _P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jacobian_double(p1)
    h = (u2 - u1) % _P
    r = (s2 - s1) % _P
    h_sq = (h * h) % _P
    h_cu = (h * h_sq) % _P
    u1_h_sq = (u1 * h_sq) % _P
    x3 = (r * r - h_cu - 2 * u1_h_sq) % _P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % _P
    z3 = (h * z1 * z2) % _P
    return (x3, y3, z3)


def _point_mul_jac(k: int, point: tuple[int, int]) -> tuple[int, int, int]:
    scalar = k % _N
    if scalar == 0:
        return (0, 1, 0)
    result = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while scalar > 0:
        if scalar & 1:
            result = _jacobian_add(result, addend)
        addend = _jacobian_double(addend)
        scalar >>= 1
    return result


def _ecrecover_address(digest_hex: str, signature: bytes) -> str | None:
    """Recupera o endereço Ethereum a partir de `(digest, signature_65b)` em secp256k1 (low-s)."""
    if len(signature) != 65:
        return None
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    v = signature[64]
    if not (1 <= r < _N and 1 <= s <= _HALF_N and v in (27, 28)):
        return None
    rec_id = v - 27
    x = r
    y_sq = (pow(x, 3, _P) + 7) % _P
    y = pow(y_sq, (_P + 1) // 4, _P)
    if (y * y) % _P != y_sq:
        return None
    if (y & 1) != (rec_id & 1):
        y = _P - y
    r_point = (x, y)
    z = int.from_bytes(bytes.fromhex(digest_hex[2:]), "big")
    r_inv = pow(r, -1, _N)
    u1 = (-z * r_inv) % _N
    u2 = (s * r_inv) % _N
    qx, qy, qz = _jacobian_add(_point_mul_jac(u1, _G), _point_mul_jac(u2, r_point))
    if qz == 0:
        return None
    z_inv = pow(qz, -1, _P)
    z_inv2 = (z_inv * z_inv) % _P
    px = (qx * z_inv2) % _P
    py = (qy * z_inv2 * z_inv) % _P
    pub_bytes = px.to_bytes(32, "big") + py.to_bytes(32, "big")
    return "0x" + keccak256(pub_bytes)[-20:].hex()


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


def _read_uint(buf: bytes, idx: int) -> int:
    return int.from_bytes(buf[idx * 32 : (idx + 1) * 32], "big")


def _read_bytes32(buf: bytes, idx: int) -> str:
    return "0x" + buf[idx * 32 : (idx + 1) * 32].hex()


def _read_dyn_bytes(buf: bytes, offset: int) -> bytes:
    length = int.from_bytes(buf[offset : offset + 32], "big")
    return buf[offset + 32 : offset + 32 + length]


def _read_bytes32_array(buf: bytes, offset: int) -> list[str]:
    count = int.from_bytes(buf[offset : offset + 32], "big")
    base = offset + 32
    return ["0x" + buf[base + i * 32 : base + (i + 1) * 32].hex() for i in range(count)]


class LocalAnvilActionGateNode:
    """Nó HTTP JSON-RPC local compatível com Anvil executando a lógica ABI de `AgiN1ActionGate`."""

    def __init__(self) -> None:
        self.chain_id = CHAIN_ID
        self.gate_address = GATE_ADDRESS
        self.policy_id = keccak256_hex(b"agi-n1-stage0-policy-v1")
        self.policy_version = "2026.01-stage0"
        self.gate_max_risk_score = 4_000
        self.safety_max_risk_score = 5_000
        self.min_evidence_coverage = 7_500
        self.min_evidence_refs = 1

        self.registered_models: set[tuple[str, str]] = {(DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION)}
        self.safety_allowed_actions: set[str] = {
            keccak256_hex(b"reset_session_token"),
            keccak256_hex(b"override_billing_tier"),
        }
        self.gate_allowed_write_actions: set[str] = {
            keccak256_hex(b"reset_session_token"),
        }
        self.indeterminate_action_hash = keccak256_hex(b"indeterminate_dependency_probe")

        abi_bundle = load_action_gate_abi()
        self.compute_digest_selector: bytes = abi_bundle["selectors"]["computeSigningDigest"]
        self.evaluate_selector: bytes = abi_bundle["selectors"]["evaluate"]
        self.receipt_sealed_topic0: str = abi_bundle["event_topics"]["ReceiptSealed"]

        self._lock = threading.Lock()
        self._block_number = 0
        self._tx_receipts: dict[str, dict[str, Any]] = {}
        self._logs: list[dict[str, Any]] = []

    def compute_signing_digest(self, context_hash: str, payload: bytes) -> str:
        encoded = encode_tuple(
            [
                (False, _enc_uint(self.chain_id)),
                (False, _enc_address(self.gate_address)),
                (False, _enc_bytes32(self.policy_id)),
                (False, _enc_bytes32(context_hash)),
                (False, _enc_bytes32(keccak256_hex(payload))),
            ]
        )
        return keccak256_hex(encoded)

    def _decode_evaluate_calldata(self, calldata: bytes) -> tuple[dict[str, Any], bytes]:
        body = calldata[4:]
        prop_offset = _read_uint(body, 0)
        sig_offset = _read_uint(body, 1)
        sig_bytes = _read_dyn_bytes(body, sig_offset)
        pbuf = body[prop_offset:]

        proposal = {
            "model_name": _read_dyn_bytes(pbuf, _read_uint(pbuf, 0)).decode("utf-8"),
            "model_version": _read_dyn_bytes(pbuf, _read_uint(pbuf, 1)).decode("utf-8"),
            "context_hash": _read_bytes32(pbuf, 2),
            "payload": _read_dyn_bytes(pbuf, _read_uint(pbuf, 3)),
            "action_type": _read_bytes32(pbuf, 4),
            "is_write_action": _read_uint(pbuf, 5) != 0,
            "risk_score": _read_uint(pbuf, 6),
            "evidence_refs": _read_bytes32_array(pbuf, _read_uint(pbuf, 7)),
            "evidence_coverage": _read_uint(pbuf, 8),
            "pii_exposed": _read_uint(pbuf, 9) != 0,
            "consent_scope": _read_bytes32(pbuf, 10),
            "pubkey": "0x" + _read_dyn_bytes(pbuf, _read_uint(pbuf, 11)).hex(),
            "signature_scheme": _read_bytes32(pbuf, 12),
        }
        return proposal, sig_bytes

    def _evaluate_proposal(self, proposal: dict[str, Any], signature: bytes) -> dict[str, Any]:
        empty_safety = {
            "approved": False,
            "reason_code": ZERO_BYTES32,
            "veto_hash": ZERO_BYTES32,
            "signature": b"",
            "safety_signer": "0x" + ("00" * 20),
        }

        # G1: Verificação ECDSA secp256k1 + resolução exata de versão de modelo.
        digest = self.compute_signing_digest(proposal["context_hash"], proposal["payload"])
        recovered = _ecrecover_address(digest, signature)
        if recovered is None or recovered.lower() != proposal["pubkey"].lower():
            return self._build_decision(
                proposal, empty_safety, REASON_REJECTED_INVALID_SIGNATURE, ""
            )

        model_key = (proposal["model_name"], proposal["model_version"])
        if model_key not in self.registered_models:
            return self._build_decision(
                proposal, empty_safety, REASON_REJECTED_INVALID_SIGNATURE, ""
            )
        exact_version = proposal["model_version"]

        # G2: SafetyPlane (veto assinado não sobrescrevível ou falha indeterminada).
        if proposal["action_type"] == self.indeterminate_action_hash:
            return self._build_decision(
                proposal, empty_safety, REASON_REJECTED_INDETERMINATE, exact_version
            )

        veto_reason: str | None = None
        if proposal["risk_score"] > self.safety_max_risk_score:
            veto_reason = keccak256_hex(b"SAFETY_VETO_RISK_EXCEEDED")
        elif proposal["action_type"] not in self.safety_allowed_actions:
            veto_reason = keccak256_hex(b"SAFETY_VETO_ACTION_NOT_ALLOWED")
        elif proposal["pii_exposed"] and proposal["consent_scope"] == ZERO_BYTES32:
            veto_reason = keccak256_hex(b"SAFETY_VETO_PII_WITHOUT_CONSENT")

        if veto_reason is not None:
            veto_hash = keccak256_hex(
                encode_tuple(
                    [
                        (True, _enc_string("SAFETY_VETO")),
                        (False, _enc_uint(self.chain_id)),
                        (False, _enc_address(self.gate_address)),
                        (True, _enc_string(proposal["model_name"])),
                        (True, _enc_string(proposal["model_version"])),
                        (False, _enc_bytes32(proposal["context_hash"])),
                        (False, _enc_bytes32(proposal["action_type"])),
                        (False, _enc_uint(proposal["risk_score"])),
                        (False, _enc_bool(proposal["pii_exposed"])),
                        (False, _enc_bytes32(proposal["consent_scope"])),
                        (False, _enc_bytes32(veto_reason)),
                    ]
                )
            )
            safety_decision = {
                "approved": False,
                "reason_code": REASON_REJECTED_SAFETY_VETO,
                "veto_hash": veto_hash,
                "signature": b"SAFETY_VETO_SEAL:" + bytes.fromhex(veto_hash[2:]),
                "safety_signer": SAFETY_SIGNER_ADDRESS,
            }
            return self._build_decision(
                proposal, safety_decision, REASON_REJECTED_SAFETY_VETO, exact_version
            )

        safety_decision = {
            "approved": True,
            "reason_code": REASON_APPROVED,
            "veto_hash": ZERO_BYTES32,
            "signature": b"",
            "safety_signer": SAFETY_SIGNER_ADDRESS,
        }

        # G3: Política de risco e allowlist de ações de escrita.
        if proposal["risk_score"] > self.gate_max_risk_score or (
            proposal["is_write_action"]
            and proposal["action_type"] not in self.gate_allowed_write_actions
        ):
            return self._build_decision(
                proposal, safety_decision, REASON_REJECTED_POLICY_VIOLATION, exact_version
            )

        # G4: Evidências obrigatórias e cobertura mínima.
        if (
            len(proposal["evidence_refs"]) < self.min_evidence_refs
            or proposal["evidence_coverage"] < self.min_evidence_coverage
        ):
            return self._build_decision(
                proposal, safety_decision, REASON_REJECTED_INSUFFICIENT_EVIDENCE, exact_version
            )

        return self._build_decision(proposal, safety_decision, REASON_APPROVED, exact_version)

    def _build_decision(
        self,
        proposal: dict[str, Any],
        safety: dict[str, Any],
        decision_code: str,
        exact_version: str,
    ) -> dict[str, Any]:
        receipt_hash = keccak256_hex(
            encode_tuple(
                [
                    (False, _enc_uint(self.chain_id)),
                    (False, _enc_address(self.gate_address)),
                    (True, _enc_string(proposal["model_name"])),
                    (True, _enc_string(exact_version)),
                    (False, _enc_bytes32(self.policy_id)),
                    (True, _enc_string(self.policy_version)),
                    (False, _enc_bytes32(proposal["context_hash"])),
                    (False, _enc_uint(proposal["evidence_coverage"])),
                    (False, _enc_uint(proposal["risk_score"])),
                    (False, _enc_bool(safety["approved"])),
                    (False, _enc_bytes32(safety["reason_code"])),
                    (False, _enc_bytes32(safety["veto_hash"])),
                    (False, _enc_bytes32(decision_code)),
                ]
            )
        )
        return {
            "approved": decision_code == REASON_APPROVED,
            "reason_code": decision_code,
            "model_name": proposal["model_name"],
            "model_version": exact_version,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "context_hash": proposal["context_hash"],
            "evidence_coverage": proposal["evidence_coverage"],
            "risk_score": proposal["risk_score"],
            "safety": safety,
            "decision_code": decision_code,
            "receipt_hash": receipt_hash,
        }

    def _encode_safety(self, safety: dict[str, Any]) -> bytes:
        return encode_tuple(
            [
                (False, _enc_bool(safety["approved"])),
                (False, _enc_bytes32(safety["reason_code"])),
                (False, _enc_bytes32(safety["veto_hash"])),
                (True, _enc_bytes(safety["signature"])),
                (False, _enc_address(safety["safety_signer"])),
            ]
        )

    def _encode_gate_decision(self, decision: dict[str, Any]) -> str:
        sealed = encode_tuple(
            [
                (True, _enc_string(decision["model_name"])),
                (True, _enc_string(decision["model_version"])),
                (False, _enc_bytes32(decision["policy_id"])),
                (True, _enc_string(decision["policy_version"])),
                (False, _enc_bytes32(decision["context_hash"])),
                (False, _enc_uint(decision["evidence_coverage"])),
                (False, _enc_uint(decision["risk_score"])),
                (True, self._encode_safety(decision["safety"])),
                (False, _enc_bytes32(decision["decision_code"])),
                (False, _enc_bytes32(decision["receipt_hash"])),
            ]
        )
        gate = encode_tuple(
            [
                (False, _enc_bool(decision["approved"])),
                (False, _enc_bytes32(decision["reason_code"])),
                (True, sealed),
            ]
        )
        # Retorno ABI de struct dinâmica começa com offset 0x20.
        return "0x" + (_enc_uint(32) + gate).hex()

    def _encode_receipt_sealed_log_data(self, decision: dict[str, Any]) -> str:
        encoded = encode_tuple(
            [
                (True, _enc_string(decision["model_name"])),
                (True, _enc_string(decision["model_version"])),
                (False, _enc_bytes32(decision["policy_id"])),
                (True, _enc_string(decision["policy_version"])),
                (False, _enc_uint(decision["evidence_coverage"])),
                (False, _enc_uint(decision["risk_score"])),
                (True, self._encode_safety(decision["safety"])),
            ]
        )
        return "0x" + encoded.hex()

    def handle_rpc(self, method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(self.chain_id)
        if method == "eth_blockNumber":
            with self._lock:
                return hex(self._block_number)

        if method == "eth_call":
            tx = params[0]
            raw_data = str(tx.get("data", "0x"))
            calldata = bytes.fromhex(raw_data[2:] if raw_data.startswith("0x") else raw_data)
            selector = calldata[:4]
            if selector == self.compute_digest_selector:
                body = calldata[4:]
                context_hash = _read_bytes32(body, 0)
                payload = _read_dyn_bytes(body, _read_uint(body, 1))
                return self.compute_signing_digest(context_hash, payload)
            if selector == self.evaluate_selector:
                proposal, sig = self._decode_evaluate_calldata(calldata)
                decision = self._evaluate_proposal(proposal, sig)
                return self._encode_gate_decision(decision)
            raise ValueError(f"Seletor não suportado em eth_call: 0x{selector.hex()}")

        if method == "eth_sendTransaction":
            tx = params[0]
            raw_data = str(tx.get("data", "0x"))
            calldata = bytes.fromhex(raw_data[2:] if raw_data.startswith("0x") else raw_data)
            if calldata[:4] != self.evaluate_selector:
                raise ValueError("Transação deve invocar ActionGate.evaluate")
            proposal, sig = self._decode_evaluate_calldata(calldata)
            decision = self._evaluate_proposal(proposal, sig)
            with self._lock:
                self._block_number += 1
                block_num = self._block_number
                tx_hash = keccak256_hex(f"anvil-tx:{block_num}:{decision['receipt_hash']}".encode())
                log_entry = {
                    "address": self.gate_address,
                    "blockNumber": hex(block_num),
                    "transactionHash": tx_hash,
                    "logIndex": "0x0",
                    "topics": [
                        self.receipt_sealed_topic0,
                        decision["receipt_hash"],
                        decision["context_hash"],
                        decision["decision_code"],
                    ],
                    "data": self._encode_receipt_sealed_log_data(decision),
                }
                self._logs.append(log_entry)
                self._tx_receipts[tx_hash] = {
                    "transactionHash": tx_hash,
                    "blockNumber": hex(block_num),
                    "status": "0x1",
                    "to": self.gate_address,
                    "logs": [log_entry],
                }
            return tx_hash

        if method == "eth_getTransactionReceipt":
            tx_hash = str(params[0]).lower()
            with self._lock:
                return self._tx_receipts.get(tx_hash)

        if method == "eth_getLogs":
            flt = params[0] if params else {}
            addr = str(flt.get("address", "")).lower() or None
            from_block = int(str(flt.get("fromBlock", "0x0")), 16) if flt.get("fromBlock") else 0
            to_block = (
                int(str(flt["toBlock"]), 16)
                if flt.get("toBlock") and flt["toBlock"] != "latest"
                else None
            )
            topics_filter = flt.get("topics") or []
            matched: list[dict[str, Any]] = []
            with self._lock:
                for log in self._logs:
                    blk = int(log["blockNumber"], 16)
                    if blk < from_block:
                        continue
                    if to_block is not None and blk > to_block:
                        continue
                    if addr and log["address"].lower() != addr:
                        continue
                    topic_ok = True
                    for idx, expected in enumerate(topics_filter):
                        if expected is None:
                            continue
                        if (
                            idx >= len(log["topics"])
                            or log["topics"][idx].lower() != str(expected).lower()
                        ):
                            topic_ok = False
                            break
                    if topic_ok:
                        matched.append(log)
            return matched

        raise ValueError(f"Método JSON-RPC não suportado: {method}")


@dataclass(frozen=True)
class RealAnvilDeployment:
    """Instância real do processo `anvil` com contratos AGI-N1 implantados via `DeployLocal.s.sol`."""

    rpc_url: str
    verifier_address: str
    version_registry_address: str
    safety_plane_address: str
    gate_address: str
    indeterminate_gate_address: str


def _find_foundry_bin(name: str) -> str:
    found = shutil.which(name)
    if found:
        return found
    candidate = Path.home() / ".foundry" / "bin" / name
    if candidate.is_file():
        return str(candidate)
    raise RuntimeError(
        f"Binário Foundry obrigatório não encontrado no PATH ou ~/.foundry/bin: {name}"
    )


def _find_arkhe_chain_agi_n1_dir() -> Path:
    env_dir = os.environ.get("ARKHE_CHAIN_DIR")
    candidates = [
        Path(env_dir) / "contracts" / "agi-n1" if env_dir else None,
        REPO_ROOT.parent / "arkhe-chain" / "contracts" / "agi-n1",
    ]
    for candidate in candidates:
        if candidate is not None and (candidate / "script" / "DeployLocal.s.sol").is_file():
            return candidate
    raise RuntimeError(
        "Diretório arkhe-chain/contracts/agi-n1 não encontrado; defina ARKHE_CHAIN_DIR."
    )


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _rpc_call(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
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


def _send_and_wait_tx(
    rpc_url: str,
    *,
    sender: str,
    to: str | None,
    data: str,
    gas: str = "0x5b8d80",
) -> dict[str, Any]:
    tx: dict[str, Any] = {"from": sender, "data": data, "gas": gas}
    if to is not None:
        tx["to"] = to
    tx_hash = _rpc_call(rpc_url, "eth_sendTransaction", [tx])
    receipt = None
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        receipt = _rpc_call(rpc_url, "eth_getTransactionReceipt", [tx_hash])
        if receipt is not None:
            break
        time.sleep(0.002)
    if not isinstance(receipt, dict) or receipt.get("status") != "0x1":
        raise RuntimeError(f"Transação falhou no Anvil real: tx_hash={tx_hash}, receipt={receipt}")
    return receipt


def _fn_selector(signature: str) -> bytes:
    return keccak256(signature.encode("utf-8"))[:4]


def _start_real_anvil_deployment() -> tuple[subprocess.Popen[str], RealAnvilDeployment]:
    anvil_bin = _find_foundry_bin("anvil")
    forge_bin = _find_foundry_bin("forge")
    agi_n1_dir = _find_arkhe_chain_agi_n1_dir()
    port = _free_tcp_port()
    rpc_url = f"http://127.0.0.1:{port}"

    proc = subprocess.Popen(
        [
            anvil_bin,
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--chain-id",
            str(CHAIN_ID),
            "--silent",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 15.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr_text = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"Processo anvil encerrou inesperadamente: {stderr_text}")
        try:
            chain_id_hex = _rpc_call(rpc_url, "eth_chainId", [], timeout_secs=1.0)
            if int(str(chain_id_hex), 16) == CHAIN_ID:
                break
        except Exception:
            time.sleep(0.05)
    else:
        proc.terminate()
        raise RuntimeError(f"Timeout aguardando Anvil real em {rpc_url}")

    deploy = subprocess.run(
        [
            forge_bin,
            "script",
            "script/DeployLocal.s.sol:DeployLocal",
            "--rpc-url",
            rpc_url,
            "--broadcast",
        ],
        cwd=agi_n1_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if deploy.returncode != 0:
        proc.terminate()
        raise RuntimeError(
            f"Falha ao implantar DeployLocal.s.sol no Anvil real:\nSTDOUT:\n{deploy.stdout}\nSTDERR:\n{deploy.stderr}"
        )

    combined_out = f"{deploy.stdout}\n{deploy.stderr}"
    addr_patterns = {
        "verifier": r"verifier:\s+contract ECDSAVerifier\s+(0x[0-9a-fA-F]{40})",
        "version_registry": r"versionRegistry:\s+contract ModelVersionRegistry\s+(0x[0-9a-fA-F]{40})",
        "safety_plane": r"safetyPlane:\s+contract AgiN1SafetyPlane\s+(0x[0-9a-fA-F]{40})",
        "gate": r"gate:\s+contract AgiN1ActionGate\s+(0x[0-9a-fA-F]{40})",
    }
    addrs: dict[str, str] = {}
    for key, pat in addr_patterns.items():
        match = re.search(pat, combined_out)
        if not match:
            proc.terminate()
            raise RuntimeError(f"Endereço {key} não encontrado na saída de DeployLocal.s.sol")
        addrs[key] = match.group(1).lower()

    admin_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)

    # Registra e promove o modelo padrão do copiloto N1 no ModelVersionRegistry real.
    reg_calldata = (
        "0x"
        + (
            _fn_selector("registerModel(string,string,address)")
            + encode_tuple(
                [
                    (True, _enc_string(DEFAULT_MODEL_NAME)),
                    (True, _enc_string(DEFAULT_MODEL_VERSION)),
                    (False, _enc_address("0x0000000000000000000000000000000000002001")),
                ]
            )
        ).hex()
    )
    _send_and_wait_tx(rpc_url, sender=admin_addr, to=addrs["version_registry"], data=reg_calldata)

    promote_calldata = (
        "0x"
        + (
            _fn_selector("promote(string,string)")
            + encode_tuple(
                [
                    (True, _enc_string(DEFAULT_MODEL_NAME)),
                    (True, _enc_string(DEFAULT_MODEL_VERSION)),
                ]
            )
        ).hex()
    )
    _send_and_wait_tx(
        rpc_url, sender=admin_addr, to=addrs["version_registry"], data=promote_calldata
    )

    # Configura allowlists do SafetyPlane e do AgiN1ActionGate para o workload M3/M5.
    for action_name in ("reset_session_token", "override_billing_tier"):
        allow_sp_data = (
            "0x"
            + (
                _fn_selector("setActionTypeAllowed(bytes32,bool)")
                + encode_tuple(
                    [
                        (False, _enc_bytes32(keccak256_hex(action_name.encode("utf-8")))),
                        (False, _enc_bool(True)),
                    ]
                )
            ).hex()
        )
        _send_and_wait_tx(rpc_url, sender=admin_addr, to=addrs["safety_plane"], data=allow_sp_data)

    allow_write_data = (
        "0x"
        + (
            _fn_selector("setWriteActionAllowed(bytes32,bool)")
            + encode_tuple(
                [
                    (False, _enc_bytes32(keccak256_hex(b"reset_session_token"))),
                    (False, _enc_bool(True)),
                ]
            )
        ).hex()
    )
    _send_and_wait_tx(rpc_url, sender=admin_addr, to=addrs["gate"], data=allow_write_data)

    # Implanta uma segunda instância real de AgiN1ActionGate apontando para um SafetyPlane sem bytecode
    # para validar REJECTED_INDETERMINATE fail-closed diretamente no bytecode Solidity em Anvil real.
    gate_artifact = json.loads(
        (agi_n1_dir / "out" / "AgiN1ActionGate.sol" / "AgiN1ActionGate.json").read_text(
            encoding="utf-8"
        )
    )
    bytecode_hex = str(gate_artifact["bytecode"]["object"])
    if bytecode_hex.startswith("0x"):
        bytecode_hex = bytecode_hex[2:]
    ctor_args = encode_tuple(
        [
            (False, _enc_address(addrs["verifier"])),
            (False, _enc_address(addrs["version_registry"])),
            (False, _enc_address("0x000000000000000000000000000000000000dead")),
            (False, _enc_bytes32(keccak256_hex(b"agi-n1-policy-stage0"))),
            (True, _enc_string("0.1.0")),
            (False, _enc_uint(5000)),
            (False, _enc_uint(8000)),
            (False, _enc_uint(1)),
        ]
    )
    indeterminate_receipt = _send_and_wait_tx(
        rpc_url,
        sender=admin_addr,
        to=None,
        data="0x" + bytecode_hex + ctor_args.hex(),
    )
    indeterminate_gate = str(indeterminate_receipt["contractAddress"]).lower()

    return proc, RealAnvilDeployment(
        rpc_url=rpc_url,
        verifier_address=addrs["verifier"],
        version_registry_address=addrs["version_registry"],
        safety_plane_address=addrs["safety_plane"],
        gate_address=addrs["gate"],
        indeterminate_gate_address=indeterminate_gate,
    )


@pytest.fixture(scope="module")
def real_anvil_deployment() -> RealAnvilDeployment:
    """Inicia processo `anvil` real e implanta os contratos AGI-N1 via `DeployLocal.s.sol`."""
    proc, deployment = _start_real_anvil_deployment()
    try:
        yield deployment
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


@pytest.fixture()
def fake_anvil_rpc_url() -> str:
    """Servidor HTTP JSON-RPC fake legado (usado apenas no teste de contrato parametrizado antes do Passo 5)."""
    node = LocalAnvilActionGateNode()

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            req = json.loads(raw.decode("utf-8"))
            req_id = req.get("id", 1)
            try:
                result = node.handle_rpc(req["method"], req.get("params") or [])
                resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
            except Exception as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(exc)},
                }
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def anvil_rpc_url(real_anvil_deployment: RealAnvilDeployment) -> str:
    """Retorna a URL JSON-RPC do processo `anvil` real implantado via `DeployLocal.s.sol`."""
    return real_anvil_deployment.rpc_url


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    rank = max(0, min(len(sorted_values) - 1, math.ceil((pct / 100.0) * len(sorted_values)) - 1))
    return sorted_values[rank]


def test_abi_integrity_and_no_solidity_duplication(tmp_path: Path) -> None:
    """Confirma ABI JSON válida (`agi-n1-abi-v1`), `manifest.json` íntegro e ausência de cópias `.sol`."""
    bundle = load_action_gate_abi()
    assert bundle["schema_version"] == "agi-n1-abi-v1"
    assert bundle["contract"] == "AgiN1ActionGate"
    assert len(bundle["abi_sha256"]) == 64
    assert len(bundle["file_sha256"]) == 64
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluate" in bundle["selectors"]
    assert "ReceiptSealed" in bundle["event_topics"]
    assert "ReceiptComplianceSealed" in bundle["event_topics"]

    abi_dir = REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "copilot" / "abi"
    manifest = json.loads((abi_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "agi-n1-abi-v1"
    entry = manifest["contracts"]["AgiN1ActionGate"]
    assert entry["file"] == "AgiN1ActionGate.json"
    assert entry["abi_sha256"] == bundle["abi_sha256"]
    assert entry["file_sha256"] == bundle["file_sha256"]

    # Adulteração em manifest.json deve ser rejeitada pelo loader.
    tampered_abi = tmp_path / "AgiN1ActionGate.json"
    tampered_abi.write_bytes((abi_dir / "AgiN1ActionGate.json").read_bytes())
    tampered_manifest = tmp_path / "manifest.json"
    bad_manifest = json.loads((abi_dir / "manifest.json").read_text(encoding="utf-8"))
    bad_manifest["contracts"]["AgiN1ActionGate"]["file_sha256"] = "0" * 64
    tampered_manifest.write_text(json.dumps(bad_manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="file_sha256"):
        load_action_gate_abi(tampered_abi, tampered_manifest)

    obsolete_abi = (
        REPO_ROOT / "packages" / "agi-core" / "agi_core" / "abi" / "AgiN1ActionGate.abi.json"
    )
    assert not obsolete_abi.exists(), f"Cópia obsoleta ainda presente: {obsolete_abi}"

    forbidden_sol = [
        p
        for p in REPO_ROOT.rglob("*.sol")
        if p.name
        in {"ActionGate.sol", "AgiN1ActionGate.sol", "SafetyPlane.sol", "AgiN1SafetyPlane.sol"}
        and "archive" not in p.parts
    ]
    assert forbidden_sol == [], f"Cópias proibidas de Solidity encontradas: {forbidden_sol}"


@pytest.mark.parametrize("backend_kind", ["fake", "real_anvil"])
def test_contract_compute_digest_evaluate_and_receipt_sealed_parity(
    backend_kind: str,
    fake_anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
) -> None:
    """Teste de contrato parametrizado executando computeSigningDigest, evaluate e ReceiptSealed em fake e Anvil real."""
    if backend_kind == "fake":
        rpc_url = fake_anvil_rpc_url
        gate_address = GATE_ADDRESS
    else:
        rpc_url = real_anvil_deployment.rpc_url
        gate_address = real_anvil_deployment.gate_address

    abi_bundle = load_action_gate_abi()
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=909)
    proposal = backend.generate_proposal("approved")

    digest_calldata = encode_compute_signing_digest_calldata(
        proposal.context_hash,
        proposal.payload,
        abi_bundle["selectors"]["computeSigningDigest"],
    )
    digest_hex = _rpc_call(
        rpc_url, "eth_call", [{"to": gate_address, "data": digest_calldata}, "latest"]
    )
    assert isinstance(digest_hex, str) and len(digest_hex) == 66

    sig = sign_digest_secp256k1(ANVIL_ACCOUNT0_PRIVATE_KEY, digest_hex)
    eval_calldata = encode_evaluate_calldata(proposal, sig, abi_bundle["selectors"]["evaluate"])
    eval_raw = _rpc_call(
        rpc_url,
        "eth_call",
        [{"from": signer_addr, "to": gate_address, "data": eval_calldata}, "latest"],
    )
    assert isinstance(eval_raw, str) and eval_raw.startswith("0x") and len(eval_raw) > 2

    receipt = _send_and_wait_tx(rpc_url, sender=signer_addr, to=gate_address, data=eval_calldata)
    receipt_sealed_topic0 = abi_bundle["event_topics"]["ReceiptSealed"]
    matching_logs = [
        log
        for log in receipt.get("logs", [])
        if log.get("address", "").lower() == gate_address
        and log.get("topics")
        and str(log["topics"][0]).lower() == receipt_sealed_topic0
    ]
    assert len(matching_logs) == 1
    assert str(matching_logs[0]["topics"][2]).lower() == proposal.context_hash
    assert str(matching_logs[0]["topics"][3]).lower() == REASON_APPROVED


def test_consumer_seam_14_field_receipt_and_fail_closed_on_real_anvil(
    real_anvil_deployment: RealAnvilDeployment,
    tmp_path: Path,
) -> None:
    """Teste de costura no consumidor (ActionGateCopilotClient e verify_proposal_receipt.py) sobre Anvil real."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=919)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_deployment.rpc_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    proposal = backend.generate_proposal("approved")
    outcome = client.propose_and_deliver(proposal)

    rec = outcome.receipt
    assert rec.approved is True
    assert rec.decision_code == REASON_APPROVED
    assert rec.consent_scope == proposal.consent_scope
    assert rec.pii_commitment != ZERO_BYTES32
    assert rec.regulatory_trail_hash != ZERO_BYTES32
    expected_pinned_model_id = keccak256_hex(
        encode_tuple(
            [
                (True, _enc_string(DEFAULT_MODEL_NAME)),
                (True, _enc_string(DEFAULT_MODEL_VERSION)),
            ]
        )
    )
    assert rec.pinned_model_id == expected_pinned_model_id

    # Validação do recibo real de 14 campos via scripts/verify_proposal_receipt.py isolado.
    receipt_file = tmp_path / "real_anvil_14_fields.json"
    receipt_file.write_text(json.dumps(rec.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            "--receipt",
            str(receipt_file),
            "--rpc-url",
            real_anvil_deployment.rpc_url,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Verificador falhou no recibo real de 14 campos: {proc.stderr}"
    assert "agi_core.copilot_loaded=False" in proc.stdout

    # Adulteração em qualquer um dos 4 novos campos deve falhar fail-closed.
    for field_name in (
        "consent_scope",
        "pii_commitment",
        "regulatory_trail_hash",
        "pinned_model_id",
    ):
        tampered = rec.to_dict()
        tampered[field_name] = "0x" + ("99" * 32)
        tampered_file = tmp_path / f"tampered_{field_name}.json"
        tampered_file.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        tampered_proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(tampered_file),
                "--rpc-url",
                real_anvil_deployment.rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert tampered_proc.returncode != 0, (
            f"Verificador deveria falhar ao adulterar {field_name}"
        )

    # Falha fail-closed on-chain (REJECTED_INDETERMINATE) com SafetyPlane indisponível no Anvil real.
    indeterminate_client = ActionGateCopilotClient(
        rpc_url=real_anvil_deployment.rpc_url,
        gate_address=real_anvil_deployment.indeterminate_gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    indet_outcome = indeterminate_client.propose_and_deliver(backend.generate_proposal("approved"))
    assert indet_outcome.receipt.approved is False
    assert indet_outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert indet_outcome.forwarded_to_attendant is False
    assert indet_outcome.human_decision is None


def test_m3_approved_proposal_reaches_attendant_and_records_human_decision(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
) -> None:
    """Fluxo M3 aprovado: proposta assinada passa em G1->G4 no Anvil real e chega ao atendente N1."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=101)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    proposal = backend.generate_proposal("approved")
    delivered: list[str] = []

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        delivered.append(prop.proposal_id)
        return HumanDecision(
            decision_id=f"hd-{prop.proposal_id}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-n1-007",
            accepted=True,
            rationale_code="APPROVED_BY_OPERATOR",
        )

    outcome = client.propose_and_deliver(proposal, attendant_callback=attendant)

    assert outcome.receipt.approved is True
    assert outcome.receipt.decision_code == REASON_APPROVED
    assert outcome.receipt.decision_label == "APPROVED"
    assert outcome.receipt.model_version == DEFAULT_MODEL_VERSION
    assert outcome.forwarded_to_attendant is True
    assert delivered == [proposal.proposal_id]
    assert outcome.human_decision is not None
    assert outcome.human_decision.accepted is True
    assert outcome.human_decision.receipt_hash == outcome.receipt.receipt_hash


def test_rejected_and_indeterminate_proposals_never_reach_attendant(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
) -> None:
    """Nenhuma proposta rejeitada, `SAFETY_VETO` ou `REJECTED_INDETERMINATE` chega ao atendente."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=202)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    indeterminate_client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.indeterminate_gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    attendant_calls = 0

    def attendant_should_not_be_called(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal attendant_calls
        attendant_calls += 1
        raise AssertionError(
            f"Atendente não deveria receber proposta bloqueada: {prop.proposal_id}"
        )

    cases = [
        ("rejected_safety_veto", REASON_REJECTED_SAFETY_VETO, None, client),
        ("indeterminate", REASON_REJECTED_INDETERMINATE, None, indeterminate_client),
        ("rejected_policy", REASON_REJECTED_POLICY_VIOLATION, None, client),
        ("rejected_evidence", REASON_REJECTED_INSUFFICIENT_EVIDENCE, None, client),
        ("rejected_invalid_signature", REASON_REJECTED_INVALID_SIGNATURE, b"\x00" * 65, client),
    ]

    for scenario, expected_code, bad_sig, target_client in cases:
        proposal = backend.generate_proposal(scenario)  # type: ignore[arg-type]
        outcome = target_client.propose_and_deliver(
            proposal,
            attendant_callback=attendant_should_not_be_called,
            override_signature=bad_sig,
        )
        assert outcome.receipt.approved is False
        assert outcome.receipt.decision_code == expected_code
        assert outcome.forwarded_to_attendant is False
        assert outcome.human_decision is None
        if scenario == "rejected_safety_veto":
            assert outcome.receipt.safety_plane_decision.approved is False
            assert outcome.receipt.safety_plane_decision.veto_hash != ZERO_BYTES32

    assert attendant_calls == 0


def test_lgpd_decreto_13135_blocks_plaintext_pii_and_mutable_aliases() -> None:
    """Bloqueia dados pessoais em texto claro no payload e aliases mutáveis de modelo."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    ctx_hash = keccak256_hex(b"ctx:lgpd")
    ev = keccak256_hex(b"ev:lgpd")

    with pytest.raises(ValueError, match="LGPD"):
        N1Proposal(
            proposal_id="prop-pii",
            ticket_ref="TKT-PII-01",
            model_name=DEFAULT_MODEL_NAME,
            model_version=DEFAULT_MODEL_VERSION,
            context_hash=ctx_hash,
            payload=b'{"note":"cliente cpf 123.456.789-00"}',
            action_type="reset_session_token",
            is_write_action=True,
            risk_score=1_000,
            evidence_refs=(ev,),
            evidence_coverage=9_000,
            pii_exposed=False,
            pubkey=signer_addr,
        )

    with pytest.raises(ValueError, match="alias"):
        N1Proposal(
            proposal_id="prop-alias",
            ticket_ref="TKT-ALIAS-01",
            model_name=DEFAULT_MODEL_NAME,
            model_version="latest",
            context_hash=ctx_hash,
            payload=b'{"summary_code":"OK"}',
            action_type="reset_session_token",
            is_write_action=True,
            risk_score=1_000,
            evidence_refs=(ev,),
            evidence_coverage=9_000,
            pii_exposed=False,
            pubkey=signer_addr,
        )


def test_isolated_verifier_validates_and_rejects_tampering(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
    tmp_path: Path,
) -> None:
    """Executa `scripts/verify_proposal_receipt.py` em processo isolado sobre recibos reais do Anvil."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=303)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    approved_outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    veto_outcome = client.propose_and_deliver(backend.generate_proposal("rejected_safety_veto"))

    for name, receipt in (("approved", approved_outcome.receipt), ("veto", veto_outcome.receipt)):
        receipt_file = tmp_path / f"receipt_{name}.json"
        receipt_file.write_text(
            json.dumps(receipt.to_dict(), indent=2, sort_keys=True), encoding="utf-8"
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(receipt_file),
                "--rpc-url",
                anvil_rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, (
            f"Verificador falhou para recibo válido ({name}): {proc.stderr}"
        )
        assert "agi_core.copilot_loaded=False" in proc.stdout

    # Testa adulterações: cada recibo adulterado deve falhar com código != 0.
    tampered_cases = [
        ("bad_hash", {"receipt_hash": "0x" + ("11" * 32)}),
        ("bad_risk", {"risk_score": approved_outcome.receipt.risk_score + 1}),
        ("bad_decision", {"approved": False}),
        ("bad_tx", {"tx_hash": "0x" + ("22" * 32)}),
    ]
    for label, patch in tampered_cases:
        tampered = approved_outcome.receipt.to_dict()
        tampered.update(patch)
        tampered_file = tmp_path / f"tampered_{label}.json"
        tampered_file.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(tampered_file),
                "--rpc-url",
                anvil_rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, f"Verificador deveria falhar para recibo adulterado ({label})"

    # Confirma que carregar `agi_core.copilot` antes do verificador dispara AssertionError.
    isolation_probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import importlib.util, agi_core.copilot; "
                f"spec = importlib.util.spec_from_file_location('v', {str(VERIFIER_SCRIPT)!r}); "
                "mod = importlib.util.module_from_spec(spec); "
                "spec.loader.exec_module(mod)"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert isolation_probe.returncode != 0
    assert "AssertionError" in isolation_probe.stderr


def test_m5_metrics_latency_rejection_and_acceptance_rate(
    anvil_rpc_url: str,
    real_anvil_deployment: RealAnvilDeployment,
    tmp_path: Path,
) -> None:
    """Coleta métricas M5 em Anvil real: p50/p95/p99 <= 100ms, 0% < rejeição < 50% e acceptance_rate > 0.5."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=505)
    client = ActionGateCopilotClient(
        rpc_url=anvil_rpc_url,
        gate_address=real_anvil_deployment.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    workload = backend.generate_m5_workload(count=24)
    outcomes = []
    approved_seen = 0

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        nonlocal approved_seen
        approved_seen += 1
        # Aceitação humana determinística (~87.5% das propostas aprovadas on-chain).
        accepted = (approved_seen % 8) != 0
        return HumanDecision(
            decision_id=f"hd-m5-{approved_seen:03d}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-n1-m5",
            accepted=accepted,
            rationale_code="ACCEPTED_N1" if accepted else "OPERATOR_OVERRIDE_DECLINE",
        )

    for proposal in workload:
        outcome = client.propose_and_deliver(proposal, attendant_callback=attendant)
        outcomes.append(outcome)

    total = len(outcomes)
    rejected = [o for o in outcomes if not o.receipt.approved]
    approved = [o for o in outcomes if o.receipt.approved]

    # Garantia fail-closed: zero propostas rejeitadas chegaram ao atendente ou geraram HumanDecision.
    assert all(not o.forwarded_to_attendant and o.human_decision is None for o in rejected)
    assert all(o.forwarded_to_attendant and o.human_decision is not None for o in approved)

    latencies = sorted(o.latency_ms for o in outcomes)
    p50_ms = _percentile(latencies, 50.0)
    p95_ms = _percentile(latencies, 95.0)
    p99_ms = _percentile(latencies, 99.0)
    rejection_rate = len(rejected) / total
    accepted_count = sum(1 for o in approved if o.human_decision and o.human_decision.accepted)
    acceptance_rate = accepted_count / len(approved)

    report = {
        "total_proposals": total,
        "approved_on_chain": len(approved),
        "rejected_on_chain": len(rejected),
        "p50_ms": round(p50_ms, 3),
        "p95_ms": round(p95_ms, 3),
        "p99_ms": round(p99_ms, 3),
        "rejection_rate": round(rejection_rate, 4),
        "acceptance_rate": round(acceptance_rate, 4),
    }

    assert p50_ms <= 100.0, f"p50 acima do limite M5: {report}"
    assert p95_ms <= 100.0, f"p95 acima do limite M5: {report}"
    assert p99_ms <= 100.0, f"p99 acima do limite M5: {report}"
    assert 0.0 < rejection_rate < 0.50, f"taxa de rejeição fora de (0%, 50%): {report}"
    assert acceptance_rate > 0.50, f"acceptance_rate <= 0.5: {report}"

    # Valida um recibo aprovado do lote M5 com o verificador isolado.
    sample_receipt = tmp_path / "m5_sample_receipt.json"
    sample_receipt.write_text(
        json.dumps(approved[0].receipt.to_dict(), indent=2, sort_keys=True), encoding="utf-8"
    )
    verify_proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            "--receipt",
            str(sample_receipt),
            "--rpc-url",
            anvil_rpc_url,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_proc.returncode == 0, verify_proc.stderr
