"""Dublê unitário HTTP JSON-RPC de `AgiN1ActionGate` (14 campos) restrito a `tests/unit/fakes/`.

Uso permitido exclusivamente em:
- Testes unitários rápidos Nível 1 (`tests/unit/`), sem dependência de Foundry.
- Teste parametrizado de contrato (`tests/test_action_gate_contract_parity.py`) para provar
  paridade bit-a-bit contra o bytecode real de `rafael-arkhe/arkhe-chain` em Anvil.

PROIBIDO em cenários M3, M5 ou relatórios oficiais de conformidade/latência.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from agi_core.copilot.mock_backend import DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION
from agi_core.copilot.propose import encode_tuple, load_action_gate_abi
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    ZERO_BYTES32,
    keccak256,
    keccak256_hex,
)

GATE_ADDRESS = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
SAFETY_SIGNER_ADDRESS = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
CHAIN_ID = 31337
DEFAULT_DECREE_13135_POLICY_DOMAIN = keccak256_hex(
    b"LGPD_13709_2018::DECRETO_13135_2026::HUMAN_OVERSIGHT_REQUIRED"
)

# Parâmetros da curva secp256k1 para verificação ECDSA real (ecrecover) no dublê unitário.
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
    """Dublê unitário HTTP JSON-RPC alinhado à ABI de 14 campos de `AgiN1ActionGate`."""

    def __init__(
        self,
        *,
        gate_address: str = GATE_ADDRESS,
        safety_plane_address: str | None = None,
        safety_plane_unavailable: bool = False,
    ) -> None:
        self.chain_id = CHAIN_ID
        self.gate_address = gate_address.lower()
        self.safety_plane_address = (safety_plane_address or gate_address).lower()
        self.safety_plane_unavailable = safety_plane_unavailable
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
        self.evaluate_selector: bytes = abi_bundle["selectors"]["evaluateProposalWithCompliance"]
        self.receipt_sealed_topic0: str = abi_bundle["event_topics"]["AgiN1ReceiptSealed"]

        self._lock = threading.Lock()
        self._block_number = 0
        self._tx_receipts: dict[str, dict[str, Any]] = {}
        self._logs: list[dict[str, Any]] = []

    def _decode_proposal_tuple(self, pbuf: bytes) -> dict[str, Any]:
        return {
            "proposal_hash": _read_bytes32(pbuf, 0),
            "model_id": _read_bytes32(pbuf, 1),
            "model_name": _read_dyn_bytes(pbuf, _read_uint(pbuf, 2)).decode("utf-8"),
            "model_version": _read_dyn_bytes(pbuf, _read_uint(pbuf, 3)).decode("utf-8"),
            "context_hash": _read_bytes32(pbuf, 4),
            "payload": _read_dyn_bytes(pbuf, _read_uint(pbuf, 5)),
            "action_type": _read_bytes32(pbuf, 6),
            "risk_score": _read_uint(pbuf, 7),
            "is_write_action": _read_uint(pbuf, 8) != 0,
            "evidence_refs": _read_bytes32_array(pbuf, _read_uint(pbuf, 9)),
            "evidence_coverage": _read_uint(pbuf, 10),
            "pubkey": "0x" + _read_dyn_bytes(pbuf, _read_uint(pbuf, 11)).hex(),
            "signature_scheme": _read_bytes32(pbuf, 12),
            "nonce": _read_uint(pbuf, 13),
        }

    def compute_signing_digest(self, proposal: dict[str, Any]) -> str:
        ev_packed = b"".join(_enc_bytes32(r) for r in proposal["evidence_refs"])
        pubkey_bytes = bytes.fromhex(proposal["pubkey"][2:])
        encoded = encode_tuple(
            [
                (False, _enc_uint(self.chain_id)),
                (False, _enc_address(self.gate_address)),
                (False, _enc_bytes32(self.policy_id)),
                (False, _enc_bytes32(proposal["proposal_hash"])),
                (False, _enc_bytes32(proposal["model_id"])),
                (False, _enc_bytes32(keccak256_hex(proposal["model_name"].encode("utf-8")))),
                (False, _enc_bytes32(keccak256_hex(proposal["model_version"].encode("utf-8")))),
                (False, _enc_bytes32(proposal["context_hash"])),
                (False, _enc_bytes32(keccak256_hex(proposal["payload"]))),
                (False, _enc_bytes32(proposal["action_type"])),
                (False, _enc_uint(proposal["risk_score"])),
                (False, _enc_bool(proposal["is_write_action"])),
                (False, _enc_bytes32(keccak256_hex(ev_packed))),
                (False, _enc_uint(proposal["evidence_coverage"])),
                (False, _enc_bytes32(keccak256_hex(pubkey_bytes))),
                (False, _enc_bytes32(proposal["signature_scheme"])),
                (False, _enc_uint(proposal["nonce"])),
            ]
        )
        return keccak256_hex(encoded)

    def _decode_evaluate_calldata(self, calldata: bytes) -> tuple[dict[str, Any], bytes]:
        body = calldata[4:]
        prop_offset = _read_uint(body, 0)
        consent_scope = _read_bytes32(body, 1)
        pii_commitment = _read_bytes32(body, 2)
        regulatory_trail_hash = _read_bytes32(body, 3)
        pii_exposed = _read_uint(body, 4) != 0
        sig_offset = _read_uint(body, 8)
        sig_bytes = _read_dyn_bytes(body, sig_offset)
        proposal = self._decode_proposal_tuple(body[prop_offset:])
        proposal["consent_scope"] = consent_scope
        proposal["pii_commitment"] = pii_commitment
        proposal["regulatory_trail_hash"] = regulatory_trail_hash
        proposal["pii_exposed"] = pii_exposed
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
        digest = self.compute_signing_digest(proposal)
        recovered = _ecrecover_address(digest, signature)
        if recovered is None or recovered.lower() != proposal["pubkey"].lower():
            return self._build_decision(
                proposal, empty_safety, REASON_REJECTED_INVALID_SIGNATURE, "", ZERO_BYTES32
            )

        model_key = (proposal["model_name"], proposal["model_version"])
        if model_key not in self.registered_models:
            return self._build_decision(
                proposal, empty_safety, REASON_REJECTED_INVALID_SIGNATURE, "", ZERO_BYTES32
            )
        exact_version = proposal["model_version"]
        pinned_model_id = keccak256_hex(
            encode_tuple(
                [
                    (True, _enc_string(proposal["model_name"])),
                    (True, _enc_string(exact_version)),
                ]
            )
        )

        # G2: SafetyPlane (veto assinado não sobrescrevível ou falha indeterminada).
        if (
            self.safety_plane_unavailable
            or proposal["action_type"] == self.indeterminate_action_hash
        ):
            return self._build_decision(
                proposal,
                empty_safety,
                REASON_REJECTED_INDETERMINATE,
                exact_version,
                pinned_model_id,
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
                        (False, _enc_address(self.safety_plane_address)),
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
            veto_sig = encode_tuple(
                [
                    (True, _enc_string("SAFETY_VETO_SEAL")),
                    (False, _enc_uint(self.chain_id)),
                    (False, _enc_address(self.safety_plane_address)),
                    (False, _enc_address(SAFETY_SIGNER_ADDRESS)),
                    (False, _enc_bytes32(veto_hash)),
                ]
            )
            safety_decision = {
                "approved": False,
                "reason_code": REASON_REJECTED_SAFETY_VETO,
                "veto_hash": veto_hash,
                "signature": veto_sig,
                "safety_signer": SAFETY_SIGNER_ADDRESS,
            }
            return self._build_decision(
                proposal,
                safety_decision,
                REASON_REJECTED_SAFETY_VETO,
                exact_version,
                pinned_model_id,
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
                proposal,
                safety_decision,
                REASON_REJECTED_POLICY_VIOLATION,
                exact_version,
                pinned_model_id,
            )

        # G4: Evidências obrigatórias e cobertura mínima.
        if (
            len(proposal["evidence_refs"]) < self.min_evidence_refs
            or proposal["evidence_coverage"] < self.min_evidence_coverage
        ):
            return self._build_decision(
                proposal,
                safety_decision,
                REASON_REJECTED_INSUFFICIENT_EVIDENCE,
                exact_version,
                pinned_model_id,
            )

        return self._build_decision(
            proposal, safety_decision, REASON_APPROVED, exact_version, pinned_model_id
        )

    def _build_decision(
        self,
        proposal: dict[str, Any],
        safety: dict[str, Any],
        decision_code: str,
        exact_version: str,
        pinned_model_id: str,
    ) -> dict[str, Any]:
        pii_commitment = proposal["pii_commitment"]
        regulatory_trail_hash = proposal["regulatory_trail_hash"]
        receipt_hash = keccak256_hex(
            encode_tuple(
                [
                    (False, _enc_uint(self.chain_id)),
                    (False, _enc_address(self.gate_address)),
                    (False, _enc_bytes32(proposal["proposal_hash"])),
                    (False, _enc_bytes32(proposal["model_id"])),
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
                    (False, _enc_bytes32(proposal["consent_scope"])),
                    (False, _enc_bytes32(pii_commitment)),
                    (False, _enc_bytes32(regulatory_trail_hash)),
                    (False, _enc_bytes32(pinned_model_id)),
                ]
            )
        )
        return {
            "approved": decision_code == REASON_APPROVED,
            "reason_code": decision_code,
            "proposal_hash": proposal["proposal_hash"],
            "model_id": proposal["model_id"],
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
            "consent_scope": proposal["consent_scope"],
            "pii_commitment": pii_commitment,
            "regulatory_trail_hash": regulatory_trail_hash,
            "pinned_model_id": pinned_model_id,
        }

    def _encode_gate_decision(self, decision: dict[str, Any]) -> str:
        sealed = encode_tuple(
            [
                (False, _enc_bytes32(decision["proposal_hash"])),
                (False, _enc_bytes32(decision["model_id"])),
                (True, _enc_string(decision["model_name"])),
                (True, _enc_string(decision["model_version"])),
                (False, _enc_bytes32(decision["policy_id"])),
                (True, _enc_string(decision["policy_version"])),
                (False, _enc_bytes32(decision["context_hash"])),
                (False, _enc_uint(decision["evidence_coverage"])),
                (False, _enc_uint(decision["risk_score"])),
                (False, _enc_bool(decision["safety"]["approved"])),
                (False, _enc_bytes32(decision["safety"]["reason_code"])),
                (False, _enc_bytes32(decision["safety"]["veto_hash"])),
                (False, _enc_bytes32(decision["decision_code"])),
                (False, _enc_bytes32(decision["receipt_hash"])),
                (False, _enc_bytes32(decision["consent_scope"])),
                (False, _enc_bytes32(decision["pii_commitment"])),
                (False, _enc_bytes32(decision["regulatory_trail_hash"])),
                (False, _enc_bytes32(decision["pinned_model_id"])),
            ]
        )
        gate = encode_tuple(
            [
                (False, _enc_bool(decision["approved"])),
                (False, _enc_bytes32(decision["reason_code"])),
                (True, sealed),
            ]
        )
        return "0x" + (_enc_uint(32) + gate).hex()

    def _encode_receipt_sealed_log_data(self, decision: dict[str, Any]) -> str:
        encoded = encode_tuple(
            [
                (False, _enc_bytes32(decision["model_id"])),
                (True, _enc_string(decision["model_name"])),
                (True, _enc_string(decision["model_version"])),
                (False, _enc_bytes32(decision["policy_id"])),
                (True, _enc_string(decision["policy_version"])),
                (False, _enc_uint(decision["evidence_coverage"])),
                (False, _enc_uint(decision["risk_score"])),
                (False, _enc_bytes32(decision["safety"]["reason_code"])),
                (False, _enc_bytes32(decision["safety"]["veto_hash"])),
                (False, _enc_bytes32(decision["consent_scope"])),
                (False, _enc_bytes32(decision["pii_commitment"])),
                (False, _enc_bytes32(decision["regulatory_trail_hash"])),
                (False, _enc_bytes32(decision["pinned_model_id"])),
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
                prop_offset = _read_uint(body, 0)
                proposal = self._decode_proposal_tuple(body[prop_offset:])
                return self.compute_signing_digest(proposal)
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
                raise ValueError(
                    "Transação deve invocar AgiN1GateFacade.evaluateProposalWithCompliance"
                )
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
                        decision["proposal_hash"],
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


@contextmanager
def serve_local_anvil_double(
    node: LocalAnvilActionGateNode | None = None,
) -> Iterator[tuple[LocalAnvilActionGateNode, str]]:
    """Inicia servidor HTTP JSON-RPC efêmero para `LocalAnvilActionGateNode` em testes unitários."""
    active_node = node or LocalAnvilActionGateNode()

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            req = json.loads(raw.decode("utf-8"))
            req_id = req.get("id", 1)
            try:
                result = active_node.handle_rpc(req["method"], req.get("params") or [])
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
        yield active_node, f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
