"""Dublê unitário HTTP JSON-RPC de `AgiN1GateFacade` (18 campos) restrito a `tests/unit/fakes/`.

Uso permitido exclusivamente em:
- Testes unitários rápidos Nível 1 (`tests/unit/`), sem dependência de Foundry.
- Teste parametrizado de contrato (`tests/test_action_gate_contract_parity.py`) para provar
  paridade bit-a-bit contra o bytecode real `AgiN1GateFacade.sol` de `rafael-arkhe/arkhe-chain`
  em Anvil.

PROIBIDO em cenários M3, M5 ou relatórios oficiais de conformidade/latência.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from agi_core.copilot.mock_backend import DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION
from agi_core.copilot.propose import (
    compute_signer_key,
    encode_tuple,
    load_action_gate_abi,
)
from agi_core.copilot.schemas import (
    FORBIDDEN_MODEL_ALIASES,
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_MODEL_NOT_PINNED,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_REPLAY_NONCE,
    REASON_REJECTED_UNAUTHORIZED_SIGNER,
    REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME,
    REASON_SAFETY_VETO,
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    compute_model_id_keccak256,
    keccak256_hex,
)
from agi_core.receipt_kernel import keccak256

GATE_ADDRESS = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
ANVIL_ACCOUNT0_ADDRESS = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
CHAIN_ID = 31337
CANONICAL_FACADE_ABI_PATH = (
    Path(__file__).resolve().parents[3]
    / "packages"
    / "agi-core"
    / "src"
    / "agi_core"
    / "abi"
    / "AgiN1GateFacade.json"
)

VETO_REASON_PII_WITHOUT_CONSENT = keccak256_hex(b"PII_WITHOUT_CONSENT")
VETO_REASON_UNSANITIZED_PII = keccak256_hex(b"UNSANITIZED_PII")
VETO_REASON_MISSING_HUMAN_OVERSIGHT = keccak256_hex(b"MISSING_HUMAN_OVERSIGHT")
VETO_REASON_MISSING_REGULATORY_TRAIL = keccak256_hex(b"MISSING_REGULATORY_TRAIL")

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


@lru_cache(maxsize=256)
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
    """Dublê unitário HTTP JSON-RPC alinhado à ABI canônica de `AgiN1GateFacade` (18 campos)."""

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
        self.min_evidence_coverage = 7_500
        self.min_evidence_refs = 1

        self.pinned_models: dict[str, str] = {DEFAULT_MODEL_NAME: DEFAULT_MODEL_VERSION}
        self.gate_allowed_write_actions: set[str] = {
            keccak256_hex(b"reset_session_token"),
        }
        self.authorized_signers: set[str] = {
            compute_signer_key(SCHEME_ECDSA_SECP256K1, ANVIL_ACCOUNT0_ADDRESS)
        }
        self.last_nonce: dict[str, int] = {}
        self.permanent_safety_vetos: dict[str, str] = {}

        abi_bundle = load_action_gate_abi(CANONICAL_FACADE_ABI_PATH)
        self.compute_digest_selector: bytes = abi_bundle["selectors"]["computeSigningDigest"]
        self.evaluate_proposal_selector: bytes | None = abi_bundle["selectors"].get(
            "evaluateProposal"
        )
        self.evaluate_with_compliance_selector: bytes = abi_bundle["selectors"][
            "evaluateProposalWithCompliance"
        ]
        self.last_nonce_selector: bytes = abi_bundle["selectors"]["lastNonce"]
        self.policy_id_selector: bytes = abi_bundle["selectors"]["policyId"]
        self.policy_version_selector: bytes = abi_bundle["selectors"]["policyVersion"]
        self.receipt_sealed_topic0: str = abi_bundle["event_topics"]["AgiN1ReceiptSealed"]

        self._lock = threading.Lock()
        self._block_number = 0
        self._tx_receipts: dict[str, dict[str, Any]] = {}
        self._logs: list[dict[str, Any]] = []

    def record_signed_safety_veto(
        self, proposal_hash: str, *, reason_code: str = REASON_SAFETY_VETO
    ) -> str:
        """Registra um veto assinado irreversível idêntico ao `SafetyPlane.recordSignedSafetyVeto`."""
        veto_hash = keccak256_hex(
            encode_tuple(
                [
                    (True, _enc_string("SAFETY_VETO")),
                    (False, _enc_uint(self.chain_id)),
                    (False, _enc_address(self.safety_plane_address)),
                    (False, _enc_bytes32(proposal_hash)),
                    (False, _enc_bytes32(reason_code)),
                ]
            )
        )
        self.permanent_safety_vetos[proposal_hash.lower()] = veto_hash
        return veto_hash

    def compute_signing_digest(self, proposal: dict[str, Any], compliance: dict[str, Any]) -> str:
        evidence_packed = b"".join(_enc_bytes32(ref) for ref in proposal["evidence_refs"])
        proposal_fields_hash = keccak256_hex(
            encode_tuple(
                [
                    (False, _enc_bytes32(proposal["proposal_hash"])),
                    (False, _enc_bytes32(proposal["model_id"])),
                    (False, _enc_bytes32(keccak256_hex(proposal["model_name"].encode("utf-8")))),
                    (False, _enc_bytes32(keccak256_hex(proposal["model_version"].encode("utf-8")))),
                    (False, _enc_bytes32(proposal["context_hash"])),
                    (False, _enc_bytes32(keccak256_hex(proposal["payload"]))),
                    (False, _enc_bytes32(proposal["action_type"])),
                    (False, _enc_uint(proposal["risk_score"])),
                    (False, _enc_bool(proposal["is_write_action"])),
                    (False, _enc_bytes32(keccak256_hex(evidence_packed))),
                    (False, _enc_uint(proposal["evidence_coverage"])),
                    (False, _enc_bytes32(keccak256_hex(proposal["pubkey_bytes"]))),
                    (False, _enc_bytes32(proposal["signature_scheme"])),
                    (False, _enc_uint(proposal["nonce"])),
                ]
            )
        )
        compliance_fields_hash = keccak256_hex(
            encode_tuple(
                [
                    (False, _enc_bytes32(compliance["consent_scope"])),
                    (False, _enc_bytes32(compliance["pii_commitment"])),
                    (False, _enc_bytes32(compliance["regulatory_trail_hash"])),
                    (False, _enc_bool(compliance["pii_exposed"])),
                    (False, _enc_bool(compliance["pii_sanitized"])),
                    (False, _enc_bool(compliance["decree13135_human_oversight"])),
                    (False, _enc_bool(compliance["lgpd_anonymization_opinion"])),
                ]
            )
        )
        domain = keccak256_hex(b"AGI_N1_COMPLIANCE_PROPOSAL_V2")
        return keccak256_hex(
            encode_tuple(
                [
                    (False, _enc_bytes32(domain)),
                    (False, _enc_uint(self.chain_id)),
                    (False, _enc_address(self.gate_address)),
                    (False, _enc_bytes32(self.policy_id)),
                    (False, _enc_bytes32(proposal_fields_hash)),
                    (False, _enc_bytes32(compliance_fields_hash)),
                ]
            )
        )

    def _decode_proposal_tuple(self, pbuf: bytes) -> dict[str, Any]:
        pubkey_bytes = _read_dyn_bytes(pbuf, _read_uint(pbuf, 11))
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
            "pubkey_bytes": pubkey_bytes,
            "pubkey": "0x" + pubkey_bytes.hex(),
            "signature_scheme": _read_bytes32(pbuf, 12),
            "nonce": _read_uint(pbuf, 13),
        }

    def _decode_evaluate_proposal_calldata(self, calldata: bytes) -> tuple[dict[str, Any], bytes]:
        body = calldata[4:]
        prop_offset = _read_uint(body, 0)
        sig_offset = _read_uint(body, 1)
        proposal = self._decode_proposal_tuple(body[prop_offset:])
        sig_bytes = _read_dyn_bytes(body, sig_offset)
        return proposal, sig_bytes

    def _decode_compliance_fields(self, body: bytes, start_word: int = 1) -> dict[str, Any]:
        bool_words = [
            _read_uint(body, start_word + 3),
            _read_uint(body, start_word + 4),
            _read_uint(body, start_word + 5),
            _read_uint(body, start_word + 6),
        ]
        if any(val not in (0, 1) for val in bool_words):
            raise ValueError(
                "Calldata ABI inválido em ComplianceContext: campos booleanos devem ser 0 ou 1"
            )
        return {
            "consent_scope": _read_bytes32(body, start_word),
            "pii_commitment": _read_bytes32(body, start_word + 1),
            "regulatory_trail_hash": _read_bytes32(body, start_word + 2),
            "pii_exposed": bool_words[0] == 1,
            "pii_sanitized": bool_words[1] == 1,
            "decree13135_human_oversight": bool_words[2] == 1,
            "lgpd_anonymization_opinion": bool_words[3] == 1,
        }

    def _decode_compute_signing_digest_calldata(
        self, calldata: bytes
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        body = calldata[4:]
        if len(body) < 8 * 32:
            raise ValueError(
                "Calldata truncado em computeSigningDigest(Proposal,ComplianceContext): "
                "esperadas ao menos 8 palavras de cabeçalho"
            )
        prop_offset = _read_uint(body, 0)
        if prop_offset < 8 * 32 or prop_offset >= len(body):
            raise ValueError(
                "Calldata incompatível com computeSigningDigest(Proposal,ComplianceContext): "
                f"offset de Proposal inválido ({prop_offset}); tupla única rejeitada"
            )
        compliance = self._decode_compliance_fields(body, start_word=1)
        proposal = self._decode_proposal_tuple(body[prop_offset:])
        return proposal, compliance

    def _decode_evaluate_with_compliance_calldata(
        self, calldata: bytes
    ) -> tuple[dict[str, Any], dict[str, Any], bytes]:
        body = calldata[4:]
        prop_offset = _read_uint(body, 0)
        compliance = self._decode_compliance_fields(body, start_word=1)
        sig_offset = _read_uint(body, 8)
        proposal = self._decode_proposal_tuple(body[prop_offset:])
        sig_bytes = _read_dyn_bytes(body, sig_offset)
        return proposal, compliance, sig_bytes

    def _compute_compliance_veto_hash(
        self, proposal_hash: str, reason_code: str, veto_reason: str
    ) -> str:
        return keccak256_hex(
            encode_tuple(
                [
                    (True, _enc_string("SAFETY_COMPLIANCE_VETO")),
                    (False, _enc_uint(self.chain_id)),
                    (False, _enc_address(self.safety_plane_address)),
                    (False, _enc_bytes32(proposal_hash)),
                    (False, _enc_bytes32(reason_code)),
                    (False, _enc_bytes32(veto_reason)),
                ]
            )
        )

    def _evaluate_proposal(
        self,
        proposal: dict[str, Any],
        compliance: dict[str, Any],
        signature: bytes,
        *,
        enforce_compliance: bool,
        mutate_state: bool,
    ) -> dict[str, Any]:
        # G1: Signatário autorizado, nonce monotônico, assinatura e resolução exata/pinada no ModelRegistry.
        signer_key = keccak256_hex(
            encode_tuple(
                [
                    (False, _enc_bytes32(proposal["signature_scheme"])),
                    (True, _enc_bytes(proposal["pubkey_bytes"])),
                ]
            )
        )
        if signer_key not in self.authorized_signers:
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_UNAUTHORIZED_SIGNER,
                "",
                ZERO_BYTES32,
            )

        if proposal["nonce"] <= self.last_nonce.get(signer_key, 0):
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_REPLAY_NONCE,
                "",
                ZERO_BYTES32,
            )

        if proposal["signature_scheme"] != SCHEME_ECDSA_SECP256K1:
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME,
                "",
                ZERO_BYTES32,
            )

        digest = self.compute_signing_digest(proposal, compliance)
        recovered = _ecrecover_address(digest, signature)
        if (
            len(proposal["pubkey_bytes"]) != 20
            or recovered is None
            or recovered.lower() != proposal["pubkey"].lower()
        ):
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_INVALID_SIGNATURE,
                "",
                ZERO_BYTES32,
            )

        if mutate_state:
            self.last_nonce[signer_key] = proposal["nonce"]

        if (
            not proposal["model_name"]
            or not proposal["model_version"]
            or proposal["model_version"].lower() in FORBIDDEN_MODEL_ALIASES
        ):
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_MODEL_NOT_PINNED,
                "",
                ZERO_BYTES32,
            )

        pinned_ver = self.pinned_models.get(proposal["model_name"])
        if pinned_ver is None or pinned_ver != proposal["model_version"]:
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_MODEL_NOT_PINNED,
                "",
                ZERO_BYTES32,
            )
        exact_version = pinned_ver
        pinned_model_id = compute_model_id_keccak256(proposal["model_name"], exact_version)
        if proposal["model_id"] != ZERO_BYTES32 and proposal["model_id"] != pinned_model_id:
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_MODEL_NOT_PINNED,
                "",
                ZERO_BYTES32,
            )

        # G2: SafetyPlane (fail-closed sem bytecode, SAFETY_VETO assinado e conformidade M6).
        if self.safety_plane_unavailable:
            return self._finalize(
                proposal,
                compliance,
                False,
                ZERO_BYTES32,
                ZERO_BYTES32,
                REASON_REJECTED_INDETERMINATE,
                exact_version,
                pinned_model_id,
            )

        prop_hash = proposal["proposal_hash"].lower()
        if prop_hash in self.permanent_safety_vetos:
            return self._finalize(
                proposal,
                compliance,
                False,
                REASON_SAFETY_VETO,
                self.permanent_safety_vetos[prop_hash],
                REASON_SAFETY_VETO,
                exact_version,
                pinned_model_id,
            )

        if enforce_compliance:
            veto_reason: str | None = None
            if not compliance["decree13135_human_oversight"]:
                veto_reason = VETO_REASON_MISSING_HUMAN_OVERSIGHT
            elif compliance["regulatory_trail_hash"] == ZERO_BYTES32:
                veto_reason = VETO_REASON_MISSING_REGULATORY_TRAIL
            elif compliance["pii_exposed"]:
                if compliance["consent_scope"] == ZERO_BYTES32:
                    veto_reason = VETO_REASON_PII_WITHOUT_CONSENT
                elif (
                    not compliance["pii_sanitized"] or compliance["pii_commitment"] == ZERO_BYTES32
                ):
                    veto_reason = VETO_REASON_UNSANITIZED_PII

            if veto_reason is not None:
                veto_hash = self._compute_compliance_veto_hash(
                    prop_hash, REASON_REJECTED_COMPLIANCE_VIOLATION, veto_reason
                )
                return self._finalize(
                    proposal,
                    compliance,
                    False,
                    REASON_REJECTED_COMPLIANCE_VIOLATION,
                    veto_hash,
                    REASON_REJECTED_COMPLIANCE_VIOLATION,
                    exact_version,
                    pinned_model_id,
                )

        # G3: Política de risco e allowlist de ações de escrita.
        if proposal["risk_score"] > self.gate_max_risk_score or (
            proposal["is_write_action"]
            and proposal["action_type"] not in self.gate_allowed_write_actions
        ):
            return self._finalize(
                proposal,
                compliance,
                True,
                REASON_APPROVED,
                ZERO_BYTES32,
                REASON_REJECTED_POLICY_VIOLATION,
                exact_version,
                pinned_model_id,
            )

        # G4: Evidências obrigatórias e cobertura mínima.
        if (
            len(proposal["evidence_refs"]) == 0
            or len(proposal["evidence_refs"]) < self.min_evidence_refs
            or proposal["evidence_coverage"] < self.min_evidence_coverage
        ):
            return self._finalize(
                proposal,
                compliance,
                True,
                REASON_APPROVED,
                ZERO_BYTES32,
                REASON_REJECTED_INSUFFICIENT_EVIDENCE,
                exact_version,
                pinned_model_id,
            )

        return self._finalize(
            proposal,
            compliance,
            True,
            REASON_APPROVED,
            ZERO_BYTES32,
            REASON_APPROVED,
            exact_version,
            pinned_model_id,
        )

    def _finalize(
        self,
        proposal: dict[str, Any],
        compliance: dict[str, Any],
        safety_approved: bool,
        safety_reason_code: str,
        safety_veto_hash: str,
        decision_code: str,
        exact_version: str,
        pinned_model_id: str,
    ) -> dict[str, Any]:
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
                    (False, _enc_bool(safety_approved)),
                    (False, _enc_bytes32(safety_reason_code)),
                    (False, _enc_bytes32(safety_veto_hash)),
                    (False, _enc_bytes32(decision_code)),
                    (False, _enc_bytes32(compliance["consent_scope"])),
                    (False, _enc_bytes32(compliance["pii_commitment"])),
                    (False, _enc_bytes32(compliance["regulatory_trail_hash"])),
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
            "safety_approved": safety_approved,
            "safety_reason_code": safety_reason_code,
            "safety_veto_hash": safety_veto_hash,
            "decision_code": decision_code,
            "receipt_hash": receipt_hash,
            "consent_scope": compliance["consent_scope"],
            "pii_commitment": compliance["pii_commitment"],
            "regulatory_trail_hash": compliance["regulatory_trail_hash"],
            "pinned_model_id": pinned_model_id,
        }

    def _encode_facade_decision(self, decision: dict[str, Any]) -> str:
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
                (False, _enc_bool(decision["safety_approved"])),
                (False, _enc_bytes32(decision["safety_reason_code"])),
                (False, _enc_bytes32(decision["safety_veto_hash"])),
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
                (False, _enc_bytes32(decision["safety_reason_code"])),
                (False, _enc_bytes32(decision["safety_veto_hash"])),
                (False, _enc_bytes32(decision["consent_scope"])),
                (False, _enc_bytes32(decision["pii_commitment"])),
                (False, _enc_bytes32(decision["regulatory_trail_hash"])),
                (False, _enc_bytes32(decision["pinned_model_id"])),
            ]
        )
        return "0x" + encoded.hex()

    def _default_compliance(self) -> dict[str, Any]:
        return {
            "consent_scope": ZERO_BYTES32,
            "pii_commitment": ZERO_BYTES32,
            "regulatory_trail_hash": ZERO_BYTES32,
            "pii_exposed": False,
            "pii_sanitized": True,
            "decree13135_human_oversight": True,
            "lgpd_anonymization_opinion": False,
        }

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
            if selector == self.last_nonce_selector:
                signer_key = _read_bytes32(calldata[4:], 0)
                with self._lock:
                    val = self.last_nonce.get(signer_key, 0)
                return "0x" + _enc_uint(val).hex()
            if selector == self.policy_id_selector:
                return self.policy_id
            if selector == self.policy_version_selector:
                return "0x" + (_enc_uint(32) + _enc_string(self.policy_version)).hex()
            if selector == self.compute_digest_selector:
                proposal, compliance = self._decode_compute_signing_digest_calldata(calldata)
                return self.compute_signing_digest(proposal, compliance)
            if selector == self.evaluate_proposal_selector:
                proposal, sig = self._decode_evaluate_proposal_calldata(calldata)
                decision = self._evaluate_proposal(
                    proposal,
                    self._default_compliance(),
                    sig,
                    enforce_compliance=False,
                    mutate_state=False,
                )
                return self._encode_facade_decision(decision)
            if selector == self.evaluate_with_compliance_selector:
                proposal, compliance, sig = self._decode_evaluate_with_compliance_calldata(calldata)
                decision = self._evaluate_proposal(
                    proposal,
                    compliance,
                    sig,
                    enforce_compliance=True,
                    mutate_state=False,
                )
                return self._encode_facade_decision(decision)
            raise ValueError(f"Seletor não suportado em eth_call: 0x{selector.hex()}")

        if method == "eth_sendTransaction":
            tx = params[0]
            raw_data = str(tx.get("data", "0x"))
            calldata = bytes.fromhex(raw_data[2:] if raw_data.startswith("0x") else raw_data)
            selector = calldata[:4]
            if selector == self.evaluate_proposal_selector:
                proposal, sig = self._decode_evaluate_proposal_calldata(calldata)
                compliance = self._default_compliance()
                enforce_compliance = False
            elif selector == self.evaluate_with_compliance_selector:
                proposal, compliance, sig = self._decode_evaluate_with_compliance_calldata(calldata)
                enforce_compliance = True
            else:
                raise ValueError(
                    "Transação deve invocar AgiN1GateFacade.evaluateProposal ou evaluateProposalWithCompliance"
                )
            with self._lock:
                decision = self._evaluate_proposal(
                    proposal,
                    compliance,
                    sig,
                    enforce_compliance=enforce_compliance,
                    mutate_state=True,
                )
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

    def submit_copilot_rpc(
        self,
        method: str,
        params: list[Any],
        *,
        actor: str | None = None,
        path: str = "",
        timeout_secs: float | None = None,
    ) -> Any:
        """Implementa `RuntimeHandoffPort` delegando diretamente para `handle_rpc`."""
        _ = (actor, path, timeout_secs)
        return self.handle_rpc(method, params)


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
