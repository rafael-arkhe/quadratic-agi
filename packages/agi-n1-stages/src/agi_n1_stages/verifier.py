"""Verificador externo independente para recibos dos Estágios 0 a 3 e conformidade Marco M6.

INVARIANTE CONSTITUCIONAL:
Este módulo NUNCA importa `agi_core.copilot` e impõe explicitamente
`assert "agi_core.copilot" not in sys.modules` em todas as verificações.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Invariante constitucional no carregamento do módulo: `agi_core.copilot` nunca pode estar carregado.
assert "agi_core.copilot" not in sys.modules, (
    "Violação constitucional: agi_core.copilot não pode estar em sys.modules no verificador externo"
)

from agi_n1_stages.abi_client import AgiN1ABIRegistry  # noqa: E402
from agi_n1_stages.compliance import validate_m6_compliance  # noqa: E402
from agi_n1_stages.safety import detect_raw_pii  # noqa: E402
from agi_n1_stages.telemetry import (  # noqa: E402
    CALIBRATION_STATUS_APPROVED,
    CALIBRATION_STATUS_REJECTED,
    DEFAULT_CALIBRATION_BINS,
    DEFAULT_MAX_BRIER,
    DEFAULT_MAX_ECE,
    DEFAULT_MIN_REACTIVE_DELTA,
    MAX_ESCALATION_RATE_PCT,
    MIN_AHT_REDUCTION_PCT,
    MIN_CALIBRATION_SEEDS,
    MIN_ESCALATION_RATE_PCT,
    CalibrationEpisodeRecord,
    CalibrationVerdict,
)

# Resolve o núcleo canônico stdlib puro `agievm_verifier` fora da árvore `agi_core.copilot`.
_AGIEVM_VERIFIER_SRC = Path(__file__).resolve().parents[4] / "tools" / "agievm_verifier" / "src"
if _AGIEVM_VERIFIER_SRC.is_dir() and str(_AGIEVM_VERIFIER_SRC) not in sys.path:
    sys.path.insert(0, str(_AGIEVM_VERIFIER_SRC))

from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    FORBIDDEN_MODEL_ALIASES as _CANON_FORBIDDEN_MODEL_ALIASES,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    ReceiptV19Fields,
    derive_stage0_decision_fail_closed,
    normalize_bytes32,
    normalize_stage0_decision_label,
    rederive_agi_n1_receipt_hash,
)

VALID_STAGE0_DECISIONS: frozenset[str] = frozenset(
    {
        "APPROVED",
        "REJECTED_INVALID_SIGNATURE",
        "REJECTED_SAFETY_VETO",
        "REJECTED_POLICY_VIOLATION",
        "REJECTED_INSUFFICIENT_EVIDENCE",
        "REJECTED_INDETERMINATE",
    }
)
VALID_MODES: frozenset[str] = frozenset(
    {
        "ASSISTED_FAST_TRACK",
        "GUIDED_DRAFT",
        "VERIFICATION_REQUIRED",
        "HUMAN_ESCALATION",
    }
)
FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(a for a in _CANON_FORBIDDEN_MODEL_ALIASES if a)

# Schema canônico de 19 campos do hash de recibo em `AgiN1GateFacade._finalize`.
AGI_N1_RECEIPT_HASH_FIELDS: tuple[str, ...] = (
    "chain_id",
    "gate_address",
    "proposal_hash",
    "model_id",
    "model_name",
    "model_version",
    "policy_id",
    "policy_version",
    "context_hash",
    "evidence_coverage",
    "risk_score",
    "safety_approved",
    "safety_reason_code",
    "safety_veto_hash",
    "decision_code",
    "consent_scope",
    "pii_commitment",
    "regulatory_trail_hash",
    "pinned_model_id",
)

AGI_N1_RECEIPT_SEALED_SIGNATURE: str = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    "uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)

HUMAN_DECISION_TYPE_TO_INT: dict[str, int] = {
    "APPROVE": 0,
    "EDIT_AND_APPROVE": 1,
    "ESCALATE": 2,
    "REJECT": 3,
}

SCHEME_ECDSA_SECP256K1_LABEL: str = "ECDSA_SECP256K1"

# Constantes Keccak-f[1600] (Ethereum Keccak-256 com padding 0x01) — biblioteca padrão pura.
_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1

# Parâmetros da curva secp256k1 para verificação ECDSA low-s compatível com ECDSAVerifier.sol.
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_HALF_N = _SECP256K1_N >> 1
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
ZERO_BYTES32 = "0x" + "00" * 32
ZERO_ADDRESS = "0x" + "00" * 20


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) sem dependências externas nem `agi_core.copilot`."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : (lane + 1) * 8], "little")
        for rc in _KECCAK_RC:
            c = [
                state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
                for x in range(5)
            ]
            d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ (
                        (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                    )
            state[0] ^= rc

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    return "0x" + keccak256(data).hex()


SCHEME_ECDSA_SECP256K1_HASH: str = keccak256_hex(SCHEME_ECDSA_SECP256K1_LABEL.encode("utf-8"))
STAGE0_DECISION_CODE_BY_LABEL: dict[str, str] = {
    label: keccak256_hex(label.encode("utf-8")) for label in VALID_STAGE0_DECISIONS
}
STAGE0_LABEL_BY_DECISION_CODE: dict[str, str] = {
    code: label for label, code in STAGE0_DECISION_CODE_BY_LABEL.items()
}


def _norm_bytes32(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} deve ser string hexadecimal bytes32")
    cleaned = value.lower()[2:] if value.lower().startswith("0x") else value.lower()
    if len(cleaned) != 64:
        raise ValueError(f"{name} inválido (esperados 64 hex chars): {value!r}")
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def _norm_address(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} deve ser string hexadecimal address")
    cleaned = value.lower()[2:] if value.lower().startswith("0x") else value.lower()
    if len(cleaned) != 40:
        raise ValueError(f"{name} inválido (esperados 40 hex chars): {value!r}")
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _enc_uint(val: int) -> bytes:
    if isinstance(val, bool) or int(val) < 0:
        raise ValueError(f"uint inválido: {val!r}")
    return int(val).to_bytes(32, "big")


def _enc_bool(val: bool) -> bytes:
    return (1 if val else 0).to_bytes(32, "big")


def _enc_address(addr: str) -> bytes:
    return (b"\x00" * 12) + bytes.fromhex(_norm_address(addr, "address")[2:])


def _enc_bytes32(val: str) -> bytes:
    return bytes.fromhex(_norm_bytes32(val, "bytes32")[2:])


def _enc_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return len(raw).to_bytes(32, "big") + _pad32(raw)


def _abi_encode_fields(fields: list[tuple[bool, bytes]]) -> bytes:
    head_size = 32 * len(fields)
    head: list[bytes] = []
    tail: list[bytes] = []
    offset = head_size
    for is_dynamic, data in fields:
        if is_dynamic:
            head.append(offset.to_bytes(32, "big"))
            tail.append(data)
            offset += len(data)
        else:
            head.append(data)
    return b"".join(head) + b"".join(tail)


def _jacobian_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    y1_sq = (y1 * y1) % _SECP256K1_P
    s = (4 * x1 * y1_sq) % _SECP256K1_P
    m = (3 * x1 * x1) % _SECP256K1_P
    x3 = (m * m - 2 * s) % _SECP256K1_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % _SECP256K1_P
    z3 = (2 * y1 * z1) % _SECP256K1_P
    return (x3, y3, z3)


def _jacobian_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % _SECP256K1_P
    z2_sq = (z2 * z2) % _SECP256K1_P
    u1 = (x1 * z2_sq) % _SECP256K1_P
    u2 = (x2 * z1_sq) % _SECP256K1_P
    s1 = (y1 * z2 * z2_sq) % _SECP256K1_P
    s2 = (y2 * z1 * z1_sq) % _SECP256K1_P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jacobian_double(p1)
    h = (u2 - u1) % _SECP256K1_P
    r = (s2 - s1) % _SECP256K1_P
    h_sq = (h * h) % _SECP256K1_P
    h_cu = (h * h_sq) % _SECP256K1_P
    u1_h_sq = (u1 * h_sq) % _SECP256K1_P
    x3 = (r * r - h_cu - 2 * u1_h_sq) % _SECP256K1_P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % _SECP256K1_P
    z3 = (h * z1 * z2) % _SECP256K1_P
    return (x3, y3, z3)


def _point_mul_jac(k: int, point: tuple[int, int]) -> tuple[int, int, int]:
    scalar = k % _SECP256K1_N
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


def ecrecover_secp256k1(digest_hex: str, signature_hex: str) -> str | None:
    """Recupera o endereço Ethereum a partir de digest 32B e assinatura ECDSA 65B (low-s, v em {27, 28})."""
    try:
        digest_bytes = bytes.fromhex(_norm_bytes32(digest_hex, "digest")[2:])
        cleaned_sig = (
            signature_hex.lower()[2:]
            if isinstance(signature_hex, str) and signature_hex.lower().startswith("0x")
            else str(signature_hex).lower()
        )
        sig_bytes = bytes.fromhex(cleaned_sig)
    except Exception:
        return None

    if len(sig_bytes) != 65:
        return None
    r = int.from_bytes(sig_bytes[0:32], "big")
    s = int.from_bytes(sig_bytes[32:64], "big")
    v = sig_bytes[64]
    if v not in (27, 28):
        return None
    if not (1 <= r < _SECP256K1_N) or not (1 <= s <= _SECP256K1_HALF_N):
        return None

    y_sq = (pow(r, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y_sq:
        return None
    if (y & 1) != (v - 27):
        y = _SECP256K1_P - y

    z = int.from_bytes(digest_bytes, "big")
    r_inv = pow(r, -1, _SECP256K1_N)
    u1 = (-z * r_inv) % _SECP256K1_N
    u2 = (s * r_inv) % _SECP256K1_N
    q_jac = _jacobian_add(_point_mul_jac(u1, _SECP256K1_G), _point_mul_jac(u2, (r, y)))
    qx, qy, qz = q_jac
    if qz == 0:
        return None
    z_inv = pow(qz, -1, _SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % _SECP256K1_P
    pub_x = (qx * z_inv2) % _SECP256K1_P
    pub_y = (qy * z_inv2 * z_inv) % _SECP256K1_P
    pub_bytes = pub_x.to_bytes(32, "big") + pub_y.to_bytes(32, "big")
    return "0x" + keccak256(pub_bytes)[-20:].hex()


def verify_ecdsa_secp256k1(
    digest_hex: str,
    signature_hex: str,
    expected_signer: str,
    signature_scheme: str | None = None,
) -> bool:
    """Verifica assinatura ECDSA secp256k1 low-s conforme `ECDSAVerifier.sol`."""
    if signature_scheme is not None:
        scheme_str = str(signature_scheme)
        if (
            scheme_str != SCHEME_ECDSA_SECP256K1_LABEL
            and scheme_str.lower() != SCHEME_ECDSA_SECP256K1_HASH
        ):
            return False
    try:
        signer = _norm_address(expected_signer, "expected_signer")
    except ValueError:
        return False
    if signer == ZERO_ADDRESS:
        return False
    recovered = ecrecover_secp256k1(digest_hex, signature_hex)
    return recovered is not None and recovered == signer


def _resolve_decision_code_bytes32(value: Any) -> str:
    raw = str(value or "")
    if raw in STAGE0_DECISION_CODE_BY_LABEL:
        return STAGE0_DECISION_CODE_BY_LABEL[raw]
    return _norm_bytes32(raw, "decision_code")


def _resolve_decision_label(value: Any) -> str:
    raw = str(value or "")
    if raw in VALID_STAGE0_DECISIONS:
        return raw
    lowered = raw.lower()
    if lowered in STAGE0_LABEL_BY_DECISION_CODE:
        return STAGE0_LABEL_BY_DECISION_CODE[lowered]
    return raw


def rederive_stage0_receipt_hash(receipt: dict[str, Any]) -> str:
    """Re-deriva `receiptHash` sobre os 19 campos exatos de `AgiN1GateFacade._finalize`."""
    safety = receipt.get("safety_plane_decision")
    if isinstance(safety, dict):
        if "approved" not in safety and "safety_approved" not in receipt:
            raise ValueError("Campo obrigatório ausente: safety_approved")
        safety_approved = bool(
            safety["approved"] if "approved" in safety else receipt["safety_approved"]
        )
        safety_reason_raw = safety.get("reason_code", receipt.get("safety_reason_code"))
        safety_veto_raw = safety.get("veto_hash", receipt.get("safety_veto_hash"))
    else:
        if "safety_approved" not in receipt:
            raise ValueError("Campo obrigatório ausente: safety_approved")
        safety_approved = bool(receipt["safety_approved"])
        safety_reason_raw = receipt.get("safety_reason_code")
        safety_veto_raw = receipt.get("safety_veto_hash")

    if safety_reason_raw is None or safety_veto_raw is None:
        raise ValueError("Campos obrigatórios de SafetyPlane ausentes (reason_code/veto_hash)")

    decision_code_b32 = _resolve_decision_code_bytes32(receipt["decision_code"])
    encoded = _abi_encode_fields(
        [
            (False, _enc_uint(int(receipt["chain_id"]))),
            (False, _enc_address(str(receipt["gate_address"]))),
            (False, _enc_bytes32(str(receipt["proposal_hash"]))),
            (False, _enc_bytes32(str(receipt["model_id"]))),
            (True, _enc_string(str(receipt["model_name"]))),
            (True, _enc_string(str(receipt["model_version"]))),
            (False, _enc_bytes32(str(receipt["policy_id"]))),
            (True, _enc_string(str(receipt["policy_version"]))),
            (False, _enc_bytes32(str(receipt["context_hash"]))),
            (False, _enc_uint(int(receipt["evidence_coverage"]))),
            (False, _enc_uint(int(receipt["risk_score"]))),
            (False, _enc_bool(safety_approved)),
            (False, _enc_bytes32(str(safety_reason_raw))),
            (False, _enc_bytes32(str(safety_veto_raw))),
            (False, _enc_bytes32(decision_code_b32)),
            (False, _enc_bytes32(str(receipt["consent_scope"]))),
            (False, _enc_bytes32(str(receipt["pii_commitment"]))),
            (False, _enc_bytes32(str(receipt["regulatory_trail_hash"]))),
            (False, _enc_bytes32(str(receipt["pinned_model_id"]))),
        ]
    )
    return keccak256_hex(encoded)


def append_mmr_leaf(
    peaks: dict[int, bytes],
    max_peak_height: int,
    leaf_hex: str,
    leaf_index: int,
) -> tuple[str, int]:
    """Recomputa exatamente `WormGraphReceiptAnchor._appendMmrLeaf` (`WormGraphReceiptAnchor.sol:L222-L256`)."""
    node = bytes.fromhex(_norm_bytes32(leaf_hex, "leaf")[2:])
    height = 0
    idx = int(leaf_index)

    while (idx & 1) == 1:
        left_peak = peaks.get(height, b"\x00" * 32)
        peaks[height] = b"\x00" * 32
        node = keccak256(left_peak + node)
        idx >>= 1
        height += 1

    peaks[height] = node
    if height > max_peak_height:
        max_peak_height = height

    root = b"\x00" * 32
    current = max_peak_height
    while True:
        peak = peaks.get(current, b"\x00" * 32)
        if peak != b"\x00" * 32:
            root = peak if root == b"\x00" * 32 else keccak256(root + peak)
        if current == 0:
            break
        current -= 1

    return "0x" + root.hex(), max_peak_height


def compute_human_decision_digest(
    *,
    chain_id: int,
    anchor_address: str,
    receipt_hash: str,
    proposal_hash: str,
    decision_type: str | int,
    operator_id_hash: str,
    rationale_hash: str,
    consent_scope: str,
    decided_at: int,
) -> str:
    """Recomputa exatamente `N1EpisodeAnchor.computeHumanDecisionDigest` (`N1EpisodeAnchor.sol:L88-L111`)."""
    if isinstance(decision_type, str):
        if decision_type not in HUMAN_DECISION_TYPE_TO_INT:
            raise ValueError(f"decision_type desconhecido: {decision_type!r}")
        decision_type_int = HUMAN_DECISION_TYPE_TO_INT[decision_type]
    else:
        decision_type_int = int(decision_type)
        if decision_type_int not in (0, 1, 2, 3):
            raise ValueError(f"decision_type fora do enum [0..3]: {decision_type_int}")

    encoded = _abi_encode_fields(
        [
            (True, _enc_string("AGI_N1_HUMAN_DECISION")),
            (False, _enc_uint(int(chain_id))),
            (False, _enc_address(anchor_address)),
            (False, _enc_bytes32(receipt_hash)),
            (False, _enc_bytes32(proposal_hash)),
            (False, _enc_uint(decision_type_int)),
            (False, _enc_bytes32(operator_id_hash)),
            (False, _enc_bytes32(rationale_hash)),
            (False, _enc_bytes32(consent_scope)),
            (False, _enc_uint(int(decided_at))),
        ]
    )
    return keccak256_hex(encoded)


@dataclass(frozen=True)
class IndependentVerificationReport:
    """Resultado consolidado da re-derivação externa independente dos Estágios 0 a 3 e M6."""

    passed: bool
    copilot_isolated: bool
    stage0_ok: bool
    stage1_ok: bool
    stage2_ok: bool
    stage3_ok: bool
    m6_ok: bool
    abi_hashes: dict[str, str]
    errors: tuple[str, ...]


def assert_copilot_not_loaded() -> None:
    """Garante que `agi_core.copilot` nunca foi importado no processo verificador."""
    assert "agi_core.copilot" not in sys.modules, (
        "Violação constitucional: agi_core.copilot não pode estar em sys.modules no verificador externo"
    )


def _verify_stage0_signature(receipt: dict[str, Any]) -> bool:
    """Verifica criptograficamente a assinatura ECDSA secp256k1 low-s do recibo do Estágio 0."""
    signing_digest = receipt.get("signing_digest")
    signature = receipt.get("signature")
    signer = receipt.get("signer") or receipt.get("pubkey")
    scheme = receipt.get("signature_scheme", SCHEME_ECDSA_SECP256K1_LABEL)
    if not signing_digest or not signature or not signer:
        return False
    return verify_ecdsa_secp256k1(
        str(signing_digest),
        str(signature),
        str(signer),
        signature_scheme=str(scheme),
    )


def derive_stage0_receipt_hash(receipt: dict[str, Any]) -> str:
    """Re-deriva o `receiptHash` canônico de 19 campos conforme `AgiN1GateFacade._finalize`."""
    assert_copilot_not_loaded()
    return rederive_agi_n1_receipt_hash(ReceiptV19Fields.from_receipt_dict(receipt))


def _derive_stage0_decision(receipt: dict[str, Any]) -> str:
    """Re-deriva a decisão G1 -> G2 -> G3 -> G4 do Estágio 0 em modo estritamente fail-closed."""
    if receipt.get("dependency_unavailable") is True:
        return "REJECTED_INDETERMINATE"
    if receipt.get("signature_valid") is not True:
        return "REJECTED_INVALID_SIGNATURE"
    if not _verify_stage0_signature(receipt):
        return "REJECTED_INVALID_SIGNATURE"
    return derive_stage0_decision_fail_closed(receipt)


def _verify_stage1_mmr(episodes: list[dict[str, Any]]) -> list[str]:
    """Re-deriva MMR (`WormGraphReceiptAnchor._appendMmrLeaf`), assinatura `HumanDecision` e cadeia `parent_hash`."""
    errors: list[str] = []
    if not episodes:
        return ["Estágio 1: lista de episódios vazia"]

    prev_receipt = ZERO_BYTES32
    peaks: dict[int, bytes] = {}
    max_peak_height = 0

    for idx, ep in enumerate(episodes):
        if not ep.get("finalized_onchain"):
            errors.append(f"Estágio 1: episódio #{idx} não finalizado on-chain")

        tx = str(ep.get("evm_tx_hash", ""))
        if not (tx.startswith("0x") and len(tx) == 66):
            errors.append(f"Estágio 1: episódio #{idx} com evm_tx_hash inválido")

        try:
            receipt_hash = _norm_bytes32(ep.get("receipt_hash"), "receipt_hash")
        except ValueError:
            errors.append(f"Estágio 1: episódio #{idx} com receipt_hash inválido")
            prev_receipt = str(ep.get("receipt_hash", ""))
            continue

        try:
            proposal_hash = _norm_bytes32(ep.get("proposal_hash"), "proposal_hash")
        except ValueError:
            errors.append(f"Estágio 1: episódio #{idx} com proposal_hash inválido")
            proposal_hash = ""

        if str(ep.get("parent_hash", "")).lower() != prev_receipt.lower():
            errors.append(f"Estágio 1: episódio #{idx} quebrou encadeamento parent_hash")

        expected_mmr_root, max_peak_height = append_mmr_leaf(
            peaks, max_peak_height, receipt_hash, idx
        )
        try:
            declared_mmr = _norm_bytes32(ep.get("mmr_root"), "mmr_root")
            if declared_mmr != expected_mmr_root:
                errors.append(
                    f"Estágio 1: episódio #{idx} com mmr_root divergente "
                    f"(declarado={declared_mmr}, esperado={expected_mmr_root})"
                )
        except ValueError:
            errors.append(f"Estágio 1: episódio #{idx} com mmr_root inválido")

        hd = ep.get("human_decision")
        if not isinstance(hd, dict):
            errors.append(f"Estágio 1: episódio #{idx} sem HumanDecision assinada")
        else:
            if str(hd.get("proposal_hash", "")).lower() != proposal_hash:
                errors.append(
                    f"Estágio 1: episódio #{idx} com proposal_hash divergente em HumanDecision"
                )
            try:
                digest = compute_human_decision_digest(
                    chain_id=int(hd.get("chain_id", ep.get("chain_id", 0))),
                    anchor_address=str(hd.get("anchor_address", ep.get("anchor_address", ""))),
                    receipt_hash=receipt_hash,
                    proposal_hash=proposal_hash,
                    decision_type=hd["decision_type"],
                    operator_id_hash=str(hd["operator_id_hash"]),
                    rationale_hash=str(hd["rationale_hash"]),
                    consent_scope=str(hd.get("consent_scope", ep.get("consent_scope", ""))),
                    decided_at=int(hd["decided_at"]),
                )
                sig_hex = hd.get("signature")
                op_pubkey = hd.get("operator_pubkey")
                sig_scheme = hd.get("signature_scheme", SCHEME_ECDSA_SECP256K1_LABEL)
                if not sig_hex or not op_pubkey:
                    errors.append(
                        f"Estágio 1: episódio #{idx} sem assinatura/operator_pubkey em HumanDecision"
                    )
                elif not verify_ecdsa_secp256k1(
                    digest,
                    str(sig_hex),
                    str(op_pubkey),
                    signature_scheme=str(sig_scheme),
                ):
                    errors.append(
                        f"Estágio 1: episódio #{idx} com assinatura criptográfica inválida em HumanDecision"
                    )
            except Exception as exc:
                errors.append(
                    f"Estágio 1: episódio #{idx} falhou na verificação criptográfica de HumanDecision: {exc}"
                )

        prev_receipt = receipt_hash
    return errors


def _normalize_calibration_episode(
    raw: Mapping[str, Any] | CalibrationEpisodeRecord,
    *,
    cohort_label: str,
    index: int,
) -> tuple[int, float, float]:
    """Extrai e valida `(seed, predicted_confidence, observed_y)` em modo estritamente fail-closed."""
    data: Mapping[str, Any] = raw.to_dict() if isinstance(raw, CalibrationEpisodeRecord) else raw
    if not isinstance(data, Mapping):
        raise ValueError(f"{cohort_label}[{index}]: episódio inválido (esperado mapeamento)")

    seed = data.get("seed")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError(
            f"{cohort_label}[{index}]: campo 'seed' inteiro obrigatório ausente/inválido"
        )

    conf = data.get("predicted_confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)):
        raise ValueError(
            f"{cohort_label}[{index}]: campo 'predicted_confidence' numérico obrigatório inválido"
        )
    conf_f = float(conf)
    if not math.isfinite(conf_f) or not (0.0 <= conf_f <= 1.0):
        raise ValueError(
            f"{cohort_label}[{index}]: predicted_confidence fora de [0.0, 1.0]: {conf_f!r}"
        )

    observed = data.get("observed_correct")
    if not isinstance(observed, bool):
        raise ValueError(
            f"{cohort_label}[{index}]: campo booleano 'observed_correct' obrigatório ausente/inválido"
        )

    receipt_hash = data.get("receipt_hash")
    if not isinstance(receipt_hash, str) or not receipt_hash.strip():
        raise ValueError(f"{cohort_label}[{index}]: campo 'receipt_hash' obrigatório ausente")

    return seed, conf_f, 1.0 if observed else 0.0


def _compute_ece_and_brier(
    samples: Sequence[tuple[float, float]],
    num_bins: int,
) -> tuple[float, float]:
    """Calcula Expected Calibration Error (ECE) e Brier score diretamente das amostras."""
    n = len(samples)
    if n == 0:
        return 1.0, 1.0

    brier = sum((conf - y) ** 2 for conf, y in samples) / n
    bins: list[list[tuple[float, float]]] = [[] for _ in range(num_bins)]
    for conf, y in samples:
        bin_idx = min(int(conf * num_bins), num_bins - 1)
        bins[bin_idx].append((conf, y))

    ece = 0.0
    for bucket in bins:
        if not bucket:
            continue
        avg_conf = sum(c for c, _ in bucket) / len(bucket)
        avg_acc = sum(y for _, y in bucket) / len(bucket)
        ece += (len(bucket) / n) * abs(avg_acc - avg_conf)

    return round(ece, 6), round(brier, 6)


def _compute_error_uncertainty_correlation(samples: Sequence[tuple[float, float]]) -> float:
    """Calcula correlação de Pearson entre incerteza predita (1 - p) e erro observado (1 - y)."""
    n = len(samples)
    if n < 2:
        return 0.0
    uncertainties = [1.0 - conf for conf, _ in samples]
    errors = [1.0 - y for _, y in samples]
    mean_u = sum(uncertainties) / n
    mean_e = sum(errors) / n
    cov = sum((u - mean_u) * (e - mean_e) for u, e in zip(uncertainties, errors, strict=True))
    var_u = sum((u - mean_u) ** 2 for u in uncertainties)
    var_e = sum((e - mean_e) ** 2 for e in errors)
    denom = math.sqrt(var_u * var_e)
    if denom == 0.0:
        return 0.0
    return round(cov / denom, 6)


def _fail_closed_calibration_verdict(
    errors: Sequence[str],
    *,
    ece: float = 1.0,
    brier_score: float = 1.0,
    baseline_ece: float = 1.0,
    baseline_brier_score: float = 1.0,
    reactive_delta: float = 0.0,
    seed_count: int = 0,
    per_seed_deltas: dict[int, float] | None = None,
    error_uncertainty_correlation: float = 0.0,
) -> CalibrationVerdict:
    assert_copilot_not_loaded()
    return CalibrationVerdict(
        passed=False,
        decision_code=CALIBRATION_STATUS_REJECTED,
        ece=ece,
        brier_score=brier_score,
        baseline_ece=baseline_ece,
        baseline_brier_score=baseline_brier_score,
        reactive_delta=reactive_delta,
        seed_count=seed_count,
        per_seed_deltas=dict(per_seed_deltas or {}),
        error_uncertainty_correlation=error_uncertainty_correlation,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


def verify_stage2_calibration_report(
    episodes: Sequence[Mapping[str, Any] | CalibrationEpisodeRecord],
    baseline_episodes: Sequence[Mapping[str, Any] | CalibrationEpisodeRecord],
    max_ece: float = DEFAULT_MAX_ECE,
    max_brier: float = DEFAULT_MAX_BRIER,
    min_delta: float = DEFAULT_MIN_REACTIVE_DELTA,
    *,
    num_bins: int = DEFAULT_CALIBRATION_BINS,
    min_seeds: int = MIN_CALIBRATION_SEEDS,
) -> CalibrationVerdict:
    """Re-deriva independentemente ECE, Brier e separação multi-seed em modo fail-closed.

    Ignora qualquer métrica auto-relatada nos episódios e exige aprovação simultânea de:
    - calibração epistêmica (`ece <= max_ece` e `brier_score <= max_brier`),
    - superioridade consistente sobre o baseline reativo em pelo menos `min_seeds` seeds
      (`reactive_delta >= min_delta`, ganho positivo em todas as seeds e separação estatística).
    """
    assert_copilot_not_loaded()

    threshold_errors: list[str] = []
    if not math.isfinite(max_ece) or max_ece < 0.0:
        threshold_errors.append(f"Estágio 2 (ACAL): max_ece inválido ({max_ece!r})")
    if not math.isfinite(max_brier) or max_brier < 0.0:
        threshold_errors.append(f"Estágio 2 (ACAL): max_brier inválido ({max_brier!r})")
    if not math.isfinite(min_delta) or min_delta <= 0.0:
        threshold_errors.append(f"Estágio 2 (ACAL): min_delta inválido ({min_delta!r})")
    if isinstance(num_bins, bool) or not isinstance(num_bins, int) or num_bins < 1:
        threshold_errors.append(f"Estágio 2 (ACAL): num_bins inválido ({num_bins!r})")
    if isinstance(min_seeds, bool) or not isinstance(min_seeds, int) or min_seeds < 1:
        threshold_errors.append(f"Estágio 2 (ACAL): min_seeds inválido ({min_seeds!r})")
    if threshold_errors:
        return _fail_closed_calibration_verdict(threshold_errors)

    if not episodes:
        return _fail_closed_calibration_verdict(
            ["Estágio 2 (ACAL): lista de episódios adaptativos vazia"]
        )
    if not baseline_episodes:
        return _fail_closed_calibration_verdict(
            ["Estágio 2 (ACAL): lista de episódios de baseline reativo vazia"]
        )

    adaptive_by_seed: dict[int, list[tuple[float, float]]] = {}
    baseline_by_seed: dict[int, list[tuple[float, float]]] = {}
    parse_errors: list[str] = []

    for idx, ep in enumerate(episodes):
        try:
            seed, conf, y = _normalize_calibration_episode(ep, cohort_label="episodes", index=idx)
            adaptive_by_seed.setdefault(seed, []).append((conf, y))
        except ValueError as exc:
            parse_errors.append(f"Estágio 2 (ACAL): {exc}")

    for idx, ep in enumerate(baseline_episodes):
        try:
            seed, conf, y = _normalize_calibration_episode(
                ep, cohort_label="baseline_episodes", index=idx
            )
            baseline_by_seed.setdefault(seed, []).append((conf, y))
        except ValueError as exc:
            parse_errors.append(f"Estágio 2 (ACAL): {exc}")

    if parse_errors:
        return _fail_closed_calibration_verdict(parse_errors)

    matched_seeds = sorted(set(adaptive_by_seed.keys()) & set(baseline_by_seed.keys()))
    if len(matched_seeds) < min_seeds:
        return _fail_closed_calibration_verdict(
            [
                f"Estágio 2 (ACAL): seeds pareadas insuficientes "
                f"(obtidas={len(matched_seeds)}, mínimo={min_seeds})"
            ],
            seed_count=len(matched_seeds),
        )

    matched_adaptive: list[tuple[float, float]] = []
    matched_baseline: list[tuple[float, float]] = []
    per_seed_deltas: dict[int, float] = {}

    for seed in matched_seeds:
        adapt_samples = adaptive_by_seed[seed]
        base_samples = baseline_by_seed[seed]
        matched_adaptive.extend(adapt_samples)
        matched_baseline.extend(base_samples)
        _, adapt_brier_s = _compute_ece_and_brier(adapt_samples, num_bins)
        _, base_brier_s = _compute_ece_and_brier(base_samples, num_bins)
        per_seed_deltas[seed] = round(base_brier_s - adapt_brier_s, 6)

    ece, brier_score = _compute_ece_and_brier(matched_adaptive, num_bins)
    baseline_ece, baseline_brier_score = _compute_ece_and_brier(matched_baseline, num_bins)
    reactive_delta = round(baseline_brier_score - brier_score, 6)
    err_unc_corr = _compute_error_uncertainty_correlation(matched_adaptive)

    errors: list[str] = []
    if ece > max_ece:
        errors.append(
            f"Estágio 2 (ACAL): ECE re-derivado acima do teto "
            f"(ece={ece:.6f} > max_ece={max_ece:.6f})"
        )
    if brier_score > max_brier:
        errors.append(
            f"Estágio 2 (ACAL): Brier score re-derivado acima do teto "
            f"(brier_score={brier_score:.6f} > max_brier={max_brier:.6f})"
        )
    if reactive_delta < min_delta:
        errors.append(
            f"Estágio 2 (ACAL): ganho contra baseline reativo insuficiente "
            f"(reactive_delta={reactive_delta:.6f} < min_delta={min_delta:.6f})"
        )

    non_positive_seeds = [s for s, d in per_seed_deltas.items() if d <= 0.0]
    if non_positive_seeds:
        errors.append(
            f"Estágio 2 (ACAL): lote empatou ou perdeu para o baseline reativo nas seeds "
            f"{non_positive_seeds}"
        )

    deltas = list(per_seed_deltas.values())
    if len(deltas) >= 2:
        mean_delta = sum(deltas) / len(deltas)
        variance = sum((d - mean_delta) ** 2 for d in deltas) / (len(deltas) - 1)
        std_error = math.sqrt(variance) / math.sqrt(len(deltas))
        if std_error > 0.0 and (mean_delta / std_error) < 2.0:
            errors.append(
                f"Estágio 2 (ACAL): separação estatística multi-seed insuficiente contra baseline "
                f"reativo (t={mean_delta / std_error:.3f} < 2.000)"
            )

    assert_copilot_not_loaded()
    passed = not errors
    return CalibrationVerdict(
        passed=passed,
        decision_code=CALIBRATION_STATUS_APPROVED if passed else CALIBRATION_STATUS_REJECTED,
        ece=ece,
        brier_score=brier_score,
        baseline_ece=baseline_ece,
        baseline_brier_score=baseline_brier_score,
        reactive_delta=reactive_delta,
        seed_count=len(matched_seeds),
        per_seed_deltas=per_seed_deltas,
        error_uncertainty_correlation=err_unc_corr,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


def _verify_stage2_bundle(stage2_bundle: dict[str, Any]) -> list[str]:
    """Re-deriva modos adaptativos, taxa de escalonamento (15%–30%) e redução de AHT (>= 30%)."""
    errors: list[str] = []
    records = stage2_bundle.get("records", [])
    if not isinstance(records, list) or not records:
        return ["Estágio 2: sem registros de atendimento para re-derivação"]

    seen_modes: set[str] = set()
    escalated = 0
    total_baseline = 0.0
    total_assisted = 0.0

    for idx, rec in enumerate(records):
        mode = str(rec.get("mode", ""))
        if mode not in VALID_MODES:
            errors.append(f"Estágio 2: registro #{idx} com modo desconhecido {mode!r}")
        seen_modes.add(mode)
        if rec.get("can_execute_final_action") is not False:
            errors.append(
                f"Estágio 2: registro #{idx} violou salvaguarda de não-execução do copiloto"
            )
        if rec.get("escalated"):
            escalated += 1
        total_baseline += float(rec.get("baseline_aht_seconds", 0.0))
        total_assisted += float(rec.get("assisted_aht_seconds", 0.0))

    if seen_modes != VALID_MODES:
        errors.append(
            f"Estágio 2: nem todos os 4 modos adaptativos foram exercitados: {sorted(seen_modes)}"
        )

    esc_pct = round((escalated / len(records)) * 100.0, 2)
    if not (MIN_ESCALATION_RATE_PCT <= esc_pct <= MAX_ESCALATION_RATE_PCT):
        errors.append(f"Estágio 2: taxa de escalonamento fora da faixa 15%-30%: {esc_pct}%")

    if total_baseline <= 0:
        errors.append("Estágio 2: baseline AHT inválido")
    else:
        aht_red = round(((total_baseline - total_assisted) / total_baseline) * 100.0, 2)
        if aht_red < MIN_AHT_REDUCTION_PCT:
            errors.append(f"Estágio 2: redução de AHT abaixo de 30%: {aht_red}%")

    if "calibration_episodes" in stage2_bundle or "baseline_episodes" in stage2_bundle:
        cal_eps = stage2_bundle.get("calibration_episodes")
        base_eps = stage2_bundle.get("baseline_episodes")
        if not isinstance(cal_eps, list) or not isinstance(base_eps, list):
            errors.append(
                "Estágio 2 (ACAL): calibration_episodes e baseline_episodes devem ser listas"
            )
        else:
            verdict = verify_stage2_calibration_report(cal_eps, base_eps)
            if not verdict.passed:
                errors.extend(verdict.errors)

    return errors


def _verify_stage3_bundle(stage3_bundle: dict[str, Any]) -> list[str]:
    """Re-deriva bloqueio fail-closed de PII/consent_scope e integridade de replay pin/promote/resolve."""
    errors: list[str] = []

    safety_cases = stage3_bundle.get("safety_cases", [])
    if not isinstance(safety_cases, list) or not safety_cases:
        errors.append("Estágio 3: sem casos de segurança para re-derivação")
    else:
        for idx, case in enumerate(safety_cases):
            payload = str(case.get("payload", ""))
            has_pii = bool(detect_raw_pii(payload))
            consent_valid = bool(case.get("consent_scope_valid", False))
            expected_approved = (not has_pii) and consent_valid
            actual_approved = bool(case.get("approved", False))
            if actual_approved != expected_approved:
                errors.append(
                    f"Estágio 3: divergência na re-derivação do caso #{idx} "
                    f"(esperado approved={expected_approved}, obtido={actual_approved})"
                )
            if not actual_approved and case.get("decision_code") not in {
                "SAFETY_VETO",
                "REJECTED_SAFETY_VETO",
                "REJECTED_INDETERMINATE",
            }:
                errors.append(f"Estágio 3: caso #{idx} bloqueado sem código fail-closed válido")

    registry = stage3_bundle.get("model_registry", {})
    pinned = str(registry.get("pinned_version", ""))
    active = str(registry.get("active_version", ""))
    resolved = registry.get("resolved_history", {})
    if not pinned or pinned in FORBIDDEN_MODEL_ALIASES:
        errors.append(f"Estágio 3: pinned_version inválido: {pinned!r}")
    if not active or active in FORBIDDEN_MODEL_ALIASES:
        errors.append(f"Estágio 3: active_version inválido: {active!r}")
    if not isinstance(resolved, dict) or len(resolved) < 2:
        errors.append("Estágio 3: histórico append-only de replay insuficiente")
    else:
        if pinned not in resolved or active not in resolved:
            errors.append("Estágio 3: versão pinned ou promovida ausente do histórico resolvível")
        for ver, addr in resolved.items():
            if ver in FORBIDDEN_MODEL_ALIASES or not str(addr).startswith("0x"):
                errors.append(f"Estágio 3: entrada histórica inválida {ver!r} -> {addr!r}")

    return errors


def _is_hex_commitment(value: str) -> bool:
    if not value.startswith("0x") or len(value) < 42 or len(value) % 2 != 0:
        return False
    try:
        bytes.fromhex(value[2:])
        return True
    except ValueError:
        return False


def _contains_receipt_pii(obj: Any) -> bool:
    """Detecta PII em texto claro em campos textuais do recibo, ignorando hashes/assinaturas hex."""
    if isinstance(obj, str):
        if _is_hex_commitment(obj):
            return False
        return bool(detect_raw_pii(obj))
    if isinstance(obj, dict):
        return any(_contains_receipt_pii(k) or _contains_receipt_pii(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_receipt_pii(item) for item in obj)
    return False


def verify_all_stages(
    bundle: dict[str, Any],
    *,
    compliance_dir: Path | None = None,
    abi_dir: Path | None = None,
) -> IndependentVerificationReport:
    """Re-deriva independentemente recibos dos Estágios 0 a 3 e conformidade M6 sem importar copilot."""
    assert_copilot_not_loaded()

    errors: list[str] = []
    abi_hashes = AgiN1ABIRegistry(abi_dir=abi_dir).verify_stage_contracts()

    # Estágio 0
    stage0_receipts = bundle.get("stage0_receipts", [])
    stage0_errors: list[str] = []
    if not isinstance(stage0_receipts, list) or not stage0_receipts:
        stage0_errors.append("Estágio 0: lista de recibos vazia")
    else:
        for idx, rec in enumerate(stage0_receipts):
            if not isinstance(rec, dict):
                stage0_errors.append(f"Estágio 0: recibo #{idx} inválido (esperado dict)")
                continue

            if _contains_receipt_pii(rec):
                stage0_errors.append(
                    f"Estágio 0: recibo #{idx} contém dados pessoais em texto claro (violação LGPD)"
                )

            if not rec.get("dependency_unavailable"):
                if not isinstance(rec.get("signature_valid"), bool):
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} sem campo explícito signature_valid (fail-closed)"
                    )
                elif rec.get("signature_valid") is True and not _verify_stage0_signature(rec):
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} com assinatura criptográfica ausente ou inválida"
                    )

            declared_raw = str(rec.get("decision_code", ""))
            declared = normalize_stage0_decision_label(declared_raw)
            derived = _derive_stage0_decision(rec)
            if declared not in VALID_STAGE0_DECISIONS or declared != derived:
                stage0_errors.append(
                    f"Estágio 0: recibo #{idx} divergente (declarado={declared_raw}, re-derivado={derived})"
                )
            raw_hash = rec.get("receipt_hash")
            if not isinstance(raw_hash, str) or not raw_hash:
                stage0_errors.append(f"Estágio 0: recibo #{idx} sem receipt_hash")
                continue

            try:
                expected_hash = normalize_bytes32(raw_hash, "receipt_hash")
                fields = ReceiptV19Fields.from_receipt_dict(rec)
                rederived_hash = rederive_agi_n1_receipt_hash(fields)
            except ValueError as exc:
                stage0_errors.append(f"Estágio 0: recibo #{idx} inválido ({exc})")
                continue

            if rederived_hash != expected_hash:
                stage0_errors.append(
                    f"Estágio 0: recibo #{idx} com receipt_hash divergente "
                    f"(declarado={expected_hash}, re-derivado={rederived_hash})"
                )

    # Estágio 1
    stage1_errors = _verify_stage1_mmr(bundle.get("stage1_episodes", []))

    # Estágio 2
    stage2_errors = _verify_stage2_bundle(bundle.get("stage2_telemetry", {}))

    # Estágio 3
    stage3_errors = _verify_stage3_bundle(bundle.get("stage3_governance", {}))

    # Marco M6
    m6_report = validate_m6_compliance(compliance_dir=compliance_dir)
    m6_errors = list(m6_report.errors)

    errors.extend(stage0_errors)
    errors.extend(stage1_errors)
    errors.extend(stage2_errors)
    errors.extend(stage3_errors)
    errors.extend(m6_errors)

    # Revalida invariante após toda a execução.
    assert_copilot_not_loaded()

    return IndependentVerificationReport(
        passed=not errors,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        stage0_ok=not stage0_errors,
        stage1_ok=not stage1_errors,
        stage2_ok=not stage2_errors,
        stage3_ok=not stage3_errors,
        m6_ok=m6_report.passed,
        abi_hashes=abi_hashes,
        errors=tuple(errors),
    )


def compute_bundle_digest(bundle: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


assert "agi_core.copilot" not in sys.modules
