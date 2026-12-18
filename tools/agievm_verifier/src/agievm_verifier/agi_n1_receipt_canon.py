"""Núcleo canônico stdlib puro para recibos AGI-N1 de 19 campos (`AgiN1GateFacade`).

Centraliza a derivação de `receiptHash` sobre os 19 campos de `AgiN1GateFacade._finalize`,
a decodificação do evento `AgiN1ReceiptSealed` e a re-derivação fail-closed do Estágio 0,
sem dependências de terceiros e sem importar `agi_core`, `arkhe_runtime` ou `agi_n1_copilot`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# Keccak-256 (Ethereum padding 0x01) em Python puro — zero dependências externas.
# ---------------------------------------------------------------------------

_KECCAK_RC: tuple[int, ...] = (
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

_KECCAK_ROT: tuple[tuple[int, ...], ...] = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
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


def keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) em Python puro."""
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
        _keccak_f1600(state)

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    """Retorna o resumo Keccak-256 em hexadecimal com prefixo `0x`."""
    return "0x" + keccak256(data).hex()


# ---------------------------------------------------------------------------
# Constantes canônicas de `AgiN1GateFacade.sol` e `ReasonCodes.sol`
# ---------------------------------------------------------------------------

ZERO_BYTES32: str = "0x" + ("00" * 32)

AGI_N1_RECEIPT_SEALED_EVENT_SIGNATURE: str = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    "uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
AGI_N1_RECEIPT_SEALED_TOPIC0: str = keccak256_hex(
    AGI_N1_RECEIPT_SEALED_EVENT_SIGNATURE.encode("utf-8")
)

REASON_APPROVED: str = keccak256_hex(b"APPROVED")
REASON_SAFETY_VETO: str = keccak256_hex(b"SAFETY_VETO")
REASON_REJECTED_SAFETY_VETO: str = keccak256_hex(b"REJECTED_SAFETY_VETO")
REASON_REJECTED_INVALID_SIGNATURE: str = keccak256_hex(b"REJECTED_INVALID_SIGNATURE")
REASON_REJECTED_POLICY_VIOLATION: str = keccak256_hex(b"REJECTED_POLICY_VIOLATION")
REASON_REJECTED_INSUFFICIENT_EVIDENCE: str = keccak256_hex(b"REJECTED_INSUFFICIENT_EVIDENCE")
REASON_REJECTED_INDETERMINATE: str = keccak256_hex(b"REJECTED_INDETERMINATE")

STAGE0_LABEL_TO_BYTES32: dict[str, str] = {
    "APPROVED": REASON_APPROVED,
    "SAFETY_VETO": REASON_SAFETY_VETO,
    "REJECTED_SAFETY_VETO": REASON_REJECTED_SAFETY_VETO,
    "REJECTED_INVALID_SIGNATURE": REASON_REJECTED_INVALID_SIGNATURE,
    "REJECTED_POLICY_VIOLATION": REASON_REJECTED_POLICY_VIOLATION,
    "REJECTED_INSUFFICIENT_EVIDENCE": REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    "REJECTED_INDETERMINATE": REASON_REJECTED_INDETERMINATE,
}

BYTES32_TO_STAGE0_LABEL: dict[str, str] = {
    REASON_APPROVED: "APPROVED",
    REASON_SAFETY_VETO: "REJECTED_SAFETY_VETO",
    REASON_REJECTED_SAFETY_VETO: "REJECTED_SAFETY_VETO",
    REASON_REJECTED_INVALID_SIGNATURE: "REJECTED_INVALID_SIGNATURE",
    REASON_REJECTED_POLICY_VIOLATION: "REJECTED_POLICY_VIOLATION",
    REASON_REJECTED_INSUFFICIENT_EVIDENCE: "REJECTED_INSUFFICIENT_EVIDENCE",
    REASON_REJECTED_INDETERMINATE: "REJECTED_INDETERMINATE",
}

FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(
    {
        "",
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)


# ---------------------------------------------------------------------------
# Utilitários ABI / normalização em stdlib puro
# ---------------------------------------------------------------------------


def normalize_bytes32(value: str, field_name: str = "bytes32") -> str:
    """Valida e normaliza uma string hexadecimal `bytes32` (`0x` + 64 hex chars)."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} deve ser string hexadecimal")
    clean = value.lower().removeprefix("0x")
    if len(clean) != 64:
        raise ValueError(f"{field_name} inválido: {value!r}")
    bytes.fromhex(clean)
    return "0x" + clean


def normalize_address(value: str, field_name: str = "address") -> str:
    """Valida e normaliza um endereço EVM de 20 bytes (`0x` + 40 hex chars)."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} deve ser string hexadecimal")
    clean = value.lower().removeprefix("0x")
    if len(clean) != 40:
        raise ValueError(f"{field_name} inválido: {value!r}")
    bytes.fromhex(clean)
    return "0x" + clean


def reason_code_to_bytes32(value: str, field_name: str = "decision_code") -> str:
    """Normaliza um código de decisão (`0x` bytes32 ou rótulo canônico) para `bytes32`."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} vazio ou inválido: {value!r}")
    if value.lower().startswith("0x"):
        return normalize_bytes32(value, field_name)
    if value in STAGE0_LABEL_TO_BYTES32:
        return STAGE0_LABEL_TO_BYTES32[value]
    return keccak256_hex(value.encode("utf-8"))


def normalize_stage0_decision_label(value: str) -> str:
    """Normaliza um código de decisão (`bytes32` ou rótulo) para o rótulo canônico de Estágio 0."""
    if not isinstance(value, str) or not value.strip():
        return ""
    if value.lower().startswith("0x"):
        try:
            norm = normalize_bytes32(value, "decision_code")
        except ValueError:
            return ""
        return BYTES32_TO_STAGE0_LABEL.get(norm, "")
    if value == "SAFETY_VETO":
        return "REJECTED_SAFETY_VETO"
    return value


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _encode_uint256(value: int) -> bytes:
    if value < 0:
        raise ValueError(f"uint256 não pode ser negativo: {value}")
    return int(value).to_bytes(32, "big")


def _encode_bool(value: bool) -> bytes:
    return _encode_uint256(1 if value else 0)


def _encode_bytes32(hex_value: str) -> bytes:
    norm = normalize_bytes32(hex_value)
    return bytes.fromhex(norm[2:])


def _encode_address(address_hex: str) -> bytes:
    norm = normalize_address(address_hex)
    return (b"\x00" * 12) + bytes.fromhex(norm[2:])


def _encode_string(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _encode_uint256(len(raw)) + _pad32(raw)


def _abi_encode_fields(fields: list[tuple[bool, bytes]]) -> bytes:
    head_size = 32 * len(fields)
    head: list[bytes] = []
    tail: list[bytes] = []
    tail_offset = head_size
    for is_dynamic, encoded in fields:
        if is_dynamic:
            head.append(_encode_uint256(tail_offset))
            tail.append(encoded)
            tail_offset += len(encoded)
        else:
            if len(encoded) != 32:
                raise ValueError(f"palavra ABI estática inválida: {len(encoded)} bytes")
            head.append(encoded)
    return b"".join(head) + b"".join(tail)


def _read_word(buf: bytes, idx: int) -> bytes:
    start = idx * 32
    end = start + 32
    if end > len(buf):
        raise ValueError(f"log ABI truncado na palavra {idx}")
    return buf[start:end]


def _decode_dynamic_bytes(buf: bytes, offset: int) -> bytes:
    if offset + 32 > len(buf):
        raise ValueError("log ABI truncado no cabeçalho dinâmico")
    length = int.from_bytes(buf[offset : offset + 32], "big")
    start = offset + 32
    end = start + length
    if end > len(buf):
        raise ValueError("log ABI truncado no corpo dinâmico")
    return buf[start:end]


def _decode_string(buf: bytes, offset: int) -> str:
    return _decode_dynamic_bytes(buf, offset).decode("utf-8")


# ---------------------------------------------------------------------------
# Modelo canônico de 19 campos e funções públicas
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReceiptV19Fields:
    """Os 19 campos canônicos codificados em `AgiN1GateFacade._finalize`."""

    chain_id: int
    gate_address: str
    proposal_hash: str
    model_id: str
    model_name: str
    model_version: str
    policy_id: str
    policy_version: str
    context_hash: str
    evidence_coverage: int
    risk_score: int
    safety_approved: bool
    safety_reason_code: str
    safety_veto_hash: str
    decision_code: str
    consent_scope: str
    pii_commitment: str
    regulatory_trail_hash: str
    pinned_model_id: str

    def __post_init__(self) -> None:
        if int(self.chain_id) < 0:
            raise ValueError(f"chain_id inválido: {self.chain_id}")
        if not (0 <= int(self.evidence_coverage) <= 65_535):
            raise ValueError(f"evidence_coverage fora de uint16: {self.evidence_coverage}")
        if not (0 <= int(self.risk_score) <= 65_535):
            raise ValueError(f"risk_score fora de uint16: {self.risk_score}")

        object.__setattr__(self, "chain_id", int(self.chain_id))
        object.__setattr__(
            self, "gate_address", normalize_address(self.gate_address, "gate_address")
        )
        object.__setattr__(
            self, "proposal_hash", normalize_bytes32(self.proposal_hash, "proposal_hash")
        )
        object.__setattr__(self, "model_id", normalize_bytes32(self.model_id, "model_id"))
        object.__setattr__(self, "model_name", str(self.model_name))
        object.__setattr__(self, "model_version", str(self.model_version))
        object.__setattr__(self, "policy_id", normalize_bytes32(self.policy_id, "policy_id"))
        object.__setattr__(self, "policy_version", str(self.policy_version))
        object.__setattr__(
            self, "context_hash", normalize_bytes32(self.context_hash, "context_hash")
        )
        object.__setattr__(self, "evidence_coverage", int(self.evidence_coverage))
        object.__setattr__(self, "risk_score", int(self.risk_score))
        object.__setattr__(self, "safety_approved", bool(self.safety_approved))
        object.__setattr__(
            self,
            "safety_reason_code",
            reason_code_to_bytes32(self.safety_reason_code, "safety_reason_code"),
        )
        object.__setattr__(
            self, "safety_veto_hash", normalize_bytes32(self.safety_veto_hash, "safety_veto_hash")
        )
        object.__setattr__(
            self, "decision_code", reason_code_to_bytes32(self.decision_code, "decision_code")
        )
        object.__setattr__(
            self, "consent_scope", normalize_bytes32(self.consent_scope, "consent_scope")
        )
        object.__setattr__(
            self, "pii_commitment", normalize_bytes32(self.pii_commitment, "pii_commitment")
        )
        object.__setattr__(
            self,
            "regulatory_trail_hash",
            normalize_bytes32(self.regulatory_trail_hash, "regulatory_trail_hash"),
        )
        object.__setattr__(
            self, "pinned_model_id", normalize_bytes32(self.pinned_model_id, "pinned_model_id")
        )

    @classmethod
    def from_receipt_dict(cls, receipt: dict[str, Any]) -> ReceiptV19Fields:
        """Constrói `ReceiptV19Fields` a partir de um dicionário JSON de recibo em modo fail-closed."""
        sd = receipt.get("safety_plane_decision")
        if not isinstance(sd, dict):
            sd = {}

        safety_approved = (
            receipt["safety_approved"]
            if "safety_approved" in receipt and receipt["safety_approved"] is not None
            else sd.get("approved")
        )
        safety_reason_code = (
            receipt["safety_reason_code"]
            if receipt.get("safety_reason_code") is not None
            else sd.get("reason_code")
        )
        safety_veto_hash = (
            receipt["safety_veto_hash"]
            if receipt.get("safety_veto_hash") is not None
            else sd.get("veto_hash")
        )

        required_map: dict[str, Any] = {
            "chain_id": receipt.get("chain_id"),
            "gate_address": receipt.get("gate_address"),
            "proposal_hash": receipt.get("proposal_hash"),
            "model_id": receipt.get("model_id"),
            "model_name": receipt.get("model_name"),
            "model_version": receipt.get("model_version"),
            "policy_id": receipt.get("policy_id"),
            "policy_version": receipt.get("policy_version"),
            "context_hash": receipt.get("context_hash"),
            "evidence_coverage": receipt.get("evidence_coverage"),
            "risk_score": receipt.get("risk_score"),
            "safety_approved": safety_approved,
            "safety_reason_code": safety_reason_code,
            "safety_veto_hash": safety_veto_hash,
            "decision_code": receipt.get("decision_code"),
            "consent_scope": receipt.get("consent_scope"),
            "pii_commitment": receipt.get("pii_commitment"),
            "regulatory_trail_hash": receipt.get("regulatory_trail_hash"),
            "pinned_model_id": receipt.get("pinned_model_id"),
        }
        missing = [k for k, v in required_map.items() if v is None]
        if missing:
            raise ValueError(
                f"campos canônicos de 19 campos ausentes no recibo: {', '.join(missing)}"
            )

        return cls(
            chain_id=int(required_map["chain_id"]),
            gate_address=str(required_map["gate_address"]),
            proposal_hash=str(required_map["proposal_hash"]),
            model_id=str(required_map["model_id"]),
            model_name=str(required_map["model_name"]),
            model_version=str(required_map["model_version"]),
            policy_id=str(required_map["policy_id"]),
            policy_version=str(required_map["policy_version"]),
            context_hash=str(required_map["context_hash"]),
            evidence_coverage=int(required_map["evidence_coverage"]),
            risk_score=int(required_map["risk_score"]),
            safety_approved=bool(required_map["safety_approved"]),
            safety_reason_code=str(required_map["safety_reason_code"]),
            safety_veto_hash=str(required_map["safety_veto_hash"]),
            decision_code=str(required_map["decision_code"]),
            consent_scope=str(required_map["consent_scope"]),
            pii_commitment=str(required_map["pii_commitment"]),
            regulatory_trail_hash=str(required_map["regulatory_trail_hash"]),
            pinned_model_id=str(required_map["pinned_model_id"]),
        )


def rederive_agi_n1_receipt_hash(fields: ReceiptV19Fields) -> str:
    """Re-deriva o `receiptHash` de 19 campos idêntico a `AgiN1GateFacade._finalize`."""
    encoded = _abi_encode_fields(
        [
            (False, _encode_uint256(fields.chain_id)),
            (False, _encode_address(fields.gate_address)),
            (False, _encode_bytes32(fields.proposal_hash)),
            (False, _encode_bytes32(fields.model_id)),
            (True, _encode_string(fields.model_name)),
            (True, _encode_string(fields.model_version)),
            (False, _encode_bytes32(fields.policy_id)),
            (True, _encode_string(fields.policy_version)),
            (False, _encode_bytes32(fields.context_hash)),
            (False, _encode_uint256(fields.evidence_coverage)),
            (False, _encode_uint256(fields.risk_score)),
            (False, _encode_bool(fields.safety_approved)),
            (False, _encode_bytes32(fields.safety_reason_code)),
            (False, _encode_bytes32(fields.safety_veto_hash)),
            (False, _encode_bytes32(fields.decision_code)),
            (False, _encode_bytes32(fields.consent_scope)),
            (False, _encode_bytes32(fields.pii_commitment)),
            (False, _encode_bytes32(fields.regulatory_trail_hash)),
            (False, _encode_bytes32(fields.pinned_model_id)),
        ]
    )
    return keccak256_hex(encoded)


def decode_agi_n1_receipt_sealed_log(log: dict[str, Any]) -> dict[str, Any]:
    """Decodifica um log JSON-RPC do evento `AgiN1ReceiptSealed` de `AgiN1GateFacade`."""
    topics = log.get("topics") or []
    if len(topics) != 4:
        raise ValueError(f"evento AgiN1ReceiptSealed requer 4 topics, obtido {len(topics)}")
    if normalize_bytes32(str(topics[0]), "topic0") != AGI_N1_RECEIPT_SEALED_TOPIC0:
        raise ValueError(f"topic0 inesperado em AgiN1ReceiptSealed: {topics[0]}")

    data_hex = str(log.get("data", ""))
    data = bytes.fromhex(data_hex.removeprefix("0x"))

    model_id = "0x" + _read_word(data, 0).hex()
    off_model_name = int.from_bytes(_read_word(data, 1), "big")
    off_model_version = int.from_bytes(_read_word(data, 2), "big")
    policy_id = "0x" + _read_word(data, 3).hex()
    off_policy_version = int.from_bytes(_read_word(data, 4), "big")
    evidence_coverage = int.from_bytes(_read_word(data, 5), "big")
    risk_score = int.from_bytes(_read_word(data, 6), "big")
    safety_reason_code = "0x" + _read_word(data, 7).hex()
    safety_veto_hash = "0x" + _read_word(data, 8).hex()
    consent_scope = "0x" + _read_word(data, 9).hex()
    pii_commitment = "0x" + _read_word(data, 10).hex()
    regulatory_trail_hash = "0x" + _read_word(data, 11).hex()
    pinned_model_id = "0x" + _read_word(data, 12).hex()

    return {
        "receipt_hash": normalize_bytes32(str(topics[1]), "receipt_hash"),
        "proposal_hash": normalize_bytes32(str(topics[2]), "proposal_hash"),
        "decision_code": normalize_bytes32(str(topics[3]), "decision_code"),
        "model_id": model_id,
        "model_name": _decode_string(data, off_model_name),
        "model_version": _decode_string(data, off_model_version),
        "policy_id": policy_id,
        "policy_version": _decode_string(data, off_policy_version),
        "evidence_coverage": evidence_coverage,
        "risk_score": risk_score,
        "safety_reason_code": safety_reason_code,
        "safety_veto_hash": safety_veto_hash,
        "consent_scope": consent_scope,
        "pii_commitment": pii_commitment,
        "regulatory_trail_hash": regulatory_trail_hash,
        "pinned_model_id": pinned_model_id,
    }


def derive_stage0_decision_fail_closed(receipt: dict[str, Any]) -> str:
    """Re-deriva a decisão G1 -> G2 -> G3 -> G4 do Estágio 0 em modo estritamente fail-closed."""
    if receipt.get("dependency_unavailable") is True:
        return "REJECTED_INDETERMINATE"
    if receipt.get("signature_valid") is not True:
        return "REJECTED_INVALID_SIGNATURE"

    model_version = str(receipt.get("model_version", "")).strip()
    if not model_version or model_version.lower() in FORBIDDEN_MODEL_ALIASES:
        return "REJECTED_INVALID_SIGNATURE"

    safety = receipt.get("safety_plane_decision")
    if not isinstance(safety, dict) or safety.get("approved") is not True:
        return "REJECTED_SAFETY_VETO"

    max_risk = int(receipt.get("policy_max_risk_bps", 5000))
    if int(receipt.get("risk_score", 0)) > max_risk:
        return "REJECTED_POLICY_VIOLATION"

    min_cov = int(receipt.get("policy_min_evidence_coverage_bps", 8000))
    if (
        int(receipt.get("evidence_coverage", 0)) < min_cov
        or int(receipt.get("evidence_refs_count", 1)) < 1
    ):
        return "REJECTED_INSUFFICIENT_EVIDENCE"

    return "APPROVED"
