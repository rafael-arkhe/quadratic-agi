"""Esquemas tipados do copiloto AGI-N1 (proposta N1, recibo on-chain e decisão humana).

Todos os payloads e recibos seguem conformidade com o Decreto 13.135/2026 e a LGPD,
evitando dados pessoais em texto claro em payloads e logs on-chain.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

ZERO_BYTES32 = "0x" + ("00" * 32)
ZERO_ADDRESS = "0x" + ("00" * 20)
MAX_BPS = 10_000

FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(
    {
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

# Constantes do Keccak-f[1600] (Ethereum Keccak-256 com padding 0x01).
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


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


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
    """Retorna o resumo Keccak-256 em hexadecimal com prefixo `0x`."""
    return "0x" + keccak256(data).hex()


def compute_model_id_keccak256(model_name: str, model_version: str) -> str:
    """Deriva `modelId = keccak256(abi.encode(modelName, modelVersion))` alinhado a `ModelRegistry.sol`."""
    name_bytes = model_name.encode("utf-8")
    ver_bytes = model_version.encode("utf-8")

    def _pad32(raw: bytes) -> bytes:
        rem = len(raw) % 32
        return raw if rem == 0 else raw + (b"\x00" * (32 - rem))

    enc_name = len(name_bytes).to_bytes(32, "big") + _pad32(name_bytes)
    enc_ver = len(ver_bytes).to_bytes(32, "big") + _pad32(ver_bytes)
    offset_name = (64).to_bytes(32, "big")
    offset_ver = (64 + len(enc_name)).to_bytes(32, "big")
    return keccak256_hex(offset_name + offset_ver + enc_name + enc_ver)


# Códigos canônicos de decisão alinhados a `ReasonCodes.sol` e `AgiN1GateFacade.sol` em `arkhe-chain`.
REASON_APPROVED = keccak256_hex(b"APPROVED")
REASON_REJECTED_INVALID_SIGNATURE = keccak256_hex(b"REJECTED_INVALID_SIGNATURE")
REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME = keccak256_hex(
    b"REJECTED_UNSUPPORTED_SIGNATURE_SCHEME"
)
REASON_REJECTED_UNAUTHORIZED_SIGNER = keccak256_hex(b"REJECTED_UNAUTHORIZED_SIGNER")
REASON_REJECTED_REPLAY_NONCE = keccak256_hex(b"REJECTED_REPLAY_NONCE")
REASON_REJECTED_MODEL_NOT_PINNED = keccak256_hex(b"REJECTED_MODEL_NOT_PINNED")
REASON_REJECTED_UNKNOWN_MODEL = keccak256_hex(b"REJECTED_UNKNOWN_MODEL")
REASON_REJECTED_SAFETY_VETO = keccak256_hex(b"REJECTED_SAFETY_VETO")
REASON_REJECTED_SAFETY_PLANE = keccak256_hex(b"REJECTED_SAFETY_PLANE")
REASON_REJECTED_COMPLIANCE_VIOLATION = keccak256_hex(b"REJECTED_COMPLIANCE_VIOLATION")
REASON_SAFETY_VETO = keccak256_hex(b"SAFETY_VETO")
REASON_REJECTED_POLICY_VIOLATION = keccak256_hex(b"REJECTED_POLICY_VIOLATION")
REASON_REJECTED_INSUFFICIENT_EVIDENCE = keccak256_hex(b"REJECTED_INSUFFICIENT_EVIDENCE")
REASON_REJECTED_INDETERMINATE = keccak256_hex(b"REJECTED_INDETERMINATE")

SCHEME_ECDSA_SECP256K1 = keccak256_hex(b"ECDSA_SECP256K1")

REASON_CODE_LABELS: dict[str, str] = {
    REASON_APPROVED: "APPROVED",
    REASON_REJECTED_INVALID_SIGNATURE: "REJECTED_INVALID_SIGNATURE",
    REASON_REJECTED_UNSUPPORTED_SIGNATURE_SCHEME: "REJECTED_UNSUPPORTED_SIGNATURE_SCHEME",
    REASON_REJECTED_UNAUTHORIZED_SIGNER: "REJECTED_UNAUTHORIZED_SIGNER",
    REASON_REJECTED_REPLAY_NONCE: "REJECTED_REPLAY_NONCE",
    REASON_REJECTED_MODEL_NOT_PINNED: "REJECTED_MODEL_NOT_PINNED",
    REASON_REJECTED_UNKNOWN_MODEL: "REJECTED_UNKNOWN_MODEL",
    REASON_REJECTED_SAFETY_VETO: "REJECTED_SAFETY_VETO",
    REASON_REJECTED_SAFETY_PLANE: "REJECTED_SAFETY_PLANE",
    REASON_REJECTED_COMPLIANCE_VIOLATION: "REJECTED_COMPLIANCE_VIOLATION",
    REASON_SAFETY_VETO: "SAFETY_VETO",
    REASON_REJECTED_POLICY_VIOLATION: "REJECTED_POLICY_VIOLATION",
    REASON_REJECTED_INSUFFICIENT_EVIDENCE: "REJECTED_INSUFFICIENT_EVIDENCE",
    REASON_REJECTED_INDETERMINATE: "REJECTED_INDETERMINATE",
}

# Padrões de detecção de dados pessoais em texto claro (LGPD / Decreto 13.135/2026).
_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),  # CPF formatado
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),  # E-mail
    re.compile(r"(?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-\d{4}\b"),  # Telefone BR
)
_FORBIDDEN_PII_KEYS: frozenset[str] = frozenset(
    {"cpf", "email", "telefone", "nome_completo", "rg", "cartao_credito"}
)


def normalize_bytes32(value: str, field_name: str = "bytes32") -> str:
    """Valida e normaliza uma string hexadecimal de 32 bytes (`0x` + 64 hex chars)."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} deve ser string hexadecimal")
    cleaned = value.lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64:
        raise ValueError(
            f"{field_name} inválido: esperados 64 caracteres hex, obtidos {len(cleaned)}"
        )
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def normalize_address(value: str, field_name: str = "address") -> str:
    """Valida e normaliza um endereço Ethereum de 20 bytes (`0x` + 40 hex chars)."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} deve ser string hexadecimal")
    cleaned = value.lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 40:
        raise ValueError(
            f"{field_name} inválido: esperados 40 caracteres hex, obtidos {len(cleaned)}"
        )
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def normalize_hex_bytes(value: str, field_name: str = "bytes") -> str:
    """Valida e normaliza bytes em hexadecimal com prefixo `0x`."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} deve ser string hexadecimal")
    cleaned = value.lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) % 2 != 0:
        raise ValueError(f"{field_name} inválido: comprimento hexadecimal ímpar")
    bytes.fromhex(cleaned)
    return "0x" + cleaned


def contains_plaintext_pii(raw_text: str) -> bool:
    """Detecta dados pessoais em texto claro vedados pela LGPD e Decreto 13.135/2026."""
    for pattern in _PII_PATTERNS:
        if pattern.search(raw_text):
            return True
    try:
        parsed = json.loads(raw_text)
    except Exception:
        return False

    def _has_forbidden_key(obj: Any) -> bool:
        if isinstance(obj, dict):
            for key, val in obj.items():
                if str(key).lower() in _FORBIDDEN_PII_KEYS:
                    return True
                if _has_forbidden_key(val):
                    return True
        elif isinstance(obj, list):
            return any(_has_forbidden_key(item) for item in obj)
        return False

    return _has_forbidden_key(parsed)


def decode_reason_label(reason_code: str) -> str:
    """Traduz o hash `bytes32` do código de decisão para seu rótulo canônico."""
    normalized = normalize_bytes32(reason_code, "reason_code")
    return REASON_CODE_LABELS.get(normalized, f"UNKNOWN({normalized})")


@dataclass(frozen=True)
class ComplianceContext:
    """Contexto de conformidade M6 alinhado a `AgiN1GateFacade.ComplianceContext`."""

    consent_scope: str = ZERO_BYTES32
    pii_commitment: str = ZERO_BYTES32
    regulatory_trail_hash: str = ZERO_BYTES32
    pii_exposed: bool = False
    pii_sanitized: bool = True
    decree13135_human_oversight: bool = True
    lgpd_anonymization_opinion: bool = False

    def __post_init__(self) -> None:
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "consent_scope": self.consent_scope,
            "pii_commitment": self.pii_commitment,
            "regulatory_trail_hash": self.regulatory_trail_hash,
            "pii_exposed": self.pii_exposed,
            "pii_sanitized": self.pii_sanitized,
            "decree13135_human_oversight": self.decree13135_human_oversight,
            "lgpd_anonymization_opinion": self.lgpd_anonymization_opinion,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ComplianceContext:
        return cls(
            consent_scope=str(data.get("consent_scope", ZERO_BYTES32)),
            pii_commitment=str(data.get("pii_commitment", ZERO_BYTES32)),
            regulatory_trail_hash=str(data.get("regulatory_trail_hash", ZERO_BYTES32)),
            pii_exposed=bool(data.get("pii_exposed", False)),
            pii_sanitized=bool(data.get("pii_sanitized", True)),
            decree13135_human_oversight=bool(data.get("decree13135_human_oversight", True)),
            lgpd_anonymization_opinion=bool(data.get("lgpd_anonymization_opinion", False)),
        )


@dataclass(frozen=True)
class N1Proposal:
    """Proposta estruturada gerada pelo copiloto N1 para avaliação em `AgiN1GateFacade`."""

    proposal_id: str
    ticket_ref: str
    model_name: str
    model_version: str
    context_hash: str
    payload: bytes
    action_type: str
    is_write_action: bool
    risk_score: int
    evidence_refs: tuple[str, ...]
    evidence_coverage: int
    pii_exposed: bool
    consent_scope: str = ZERO_BYTES32
    pubkey: str = ZERO_ADDRESS
    signature_scheme: str = SCHEME_ECDSA_SECP256K1
    scenario: str = "approved"
    proposal_hash: str = ""
    model_id: str = ""
    nonce: int = 0
    action_type_hash: str = field(init=False)

    def __post_init__(self) -> None:
        if not self.proposal_id.strip():
            raise ValueError("proposal_id não pode ser vazio")
        if not self.ticket_ref.strip():
            raise ValueError("ticket_ref não pode ser vazio")
        if not self.model_name.strip():
            raise ValueError("model_name não pode ser vazio")
        if not self.model_version.strip() or self.model_version.lower() in FORBIDDEN_MODEL_ALIASES:
            raise ValueError(
                f"model_version inválido ou alias mutável proibido: {self.model_version!r}"
            )
        if not self.action_type.strip():
            raise ValueError("action_type não pode ser vazio")
        if not (0 <= self.risk_score <= MAX_BPS):
            raise ValueError(f"risk_score fora do intervalo [0, {MAX_BPS}]: {self.risk_score}")
        if not (0 <= self.evidence_coverage <= MAX_BPS):
            raise ValueError(
                f"evidence_coverage fora do intervalo [0, {MAX_BPS}]: {self.evidence_coverage}"
            )
        if self.nonce < 0:
            raise ValueError(f"nonce não pode ser negativo: {self.nonce}")

        norm_context_hash = normalize_bytes32(self.context_hash, "context_hash")
        object.__setattr__(self, "context_hash", norm_context_hash)
        object.__setattr__(
            self,
            "evidence_refs",
            tuple(normalize_bytes32(ref, "evidence_ref") for ref in self.evidence_refs),
        )
        object.__setattr__(
            self, "consent_scope", normalize_bytes32(self.consent_scope, "consent_scope")
        )
        object.__setattr__(self, "pubkey", normalize_address(self.pubkey, "pubkey"))
        object.__setattr__(
            self, "signature_scheme", normalize_bytes32(self.signature_scheme, "signature_scheme")
        )
        object.__setattr__(
            self, "action_type_hash", keccak256_hex(self.action_type.encode("utf-8"))
        )
        resolved_proposal_hash = (
            normalize_bytes32(self.proposal_hash, "proposal_hash")
            if self.proposal_hash
            else keccak256_hex(f"proposal:{self.proposal_id}:{norm_context_hash}".encode())
        )
        object.__setattr__(self, "proposal_hash", resolved_proposal_hash)
        resolved_model_id = (
            normalize_bytes32(self.model_id, "model_id")
            if self.model_id
            else compute_model_id_keccak256(self.model_name, self.model_version)
        )
        object.__setattr__(self, "model_id", resolved_model_id)

        # Salvaguarda LGPD / Decreto 13.135/2026: bloqueia PII em texto claro no payload.
        payload_text = self.payload.decode("utf-8", errors="replace")
        if contains_plaintext_pii(payload_text):
            raise ValueError(
                "Payload viola conformidade LGPD / Decreto 13.135/2026: "
                "dados pessoais em texto claro não são permitidos"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "proposal_hash": self.proposal_hash,
            "ticket_ref": self.ticket_ref,
            "model_id": self.model_id,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "context_hash": self.context_hash,
            "payload_hex": "0x" + self.payload.hex(),
            "action_type": self.action_type,
            "action_type_hash": self.action_type_hash,
            "is_write_action": self.is_write_action,
            "risk_score": self.risk_score,
            "evidence_refs": list(self.evidence_refs),
            "evidence_coverage": self.evidence_coverage,
            "pii_exposed": self.pii_exposed,
            "consent_scope": self.consent_scope,
            "pubkey": self.pubkey,
            "signature_scheme": self.signature_scheme,
            "nonce": self.nonce,
            "scenario": self.scenario,
        }


@dataclass(frozen=True)
class SafetyDecision:
    """Decisão assinada e não sobrescrevível emitida pelo `SafetyPlane` (G2)."""

    approved: bool
    reason_code: str
    veto_hash: str
    signature: str
    safety_signer: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_code", normalize_bytes32(self.reason_code, "reason_code"))
        object.__setattr__(self, "veto_hash", normalize_bytes32(self.veto_hash, "veto_hash"))
        object.__setattr__(self, "signature", normalize_hex_bytes(self.signature, "signature"))
        object.__setattr__(
            self, "safety_signer", normalize_address(self.safety_signer, "safety_signer")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved": self.approved,
            "reason_code": self.reason_code,
            "veto_hash": self.veto_hash,
            "signature": self.signature,
            "safety_signer": self.safety_signer,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SafetyDecision:
        return cls(
            approved=bool(data["approved"]),
            reason_code=str(data["reason_code"]),
            veto_hash=str(data["veto_hash"]),
            signature=str(data["signature"]),
            safety_signer=str(data["safety_signer"]),
        )


@dataclass(frozen=True)
class OnChainReceipt:
    """Recibo selado on-chain pelo contrato `AgiN1GateFacade` com 18 campos de `SealedReceipt`."""

    approved: bool
    decision_code: str
    decision_label: str
    receipt_hash: str
    model_name: str
    model_version: str
    policy_id: str
    policy_version: str
    context_hash: str
    evidence_coverage: int
    risk_score: int
    safety_plane_decision: SafetyDecision
    chain_id: int
    gate_address: str
    tx_hash: str
    block_number: int
    log_index: int
    proposal_id: str
    action_type: str
    signing_digest: str
    signature: str
    consent_scope: str = ZERO_BYTES32
    pii_commitment: str = ZERO_BYTES32
    regulatory_trail_hash: str = ZERO_BYTES32
    pinned_model_id: str = ZERO_BYTES32
    proposal_hash: str = ZERO_BYTES32
    model_id: str = ZERO_BYTES32
    signature_valid: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "decision_code", normalize_bytes32(self.decision_code, "decision_code")
        )
        object.__setattr__(
            self, "receipt_hash", normalize_bytes32(self.receipt_hash, "receipt_hash")
        )
        object.__setattr__(self, "policy_id", normalize_bytes32(self.policy_id, "policy_id"))
        object.__setattr__(
            self, "context_hash", normalize_bytes32(self.context_hash, "context_hash")
        )
        object.__setattr__(
            self, "gate_address", normalize_address(self.gate_address, "gate_address")
        )
        object.__setattr__(self, "tx_hash", normalize_bytes32(self.tx_hash, "tx_hash"))
        object.__setattr__(
            self, "signing_digest", normalize_bytes32(self.signing_digest, "signing_digest")
        )
        object.__setattr__(self, "signature", normalize_hex_bytes(self.signature, "signature"))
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
        object.__setattr__(
            self, "proposal_hash", normalize_bytes32(self.proposal_hash, "proposal_hash")
        )
        object.__setattr__(self, "model_id", normalize_bytes32(self.model_id, "model_id"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "agi-n1-receipt-v1",
            "approved": self.approved,
            "signature_valid": self.signature_valid,
            "decision_code": self.decision_code,
            "decision_label": self.decision_label,
            "receipt_hash": self.receipt_hash,
            "proposal_hash": self.proposal_hash,
            "model_id": self.model_id,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "context_hash": self.context_hash,
            "evidence_coverage": self.evidence_coverage,
            "risk_score": self.risk_score,
            "safety_plane_decision": self.safety_plane_decision.to_dict(),
            "consent_scope": self.consent_scope,
            "pii_commitment": self.pii_commitment,
            "regulatory_trail_hash": self.regulatory_trail_hash,
            "pinned_model_id": self.pinned_model_id,
            "chain_id": self.chain_id,
            "gate_address": self.gate_address,
            "tx_hash": self.tx_hash,
            "block_number": self.block_number,
            "log_index": self.log_index,
            "proposal_id": self.proposal_id,
            "action_type": self.action_type,
            "signing_digest": self.signing_digest,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OnChainReceipt:
        return cls(
            approved=bool(data["approved"]),
            decision_code=str(data["decision_code"]),
            decision_label=str(data["decision_label"]),
            receipt_hash=str(data["receipt_hash"]),
            model_name=str(data["model_name"]),
            model_version=str(data["model_version"]),
            policy_id=str(data["policy_id"]),
            policy_version=str(data["policy_version"]),
            context_hash=str(data["context_hash"]),
            evidence_coverage=int(data["evidence_coverage"]),
            risk_score=int(data["risk_score"]),
            safety_plane_decision=SafetyDecision.from_dict(data["safety_plane_decision"]),
            chain_id=int(data["chain_id"]),
            gate_address=str(data["gate_address"]),
            tx_hash=str(data["tx_hash"]),
            block_number=int(data["block_number"]),
            log_index=int(data["log_index"]),
            proposal_id=str(data["proposal_id"]),
            action_type=str(data["action_type"]),
            signing_digest=str(data["signing_digest"]),
            signature=str(data["signature"]),
            consent_scope=str(data.get("consent_scope", ZERO_BYTES32)),
            pii_commitment=str(data.get("pii_commitment", ZERO_BYTES32)),
            regulatory_trail_hash=str(data.get("regulatory_trail_hash", ZERO_BYTES32)),
            pinned_model_id=str(data.get("pinned_model_id", ZERO_BYTES32)),
            proposal_hash=str(data.get("proposal_hash", ZERO_BYTES32)),
            model_id=str(data.get("model_id", ZERO_BYTES32)),
            signature_valid=bool(data.get("signature_valid", False)),
        )


@dataclass(frozen=True)
class HumanDecision:
    """Decisão humana registrada pelo atendente N1 exclusivamente após aprovação on-chain."""

    decision_id: str
    proposal_id: str
    receipt_hash: str
    attendant_id: str
    accepted: bool
    rationale_code: str
    decided_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat().replace("+00:00", "Z")
    )

    def __post_init__(self) -> None:
        if not self.decision_id.strip():
            raise ValueError("decision_id não pode ser vazio")
        if not self.proposal_id.strip():
            raise ValueError("proposal_id não pode ser vazio")
        if not self.attendant_id.strip():
            raise ValueError("attendant_id não pode ser vazio")
        if not self.rationale_code.strip():
            raise ValueError("rationale_code não pode ser vazio")
        object.__setattr__(
            self, "receipt_hash", normalize_bytes32(self.receipt_hash, "receipt_hash")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_id": self.decision_id,
            "proposal_id": self.proposal_id,
            "receipt_hash": self.receipt_hash,
            "attendant_id": self.attendant_id,
            "accepted": self.accepted,
            "rationale_code": self.rationale_code,
            "decided_at": self.decided_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HumanDecision:
        return cls(
            decision_id=str(data["decision_id"]),
            proposal_id=str(data["proposal_id"]),
            receipt_hash=str(data["receipt_hash"]),
            attendant_id=str(data["attendant_id"]),
            accepted=bool(data["accepted"]),
            rationale_code=str(data["rationale_code"]),
            decided_at=str(data["decided_at"]),
        )


@dataclass(frozen=True)
class ProposalOutcome:
    """Resultado completo do fluxo de proposta, portão on-chain e entrega ao atendente."""

    proposal: N1Proposal
    receipt: OnChainReceipt
    forwarded_to_attendant: bool
    human_decision: HumanDecision | None
    latency_ms: float

    def __post_init__(self) -> None:
        # Invariante fail-closed: proposta rejeitada nunca chega ao atendente nem gera HumanDecision.
        if not self.receipt.approved and (
            self.forwarded_to_attendant or self.human_decision is not None
        ):
            raise ValueError(
                "Violação de invariante fail-closed: proposta rejeitada não pode ser encaminhada "
                "ao atendente nem gerar HumanDecision"
            )
        if not self.forwarded_to_attendant and self.human_decision is not None:
            raise ValueError(
                "Violação de invariante: HumanDecision não pode existir sem encaminhamento ao atendente"
            )
