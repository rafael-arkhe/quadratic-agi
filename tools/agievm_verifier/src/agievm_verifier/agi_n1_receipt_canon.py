"""Núcleo canônico stdlib puro para recibos AGI-N1 de 19 campos (`AgiN1GateFacade`).

Centraliza a derivação de `receiptHash` sobre os 19 campos de `AgiN1GateFacade._finalize`,
a decodificação do evento `AgiN1ReceiptSealed` e a re-derivação fail-closed do Estágio 0,
sem dependências de terceiros e sem importar `agi_core`, `arkhe_runtime` ou `agi_n1_copilot`.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# Contrato de fronteira TCB e barreira evidencial Telemetria vs Prova (Onda A.4)
# ---------------------------------------------------------------------------

FORBIDDEN_PRODUCER_MODULE_PREFIXES: tuple[str, ...] = (
    "arkhe_runtime",
    "arkhe",
    "agi_n1_copilot",
)
ALLOWED_AGI_CORE_MODULES: frozenset[str] = frozenset(
    {
        "agi_core",
        "agi_core.receipt_kernel",
    }
)
OBSERVATIONAL_TELEMETRY_KINDS: frozenset[str] = frozenset(
    {
        "telemetry",
        "observational_telemetry",
        "observational",
        "metrics",
        "metric",
        "trace",
        "log",
        "logs",
        "self_report",
        "unattested_telemetry",
    }
)
CONFIRMADO_EPISTEMIC_LABELS: frozenset[str] = frozenset({"CONFIRMADO", "CONFIRMED"})

ERR_TCB_ISOLATION_VIOLATION: str = "TCB_ISOLATION_VIOLATION"
ERR_TELEMETRY_AS_PROOF_REJECTED: str = "TELEMETRY_AS_PROOF_REJECTED"
ERR_UNATTESTED_CONFIRMADO_REJECTED: str = "UNATTESTED_CONFIRMADO_REJECTED"

_TELEMETRY_KIND_KEYS: tuple[str, ...] = (
    "evidence_kind",
    "record_kind",
    "payload_kind",
    "kind",
    "source",
    "attestation_kind",
    "proof_kind",
)
_CONFIRMADO_LABEL_KEYS: tuple[str, ...] = (
    "epistemic_label",
    "tau_label",
    "epistemic_status",
)
_CRYPTO_DIGEST_KEYS: tuple[str, ...] = (
    "attestation_digest",
    "proof_digest",
    "receipt_hash",
    "runtime_attestation_sha256",
    "mmr_root",
    "onchain_root",
)
_HEX64_OPTIONAL_0X_RE: re.Pattern[str] = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")
_HEX_NONZERO_RE: re.Pattern[str] = re.compile(r"^(?:0x)?[0-9a-fA-F]{64,}$")


def find_forbidden_producer_modules(
    loaded_modules: Mapping[str, Any] | None = None,
    *,
    allow_receipt_kernel: bool = False,
) -> tuple[str, ...]:
    """Retorna módulos carregados que violam a fronteira TCB do verificador independente."""
    modules = sys.modules if loaded_modules is None else loaded_modules
    leaked: list[str] = []
    for mod in sorted(modules.keys()):
        if any(
            mod == prefix or mod.startswith(f"{prefix}.")
            for prefix in FORBIDDEN_PRODUCER_MODULE_PREFIXES
        ):
            leaked.append(mod)
            continue
        if mod == "agi_core" or mod.startswith("agi_core."):
            if not allow_receipt_kernel or mod not in ALLOWED_AGI_CORE_MODULES:
                leaked.append(mod)
    return tuple(leaked)


def assert_tcb_isolated(
    loaded_modules: Mapping[str, Any] | None = None,
    *,
    allow_receipt_kernel: bool = False,
) -> None:
    """Impõe fail-closed o isolamento de TCB contra módulos do runtime produtor."""
    leaked = find_forbidden_producer_modules(
        loaded_modules,
        allow_receipt_kernel=allow_receipt_kernel,
    )
    if leaked:
        raise AssertionError(
            f"[{ERR_TCB_ISOLATION_VIOLATION}] Violação de fronteira TCB: "
            f"módulos do runtime produtor carregados no verificador: {list(leaked)}"
        )


def _is_non_zero_hex64(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not _HEX64_OPTIONAL_0X_RE.fullmatch(cleaned):
        return False
    hex_body = cleaned[2:] if cleaned.lower().startswith("0x") else cleaned
    return any(ch != "0" for ch in hex_body)


def _has_cryptographic_proof_material(payload: Mapping[str, Any]) -> bool:
    """Verifica presença mínima de material criptográfico não-nulo (assinatura, evento ou MMR)."""
    for sig_key in ("signature", "signature_hex"):
        raw_sig = payload.get(sig_key)
        if isinstance(raw_sig, str):
            cleaned = raw_sig.strip()
            if _HEX_NONZERO_RE.fullmatch(cleaned):
                hex_body = cleaned[2:] if cleaned.lower().startswith("0x") else cleaned
                if any(ch != "0" for ch in hex_body):
                    return True
    sigs = payload.get("signatures")
    if isinstance(sigs, (list, tuple)) and len(sigs) > 0:
        for entry in sigs:
            if isinstance(entry, str) and _HEX_NONZERO_RE.fullmatch(entry.strip()):
                hex_body = (
                    entry.strip()[2:] if entry.strip().lower().startswith("0x") else entry.strip()
                )
                if any(ch != "0" for ch in hex_body):
                    return True
            if isinstance(entry, Mapping):
                for sub_key in ("signature", "signature_hex"):
                    sub_val = entry.get(sub_key)
                    if isinstance(sub_val, str) and _HEX_NONZERO_RE.fullmatch(sub_val.strip()):
                        hex_body = (
                            sub_val.strip()[2:]
                            if sub_val.strip().lower().startswith("0x")
                            else sub_val.strip()
                        )
                        if any(ch != "0" for ch in hex_body):
                            return True
    event = payload.get("event")
    if isinstance(event, Mapping) and isinstance(event.get("topics"), list) and event.get("topics"):
        return True
    mmr_proof = payload.get("mmr_proof")
    if isinstance(mmr_proof, Mapping) and _is_non_zero_hex64(mmr_proof.get("leaf_digest")):
        peaks = mmr_proof.get("peaks")
        if isinstance(peaks, list) and peaks and all(_is_non_zero_hex64(p) for p in peaks):
            return True
    return False


def validate_evidence_not_observational_telemetry(
    payload: Mapping[str, Any],
    *,
    require_cryptographic_proof_for_confirmado: bool = True,
) -> tuple[bool, str]:
    """Barreira evidencial fail-closed: rejeita telemetria observacional como prova ou `CONFIRMADO`."""
    if not isinstance(payload, Mapping):
        return False, f"[{ERR_TELEMETRY_AS_PROOF_REJECTED}] payload evidencial inválido"

    if payload.get("telemetry_only") is True or payload.get("observational_only") is True:
        return (
            False,
            f"[{ERR_TELEMETRY_AS_PROOF_REJECTED}] payload marcado como telemetria observacional "
            "não pode ser aceito como prova ou recibo válido",
        )

    for key in _TELEMETRY_KIND_KEYS:
        raw_kind = payload.get(key)
        if isinstance(raw_kind, str) and raw_kind.strip().lower() in OBSERVATIONAL_TELEMETRY_KINDS:
            return (
                False,
                f"[{ERR_TELEMETRY_AS_PROOF_REJECTED}] campo {key}={raw_kind!r} identifica "
                "telemetria observacional não atestada",
            )

    if require_cryptographic_proof_for_confirmado:
        claims_confirmado = any(
            isinstance(payload.get(key), str)
            and payload[key].strip().upper() in CONFIRMADO_EPISTEMIC_LABELS
            for key in _CONFIRMADO_LABEL_KEYS
        )
        if claims_confirmado:
            has_digest = any(_is_non_zero_hex64(payload.get(key)) for key in _CRYPTO_DIGEST_KEYS)
            has_proof = _has_cryptographic_proof_material(payload)
            if not (has_digest and has_proof):
                return (
                    False,
                    f"[{ERR_UNATTESTED_CONFIRMADO_REJECTED}] rótulo CONFIRMADO exige "
                    "assinatura criptográfica/prova verificável e digest atestado não-nulo",
                )

    return True, "ok"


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

_STRICT_HEX_BODY_RE: re.Pattern[str] = re.compile(r"\A[0-9a-fA-F]*\Z", re.ASCII)


def parse_strict_hex_bytes(
    value: str,
    *,
    expected_len: int | None = None,
    allow_empty: bool = True,
    allow_odd_length: bool = False,
    field_name: str = "hex",
) -> bytes:
    """Decodifica string hexadecimal estrita (sem whitespace interno ou externo).

    Rejeita fail-closed qualquer caractere fora de `[0-9a-fA-F]` após o prefixo opcional
    `0x`/`0X`, fechando o bypass de `bytes.fromhex()` que ignora whitespace ASCII.
    """
    if not isinstance(value, str):
        raise ValueError(f"{field_name} deve ser string hexadecimal")
    cleaned = value[2:] if value.startswith(("0x", "0X")) else value
    if not cleaned:
        if not allow_empty:
            raise ValueError(f"{field_name} hexadecimal vazio inválido: {value!r}")
        raw = b""
    else:
        if not _STRICT_HEX_BODY_RE.fullmatch(cleaned):
            raise ValueError(f"{field_name} hexadecimal inválido: {value!r}")
        if len(cleaned) % 2 != 0:
            if not allow_odd_length:
                raise ValueError(
                    f"{field_name} hexadecimal com comprimento ímpar inválido: {value!r}"
                )
            cleaned = "0" + cleaned
        raw = bytes.fromhex(cleaned)
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(
            f"{field_name} com tamanho inválido: esperado {expected_len} bytes, obtido {len(raw)}"
        )
    return raw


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
    evidence_ok, _ = validate_evidence_not_observational_telemetry(receipt)
    if not evidence_ok:
        return "REJECTED_INVALID_SIGNATURE"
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


# ---------------------------------------------------------------------------
# Contrato de replay determinístico independente (terceiros, zero runtime)
# ---------------------------------------------------------------------------

INDEPENDENT_REPLAY_SCHEMA_VERSION: str = "agievm-independent-replay-bundle-v1"
INDEPENDENT_REPLAY_DOMAIN_SEPARATOR: str = "ARKHE_AGIEVM_INDEPENDENT_REPLAY_BUNDLE_V1"
INDEPENDENT_REPLAY_DOMAIN_TAG: str = keccak256_hex(
    INDEPENDENT_REPLAY_DOMAIN_SEPARATOR.encode("utf-8")
)
INDEPENDENT_REPLAY_FORBIDDEN_MODULE_PREFIXES: tuple[str, ...] = (
    *FORBIDDEN_PRODUCER_MODULE_PREFIXES,
    "agi_core",
    "agi_n1_stages",
)
INDEPENDENT_REPLAY_BUNDLE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "chat_seed",
        "model_id",
        "gas_cost",
        "harness_hash",
        "canonical_payload",
        "receipt_digest",
    }
)

ERR_REPLAY_BUNDLE_INVALID: str = "REPLAY_BUNDLE_INVALID"
ERR_REPLAY_BUNDLE_DIGEST_MISMATCH: str = "REPLAY_BUNDLE_DIGEST_MISMATCH"
ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH: str = "REPLAY_BUNDLE_CHAT_SEED_MISMATCH"
ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH: str = "REPLAY_BUNDLE_MODEL_ID_MISMATCH"
ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH: str = "REPLAY_BUNDLE_GAS_COST_MISMATCH"
ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH: str = "REPLAY_BUNDLE_HARNESS_HASH_MISMATCH"


class IndependentReplayVerificationError(ValueError):
    """Erro fail-closed levantado quando um `IndependentReplayBundle` diverge ou é inválido."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = ERR_REPLAY_BUNDLE_INVALID,
        reason_code: str = ERR_REPLAY_BUNDLE_INVALID,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.reason_code = reason_code


@dataclass(frozen=True)
class IndependentReplayVerificationResult:
    """Resultado imutável da verificação isolada de um `IndependentReplayBundle`."""

    verified: bool
    reason_code: str
    receipt_digest: str
    chat_seed: str
    model_id: str
    gas_cost: int
    harness_hash: str
    detail: str = ""


def _assert_independent_replay_tcb_isolated(
    loaded_modules: Mapping[str, Any] | None = None,
) -> None:
    """Impõe fail-closed o isolamento TCB estrito para verificação independente por terceiros."""
    modules = sys.modules if loaded_modules is None else loaded_modules
    leaked = tuple(
        mod
        for mod in sorted(modules.keys())
        if any(
            mod == prefix or mod.startswith(f"{prefix}.")
            for prefix in INDEPENDENT_REPLAY_FORBIDDEN_MODULE_PREFIXES
        )
    )
    if leaked:
        raise AssertionError(
            f"[{ERR_TCB_ISOLATION_VIOLATION}] Violação de fronteira TCB na verificação "
            f"independente de replay: módulos do runtime carregados: {list(leaked)}"
        )


def _validate_non_zero_bytes32(value: Any, field_name: str) -> str:
    try:
        normalized = normalize_bytes32(value, field_name)
    except ValueError as exc:
        raise IndependentReplayVerificationError(
            f"[{ERR_REPLAY_BUNDLE_INVALID}] {exc}",
            error_code=ERR_REPLAY_BUNDLE_INVALID,
            reason_code=ERR_REPLAY_BUNDLE_INVALID,
        ) from exc
    if normalized == ZERO_BYTES32:
        raise IndependentReplayVerificationError(
            f"[{ERR_REPLAY_BUNDLE_INVALID}] campo {field_name} não pode ser bytes32 nulo",
            error_code=ERR_REPLAY_BUNDLE_INVALID,
            reason_code=ERR_REPLAY_BUNDLE_INVALID,
        )
    return normalized


def _validate_gas_cost(value: Any, field_name: str = "gas_cost") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise IndependentReplayVerificationError(
            f"[{ERR_REPLAY_BUNDLE_INVALID}] campo {field_name} deve ser inteiro positivo: {value!r}",
            error_code=ERR_REPLAY_BUNDLE_INVALID,
            reason_code=ERR_REPLAY_BUNDLE_INVALID,
        )
    if value <= 0 or value >= (1 << 256):
        raise IndependentReplayVerificationError(
            f"[{ERR_REPLAY_BUNDLE_INVALID}] campo {field_name} fora do intervalo uint256 positivo: {value}",
            error_code=ERR_REPLAY_BUNDLE_INVALID,
            reason_code=ERR_REPLAY_BUNDLE_INVALID,
        )
    return value


def _encode_independent_replay_payload(
    *,
    chat_seed: str,
    model_id: str,
    gas_cost: int,
    harness_hash: str,
    schema_version: str = INDEPENDENT_REPLAY_SCHEMA_VERSION,
) -> bytes:
    if schema_version != INDEPENDENT_REPLAY_SCHEMA_VERSION:
        raise IndependentReplayVerificationError(
            f"[{ERR_REPLAY_BUNDLE_INVALID}] schema_version inválido: esperado "
            f"{INDEPENDENT_REPLAY_SCHEMA_VERSION!r}, obtido {schema_version!r}",
            error_code=ERR_REPLAY_BUNDLE_INVALID,
            reason_code=ERR_REPLAY_BUNDLE_INVALID,
        )
    norm_chat_seed = _validate_non_zero_bytes32(chat_seed, "chat_seed")
    norm_model_id = _validate_non_zero_bytes32(model_id, "model_id")
    norm_gas_cost = _validate_gas_cost(gas_cost, "gas_cost")
    norm_harness_hash = _validate_non_zero_bytes32(harness_hash, "harness_hash")
    return _abi_encode_fields(
        [
            (False, _encode_bytes32(INDEPENDENT_REPLAY_DOMAIN_TAG)),
            (True, _encode_string(schema_version)),
            (False, _encode_bytes32(norm_chat_seed)),
            (False, _encode_bytes32(norm_model_id)),
            (False, _encode_uint256(norm_gas_cost)),
            (False, _encode_bytes32(norm_harness_hash)),
        ]
    )


@dataclass(frozen=True)
class IndependentReplayBundle:
    """Contrato imutável de recibo de replay determinístico verificável por terceiros.

    Encapsula `chat_seed`, `model_id`, `gas_cost`, `harness_hash`, `canonical_payload`
    e `receipt_digest` para re-derivação e verificação isolada fail-closed sem importar
    o runtime `arkhe`, `agi_core` ou `agi_n1_stages`.
    """

    chat_seed: str
    model_id: str
    gas_cost: int
    harness_hash: str
    receipt_digest: str
    canonical_payload: str = ""
    schema_version: str = INDEPENDENT_REPLAY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != INDEPENDENT_REPLAY_SCHEMA_VERSION:
            raise IndependentReplayVerificationError(
                f"[{ERR_REPLAY_BUNDLE_INVALID}] schema_version inválido: esperado "
                f"{INDEPENDENT_REPLAY_SCHEMA_VERSION!r}, obtido {self.schema_version!r}",
                error_code=ERR_REPLAY_BUNDLE_INVALID,
                reason_code=ERR_REPLAY_BUNDLE_INVALID,
            )
        norm_chat_seed = _validate_non_zero_bytes32(self.chat_seed, "chat_seed")
        norm_model_id = _validate_non_zero_bytes32(self.model_id, "model_id")
        norm_gas_cost = _validate_gas_cost(self.gas_cost, "gas_cost")
        norm_harness_hash = _validate_non_zero_bytes32(self.harness_hash, "harness_hash")
        norm_receipt_digest = _validate_non_zero_bytes32(self.receipt_digest, "receipt_digest")

        norm_payload = ""
        if self.canonical_payload:
            if not isinstance(self.canonical_payload, str):
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_INVALID}] canonical_payload deve ser string hexadecimal",
                    error_code=ERR_REPLAY_BUNDLE_INVALID,
                    reason_code=ERR_REPLAY_BUNDLE_INVALID,
                )
            clean_payload = self.canonical_payload.strip().lower().removeprefix("0x")
            if not clean_payload or len(clean_payload) % 2 != 0:
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_INVALID}] canonical_payload hexadecimal inválido",
                    error_code=ERR_REPLAY_BUNDLE_INVALID,
                    reason_code=ERR_REPLAY_BUNDLE_INVALID,
                )
            try:
                bytes.fromhex(clean_payload)
            except ValueError as exc:
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_INVALID}] canonical_payload hexadecimal malformado",
                    error_code=ERR_REPLAY_BUNDLE_INVALID,
                    reason_code=ERR_REPLAY_BUNDLE_INVALID,
                ) from exc
            norm_payload = "0x" + clean_payload

        object.__setattr__(self, "chat_seed", norm_chat_seed)
        object.__setattr__(self, "model_id", norm_model_id)
        object.__setattr__(self, "gas_cost", norm_gas_cost)
        object.__setattr__(self, "harness_hash", norm_harness_hash)
        object.__setattr__(self, "receipt_digest", norm_receipt_digest)
        object.__setattr__(self, "canonical_payload", norm_payload)

    @classmethod
    def create(
        cls,
        *,
        chat_seed: str,
        model_id: str,
        gas_cost: int,
        harness_hash: str,
        schema_version: str = INDEPENDENT_REPLAY_SCHEMA_VERSION,
    ) -> IndependentReplayBundle:
        """Constrói e sela um `IndependentReplayBundle` canônico a partir dos campos de replay."""
        payload_bytes = _encode_independent_replay_payload(
            chat_seed=chat_seed,
            model_id=model_id,
            gas_cost=gas_cost,
            harness_hash=harness_hash,
            schema_version=schema_version,
        )
        return cls(
            chat_seed=chat_seed,
            model_id=model_id,
            gas_cost=gas_cost,
            harness_hash=harness_hash,
            receipt_digest=keccak256_hex(payload_bytes),
            canonical_payload="0x" + payload_bytes.hex(),
            schema_version=schema_version,
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> IndependentReplayBundle:
        """Desserializa um dicionário JSON em `IndependentReplayBundle` em modo fail-closed."""
        if not isinstance(data, Mapping):
            raise IndependentReplayVerificationError(
                f"[{ERR_REPLAY_BUNDLE_INVALID}] bundle de replay deve ser um mapeamento JSON",
                error_code=ERR_REPLAY_BUNDLE_INVALID,
                reason_code=ERR_REPLAY_BUNDLE_INVALID,
            )
        evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(
            data,
            require_cryptographic_proof_for_confirmado=False,
        )
        if not evidence_ok:
            raise IndependentReplayVerificationError(
                evidence_reason,
                error_code=ERR_TELEMETRY_AS_PROOF_REJECTED,
                reason_code=ERR_TELEMETRY_AS_PROOF_REJECTED,
            )
        unknown_keys = sorted(
            str(key) for key in data.keys() if key not in INDEPENDENT_REPLAY_BUNDLE_ALLOWED_KEYS
        )
        if unknown_keys:
            raise IndependentReplayVerificationError(
                f"[{ERR_REPLAY_BUNDLE_INVALID}] chaves desconhecidas não permitidas no bundle "
                f"de replay: {', '.join(unknown_keys)}",
                error_code=ERR_REPLAY_BUNDLE_INVALID,
                reason_code=ERR_REPLAY_BUNDLE_INVALID,
            )
        for field_name, raw_value in data.items():
            if (
                isinstance(raw_value, str)
                and unicodedata.normalize("NFC", raw_value).strip().lower()
                in _FORBIDDEN_PLACEHOLDER_VALUES
            ):
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_INVALID}] campo {field_name} contém placeholder "
                    f"proibido pela disciplina AACA/F0.1: {raw_value!r}",
                    error_code=ERR_REPLAY_BUNDLE_INVALID,
                    reason_code=ERR_REPLAY_BUNDLE_INVALID,
                )
        required_keys = ("chat_seed", "model_id", "gas_cost", "harness_hash", "receipt_digest")
        missing = [key for key in required_keys if data.get(key) is None]
        if missing:
            raise IndependentReplayVerificationError(
                f"[{ERR_REPLAY_BUNDLE_INVALID}] campos obrigatórios ausentes no bundle de replay: "
                f"{', '.join(missing)}",
                error_code=ERR_REPLAY_BUNDLE_INVALID,
                reason_code=ERR_REPLAY_BUNDLE_INVALID,
            )
        return cls(
            chat_seed=data["chat_seed"],
            model_id=data["model_id"],
            gas_cost=data["gas_cost"],
            harness_hash=data["harness_hash"],
            receipt_digest=data["receipt_digest"],
            canonical_payload=str(data.get("canonical_payload", "") or ""),
            schema_version=str(data.get("schema_version", INDEPENDENT_REPLAY_SCHEMA_VERSION)),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o `IndependentReplayBundle` em dicionário JSON canônico."""
        return {
            "schema_version": self.schema_version,
            "chat_seed": self.chat_seed,
            "model_id": self.model_id,
            "gas_cost": self.gas_cost,
            "harness_hash": self.harness_hash,
            "canonical_payload": self.canonical_payload
            or ("0x" + self.canonical_payload_bytes().hex()),
            "receipt_digest": self.receipt_digest,
        }

    def canonical_payload_bytes(self) -> bytes:
        """Retorna a codificação ABI canônica dos campos do bundle de replay."""
        return _encode_independent_replay_payload(
            chat_seed=self.chat_seed,
            model_id=self.model_id,
            gas_cost=self.gas_cost,
            harness_hash=self.harness_hash,
            schema_version=self.schema_version,
        )

    def derive_receipt_digest(self) -> str:
        """Re-deriva de forma independente o digest Keccak-256 canônico do bundle."""
        return keccak256_hex(self.canonical_payload_bytes())

    def verify_isolated(
        self,
        *,
        expected_chat_seed: str | None = None,
        expected_model_id: str | None = None,
        expected_gas_cost: int | None = None,
        expected_harness_hash: str | None = None,
        loaded_modules: Mapping[str, Any] | None = None,
    ) -> IndependentReplayVerificationResult:
        """Verifica o bundle em modo estritamente fail-closed e sem módulos do runtime."""
        _assert_independent_replay_tcb_isolated(loaded_modules)

        if expected_chat_seed is not None:
            exp_seed = _validate_non_zero_bytes32(expected_chat_seed, "expected_chat_seed")
            if self.chat_seed != exp_seed:
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH}] chat_seed ({self.chat_seed}) "
                    f"diverge do esperado ({exp_seed})",
                    error_code=ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH,
                    reason_code=ERR_REPLAY_BUNDLE_CHAT_SEED_MISMATCH,
                )

        if expected_model_id is not None:
            exp_model = _validate_non_zero_bytes32(expected_model_id, "expected_model_id")
            if self.model_id != exp_model:
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH}] model_id ({self.model_id}) "
                    f"diverge do esperado ({exp_model})",
                    error_code=ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH,
                    reason_code=ERR_REPLAY_BUNDLE_MODEL_ID_MISMATCH,
                )

        if expected_gas_cost is not None:
            exp_gas = _validate_gas_cost(expected_gas_cost, "expected_gas_cost")
            if self.gas_cost != exp_gas:
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH}] gas_cost ({self.gas_cost}) "
                    f"diverge do esperado ({exp_gas})",
                    error_code=ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH,
                    reason_code=ERR_REPLAY_BUNDLE_GAS_COST_MISMATCH,
                )

        if expected_harness_hash is not None:
            exp_harness = _validate_non_zero_bytes32(expected_harness_hash, "expected_harness_hash")
            if self.harness_hash != exp_harness:
                raise IndependentReplayVerificationError(
                    f"[{ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH}] harness_hash "
                    f"({self.harness_hash}) diverge do esperado ({exp_harness})",
                    error_code=ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH,
                    reason_code=ERR_REPLAY_BUNDLE_HARNESS_HASH_MISMATCH,
                )

        canonical_bytes = self.canonical_payload_bytes()
        expected_payload_hex = "0x" + canonical_bytes.hex()
        if self.canonical_payload and self.canonical_payload != expected_payload_hex:
            raise IndependentReplayVerificationError(
                f"[{ERR_REPLAY_BUNDLE_DIGEST_MISMATCH}] canonical_payload diverge da "
                "codificação ABI canônica re-derivada",
                error_code=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH,
                reason_code=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH,
            )

        derived_digest = keccak256_hex(canonical_bytes)
        if derived_digest != self.receipt_digest:
            raise IndependentReplayVerificationError(
                f"[{ERR_REPLAY_BUNDLE_DIGEST_MISMATCH}] receipt_digest ({self.receipt_digest}) "
                f"diverge do digest re-derivado ({derived_digest})",
                error_code=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH,
                reason_code=ERR_REPLAY_BUNDLE_DIGEST_MISMATCH,
            )

        return IndependentReplayVerificationResult(
            verified=True,
            reason_code="REPLAY_BUNDLE_VERIFIED",
            receipt_digest=derived_digest,
            chat_seed=self.chat_seed,
            model_id=self.model_id,
            gas_cost=self.gas_cost,
            harness_hash=self.harness_hash,
            detail="ok",
        )


def derive_independent_replay_digest(
    *,
    chat_seed: str,
    model_id: str,
    gas_cost: int,
    harness_hash: str,
    schema_version: str = INDEPENDENT_REPLAY_SCHEMA_VERSION,
) -> str:
    """Re-deriva o digest canônico de um recibo de replay independente."""
    payload_bytes = _encode_independent_replay_payload(
        chat_seed=chat_seed,
        model_id=model_id,
        gas_cost=gas_cost,
        harness_hash=harness_hash,
        schema_version=schema_version,
    )
    return keccak256_hex(payload_bytes)


def verify_independent_replay_bundle(
    bundle: IndependentReplayBundle | Mapping[str, Any],
    *,
    expected_chat_seed: str | None = None,
    expected_model_id: str | None = None,
    expected_gas_cost: int | None = None,
    expected_harness_hash: str | None = None,
    loaded_modules: Mapping[str, Any] | None = None,
) -> IndependentReplayVerificationResult:
    """Valida fail-closed um `IndependentReplayBundle` (ou dicionário JSON) em ambiente isolado."""
    _assert_independent_replay_tcb_isolated(loaded_modules)
    target = (
        bundle
        if isinstance(bundle, IndependentReplayBundle)
        else IndependentReplayBundle.from_dict(bundle)
    )
    return target.verify_isolated(
        expected_chat_seed=expected_chat_seed,
        expected_model_id=expected_model_id,
        expected_gas_cost=expected_gas_cost,
        expected_harness_hash=expected_harness_hash,
        loaded_modules=loaded_modules,
    )


# ---------------------------------------------------------------------------
# Contrato canônico unificado de identidade da base confiável (TrustedBaseManifest)
# ---------------------------------------------------------------------------

TRUSTED_BASE_MANIFEST_SCHEMA_VERSION: str = "arkhe-trusted-base-manifest-v1"
TRUSTED_BASE_MANIFEST_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "source_hash",
        "binary_hash",
        "proof_hash",
        "compiler_version",
        "axioms_manifest_hash",
        "declared_scope",
        "residual_risks",
    }
)

ERR_TRUSTED_BASE_INVALID: str = "TRUSTED_BASE_INVALID"
ERR_TRUSTED_BASE_MISSING_FIELD: str = "TRUSTED_BASE_MISSING_FIELD"
ERR_TRUSTED_BASE_SCHEMA_MISMATCH: str = "TRUSTED_BASE_SCHEMA_MISMATCH"
ERR_TRUSTED_BASE_SOURCE_HASH_MISMATCH: str = "TRUSTED_BASE_SOURCE_HASH_MISMATCH"
ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH: str = "TRUSTED_BASE_BINARY_HASH_MISMATCH"
ERR_TRUSTED_BASE_PROOF_HASH_MISMATCH: str = "TRUSTED_BASE_PROOF_HASH_MISMATCH"
ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH: str = "TRUSTED_BASE_COMPILER_VERSION_MISMATCH"
ERR_TRUSTED_BASE_AXIOMS_HASH_MISMATCH: str = "TRUSTED_BASE_AXIOMS_HASH_MISMATCH"
ERR_TRUSTED_BASE_SCOPE_MISMATCH: str = "TRUSTED_BASE_SCOPE_MISMATCH"
ERR_TRUSTED_BASE_RESIDUAL_RISKS_MISMATCH: str = "TRUSTED_BASE_RESIDUAL_RISKS_MISMATCH"

_FORBIDDEN_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "n/a",
        "na",
        "placeholder",
        "fixme",
        "none",
        "null",
        "unknown",
    }
)
_FORBIDDEN_COMPILER_VERSIONS: frozenset[str] = frozenset(
    {
        "",
        "unknown",
        "latest",
        "unpinned",
        "tbd",
        "none",
        "n/a",
        "dev",
    }
)
_SHA256_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não finita proibida pela disciplina AACA/F0.1: {token!r}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (inclusive colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def loads_strict_json(
    raw_text: str,
    *,
    parse_float: Callable[[str], Any] | None = None,
) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1).

    Rejeita constantes não finitas (`NaN`, `Infinity`, `-Infinity`) e chaves
    duplicadas em objetos JSON (incluindo colisões após normalização NFC).
    """
    return json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_float=parse_float,
    )


def loads_strict_json_object(
    raw_text: str,
    *,
    context: str = "JSON",
    parse_float: Callable[[str], Any] | None = None,
) -> dict[str, Any]:
    """Desserializa um objeto JSON em modo estrito fail-closed (AACA/F0.1).

    Rejeita `NaN`/`Infinity`, chaves duplicadas (inclusive colisões pós-NFC) e
    payloads cuja raiz não seja um objeto JSON (`dict`).
    """
    parsed = loads_strict_json(raw_text, parse_float=parse_float)
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: {context} deve conter um objeto JSON")
    return parsed


_loads_strict_json_object = loads_strict_json_object


class TrustedBaseManifestError(ValueError):
    """Erro fail-closed levantado quando um `TrustedBaseManifest` é ausente, inválido ou divergente."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = ERR_TRUSTED_BASE_INVALID,
    ) -> None:
        formatted = (
            message
            if message.startswith("FAIL_CLOSED:")
            else f"FAIL_CLOSED: [{error_code}] {message}"
        )
        super().__init__(formatted)
        self.error_code: str = error_code


def _normalize_trusted_base_sha256(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise TrustedBaseManifestError(
            f"campo {field_name} deve ser digest SHA-256 hexadecimal (64 chars): {value!r}",
            error_code=ERR_TRUSTED_BASE_INVALID,
        )
    cleaned = value.strip().lower().removeprefix("0x")
    if not _SHA256_HEX_RE.fullmatch(cleaned):
        raise TrustedBaseManifestError(
            f"campo {field_name} não é um SHA-256 hexadecimal válido: {value!r}",
            error_code=ERR_TRUSTED_BASE_INVALID,
        )
    if all(ch == "0" for ch in cleaned):
        raise TrustedBaseManifestError(
            f"campo {field_name} não pode ser digest SHA-256 nulo",
            error_code=ERR_TRUSTED_BASE_INVALID,
        )
    return cleaned


def _normalize_non_empty_text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TrustedBaseManifestError(
            f"campo {field_name} deve ser texto não vazio: {value!r}",
            error_code=ERR_TRUSTED_BASE_INVALID,
        )
    cleaned = unicodedata.normalize("NFC", value).strip()
    if cleaned.lower() in _FORBIDDEN_PLACEHOLDER_VALUES:
        raise TrustedBaseManifestError(
            f"campo {field_name} contém placeholder proibido pela disciplina AACA/F0.1: {value!r}",
            error_code=ERR_TRUSTED_BASE_INVALID,
        )
    return cleaned


def _normalize_residual_risks(value: Any) -> tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray)) or not isinstance(value, Sequence):
        raise TrustedBaseManifestError(
            "campo residual_risks deve ser uma sequência não vazia de strings",
            error_code=ERR_TRUSTED_BASE_INVALID,
        )
    normalized: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise TrustedBaseManifestError(
                f"entrada inválida em residual_risks: {item!r}",
                error_code=ERR_TRUSTED_BASE_INVALID,
            )
        cleaned = unicodedata.normalize("NFC", item).strip()
        if cleaned.lower() in _FORBIDDEN_PLACEHOLDER_VALUES:
            raise TrustedBaseManifestError(
                f"entrada em residual_risks contém placeholder proibido pela disciplina AACA/F0.1: "
                f"{item!r}",
                error_code=ERR_TRUSTED_BASE_INVALID,
            )
        normalized.append(cleaned)
    if not normalized:
        raise TrustedBaseManifestError(
            "campo residual_risks não pode ser vazio (exige declaração explícita de riscos residuais)",
            error_code=ERR_TRUSTED_BASE_INVALID,
        )
    return tuple(normalized)


@dataclass(frozen=True)
class TrustedBaseManifest:
    """Contrato imutável e canônico de identidade da base confiável (TCB).

    Compartilhado entre `scripts/verify_formal_bundle.py` e `tools/agievm_verifier`
    em stdlib puro, garantindo validação fail-closed de:
    `source_hash`, `binary_hash`, `proof_hash`, `compiler_version`,
    `axioms_manifest_hash`, `declared_scope` e `residual_risks`.
    """

    source_hash: str
    binary_hash: str
    proof_hash: str
    compiler_version: str
    axioms_manifest_hash: str
    declared_scope: str
    residual_risks: tuple[str, ...]
    schema_version: str = TRUSTED_BASE_MANIFEST_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != TRUSTED_BASE_MANIFEST_SCHEMA_VERSION:
            raise TrustedBaseManifestError(
                f"schema_version inválido: esperado {TRUSTED_BASE_MANIFEST_SCHEMA_VERSION!r}, "
                f"obtido {self.schema_version!r}",
                error_code=ERR_TRUSTED_BASE_SCHEMA_MISMATCH,
            )
        norm_source = _normalize_trusted_base_sha256(self.source_hash, "source_hash")
        norm_binary = _normalize_trusted_base_sha256(self.binary_hash, "binary_hash")
        norm_proof = _normalize_trusted_base_sha256(self.proof_hash, "proof_hash")
        norm_compiler = _normalize_non_empty_text(self.compiler_version, "compiler_version")
        if norm_compiler.lower() in _FORBIDDEN_COMPILER_VERSIONS:
            raise TrustedBaseManifestError(
                f"compiler_version não fixado ou proibido: {norm_compiler!r}",
                error_code=ERR_TRUSTED_BASE_INVALID,
            )
        norm_axioms = _normalize_trusted_base_sha256(
            self.axioms_manifest_hash, "axioms_manifest_hash"
        )
        norm_scope = _normalize_non_empty_text(self.declared_scope, "declared_scope")
        norm_risks = _normalize_residual_risks(self.residual_risks)

        object.__setattr__(self, "source_hash", norm_source)
        object.__setattr__(self, "binary_hash", norm_binary)
        object.__setattr__(self, "proof_hash", norm_proof)
        object.__setattr__(self, "compiler_version", norm_compiler)
        object.__setattr__(self, "axioms_manifest_hash", norm_axioms)
        object.__setattr__(self, "declared_scope", norm_scope)
        object.__setattr__(self, "residual_risks", norm_risks)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TrustedBaseManifest:
        """Desserializa um mapeamento JSON em `TrustedBaseManifest` em modo fail-closed."""
        if not isinstance(data, Mapping):
            raise TrustedBaseManifestError(
                "manifesto de base confiável deve ser um objeto JSON",
                error_code=ERR_TRUSTED_BASE_INVALID,
            )
        evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(
            data,
            require_cryptographic_proof_for_confirmado=False,
        )
        if not evidence_ok:
            raise TrustedBaseManifestError(
                evidence_reason,
                error_code=ERR_TELEMETRY_AS_PROOF_REJECTED,
            )

        unknown_keys = sorted(
            str(key) for key in data.keys() if key not in TRUSTED_BASE_MANIFEST_ALLOWED_KEYS
        )
        if unknown_keys:
            raise TrustedBaseManifestError(
                f"chaves desconhecidas não permitidas em TrustedBaseManifest: "
                f"{', '.join(unknown_keys)}",
                error_code=ERR_TRUSTED_BASE_INVALID,
            )

        required_fields = (
            "source_hash",
            "binary_hash",
            "proof_hash",
            "compiler_version",
            "axioms_manifest_hash",
            "declared_scope",
            "residual_risks",
        )
        missing = [field for field in required_fields if data.get(field) is None]
        if missing:
            raise TrustedBaseManifestError(
                f"campos obrigatórios ausentes em TrustedBaseManifest: {', '.join(missing)}",
                error_code=ERR_TRUSTED_BASE_MISSING_FIELD,
            )

        schema_version = data.get("schema_version", TRUSTED_BASE_MANIFEST_SCHEMA_VERSION)
        if not isinstance(schema_version, str):
            raise TrustedBaseManifestError(
                f"schema_version inválido em TrustedBaseManifest: {schema_version!r}",
                error_code=ERR_TRUSTED_BASE_SCHEMA_MISMATCH,
            )

        return cls(
            source_hash=data["source_hash"],
            binary_hash=data["binary_hash"],
            proof_hash=data["proof_hash"],
            compiler_version=data["compiler_version"],
            axioms_manifest_hash=data["axioms_manifest_hash"],
            declared_scope=data["declared_scope"],
            residual_risks=data["residual_risks"],
            schema_version=schema_version,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o `TrustedBaseManifest` em dicionário compatível com JSON canônico."""
        return {
            "axioms_manifest_hash": self.axioms_manifest_hash,
            "binary_hash": self.binary_hash,
            "compiler_version": self.compiler_version,
            "declared_scope": self.declared_scope,
            "proof_hash": self.proof_hash,
            "residual_risks": list(self.residual_risks),
            "schema_version": self.schema_version,
            "source_hash": self.source_hash,
        }

    def to_canonical_json(self) -> str:
        """Emite a representação JSON canônica determinística conforme RFC 8785 (JCS)."""
        return canonicalize_jcs(self.to_dict())

    def canonical_sha256(self) -> str:
        """Calcula o resumo SHA-256 do JSON canônico do manifesto."""
        return hashlib.sha256(self.to_canonical_json().encode("utf-8")).hexdigest()

    def verify_consistency(
        self,
        expected: TrustedBaseManifest | Mapping[str, Any],
    ) -> TrustedBaseManifest:
        """Valida consistência estrita fail-closed entre este manifesto e um manifesto esperado."""
        target = (
            expected
            if isinstance(expected, TrustedBaseManifest)
            else TrustedBaseManifest.from_dict(expected)
        )
        checks: tuple[tuple[str, Any, Any, str], ...] = (
            (
                "schema_version",
                self.schema_version,
                target.schema_version,
                ERR_TRUSTED_BASE_SCHEMA_MISMATCH,
            ),
            (
                "source_hash",
                self.source_hash,
                target.source_hash,
                ERR_TRUSTED_BASE_SOURCE_HASH_MISMATCH,
            ),
            (
                "binary_hash",
                self.binary_hash,
                target.binary_hash,
                ERR_TRUSTED_BASE_BINARY_HASH_MISMATCH,
            ),
            (
                "proof_hash",
                self.proof_hash,
                target.proof_hash,
                ERR_TRUSTED_BASE_PROOF_HASH_MISMATCH,
            ),
            (
                "compiler_version",
                self.compiler_version,
                target.compiler_version,
                ERR_TRUSTED_BASE_COMPILER_VERSION_MISMATCH,
            ),
            (
                "axioms_manifest_hash",
                self.axioms_manifest_hash,
                target.axioms_manifest_hash,
                ERR_TRUSTED_BASE_AXIOMS_HASH_MISMATCH,
            ),
            (
                "declared_scope",
                self.declared_scope,
                target.declared_scope,
                ERR_TRUSTED_BASE_SCOPE_MISMATCH,
            ),
            (
                "residual_risks",
                self.residual_risks,
                target.residual_risks,
                ERR_TRUSTED_BASE_RESIDUAL_RISKS_MISMATCH,
            ),
        )
        for field_name, actual_val, expected_val, error_code in checks:
            if actual_val != expected_val:
                raise TrustedBaseManifestError(
                    f"divergência em {field_name}: esperado {expected_val!r}, obtido {actual_val!r}",
                    error_code=error_code,
                )
        return self


_JCS_SHORT_ESCAPES: dict[str, str] = {
    "\b": "\\b",
    "\t": "\\t",
    "\n": "\\n",
    "\f": "\\f",
    "\r": "\\r",
    '"': '\\"',
    "\\": "\\\\",
}


def _jcs_escape_string(value: str, *, normalize_nfc: bool = True) -> str:
    """Serializa uma string JSON com normalização NFC (AACA/F0.1) e escape mínimo RFC 8785 §3.2.2.2."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"String contém surrogate Unicode inválido para RFC 8785 (JCS): {exc}"
        ) from exc

    normalized = unicodedata.normalize("NFC", value) if normalize_nfc else value

    out: list[str] = ['"']
    for ch in normalized:
        short = _JCS_SHORT_ESCAPES.get(ch)
        if short is not None:
            out.append(short)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(value: float) -> str:
    """Formata float IEEE 754 conforme ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError(f"Número não finito proibido em RFC 8785 (JCS): {value!r}")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0.0 else ""
    raw = repr(abs(value))
    if "e" in raw or "E" in raw:
        mantissa_str, exp_str = raw.lower().split("e", 1)
        exp_offset = int(exp_str)
    else:
        mantissa_str = raw
        exp_offset = 0

    if "." in mantissa_str:
        int_part, frac_part = mantissa_str.split(".", 1)
        raw_digits = int_part + frac_part
        # Posição do primeiro dígito significativo relativa ao ponto decimal.
        raw_exp = len(int_part) - 1 + exp_offset
    else:
        raw_digits = mantissa_str
        raw_exp = len(mantissa_str) - 1 + exp_offset

    leading_zeros = len(raw_digits) - len(raw_digits.lstrip("0"))
    digits = raw_digits[leading_zeros:].rstrip("0")
    exponent = raw_exp - leading_zeros

    k = len(digits)
    n = exponent + 1

    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"

    mantissa_out = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    exp_sign = "+" if exponent > 0 else "-"
    return f"{sign}{mantissa_out}e{exp_sign}{abs(exponent)}"


def _jcs_utf16_sort_key(key: str) -> bytes:
    """Retorna chave de ordenação por unidades de código UTF-16 (RFC 8785 §3.2.3)."""
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"Chave de objeto contém surrogate Unicode inválido para RFC 8785 (JCS): {exc}"
        ) from exc


def _jcs_serialize(value: Any, parts: list[str], *, normalize_nfc: bool = True) -> None:
    if value is None:
        parts.append("null")
        return
    if isinstance(value, bool):
        parts.append("true" if value else "false")
        return
    if isinstance(value, int):
        parts.append(str(value))
        return
    if isinstance(value, float):
        parts.append(_jcs_format_float(value))
        return
    if isinstance(value, str):
        parts.append(_jcs_escape_string(value, normalize_nfc=normalize_nfc))
        return
    if isinstance(value, (list, tuple)):
        parts.append("[")
        for idx, item in enumerate(value):
            if idx > 0:
                parts.append(",")
            _jcs_serialize(item, parts, normalize_nfc=normalize_nfc)
        parts.append("]")
        return
    if isinstance(value, Mapping):
        items: list[tuple[bytes, str, Any]] = []
        seen_keys: set[str] = set()
        for raw_key, member_val in value.items():
            if not isinstance(raw_key, str):
                raise TypeError(
                    f"Chave de objeto JSON deve ser str em RFC 8785 (JCS), recebido {type(raw_key).__name__}"
                )
            try:
                raw_key.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    f"Chave de objeto contém surrogate Unicode inválido para RFC 8785 (JCS): {exc}"
                ) from exc
            norm_key = unicodedata.normalize("NFC", raw_key) if normalize_nfc else raw_key
            if norm_key in seen_keys:
                raise ValueError(
                    f"FAIL_CLOSED: colisão de chave JSON após normalização NFC (AACA/F0.1): "
                    f"{norm_key!r}"
                )
            seen_keys.add(norm_key)
            items.append((_jcs_utf16_sort_key(norm_key), norm_key, member_val))
        items.sort(key=lambda item: item[0])
        parts.append("{")
        for idx, (_, key, member_val) in enumerate(items):
            if idx > 0:
                parts.append(",")
            parts.append(_jcs_escape_string(key, normalize_nfc=normalize_nfc))
            parts.append(":")
            _jcs_serialize(member_val, parts, normalize_nfc=normalize_nfc)
        parts.append("}")
        return
    raise TypeError(f"Tipo não suportado em RFC 8785 (JCS): {type(value).__name__}")


def normalize_nfc_json(value: Any) -> Any:
    """Normaliza recursivamente strings e chaves JSON para UTF-8 NFC (AACA/F0.1) em modo fail-closed.

    Rejeita floats não-finitos (`NaN`/`Infinity`), surrogates isolados, chaves não-string e
    colisões de chaves após normalização NFC, ordenando chaves por unidades de código UTF-16-BE.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"FAIL_CLOSED: número não finito proibido em NFC/JCS: {value!r}")
        if value == 0.0:
            return 0
        return value
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(
                f"String contém surrogate Unicode inválido para RFC 8785 (JCS): {exc}"
            ) from exc
        return unicodedata.normalize("NFC", value)
    if isinstance(value, (list, tuple)):
        return [normalize_nfc_json(item) for item in value]
    if isinstance(value, Mapping):
        normalized_items: list[tuple[bytes, str, Any]] = []
        seen_keys: set[str] = set()
        for raw_key, member_val in value.items():
            if not isinstance(raw_key, str):
                raise TypeError(
                    f"Chave de objeto JSON deve ser str em RFC 8785 (JCS), recebido {type(raw_key).__name__}"
                )
            try:
                raw_key.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    f"Chave de objeto contém surrogate Unicode inválido para RFC 8785 (JCS): {exc}"
                ) from exc
            norm_key = unicodedata.normalize("NFC", raw_key)
            if norm_key in seen_keys:
                raise ValueError(
                    f"FAIL_CLOSED: chave JSON duplicada após normalização NFC (AACA/F0.1): "
                    f"{norm_key!r}"
                )
            seen_keys.add(norm_key)
            normalized_items.append(
                (_jcs_utf16_sort_key(norm_key), norm_key, normalize_nfc_json(member_val))
            )
        normalized_items.sort(key=lambda item: item[0])
        return {key: val for _, key, val in normalized_items}
    raise TypeError(f"Tipo não suportado em RFC 8785 (JCS): {type(value).__name__}")


def canonicalize_jcs(payload: Any, *, normalize_nfc: bool = True) -> str:
    """Serializa `payload` em JSON canônico conforme AACA/F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`), stdlib-only.

    Regras normativas:
    - Normalização Unicode NFC antes da ordenação e emissão de strings/chaves (rejeitando
      colisões de chaves pós-NFC em modo fail-closed quando `normalize_nfc=True`).
    - Chaves de objetos ordenadas por unidades de código UTF-16 (big-endian).
    - Números IEEE 754 formatados conforme ECMAScript `Number::toString` (`-0.0` -> `0`,
      `1.0` -> `1`, limiares de notação fixa/científica `1e-6`/`1e-7` e `1e20`/`1e21`).
    - Rejeição fail-closed para `NaN`, `Infinity`, surrogates isolados e chaves não-string.
    """
    parts: list[str] = []
    _jcs_serialize(payload, parts, normalize_nfc=normalize_nfc)
    return "".join(parts)


def canonicalize_nfc_jcs_bytes(obj: Any) -> bytes:
    """Serializa `obj` em bytes UTF-8 determinísticos `UTF-8 -> NFC -> RFC 8785 JCS` (`allow_nan=False`)."""
    return canonicalize_jcs(obj, normalize_nfc=True).encode("utf-8")


def sha256_nfc_jcs_json(payload: Any, *, prefix_0x: bool = False) -> str:
    """Calcula SHA-256 hexadecimal do JSON canônico AACA/F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`)."""
    digest = hashlib.sha256(canonicalize_nfc_jcs_bytes(payload)).hexdigest()
    return f"0x{digest}" if prefix_0x else digest


# ---------------------------------------------------------------------------
# Normalização anti-evasão Unicode e detecção de PII em texto claro (LGPD)
# ---------------------------------------------------------------------------

# Caracteres invisíveis, fillers não-Cf, bidi, variation selectors e tags Unicode
# espelhando exatamente o contrato fechado de `agi_n1_stages.safety.normalize_for_pii_detection`
# sem importar `agi_core` nem `agi_n1_stages` (preservando o TCB mínimo stdlib-only).
PII_INVISIBLE_AND_BIDI_CHARS: frozenset[str] = frozenset(
    {
        "\u00ad",  # SOFT HYPHEN
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u061c",  # ARABIC LETTER MARK
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u17b4",  # KHMER VOWEL INHERENT AQ
        "\u17b5",  # KHMER VOWEL INHERENT AA
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2060",  # WORD JOINER
        "\u2061",  # FUNCTION APPLICATION
        "\u2062",  # INVISIBLE TIMES
        "\u2063",  # INVISIBLE SEPARATOR
        "\u2064",  # INVISIBLE PLUS
        "\u2065",  # UNASSIGNED INVISIBLE FORMAT
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\u206a",  # INHIBIT SYMMETRIC SWAPPING
        "\u206b",  # ACTIVATE SYMMETRIC SWAPPING
        "\u206c",  # INHIBIT ARABIC FORM SHAPING
        "\u206d",  # ACTIVATE ARABIC FORM SHAPING
        "\u206e",  # NATIONAL DIGIT SHAPES
        "\u206f",  # NOMINAL DIGIT SHAPES
        "\u2800",  # BRAILLE PATTERN BLANK
        "\u3164",  # HANGUL FILLER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        *(chr(cp) for cp in range(0xFE00, 0xFE10)),  # VARIATION SELECTORS
        *(chr(cp) for cp in range(0xE0000, 0xE0080)),  # TAGS
        *(chr(cp) for cp in range(0xE0100, 0xE01F0)),  # VARIATION SELECTORS SUPPLEMENT
    }
)

# Tabela determinística de folding de homóglifos UTS #39 (cirílico, grego e pontuação confusável -> ASCII),
# em paridade exata com `agi_n1_stages.safety._PII_UTS39_HOMOGLYPH_MAP`.
PII_UTS39_HOMOGLYPH_MAP: Mapping[str, str] = {
    # Cirílico maiúsculo
    "\u0410": "A",
    "\u0412": "B",
    "\u0421": "C",
    "\u0415": "E",
    "\u041d": "H",
    "\u0406": "I",
    "\u0407": "I",
    "\u04c0": "I",
    "\u0408": "J",
    "\u041a": "K",
    "\u041c": "M",
    "\u041e": "O",
    "\u0420": "P",
    "\u051a": "Q",
    "\u0405": "S",
    "\u0422": "T",
    "\u0474": "V",
    "\u051c": "W",
    "\u0425": "X",
    "\u0423": "Y",
    "\u04ae": "Y",
    # Cirílico minúsculo
    "\u0430": "a",
    "\u0432": "b",
    "\u0441": "c",
    "\u0501": "d",
    "\u0435": "e",
    "\u04bd": "e",
    "\u043d": "h",
    "\u04bb": "h",
    "\u0456": "i",
    "\u0457": "i",
    "\u0458": "j",
    "\u043a": "k",
    "\u04cf": "l",
    "\u043c": "m",
    "\u043e": "o",
    "\u0440": "p",
    "\u051b": "q",
    "\u0455": "s",
    "\u0442": "t",
    "\u0475": "v",
    "\u051d": "w",
    "\u0445": "x",
    "\u0443": "y",
    "\u04af": "y",
    # Grego maiúsculo
    "\u0391": "A",
    "\u0392": "B",
    "\u03f9": "C",
    "\u0395": "E",
    "\u0397": "H",
    "\u0399": "I",
    "\u037f": "J",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u0396": "Z",
    # Grego minúsculo
    "\u03b1": "a",
    "\u03b2": "b",
    "\u03c2": "c",
    "\u03f2": "c",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03f3": "j",
    "\u03ba": "k",
    "\u03bc": "m",
    "\u03b7": "n",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03bd": "v",
    "\u03c7": "x",
    "\u03b6": "z",
    # Pontuação confusável (UTS #39 -> ASCII)
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
    "\u2024": ".",
    "\u3002": ".",
    "\u2044": "/",
    "\u2215": "/",
}

_PII_INVISIBLE_TRANSLATION_TABLE: dict[int, None] = {
    ord(ch): None for ch in PII_INVISIBLE_AND_BIDI_CHARS
}

_PII_NORMALIZATION_TRANSLATION_TABLE: dict[int, str | None] = {
    **_PII_INVISIBLE_TRANSLATION_TABLE,
    **{ord(src): dst for src, dst in PII_UTS39_HOMOGLYPH_MAP.items()},
}

_CLEARTEXT_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cpf_formatado", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("cpf_rotulado", re.compile(r"(?i)\bcpf\s*[:=#]?\s*\d{11}\b")),
    ("cnpj_formatado", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("telefone_br", re.compile(r"(?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-\d{4}\b")),
)

_SENSITIVE_MARKER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "marcador_sensivel",
        re.compile(
            r"\b(?:SENHA_BANCO|BIOMETRIA_BRUTA|PRONTUARIO_SIGILOSO|CPF_PROIBIDO|RAW_PII_LEAK)\b",
            re.IGNORECASE,
        ),
    ),
)


def normalize_for_pii_scan(raw_text: str) -> str:
    """Normaliza texto somente para leitura na varredura anti-evasão de PII (paridade com `agi_n1_stages.safety`).

    Contrato determinístico fechado (espelhando `agi_n1_stages.safety.normalize_for_pii_detection`
    sem importar `agi_core` nem `agi_n1_stages`):
    1. Remoção de caracteres invisíveis, fillers (`U+3164`, `U+2800`, `U+FFA0`), bidi,
       variation selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`) e tags (`U+E0000..U+E007F`).
    2. Normalização `NFKC` seguida de folding determinístico UTS #39 (homóglifos cirílicos,
       gregos e pontuação confusável para ASCII).
    3. Decomposição `NFD` com remoção de marcas combinantes (`Mn`) e caracteres de formato (`Cf`).
    """
    cleaned = raw_text.translate(_PII_INVISIBLE_TRANSLATION_TABLE)
    folded = unicodedata.normalize("NFKC", cleaned).translate(_PII_NORMALIZATION_TRANSLATION_TABLE)
    nfd = unicodedata.normalize("NFD", folded)
    return "".join(ch for ch in nfd if unicodedata.category(ch) not in ("Mn", "Cf"))


def find_cleartext_pii(
    raw_text: str,
    *,
    include_sensitive_markers: bool = False,
) -> tuple[str, ...]:
    """Detecta rótulos canônicos de PII em texto claro após normalização anti-evasão Unicode."""
    normalized = normalize_for_pii_scan(raw_text)
    patterns = (
        (*_CLEARTEXT_PII_PATTERNS, *_SENSITIVE_MARKER_PATTERNS)
        if include_sensitive_markers
        else _CLEARTEXT_PII_PATTERNS
    )
    return tuple(label for label, pattern in patterns if pattern.search(normalized))


def verify_trusted_base_manifest(
    actual: TrustedBaseManifest | Mapping[str, Any],
    expected: TrustedBaseManifest | Mapping[str, Any],
) -> TrustedBaseManifest:
    """Valida consistência fail-closed entre dois manifestos `TrustedBaseManifest`."""
    actual_manifest = (
        actual if isinstance(actual, TrustedBaseManifest) else TrustedBaseManifest.from_dict(actual)
    )
    return actual_manifest.verify_consistency(expected)
