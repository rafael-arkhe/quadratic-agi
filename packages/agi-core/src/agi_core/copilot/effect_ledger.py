"""Contrato e protocolo do Effect Ledger idempotente no acoplamento proposta -> HumanDecision.

Reutiliza diretamente o schema canônico cross-language v1 (`arkhe.effect-ledger.v1`)
estabelecido em `agi_core.receipt_kernel`, evitando duplicação de enums ou máquinas
de estado paralelas.
"""

from __future__ import annotations

import decimal
import hashlib
import json
import math
import re
import sqlite3
import time
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from agi_core.copilot.schemas import ZERO_BYTES32, HumanDecision, OnChainReceipt
from agi_core.langgraph_contract import LangGraphContractError, strict_json_loads
from agi_core.receipt_kernel import (
    CANONICAL_EFFECT_TRANSITIONS,
    EFFECT_LEDGER_SCHEMA_VERSION,
    EffectLedgerError,
    EffectLedgerState,
    EffectLedgerTransitionRecord,
    parse_effect_ledger_transition_json,
    parse_effect_state,
    serialize_effect_ledger_transition_json,
    validate_effect_transition,
)
from agi_core.usf_p7_studio import (
    UsfBundleDigestContract,
    UsfReconciliationResult,
    UsfWormBlockSink,
    UsfWormRecord,
    WormBlockReceipt,
    enforce_usf_p7_bundle_gate,
    reconcile_quarantined_record,
)

COPILOT_IDEMPOTENCY_DOMAIN: bytes = b"ARKHE:COPILOT:EFFECT_LEDGER:IDEMPOTENCY:v1\x00"
REDACTED_AFTER_TTL_MARKER: str = "[REDACTED_AFTER_TTL]"

AACA_OPERATIONAL_SEAMS_VERSION: str = "arkhe.aaca.operational-seams.v1"
AACA_RECEIPT_REF_DOMAIN: bytes = b"ARKHE:AACA:COMPETENCE_RECEIPT_REF:v1\x00"

REASON_REJECTED_NO_ADMISSION: str = "REJECTED_NO_ADMISSION"
REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE: str = "REJECTED_INSUFFICIENT_EPISTEMIC_STATE"
REASON_REJECTED_ALGORITHM_MISMATCH: str = "REJECTED_ALGORITHM_MISMATCH"
REASON_REJECTED_UNRECONCILED_FAILURE: str = "REJECTED_UNRECONCILED_FAILURE"

ContainmentLevel = Literal["L0", "L1", "L2", "L3", "L4", "L5"]

CANONICAL_CONTAINMENT_LEVELS: tuple[ContainmentLevel, ...] = (
    "L0",
    "L1",
    "L2",
    "L3",
    "L4",
    "L5",
)

CONTAINMENT_LEVEL_ORDER: Mapping[ContainmentLevel, int] = MappingProxyType(
    {
        "L0": 0,
        "L1": 1,
        "L2": 2,
        "L3": 3,
        "L4": 4,
        "L5": 5,
    }
)

_ZERO_SHA256_HEX = "0" * 64
_JCS_MAX_SAFE_INT = (1 << 53) - 1
_AACA_ALGORITHM_ID_RE = re.compile(r"^A(?:[1-9]|1[0-9]|2[0-3])$")
_AACA_GATE_ID_RE = re.compile(r"^A-G[0-8]$")


def _jcs_encode_number(value: int | float) -> str:
    """Serializa número JSON segundo ECMAScript `Number::toString` (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: booleano não é número JCS válido: {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    if isinstance(value, int):
        if abs(value) > _JCS_MAX_SAFE_INT:
            raise AacaOperationalSeamError(
                f"FAIL_CLOSED: inteiro fora da faixa segura IEEE-754 (±{_JCS_MAX_SAFE_INT}) em JCS: {value!r}.",
                reason=REASON_REJECTED_NO_ADMISSION,
                invariant="AACA-S5",
            )
        return str(value)
    if not math.isfinite(value):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: valor numérico não finito (NaN/Inf) proibido em JCS (RFC 8785): {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    if value == 0.0:
        return "0"
    sign = "-" if value < 0.0 else ""
    _, digit_tuple, exp = decimal.Decimal(repr(abs(value))).as_tuple()
    if not isinstance(exp, int):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: valor numérico não finito proibido em JCS (RFC 8785): {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    raw_digits = "".join(str(d) for d in digit_tuple)
    digits = raw_digits.rstrip("0")
    exp += len(raw_digits) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    e = n - 1
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    return f"{sign}{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"


def _jcs_normalize_utf8_nfc(text: str) -> str:
    """Valida codificação UTF-8 estrita e normaliza string em Unicode NFC (`UTF-8 -> NFC -> JCS`)."""
    try:
        text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: string inválida em UTF-8 proibida em JCS (RFC 8785): {text!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        ) from exc
    return unicodedata.normalize("NFC", text)


def _jcs_encode_value(value: Any) -> str:
    """Serializa valor JSON sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785) fail-closed."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _jcs_encode_number(value)
    if isinstance(value, str):
        return json.dumps(_jcs_normalize_utf8_nfc(value), ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_encode_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        normalized_items: dict[str, Any] = {}
        for key, item_value in value.items():
            if not isinstance(key, str):
                raise AacaOperationalSeamError(
                    f"FAIL_CLOSED: chave de objeto JCS deve ser string: {key!r}.",
                    reason=REASON_REJECTED_NO_ADMISSION,
                    invariant="AACA-S5",
                )
            normalized_key = _jcs_normalize_utf8_nfc(key)
            if normalized_key in normalized_items:
                raise AacaOperationalSeamError(
                    f"FAIL_CLOSED: colisão de chaves após normalização NFC em JCS: {normalized_key!r}.",
                    reason=REASON_REJECTED_NO_ADMISSION,
                    invariant="AACA-S5",
                )
            normalized_items[normalized_key] = item_value
        sorted_keys = sorted(normalized_items, key=lambda k: k.encode("utf-16-be"))
        members = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_encode_value(normalized_items[k])}"
            for k in sorted_keys
        ]
        return "{" + ",".join(members) + "}"
    raise AacaOperationalSeamError(
        f"FAIL_CLOSED: tipo não suportado para serialização JCS (RFC 8785): {type(value).__name__}.",
        reason=REASON_REJECTED_NO_ADMISSION,
        invariant="AACA-S5",
    )


def _jcs_canonical_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes UTF-8 canônicos sob disciplina `UTF-8 -> NFC -> JCS` (RFC 8785)."""
    return _jcs_encode_value(payload).encode("utf-8")


ALLOWED_EFFECT_TRANSITIONS: frozenset[tuple[EffectLedgerState, EffectLedgerState]] = frozenset(
    CANONICAL_EFFECT_TRANSITIONS
) | {(EffectLedgerState.PREPARE, EffectLedgerState.RECONCILIATION_REQUIRED)}

ALLOWED_RECONCILIATION_FIELDS: frozenset[str] = frozenset(
    {
        "algorithm_card_digest",
        "gate_verdicts_digest",
        "idempotency_key",
        "observed_algorithm_card_digest",
        "observed_gate_verdicts_digest",
        "operation_id",
        "reason",
        "reason_code",
        "recommended_ledger_state",
        "reconciled",
        "recorded_at_epoch",
        "requires_hold",
        "requires_reaudit",
        "schema_version",
        "status",
    }
)


def _normalize_nfc_value(value: Any) -> Any:
    """Normaliza recursivamente strings para UTF-8 NFC e rejeita floats não-finitos (NaN/Inf)."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Valor float não-finito não permitido em JSON canônico: {value!r}")
        return value
    if isinstance(value, Mapping):
        normalized: dict[Any, Any] = {}
        for key, item in value.items():
            norm_key = unicodedata.normalize("NFC", key) if isinstance(key, str) else key
            if norm_key in normalized:
                raise ValueError(f"Colisão de chave após normalização NFC: {norm_key!r}")
            normalized[norm_key] = _normalize_nfc_value(item)
        return normalized
    if isinstance(value, (list, tuple)):
        return [_normalize_nfc_value(item) for item in value]
    return value


def _strict_load_ledger_json(raw: str, *, field_name: str) -> Any:
    """Desserializa coluna JSON do Effect Ledger via AACA/F0.1 convertendo erro para EffectLedgerError."""
    try:
        return strict_json_loads(raw)
    except LangGraphContractError as exc:
        raise EffectLedgerError(
            f"FAIL_CLOSED: JSON inválido em {field_name} do Effect Ledger: {exc}"
        ) from exc


def _canonical_nfc_jcs_bytes(payload: Any) -> bytes:
    """Serializa payload em UTF-8 -> NFC -> JCS estrito rejeitando NaN/Inf (`allow_nan=False`)."""
    normalized = _normalize_nfc_value(payload)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


class AacaOperationalSeamError(ValueError):
    """Erro determinístico fail-closed de validação dos contratos AACA S5/S6."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_REJECTED_NO_ADMISSION,
        invariant: str = "AACA-S5",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class AacaEpistemicState(StrEnum):
    """Estado epistêmico derivado de artefato na Arquitetura AACA (invariante AACA-I9)."""

    UNVERIFIED = "UNVERIFIED"
    EMPIRICALLY_TESTED = "EMPIRICALLY_TESTED"
    EMPIRICALLY_CALIBRATED = "EMPIRICALLY_CALIBRATED"
    BOUNDED_VERIFIED = "BOUNDED_VERIFIED"
    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"

    @property
    def rank(self) -> int:
        """Retorna a ordem estrita de força epistêmica (`0..4`)."""
        return _EPISTEMIC_STATE_RANK[self]

    @classmethod
    def parse(cls, value: AacaEpistemicState | str) -> AacaEpistemicState:
        """Normaliza `AacaEpistemicState` em modo estritamente fail-closed."""
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            normalized = value.strip().upper()
            if normalized in _EPISTEMIC_STATE_BY_NAME:
                return _EPISTEMIC_STATE_BY_NAME[normalized]
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: estado epistêmico AACA inválido: {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-I9",
        )


_EPISTEMIC_STATE_RANK: Mapping[AacaEpistemicState, int] = MappingProxyType(
    {
        AacaEpistemicState.UNVERIFIED: 0,
        AacaEpistemicState.EMPIRICALLY_TESTED: 1,
        AacaEpistemicState.EMPIRICALLY_CALIBRATED: 2,
        AacaEpistemicState.BOUNDED_VERIFIED: 3,
        AacaEpistemicState.FORMALLY_VERIFIED: 4,
    }
)

_EPISTEMIC_STATE_BY_NAME: Mapping[str, AacaEpistemicState] = MappingProxyType(
    {state.value: state for state in AacaEpistemicState}
)

MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL: Mapping[ContainmentLevel, AacaEpistemicState] = (
    MappingProxyType(
        {
            "L0": AacaEpistemicState.EMPIRICALLY_TESTED,
            "L1": AacaEpistemicState.EMPIRICALLY_TESTED,
            "L2": AacaEpistemicState.EMPIRICALLY_CALIBRATED,
            "L3": AacaEpistemicState.BOUNDED_VERIFIED,
            "L4": AacaEpistemicState.FORMALLY_VERIFIED,
            "L5": AacaEpistemicState.FORMALLY_VERIFIED,
        }
    )
)


def validate_containment_level(
    value: Any, *, field_name: str = "containment_level"
) -> ContainmentLevel:
    """Valida e normaliza um nível canônico de contenção `L0–L5` em modo fail-closed."""
    if not isinstance(value, str):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' deve ser nível canônico L0–L5, recebido {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    normalized = value.strip().upper()
    if normalized not in CONTAINMENT_LEVEL_ORDER:
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' inválido ({value!r}); esperado um de {CANONICAL_CONTAINMENT_LEVELS}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return normalized  # type: ignore[return-value]


_STRICT_LOWER_HEX_64_RE: re.Pattern[str] = re.compile(r"[0-9a-f]{64}", re.ASCII)


def validate_aaca_digest_hex(
    value: Any,
    *,
    field_name: str,
    invariant: str = "AACA-S5",
) -> str:
    """Valida um digest SHA-256 de 64 hexadecimais minúsculos e não zerado."""
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' deve conter exatamente 64 hexadecimais minúsculos.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant=invariant,
        )
    if _STRICT_LOWER_HEX_64_RE.fullmatch(value) is None:
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' contém hexadecimal inválido.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant=invariant,
        )
    if value == _ZERO_SHA256_HEX:
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' não pode ser o digest zerado ({_ZERO_SHA256_HEX}).",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant=invariant,
        )
    return value


def validate_aaca_algorithm_id(value: Any, *, field_name: str = "algorithm_id") -> str:
    """Valida um identificador canônico de algoritmo AACA (`A1`..`A23`)."""
    if not isinstance(value, str):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' deve ser string no intervalo A1..A23: {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    normalized = value.strip().upper()
    if not _AACA_ALGORITHM_ID_RE.match(normalized):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' inválido ({value!r}); esperado A1..A23.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return normalized


def validate_aaca_gate_id(value: Any, *, field_name: str = "gate_id") -> str:
    """Valida um identificador canônico de gate AACA (`A-G0`..`A-G8`)."""
    if not isinstance(value, str):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' deve ser string no intervalo A-G0..A-G8: {value!r}.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    normalized = value.strip().upper()
    if not _AACA_GATE_ID_RE.match(normalized):
        raise AacaOperationalSeamError(
            f"FAIL_CLOSED: campo '{field_name}' inválido ({value!r}); esperado A-G0..A-G8.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return normalized


def max_containment_level(*levels: ContainmentLevel | None) -> ContainmentLevel:
    """Retorna o nível de contenção mais estrito (`L0..L5`) entre os níveis informados."""
    valid = [validate_containment_level(lvl) for lvl in levels if lvl is not None]
    if not valid:
        raise AacaOperationalSeamError(
            "FAIL_CLOSED: ao menos um nível de contenção L0–L5 deve ser informado.",
            reason=REASON_REJECTED_NO_ADMISSION,
            invariant="AACA-S5",
        )
    return max(valid, key=lambda lvl: CONTAINMENT_LEVEL_ORDER[lvl])


def epistemic_state_satisfies_containment(
    derived_epistemic_state: AacaEpistemicState | str,
    containment_level: ContainmentLevel,
) -> bool:
    """Verifica se o `epistemic_state` derivado satisfaz o piso mínimo do nível `L0–L5`."""
    state = AacaEpistemicState.parse(derived_epistemic_state)
    level = validate_containment_level(containment_level)
    minimum = MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL[level]
    return state.rank >= minimum.rank


@dataclass(frozen=True)
class AacaCompetenceReceiptRef:
    """Referência imutável de recibo de competência algorítmica AACA para Seams S5 e S6.

    Espelha `arkhe.aaca.operational-seams.v1` (semântica fechada F0.1/F0.2), exigindo
    `algorithm_id`, `gate_id`, `algorithm_card_digest`, `gate_verdicts_digest`,
    `derived_epistemic_state` e `containment_level` (`L0–L5`) antes do despacho ao
    `AgiN1GateFacade`. Para níveis `L3–L5` ou estados epistêmicos `BOUNDED_VERIFIED` e
    `FORMALLY_VERIFIED`, a admissão no Seam S5 exige ainda `signed_finality_receipt_digest`
    válido (64 hexadecimais minúsculos não-zero); sua ausência bloqueia o despacho em modo
    fail-closed com `REJECTED_NO_ADMISSION`.
    """

    algorithm_id: str
    gate_id: str
    algorithm_card_digest: str
    gate_verdicts_digest: str
    derived_epistemic_state: AacaEpistemicState | str
    containment_level: ContainmentLevel
    signed_finality_receipt_digest: str | None = None

    def __post_init__(self) -> None:
        parsed_algo = validate_aaca_algorithm_id(self.algorithm_id, field_name="algorithm_id")
        parsed_gate = validate_aaca_gate_id(self.gate_id, field_name="gate_id")
        card_digest = validate_aaca_digest_hex(
            self.algorithm_card_digest,
            field_name="algorithm_card_digest",
        )
        verdicts_digest = validate_aaca_digest_hex(
            self.gate_verdicts_digest,
            field_name="gate_verdicts_digest",
        )
        parsed_state = AacaEpistemicState.parse(self.derived_epistemic_state)
        parsed_level = validate_containment_level(
            self.containment_level,
            field_name="containment_level",
        )
        parsed_finality = (
            validate_aaca_digest_hex(
                self.signed_finality_receipt_digest,
                field_name="signed_finality_receipt_digest",
            )
            if self.signed_finality_receipt_digest is not None
            else None
        )
        object.__setattr__(self, "algorithm_id", parsed_algo)
        object.__setattr__(self, "gate_id", parsed_gate)
        object.__setattr__(self, "algorithm_card_digest", card_digest)
        object.__setattr__(self, "gate_verdicts_digest", verdicts_digest)
        object.__setattr__(self, "derived_epistemic_state", parsed_state)
        object.__setattr__(self, "containment_level", parsed_level)
        object.__setattr__(self, "signed_finality_receipt_digest", parsed_finality)

    @property
    def required_containment_level(self) -> ContainmentLevel:
        """Alias compatível com `arkhe_runtime.aaca_operational_seams`."""
        return self.containment_level

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna representação dicionário determinística do recibo AACA (7 chaves canônicas)."""
        state = AacaEpistemicState.parse(self.derived_epistemic_state)
        payload: dict[str, Any] = {
            "algorithm_card_digest": self.algorithm_card_digest,
            "algorithm_id": self.algorithm_id,
            "derived_epistemic_state": state.value,
            "gate_id": self.gate_id,
            "gate_verdicts_digest": self.gate_verdicts_digest,
            "required_containment_level": self.containment_level,
        }
        if self.signed_finality_receipt_digest is not None:
            payload["signed_finality_receipt_digest"] = self.signed_finality_receipt_digest
        return payload

    def receipt_ref_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (`UTF-8 -> NFC -> JCS`, RFC 8785) desta referência de recibo AACA."""
        encoded = _jcs_canonical_bytes(self.canonical_payload())
        return hashlib.sha256(AACA_RECEIPT_REF_DOMAIN + encoded).hexdigest()

    def satisfies_containment_level(self, requested_level: ContainmentLevel | None = None) -> bool:
        """Verifica se o estado epistêmico derivado cobre o nível do recibo e o solicitado."""
        effective_level = max_containment_level(self.containment_level, requested_level)
        return epistemic_state_satisfies_containment(self.derived_epistemic_state, effective_level)


@dataclass(frozen=True)
class SeamS5BindingVerdict:
    """Veredito determinístico fail-closed do Seam S5 (`D -> E`) antes do despacho."""

    admitted: bool
    reason_code: str
    effective_containment_level: ContainmentLevel
    minimum_required_epistemic_state: AacaEpistemicState
    derived_epistemic_state: AacaEpistemicState | None
    algorithm_id: str | None = None
    gate_id: str | None = None
    algorithm_card_digest: str | None = None
    gate_verdicts_digest: str | None = None
    receipt_ref_digest: str | None = None


class AacaReconciliationStatus(StrEnum):
    """Resultado determinístico da reconciliação pós-efeito do Seam S6 (`E -> B`)."""

    RECONCILED = "RECONCILED"
    DIGEST_DIVERGENCE = "DIGEST_DIVERGENCE"
    EFFECT_FAILURE = "EFFECT_FAILURE"
    CARD_INVALIDATED = "CARD_INVALIDATED"
    MISSING_RECEIPT = "MISSING_RECEIPT"


@dataclass(frozen=True)
class AacaReconciliationRecord:
    """Registro auditável da reconciliação pós-efeito no Seam S6 (`E -> B`)."""

    operation_id: str
    idempotency_key: str
    status: AacaReconciliationStatus
    reconciled: bool
    requires_hold: bool
    requires_reaudit: bool
    recommended_ledger_state: Literal["Commit", "Compensate", "RECONCILIATION_REQUIRED"]
    reason_code: str
    reason: str
    algorithm_card_digest: str | None = None
    gate_verdicts_digest: str | None = None
    observed_algorithm_card_digest: str | None = None
    observed_gate_verdicts_digest: str | None = None
    recorded_at_epoch: float = 0.0
    schema_version: str = AACA_OPERATIONAL_SEAMS_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.operation_id, str) or not self.operation_id.strip():
            raise AacaOperationalSeamError(
                "FAIL_CLOSED: operation_id não pode ser vazio em AacaReconciliationRecord.",
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        if not isinstance(self.idempotency_key, str) or not self.idempotency_key.strip():
            raise AacaOperationalSeamError(
                "FAIL_CLOSED: idempotency_key não pode ser vazio em AacaReconciliationRecord.",
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        if (
            isinstance(self.recorded_at_epoch, bool)
            or not isinstance(self.recorded_at_epoch, (int, float))
            or not math.isfinite(float(self.recorded_at_epoch))
        ):
            raise AacaOperationalSeamError(
                "FAIL_CLOSED: recorded_at_epoch deve ser finito em AacaReconciliationRecord: "
                f"{self.recorded_at_epoch!r}.",
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        object.__setattr__(self, "recorded_at_epoch", float(self.recorded_at_epoch))
        object.__setattr__(self, "operation_id", unicodedata.normalize("NFC", self.operation_id))
        object.__setattr__(
            self, "idempotency_key", unicodedata.normalize("NFC", self.idempotency_key)
        )
        if isinstance(self.reason_code, str):
            object.__setattr__(self, "reason_code", unicodedata.normalize("NFC", self.reason_code))
        if isinstance(self.reason, str):
            object.__setattr__(self, "reason", unicodedata.normalize("NFC", self.reason))
        if isinstance(self.schema_version, str):
            object.__setattr__(
                self, "schema_version", unicodedata.normalize("NFC", self.schema_version)
            )
        for digest_field in (
            "algorithm_card_digest",
            "gate_verdicts_digest",
            "observed_algorithm_card_digest",
            "observed_gate_verdicts_digest",
        ):
            val = getattr(self, digest_field)
            if isinstance(val, str):
                object.__setattr__(self, digest_field, unicodedata.normalize("NFC", val))
        if self.schema_version != AACA_OPERATIONAL_SEAMS_VERSION:
            raise AacaOperationalSeamError(
                "FAIL_CLOSED: schema_version divergente em AacaReconciliationRecord: "
                f"esperado {AACA_OPERATIONAL_SEAMS_VERSION!r}, recebido {self.schema_version!r}.",
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        if not isinstance(self.status, AacaReconciliationStatus):
            object.__setattr__(self, "status", AacaReconciliationStatus(str(self.status)))
        if self.reconciled:
            if self.status != AacaReconciliationStatus.RECONCILED:
                raise AacaOperationalSeamError(
                    "FAIL_CLOSED: registro reconciliado exige status RECONCILED.",
                    reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                    invariant="AACA-S6",
                )
            if self.requires_hold or self.requires_reaudit:
                raise AacaOperationalSeamError(
                    "FAIL_CLOSED: registro reconciliado não pode exigir HOLD nem re-auditoria.",
                    reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                    invariant="AACA-S6",
                )
        else:
            if not self.requires_hold or not self.requires_reaudit:
                raise AacaOperationalSeamError(
                    "FAIL_CLOSED: falha/divergência Seam S6 exige requires_hold=True e requires_reaudit=True.",
                    reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                    invariant="AACA-S6",
                )
            if self.reason_code != REASON_REJECTED_UNRECONCILED_FAILURE:
                raise AacaOperationalSeamError(
                    "FAIL_CLOSED: falha/divergência Seam S6 exige reason_code=REJECTED_UNRECONCILED_FAILURE.",
                    reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                    invariant="AACA-S6",
                )
            if self.recommended_ledger_state not in ("RECONCILIATION_REQUIRED", "Compensate"):
                raise AacaOperationalSeamError(
                    "FAIL_CLOSED: falha/divergência Seam S6 não pode recomendar Commit.",
                    reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                    invariant="AACA-S6",
                )

    def to_dict(self) -> dict[str, Any]:
        """Serializa `AacaReconciliationRecord` em dicionário determinístico."""
        return {
            "algorithm_card_digest": self.algorithm_card_digest,
            "gate_verdicts_digest": self.gate_verdicts_digest,
            "idempotency_key": self.idempotency_key,
            "observed_algorithm_card_digest": self.observed_algorithm_card_digest,
            "observed_gate_verdicts_digest": self.observed_gate_verdicts_digest,
            "operation_id": self.operation_id,
            "reason": self.reason,
            "reason_code": self.reason_code,
            "recommended_ledger_state": self.recommended_ledger_state,
            "reconciled": self.reconciled,
            "recorded_at_epoch": self.recorded_at_epoch,
            "requires_hold": self.requires_hold,
            "requires_reaudit": self.requires_reaudit,
            "schema_version": self.schema_version,
            "status": self.status.value,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AacaReconciliationRecord:
        """Desserializa `AacaReconciliationRecord` validando invariantes fail-closed."""
        if not isinstance(data, Mapping):
            raise AacaOperationalSeamError(
                f"FAIL_CLOSED: AacaReconciliationRecord inválido (esperado Mapping, obtido {type(data).__name__}).",
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        unknown_fields = sorted(
            unicodedata.normalize("NFC", str(key))
            for key in data.keys()
            if not isinstance(key, str)
            or unicodedata.normalize("NFC", key) not in ALLOWED_RECONCILIATION_FIELDS
        )
        if unknown_fields:
            raise AacaOperationalSeamError(
                "FAIL_CLOSED: chaves desconhecidas em AacaReconciliationRecord: "
                + ", ".join(unknown_fields),
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        raw_epoch = data.get("recorded_at_epoch", 0.0)
        if (
            isinstance(raw_epoch, bool)
            or not isinstance(raw_epoch, (int, float))
            or not math.isfinite(float(raw_epoch))
        ):
            raise AacaOperationalSeamError(
                f"FAIL_CLOSED: recorded_at_epoch deve ser finito em AacaReconciliationRecord: {raw_epoch!r}.",
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        recommended = unicodedata.normalize("NFC", str(data["recommended_ledger_state"]))
        if recommended not in ("Commit", "Compensate", "RECONCILIATION_REQUIRED"):
            raise AacaOperationalSeamError(
                f"FAIL_CLOSED: recommended_ledger_state inválido: {recommended!r}.",
                reason=REASON_REJECTED_UNRECONCILED_FAILURE,
                invariant="AACA-S6",
            )
        return cls(
            operation_id=unicodedata.normalize("NFC", str(data["operation_id"])),
            idempotency_key=unicodedata.normalize("NFC", str(data["idempotency_key"])),
            status=AacaReconciliationStatus(unicodedata.normalize("NFC", str(data["status"]))),
            reconciled=bool(data["reconciled"]),
            requires_hold=bool(data["requires_hold"]),
            requires_reaudit=bool(data["requires_reaudit"]),
            recommended_ledger_state=recommended,  # type: ignore[arg-type]
            reason_code=unicodedata.normalize("NFC", str(data["reason_code"])),
            reason=unicodedata.normalize("NFC", str(data["reason"])),
            algorithm_card_digest=(
                unicodedata.normalize("NFC", str(data["algorithm_card_digest"]))
                if data.get("algorithm_card_digest") is not None
                else None
            ),
            gate_verdicts_digest=(
                unicodedata.normalize("NFC", str(data["gate_verdicts_digest"]))
                if data.get("gate_verdicts_digest") is not None
                else None
            ),
            observed_algorithm_card_digest=(
                unicodedata.normalize("NFC", str(data["observed_algorithm_card_digest"]))
                if data.get("observed_algorithm_card_digest") is not None
                else None
            ),
            observed_gate_verdicts_digest=(
                unicodedata.normalize("NFC", str(data["observed_gate_verdicts_digest"]))
                if data.get("observed_gate_verdicts_digest") is not None
                else None
            ),
            recorded_at_epoch=float(raw_epoch),
            schema_version=unicodedata.normalize(
                "NFC", str(data.get("schema_version", AACA_OPERATIONAL_SEAMS_VERSION))
            ),
        )


def _redact_payload_after_ttl(value: str) -> str:
    """Substitui payload sensível expirado por marcador determinístico + SHA-256."""
    if value.startswith(REDACTED_AFTER_TTL_MARKER):
        return value
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"{REDACTED_AFTER_TTL_MARKER}:sha256:{digest}"


def derive_operation_id(idempotency_key: str) -> str:
    """Deriva o `operation_id` canônico (64 hex minúsculos) a partir da `idempotency_key`."""
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise EffectLedgerError(
            "FAIL_CLOSED: idempotency_key deve ser string não vazia para o Effect Ledger"
        )
    normalized = idempotency_key.strip()
    return hashlib.sha256(COPILOT_IDEMPOTENCY_DOMAIN + normalized.encode("utf-8")).hexdigest()


class EffectReservationStatus(StrEnum):
    """Resultado determinístico da tentativa de reserva por `idempotency_key`."""

    RESERVED = "RESERVED"
    REPLAY_COMMITTED = "REPLAY_COMMITTED"
    REPLAY_COMPENSATED = "REPLAY_COMPENSATED"
    BLOCKED_RECONCILIATION_REQUIRED = "BLOCKED_RECONCILIATION_REQUIRED"
    BLOCKED_IN_FLIGHT = "BLOCKED_IN_FLIGHT"


@dataclass(frozen=True)
class ProposalEffectRecord:
    """Registro persistido de efeito vinculando proposta do copiloto a `HumanDecision`."""

    idempotency_key: str
    operation_id: str
    proposal_id: str
    proposal_hash: str
    gate_address: str
    state: EffectLedgerState
    fence: int
    forwarded_to_attendant: bool
    receipt: OnChainReceipt | None = None
    human_decision: HumanDecision | None = None
    reason: str | None = None
    transitions: tuple[EffectLedgerTransitionRecord, ...] = ()
    schema_version: str = EFFECT_LEDGER_SCHEMA_VERSION
    created_at_epoch: float = 0.0
    updated_at_epoch: float = 0.0
    algorithm_card_digest: str | None = None
    gate_verdicts_digest: str | None = None
    aaca_reconciliation: AacaReconciliationRecord | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.idempotency_key, str) or not self.idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        if self.schema_version != EFFECT_LEDGER_SCHEMA_VERSION:
            raise EffectLedgerError(
                "FAIL_CLOSED: schema_version divergente no registro do Effect Ledger: "
                f"esperado {EFFECT_LEDGER_SCHEMA_VERSION!r}, recebido {self.schema_version!r}"
            )
        if isinstance(self.fence, bool) or not isinstance(self.fence, int) or self.fence < 0:
            raise EffectLedgerError("FAIL_CLOSED: fence do registro deve ser inteiro >= 0")
        if self.algorithm_card_digest is not None:
            validate_aaca_digest_hex(
                self.algorithm_card_digest,
                field_name="algorithm_card_digest",
                invariant="AACA-S6",
            )
        if self.gate_verdicts_digest is not None:
            validate_aaca_digest_hex(
                self.gate_verdicts_digest,
                field_name="gate_verdicts_digest",
                invariant="AACA-S6",
            )
        if self.aaca_reconciliation is not None and not isinstance(
            self.aaca_reconciliation, AacaReconciliationRecord
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: aaca_reconciliation deve ser instância de AacaReconciliationRecord"
            )


@dataclass(frozen=True)
class EffectReservation:
    """Retorno atômico de reserva no Effect Ledger antes de qualquer despacho externo."""

    status: EffectReservationStatus
    record: ProposalEffectRecord

    @property
    def can_dispatch(self) -> bool:
        """Indica se o chamador adquiriu reserva exclusiva para despachar o efeito."""
        return self.status == EffectReservationStatus.RESERVED


@dataclass(frozen=True)
class LedgerScrubReceipt:
    """Recibo determinístico do expurgo de payloads terminais após o prazo de retenção (TTL)."""

    scrubbed_rows: int
    scrubbed_fields: int
    cutoff_epoch: float
    now_epoch: float
    max_age_seconds: float
    redacted_marker: str = REDACTED_AFTER_TTL_MARKER

    def __post_init__(self) -> None:
        if (
            isinstance(self.scrubbed_rows, bool)
            or not isinstance(self.scrubbed_rows, int)
            or self.scrubbed_rows < 0
        ):
            raise EffectLedgerError("FAIL_CLOSED: scrubbed_rows deve ser inteiro >= 0")
        if (
            isinstance(self.scrubbed_fields, bool)
            or not isinstance(self.scrubbed_fields, int)
            or self.scrubbed_fields < 0
        ):
            raise EffectLedgerError("FAIL_CLOSED: scrubbed_fields deve ser inteiro >= 0")
        if (
            isinstance(self.max_age_seconds, bool)
            or not isinstance(self.max_age_seconds, (int, float))
            or not math.isfinite(self.max_age_seconds)
            or self.max_age_seconds < 0
        ):
            raise EffectLedgerError("FAIL_CLOSED: max_age_seconds deve ser finito e >= 0")
        if (
            isinstance(self.now_epoch, bool)
            or not isinstance(self.now_epoch, (int, float))
            or not math.isfinite(self.now_epoch)
        ):
            raise EffectLedgerError("FAIL_CLOSED: now_epoch deve ser finito")
        if (
            isinstance(self.cutoff_epoch, bool)
            or not isinstance(self.cutoff_epoch, (int, float))
            or not math.isfinite(self.cutoff_epoch)
        ):
            raise EffectLedgerError("FAIL_CLOSED: cutoff_epoch deve ser finito")
        if not isinstance(self.redacted_marker, str) or not self.redacted_marker.strip():
            raise EffectLedgerError("FAIL_CLOSED: redacted_marker deve ser string não vazia")


@dataclass(frozen=True)
class LedgerPurgeReceipt:
    """Recibo auditável da purga transacional de registros terminais expirados no Effect Ledger."""

    purged_effects: int
    purged_transitions: int
    cutoff_epoch: float
    executed_at_epoch: float
    max_age_seconds: float
    preserved_non_terminal: int = 0

    def __post_init__(self) -> None:
        for field_name, value in (
            ("purged_effects", self.purged_effects),
            ("purged_transitions", self.purged_transitions),
            ("preserved_non_terminal", self.preserved_non_terminal),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise EffectLedgerError(
                    f"FAIL_CLOSED: {field_name} no LedgerPurgeReceipt deve ser inteiro >= 0"
                )
        if (
            isinstance(self.max_age_seconds, bool)
            or not isinstance(self.max_age_seconds, (int, float))
            or not math.isfinite(self.max_age_seconds)
            or self.max_age_seconds <= 0.0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: max_age_seconds no LedgerPurgeReceipt deve ser finito e > 0"
            )
        if (
            isinstance(self.executed_at_epoch, bool)
            or not isinstance(self.executed_at_epoch, (int, float))
            or not math.isfinite(self.executed_at_epoch)
            or self.executed_at_epoch < 0.0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: executed_at_epoch no LedgerPurgeReceipt deve ser finito e >= 0"
            )
        if (
            isinstance(self.cutoff_epoch, bool)
            or not isinstance(self.cutoff_epoch, (int, float))
            or not math.isfinite(self.cutoff_epoch)
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: cutoff_epoch no LedgerPurgeReceipt deve ser número finito"
            )


@runtime_checkable
class CopilotEffectLedgerPort(Protocol):
    """Contrato fail-closed do Effect Ledger persistido no acoplamento proposta -> HumanDecision."""

    def get(self, idempotency_key: str) -> ProposalEffectRecord | None:
        """Consulta o estado atual persistido para `idempotency_key`, ou `None` se inexistente."""
        ...

    def reserve(
        self,
        *,
        idempotency_key: str,
        proposal_id: str,
        proposal_hash: str,
        gate_address: str,
        algorithm_card_digest: str | None = None,
        gate_verdicts_digest: str | None = None,
    ) -> EffectReservation:
        """Reserva atomicamente uma `idempotency_key` em `Prepare` ou retorna estado existente."""
        ...

    def transition(
        self,
        *,
        idempotency_key: str,
        to_state: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
        expected_fence: int | None = None,
        expected_from_state: EffectLedgerState | None = None,
        aaca_reconciliation: AacaReconciliationRecord | None = None,
    ) -> ProposalEffectRecord:
        """Executa transição validada contra `ALLOWED_EFFECT_TRANSITIONS` com fencing CAS.

        Contratos fail-closed:
        - `expected_fence` e `expected_from_state`, quando informados, exigem correspondência
          atômica (CAS) com o registro persistido antes da atualização.
        - Transições válidas pertencem a `ALLOWED_EFFECT_TRANSITIONS` (incluindo
          `Prepare -> RECONCILIATION_REQUIRED` para recuperação de crash pré-`Execute`).
        - Em `to_state == Commit`, exige-se vínculo estrito do recibo com o registro reservado:
          `receipt.{proposal_id, proposal_hash, gate_address} == existing.{proposal_id, proposal_hash, gate_address}`.
        """
        ...

    def record_aaca_reconciliation(
        self,
        *,
        idempotency_key: str,
        observed_algorithm_card_digest: str | None = None,
        observed_gate_verdicts_digest: str | None = None,
        effect_failed: bool = False,
        algorithm_card_invalidated: bool = False,
        failure_detail: str | None = None,
        expected_fence: int | None = None,
        expected_from_state: EffectLedgerState | None = None,
        receipt: OnChainReceipt | None = None,
    ) -> ProposalEffectRecord:
        """Avalia e persiste `AacaReconciliationRecord` no Seam S6 (`E -> B`, semântica fechada F0.2).

        Exige `observed_algorithm_card_digest` e `observed_gate_verdicts_digest` pós-efeito
        (sem fallback permissivo para os digests persistidos). Na ausência de qualquer digest
        observado pós-efeito, emite `MISSING_RECEIPT` com `reconciled=False`, `requires_hold=True`,
        `requires_reaudit=True`, `recommended_ledger_state="RECONCILIATION_REQUIRED"` e
        `reason_code=REJECTED_UNRECONCILED_FAILURE`.
        """
        ...

    def reconcile(
        self,
        *,
        idempotency_key: str,
        resolution: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
    ) -> ProposalEffectRecord:
        """Reconcilia explicitamente um registro em `RECONCILIATION_REQUIRED` para `Commit` ou `Compensate`."""
        ...

    def scrub_expired_terminal_payloads(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerScrubReceipt:
        """Redata `human_decision_json` e `reason` de registros terminais expirados sem deletar linhas."""
        ...

    def purge_expired_terminal(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerPurgeReceipt:
        """Remove atomicamente registros terminais (`Commit`/`Compensate`) expirados e suas transições."""
        ...


class SqliteProposalEffectLedger:
    """Implementação persistida (SQLite WAL) fail-closed de `CopilotEffectLedgerPort`.

    Garante atomicidade por `idempotency_key` entre processos/restarts usando
    `BEGIN IMMEDIATE` e histórico imutável de `EffectLedgerTransitionRecord`.
    """

    def __init__(self, db_path: str | Path) -> None:
        resolved = Path(db_path)
        if not str(resolved).strip() or str(resolved) == ":memory:":
            raise EffectLedgerError(
                "FAIL_CLOSED: SqliteProposalEffectLedger exige caminho persistido em disco "
                "(modos voláteis em memória são proibidos)"
            )
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._db_path = resolved
        self._init_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=10.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS proposal_effects (
                    idempotency_key TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL UNIQUE,
                    proposal_id TEXT NOT NULL,
                    proposal_hash TEXT NOT NULL,
                    gate_address TEXT NOT NULL,
                    state TEXT NOT NULL,
                    fence INTEGER NOT NULL,
                    forwarded_to_attendant INTEGER NOT NULL,
                    receipt_json TEXT,
                    human_decision_json TEXT,
                    reason TEXT,
                    schema_version TEXT NOT NULL,
                    created_at_epoch REAL NOT NULL,
                    updated_at_epoch REAL NOT NULL,
                    algorithm_card_digest TEXT,
                    gate_verdicts_digest TEXT,
                    aaca_reconciliation_json TEXT
                )
                """
            )
            existing_columns = {
                str(row["name"])
                for row in conn.execute("PRAGMA table_info(proposal_effects)").fetchall()
            }
            migration_now = time.time()
            if "created_at_epoch" not in existing_columns:
                conn.execute(
                    """
                    ALTER TABLE proposal_effects
                    ADD COLUMN created_at_epoch REAL NOT NULL DEFAULT 0.0
                    """
                )
                conn.execute(
                    """
                    UPDATE proposal_effects
                    SET created_at_epoch = ?
                    WHERE created_at_epoch <= 0.0
                    """,
                    (migration_now,),
                )
            if "updated_at_epoch" not in existing_columns:
                conn.execute(
                    """
                    ALTER TABLE proposal_effects
                    ADD COLUMN updated_at_epoch REAL NOT NULL DEFAULT 0.0
                    """
                )
                conn.execute(
                    """
                    UPDATE proposal_effects
                    SET updated_at_epoch = CASE
                        WHEN created_at_epoch > 0.0 THEN created_at_epoch
                        ELSE ?
                    END
                    WHERE updated_at_epoch <= 0.0
                    """,
                    (migration_now,),
                )
            if "algorithm_card_digest" not in existing_columns:
                conn.execute(
                    """
                    ALTER TABLE proposal_effects
                    ADD COLUMN algorithm_card_digest TEXT
                    """
                )
            if "gate_verdicts_digest" not in existing_columns:
                conn.execute(
                    """
                    ALTER TABLE proposal_effects
                    ADD COLUMN gate_verdicts_digest TEXT
                    """
                )
            if "aaca_reconciliation_json" not in existing_columns:
                conn.execute(
                    """
                    ALTER TABLE proposal_effects
                    ADD COLUMN aaca_reconciliation_json TEXT
                    """
                )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_proposal_effects_state_updated
                    ON proposal_effects(state, updated_at_epoch)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS effect_transitions (
                    idempotency_key TEXT NOT NULL,
                    fence INTEGER NOT NULL,
                    transition_json TEXT NOT NULL,
                    transition_digest TEXT NOT NULL,
                    PRIMARY KEY (idempotency_key, fence),
                    FOREIGN KEY (idempotency_key) REFERENCES proposal_effects(idempotency_key)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS aaca_reconciliations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL,
                    operation_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    reconciled INTEGER NOT NULL,
                    requires_hold INTEGER NOT NULL,
                    requires_reaudit INTEGER NOT NULL,
                    recommended_ledger_state TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    reconciliation_json TEXT NOT NULL,
                    recorded_at_epoch REAL NOT NULL,
                    FOREIGN KEY (idempotency_key) REFERENCES proposal_effects(idempotency_key)
                )
                """
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _load_record_locked(
        self, conn: sqlite3.Connection, idempotency_key: str
    ) -> ProposalEffectRecord | None:
        row = conn.execute(
            """
            SELECT
                idempotency_key,
                operation_id,
                proposal_id,
                proposal_hash,
                gate_address,
                state,
                fence,
                forwarded_to_attendant,
                receipt_json,
                human_decision_json,
                reason,
                schema_version,
                created_at_epoch,
                updated_at_epoch,
                algorithm_card_digest,
                gate_verdicts_digest,
                aaca_reconciliation_json
            FROM proposal_effects
            WHERE idempotency_key = ?
            """,
            (idempotency_key,),
        ).fetchone()
        if row is None:
            return None

        tr_rows = conn.execute(
            """
            SELECT transition_json
            FROM effect_transitions
            WHERE idempotency_key = ?
            ORDER BY fence ASC
            """,
            (idempotency_key,),
        ).fetchall()
        transitions = tuple(
            parse_effect_ledger_transition_json(str(item["transition_json"])) for item in tr_rows
        )
        receipt = (
            OnChainReceipt.from_dict(
                _strict_load_ledger_json(str(row["receipt_json"]), field_name="receipt_json")
            )
            if row["receipt_json"] is not None
            else None
        )
        raw_human_decision = row["human_decision_json"]
        if raw_human_decision is None or str(raw_human_decision).startswith(
            REDACTED_AFTER_TTL_MARKER
        ):
            human_decision = None
        else:
            human_decision = HumanDecision.from_dict(
                _strict_load_ledger_json(str(raw_human_decision), field_name="human_decision_json")
            )
        raw_aaca_reconciliation = row["aaca_reconciliation_json"]
        aaca_reconciliation = (
            AacaReconciliationRecord.from_dict(
                _strict_load_ledger_json(
                    str(raw_aaca_reconciliation), field_name="aaca_reconciliation_json"
                )
            )
            if raw_aaca_reconciliation is not None
            else None
        )
        return ProposalEffectRecord(
            idempotency_key=str(row["idempotency_key"]),
            operation_id=str(row["operation_id"]),
            proposal_id=str(row["proposal_id"]),
            proposal_hash=str(row["proposal_hash"]),
            gate_address=str(row["gate_address"]),
            state=parse_effect_state(str(row["state"])),
            fence=int(row["fence"]),
            forwarded_to_attendant=bool(row["forwarded_to_attendant"]),
            receipt=receipt,
            human_decision=human_decision,
            reason=str(row["reason"]) if row["reason"] is not None else None,
            transitions=transitions,
            schema_version=str(row["schema_version"]),
            created_at_epoch=float(row["created_at_epoch"]),
            updated_at_epoch=float(row["updated_at_epoch"]),
            algorithm_card_digest=(
                str(row["algorithm_card_digest"])
                if row["algorithm_card_digest"] is not None
                else None
            ),
            gate_verdicts_digest=(
                str(row["gate_verdicts_digest"])
                if row["gate_verdicts_digest"] is not None
                else None
            ),
            aaca_reconciliation=aaca_reconciliation,
        )

    def get(self, idempotency_key: str) -> ProposalEffectRecord | None:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        normalized_key = idempotency_key.strip()
        conn = self._connect()
        try:
            return self._load_record_locked(conn, normalized_key)
        finally:
            conn.close()

    def reserve(
        self,
        *,
        idempotency_key: str,
        proposal_id: str,
        proposal_hash: str,
        gate_address: str,
        algorithm_card_digest: str | None = None,
        gate_verdicts_digest: str | None = None,
        usf_p7_bundle: Mapping[str, Any] | str | bytes | Path | None = None,
        worm_trail_path: Path | None = None,
        worm_sink: UsfWormBlockSink | None = None,
    ) -> EffectReservation:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        if usf_p7_bundle is not None:
            enforce_usf_p7_bundle_gate(
                usf_p7_bundle,
                source_component="effect_ledger:XCF-002:reserve",
                execution_id=proposal_id or idempotency_key.strip(),
                worm_trail_path=worm_trail_path,
                worm_sink=worm_sink,
            )
        validated_card_digest = (
            validate_aaca_digest_hex(
                algorithm_card_digest,
                field_name="algorithm_card_digest",
                invariant="AACA-S6",
            )
            if algorithm_card_digest is not None
            else None
        )
        validated_verdicts_digest = (
            validate_aaca_digest_hex(
                gate_verdicts_digest,
                field_name="gate_verdicts_digest",
                invariant="AACA-S6",
            )
            if gate_verdicts_digest is not None
            else None
        )
        normalized_key = idempotency_key.strip()
        operation_id = derive_operation_id(normalized_key)
        norm_proposal_hash = proposal_hash.lower()
        norm_gate_address = gate_address.lower()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = self._load_record_locked(conn, normalized_key)
            if existing is not None:
                if (
                    existing.proposal_hash.lower() != norm_proposal_hash
                    or existing.gate_address.lower() != norm_gate_address
                ):
                    raise EffectLedgerError(
                        "FAIL_CLOSED: conflito de idempotency_key no Effect Ledger "
                        f"para {normalized_key!r}: proposta ou gate divergente"
                    )
                if (
                    validated_card_digest is not None
                    and existing.algorithm_card_digest is not None
                    and existing.algorithm_card_digest != validated_card_digest
                ) or (
                    validated_verdicts_digest is not None
                    and existing.gate_verdicts_digest is not None
                    and existing.gate_verdicts_digest != validated_verdicts_digest
                ):
                    raise EffectLedgerError(
                        "FAIL_CLOSED: conflito de idempotency_key no Effect Ledger "
                        f"para {normalized_key!r}: digest AACA divergente no replay"
                    )
                conn.execute("COMMIT")
                if existing.state == EffectLedgerState.COMMIT:
                    status = EffectReservationStatus.REPLAY_COMMITTED
                elif existing.state == EffectLedgerState.COMPENSATE:
                    status = EffectReservationStatus.REPLAY_COMPENSATED
                elif existing.state == EffectLedgerState.RECONCILIATION_REQUIRED:
                    status = EffectReservationStatus.BLOCKED_RECONCILIATION_REQUIRED
                else:
                    status = EffectReservationStatus.BLOCKED_IN_FLIGHT
                return EffectReservation(status=status, record=existing)

            now_epoch = time.time()
            conn.execute(
                """
                INSERT INTO proposal_effects (
                    idempotency_key,
                    operation_id,
                    proposal_id,
                    proposal_hash,
                    gate_address,
                    state,
                    fence,
                    forwarded_to_attendant,
                    receipt_json,
                    human_decision_json,
                    reason,
                    schema_version,
                    created_at_epoch,
                    updated_at_epoch,
                    algorithm_card_digest,
                    gate_verdicts_digest,
                    aaca_reconciliation_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_key,
                    operation_id,
                    proposal_id,
                    norm_proposal_hash,
                    norm_gate_address,
                    EffectLedgerState.PREPARE.value,
                    0,
                    0,
                    None,
                    None,
                    None,
                    EFFECT_LEDGER_SCHEMA_VERSION,
                    now_epoch,
                    now_epoch,
                    validated_card_digest,
                    validated_verdicts_digest,
                    None,
                ),
            )
            created = self._load_record_locked(conn, normalized_key)
            if created is None:
                raise EffectLedgerError(
                    "FAIL_CLOSED: falha ao carregar registro recém-reservado no Effect Ledger"
                )
            conn.execute("COMMIT")
            return EffectReservation(status=EffectReservationStatus.RESERVED, record=created)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def transition(
        self,
        *,
        idempotency_key: str,
        to_state: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
        expected_fence: int | None = None,
        expected_from_state: EffectLedgerState | None = None,
        aaca_reconciliation: AacaReconciliationRecord | None = None,
    ) -> ProposalEffectRecord:
        """Executa transição validada contra `ALLOWED_EFFECT_TRANSITIONS` com CAS e vínculo de recibo.

        Invariantes de contrato:
        - `expected_fence` e `expected_from_state` protegem contra sobrescrita por worker zumbi
          via CAS (`WHERE idempotency_key = ? AND fence = ?`).
        - Em `Commit`, `receipt.proposal_id`, `receipt.proposal_hash` e `receipt.gate_address`
          devem coincidir com `existing.proposal_id`, `existing.proposal_hash` e
          `existing.gate_address`.
        """
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        if expected_fence is not None and (
            isinstance(expected_fence, bool)
            or not isinstance(expected_fence, int)
            or expected_fence < 0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: expected_fence deve ser inteiro >= 0 no Effect Ledger"
            )
        expected_src = (
            parse_effect_state(expected_from_state) if expected_from_state is not None else None
        )
        normalized_key = idempotency_key.strip()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = self._load_record_locked(conn, normalized_key)
            if existing is None:
                raise EffectLedgerError(
                    f"FAIL_CLOSED: registro inexistente no Effect Ledger para {normalized_key!r}"
                )

            if expected_src is not None and existing.state != expected_src:
                raise EffectLedgerError(
                    "FAIL_CLOSED: estado divergente no CAS do Effect Ledger para "
                    f"{normalized_key!r}: esperado {expected_src.value!r}, "
                    f"atual {existing.state.value!r}"
                )
            if expected_fence is not None and existing.fence != expected_fence:
                raise EffectLedgerError(
                    "FAIL_CLOSED: fence obsoleto no CAS do Effect Ledger para "
                    f"{normalized_key!r}: esperado {expected_fence}, atual {existing.fence}"
                )

            src = parse_effect_state(existing.state)
            dst = parse_effect_state(to_state)
            if (src, dst) not in ALLOWED_EFFECT_TRANSITIONS:
                raise EffectLedgerError(
                    f"FAIL_CLOSED: transição inválida do Effect Ledger: {src.value} -> {dst.value}"
                )

            effective_receipt = receipt if receipt is not None else existing.receipt
            effective_human_decision = (
                human_decision if human_decision is not None else existing.human_decision
            )
            effective_forwarded = (
                existing.forwarded_to_attendant
                if forwarded_to_attendant is None
                else bool(forwarded_to_attendant)
            )

            receipt_digest: str | None = None
            if dst == EffectLedgerState.COMMIT:
                if effective_receipt is None or not effective_receipt.approved:
                    raise EffectLedgerError(
                        "FAIL_CLOSED: transição para Commit exige OnChainReceipt aprovado"
                    )
                if effective_receipt.receipt_hash == ZERO_BYTES32:
                    raise EffectLedgerError(
                        "FAIL_CLOSED: transição para Commit exige receipt_hash não nulo"
                    )
                if effective_receipt.proposal_id != existing.proposal_id:
                    raise EffectLedgerError(
                        "FAIL_CLOSED: OnChainReceipt divergente no Commit "
                        f"(proposal_id esperado={existing.proposal_id!r}, "
                        f"recebido={effective_receipt.proposal_id!r})"
                    )
                if effective_receipt.proposal_hash.lower() != existing.proposal_hash.lower():
                    raise EffectLedgerError(
                        "FAIL_CLOSED: OnChainReceipt divergente no Commit "
                        f"(proposal_hash esperado={existing.proposal_hash.lower()!r}, "
                        f"recebido={effective_receipt.proposal_hash.lower()!r})"
                    )
                if effective_receipt.gate_address.lower() != existing.gate_address.lower():
                    raise EffectLedgerError(
                        "FAIL_CLOSED: OnChainReceipt divergente no Commit "
                        f"(gate_address esperado={existing.gate_address.lower()!r}, "
                        f"recebido={effective_receipt.gate_address.lower()!r})"
                    )
                if effective_human_decision is not None:
                    if effective_human_decision.proposal_id != effective_receipt.proposal_id:
                        raise EffectLedgerError(
                            "FAIL_CLOSED: HumanDecision órfã/divergente (proposal_id incompatível)"
                        )
                    if effective_human_decision.receipt_hash != effective_receipt.receipt_hash:
                        raise EffectLedgerError(
                            "FAIL_CLOSED: HumanDecision órfã/divergente (receipt_hash incompatível)"
                        )
                receipt_digest = effective_receipt.receipt_hash[2:].lower()
            elif dst in (EffectLedgerState.COMPENSATE, EffectLedgerState.RECONCILIATION_REQUIRED):
                effective_forwarded = False
                effective_human_decision = None

            transition_records: list[EffectLedgerTransitionRecord]
            if (src, dst) == (
                EffectLedgerState.PREPARE,
                EffectLedgerState.RECONCILIATION_REQUIRED,
            ):
                # Mantém paridade estrita com as 7 arestas canônicas de `arkhe.effect-ledger.v1`
                # no histórico persistido (`Prepare -> Execute -> RECONCILIATION_REQUIRED`).
                promote_record = EffectLedgerTransitionRecord(
                    fence=existing.fence + 1,
                    from_state=EffectLedgerState.PREPARE,
                    operation_id=existing.operation_id,
                    reason="interrupted_prepare_promoted_for_reconciliation",
                    receipt_digest=None,
                    schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                    to_state=EffectLedgerState.EXECUTE,
                )
                reconcile_record = EffectLedgerTransitionRecord(
                    fence=existing.fence + 2,
                    from_state=EffectLedgerState.EXECUTE,
                    operation_id=existing.operation_id,
                    reason=reason,
                    receipt_digest=None,
                    schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                    to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                )
                transition_records = [promote_record, reconcile_record]
                next_fence = existing.fence + 2
            else:
                next_fence = existing.fence + 1
                transition_records = [
                    EffectLedgerTransitionRecord(
                        fence=next_fence,
                        from_state=src,
                        operation_id=existing.operation_id,
                        reason=reason,
                        receipt_digest=receipt_digest,
                        schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                        to_state=dst,
                    )
                ]

            receipt_json = (
                _canonical_nfc_jcs_bytes(effective_receipt.to_dict()).decode("utf-8")
                if effective_receipt is not None
                else None
            )
            human_decision_json = (
                _canonical_nfc_jcs_bytes(effective_human_decision.to_dict()).decode("utf-8")
                if effective_human_decision is not None
                else None
            )

            effective_reconciliation = (
                aaca_reconciliation
                if aaca_reconciliation is not None
                else existing.aaca_reconciliation
            )
            if aaca_reconciliation is not None and not isinstance(
                aaca_reconciliation, AacaReconciliationRecord
            ):
                raise EffectLedgerError(
                    "FAIL_CLOSED: aaca_reconciliation deve ser instância de AacaReconciliationRecord"
                )
            reconciliation_json = (
                _canonical_nfc_jcs_bytes(effective_reconciliation.to_dict()).decode("utf-8")
                if effective_reconciliation is not None
                else None
            )

            cas_fence = expected_fence if expected_fence is not None else existing.fence
            now_epoch = time.time()
            cursor = conn.execute(
                """
                UPDATE proposal_effects
                SET
                    state = ?,
                    fence = ?,
                    forwarded_to_attendant = ?,
                    receipt_json = ?,
                    human_decision_json = ?,
                    reason = ?,
                    updated_at_epoch = ?,
                    aaca_reconciliation_json = ?
                WHERE idempotency_key = ? AND fence = ?
                """,
                (
                    dst.value,
                    next_fence,
                    1 if effective_forwarded else 0,
                    receipt_json,
                    human_decision_json,
                    reason,
                    now_epoch,
                    reconciliation_json,
                    normalized_key,
                    cas_fence,
                ),
            )
            if cursor.rowcount != 1:
                raise EffectLedgerError(
                    "FAIL_CLOSED: conflito CAS ao atualizar Effect Ledger para "
                    f"{normalized_key!r} (expected_fence={cas_fence})"
                )
            if aaca_reconciliation is not None:
                self._insert_aaca_reconciliation_locked(conn, aaca_reconciliation, now_epoch)
            for transition_record in transition_records:
                transition_json = serialize_effect_ledger_transition_json(transition_record)
                transition_digest = transition_record.canonical_digest_sha256()
                conn.execute(
                    """
                    INSERT INTO effect_transitions (
                        idempotency_key,
                        fence,
                        transition_json,
                        transition_digest
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (
                        normalized_key,
                        transition_record.fence,
                        transition_json,
                        transition_digest,
                    ),
                )
            updated = self._load_record_locked(conn, normalized_key)
            if updated is None:
                raise EffectLedgerError(
                    "FAIL_CLOSED: falha ao recarregar registro após transição no Effect Ledger"
                )
            conn.execute("COMMIT")
            return updated
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    @staticmethod
    def _insert_aaca_reconciliation_locked(
        conn: sqlite3.Connection,
        record: AacaReconciliationRecord,
        recorded_at_epoch: float,
    ) -> None:
        effective_epoch = (
            record.recorded_at_epoch if record.recorded_at_epoch > 0.0 else recorded_at_epoch
        )
        payload_json = _canonical_nfc_jcs_bytes(record.to_dict()).decode("utf-8")
        conn.execute(
            """
            INSERT INTO aaca_reconciliations (
                idempotency_key,
                operation_id,
                status,
                reconciled,
                requires_hold,
                requires_reaudit,
                recommended_ledger_state,
                reason_code,
                reconciliation_json,
                recorded_at_epoch
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.idempotency_key,
                record.operation_id,
                record.status.value,
                1 if record.reconciled else 0,
                1 if record.requires_hold else 0,
                1 if record.requires_reaudit else 0,
                record.recommended_ledger_state,
                record.reason_code,
                payload_json,
                effective_epoch,
            ),
        )

    def list_aaca_reconciliations(
        self, idempotency_key: str
    ) -> tuple[AacaReconciliationRecord, ...]:
        """Retorna o histórico ordenado de `AacaReconciliationRecord` persistidos no Seam S6."""
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        normalized_key = idempotency_key.strip()
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT reconciliation_json
                FROM aaca_reconciliations
                WHERE idempotency_key = ?
                ORDER BY id ASC
                """,
                (normalized_key,),
            ).fetchall()
            return tuple(
                AacaReconciliationRecord.from_dict(
                    _strict_load_ledger_json(
                        str(item["reconciliation_json"]), field_name="reconciliation_json"
                    )
                )
                for item in rows
            )
        finally:
            conn.close()

    def record_aaca_reconciliation(
        self,
        *,
        idempotency_key: str,
        observed_algorithm_card_digest: str | None = None,
        observed_gate_verdicts_digest: str | None = None,
        effect_failed: bool = False,
        algorithm_card_invalidated: bool = False,
        failure_detail: str | None = None,
        expected_fence: int | None = None,
        expected_from_state: EffectLedgerState | None = None,
        receipt: OnChainReceipt | None = None,
    ) -> ProposalEffectRecord:
        """Avalia e persiste `AacaReconciliationRecord` no Seam S6 (`E -> B`, semântica fechada F0.2).

        Exige `observed_algorithm_card_digest` e `observed_gate_verdicts_digest` pós-efeito
        sem fallback permissivo para os digests persistidos. Quando qualquer digest observado
        estiver ausente (`None`), emite `status=AacaReconciliationStatus.MISSING_RECEIPT` com
        `reconciled=False`, `requires_hold=True`, `requires_reaudit=True`,
        `recommended_ledger_state="RECONCILIATION_REQUIRED"` e
        `reason_code=REJECTED_UNRECONCILED_FAILURE`. Em falha de efeito, invalidação do cartão
        algorítmico ou divergência de digest pós-despacho, emite igualmente
        `RECONCILIATION_REQUIRED`, `requires_hold=True`, `requires_reaudit=True` e
        `reason_code=REJECTED_UNRECONCILED_FAILURE`.
        """
        existing = self.get(idempotency_key)
        if existing is None:
            raise EffectLedgerError(
                f"FAIL_CLOSED: registro inexistente no Effect Ledger para Seam S6: {idempotency_key!r}"
            )
        now_epoch = time.time()
        expected_card = existing.algorithm_card_digest
        expected_verdicts = existing.gate_verdicts_digest

        norm_obs_card = (
            observed_algorithm_card_digest.strip().lower()
            if isinstance(observed_algorithm_card_digest, str)
            and observed_algorithm_card_digest.strip()
            else None
        )
        norm_obs_verdicts = (
            observed_gate_verdicts_digest.strip().lower()
            if isinstance(observed_gate_verdicts_digest, str)
            and observed_gate_verdicts_digest.strip()
            else None
        )

        if expected_card is None or expected_verdicts is None:
            rec_record = AacaReconciliationRecord(
                operation_id=existing.operation_id,
                idempotency_key=existing.idempotency_key,
                status=AacaReconciliationStatus.MISSING_RECEIPT,
                reconciled=False,
                requires_hold=True,
                requires_reaudit=True,
                recommended_ledger_state="RECONCILIATION_REQUIRED",
                reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:missing_persisted_aaca_digests",
                algorithm_card_digest=expected_card,
                gate_verdicts_digest=expected_verdicts,
                observed_algorithm_card_digest=norm_obs_card,
                observed_gate_verdicts_digest=norm_obs_verdicts,
                recorded_at_epoch=now_epoch,
            )
        elif algorithm_card_invalidated:
            rec_record = AacaReconciliationRecord(
                operation_id=existing.operation_id,
                idempotency_key=existing.idempotency_key,
                status=AacaReconciliationStatus.CARD_INVALIDATED,
                reconciled=False,
                requires_hold=True,
                requires_reaudit=True,
                recommended_ledger_state="RECONCILIATION_REQUIRED",
                reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:algorithm_card_invalidated",
                algorithm_card_digest=expected_card,
                gate_verdicts_digest=expected_verdicts,
                observed_algorithm_card_digest=norm_obs_card,
                observed_gate_verdicts_digest=norm_obs_verdicts,
                recorded_at_epoch=now_epoch,
            )
        elif effect_failed:
            detail = (
                failure_detail.strip()
                if isinstance(failure_detail, str) and failure_detail.strip()
                else "effect_dispatch_failure"
            )
            rec_record = AacaReconciliationRecord(
                operation_id=existing.operation_id,
                idempotency_key=existing.idempotency_key,
                status=AacaReconciliationStatus.EFFECT_FAILURE,
                reconciled=False,
                requires_hold=True,
                requires_reaudit=True,
                recommended_ledger_state="RECONCILIATION_REQUIRED",
                reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:{detail}",
                algorithm_card_digest=expected_card,
                gate_verdicts_digest=expected_verdicts,
                observed_algorithm_card_digest=norm_obs_card,
                observed_gate_verdicts_digest=norm_obs_verdicts,
                recorded_at_epoch=now_epoch,
            )
        elif norm_obs_card is None or norm_obs_verdicts is None:
            rec_record = AacaReconciliationRecord(
                operation_id=existing.operation_id,
                idempotency_key=existing.idempotency_key,
                status=AacaReconciliationStatus.MISSING_RECEIPT,
                reconciled=False,
                requires_hold=True,
                requires_reaudit=True,
                recommended_ledger_state="RECONCILIATION_REQUIRED",
                reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:missing_observed_aaca_digests",
                algorithm_card_digest=expected_card,
                gate_verdicts_digest=expected_verdicts,
                observed_algorithm_card_digest=norm_obs_card,
                observed_gate_verdicts_digest=norm_obs_verdicts,
                recorded_at_epoch=now_epoch,
            )
        else:
            card_diverged = norm_obs_card != expected_card
            verdicts_diverged = norm_obs_verdicts != expected_verdicts
            if card_diverged or verdicts_diverged:
                parts: list[str] = []
                if card_diverged:
                    parts.append("algorithm_card_digest_mismatch")
                if verdicts_diverged:
                    parts.append("gate_verdicts_digest_mismatch")
                rec_record = AacaReconciliationRecord(
                    operation_id=existing.operation_id,
                    idempotency_key=existing.idempotency_key,
                    status=AacaReconciliationStatus.DIGEST_DIVERGENCE,
                    reconciled=False,
                    requires_hold=True,
                    requires_reaudit=True,
                    recommended_ledger_state="RECONCILIATION_REQUIRED",
                    reason_code=REASON_REJECTED_UNRECONCILED_FAILURE,
                    reason=f"{REASON_REJECTED_UNRECONCILED_FAILURE}:{','.join(parts)}",
                    algorithm_card_digest=expected_card,
                    gate_verdicts_digest=expected_verdicts,
                    observed_algorithm_card_digest=norm_obs_card,
                    observed_gate_verdicts_digest=norm_obs_verdicts,
                    recorded_at_epoch=now_epoch,
                )
            else:
                rec_record = AacaReconciliationRecord(
                    operation_id=existing.operation_id,
                    idempotency_key=existing.idempotency_key,
                    status=AacaReconciliationStatus.RECONCILED,
                    reconciled=True,
                    requires_hold=False,
                    requires_reaudit=False,
                    recommended_ledger_state="Commit",
                    reason_code="ADMITTED_AACA_SEAM_S6",
                    reason="aaca_seam_s6_reconciled",
                    algorithm_card_digest=expected_card,
                    gate_verdicts_digest=expected_verdicts,
                    observed_algorithm_card_digest=norm_obs_card,
                    observed_gate_verdicts_digest=norm_obs_verdicts,
                    recorded_at_epoch=now_epoch,
                )

        if not rec_record.reconciled and existing.state in (
            EffectLedgerState.PREPARE,
            EffectLedgerState.EXECUTE,
        ):
            return self.transition(
                idempotency_key=existing.idempotency_key,
                to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                reason=rec_record.reason,
                receipt=receipt,
                forwarded_to_attendant=False,
                expected_fence=expected_fence if expected_fence is not None else existing.fence,
                expected_from_state=(
                    expected_from_state if expected_from_state is not None else existing.state
                ),
                aaca_reconciliation=rec_record,
            )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            reloaded = self._load_record_locked(conn, existing.idempotency_key)
            if reloaded is None:
                raise EffectLedgerError(
                    "FAIL_CLOSED: registro desapareceu durante gravação de reconciliação AACA"
                )
            reconciliation_json = _canonical_nfc_jcs_bytes(rec_record.to_dict()).decode("utf-8")
            conn.execute(
                """
                UPDATE proposal_effects
                SET aaca_reconciliation_json = ?, updated_at_epoch = ?
                WHERE idempotency_key = ?
                """,
                (reconciliation_json, now_epoch, existing.idempotency_key),
            )
            self._insert_aaca_reconciliation_locked(conn, rec_record, now_epoch)
            updated = self._load_record_locked(conn, existing.idempotency_key)
            if updated is None:
                raise EffectLedgerError(
                    "FAIL_CLOSED: falha ao recarregar registro após reconciliação AACA"
                )
            conn.execute("COMMIT")
            return updated
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def reconcile(
        self,
        *,
        idempotency_key: str,
        resolution: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
        usf_p7_bundle: Mapping[str, Any] | str | bytes | Path | None = None,
        worm_trail_path: Path | None = None,
        worm_sink: UsfWormBlockSink | None = None,
    ) -> ProposalEffectRecord:
        if usf_p7_bundle is not None:
            enforce_usf_p7_bundle_gate(
                usf_p7_bundle,
                source_component="effect_ledger:XCF-002:reconcile",
                execution_id=idempotency_key.strip() or "reconcile-sem-chave",
                worm_trail_path=worm_trail_path,
                worm_sink=worm_sink,
            )
        existing = self.get(idempotency_key)
        if existing is None:
            raise EffectLedgerError(
                f"FAIL_CLOSED: registro inexistente para reconciliação: {idempotency_key!r}"
            )
        if existing.state != EffectLedgerState.RECONCILIATION_REQUIRED:
            raise EffectLedgerError(
                "FAIL_CLOSED: reconciliação permitida apenas a partir de "
                f"RECONCILIATION_REQUIRED, estado atual={existing.state.value!r}"
            )
        if resolution not in (EffectLedgerState.COMMIT, EffectLedgerState.COMPENSATE):
            raise EffectLedgerError(
                "FAIL_CLOSED: resolução de reconciliação deve ser Commit ou Compensate, "
                f"recebido {resolution!r}"
            )
        effective_forwarded = (
            True
            if (resolution == EffectLedgerState.COMMIT and forwarded_to_attendant is None)
            else forwarded_to_attendant
        )
        return self.transition(
            idempotency_key=idempotency_key,
            to_state=resolution,
            reason=reason,
            receipt=receipt,
            human_decision=human_decision,
            forwarded_to_attendant=effective_forwarded,
            expected_fence=existing.fence,
            expected_from_state=EffectLedgerState.RECONCILIATION_REQUIRED,
        )

    def scrub_expired_terminal_payloads(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerScrubReceipt:
        """Substitui `human_decision_json` e `reason` expirados em estados terminais preservando a linha."""
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or not math.isfinite(max_age_seconds)
            or max_age_seconds < 0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: max_age_seconds deve ser finito e >= 0 no Effect Ledger"
            )
        effective_now = time.time() if now_epoch is None else now_epoch
        if (
            isinstance(effective_now, bool)
            or not isinstance(effective_now, (int, float))
            or not math.isfinite(effective_now)
            or effective_now < 0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: now_epoch deve ser finito e >= 0 no Effect Ledger"
            )
        cutoff_epoch = float(effective_now) - float(max_age_seconds)

        conn = self._connect()
        scrubbed_rows = 0
        scrubbed_fields = 0
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                """
                SELECT idempotency_key, human_decision_json, reason
                FROM proposal_effects
                WHERE state IN (?, ?) AND updated_at_epoch <= ?
                """,
                (
                    EffectLedgerState.COMMIT.value,
                    EffectLedgerState.COMPENSATE.value,
                    cutoff_epoch,
                ),
            ).fetchall()
            for row in rows:
                raw_hd = row["human_decision_json"]
                raw_reason = row["reason"]
                new_hd = raw_hd
                new_reason = raw_reason
                row_fields = 0

                if raw_hd is not None:
                    hd_str = str(raw_hd)
                    if hd_str and not hd_str.startswith(REDACTED_AFTER_TTL_MARKER):
                        new_hd = _redact_payload_after_ttl(hd_str)
                        row_fields += 1

                if raw_reason is not None:
                    reason_str = str(raw_reason)
                    if reason_str and not reason_str.startswith(REDACTED_AFTER_TTL_MARKER):
                        new_reason = _redact_payload_after_ttl(reason_str)
                        row_fields += 1

                if row_fields > 0:
                    conn.execute(
                        """
                        UPDATE proposal_effects
                        SET human_decision_json = ?, reason = ?
                        WHERE idempotency_key = ?
                        """,
                        (new_hd, new_reason, str(row["idempotency_key"])),
                    )
                    scrubbed_rows += 1
                    scrubbed_fields += row_fields
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

        return LedgerScrubReceipt(
            scrubbed_rows=scrubbed_rows,
            scrubbed_fields=scrubbed_fields,
            cutoff_epoch=cutoff_epoch,
            now_epoch=float(effective_now),
            max_age_seconds=float(max_age_seconds),
        )

    def purge_expired_terminal(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerPurgeReceipt:
        """Remove atomicamente registros terminais (`Commit`/`Compensate`) expirados e suas transições.

        Garantias fail-closed:
        - Rejeita `max_age_seconds` não finito ou `<= 0` e `now_epoch` não finito ou `< 0`.
        - Executa sob `BEGIN IMMEDIATE`, removendo primeiro `effect_transitions` (respeitando
          `PRAGMA foreign_keys=ON`) e em seguida `proposal_effects` apenas para estados terminais
          (`Commit` / `Compensate`) com `updated_at_epoch <= cutoff_epoch`.
        - Preserva integralmente `Prepare`, `Execute` e `RECONCILIATION_REQUIRED`.
        """
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or not math.isfinite(max_age_seconds)
            or max_age_seconds <= 0.0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: max_age_seconds deve ser número finito > 0 para purga do Effect Ledger"
            )
        if now_epoch is None:
            effective_now = time.time()
        else:
            if (
                isinstance(now_epoch, bool)
                or not isinstance(now_epoch, (int, float))
                or not math.isfinite(now_epoch)
                or now_epoch < 0.0
            ):
                raise EffectLedgerError(
                    "FAIL_CLOSED: now_epoch deve ser número finito >= 0 para purga do Effect Ledger"
                )
            effective_now = float(now_epoch)

        ttl_seconds = float(max_age_seconds)
        cutoff_epoch = effective_now - ttl_seconds
        terminal_states = (
            EffectLedgerState.COMMIT.value,
            EffectLedgerState.COMPENSATE.value,
        )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                DELETE FROM aaca_reconciliations
                WHERE idempotency_key IN (
                    SELECT idempotency_key
                    FROM proposal_effects
                    WHERE state IN (?, ?) AND updated_at_epoch <= ?
                )
                """,
                (*terminal_states, cutoff_epoch),
            )
            tr_cursor = conn.execute(
                """
                DELETE FROM effect_transitions
                WHERE idempotency_key IN (
                    SELECT idempotency_key
                    FROM proposal_effects
                    WHERE state IN (?, ?) AND updated_at_epoch <= ?
                )
                """,
                (*terminal_states, cutoff_epoch),
            )
            purged_transitions = max(0, int(tr_cursor.rowcount))

            eff_cursor = conn.execute(
                """
                DELETE FROM proposal_effects
                WHERE state IN (?, ?) AND updated_at_epoch <= ?
                """,
                (*terminal_states, cutoff_epoch),
            )
            purged_effects = max(0, int(eff_cursor.rowcount))

            preserved_row = conn.execute(
                """
                SELECT COUNT(*)
                FROM proposal_effects
                WHERE state NOT IN (?, ?)
                """,
                terminal_states,
            ).fetchone()
            preserved_non_terminal = int(preserved_row[0]) if preserved_row is not None else 0
            conn.execute("COMMIT")
            return LedgerPurgeReceipt(
                purged_effects=purged_effects,
                purged_transitions=purged_transitions,
                cutoff_epoch=cutoff_epoch,
                executed_at_epoch=effective_now,
                max_age_seconds=ttl_seconds,
                preserved_non_terminal=preserved_non_terminal,
            )
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def reconcile_proposal_effect_via_usf_p7(
    record: ProposalEffectRecord,
    *,
    worm_record: UsfWormRecord,
    target_state: EffectLedgerState,
    receipt_digest_hex64: str | None = None,
    usf_p7_bundle: Mapping[str, Any] | str | bytes | Path | None = None,
    worm_trail_path: Path | None = None,
    worm_sink: UsfWormBlockSink | None = None,
) -> UsfReconciliationResult:
    """Reconcilia `ProposalEffectRecord` em `RECONCILIATION_REQUIRED` via contrato USF P7 (`XCF-002`) com bloqueio fail-closed WORM."""
    if not isinstance(record, ProposalEffectRecord):
        raise EffectLedgerError(
            "FAIL_CLOSED: reconcile_proposal_effect_via_usf_p7 exige ProposalEffectRecord"
        )
    if usf_p7_bundle is not None:
        enforce_usf_p7_bundle_gate(
            usf_p7_bundle,
            source_component="effect_ledger:XCF-002",
            execution_id=record.proposal_id,
            worm_trail_path=worm_trail_path,
            worm_sink=worm_sink,
        )
    if record.state != EffectLedgerState.RECONCILIATION_REQUIRED:
        raise EffectLedgerError(
            "FAIL_CLOSED: apenas ProposalEffectRecord em RECONCILIATION_REQUIRED pode ser "
            f"reconciliado via USF P7 (estado atual: {record.state.value})"
        )
    return reconcile_quarantined_record(
        worm_record,
        evidence_execution_id=record.proposal_id,
        target_state=target_state,
        operation_id_hex64=record.operation_id,
        fence=record.fence + 1,
        receipt_digest_hex64=receipt_digest_hex64,
    )


__all__ = [
    "AACA_OPERATIONAL_SEAMS_VERSION",
    "AACA_RECEIPT_REF_DOMAIN",
    "ALLOWED_EFFECT_TRANSITIONS",
    "CANONICAL_CONTAINMENT_LEVELS",
    "CONTAINMENT_LEVEL_ORDER",
    "COPILOT_IDEMPOTENCY_DOMAIN",
    "MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL",
    "REASON_REJECTED_ALGORITHM_MISMATCH",
    "REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE",
    "REASON_REJECTED_NO_ADMISSION",
    "REASON_REJECTED_UNRECONCILED_FAILURE",
    "AacaCompetenceReceiptRef",
    "AacaEpistemicState",
    "AacaOperationalSeamError",
    "AacaReconciliationRecord",
    "AacaReconciliationStatus",
    "ContainmentLevel",
    "CopilotEffectLedgerPort",
    "EFFECT_LEDGER_SCHEMA_VERSION",
    "EffectLedgerError",
    "EffectLedgerState",
    "EffectLedgerTransitionRecord",
    "EffectReservation",
    "EffectReservationStatus",
    "LedgerPurgeReceipt",
    "LedgerScrubReceipt",
    "ProposalEffectRecord",
    "REDACTED_AFTER_TTL_MARKER",
    "SeamS5BindingVerdict",
    "SqliteProposalEffectLedger",
    "UsfBundleDigestContract",
    "WormBlockReceipt",
    "derive_operation_id",
    "epistemic_state_satisfies_containment",
    "max_containment_level",
    "reconcile_proposal_effect_via_usf_p7",
    "validate_aaca_algorithm_id",
    "validate_aaca_digest_hex",
    "validate_aaca_gate_id",
    "validate_containment_level",
    "validate_effect_transition",
]
