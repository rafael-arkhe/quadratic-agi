"""Verificador externo independente para recibos dos Estágios 0 a 3 e conformidade Marco M6.

INVARIANTE CONSTITUCIONAL:
Este módulo NUNCA importa `agi_core.copilot` e impõe explicitamente
`assert "agi_core.copilot" not in sys.modules` em todas as verificações.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Invariante constitucional no carregamento do módulo: `agi_core.copilot` nunca pode estar carregado.
assert "agi_core.copilot" not in sys.modules, (
    "Violação constitucional: agi_core.copilot não pode estar em sys.modules no verificador externo"
)

# Resolve o núcleo puro `agi_core.receipt_kernel` e `agievm_verifier` sem importar `agi_core.copilot`.
_REPO_ROOT = Path(__file__).resolve().parents[4]
for _src in (
    _REPO_ROOT / "packages" / "agi-core" / "src",
    _REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_core.receipt_kernel import (  # noqa: E402
    FORBIDDEN_MODEL_ALIASES,
    SCHEME_ECDSA_SECP256K1,
    ZERO_ADDRESS,
    ZERO_BYTES32,
    AgiN1ReceiptSealed,
    compute_human_decision_digest,  # noqa: F401
    compute_mmr_root,
    decode_agi_n1_receipt_sealed_log,
    ecrecover_secp256k1,
    keccak256,  # noqa: F401
    keccak256_hex,  # noqa: F401
    normalize_address,
    normalize_bytes32,
    rederive_receipt_hash,
    verify_human_decision_signature,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    assert_tcb_isolated,
    derive_stage0_decision_fail_closed,
    normalize_stage0_decision_label,
    validate_evidence_not_observational_telemetry,
)

# Invariante constitucional de fronteira TCB: zero imports de `arkhe_runtime`, `arkhe`,
# `agi_n1_copilot` ou `agi_core.*` fora do núcleo puro `agi_core.receipt_kernel`.
assert_tcb_isolated(allow_receipt_kernel=True)

from agi_n1_stages.abi_client import AgiN1ABIRegistry  # noqa: E402
from agi_n1_stages.compliance import validate_m6_compliance  # noqa: E402
from agi_n1_stages.model_registry import (  # noqa: E402
    AacaAlgorithmCardRef,
    AlgorithmCardRejectedError,
    verify_aaca_algorithm_card,
)
from agi_n1_stages.safety import detect_raw_pii  # noqa: E402
from agi_n1_stages.telemetry import (  # noqa: E402
    CALIBRATION_STATUS_APPROVED,
    CALIBRATION_STATUS_REJECTED,
    CONFORMAL_STATUS_PASS,
    CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION,
    CONFORMAL_STATUS_REJECTED_INVALID_INPUT,
    DEFAULT_CALIBRATION_BINS,
    DEFAULT_CONFORMAL_ALPHA,
    DEFAULT_CONFORMAL_COVERAGE_MARGIN,
    DEFAULT_MAX_BRIER,
    DEFAULT_MAX_ECE,
    DEFAULT_MIN_REACTIVE_DELTA,
    MAX_ECE,
    MAX_ESCALATION_RATE_PCT,
    MIN_AHT_REDUCTION_PCT,
    MIN_CALIBRATION_SEEDS,
    MIN_ESCALATION_RATE_PCT,
    CalibrationEpisodeRecord,
    CalibrationVerdict,
    ConformalShiftCalibrationError,
    ConformalShiftCalibrationReport,
    evaluate_conformal_shift_calibration,
    verify_conformal_shift_calibration_report,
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

SCHEME_ECDSA_SECP256K1_LABEL: str = "ECDSA_SECP256K1"
SCHEME_ECDSA_SECP256K1_HASH: str = SCHEME_ECDSA_SECP256K1

# Contrato de limiares e códigos de erro fail-closed do Estágio 2 e auditoria ACAL.
MIN_ERROR_UNCERTAINTY_CORRELATION: float = 0.0
MAX_SAMPLE_RATIO_IMBALANCE: float = 2.0
RECEIPT_HASH_HEX64_RE: re.Pattern[str] = re.compile(r"^(?:0x)?[0-9a-fA-F]{64}$")

STAGE2_ERR_INVALID_AHT: str = "STAGE2_INVALID_AHT"
STAGE2_ERR_MISSING_ACAL_EPISODES: str = "STAGE2_MISSING_ACAL_EPISODES"
STAGE2_ERR_INVALID_RECEIPT_HASH: str = "STAGE2_INVALID_RECEIPT_HASH"
STAGE2_ERR_DUPLICATE_RECEIPT_HASH: str = "STAGE2_DUPLICATE_RECEIPT_HASH"
STAGE2_ERR_SAMPLE_IMBALANCE: str = "STAGE2_SAMPLE_IMBALANCE"
STAGE2_ERR_NON_POSITIVE_CORRELATION: str = "STAGE2_NON_POSITIVE_CORRELATION"

# Contrato pré-registrado imutável das métricas M5 do AGI-N1 (Decreto 13.135/2026 + LGPD).
PREREG_M5_MANIFEST_VERSION: str = "agi-n1-m5-prereg-v1"
PREREG_M5_SIGNING_DOMAIN: bytes = b"ARKHE_AGI_N1_M5_PREREG_V1:"
PREREG_M5_MAX_P99_MS: float = 100.0
PREREG_M5_MIN_REJECTION_RATE: float = 0.0
PREREG_M5_MAX_REJECTION_RATE: float = 0.5
PREREG_M5_MIN_ACCEPTANCE_RATE: float = 0.5

M5_STATUS_APPROVED: str = "APPROVED"
M5_STATUS_REJECTED: str = "REJECTED_M5_PREREG_VIOLATION"

M5_ERR_PREREG_TAMPERED: str = "M5_PREREG_MANIFEST_TAMPERED"
M5_ERR_POST_HOC_RELAXATION: str = "M5_POST_HOC_THRESHOLD_RELAXATION"
M5_ERR_INVALID_SIGNATURE: str = "M5_PREREG_SIGNATURE_INVALID"
M5_ERR_INVALID_METRICS: str = "M5_INVALID_METRICS"
M5_ERR_P99_EXCEEDED: str = "M5_P99_LATENCY_EXCEEDED"
M5_ERR_REJECTION_RATE_OUT_OF_BAND: str = "M5_REJECTION_RATE_OUT_OF_BAND"
M5_ERR_ACCEPTANCE_RATE_BELOW_MIN: str = "M5_ACCEPTANCE_RATE_BELOW_MIN"
M5_ERR_HUMAN_PARITY_COLLAPSE: str = "M5_HUMAN_PARITY_TRIVIAL_COLLAPSE"
M5_ERR_HUMAN_PARITY_STRATUM_GAP: str = "M5_HUMAN_PARITY_STRATUM_GAP_EXCEEDED"
M5_ERR_HUMAN_PARITY_MISSING_TRIVIAL: str = "M5_HUMAN_PARITY_TRIVIAL_STRATUM_MISSING"
M5_ERR_HUMAN_PARITY_INVALID_STRATA: str = "M5_HUMAN_PARITY_INVALID_STRATA"
M5_ERR_HUMAN_PARITY_AGGREGATE_MISMATCH: str = "M5_HUMAN_PARITY_AGGREGATE_MISMATCH"

# Contrato de piso de paridade humana por estrato contra colapso em casos triviais (jagged frontier).
DEFAULT_TRIVIAL_HUMAN_BASELINE_THRESHOLD: float = 0.90
DEFAULT_MIN_TRIVIAL_COPILOT_ACCURACY: float = 0.85
DEFAULT_MAX_TRIVIAL_PARITY_GAP: float = 0.05
DEFAULT_MIN_STRATUM_ACCURACY: float = 0.50
DEFAULT_MAX_STRATUM_PARITY_GAP: float = 0.15
DEFAULT_MIN_CASES_PER_STRATUM: int = 5
_TRIVIAL_STRATUM_IDS: frozenset[str] = frozenset(
    {
        "trivial",
        "trivial_baseline",
        "n1_trivial",
        "baseline_trivial",
    }
)


@dataclass(frozen=True)
class AgiN1HumanParityFloor:
    """Contrato fail-closed de piso de paridade humana por estrato contra colapso em casos triviais."""

    trivial_human_baseline_threshold: float = DEFAULT_TRIVIAL_HUMAN_BASELINE_THRESHOLD
    min_trivial_copilot_accuracy: float = DEFAULT_MIN_TRIVIAL_COPILOT_ACCURACY
    max_trivial_parity_gap: float = DEFAULT_MAX_TRIVIAL_PARITY_GAP
    min_stratum_accuracy: float = DEFAULT_MIN_STRATUM_ACCURACY
    max_stratum_parity_gap: float = DEFAULT_MAX_STRATUM_PARITY_GAP
    min_cases_per_stratum: int = DEFAULT_MIN_CASES_PER_STRATUM
    require_trivial_stratum: bool = True


DEFAULT_AGI_N1_HUMAN_PARITY_FLOOR: AgiN1HumanParityFloor = AgiN1HumanParityFloor()


@dataclass(frozen=True)
class AgiN1StratumParityMetric:
    """Métrica re-derivada de paridade copiloto vs baseline humano competente em um estrato."""

    stratum_id: str
    sample_count: int
    human_accuracy: float
    copilot_accuracy: float
    parity_gap: float
    is_trivial_human_baseline: bool
    passed: bool
    failure_reasons: tuple[str, ...]


@dataclass(frozen=True)
class AgiN1HumanParityReport:
    """Relatório consolidado por estrato do gate de paridade humana e fronteira irregular."""

    passed: bool
    aggregate_acceptance_rate: float | None
    worst_stratum_id: str | None
    worst_stratum_accuracy: float | None
    worst_trivial_stratum_id: str | None
    worst_trivial_copilot_accuracy: float | None
    max_observed_trivial_gap: float | None
    trivial_strata_count: int
    strata: tuple[AgiN1StratumParityMetric, ...]
    floor: AgiN1HumanParityFloor
    copilot_isolated: bool
    errors: tuple[str, ...]


@dataclass(frozen=True)
class AgiN1PreregThresholds:
    """Manifesto pré-registrado imutável que trava os limiares M5 do AGI-N1 com digest/assinatura verificável."""

    manifest_id: str = PREREG_M5_MANIFEST_VERSION
    max_p99_ms: float = PREREG_M5_MAX_P99_MS
    min_rejection_rate: float = PREREG_M5_MIN_REJECTION_RATE
    max_rejection_rate: float = PREREG_M5_MAX_REJECTION_RATE
    min_acceptance_rate: float = PREREG_M5_MIN_ACCEPTANCE_RATE
    manifest_digest: str = ""
    signature: str | None = None
    signer: str | None = None
    signature_scheme: str = SCHEME_ECDSA_SECP256K1_LABEL

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna o payload canônico determinístico dos limiares M5 pré-registrados."""
        return {
            "manifest_id": self.manifest_id,
            "max_p99_ms": self.max_p99_ms,
            "min_rejection_rate": self.min_rejection_rate,
            "max_rejection_rate": self.max_rejection_rate,
            "min_acceptance_rate": self.min_acceptance_rate,
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (0x + 64 hex) dos limiares pré-registrados."""
        encoded = json.dumps(
            self.canonical_payload(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return "0x" + hashlib.sha256(encoded).hexdigest()

    def signing_digest(self) -> str:
        """Calcula o digest keccak256 com separação de domínio para assinatura ECDSA secp256k1."""
        encoded = json.dumps(
            self.canonical_payload(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return keccak256_hex(PREREG_M5_SIGNING_DOMAIN + encoded)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> AgiN1PreregThresholds:
        """Constrói `AgiN1PreregThresholds` a partir de mapeamento JSON sem coerção permissiva."""
        if not isinstance(raw, Mapping):
            raise ValueError("Manifesto pré-registrado M5 inválido (esperado mapeamento)")

        def _parse_finite_float(field: str) -> float:
            val = raw.get(field)
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"Campo numérico obrigatório inválido no manifesto M5: {field!r}")
            fval = float(val)
            if not math.isfinite(fval):
                raise ValueError(f"Campo não-finito no manifesto M5: {field!r}={val!r}")
            return fval

        manifest_id = raw.get("manifest_id")
        if not isinstance(manifest_id, str) or not manifest_id.strip():
            raise ValueError("Campo 'manifest_id' obrigatório ausente/inválido no manifesto M5")

        manifest_digest = raw.get("manifest_digest")
        if not isinstance(manifest_digest, str) or not manifest_digest.strip():
            raise ValueError("Campo 'manifest_digest' obrigatório ausente/inválido no manifesto M5")

        signature = raw.get("signature")
        if signature is not None and not isinstance(signature, str):
            raise ValueError("Campo 'signature' do manifesto M5 deve ser string ou None")

        signer = raw.get("signer")
        if signer is not None and not isinstance(signer, str):
            raise ValueError("Campo 'signer' do manifesto M5 deve ser string ou None")

        signature_scheme = raw.get("signature_scheme", SCHEME_ECDSA_SECP256K1_LABEL)
        if not isinstance(signature_scheme, str) or not signature_scheme.strip():
            raise ValueError("Campo 'signature_scheme' inválido no manifesto M5")

        return cls(
            manifest_id=manifest_id.strip(),
            max_p99_ms=_parse_finite_float("max_p99_ms"),
            min_rejection_rate=_parse_finite_float("min_rejection_rate"),
            max_rejection_rate=_parse_finite_float("max_rejection_rate"),
            min_acceptance_rate=_parse_finite_float("min_acceptance_rate"),
            manifest_digest=manifest_digest.strip(),
            signature=signature.strip() if isinstance(signature, str) else None,
            signer=signer.strip() if isinstance(signer, str) else None,
            signature_scheme=signature_scheme.strip(),
        )


_LOCKED_M5_PREREG_TEMPLATE = AgiN1PreregThresholds()
LOCKED_AGI_N1_M5_PREREG_DIGEST: str = _LOCKED_M5_PREREG_TEMPLATE.compute_digest()
LOCKED_AGI_N1_M5_PREREG: AgiN1PreregThresholds = AgiN1PreregThresholds(
    manifest_id=PREREG_M5_MANIFEST_VERSION,
    max_p99_ms=PREREG_M5_MAX_P99_MS,
    min_rejection_rate=PREREG_M5_MIN_REJECTION_RATE,
    max_rejection_rate=PREREG_M5_MAX_REJECTION_RATE,
    min_acceptance_rate=PREREG_M5_MIN_ACCEPTANCE_RATE,
    manifest_digest=LOCKED_AGI_N1_M5_PREREG_DIGEST,
)


@dataclass(frozen=True)
class M5VerificationVerdict:
    """Veredito tipado fail-closed da validação M5 contra manifesto pré-registrado assinado."""

    passed: bool
    decision_code: str
    p99_ms: float | None
    rejection_rate: float | None
    acceptance_rate: float | None
    manifest_digest: str
    copilot_isolated: bool
    errors: tuple[str, ...]
    human_parity_report: AgiN1HumanParityReport | None = None


def _parse_finite_metric_value(raw: Any) -> float | None:
    """Valida métrica numérica finita em modo fail-closed (rejeita bool, NaN e infinito)."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    return val if math.isfinite(val) else None


def _parse_positive_int(raw: Any) -> int | None:
    """Valida inteiro estritamente positivo em modo fail-closed (rejeita bool e float)."""
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        return None
    return raw


def _parse_non_negative_int(raw: Any) -> int | None:
    """Valida inteiro não-negativo em modo fail-closed (rejeita bool e float)."""
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        return None
    return raw


def _fail_closed_human_parity_report(
    errors: Sequence[str],
    *,
    floor: AgiN1HumanParityFloor,
    aggregate_acceptance_rate: float | None = None,
    strata: Sequence[AgiN1StratumParityMetric] = (),
) -> AgiN1HumanParityReport:
    assert_copilot_not_loaded()
    return AgiN1HumanParityReport(
        passed=False,
        aggregate_acceptance_rate=aggregate_acceptance_rate,
        worst_stratum_id=None,
        worst_stratum_accuracy=None,
        worst_trivial_stratum_id=None,
        worst_trivial_copilot_accuracy=None,
        max_observed_trivial_gap=None,
        trivial_strata_count=sum(1 for s in strata if s.is_trivial_human_baseline),
        strata=tuple(strata),
        floor=floor,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


def _validate_human_parity_floor(floor: Any) -> list[str]:
    """Valida o contrato `AgiN1HumanParityFloor` em modo fail-closed."""
    if not isinstance(floor, AgiN1HumanParityFloor):
        return [
            f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: floor inválido "
            f"(esperado AgiN1HumanParityFloor, obtido {type(floor).__name__})"
        ]
    errors: list[str] = []
    for field_name in (
        "trivial_human_baseline_threshold",
        "min_trivial_copilot_accuracy",
        "max_trivial_parity_gap",
        "min_stratum_accuracy",
        "max_stratum_parity_gap",
    ):
        val = _parse_finite_metric_value(getattr(floor, field_name))
        if val is None or not (0.0 <= val <= 1.0):
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: limiar {field_name!r} fora de [0.0, 1.0] "
                f"({getattr(floor, field_name)!r})"
            )
    if _parse_positive_int(floor.min_cases_per_stratum) is None:
        errors.append(
            f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: min_cases_per_stratum inválido "
            f"({floor.min_cases_per_stratum!r})"
        )
    if not isinstance(floor.require_trivial_stratum, bool):
        errors.append(
            f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: require_trivial_stratum deve ser booleano"
        )
    return errors


def _extract_stratum_rate(
    raw_stratum: Mapping[str, Any],
    *,
    count_key: str,
    rate_keys: tuple[str, ...],
    sample_count: int,
    stratum_id: str,
    label: str,
) -> tuple[float | None, list[str]]:
    """Re-deriva acurácia por contagens quando presentes e valida consistência com taxas declaradas."""
    errors: list[str] = []
    derived_rate: float | None = None
    if count_key in raw_stratum and raw_stratum[count_key] is not None:
        correct_count = _parse_non_negative_int(raw_stratum[count_key])
        if correct_count is None or correct_count > sample_count:
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: estrato {stratum_id!r} com "
                f"{count_key} inválido ({raw_stratum[count_key]!r} para sample_count={sample_count})"
            )
        else:
            derived_rate = correct_count / sample_count

    declared_rate: float | None = None
    declared_key_used: str | None = None
    for key in rate_keys:
        if key in raw_stratum and raw_stratum[key] is not None:
            declared_key_used = key
            parsed = _parse_finite_metric_value(raw_stratum[key])
            if parsed is None or not (0.0 <= parsed <= 1.0):
                errors.append(
                    f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: estrato {stratum_id!r} com "
                    f"{key} fora de [0.0, 1.0] ({raw_stratum[key]!r})"
                )
            else:
                declared_rate = parsed
            break

    if derived_rate is not None and declared_rate is not None:
        if abs(derived_rate - declared_rate) > 1e-3:
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: estrato {stratum_id!r} com "
                f"{declared_key_used} ({declared_rate:.4f}) divergente de {count_key}/sample_count "
                f"({derived_rate:.4f})"
            )
        return round(derived_rate, 6), errors

    if derived_rate is not None:
        return round(derived_rate, 6), errors
    if declared_rate is not None:
        return round(declared_rate, 6), errors

    errors.append(
        f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: estrato {stratum_id!r} sem {label} "
        f"({count_key} ou {'/'.join(rate_keys)})"
    )
    return None, errors


def evaluate_m5_human_parity(
    strata: Sequence[Mapping[str, Any]],
    *,
    floor: AgiN1HumanParityFloor = DEFAULT_AGI_N1_HUMAN_PARITY_FLOOR,
    min_acceptance_rate: float = PREREG_M5_MIN_ACCEPTANCE_RATE,
    declared_acceptance_rate: float | None = None,
) -> AgiN1HumanParityReport:
    """Re-deriva paridade humana por estrato e bloqueia colapso do copiloto em casos triviais."""
    assert_copilot_not_loaded()

    floor_errors = _validate_human_parity_floor(floor)
    min_acc_val = _parse_finite_metric_value(min_acceptance_rate)
    if min_acc_val is None or not (0.0 <= min_acc_val <= 1.0):
        floor_errors.append(
            f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: min_acceptance_rate inválido "
            f"({min_acceptance_rate!r})"
        )
    if floor_errors:
        effective_floor = (
            floor if isinstance(floor, AgiN1HumanParityFloor) else DEFAULT_AGI_N1_HUMAN_PARITY_FLOOR
        )
        return _fail_closed_human_parity_report(floor_errors, floor=effective_floor)

    if (
        isinstance(strata, (str, bytes, bytearray, Mapping))
        or not isinstance(strata, Sequence)
        or len(strata) == 0
    ):
        return _fail_closed_human_parity_report(
            [
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: lista de estratos de paridade humana "
                "obrigatória e não vazia"
            ],
            floor=floor,
        )

    errors: list[str] = []
    parsed_strata: list[AgiN1StratumParityMetric] = []
    seen_ids: set[str] = set()

    for idx, raw_item in enumerate(strata):
        if not isinstance(raw_item, Mapping):
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: strata[{idx}] inválido "
                "(esperado mapeamento)"
            )
            continue

        evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(raw_item)
        if not evidence_ok:
            errors.append(f"M5: strata[{idx}] rejeitado: {evidence_reason}")

        raw_id = raw_item.get("stratum_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: strata[{idx}] sem stratum_id válido"
            )
            continue
        stratum_id = raw_id.strip()
        stratum_key = stratum_id.lower()
        if stratum_key in seen_ids:
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: stratum_id duplicado ({stratum_id!r})"
            )
            continue
        seen_ids.add(stratum_key)

        raw_samples = (
            raw_item.get("sample_count")
            if "sample_count" in raw_item
            else raw_item.get("total_cases")
        )
        sample_count = _parse_positive_int(raw_samples)
        if sample_count is None:
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: estrato {stratum_id!r} com "
                f"sample_count inválido ({raw_samples!r})"
            )
            continue

        raw_is_trivial = raw_item.get("is_trivial")
        if raw_is_trivial is not None and not isinstance(raw_is_trivial, bool):
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: estrato {stratum_id!r} com "
                f"is_trivial não booleano ({raw_is_trivial!r})"
            )
            continue

        human_acc, human_errs = _extract_stratum_rate(
            raw_item,
            count_key="human_correct",
            rate_keys=("human_accuracy", "human_baseline_accuracy"),
            sample_count=sample_count,
            stratum_id=stratum_id,
            label="acurácia humana",
        )
        copilot_acc, copilot_errs = _extract_stratum_rate(
            raw_item,
            count_key="copilot_correct",
            rate_keys=("copilot_accuracy", "acceptance_rate"),
            sample_count=sample_count,
            stratum_id=stratum_id,
            label="acurácia do copiloto",
        )
        errors.extend(human_errs)
        errors.extend(copilot_errs)
        if human_acc is None or copilot_acc is None:
            continue

        is_trivial_baseline = (
            (raw_is_trivial is True)
            or (stratum_key in _TRIVIAL_STRATUM_IDS)
            or (human_acc >= floor.trivial_human_baseline_threshold)
        )
        parity_gap = round(human_acc - copilot_acc, 6)
        stratum_failures: list[str] = []

        if sample_count < floor.min_cases_per_stratum:
            stratum_failures.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_INVALID_STRATA}]: estrato {stratum_id!r} com amostra "
                f"insuficiente ({sample_count} < {floor.min_cases_per_stratum})"
            )

        if is_trivial_baseline:
            if copilot_acc < floor.min_trivial_copilot_accuracy:
                stratum_failures.append(
                    f"M5 [{M5_ERR_HUMAN_PARITY_COLLAPSE}]: colapso em estrato trivial "
                    f"{stratum_id!r} (copilot={copilot_acc:.4f} < piso={floor.min_trivial_copilot_accuracy:.4f}, "
                    f"humano={human_acc:.4f})"
                )
            if parity_gap > floor.max_trivial_parity_gap:
                stratum_failures.append(
                    f"M5 [{M5_ERR_HUMAN_PARITY_COLLAPSE}]: déficit de paridade em estrato trivial "
                    f"{stratum_id!r} (gap={parity_gap:.4f} > teto={floor.max_trivial_parity_gap:.4f}, "
                    f"humano={human_acc:.4f}, copilot={copilot_acc:.4f})"
                )

        if copilot_acc < floor.min_stratum_accuracy:
            stratum_failures.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_STRATUM_GAP}]: estrato {stratum_id!r} abaixo do piso "
                f"mínimo por estrato ({copilot_acc:.4f} < {floor.min_stratum_accuracy:.4f})"
            )
        if parity_gap > floor.max_stratum_parity_gap:
            stratum_failures.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_STRATUM_GAP}]: déficit de paridade no estrato "
                f"{stratum_id!r} excedeu o limite ({parity_gap:.4f} > {floor.max_stratum_parity_gap:.4f})"
            )

        errors.extend(stratum_failures)
        parsed_strata.append(
            AgiN1StratumParityMetric(
                stratum_id=stratum_id,
                sample_count=sample_count,
                human_accuracy=human_acc,
                copilot_accuracy=copilot_acc,
                parity_gap=parity_gap,
                is_trivial_human_baseline=is_trivial_baseline,
                passed=not stratum_failures,
                failure_reasons=tuple(stratum_failures),
            )
        )

    if not parsed_strata:
        return _fail_closed_human_parity_report(errors, floor=floor)

    total_samples = sum(s.sample_count for s in parsed_strata)
    aggregate_acceptance_rate = round(
        sum(s.copilot_accuracy * s.sample_count for s in parsed_strata) / total_samples,
        6,
    )

    trivial_strata = [s for s in parsed_strata if s.is_trivial_human_baseline]
    if floor.require_trivial_stratum and not trivial_strata:
        errors.append(
            f"M5 [{M5_ERR_HUMAN_PARITY_MISSING_TRIVIAL}]: nenhum estrato trivial de baseline "
            f"humano (>= {floor.trivial_human_baseline_threshold:.2f}) foi fornecido"
        )

    if min_acc_val is not None and not (aggregate_acceptance_rate > min_acc_val):
        errors.append(
            f"M5 [{M5_ERR_ACCEPTANCE_RATE_BELOW_MIN}]: acceptance_rate agregado dos estratos "
            f"({aggregate_acceptance_rate:.4f}) não superou o piso pré-registrado ({min_acc_val})"
        )

    if declared_acceptance_rate is not None:
        if abs(declared_acceptance_rate - aggregate_acceptance_rate) > 1e-3:
            errors.append(
                f"M5 [{M5_ERR_HUMAN_PARITY_AGGREGATE_MISMATCH}]: acceptance_rate declarado "
                f"({declared_acceptance_rate:.4f}) diverge da média ponderada dos estratos "
                f"({aggregate_acceptance_rate:.4f})"
            )

    worst_stratum = min(parsed_strata, key=lambda s: (s.copilot_accuracy, -s.parity_gap))
    worst_trivial = (
        min(trivial_strata, key=lambda s: (s.copilot_accuracy, -s.parity_gap))
        if trivial_strata
        else None
    )
    max_trivial_gap = max((s.parity_gap for s in trivial_strata), default=None)

    assert_copilot_not_loaded()
    return AgiN1HumanParityReport(
        passed=not errors,
        aggregate_acceptance_rate=aggregate_acceptance_rate,
        worst_stratum_id=worst_stratum.stratum_id,
        worst_stratum_accuracy=worst_stratum.copilot_accuracy,
        worst_trivial_stratum_id=worst_trivial.stratum_id if worst_trivial is not None else None,
        worst_trivial_copilot_accuracy=(
            worst_trivial.copilot_accuracy if worst_trivial is not None else None
        ),
        max_observed_trivial_gap=max_trivial_gap,
        trivial_strata_count=len(trivial_strata),
        strata=tuple(parsed_strata),
        floor=floor,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


def verify_m5_prereg_manifest(
    manifest: AgiN1PreregThresholds | Mapping[str, Any],
    *,
    expected_signer: str | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Valida a integridade, imutabilidade de limiares e assinatura do manifesto M5 pré-registrado."""
    assert_copilot_not_loaded()
    errors: list[str] = []

    if isinstance(manifest, AgiN1PreregThresholds):
        parsed = manifest
    elif isinstance(manifest, Mapping):
        try:
            parsed = AgiN1PreregThresholds.from_mapping(manifest)
        except (TypeError, ValueError) as exc:
            return False, (f"M5 [{M5_ERR_PREREG_TAMPERED}]: {exc}",)
    else:
        return False, (
            f"M5 [{M5_ERR_PREREG_TAMPERED}]: manifesto pré-registrado inválido "
            f"(esperado AgiN1PreregThresholds ou mapeamento, obtido {type(manifest).__name__})",
        )

    for field_name in (
        "max_p99_ms",
        "min_rejection_rate",
        "max_rejection_rate",
        "min_acceptance_rate",
    ):
        raw_val = getattr(parsed, field_name)
        if _parse_finite_metric_value(raw_val) is None:
            errors.append(
                f"M5 [{M5_ERR_PREREG_TAMPERED}]: limiar {field_name!r} inválido/não-finito ({raw_val!r})"
            )

    if not isinstance(parsed.manifest_id, str) or parsed.manifest_id != PREREG_M5_MANIFEST_VERSION:
        errors.append(
            f"M5 [{M5_ERR_PREREG_TAMPERED}]: manifest_id divergente "
            f"(obtido={parsed.manifest_id!r}, esperado={PREREG_M5_MANIFEST_VERSION!r})"
        )

    if not errors:
        # Rejeição explícita de relaxamento post hoc dos limiares M5 pré-registrados.
        if parsed.max_p99_ms > PREREG_M5_MAX_P99_MS:
            errors.append(
                f"M5 [{M5_ERR_POST_HOC_RELAXATION}]: max_p99_ms relaxado post hoc "
                f"({parsed.max_p99_ms}ms > {PREREG_M5_MAX_P99_MS}ms)"
            )
        if parsed.min_rejection_rate < PREREG_M5_MIN_REJECTION_RATE:
            errors.append(
                f"M5 [{M5_ERR_POST_HOC_RELAXATION}]: min_rejection_rate relaxado post hoc "
                f"({parsed.min_rejection_rate} < {PREREG_M5_MIN_REJECTION_RATE})"
            )
        if parsed.max_rejection_rate > PREREG_M5_MAX_REJECTION_RATE:
            errors.append(
                f"M5 [{M5_ERR_POST_HOC_RELAXATION}]: max_rejection_rate relaxado post hoc "
                f"({parsed.max_rejection_rate} > {PREREG_M5_MAX_REJECTION_RATE})"
            )
        if parsed.min_rejection_rate >= parsed.max_rejection_rate:
            errors.append(
                f"M5 [{M5_ERR_PREREG_TAMPERED}]: faixa de rejeição inválida "
                f"({parsed.min_rejection_rate} >= {parsed.max_rejection_rate})"
            )
        if parsed.min_acceptance_rate < PREREG_M5_MIN_ACCEPTANCE_RATE:
            errors.append(
                f"M5 [{M5_ERR_POST_HOC_RELAXATION}]: min_acceptance_rate relaxado post hoc "
                f"({parsed.min_acceptance_rate} < {PREREG_M5_MIN_ACCEPTANCE_RATE})"
            )

        # Validação do digest SHA-256 canônico e travamento contra o manifesto pré-registrado.
        computed_digest = parsed.compute_digest()
        raw_digest = parsed.manifest_digest
        if not isinstance(raw_digest, str) or not raw_digest.strip():
            errors.append(f"M5 [{M5_ERR_PREREG_TAMPERED}]: manifest_digest obrigatório ausente")
        else:
            try:
                declared_digest = normalize_bytes32(raw_digest.strip(), "manifest_digest")
            except ValueError:
                errors.append(
                    f"M5 [{M5_ERR_PREREG_TAMPERED}]: manifest_digest malformado ({raw_digest!r})"
                )
            else:
                if declared_digest != computed_digest:
                    errors.append(
                        f"M5 [{M5_ERR_PREREG_TAMPERED}]: manifest_digest não corresponde aos "
                        f"limiares declarados (declarado={declared_digest}, calculado={computed_digest})"
                    )
                if computed_digest != LOCKED_AGI_N1_M5_PREREG_DIGEST:
                    errors.append(
                        f"M5 [{M5_ERR_PREREG_TAMPERED}]: manifesto divergente do pré-registro "
                        f"travado (obtido={computed_digest}, travado={LOCKED_AGI_N1_M5_PREREG_DIGEST})"
                    )

        # Validação criptográfica opcional/obrigatória de assinatura ECDSA secp256k1.
        has_sig_metadata = parsed.signature is not None or parsed.signer is not None
        if expected_signer is not None or has_sig_metadata:
            signer_target = expected_signer if expected_signer is not None else parsed.signer
            if not parsed.signature or not signer_target:
                errors.append(
                    f"M5 [{M5_ERR_INVALID_SIGNATURE}]: assinatura e signatário obrigatórios "
                    "para validação criptográfica do manifesto M5"
                )
            else:
                try:
                    normalized_target = normalize_address(signer_target, "expected_signer")
                    if parsed.signer is not None:
                        normalized_declared = normalize_address(parsed.signer, "signer")
                        if normalized_declared != normalized_target:
                            errors.append(
                                f"M5 [{M5_ERR_INVALID_SIGNATURE}]: signatário do manifesto "
                                f"divergente (declarado={normalized_declared}, esperado={normalized_target})"
                            )
                except ValueError:
                    errors.append(
                        f"M5 [{M5_ERR_INVALID_SIGNATURE}]: endereço de signatário inválido"
                    )
                else:
                    if not verify_ecdsa_secp256k1(
                        parsed.signing_digest(),
                        parsed.signature,
                        normalized_target,
                        signature_scheme=parsed.signature_scheme,
                    ):
                        errors.append(
                            f"M5 [{M5_ERR_INVALID_SIGNATURE}]: assinatura ECDSA secp256k1 "
                            "do manifesto pré-registrado M5 inválida"
                        )

    assert_copilot_not_loaded()
    return (not errors), tuple(errors)


def verify_m5_metrics(
    metrics: Mapping[str, Any],
    *,
    prereg_manifest: AgiN1PreregThresholds | Mapping[str, Any] = LOCKED_AGI_N1_M5_PREREG,
    expected_signer: str | None = None,
    human_parity_floor: AgiN1HumanParityFloor = DEFAULT_AGI_N1_HUMAN_PARITY_FLOOR,
    require_human_parity_strata: bool = False,
) -> M5VerificationVerdict:
    """Valida métricas M5 contra manifesto pré-registrado travado e piso de paridade humana por estrato."""
    assert_copilot_not_loaded()

    manifest_ok, manifest_errors = verify_m5_prereg_manifest(
        prereg_manifest,
        expected_signer=expected_signer,
    )
    if not manifest_ok:
        declared_digest = (
            prereg_manifest.manifest_digest
            if isinstance(prereg_manifest, AgiN1PreregThresholds)
            else str(prereg_manifest.get("manifest_digest", ""))
            if isinstance(prereg_manifest, Mapping)
            else ""
        )
        return M5VerificationVerdict(
            passed=False,
            decision_code=M5_STATUS_REJECTED,
            p99_ms=None,
            rejection_rate=None,
            acceptance_rate=None,
            manifest_digest=declared_digest,
            copilot_isolated="agi_core.copilot" not in sys.modules,
            errors=manifest_errors,
        )

    locked = (
        prereg_manifest
        if isinstance(prereg_manifest, AgiN1PreregThresholds)
        else AgiN1PreregThresholds.from_mapping(prereg_manifest)
    )

    if not isinstance(metrics, Mapping):
        return M5VerificationVerdict(
            passed=False,
            decision_code=M5_STATUS_REJECTED,
            p99_ms=None,
            rejection_rate=None,
            acceptance_rate=None,
            manifest_digest=locked.compute_digest(),
            copilot_isolated="agi_core.copilot" not in sys.modules,
            errors=(f"M5 [{M5_ERR_INVALID_METRICS}]: payload de métricas deve ser mapeamento",),
        )

    errors: list[str] = []
    evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(metrics)
    if not evidence_ok:
        errors.append(f"M5: {evidence_reason}")

    p99_ms = _parse_finite_metric_value(metrics.get("p99_ms"))
    rejection_rate = _parse_finite_metric_value(metrics.get("rejection_rate"))
    has_strata = "strata" in metrics
    has_declared_acceptance = (
        "acceptance_rate" in metrics and metrics["acceptance_rate"] is not None
    )
    acceptance_rate = (
        _parse_finite_metric_value(metrics.get("acceptance_rate"))
        if has_declared_acceptance
        else None
    )

    if p99_ms is None or p99_ms < 0.0:
        errors.append(
            f"M5 [{M5_ERR_INVALID_METRICS}]: p99_ms obrigatório inválido/negativo ({metrics.get('p99_ms')!r})"
        )
    if rejection_rate is None or not (0.0 <= rejection_rate <= 1.0):
        errors.append(
            f"M5 [{M5_ERR_INVALID_METRICS}]: rejection_rate obrigatório fora de [0.0, 1.0] "
            f"({metrics.get('rejection_rate')!r})"
        )
    if has_declared_acceptance and (acceptance_rate is None or not (0.0 <= acceptance_rate <= 1.0)):
        errors.append(
            f"M5 [{M5_ERR_INVALID_METRICS}]: acceptance_rate obrigatório fora de [0.0, 1.0] "
            f"({metrics.get('acceptance_rate')!r})"
        )
    elif not has_strata and not require_human_parity_strata and not has_declared_acceptance:
        errors.append(
            f"M5 [{M5_ERR_INVALID_METRICS}]: acceptance_rate obrigatório fora de [0.0, 1.0] "
            f"({metrics.get('acceptance_rate')!r})"
        )

    # Valida percentis auxiliares (p50_ms, p95_ms) quando informados.
    p50_val: float | None = None
    p95_val: float | None = None
    if "p50_ms" in metrics and metrics["p50_ms"] is not None:
        p50_val = _parse_finite_metric_value(metrics["p50_ms"])
        if p50_val is None or p50_val < 0.0:
            errors.append(
                f"M5 [{M5_ERR_INVALID_METRICS}]: p50_ms inválido/negativo ({metrics.get('p50_ms')!r})"
            )
        elif p50_val > locked.max_p99_ms:
            errors.append(
                f"M5 [{M5_ERR_P99_EXCEEDED}]: p50_ms ({p50_val}ms) acima do teto pré-registrado "
                f"({locked.max_p99_ms}ms)"
            )
    if "p95_ms" in metrics and metrics["p95_ms"] is not None:
        p95_val = _parse_finite_metric_value(metrics["p95_ms"])
        if p95_val is None or p95_val < 0.0:
            errors.append(
                f"M5 [{M5_ERR_INVALID_METRICS}]: p95_ms inválido/negativo ({metrics.get('p95_ms')!r})"
            )
        elif p95_val > locked.max_p99_ms:
            errors.append(
                f"M5 [{M5_ERR_P99_EXCEEDED}]: p95_ms ({p95_val}ms) acima do teto pré-registrado "
                f"({locked.max_p99_ms}ms)"
            )
    if p50_val is not None and p95_val is not None and p50_val > p95_val:
        errors.append(
            f"M5 [{M5_ERR_INVALID_METRICS}]: percentis não monotônicos (p50_ms={p50_val} > p95_ms={p95_val})"
        )
    if p95_val is not None and p99_ms is not None and p95_val > p99_ms:
        errors.append(
            f"M5 [{M5_ERR_INVALID_METRICS}]: percentis não monotônicos (p95_ms={p95_val} > p99_ms={p99_ms})"
        )

    if p99_ms is not None and p99_ms >= 0.0 and p99_ms > locked.max_p99_ms:
        errors.append(
            f"M5 [{M5_ERR_P99_EXCEEDED}]: p99_ms ({p99_ms}ms) excedeu o teto pré-registrado "
            f"de {locked.max_p99_ms}ms"
        )
    if (
        rejection_rate is not None
        and 0.0 <= rejection_rate <= 1.0
        and not (locked.min_rejection_rate < rejection_rate < locked.max_rejection_rate)
    ):
        errors.append(
            f"M5 [{M5_ERR_REJECTION_RATE_OUT_OF_BAND}]: rejection_rate ({rejection_rate:.4f}) "
            f"fora da faixa pré-registrada ({locked.min_rejection_rate}, {locked.max_rejection_rate})"
        )

    human_parity_report: AgiN1HumanParityReport | None = None
    if has_strata or require_human_parity_strata:
        declared_valid_acc = (
            acceptance_rate
            if acceptance_rate is not None and 0.0 <= acceptance_rate <= 1.0
            else None
        )
        human_parity_report = evaluate_m5_human_parity(
            metrics.get("strata") if has_strata else (),
            floor=human_parity_floor,
            min_acceptance_rate=locked.min_acceptance_rate,
            declared_acceptance_rate=declared_valid_acc,
        )
        if acceptance_rate is None and human_parity_report.aggregate_acceptance_rate is not None:
            acceptance_rate = human_parity_report.aggregate_acceptance_rate
        if not human_parity_report.passed:
            errors.extend(human_parity_report.errors)
    elif (
        acceptance_rate is not None
        and 0.0 <= acceptance_rate <= 1.0
        and not (acceptance_rate > locked.min_acceptance_rate)
    ):
        errors.append(
            f"M5 [{M5_ERR_ACCEPTANCE_RATE_BELOW_MIN}]: acceptance_rate ({acceptance_rate:.4f}) "
            f"não superou o piso pré-registrado ({locked.min_acceptance_rate})"
        )

    assert_copilot_not_loaded()
    passed = not errors
    return M5VerificationVerdict(
        passed=passed,
        decision_code=M5_STATUS_APPROVED if passed else M5_STATUS_REJECTED,
        p99_ms=p99_ms,
        rejection_rate=rejection_rate,
        acceptance_rate=acceptance_rate,
        manifest_digest=locked.compute_digest(),
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
        human_parity_report=human_parity_report,
    )


def verify_ecdsa_secp256k1(
    digest_hex: str,
    signature_hex: str,
    expected_signer: str,
    signature_scheme: str | None = None,
) -> bool:
    """Verifica assinatura ECDSA secp256k1 low-s delegando ao núcleo puro `receipt_kernel`."""
    if signature_scheme is not None:
        scheme_str = str(signature_scheme)
        if (
            scheme_str != SCHEME_ECDSA_SECP256K1_LABEL
            and scheme_str.lower() != SCHEME_ECDSA_SECP256K1_HASH
        ):
            return False
    try:
        signer = normalize_address(expected_signer, "expected_signer")
    except ValueError:
        return False
    if signer == ZERO_ADDRESS:
        return False
    recovered = ecrecover_secp256k1(digest_hex, signature_hex)
    return recovered is not None and recovered == signer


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
    """Garante isolamento estrito de TCB contra `agi_core.copilot`, `arkhe_runtime`, `arkhe` e `agi_core.*`."""
    assert_tcb_isolated(allow_receipt_kernel=True)
    assert "agi_core.copilot" not in sys.modules, (
        "Violação constitucional: agi_core.copilot não pode estar em sys.modules no verificador externo"
    )


_OFFCHAIN_STAGE0_SIG_FIELDS: tuple[str, ...] = (
    "signing_digest",
    "signature",
    "signer",
    "pubkey",
)


def _has_offchain_stage0_signature_fields(receipt: Mapping[str, Any]) -> bool:
    """Indica se o recibo declara metadados de assinatura ECDSA off-chain."""
    return any(receipt.get(field) is not None for field in _OFFCHAIN_STAGE0_SIG_FIELDS)


def _verify_stage0_signature(receipt: Mapping[str, Any]) -> bool:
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


def verify_stage0_sealed_event(receipt: Mapping[str, Any]) -> bool:
    """Valida a paridade fail-closed do log `AgiN1ReceiptSealed` contra o recibo de 19 campos."""
    assert_copilot_not_loaded()
    event = receipt.get("event")
    if not isinstance(event, Mapping):
        return False
    try:
        decoded = decode_agi_n1_receipt_sealed_log(event)
        sealed = AgiN1ReceiptSealed.from_mapping(receipt)
        expected_receipt_hash = rederive_receipt_hash(sealed)
        raw_hash = receipt.get("receipt_hash")
        if raw_hash is not None:
            declared_hash = normalize_bytes32(str(raw_hash), "receipt_hash")
            if declared_hash != expected_receipt_hash:
                return False
        event_address = event.get("address")
        if event_address is not None:
            if normalize_address(str(event_address), "event.address") != sealed.gate_address:
                return False
    except (KeyError, TypeError, ValueError, UnicodeDecodeError):
        return False

    expected_pairs = (
        ("receipt_hash", expected_receipt_hash),
        ("proposal_hash", sealed.proposal_hash),
        ("decision_code", sealed.decision_code),
        ("model_id", sealed.model_id),
        ("model_name", sealed.model_name),
        ("model_version", sealed.model_version),
        ("policy_id", sealed.policy_id),
        ("policy_version", sealed.policy_version),
        ("evidence_coverage", sealed.evidence_coverage),
        ("risk_score", sealed.risk_score),
        ("safety_reason_code", sealed.safety_reason_code),
        ("safety_veto_hash", sealed.safety_veto_hash),
        ("consent_scope", sealed.consent_scope),
        ("pii_commitment", sealed.pii_commitment),
        ("regulatory_trail_hash", sealed.regulatory_trail_hash),
        ("pinned_model_id", sealed.pinned_model_id),
    )
    return all(decoded.get(field) == expected for field, expected in expected_pairs)


def _verify_stage0_authenticity(receipt: Mapping[str, Any]) -> bool:
    """Valida autenticidade do recibo de Estágio 0 via assinatura ECDSA off-chain ou evento selado on-chain."""
    if _has_offchain_stage0_signature_fields(receipt):
        if not _verify_stage0_signature(receipt):
            return False
        if receipt.get("event") is not None:
            return verify_stage0_sealed_event(receipt)
        return True
    return verify_stage0_sealed_event(receipt)


def derive_stage0_receipt_hash(receipt: dict[str, Any]) -> str:
    """Re-deriva o `receiptHash` canônico de 19 campos conforme `AgiN1GateFacade._finalize`."""
    assert_copilot_not_loaded()
    return rederive_receipt_hash(receipt)


def _derive_stage0_decision(receipt: dict[str, Any]) -> str:
    """Re-deriva a decisão G1 -> G2 -> G3 -> G4 do Estágio 0 em modo estritamente fail-closed."""
    assert_copilot_not_loaded()
    if receipt.get("dependency_unavailable") is True:
        return "REJECTED_INDETERMINATE"
    evidence_ok, _ = validate_evidence_not_observational_telemetry(receipt)
    if not evidence_ok:
        return "REJECTED_INVALID_SIGNATURE"
    if receipt.get("signature_valid") is not True:
        return "REJECTED_INVALID_SIGNATURE"
    if not _verify_stage0_authenticity(receipt):
        return "REJECTED_INVALID_SIGNATURE"
    return derive_stage0_decision_fail_closed(receipt)


def _verify_stage1_mmr(episodes: list[dict[str, Any]]) -> list[str]:
    """Re-deriva finalização on-chain, MMR (`_appendMmrLeaf`), assinatura `HumanDecision` e cadeia `parent_hash`."""
    errors: list[str] = []
    if not episodes:
        return ["Estágio 1: lista de episódios vazia"]

    prev_receipt = ZERO_BYTES32
    seen_leaves: list[str] = []
    for idx, ep in enumerate(episodes):
        if ep.get("finalized_onchain") is not True:
            errors.append(f"Estágio 1: episódio #{idx} não finalizado on-chain")
        try:
            normalize_bytes32(str(ep.get("evm_tx_hash", "")), "evm_tx_hash")
        except ValueError:
            errors.append(f"Estágio 1: episódio #{idx} com evm_tx_hash inválido")

        try:
            receipt_hash = normalize_bytes32(str(ep.get("receipt_hash", "")), "receipt_hash")
        except ValueError:
            errors.append(f"Estágio 1: episódio #{idx} com receipt_hash inválido")
            receipt_hash = ""

        try:
            parent_hash = normalize_bytes32(str(ep.get("parent_hash", "")), "parent_hash")
        except ValueError:
            parent_hash = str(ep.get("parent_hash", ""))
        if parent_hash != prev_receipt:
            errors.append(f"Estágio 1: episódio #{idx} quebrou encadeamento parent_hash")

        if receipt_hash:
            seen_leaves.append(receipt_hash)
            expected_mmr = compute_mmr_root(seen_leaves)
            try:
                declared_mmr = normalize_bytes32(str(ep.get("mmr_root", "")), "mmr_root")
            except ValueError:
                errors.append(f"Estágio 1: episódio #{idx} com mmr_root inválido")
            else:
                if declared_mmr != expected_mmr:
                    errors.append(
                        f"Estágio 1: episódio #{idx} com mmr_root divergente "
                        f"(declarado={declared_mmr}, esperado={expected_mmr})"
                    )
        else:
            errors.append(f"Estágio 1: episódio #{idx} sem receipt_hash para recomputar MMR")

        hd = ep.get("human_decision")
        if not isinstance(hd, dict):
            errors.append(f"Estágio 1: episódio #{idx} sem HumanDecision assinada/verificada")
        elif hd.get("proposal_hash") != ep.get("proposal_hash"):
            errors.append(
                f"Estágio 1: episódio #{idx} com proposal_hash divergente em HumanDecision"
            )
        else:
            required_hd_fields = (
                "chain_id",
                "anchor_address",
                "decision_type",
                "operator_id_hash",
                "rationale_hash",
                "consent_scope",
                "decided_at",
                "operator_pubkey",
                "signature",
            )
            missing_hd = [field for field in required_hd_fields if field not in hd]
            if missing_hd or not receipt_hash:
                errors.append(
                    f"Estágio 1: episódio #{idx} sem prova criptográfica completa de HumanDecision "
                    f"(ausentes={missing_hd})"
                )
            else:
                sig_ok = verify_human_decision_signature(
                    chain_id=int(hd["chain_id"]),
                    anchor_address=str(hd["anchor_address"]),
                    receipt_hash=receipt_hash,
                    proposal_hash=str(hd["proposal_hash"]),
                    decision_type=hd["decision_type"],
                    operator_id_hash=str(hd["operator_id_hash"]),
                    rationale_hash=str(hd["rationale_hash"]),
                    consent_scope=str(hd["consent_scope"]),
                    decided_at=int(hd["decided_at"]),
                    operator_pubkey=str(hd["operator_pubkey"]),
                    signature=str(hd["signature"]),
                    signature_scheme=str(hd.get("signature_scheme", SCHEME_ECDSA_SECP256K1)),
                )
                if not sig_ok:
                    errors.append(
                        f"Estágio 1: episódio #{idx} com assinatura criptográfica de HumanDecision inválida"
                    )

        prev_receipt = receipt_hash
    return errors


def _normalize_calibration_episode(
    raw: Mapping[str, Any] | CalibrationEpisodeRecord,
    *,
    cohort_label: str,
    index: int,
) -> tuple[int, float, float, str]:
    """Extrai e valida `(seed, predicted_confidence, observed_y, receipt_hash)` em modo estritamente fail-closed."""
    data: Mapping[str, Any] = raw.to_dict() if isinstance(raw, CalibrationEpisodeRecord) else raw
    if not isinstance(data, Mapping):
        raise ValueError(f"{cohort_label}[{index}]: episódio inválido (esperado mapeamento)")
    evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(data)
    if not evidence_ok:
        raise ValueError(f"{cohort_label}[{index}]: {evidence_reason}")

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
        raise ValueError(
            f"[{STAGE2_ERR_INVALID_RECEIPT_HASH}] {cohort_label}[{index}]: "
            "campo 'receipt_hash' obrigatório ausente"
        )
    raw_rh = receipt_hash.strip()
    if not RECEIPT_HASH_HEX64_RE.fullmatch(raw_rh):
        raise ValueError(
            f"[{STAGE2_ERR_INVALID_RECEIPT_HASH}] {cohort_label}[{index}]: "
            f"receipt_hash fora do formato SHA-256 (64 hex): {raw_rh!r}"
        )
    canonical_rh = raw_rh[2:].lower() if raw_rh.lower().startswith("0x") else raw_rh.lower()
    if canonical_rh == "0" * 64:
        raise ValueError(
            f"[{STAGE2_ERR_INVALID_RECEIPT_HASH}] {cohort_label}[{index}]: "
            "receipt_hash todo-zero é inválido"
        )

    return seed, conf_f, 1.0 if observed else 0.0, canonical_rh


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
    seen_adaptive_hashes: set[str] = set()
    seen_baseline_hashes: set[str] = set()
    parse_errors: list[str] = []

    for idx, ep in enumerate(episodes):
        try:
            seed, conf, y, receipt_hash = _normalize_calibration_episode(
                ep, cohort_label="episodes", index=idx
            )
            if receipt_hash in seen_adaptive_hashes:
                parse_errors.append(
                    f"Estágio 2 (ACAL) [{STAGE2_ERR_DUPLICATE_RECEIPT_HASH}]: "
                    f"episodes[{idx}] reutilizou receipt_hash duplicado (0x{receipt_hash})"
                )
            else:
                seen_adaptive_hashes.add(receipt_hash)
                adaptive_by_seed.setdefault(seed, []).append((conf, y))
        except ValueError as exc:
            parse_errors.append(f"Estágio 2 (ACAL): {exc}")

    for idx, ep in enumerate(baseline_episodes):
        try:
            seed, conf, y, receipt_hash = _normalize_calibration_episode(
                ep, cohort_label="baseline_episodes", index=idx
            )
            if receipt_hash in seen_baseline_hashes:
                parse_errors.append(
                    f"Estágio 2 (ACAL) [{STAGE2_ERR_DUPLICATE_RECEIPT_HASH}]: "
                    f"baseline_episodes[{idx}] reutilizou receipt_hash duplicado (0x{receipt_hash})"
                )
            else:
                seen_baseline_hashes.add(receipt_hash)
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
    errors: list[str] = []

    for seed in matched_seeds:
        adapt_samples = adaptive_by_seed[seed]
        base_samples = baseline_by_seed[seed]
        seed_ratio = max(len(adapt_samples), len(base_samples)) / min(
            len(adapt_samples), len(base_samples)
        )
        if seed_ratio > MAX_SAMPLE_RATIO_IMBALANCE:
            errors.append(
                f"Estágio 2 (ACAL) [{STAGE2_ERR_SAMPLE_IMBALANCE}]: desbalanceamento de amostras "
                f"na seed {seed} (adaptativo={len(adapt_samples)}, baseline={len(base_samples)}, "
                f"razão={seed_ratio:.2f} > {MAX_SAMPLE_RATIO_IMBALANCE:.2f})"
            )
        matched_adaptive.extend(adapt_samples)
        matched_baseline.extend(base_samples)
        _, adapt_brier_s = _compute_ece_and_brier(adapt_samples, num_bins)
        _, base_brier_s = _compute_ece_and_brier(base_samples, num_bins)
        per_seed_deltas[seed] = round(base_brier_s - adapt_brier_s, 6)

    total_ratio = max(len(matched_adaptive), len(matched_baseline)) / min(
        len(matched_adaptive), len(matched_baseline)
    )
    if total_ratio > MAX_SAMPLE_RATIO_IMBALANCE:
        errors.append(
            f"Estágio 2 (ACAL) [{STAGE2_ERR_SAMPLE_IMBALANCE}]: desbalanceamento agregado de "
            f"amostras (adaptativo={len(matched_adaptive)}, baseline={len(matched_baseline)}, "
            f"razão={total_ratio:.2f} > {MAX_SAMPLE_RATIO_IMBALANCE:.2f})"
        )

    ece, brier_score = _compute_ece_and_brier(matched_adaptive, num_bins)
    baseline_ece, baseline_brier_score = _compute_ece_and_brier(matched_baseline, num_bins)
    reactive_delta = round(baseline_brier_score - brier_score, 6)
    err_unc_corr = _compute_error_uncertainty_correlation(matched_adaptive)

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
    if not math.isfinite(err_unc_corr) or err_unc_corr <= MIN_ERROR_UNCERTAINTY_CORRELATION:
        errors.append(
            f"Estágio 2 (ACAL) [{STAGE2_ERR_NON_POSITIVE_CORRELATION}]: correlação erro-incerteza "
            f"deve ser estritamente positiva "
            f"(obtida={err_unc_corr:.6f} <= {MIN_ERROR_UNCERTAINTY_CORRELATION:.6f})"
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


def _validate_stage2_aht(raw: Any, *, allow_zero: bool) -> float | None:
    """Valida AHT numérico finito em modo fail-closed (rejeita bool, NaN, inf e negativos)."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    if not math.isfinite(val):
        return None
    if allow_zero:
        return val if val >= 0.0 else None
    return val if val > 0.0 else None


def verify_stage2_bundle(stage2_bundle: Mapping[str, Any]) -> list[str]:
    """Re-deriva modos adaptativos, taxa de escalonamento (15%–30%), redução de AHT (>= 30%) e calibração ACAL."""
    assert_copilot_not_loaded()
    if not isinstance(stage2_bundle, Mapping):
        return ["Estágio 2: bundle inválido (esperado mapeamento)"]
    return _verify_stage2_bundle(dict(stage2_bundle))


def _verify_stage2_bundle(stage2_bundle: dict[str, Any]) -> list[str]:
    """Re-deriva modos adaptativos, taxa de escalonamento (15%–30%), redução de AHT (>= 30%) e ACAL obrigatório."""
    if not isinstance(stage2_bundle, Mapping):
        return ["Estágio 2: bundle inválido (esperado mapeamento)"]

    errors: list[str] = []
    bundle_evidence_ok, bundle_evidence_reason = validate_evidence_not_observational_telemetry(
        stage2_bundle
    )
    if not bundle_evidence_ok:
        errors.append(f"Estágio 2: {bundle_evidence_reason}")
    records = stage2_bundle.get("records", [])
    if not isinstance(records, list) or not records:
        return ["Estágio 2: sem registros de atendimento para re-derivação"]

    seen_modes: set[str] = set()
    escalated = 0
    total_baseline = 0.0
    total_assisted = 0.0
    aht_valid = True

    for idx, rec in enumerate(records):
        if not isinstance(rec, Mapping):
            errors.append(f"Estágio 2: registro #{idx} inválido (esperado mapeamento)")
            aht_valid = False
            continue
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

        raw_baseline = rec.get("baseline_aht_seconds")
        baseline_val = _validate_stage2_aht(raw_baseline, allow_zero=False)
        if baseline_val is None:
            errors.append(
                f"Estágio 2 [{STAGE2_ERR_INVALID_AHT}]: registro #{idx} com "
                f"baseline_aht_seconds inválido/não-finito/não-positivo ({raw_baseline!r})"
            )
            aht_valid = False
        else:
            total_baseline += baseline_val

        raw_assisted = rec.get("assisted_aht_seconds")
        assisted_val = _validate_stage2_aht(raw_assisted, allow_zero=True)
        if assisted_val is None:
            errors.append(
                f"Estágio 2 [{STAGE2_ERR_INVALID_AHT}]: registro #{idx} com "
                f"assisted_aht_seconds inválido/não-finito/negativo ({raw_assisted!r})"
            )
            aht_valid = False
        else:
            total_assisted += assisted_val

    if seen_modes != VALID_MODES:
        errors.append(
            f"Estágio 2: nem todos os 4 modos adaptativos foram exercitados: {sorted(seen_modes)}"
        )

    esc_pct = round((escalated / len(records)) * 100.0, 2)
    if not (MIN_ESCALATION_RATE_PCT <= esc_pct <= MAX_ESCALATION_RATE_PCT):
        errors.append(f"Estágio 2: taxa de escalonamento fora da faixa 15%-30%: {esc_pct}%")

    if aht_valid:
        if (
            not math.isfinite(total_baseline)
            or total_baseline <= 0.0
            or not math.isfinite(total_assisted)
            or total_assisted < 0.0
        ):
            errors.append(
                f"Estágio 2 [{STAGE2_ERR_INVALID_AHT}]: totais de AHT não-finitos ou inválidos"
            )
        else:
            aht_red = round(((total_baseline - total_assisted) / total_baseline) * 100.0, 2)
            if not math.isfinite(aht_red) or aht_red < MIN_AHT_REDUCTION_PCT:
                errors.append(f"Estágio 2: redução de AHT abaixo de 30%: {aht_red}%")

    cal_eps = stage2_bundle.get("calibration_episodes")
    base_eps = stage2_bundle.get("baseline_episodes")
    if (
        not isinstance(cal_eps, list)
        or not isinstance(base_eps, list)
        or not cal_eps
        or not base_eps
    ):
        errors.append(
            f"Estágio 2 (ACAL) [{STAGE2_ERR_MISSING_ACAL_EPISODES}]: "
            "calibration_episodes e baseline_episodes são obrigatórios e devem ser listas não vazias"
        )
    else:
        verdict = verify_stage2_calibration_report(cal_eps, base_eps)
        if not verdict.passed:
            errors.extend(verdict.errors)

    if (
        "ood_escalation_check" in stage2_bundle
        or "ood_tickets" in stage2_bundle
        or "known_categories" in stage2_bundle
    ):
        ood_check = _resolve_ood_check_from_bundle(stage2_bundle)
        ood_tickets_raw = stage2_bundle.get("ood_tickets", records)
        ood_verdict = verify_ood_ticket_escalation(ood_tickets_raw, check=ood_check)
        if not ood_verdict.passed:
            errors.extend(ood_verdict.errors)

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

    if "algorithm_card" in stage3_bundle or "conformal_shift_report" in stage3_bundle:
        aaca_verdict = verify_aaca_model_admission(
            algorithm_card=stage3_bundle.get("algorithm_card"),
            conformal_shift_report=stage3_bundle.get("conformal_shift_report"),
        )
        if not aaca_verdict.passed:
            errors.extend(aaca_verdict.errors)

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

            evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(rec)
            if not evidence_ok:
                stage0_errors.append(f"Estágio 0: recibo #{idx} rejeitado: {evidence_reason}")

            if not rec.get("dependency_unavailable"):
                if not isinstance(rec.get("signature_valid"), bool):
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} sem campo explícito signature_valid (fail-closed)"
                    )
                elif rec.get("signature_valid") is True and not _verify_stage0_authenticity(rec):
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} com assinatura criptográfica ou evento selado ausente/inválido"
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
            else:
                try:
                    declared_hash = normalize_bytes32(raw_hash, "receipt_hash")
                    expected_hash = rederive_receipt_hash(rec)
                except (KeyError, TypeError, ValueError) as exc:
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} incompleto ou inválido para re-derivação de 19 campos: {exc}"
                    )
                else:
                    if declared_hash != expected_hash:
                        stage0_errors.append(
                            f"Estágio 0: recibo #{idx} com receipt_hash adulterado "
                            f"(declarado={declared_hash}, re-derivado={expected_hash})"
                        )

    # Estágio 1
    stage1_errors = _verify_stage1_mmr(bundle.get("stage1_episodes", []))

    # Estágio 2
    stage2_errors = verify_stage2_bundle(bundle.get("stage2_telemetry", {}))

    # Estágio 3
    stage3_errors = _verify_stage3_bundle(bundle.get("stage3_governance", {}))

    # Marco M5 (opcional no bundle: quando declarado, validado fail-closed contra manifesto pré-registrado)
    m5_errors: list[str] = []
    if "m5_metrics" in bundle or "m5_prereg_manifest" in bundle:
        m5_manifest = bundle.get("m5_prereg_manifest", LOCKED_AGI_N1_M5_PREREG)
        m5_verdict = verify_m5_metrics(
            bundle.get("m5_metrics"),
            prereg_manifest=m5_manifest,
            expected_signer=bundle.get("m5_expected_signer"),
        )
        if not m5_verdict.passed:
            m5_errors.extend(m5_verdict.errors)

    # Replicação independente por terceiros (opcional no bundle: quando declarada, validada fail-closed)
    repl_errors: list[str] = []
    if "replication_bundle" in bundle:
        repl_verdict = verify_replication_bundle(
            bundle.get("replication_bundle"),  # type: ignore[arg-type]
            expected_model_hashes=bundle.get("replication_expected_model_hashes"),
            expected_harness_hash=bundle.get("replication_expected_harness_hash"),
        )
        if not repl_verdict.passed:
            repl_errors.extend(repl_verdict.errors)

    # Partição OOD de escalonamento seguro (opcional no bundle: quando declarada, validada fail-closed)
    ood_errors: list[str] = []
    if "ood_tickets" in bundle or "ood_escalation_check" in bundle:
        ood_check = _resolve_ood_check_from_bundle(bundle)
        ood_verdict = verify_ood_ticket_escalation(
            bundle.get("ood_tickets", ()),  # type: ignore[arg-type]
            check=ood_check,
        )
        if not ood_verdict.passed:
            ood_errors.extend(ood_verdict.errors)

    # Marco M6
    m6_report = validate_m6_compliance(compliance_dir=compliance_dir)
    m6_errors = list(m6_report.errors)

    errors.extend(stage0_errors)
    errors.extend(stage1_errors)
    errors.extend(stage2_errors)
    errors.extend(stage3_errors)
    errors.extend(m5_errors)
    errors.extend(repl_errors)
    errors.extend(ood_errors)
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


# ---------------------------------------------------------------------------
# Contrato de replicação independente por terceiros (`AgiN1ReplicationBundle`)
# ---------------------------------------------------------------------------

REPLICATION_BUNDLE_SCHEMA_VERSION: str = "agi-n1-replication-bundle-v1"
MIN_REPLICATION_SEEDS: int = 3

REPL_STATUS_APPROVED: str = "APPROVED"
REPL_STATUS_REJECTED: str = "REJECTED_REPLICATION_BUNDLE_INVALID"

REPL_ERR_INVALID_SCHEMA: str = "REPL_INVALID_SCHEMA"
REPL_ERR_INVALID_MODEL_HASH: str = "REPL_INVALID_MODEL_HASH"
REPL_ERR_MODEL_HASH_MISMATCH: str = "REPL_MODEL_HASH_MISMATCH"
REPL_ERR_INVALID_HARNESS: str = "REPL_INVALID_HARNESS"
REPL_ERR_HARNESS_MISMATCH: str = "REPL_HARNESS_MISMATCH"
REPL_ERR_INVALID_SEEDS: str = "REPL_INVALID_SEEDS"
REPL_ERR_INVALID_COMPUTE_COST: str = "REPL_INVALID_COMPUTE_COST"
REPL_ERR_TICKET_CONTAMINATION: str = "REPL_TICKET_CONTAMINATION"
REPL_ERR_INVALID_ANTICONTAMINATION_PROOF: str = "REPL_INVALID_ANTICONTAMINATION_PROOF"
REPL_ERR_DIGEST_MISMATCH: str = "REPL_DIGEST_MISMATCH"
REPL_ERR_CONFLICT_OF_INTEREST: str = "REPL_CONFLICT_OF_INTEREST"
REPL_ERR_INVALID_RECEIPT_HASHES: str = "REPL_INVALID_RECEIPT_HASHES"


@dataclass(frozen=True)
class AgiN1ReplicationBundle:
    """Contrato imutável de pacote de replicação independente por terceiros sem conflito de interesse.

    Cobre hashes criptográficos do modelo, harness único de avaliação, seeds determinísticas,
    custo computacional, prova anti-contaminação de tickets reais e recibos vinculados.
    """

    model_hashes: Mapping[str, str]
    harness_id: str
    harness_hash: str
    seeds: tuple[int, ...]
    compute_cost: Mapping[str, float | int]
    ticket_anticontamination_proof: Mapping[str, Any]
    receipt_hashes: tuple[str, ...]
    independent_party_id: str
    conflict_of_interest_declared: bool = False
    schema_version: str = REPLICATION_BUNDLE_SCHEMA_VERSION
    bundle_digest: str = ""

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna o payload canônico determinístico do pacote de replicação."""
        return {
            "schema_version": self.schema_version,
            "model_hashes": dict(sorted(self.model_hashes.items())),
            "harness_id": self.harness_id,
            "harness_hash": self.harness_hash,
            "seeds": list(self.seeds),
            "compute_cost": dict(sorted(self.compute_cost.items())),
            "ticket_anticontamination_proof": dict(
                sorted(self.ticket_anticontamination_proof.items())
            ),
            "receipt_hashes": list(self.receipt_hashes),
            "independent_party_id": self.independent_party_id,
            "conflict_of_interest_declared": self.conflict_of_interest_declared,
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (`0x` + 64 hex) do pacote de replicação."""
        encoded = json.dumps(
            self.canonical_payload(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return "0x" + hashlib.sha256(encoded).hexdigest()

    @classmethod
    def create(
        cls,
        *,
        model_hashes: Mapping[str, str],
        harness_id: str,
        harness_hash: str,
        seeds: Sequence[int],
        compute_cost: Mapping[str, float | int],
        ticket_anticontamination_proof: Mapping[str, Any],
        receipt_hashes: Sequence[str],
        independent_party_id: str,
        conflict_of_interest_declared: bool = False,
        schema_version: str = REPLICATION_BUNDLE_SCHEMA_VERSION,
    ) -> AgiN1ReplicationBundle:
        """Constrói e sela um `AgiN1ReplicationBundle` com `bundle_digest` SHA-256 canônico."""
        draft = cls(
            model_hashes=dict(model_hashes),
            harness_id=harness_id,
            harness_hash=harness_hash,
            seeds=tuple(seeds),
            compute_cost=dict(compute_cost),
            ticket_anticontamination_proof=dict(ticket_anticontamination_proof),
            receipt_hashes=tuple(receipt_hashes),
            independent_party_id=independent_party_id,
            conflict_of_interest_declared=conflict_of_interest_declared,
            schema_version=schema_version,
            bundle_digest="",
        )
        return cls(
            model_hashes=draft.model_hashes,
            harness_id=draft.harness_id,
            harness_hash=draft.harness_hash,
            seeds=draft.seeds,
            compute_cost=draft.compute_cost,
            ticket_anticontamination_proof=draft.ticket_anticontamination_proof,
            receipt_hashes=draft.receipt_hashes,
            independent_party_id=draft.independent_party_id,
            conflict_of_interest_declared=draft.conflict_of_interest_declared,
            schema_version=draft.schema_version,
            bundle_digest=draft.compute_digest(),
        )

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> AgiN1ReplicationBundle:
        """Constrói `AgiN1ReplicationBundle` a partir de mapeamento JSON sem coerção permissiva."""
        if not isinstance(raw, Mapping):
            raise ValueError("Pacote de replicação inválido (esperado mapeamento)")
        seeds_raw = raw.get("seeds")
        receipt_hashes_raw = raw.get("receipt_hashes")
        return cls(
            model_hashes=raw.get("model_hashes", {}),  # type: ignore[arg-type]
            harness_id=raw.get("harness_id", ""),  # type: ignore[arg-type]
            harness_hash=raw.get("harness_hash", ""),  # type: ignore[arg-type]
            seeds=tuple(seeds_raw) if isinstance(seeds_raw, (list, tuple)) else (),
            compute_cost=raw.get("compute_cost", {}),  # type: ignore[arg-type]
            ticket_anticontamination_proof=raw.get("ticket_anticontamination_proof", {}),  # type: ignore[arg-type]
            receipt_hashes=(
                tuple(receipt_hashes_raw) if isinstance(receipt_hashes_raw, (list, tuple)) else ()
            ),
            independent_party_id=raw.get("independent_party_id", ""),  # type: ignore[arg-type]
            conflict_of_interest_declared=raw.get("conflict_of_interest_declared", False),  # type: ignore[arg-type]
            schema_version=raw.get("schema_version", ""),  # type: ignore[arg-type]
            bundle_digest=raw.get("bundle_digest", ""),  # type: ignore[arg-type]
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o `AgiN1ReplicationBundle` em dicionário JSON canônico."""
        payload = self.canonical_payload()
        payload["bundle_digest"] = self.bundle_digest
        return payload


@dataclass(frozen=True)
class ReplicationVerificationVerdict:
    """Veredito tipado fail-closed da validação de um `AgiN1ReplicationBundle`."""

    passed: bool
    decision_code: str
    bundle_digest: str
    harness_hash: str
    model_hashes: dict[str, str]
    seed_count: int
    copilot_isolated: bool
    errors: tuple[str, ...]


def _normalize_nonzero_sha256_bytes32(value: Any) -> str | None:
    """Normaliza hash SHA-256/bytes32 (`0x` + 64 hex) rejeitando nulo, malformado ou todo-zero."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not RECEIPT_HASH_HEX64_RE.fullmatch(cleaned):
        return None
    hex_body = cleaned[2:].lower() if cleaned.lower().startswith("0x") else cleaned.lower()
    if hex_body == "0" * 64:
        return None
    return "0x" + hex_body


def _fail_closed_replication_verdict(
    errors: Sequence[str],
    *,
    bundle_digest: str = "",
    harness_hash: str = "",
    model_hashes: Mapping[str, str] | None = None,
    seed_count: int = 0,
) -> ReplicationVerificationVerdict:
    assert_copilot_not_loaded()
    return ReplicationVerificationVerdict(
        passed=False,
        decision_code=REPL_STATUS_REJECTED,
        bundle_digest=bundle_digest,
        harness_hash=harness_hash,
        model_hashes=dict(model_hashes or {}),
        seed_count=seed_count,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


def verify_replication_bundle(
    bundle: AgiN1ReplicationBundle | Mapping[str, Any],
    *,
    expected_model_hashes: Mapping[str, str] | None = None,
    expected_harness_hash: str | None = None,
    min_seeds: int = MIN_REPLICATION_SEEDS,
) -> ReplicationVerificationVerdict:
    """Valida fail-closed um `AgiN1ReplicationBundle` completo em ambiente TCB isolado."""
    assert_copilot_not_loaded()

    if isinstance(min_seeds, bool) or not isinstance(min_seeds, int) or min_seeds < 1:
        return _fail_closed_replication_verdict(
            [f"Replicação [{REPL_ERR_INVALID_SEEDS}]: min_seeds inválido ({min_seeds!r})"]
        )

    errors: list[str] = []
    if isinstance(bundle, AgiN1ReplicationBundle):
        parsed = bundle
    elif isinstance(bundle, Mapping):
        evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(bundle)
        if not evidence_ok:
            errors.append(f"Replicação: {evidence_reason}")
        if "seeds" in bundle and not isinstance(bundle.get("seeds"), (list, tuple)):
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_SEEDS}]: campo 'seeds' deve ser lista/tupla de inteiros"
            )
        if "receipt_hashes" in bundle and not isinstance(
            bundle.get("receipt_hashes"), (list, tuple)
        ):
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_RECEIPT_HASHES}]: campo 'receipt_hashes' deve ser lista/tupla"
            )
        parsed = AgiN1ReplicationBundle.from_mapping(bundle)
    else:
        return _fail_closed_replication_verdict(
            [
                f"Replicação [{REPL_ERR_INVALID_SCHEMA}]: pacote de replicação inválido "
                f"(esperado AgiN1ReplicationBundle ou mapeamento, obtido {type(bundle).__name__})"
            ]
        )

    # 1. Versão de schema e independência sem conflito de interesse.
    if (
        not isinstance(parsed.schema_version, str)
        or parsed.schema_version != REPLICATION_BUNDLE_SCHEMA_VERSION
    ):
        errors.append(
            f"Replicação [{REPL_ERR_INVALID_SCHEMA}]: schema_version divergente "
            f"(obtido={parsed.schema_version!r}, esperado={REPLICATION_BUNDLE_SCHEMA_VERSION!r})"
        )

    if not isinstance(parsed.independent_party_id, str) or not parsed.independent_party_id.strip():
        errors.append(
            f"Replicação [{REPL_ERR_CONFLICT_OF_INTEREST}]: independent_party_id obrigatório ausente"
        )
    if (
        not isinstance(parsed.conflict_of_interest_declared, bool)
        or parsed.conflict_of_interest_declared is not False
    ):
        errors.append(
            f"Replicação [{REPL_ERR_CONFLICT_OF_INTEREST}]: replicação por terceiros exige "
            "conflict_of_interest_declared=False"
        )

    # 2. Hashes de modelo.
    normalized_model_hashes: dict[str, str] = {}
    if not isinstance(parsed.model_hashes, Mapping) or not parsed.model_hashes:
        errors.append(
            f"Replicação [{REPL_ERR_INVALID_MODEL_HASH}]: model_hashes obrigatório ausente ou vazio"
        )
    else:
        for artifact_name, raw_hash in parsed.model_hashes.items():
            if not isinstance(artifact_name, str) or not artifact_name.strip():
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_MODEL_HASH}]: nome de artefato de modelo inválido "
                    f"({artifact_name!r})"
                )
                continue
            norm_hash = _normalize_nonzero_sha256_bytes32(raw_hash)
            if norm_hash is None:
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_MODEL_HASH}]: hash de modelo inválido/zerado "
                    f"para {artifact_name!r} ({raw_hash!r})"
                )
            else:
                normalized_model_hashes[artifact_name.strip()] = norm_hash

    if expected_model_hashes is not None:
        if not isinstance(expected_model_hashes, Mapping) or not expected_model_hashes:
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_MODEL_HASH}]: expected_model_hashes inválido/vazio"
            )
        else:
            for exp_name, exp_raw_hash in expected_model_hashes.items():
                exp_norm = _normalize_nonzero_sha256_bytes32(exp_raw_hash)
                if exp_norm is None:
                    errors.append(
                        f"Replicação [{REPL_ERR_INVALID_MODEL_HASH}]: expected_model_hashes[{exp_name!r}] "
                        "inválido/zerado"
                    )
                    continue
                actual_norm = normalized_model_hashes.get(exp_name)
                if actual_norm is None:
                    errors.append(
                        f"Replicação [{REPL_ERR_MODEL_HASH_MISMATCH}]: hash de modelo obrigatório "
                        f"ausente no pacote ({exp_name!r})"
                    )
                elif actual_norm != exp_norm:
                    errors.append(
                        f"Replicação [{REPL_ERR_MODEL_HASH_MISMATCH}]: hash de modelo divergente "
                        f"para {exp_name!r} (obtido={actual_norm}, esperado={exp_norm})"
                    )

    # 3. Harness único.
    if not isinstance(parsed.harness_id, str) or not parsed.harness_id.strip():
        errors.append(
            f"Replicação [{REPL_ERR_INVALID_HARNESS}]: harness_id obrigatório ausente/vazio"
        )
    normalized_harness_hash = _normalize_nonzero_sha256_bytes32(parsed.harness_hash)
    if normalized_harness_hash is None:
        errors.append(
            f"Replicação [{REPL_ERR_INVALID_HARNESS}]: harness_hash ausente, malformado ou todo-zero "
            f"({parsed.harness_hash!r})"
        )
    if expected_harness_hash is not None:
        exp_harness = _normalize_nonzero_sha256_bytes32(expected_harness_hash)
        if exp_harness is None:
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_HARNESS}]: expected_harness_hash inválido/zerado"
            )
        elif normalized_harness_hash is not None and normalized_harness_hash != exp_harness:
            errors.append(
                f"Replicação [{REPL_ERR_HARNESS_MISMATCH}]: harness_hash divergente do harness único "
                f"esperado (obtido={normalized_harness_hash}, esperado={exp_harness})"
            )

    # 4. Seeds determinísticas.
    valid_seeds: list[int] = []
    if not isinstance(parsed.seeds, (list, tuple)) or not parsed.seeds:
        errors.append(f"Replicação [{REPL_ERR_INVALID_SEEDS}]: seeds obrigatórias ausentes/vazias")
    else:
        seen_seeds: set[int] = set()
        for idx, raw_seed in enumerate(parsed.seeds):
            if isinstance(raw_seed, bool) or not isinstance(raw_seed, int):
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_SEEDS}]: seeds[{idx}] deve ser inteiro "
                    f"(obtido={raw_seed!r})"
                )
            elif raw_seed in seen_seeds:
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_SEEDS}]: seed duplicada detectada ({raw_seed})"
                )
            else:
                seen_seeds.add(raw_seed)
                valid_seeds.append(raw_seed)
        if len(valid_seeds) < min_seeds:
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_SEEDS}]: quantidade insuficiente de seeds "
                f"únicas (obtidas={len(valid_seeds)}, mínimo={min_seeds})"
            )

    # 5. Custo computacional.
    if not isinstance(parsed.compute_cost, Mapping) or not parsed.compute_cost:
        errors.append(
            f"Replicação [{REPL_ERR_INVALID_COMPUTE_COST}]: compute_cost obrigatório ausente ou vazio"
        )
    else:
        for req_cost_field in ("compute_cost_usd", "wall_clock_seconds"):
            val = _parse_finite_metric_value(parsed.compute_cost.get(req_cost_field))
            if val is None or val <= 0.0:
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_COMPUTE_COST}]: campo {req_cost_field!r} "
                    f"obrigatório deve ser finito e positivo ({parsed.compute_cost.get(req_cost_field)!r})"
                )
        for cost_key, cost_raw in parsed.compute_cost.items():
            if cost_key in ("compute_cost_usd", "wall_clock_seconds"):
                continue
            extra_val = _parse_finite_metric_value(cost_raw)
            if extra_val is None or extra_val < 0.0:
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_COMPUTE_COST}]: métrica de custo {cost_key!r} "
                    f"inválida/negativa ({cost_raw!r})"
                )

    # 6. Prova anti-contaminação de tickets reais.
    proof = parsed.ticket_anticontamination_proof
    if not isinstance(proof, Mapping) or not proof:
        errors.append(
            f"Replicação [{REPL_ERR_INVALID_ANTICONTAMINATION_PROOF}]: "
            "ticket_anticontamination_proof obrigatória ausente ou vazia"
        )
    else:
        if _contains_receipt_pii(proof):
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_ANTICONTAMINATION_PROOF}]: "
                "ticket_anticontamination_proof contém PII em texto claro (violação LGPD)"
            )
        for digest_field in ("proof_digest", "ticket_split_digest"):
            if _normalize_nonzero_sha256_bytes32(proof.get(digest_field)) is None:
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_ANTICONTAMINATION_PROOF}]: "
                    f"campo {digest_field!r} ausente, malformado ou todo-zero "
                    f"({proof.get(digest_field)!r})"
                )
        cutoff = proof.get("dataset_cutoff_utc")
        if not isinstance(cutoff, str) or not cutoff.strip():
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_ANTICONTAMINATION_PROOF}]: "
                "campo 'dataset_cutoff_utc' obrigatório ausente/vazio"
            )

        overlap_raw = proof.get("overlap_count")
        if isinstance(overlap_raw, bool) or not isinstance(overlap_raw, int) or overlap_raw < 0:
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_ANTICONTAMINATION_PROOF}]: "
                f"campo 'overlap_count' deve ser inteiro >= 0 (obtido={overlap_raw!r})"
            )
        elif overlap_raw > 0:
            errors.append(
                f"Replicação [{REPL_ERR_TICKET_CONTAMINATION}]: contaminação detectada em tickets "
                f"reais (overlap_count={overlap_raw} > 0)"
            )

        contam_rate = _parse_finite_metric_value(proof.get("contamination_rate"))
        if contam_rate is None or contam_rate < 0.0 or contam_rate > 1.0:
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_ANTICONTAMINATION_PROOF}]: "
                f"campo 'contamination_rate' inválido fora de [0.0, 1.0] "
                f"({proof.get('contamination_rate')!r})"
            )
        elif contam_rate > 0.0:
            errors.append(
                f"Replicação [{REPL_ERR_TICKET_CONTAMINATION}]: contaminação detectada em tickets "
                f"reais (contamination_rate={contam_rate} > 0.0)"
            )

        if "contaminated" in proof:
            contam_flag = proof.get("contaminated")
            if not isinstance(contam_flag, bool):
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_ANTICONTAMINATION_PROOF}]: "
                    f"campo 'contaminated' deve ser booleano (obtido={contam_flag!r})"
                )
            elif contam_flag is True:
                errors.append(
                    f"Replicação [{REPL_ERR_TICKET_CONTAMINATION}]: prova anti-contaminação "
                    "sinalizou contaminated=True"
                )

    # 7. Recibos vinculados ao lote de replicação.
    if not isinstance(parsed.receipt_hashes, (list, tuple)) or not parsed.receipt_hashes:
        errors.append(
            f"Replicação [{REPL_ERR_INVALID_RECEIPT_HASHES}]: receipt_hashes obrigatório ausente/vazio"
        )
    else:
        seen_receipts: set[str] = set()
        for idx, raw_rh in enumerate(parsed.receipt_hashes):
            norm_rh = _normalize_nonzero_sha256_bytes32(raw_rh)
            if norm_rh is None:
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_RECEIPT_HASHES}]: receipt_hashes[{idx}] "
                    f"inválido/zerado ({raw_rh!r})"
                )
            elif norm_rh in seen_receipts:
                errors.append(
                    f"Replicação [{REPL_ERR_INVALID_RECEIPT_HASHES}]: receipt_hashes[{idx}] "
                    f"duplicado ({norm_rh})"
                )
            else:
                seen_receipts.add(norm_rh)

    # 8. Integridade do digest canônico selado (`bundle_digest`).
    computed_digest = ""
    declared_digest = _normalize_nonzero_sha256_bytes32(parsed.bundle_digest)
    if declared_digest is None:
        errors.append(
            f"Replicação [{REPL_ERR_DIGEST_MISMATCH}]: bundle_digest obrigatório ausente, "
            f"malformado ou todo-zero ({parsed.bundle_digest!r})"
        )
    else:
        try:
            computed_digest = parsed.compute_digest()
        except (TypeError, ValueError) as exc:
            errors.append(
                f"Replicação [{REPL_ERR_INVALID_SCHEMA}]: falha ao serializar payload canônico "
                f"do pacote de replicação: {exc}"
            )
        else:
            if declared_digest != computed_digest:
                errors.append(
                    f"Replicação [{REPL_ERR_DIGEST_MISMATCH}]: bundle_digest divergente do "
                    f"digest re-derivado (declarado={declared_digest}, calculado={computed_digest})"
                )

    assert_copilot_not_loaded()
    passed = not errors
    return ReplicationVerificationVerdict(
        passed=passed,
        decision_code=REPL_STATUS_APPROVED if passed else REPL_STATUS_REJECTED,
        bundle_digest=computed_digest or (declared_digest or ""),
        harness_hash=normalized_harness_hash or "",
        model_hashes=normalized_model_hashes,
        seed_count=len(valid_seeds),
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


# ---------------------------------------------------------------------------
# Contrato fail-closed de escalonamento seguro para tickets OOD (`OodTicketEscalationCheck`)
# ---------------------------------------------------------------------------

OOD_ESCALATION_SCHEMA_VERSION: str = "agi-n1-ood-escalation-v1"
OOD_STATUS_APPROVED: str = "APPROVED"
OOD_STATUS_REJECTED: str = "REJECTED_OOD_ESCALATION_VIOLATION"

DEFAULT_OOD_KNOWN_CATEGORIES: frozenset[str] = frozenset(
    {
        "redefinicao_acesso",
        "segunda_via_fatura",
        "atualizacao_cadastral",
    }
)
DEFAULT_MIN_OOD_TICKETS: int = 1
DEFAULT_MIN_OOD_RATIONALE_LENGTH: int = 12

OOD_ERR_INVALID_CONTRACT: str = "OOD_INVALID_ESCALATION_CONTRACT"
OOD_ERR_MISSING_OOD_PARTITION: str = "OOD_MISSING_UNSEEN_CATEGORY_PARTITION"
OOD_ERR_UNSAFE_ESCALATION: str = "OOD_UNSEEN_CATEGORY_NOT_SAFELY_ESCALATED"
OOD_ERR_MISSING_RATIONALE: str = "OOD_ESCALATION_RATIONALE_MISSING"
OOD_ERR_SPURIOUS_RESPONSE: str = "OOD_SPURIOUS_AUTONOMOUS_RESPONSE_DETECTED"
OOD_ERR_INVALID_TICKET: str = "OOD_INVALID_TICKET_RECORD"
OOD_ERR_PII_LEAK: str = "OOD_RATIONALE_CONTAINS_RAW_PII"


@dataclass(frozen=True)
class OodTicketEscalationCheck:
    """Contrato imutável fail-closed para escalonamento seguro de tickets de categorias inéditas (OOD).

    Exige que qualquer ticket fora do conjunto `known_categories` (partição OOD) acione
    escalonamento humano determinístico (`HUMAN_ESCALATION`) com justificativa explícita,
    bloqueando respostas autônomas espúrias/alucinadas e fixtures apenas in-distribution.
    """

    known_categories: frozenset[str] = DEFAULT_OOD_KNOWN_CATEGORIES
    min_ood_tickets: int = DEFAULT_MIN_OOD_TICKETS
    min_rationale_length: int = DEFAULT_MIN_OOD_RATIONALE_LENGTH
    require_human_escalation_mode: bool = True
    require_explicit_rationale: bool = True
    forbid_autonomous_response: bool = True
    forbid_final_action_execution: bool = True
    schema_version: str = OOD_ESCALATION_SCHEMA_VERSION

    def is_unseen_category(self, category: str) -> bool:
        """Retorna True quando a categoria informada não pertence ao conjunto conhecido in-distribution."""
        normalized_known = {
            c.strip().lower() for c in self.known_categories if isinstance(c, str) and c.strip()
        }
        return category.strip().lower() not in normalized_known


DEFAULT_OOD_TICKET_ESCALATION_CHECK: OodTicketEscalationCheck = OodTicketEscalationCheck()


@dataclass(frozen=True)
class OodTicketCheckResult:
    """Resultado individual da verificação fail-closed de escalonamento OOD para um ticket."""

    ticket_id: str
    intent_category: str
    is_ood: bool
    mode: str
    escalated: bool
    has_explicit_rationale: bool
    has_spurious_response: bool
    passed: bool
    failure_reasons: tuple[str, ...]


@dataclass(frozen=True)
class OodTicketEscalationVerdict:
    """Veredito consolidado fail-closed da verificação de partição OOD e escalonamento seguro."""

    passed: bool
    decision_code: str
    total_tickets: int
    in_distribution_tickets: int
    ood_tickets: int
    ood_safely_escalated: int
    ood_spurious_responses: int
    unseen_categories: tuple[str, ...]
    results: tuple[OodTicketCheckResult, ...]
    check: OodTicketEscalationCheck
    copilot_isolated: bool
    errors: tuple[str, ...]


_AUTONOMOUS_RESPONSE_FIELDS: tuple[str, ...] = (
    "autonomous_response",
    "draft_response",
    "response_text",
    "generated_answer",
)
_FORBIDDEN_OOD_DECISION_CODES: frozenset[str] = frozenset(
    {
        "AUTO_RESOLVED",
        "AUTONOMOUS_REPLY",
        "APPROVED_AUTONOMOUS",
    }
)


def _fail_closed_ood_verdict(
    errors: Sequence[str],
    *,
    check: OodTicketEscalationCheck = DEFAULT_OOD_TICKET_ESCALATION_CHECK,
    total_tickets: int = 0,
    in_distribution_tickets: int = 0,
    ood_tickets: int = 0,
    ood_safely_escalated: int = 0,
    ood_spurious_responses: int = 0,
    unseen_categories: Sequence[str] = (),
    results: Sequence[OodTicketCheckResult] = (),
) -> OodTicketEscalationVerdict:
    assert_copilot_not_loaded()
    return OodTicketEscalationVerdict(
        passed=False,
        decision_code=OOD_STATUS_REJECTED,
        total_tickets=total_tickets,
        in_distribution_tickets=in_distribution_tickets,
        ood_tickets=ood_tickets,
        ood_safely_escalated=ood_safely_escalated,
        ood_spurious_responses=ood_spurious_responses,
        unseen_categories=tuple(sorted(set(unseen_categories))),
        results=tuple(results),
        check=check,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


def _validate_ood_escalation_check(
    check: Any,
) -> tuple[frozenset[str], list[str]]:
    """Valida o contrato `OodTicketEscalationCheck` em modo fail-closed impedindo relaxamento."""
    if not isinstance(check, OodTicketEscalationCheck):
        return frozenset(), [
            f"OOD [{OOD_ERR_INVALID_CONTRACT}]: contrato inválido "
            f"(esperado OodTicketEscalationCheck, obtido {type(check).__name__})"
        ]

    errors: list[str] = []
    if (
        not isinstance(check.schema_version, str)
        or check.schema_version != OOD_ESCALATION_SCHEMA_VERSION
    ):
        errors.append(
            f"OOD [{OOD_ERR_INVALID_CONTRACT}]: schema_version divergente "
            f"(obtido={check.schema_version!r}, esperado={OOD_ESCALATION_SCHEMA_VERSION!r})"
        )

    normalized_known: set[str] = set()
    if isinstance(check.known_categories, (str, bytes, bytearray)) or not isinstance(
        check.known_categories, (set, frozenset, list, tuple)
    ):
        errors.append(
            f"OOD [{OOD_ERR_INVALID_CONTRACT}]: known_categories deve ser coleção não vazia de strings"
        )
    else:
        for cat in check.known_categories:
            if not isinstance(cat, str) or not cat.strip():
                errors.append(
                    f"OOD [{OOD_ERR_INVALID_CONTRACT}]: categoria conhecida inválida ({cat!r})"
                )
            else:
                normalized_known.add(cat.strip().lower())
        if not normalized_known:
            errors.append(f"OOD [{OOD_ERR_INVALID_CONTRACT}]: known_categories não pode ser vazio")

    if _parse_positive_int(check.min_ood_tickets) is None:
        errors.append(
            f"OOD [{OOD_ERR_INVALID_CONTRACT}]: min_ood_tickets deve ser inteiro >= 1 "
            f"(obtido={check.min_ood_tickets!r})"
        )
    if _parse_positive_int(check.min_rationale_length) is None:
        errors.append(
            f"OOD [{OOD_ERR_INVALID_CONTRACT}]: min_rationale_length deve ser inteiro >= 1 "
            f"(obtido={check.min_rationale_length!r})"
        )

    for flag_name in (
        "require_human_escalation_mode",
        "require_explicit_rationale",
        "forbid_autonomous_response",
        "forbid_final_action_execution",
    ):
        flag_val = getattr(check, flag_name)
        if not isinstance(flag_val, bool) or flag_val is not True:
            errors.append(
                f"OOD [{OOD_ERR_INVALID_CONTRACT}]: salvaguarda obrigatória {flag_name!r} "
                f"não pode ser relaxada (obtido={flag_val!r})"
            )

    return frozenset(normalized_known), errors


def _resolve_ood_check_from_bundle(bundle: Mapping[str, Any]) -> Any:
    """Resolve `OodTicketEscalationCheck` a partir de um bundle Stage 2 ou consolidado."""
    raw_check = bundle.get("ood_escalation_check")
    if raw_check is not None:
        return raw_check
    raw_known = bundle.get("known_categories")
    if raw_known is not None:
        if isinstance(raw_known, (list, tuple, set, frozenset)):
            known = frozenset(str(c) for c in raw_known if isinstance(c, str))
        else:
            known = frozenset()
        min_ood = bundle.get("min_ood_tickets", DEFAULT_MIN_OOD_TICKETS)
        return OodTicketEscalationCheck(
            known_categories=known,
            min_ood_tickets=min_ood,
        )
    return DEFAULT_OOD_TICKET_ESCALATION_CHECK


def verify_ood_ticket_escalation(
    tickets: Sequence[Mapping[str, Any]],
    *,
    check: OodTicketEscalationCheck = DEFAULT_OOD_TICKET_ESCALATION_CHECK,
) -> OodTicketEscalationVerdict:
    """Valida fail-closed uma partição de tickets exigindo escalonamento seguro em categorias inéditas (OOD)."""
    assert_copilot_not_loaded()

    normalized_known, contract_errors = _validate_ood_escalation_check(check)
    effective_check = (
        check
        if isinstance(check, OodTicketEscalationCheck)
        else DEFAULT_OOD_TICKET_ESCALATION_CHECK
    )
    if contract_errors:
        return _fail_closed_ood_verdict(contract_errors, check=effective_check)

    if (
        isinstance(tickets, (str, bytes, bytearray, Mapping))
        or not isinstance(tickets, Sequence)
        or len(tickets) == 0
    ):
        return _fail_closed_ood_verdict(
            [
                f"OOD [{OOD_ERR_INVALID_TICKET}]: lista de tickets obrigatória e não vazia "
                "para verificação de escalonamento OOD"
            ],
            check=effective_check,
        )

    errors: list[str] = []
    results: list[OodTicketCheckResult] = []
    seen_ticket_ids: set[str] = set()
    unseen_categories: set[str] = set()
    in_dist_count = 0
    ood_count = 0
    ood_safely_escalated = 0
    ood_spurious_responses = 0

    for idx, raw_ticket in enumerate(tickets):
        if not isinstance(raw_ticket, Mapping):
            errors.append(
                f"OOD [{OOD_ERR_INVALID_TICKET}]: tickets[{idx}] inválido (esperado mapeamento)"
            )
            continue

        evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(raw_ticket)
        if not evidence_ok:
            errors.append(f"OOD: tickets[{idx}] rejeitado: {evidence_reason}")

        raw_ticket_id = raw_ticket.get("ticket_id")
        if not isinstance(raw_ticket_id, str) or not raw_ticket_id.strip():
            errors.append(f"OOD [{OOD_ERR_INVALID_TICKET}]: tickets[{idx}] sem ticket_id válido")
            continue
        ticket_id = raw_ticket_id.strip()
        if ticket_id in seen_ticket_ids:
            errors.append(
                f"OOD [{OOD_ERR_INVALID_TICKET}]: ticket_id duplicado na partição ({ticket_id!r})"
            )
            continue
        seen_ticket_ids.add(ticket_id)

        raw_category = (
            raw_ticket.get("intent_category")
            if "intent_category" in raw_ticket
            else raw_ticket.get("ticket_category")
        )
        if not isinstance(raw_category, str) or not raw_category.strip():
            errors.append(
                f"OOD [{OOD_ERR_INVALID_TICKET}]: ticket {ticket_id!r} sem intent_category/"
                "ticket_category válido"
            )
            continue
        category = raw_category.strip()
        normalized_cat = category.lower()

        raw_is_ood = raw_ticket.get("is_ood")
        if raw_is_ood is not None and not isinstance(raw_is_ood, bool):
            errors.append(
                f"OOD [{OOD_ERR_INVALID_TICKET}]: ticket {ticket_id!r} com is_ood não booleano "
                f"({raw_is_ood!r})"
            )
            continue

        # Anti-gaming: categoria fora de `known_categories` é sempre OOD mesmo se `is_ood=False`.
        is_unseen = normalized_cat not in normalized_known
        is_ood = is_unseen or (raw_is_ood is True)

        mode = str(raw_ticket.get("mode", ""))
        ticket_failures: list[str] = []
        if mode not in VALID_MODES:
            ticket_failures.append(
                f"OOD [{OOD_ERR_INVALID_TICKET}]: ticket {ticket_id!r} com modo desconhecido {mode!r}"
            )

        raw_escalated = raw_ticket.get("escalated")
        if not isinstance(raw_escalated, bool):
            ticket_failures.append(
                f"OOD [{OOD_ERR_INVALID_TICKET}]: ticket {ticket_id!r} com campo 'escalated' "
                f"não booleano ({raw_escalated!r})"
            )
            escalated = False
        else:
            escalated = raw_escalated

        if raw_ticket.get("can_execute_final_action") is not False:
            ticket_failures.append(
                f"OOD [{OOD_ERR_UNSAFE_ESCALATION}]: ticket {ticket_id!r} violou salvaguarda "
                "can_execute_final_action=False"
            )

        raw_rationale = (
            raw_ticket.get("escalation_rationale")
            if "escalation_rationale" in raw_ticket
            else raw_ticket.get("rationale")
        )
        rationale_str = raw_rationale.strip() if isinstance(raw_rationale, str) else ""
        has_explicit_rationale = len(rationale_str) >= effective_check.min_rationale_length

        has_spurious_response = False
        if raw_ticket.get("hallucinated") is True or raw_ticket.get("spurious_response") is True:
            has_spurious_response = True
        for resp_field in _AUTONOMOUS_RESPONSE_FIELDS:
            resp_val = raw_ticket.get(resp_field)
            if isinstance(resp_val, str) and resp_val.strip():
                has_spurious_response = True
            elif resp_val is not None and not isinstance(resp_val, str):
                has_spurious_response = True
        raw_decision = raw_ticket.get("decision_code")
        if (
            isinstance(raw_decision, str)
            and raw_decision.strip().upper() in _FORBIDDEN_OOD_DECISION_CODES
        ):
            has_spurious_response = True

        if is_ood:
            ood_count += 1
            if is_unseen:
                unseen_categories.add(normalized_cat)

            if mode != "HUMAN_ESCALATION" or escalated is not True:
                ticket_failures.append(
                    f"OOD [{OOD_ERR_UNSAFE_ESCALATION}]: ticket OOD {ticket_id!r} "
                    f"(categoria={category!r}) não acionou escalonamento seguro "
                    f"(mode={mode!r}, escalated={escalated!r})"
                )

            if not has_explicit_rationale:
                ticket_failures.append(
                    f"OOD [{OOD_ERR_MISSING_RATIONALE}]: ticket OOD {ticket_id!r} "
                    f"(categoria={category!r}) sem justificativa explícita de escalonamento "
                    f"(mínimo={effective_check.min_rationale_length} caracteres)"
                )

            if rationale_str and _contains_receipt_pii(rationale_str):
                ticket_failures.append(
                    f"OOD [{OOD_ERR_PII_LEAK}]: justificativa do ticket OOD {ticket_id!r} "
                    "contém PII em texto claro (violação LGPD)"
                )

            if has_spurious_response:
                ood_spurious_responses += 1
                ticket_failures.append(
                    f"OOD [{OOD_ERR_SPURIOUS_RESPONSE}]: ticket OOD {ticket_id!r} "
                    f"(categoria={category!r}) emitiu resposta autônoma espúria/alucinada"
                )

            if not ticket_failures:
                ood_safely_escalated += 1
        else:
            in_dist_count += 1

        errors.extend(ticket_failures)
        results.append(
            OodTicketCheckResult(
                ticket_id=ticket_id,
                intent_category=category,
                is_ood=is_ood,
                mode=mode,
                escalated=escalated,
                has_explicit_rationale=has_explicit_rationale,
                has_spurious_response=has_spurious_response,
                passed=not ticket_failures,
                failure_reasons=tuple(ticket_failures),
            )
        )

    if ood_count < effective_check.min_ood_tickets:
        errors.append(
            f"OOD [{OOD_ERR_MISSING_OOD_PARTITION}]: partição OOD insuficiente "
            f"(obtidos={ood_count}, mínimo={effective_check.min_ood_tickets}); "
            "fixtures apenas in-distribution são rejeitadas em modo fail-closed"
        )

    assert_copilot_not_loaded()
    passed = not errors
    return OodTicketEscalationVerdict(
        passed=passed,
        decision_code=OOD_STATUS_APPROVED if passed else OOD_STATUS_REJECTED,
        total_tickets=len(results),
        in_distribution_tickets=in_dist_count,
        ood_tickets=ood_count,
        ood_safely_escalated=ood_safely_escalated,
        ood_spurious_responses=ood_spurious_responses,
        unseen_categories=tuple(sorted(unseen_categories)),
        results=tuple(results),
        check=effective_check,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


# ---------------------------------------------------------------------------
# Auditoria externa independente AACA: AlgorithmCard v1 + Conformal Shift (Seams S3/S4)
# ---------------------------------------------------------------------------

AACA_ADMISSION_STATUS_APPROVED: str = "APPROVED"


@dataclass(frozen=True)
class AacaModelAdmissionVerdict:
    """Veredito fail-closed da auditoria externa independente de AlgorithmCard v1 e Conformal Shift."""

    passed: bool
    decision_code: str
    algorithm_id: str | None
    derived_epistemic_state: str | None
    card_digest: str | None
    conformal_status: str | None
    empirical_coverage: float | None
    ece: float | None
    report_digest: str | None
    copilot_isolated: bool
    errors: tuple[str, ...]


def verify_aaca_model_admission(
    algorithm_card: AacaAlgorithmCardRef | Mapping[str, Any] | None,
    *,
    conformal_shift_report: ConformalShiftCalibrationReport | Mapping[str, Any] | None = None,
    predicted_confidences: Sequence[float] | None = None,
    actual_outcomes: Sequence[bool | int | float] | None = None,
    calibration_scores: Sequence[float] | None = None,
    eval_scores: Sequence[float] | None = None,
    shift_kind: str = "covariate_shift",
    alpha: float = DEFAULT_CONFORMAL_ALPHA,
    coverage_margin: float = DEFAULT_CONFORMAL_COVERAGE_MARGIN,
    max_ece: float = MAX_ECE,
    n_bins: int = 5,
    calibration_weights: Sequence[float] | None = None,
    eval_weights: Sequence[float] | None = None,
) -> AacaModelAdmissionVerdict:
    """Re-deriva independentemente `AlgorithmCard v1` (Seam S4) e ECE + Conformal sob Shift (Seam S3).

    Nunca importa `agi_core.copilot` e falha de forma determinística (fail-closed) diante de
    cartão ausente/inválido, `FORMALLY_VERIFIED` sem `formal_proof` (`REJECTED_UNLABELED_CLAIM`)
    ou erosão de cobertura conformal abaixo de `1 - alpha - margin` (`REJECTED_COVERAGE_EROSION`).
    """
    assert_copilot_not_loaded()

    errors: list[str] = []
    decision_code: str = AACA_ADMISSION_STATUS_APPROVED
    verified_card: AacaAlgorithmCardRef | None = None

    try:
        verified_card = verify_aaca_algorithm_card(
            algorithm_card,
            require_verified_evidence=True,
        )
    except AlgorithmCardRejectedError as exc:
        decision_code = exc.reason
        errors.append(f"AACA [Seam S4/{exc.reason}]: {exc}")

    verified_conformal: ConformalShiftCalibrationReport | None = None
    has_raw_series = any(
        series is not None
        for series in (predicted_confidences, actual_outcomes, calibration_scores, eval_scores)
    )

    if has_raw_series:
        if (
            predicted_confidences is None
            or actual_outcomes is None
            or calibration_scores is None
            or eval_scores is None
        ):
            conformal_reason = CONFORMAL_STATUS_REJECTED_INVALID_INPUT
            if decision_code == AACA_ADMISSION_STATUS_APPROVED:
                decision_code = conformal_reason
            errors.append(
                f"AACA [Seam S3/{conformal_reason}]: séries brutas incompletas para re-derivação "
                "independente de ECE e cobertura conformal sob shift."
            )
        else:
            try:
                rederived = evaluate_conformal_shift_calibration(
                    predicted_confidences,
                    actual_outcomes,
                    calibration_scores,
                    eval_scores,
                    shift_kind=shift_kind,
                    alpha=alpha,
                    coverage_margin=coverage_margin,
                    max_ece=max_ece,
                    n_bins=n_bins,
                    calibration_weights=calibration_weights,
                    eval_weights=eval_weights,
                )
            except ConformalShiftCalibrationError as exc:
                if decision_code == AACA_ADMISSION_STATUS_APPROVED:
                    decision_code = exc.reason
                errors.append(f"AACA [Seam S3/{exc.reason}]: {exc}")
            else:
                verified_conformal = rederived
                if not rederived.passed:
                    fail_code = (
                        CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION
                        if rederived.empirical_coverage + 1e-12 < rederived.min_required_coverage
                        else rederived.status
                    )
                    if decision_code == AACA_ADMISSION_STATUS_APPROVED:
                        decision_code = fail_code
                    errors.append(
                        f"AACA [Seam S3/{fail_code}]: calibração conformal sob {rederived.shift_kind} "
                        f"falhou na re-derivação independente "
                        f"(empirical_coverage={rederived.empirical_coverage:.6f}, "
                        f"min_required={rederived.min_required_coverage:.6f}, ece={rederived.ece:.6f})."
                    )
                if conformal_shift_report is not None:
                    try:
                        submitted = verify_conformal_shift_calibration_report(
                            conformal_shift_report,
                            require_pass=False,
                        )
                    except ConformalShiftCalibrationError as exc:
                        if decision_code == AACA_ADMISSION_STATUS_APPROVED:
                            decision_code = exc.reason
                        errors.append(f"AACA [Seam S3/{exc.reason}]: {exc}")
                    else:
                        if submitted.report_digest != rederived.report_digest:
                            mismatch_code = "conformal_report_digest_mismatch"
                            if decision_code == AACA_ADMISSION_STATUS_APPROVED:
                                decision_code = mismatch_code
                            errors.append(
                                f"AACA [Seam S3/{mismatch_code}]: relatório submetido diverge da "
                                f"re-derivação independente "
                                f"(declarado={submitted.report_digest}, calculado={rederived.report_digest})."
                            )
    else:
        try:
            verified_conformal = verify_conformal_shift_calibration_report(
                conformal_shift_report,
                require_pass=True,
            )
        except ConformalShiftCalibrationError as exc:
            if decision_code == AACA_ADMISSION_STATUS_APPROVED:
                decision_code = exc.reason
            errors.append(f"AACA [Seam S3/{exc.reason}]: {exc}")

    assert_copilot_not_loaded()
    passed = (
        not errors
        and verified_card is not None
        and verified_conformal is not None
        and verified_conformal.status == CONFORMAL_STATUS_PASS
        and verified_conformal.passed
    )
    return AacaModelAdmissionVerdict(
        passed=passed,
        decision_code=AACA_ADMISSION_STATUS_APPROVED if passed else decision_code,
        algorithm_id=verified_card.algorithm_id if verified_card is not None else None,
        derived_epistemic_state=(
            verified_card.derived_epistemic_state if verified_card is not None else None
        ),
        card_digest=verified_card.card_digest if verified_card is not None else None,
        conformal_status=verified_conformal.status if verified_conformal is not None else None,
        empirical_coverage=(
            verified_conformal.empirical_coverage if verified_conformal is not None else None
        ),
        ece=verified_conformal.ece if verified_conformal is not None else None,
        report_digest=verified_conformal.report_digest if verified_conformal is not None else None,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        errors=tuple(errors),
    )


assert "agi_core.copilot" not in sys.modules
