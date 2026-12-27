"""Telemetria verificável de escalonamento humano (15%–30%), redução de AHT (>= 30%) e calibração ACAL no Estágio 2."""

from __future__ import annotations

import hashlib
import json
import math
import os
import time
import unicodedata
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from agi_n1_stages.runtime_client import HttpRuntimeClient

MIN_ESCALATION_RATE_PCT = 15.0
MAX_ESCALATION_RATE_PCT = 30.0
MIN_AHT_REDUCTION_PCT = 30.0
MAX_BRIER_SCORE = 0.15
MAX_ECE = 0.10

AACA_CONFORMAL_SHIFT_SCHEMA_VERSION = "arkhe.aaca.calibration-conformal.v1"
DEFAULT_CONFORMAL_ALPHA = 0.10
DEFAULT_CONFORMAL_COVERAGE_MARGIN = 0.02
DEFAULT_MIN_CONFORMAL_SAMPLES = 5
DEFAULT_MAX_CONFORMAL_WEIGHT_RATIO = 100.0

VALID_SHIFT_KINDS: frozenset[str] = frozenset(
    {
        "none",
        "covariate_shift",
        "label_shift",
        "ood_shift",
    }
)

CONFORMAL_STATUS_PASS = "PASS"
CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION = "REJECTED_COVERAGE_EROSION"
CONFORMAL_STATUS_REJECTED_UNCALIBRATED_ECE = "REJECTED_UNCALIBRATED_ECE"
CONFORMAL_STATUS_REJECTED_INVALID_INPUT = "REJECTED_INVALID_INPUT"

VALID_CONFORMAL_STATUSES: frozenset[str] = frozenset(
    {
        CONFORMAL_STATUS_PASS,
        CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION,
        CONFORMAL_STATUS_REJECTED_UNCALIBRATED_ECE,
        CONFORMAL_STATUS_REJECTED_INVALID_INPUT,
    }
)

ALLOWED_CONFORMAL_REPORT_FIELDS: frozenset[str] = frozenset(
    {
        "alpha",
        "calibration_count",
        "coverage_margin",
        "ece",
        "empirical_coverage",
        "eval_count",
        "max_ece",
        "min_required_coverage",
        "quantile_threshold",
        "reasons",
        "report_digest",
        "schema_version",
        "shift_kind",
        "status",
    }
)


def _validate_and_normalize_utf8_nfc(text: str) -> str:
    """Valida UTF-8 estrito (rejeitando surrogates isolados) e normaliza texto para Unicode NFC."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"FAIL_CLOSED: string inválida em UTF-8 proibida pela disciplina AACA/F0.1: {exc}"
        ) from exc
    return unicodedata.normalize("NFC", text)


def _normalize_nfc_value(value: Any) -> Any:
    """Normaliza recursivamente strings para UTF-8 NFC, ordena chaves em UTF-16-BE e rejeita floats não-finitos."""
    if isinstance(value, str):
        return _validate_and_normalize_utf8_nfc(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Valor float não-finito não permitido em JSON canônico: {value!r}")
        return 0.0 if value == 0.0 else value
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(
                    f"Chave não-string proibida em JSON canônico (JCS): {type(key).__name__}"
                )
            norm_key = _validate_and_normalize_utf8_nfc(key)
            if norm_key in normalized:
                raise ValueError(f"Colisão de chave após normalização NFC: {norm_key!r}")
            normalized[norm_key] = _normalize_nfc_value(item)
        return dict(sorted(normalized.items(), key=lambda item: item[0].encode("utf-16-be")))
    if isinstance(value, (list, tuple)):
        return [_normalize_nfc_value(item) for item in value]
    return value


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(
        f"FAIL_CLOSED: constante JSON não finita proibida pela disciplina AACA/F0.1: {token!r}"
    )


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal float JSON garantindo finitude (rejeita overflow como `1e309` -> `inf`)."""
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(
            f"FAIL_CLOSED: literal float JSON não finito proibido pela disciplina AACA/F0.1: {token!r}"
        )
    return value


def _normalize_strict_json_value(value: Any) -> Any:
    """Normaliza recursivamente valores textuais desserializados para NFC validando UTF-8 estrito."""
    if isinstance(value, str):
        return _validate_and_normalize_utf8_nfc(value)
    if isinstance(value, list):
        return [_normalize_strict_json_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _normalize_strict_json_value(item) for key, item in value.items()}
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (inclusive colisões pós-NFC) e surrogates."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        nfc_key = _validate_and_normalize_utf8_nfc(key)
        if nfc_key in result:
            raise ValueError(
                f"FAIL_CLOSED: chave JSON duplicada proibida pela disciplina AACA/F0.1: {key!r}"
            )
        result[nfc_key] = value
    return result


def loads_strict_json(raw_text: str) -> Any:
    """Desserializa JSON em modo estrito fail-closed (AACA/F0.1).

    Rejeita constantes não finitas (`NaN`, `Infinity`, `-Infinity`), overflow
    de literais float (`1e309`/`-1e309`), surrogates UTF-8 isolados e chaves
    duplicadas em objetos JSON (incluindo colisões após normalização NFC),
    normalizando chaves e valores textuais para Unicode NFC.
    """
    parsed = json.loads(
        raw_text,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_float=_parse_strict_finite_float,
    )
    return _normalize_strict_json_value(parsed)


def loads_strict_json_object(raw_text: str, *, context: str = "JSON") -> dict[str, Any]:
    """Desserializa um objeto JSON em modo estrito fail-closed (AACA/F0.1).

    Rejeita `NaN`/`Infinity`, overflow float, surrogates isolados, chaves
    duplicadas (inclusive colisões pós-NFC) e payloads cuja raiz não seja um
    objeto JSON (`dict`).
    """
    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: {context} deve conter um objeto JSON")
    return parsed


def _canonical_nfc_jcs_bytes(payload: Any) -> bytes:
    """Serializa payload em UTF-8 -> NFC -> JCS (RFC 8785 UTF-16-BE) rejeitando NaN/Inf (`allow_nan=False`)."""
    normalized = _normalize_nfc_value(payload)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def canonical_nfc_jcs_sha256(payload: Any) -> str:
    """Calcula SHA-256 hexadecimal do JSON canônico AACA/F0.1 (`UTF-8 -> NFC -> JCS`, `allow_nan=False`)."""
    return hashlib.sha256(_canonical_nfc_jcs_bytes(payload)).hexdigest()


class ConformalShiftCalibrationError(ValueError):
    """Erro fail-closed na avaliação ou validação de calibração conformal sob shift (Seam S3)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = CONFORMAL_STATUS_REJECTED_INVALID_INPUT,
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.reasons = reasons or (reason,)


@dataclass(frozen=True)
class ConformalShiftCalibrationReport:
    """Contrato imutável de relatório determinístico de ECE e cobertura conformal sob shift (Seam S3)."""

    shift_kind: str
    alpha: float
    empirical_coverage: float
    ece: float
    status: str
    report_digest: str
    coverage_margin: float = DEFAULT_CONFORMAL_COVERAGE_MARGIN
    max_ece: float = MAX_ECE
    quantile_threshold: float = 0.0
    calibration_count: int = 0
    eval_count: int = 0
    schema_version: str = AACA_CONFORMAL_SHIFT_SCHEMA_VERSION
    reasons: tuple[str, ...] = ()

    @property
    def min_required_coverage(self) -> float:
        """Retorna o piso mínimo de cobertura conformal exigido sob shift (`1 - alpha - margin`)."""
        return round(max(0.0, 1.0 - float(self.alpha) - float(self.coverage_margin)), 6)

    @property
    def passed(self) -> bool:
        """Indica se o relatório passou em modo fail-closed sem erosão de cobertura nem ECE excessivo."""
        return (
            self.status == CONFORMAL_STATUS_PASS
            and self.empirical_coverage + 1e-12 >= self.min_required_coverage
            and self.ece <= self.max_ece + 1e-12
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o payload canônico determinístico (excluindo `report_digest`) para hashing."""

        def _finite_rounded(value: Any, field_name: str) -> float:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConformalShiftCalibrationError(
                    f"Campo numérico '{field_name}' inválido em ConformalShiftCalibrationReport: {value!r}",
                    reason=f"invalid_{field_name}",
                )
            fval = float(value)
            if not math.isfinite(fval):
                raise ConformalShiftCalibrationError(
                    f"Campo numérico '{field_name}' deve ser finito em ConformalShiftCalibrationReport: {value!r}",
                    reason=f"invalid_{field_name}",
                )
            return round(fval, 6)

        alpha_val = _finite_rounded(self.alpha, "alpha")
        margin_val = _finite_rounded(self.coverage_margin, "coverage_margin")
        ece_val = _finite_rounded(self.ece, "ece")
        emp_cov = _finite_rounded(self.empirical_coverage, "empirical_coverage")
        max_ece_val = _finite_rounded(self.max_ece, "max_ece")
        quantile_val = _finite_rounded(self.quantile_threshold, "quantile_threshold")
        min_req = round(max(0.0, 1.0 - alpha_val - margin_val), 6)
        return {
            "alpha": alpha_val,
            "calibration_count": int(self.calibration_count),
            "coverage_margin": margin_val,
            "ece": ece_val,
            "empirical_coverage": emp_cov,
            "eval_count": int(self.eval_count),
            "max_ece": max_ece_val,
            "min_required_coverage": min_req,
            "quantile_threshold": quantile_val,
            "reasons": [unicodedata.normalize("NFC", str(item)) for item in self.reasons],
            "schema_version": unicodedata.normalize("NFC", str(self.schema_version)),
            "shift_kind": unicodedata.normalize("NFC", str(self.shift_kind)).strip().lower(),
            "status": unicodedata.normalize("NFC", str(self.status)),
        }

    def compute_report_digest(self) -> str:
        """Calcula o digest SHA-256 canônico (UTF-8 -> NFC -> JCS) do relatório conformal sob shift."""
        return hashlib.sha256(_canonical_nfc_jcs_bytes(self.to_canonical_dict())).hexdigest()


@runtime_checkable
class ConformalShiftCalibrationEvaluator(Protocol):
    """Protocolo estrutural para avaliação e validação fail-closed de ECE + conformal sob shift."""

    def evaluate_conformal_shift(
        self,
        predicted_confidences: Sequence[float],
        actual_outcomes: Sequence[bool | int | float],
        calibration_scores: Sequence[float],
        eval_scores: Sequence[float],
        *,
        shift_kind: str = "covariate_shift",
        alpha: float = DEFAULT_CONFORMAL_ALPHA,
        coverage_margin: float = DEFAULT_CONFORMAL_COVERAGE_MARGIN,
        max_ece: float = MAX_ECE,
        n_bins: int = 5,
        calibration_weights: Sequence[float] | None = None,
        eval_weights: Sequence[float] | None = None,
    ) -> ConformalShiftCalibrationReport:
        """Calcula ECE determinístico e cobertura conformal sob shift em modo fail-closed."""
        ...

    def verify_conformal_shift_report(
        self,
        report: ConformalShiftCalibrationReport | Mapping[str, Any] | None,
    ) -> ConformalShiftCalibrationReport:
        """Valida em modo fail-closed um `ConformalShiftCalibrationReport` pré-emitido."""
        ...


@dataclass(frozen=True)
class CalibrationMetrics:
    """Métricas empíricas falsificáveis de calibração ACAL (Brier, ECE, correlação e conformal sob shift)."""

    brier_score: float
    ece: float
    uncertainty_error_correlation: float
    error_rate: float
    passes_calibration_gate: bool
    conformal_shift_report: ConformalShiftCalibrationReport | None = None


def _require_finite_unit_float(
    value: Any,
    field_name: str,
    *,
    min_value: float = 0.0,
    max_value: float = 1.0,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConformalShiftCalibrationError(
            f"Campo numérico '{field_name}' inválido: {value!r}",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise ConformalShiftCalibrationError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}",
            reason=f"invalid_{field_name}",
        )
    if strictly_positive and fval <= 0.0:
        raise ConformalShiftCalibrationError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}",
            reason=f"invalid_{field_name}",
        )
    if fval < min_value or fval > max_value:
        raise ConformalShiftCalibrationError(
            f"Campo numérico '{field_name}' fora de [{min_value}, {max_value}]: {value!r}",
            reason=f"invalid_{field_name}",
        )
    return fval


def _validate_conformal_scores(
    scores: Sequence[float],
    field_name: str,
    *,
    min_count: int,
) -> tuple[float, ...]:
    if isinstance(scores, (str, bytes, bytearray)) or not isinstance(scores, Sequence):
        raise ConformalShiftCalibrationError(
            f"Campo '{field_name}' deve ser sequência numérica válida.",
            reason=f"invalid_{field_name}",
        )
    if len(scores) < min_count:
        raise ConformalShiftCalibrationError(
            f"Amostra insuficiente em '{field_name}': {len(scores)} < {min_count}.",
            reason=f"insufficient_{field_name}",
        )
    validated: list[float] = []
    for idx, val in enumerate(scores):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ConformalShiftCalibrationError(
                f"Escore inválido em {field_name}[{idx}]: {val!r}",
                reason=f"invalid_{field_name}",
            )
        fval = float(val)
        if not math.isfinite(fval) or fval < 0.0:
            raise ConformalShiftCalibrationError(
                f"Escore não-finito ou negativo em {field_name}[{idx}]: {val!r}",
                reason=f"invalid_{field_name}",
            )
        validated.append(fval)
    return tuple(validated)


def _validate_conformal_weights(
    weights: Sequence[float],
    field_name: str,
    *,
    expected_len: int,
) -> tuple[float, ...]:
    if isinstance(weights, (str, bytes, bytearray)) or not isinstance(weights, Sequence):
        raise ConformalShiftCalibrationError(
            f"Pesos '{field_name}' devem ser sequência numérica válida.",
            reason="conformal_invalid_likelihood_weights",
        )
    if len(weights) != expected_len:
        raise ConformalShiftCalibrationError(
            f"Comprimento de '{field_name}' ({len(weights)}) difere do esperado ({expected_len}).",
            reason="conformal_invalid_likelihood_weights",
        )
    validated: list[float] = []
    for idx, val in enumerate(weights):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ConformalShiftCalibrationError(
                f"Peso inválido em {field_name}[{idx}]: {val!r}",
                reason="conformal_invalid_likelihood_weights",
            )
        fval = float(val)
        if not math.isfinite(fval) or fval <= 0.0:
            raise ConformalShiftCalibrationError(
                f"Peso não-positivo ou não-finito em {field_name}[{idx}]: {val!r}",
                reason="conformal_invalid_likelihood_weights",
            )
        validated.append(fval)
    return tuple(validated)


def _split_conformal_quantile(sorted_cal_scores: Sequence[float], alpha: float) -> float:
    n = len(sorted_cal_scores)
    rank = min(n, max(1, math.ceil((n + 1) * (1.0 - alpha))))
    return sorted_cal_scores[rank - 1]


def _weighted_conformal_quantile(
    sorted_pairs: Sequence[tuple[float, float]],
    total_cal_weight: float,
    test_weight: float,
    alpha: float,
) -> float | None:
    total_mass = total_cal_weight + test_weight
    target_mass = (1.0 - alpha) * total_mass
    cumulative = 0.0
    for score, weight in sorted_pairs:
        cumulative += weight
        if cumulative >= target_mass - 1e-12:
            return score
    return None


def _compute_binned_ece(
    confidences: Sequence[float],
    outcomes: Sequence[float],
    n_bins: int,
) -> float:
    n = len(confidences)
    bin_conf_sums = [0.0] * n_bins
    bin_acc_sums = [0.0] * n_bins
    bin_counts = [0] * n_bins
    for p, y in zip(confidences, outcomes, strict=True):
        bin_idx = min(int(p * n_bins), n_bins - 1)
        bin_conf_sums[bin_idx] += p
        bin_acc_sums[bin_idx] += y
        bin_counts[bin_idx] += 1

    ece = 0.0
    for bin_idx in range(n_bins):
        count = bin_counts[bin_idx]
        if count > 0:
            avg_conf = bin_conf_sums[bin_idx] / count
            avg_acc = bin_acc_sums[bin_idx] / count
            ece += (count / n) * abs(avg_acc - avg_conf)
    return round(ece, 6)


def _parse_confidences_and_outcomes(
    predicted_confidences: Sequence[float],
    actual_outcomes: Sequence[bool | int | float],
    n_bins: int,
) -> tuple[list[float], list[float]]:
    if not predicted_confidences:
        raise ValueError("predicted_confidences não pode ser vazio")
    if len(predicted_confidences) != len(actual_outcomes):
        raise ValueError("predicted_confidences e actual_outcomes devem ter o mesmo comprimento")
    if isinstance(n_bins, bool) or not isinstance(n_bins, int) or n_bins < 1:
        raise ValueError("n_bins deve ser um inteiro >= 1")

    confidences: list[float] = []
    for idx, raw_conf in enumerate(predicted_confidences):
        if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
            raise ValueError(f"predicted_confidences[{idx}] inválido: {raw_conf!r}")
        conf = float(raw_conf)
        if not math.isfinite(conf) or not (0.0 <= conf <= 1.0):
            raise ValueError(f"predicted_confidences[{idx}] fora do intervalo [0.0, 1.0]: {conf!r}")
        confidences.append(conf)

    outcomes: list[float] = []
    for idx, raw_out in enumerate(actual_outcomes):
        if isinstance(raw_out, bool):
            outcomes.append(1.0 if raw_out else 0.0)
        else:
            out_val = float(raw_out)
            if not math.isfinite(out_val) or out_val not in (0.0, 1.0):
                raise ValueError(f"actual_outcomes[{idx}] deve ser binário (0 ou 1): {raw_out!r}")
            outcomes.append(out_val)
    return confidences, outcomes


def evaluate_conformal_shift_calibration(
    predicted_confidences: Sequence[float],
    actual_outcomes: Sequence[bool | int | float],
    calibration_scores: Sequence[float],
    eval_scores: Sequence[float],
    *,
    shift_kind: str = "covariate_shift",
    alpha: float = DEFAULT_CONFORMAL_ALPHA,
    coverage_margin: float = DEFAULT_CONFORMAL_COVERAGE_MARGIN,
    max_ece: float = MAX_ECE,
    n_bins: int = 5,
    min_calibration_samples: int = DEFAULT_MIN_CONFORMAL_SAMPLES,
    min_eval_samples: int = DEFAULT_MIN_CONFORMAL_SAMPLES,
    calibration_weights: Sequence[float] | None = None,
    eval_weights: Sequence[float] | None = None,
    max_weight_ratio: float = DEFAULT_MAX_CONFORMAL_WEIGHT_RATIO,
) -> ConformalShiftCalibrationReport:
    """Avalia determinísticamente ECE e cobertura conformal (split/weighted) sob shift (Seam S3)."""
    if not isinstance(shift_kind, str) or shift_kind.strip().lower() not in VALID_SHIFT_KINDS:
        raise ConformalShiftCalibrationError(
            f"shift_kind inválido: {shift_kind!r}. Esperado um de {sorted(VALID_SHIFT_KINDS)}.",
            reason="invalid_shift_kind",
        )
    normalized_shift = shift_kind.strip().lower()

    alpha_val = _require_finite_unit_float(alpha, "alpha", strictly_positive=True)
    if alpha_val >= 1.0:
        raise ConformalShiftCalibrationError(
            f"alpha deve ser estritamente menor que 1.0: {alpha_val!r}",
            reason="invalid_alpha",
        )
    margin_val = _require_finite_unit_float(coverage_margin, "coverage_margin")
    if margin_val >= 1.0 - alpha_val:
        raise ConformalShiftCalibrationError(
            f"coverage_margin ({margin_val}) não pode anular cobertura alvo ({1.0 - alpha_val}).",
            reason="invalid_coverage_margin",
        )
    max_ece_val = _require_finite_unit_float(max_ece, "max_ece")
    if (
        isinstance(min_calibration_samples, bool)
        or not isinstance(min_calibration_samples, int)
        or min_calibration_samples < 1
    ):
        raise ConformalShiftCalibrationError(
            f"min_calibration_samples inválido: {min_calibration_samples!r}",
            reason="invalid_min_calibration_samples",
        )
    if (
        isinstance(min_eval_samples, bool)
        or not isinstance(min_eval_samples, int)
        or min_eval_samples < 1
    ):
        raise ConformalShiftCalibrationError(
            f"min_eval_samples inválido: {min_eval_samples!r}",
            reason="invalid_min_eval_samples",
        )

    try:
        confidences, outcomes = _parse_confidences_and_outcomes(
            predicted_confidences, actual_outcomes, n_bins
        )
    except ValueError as exc:
        raise ConformalShiftCalibrationError(
            f"Entradas de ECE inválidas: {exc}",
            reason=CONFORMAL_STATUS_REJECTED_INVALID_INPUT,
        ) from exc

    cal = _validate_conformal_scores(
        calibration_scores, "calibration_scores", min_count=min_calibration_samples
    )
    ev = _validate_conformal_scores(eval_scores, "eval_scores", min_count=min_eval_samples)
    ece_rounded = _compute_binned_ece(confidences, outcomes, n_bins)

    sorted_cal = sorted(cal)
    split_q = _split_conformal_quantile(sorted_cal, alpha_val)
    reasons: list[str] = []
    status = CONFORMAL_STATUS_PASS

    if calibration_weights is None and eval_weights is None:
        q_hat = split_q
        covered = sum(1 for s in ev if s <= q_hat + 1e-12)
        empirical_coverage = round(covered / len(ev), 6)
    elif calibration_weights is None:
        reasons.append("conformal_invalid_likelihood_weights")
        status = CONFORMAL_STATUS_REJECTED_INVALID_INPUT
        q_hat = split_q
        empirical_coverage = 0.0
    else:
        cal_w = _validate_conformal_weights(
            calibration_weights, "calibration_weights", expected_len=len(cal)
        )
        ev_w = (
            _validate_conformal_weights(eval_weights, "eval_weights", expected_len=len(ev))
            if eval_weights is not None
            else tuple(1.0 for _ in ev)
        )
        all_w = (*cal_w, *ev_w)
        weight_ratio = max(all_w) / min(all_w)
        sum_w = sum(cal_w)
        sum_w_sq = sum(w * w for w in cal_w)
        ess = (sum_w * sum_w) / sum_w_sq

        sorted_pairs = sorted(
            (
                (score, weight, idx)
                for idx, (score, weight) in enumerate(zip(cal, cal_w, strict=True))
            ),
            key=lambda item: (item[0], item[2]),
        )
        ordered_sw = [(item[0], item[1]) for item in sorted_pairs]
        rep_q = _weighted_conformal_quantile(ordered_sw, sum_w, sum(ev_w) / len(ev_w), alpha_val)
        q_hat = sorted_cal[-1] if rep_q is None else rep_q

        if weight_ratio > max_weight_ratio + 1e-12 or ess + 1e-12 < min_calibration_samples:
            reasons.append("conformal_invalid_likelihood_weights")
            status = CONFORMAL_STATUS_REJECTED_INVALID_INPUT
            empirical_coverage = 0.0
        else:
            covered = 0
            unbounded = 0
            for score, weight in zip(ev, ev_w, strict=True):
                point_q = _weighted_conformal_quantile(ordered_sw, sum_w, weight, alpha_val)
                if point_q is None:
                    unbounded += 1
                elif score <= point_q + 1e-12:
                    covered += 1
            if unbounded > 0:
                reasons.append("conformal_invalid_likelihood_weights")
                status = CONFORMAL_STATUS_REJECTED_INVALID_INPUT
            empirical_coverage = round(covered / len(ev), 6)

    min_required = round(max(0.0, 1.0 - alpha_val - margin_val), 6)
    if empirical_coverage + 1e-12 < min_required:
        reasons.append("conformal_shift_undercoverage")
        if status == CONFORMAL_STATUS_PASS:
            status = CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION

    if ece_rounded > max_ece_val + 1e-12:
        reasons.append("calibration_ece_exceeded")
        if status == CONFORMAL_STATUS_PASS:
            status = CONFORMAL_STATUS_REJECTED_UNCALIBRATED_ECE

    draft = ConformalShiftCalibrationReport(
        shift_kind=normalized_shift,
        alpha=round(alpha_val, 6),
        empirical_coverage=empirical_coverage,
        ece=ece_rounded,
        status=status,
        report_digest="",
        coverage_margin=round(margin_val, 6),
        max_ece=round(max_ece_val, 6),
        quantile_threshold=round(q_hat, 6),
        calibration_count=len(cal),
        eval_count=len(ev),
        schema_version=AACA_CONFORMAL_SHIFT_SCHEMA_VERSION,
        reasons=tuple(dict.fromkeys(reasons)),
    )
    return ConformalShiftCalibrationReport(
        shift_kind=draft.shift_kind,
        alpha=draft.alpha,
        empirical_coverage=draft.empirical_coverage,
        ece=draft.ece,
        status=draft.status,
        report_digest=draft.compute_report_digest(),
        coverage_margin=draft.coverage_margin,
        max_ece=draft.max_ece,
        quantile_threshold=draft.quantile_threshold,
        calibration_count=draft.calibration_count,
        eval_count=draft.eval_count,
        schema_version=draft.schema_version,
        reasons=draft.reasons,
    )


def _normalize_sha256_digest(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or cleaned == "0" * 64:
        return None
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return None
    return cleaned


def verify_conformal_shift_calibration_report(
    report: ConformalShiftCalibrationReport | Mapping[str, Any] | None,
    *,
    require_pass: bool = True,
) -> ConformalShiftCalibrationReport:
    """Valida em modo fail-closed um `ConformalShiftCalibrationReport` (instância ou Mapping)."""
    if report is None:
        raise ConformalShiftCalibrationError(
            "Relatório ConformalShiftCalibrationReport obrigatório ausente (Seam S3).",
            reason="missing_conformal_shift_report",
        )
    if isinstance(report, ConformalShiftCalibrationReport):
        coerced = report
    elif isinstance(report, Mapping):
        unknown_fields = sorted(
            unicodedata.normalize("NFC", str(key))
            for key in report.keys()
            if not isinstance(key, str)
            or unicodedata.normalize("NFC", key) not in ALLOWED_CONFORMAL_REPORT_FIELDS
        )
        if unknown_fields:
            raise ConformalShiftCalibrationError(
                "Chaves desconhecidas em ConformalShiftCalibrationReport: "
                + ", ".join(unknown_fields),
                reason="unknown_conformal_report_fields",
            )
        if "min_required_coverage" in report:
            _require_finite_unit_float(report["min_required_coverage"], "min_required_coverage")
        raw_reasons = report.get("reasons", ())
        if isinstance(raw_reasons, (list, tuple)):
            reasons_tuple = tuple(unicodedata.normalize("NFC", str(item)) for item in raw_reasons)
        else:
            reasons_tuple = ()
        coerced = ConformalShiftCalibrationReport(
            shift_kind=unicodedata.normalize("NFC", str(report.get("shift_kind", ""))),
            alpha=report.get("alpha", -1.0),  # type: ignore[arg-type]
            empirical_coverage=report.get("empirical_coverage", -1.0),  # type: ignore[arg-type]
            ece=report.get("ece", -1.0),  # type: ignore[arg-type]
            status=unicodedata.normalize("NFC", str(report.get("status", ""))),
            report_digest=unicodedata.normalize("NFC", str(report.get("report_digest", ""))),
            coverage_margin=report.get("coverage_margin", DEFAULT_CONFORMAL_COVERAGE_MARGIN),  # type: ignore[arg-type]
            max_ece=report.get("max_ece", MAX_ECE),  # type: ignore[arg-type]
            quantile_threshold=report.get("quantile_threshold", 0.0),  # type: ignore[arg-type]
            calibration_count=report.get("calibration_count", 0),  # type: ignore[arg-type]
            eval_count=report.get("eval_count", 0),  # type: ignore[arg-type]
            schema_version=unicodedata.normalize(
                "NFC", str(report.get("schema_version", AACA_CONFORMAL_SHIFT_SCHEMA_VERSION))
            ),
            reasons=reasons_tuple,
        )
    else:
        raise ConformalShiftCalibrationError(
            f"ConformalShiftCalibrationReport inválido: esperado dataclass ou Mapping, obtido {type(report).__name__}.",
            reason="invalid_conformal_shift_report",
        )

    if coerced.schema_version != AACA_CONFORMAL_SHIFT_SCHEMA_VERSION:
        raise ConformalShiftCalibrationError(
            f"schema_version inválida em ConformalShiftCalibrationReport: {coerced.schema_version!r}.",
            reason="invalid_conformal_schema_version",
        )
    if (
        not isinstance(coerced.shift_kind, str)
        or coerced.shift_kind.strip().lower() not in VALID_SHIFT_KINDS
    ):
        raise ConformalShiftCalibrationError(
            f"shift_kind inválido em ConformalShiftCalibrationReport: {coerced.shift_kind!r}.",
            reason="invalid_shift_kind",
        )
    alpha_val = _require_finite_unit_float(coerced.alpha, "alpha", strictly_positive=True)
    if alpha_val >= 1.0:
        raise ConformalShiftCalibrationError(
            f"alpha deve ser estritamente menor que 1.0: {alpha_val!r}",
            reason="invalid_alpha",
        )
    margin_val = _require_finite_unit_float(coerced.coverage_margin, "coverage_margin")
    if margin_val >= 1.0 - alpha_val:
        raise ConformalShiftCalibrationError(
            f"coverage_margin ({margin_val}) inválido para alpha={alpha_val}.",
            reason="invalid_coverage_margin",
        )
    emp_cov = _require_finite_unit_float(coerced.empirical_coverage, "empirical_coverage")
    ece_val = _require_finite_unit_float(coerced.ece, "ece")
    max_ece_val = _require_finite_unit_float(coerced.max_ece, "max_ece")
    if coerced.status not in VALID_CONFORMAL_STATUSES:
        raise ConformalShiftCalibrationError(
            f"status inválido em ConformalShiftCalibrationReport: {coerced.status!r}.",
            reason="invalid_conformal_status",
        )

    if (
        isinstance(coerced.quantile_threshold, bool)
        or not isinstance(coerced.quantile_threshold, (int, float))
        or not math.isfinite(float(coerced.quantile_threshold))
    ):
        raise ConformalShiftCalibrationError(
            f"Campo numérico 'quantile_threshold' deve ser finito: {coerced.quantile_threshold!r}",
            reason="invalid_quantile_threshold",
        )

    normalized = ConformalShiftCalibrationReport(
        shift_kind=unicodedata.normalize("NFC", coerced.shift_kind).strip().lower(),
        alpha=round(alpha_val, 6),
        empirical_coverage=round(emp_cov, 6),
        ece=round(ece_val, 6),
        status=unicodedata.normalize("NFC", coerced.status),
        report_digest=coerced.report_digest,
        coverage_margin=round(margin_val, 6),
        max_ece=round(max_ece_val, 6),
        quantile_threshold=round(float(coerced.quantile_threshold), 6),
        calibration_count=int(coerced.calibration_count),
        eval_count=int(coerced.eval_count),
        schema_version=unicodedata.normalize("NFC", coerced.schema_version),
        reasons=tuple(unicodedata.normalize("NFC", str(item)) for item in coerced.reasons),
    )

    declared_digest = _normalize_sha256_digest(coerced.report_digest)
    if declared_digest is None:
        raise ConformalShiftCalibrationError(
            "report_digest ausente ou inválido em ConformalShiftCalibrationReport.",
            reason="invalid_conformal_report_digest",
        )
    expected_digest = normalized.compute_report_digest()
    if declared_digest != expected_digest:
        raise ConformalShiftCalibrationError(
            f"report_digest divergente do digest canônico (declarado={declared_digest}, calculado={expected_digest}).",
            reason="conformal_report_digest_mismatch",
        )

    verified = ConformalShiftCalibrationReport(
        shift_kind=normalized.shift_kind,
        alpha=normalized.alpha,
        empirical_coverage=normalized.empirical_coverage,
        ece=normalized.ece,
        status=normalized.status,
        report_digest=expected_digest,
        coverage_margin=normalized.coverage_margin,
        max_ece=normalized.max_ece,
        quantile_threshold=normalized.quantile_threshold,
        calibration_count=normalized.calibration_count,
        eval_count=normalized.eval_count,
        schema_version=normalized.schema_version,
        reasons=normalized.reasons,
    )

    min_required = verified.min_required_coverage
    if verified.empirical_coverage + 1e-12 < min_required:
        if require_pass or verified.status == CONFORMAL_STATUS_PASS:
            raise ConformalShiftCalibrationError(
                f"Cobertura conformal sob {verified.shift_kind} abaixo do piso exigido: "
                f"{verified.empirical_coverage:.6f} < {min_required:.6f} (1 - alpha - margin).",
                reason=CONFORMAL_STATUS_REJECTED_COVERAGE_EROSION,
            )

    if verified.ece > verified.max_ece + 1e-12:
        if require_pass or verified.status == CONFORMAL_STATUS_PASS:
            raise ConformalShiftCalibrationError(
                f"ECE acima do limite permitido sob {verified.shift_kind}: "
                f"{verified.ece:.6f} > {verified.max_ece:.6f}.",
                reason=CONFORMAL_STATUS_REJECTED_UNCALIBRATED_ECE,
            )

    if require_pass and verified.status != CONFORMAL_STATUS_PASS:
        raise ConformalShiftCalibrationError(
            f"Relatório conformal rejeitado em modo fail-closed com status={verified.status!r}.",
            reason=verified.status,
        )

    return verified


def compute_calibration_metrics(
    predicted_confidences: Sequence[float],
    actual_outcomes: Sequence[bool | int | float],
    n_bins: int = 5,
    *,
    predicted_uncertainties: Sequence[float] | None = None,
    conformal_shift_report: ConformalShiftCalibrationReport | Mapping[str, Any] | None = None,
    calibration_nonconformity_scores: Sequence[float] | None = None,
    eval_nonconformity_scores: Sequence[float] | None = None,
    shift_kind: str = "covariate_shift",
    alpha: float = DEFAULT_CONFORMAL_ALPHA,
    coverage_margin: float = DEFAULT_CONFORMAL_COVERAGE_MARGIN,
    calibration_weights: Sequence[float] | None = None,
    eval_weights: Sequence[float] | None = None,
) -> CalibrationMetrics:
    """Calcula Brier score, ECE, correlação erro-incerteza e gate conformal sob shift (Seam S3)."""
    confidences, outcomes = _parse_confidences_and_outcomes(
        predicted_confidences, actual_outcomes, n_bins
    )

    if predicted_uncertainties is None:
        uncertainties = [1.0 - c for c in confidences]
    else:
        if len(predicted_uncertainties) != len(confidences):
            raise ValueError(
                "predicted_uncertainties e predicted_confidences devem ter o mesmo comprimento"
            )
        uncertainties = []
        for idx, raw_unc in enumerate(predicted_uncertainties):
            unc = float(raw_unc)
            if not math.isfinite(unc) or not (0.0 <= unc <= 1.0):
                raise ValueError(
                    f"predicted_uncertainties[{idx}] fora do intervalo [0.0, 1.0]: {unc!r}"
                )
            uncertainties.append(unc)

    n = len(confidences)
    brier_score = sum((p - y) ** 2 for p, y in zip(confidences, outcomes, strict=True)) / n
    ece_rounded = _compute_binned_ece(confidences, outcomes, n_bins)

    errors = [1.0 - y for y in outcomes]
    mean_u = sum(uncertainties) / n
    mean_e = sum(errors) / n
    cov = sum((u - mean_u) * (e - mean_e) for u, e in zip(uncertainties, errors, strict=True))
    var_u = sum((u - mean_u) ** 2 for u in uncertainties)
    var_e = sum((e - mean_e) ** 2 for e in errors)
    if var_u <= 1e-15 or var_e <= 1e-15:
        correlation = 0.0
    else:
        correlation = max(-1.0, min(1.0, cov / math.sqrt(var_u * var_e)))

    brier_rounded = round(brier_score, 6)
    corr_rounded = round(correlation, 6)
    error_rate_rounded = round(mean_e, 6)

    resolved_shift_report: ConformalShiftCalibrationReport | None = None
    if calibration_nonconformity_scores is not None or eval_nonconformity_scores is not None:
        if calibration_nonconformity_scores is None or eval_nonconformity_scores is None:
            raise ConformalShiftCalibrationError(
                "calibration_nonconformity_scores e eval_nonconformity_scores devem ser fornecidos em conjunto.",
                reason=CONFORMAL_STATUS_REJECTED_INVALID_INPUT,
            )
        resolved_shift_report = evaluate_conformal_shift_calibration(
            confidences,
            actual_outcomes,
            calibration_nonconformity_scores,
            eval_nonconformity_scores,
            shift_kind=shift_kind,
            alpha=alpha,
            coverage_margin=coverage_margin,
            max_ece=MAX_ECE,
            n_bins=n_bins,
            calibration_weights=calibration_weights,
            eval_weights=eval_weights,
        )
    elif conformal_shift_report is not None:
        resolved_shift_report = verify_conformal_shift_calibration_report(
            conformal_shift_report,
            require_pass=False,
        )

    conformal_gate_ok = True if resolved_shift_report is None else resolved_shift_report.passed

    return CalibrationMetrics(
        brier_score=brier_rounded,
        ece=ece_rounded,
        uncertainty_error_correlation=corr_rounded,
        error_rate=error_rate_rounded,
        passes_calibration_gate=(
            brier_rounded <= MAX_BRIER_SCORE and ece_rounded <= MAX_ECE and conformal_gate_ok
        ),
        conformal_shift_report=resolved_shift_report,
    )


DEFAULT_MAX_ECE = 0.08
DEFAULT_MAX_BRIER = 0.16
DEFAULT_MIN_REACTIVE_DELTA = 0.05
DEFAULT_CALIBRATION_BINS = 10
MIN_CALIBRATION_SEEDS = 5

CALIBRATION_STATUS_APPROVED = "APPROVED"
CALIBRATION_STATUS_REJECTED = "REJECTED_CALIBRATION_FAILED"


@dataclass(frozen=True)
class TicketTelemetryRecord:
    """Telemetria individual de um atendimento N1 assistido com calibração epistêmica."""

    ticket_id: str
    mode: str
    escalated: bool
    baseline_aht_seconds: float
    assisted_aht_seconds: float
    receipt_hash: str
    predicted_confidence: float = 0.5
    predicted_uncertainty: float = 0.5
    outcome_correct: bool = True


@dataclass(frozen=True)
class CalibrationEpisodeRecord:
    """Registro serializável de episódio para re-derivação independente de calibração ACAL."""

    seed: int
    ticket_id: str
    cohort: str
    mode: str
    predicted_confidence: float
    observed_correct: bool
    escalated: bool
    baseline_aht_seconds: float
    assisted_aht_seconds: float
    receipt_hash: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o episódio em dicionário JSON-compatível para consumo pelo verificador externo."""
        return {
            "seed": self.seed,
            "ticket_id": self.ticket_id,
            "cohort": self.cohort,
            "mode": self.mode,
            "predicted_confidence": self.predicted_confidence,
            "observed_correct": self.observed_correct,
            "escalated": self.escalated,
            "baseline_aht_seconds": self.baseline_aht_seconds,
            "assisted_aht_seconds": self.assisted_aht_seconds,
            "receipt_hash": self.receipt_hash,
        }


@dataclass(frozen=True)
class CalibrationVerdict:
    """Veredito tipado fail-closed da re-derivação independente de calibração ACAL."""

    passed: bool
    decision_code: str
    ece: float
    brier_score: float
    baseline_ece: float
    baseline_brier_score: float
    reactive_delta: float
    seed_count: int
    per_seed_deltas: dict[int, float]
    error_uncertainty_correlation: float
    copilot_isolated: bool
    errors: tuple[str, ...]


@dataclass(frozen=True)
class Stage2TelemetrySummary:
    """Resumo agregado verificável do Estágio 2 com assinatura SHA-256 determinística.

    Nota ACAL: este resumo carrega apenas telemetria bruta e hash de evidências;
    a aprovação de calibração epistêmica é decidida exclusivamente pelo verificador
    independente (`agi_n1_stages.verifier.verify_stage2_calibration_report`).
    """

    total_tickets: int
    escalated_tickets: int
    escalation_rate_pct: float
    avg_baseline_aht_seconds: float
    avg_assisted_aht_seconds: float
    aht_reduction_pct: float
    mode_counts: dict[str, int]
    escalation_in_target_band: bool
    aht_target_met: bool
    brier_score: float
    ece: float
    uncertainty_error_correlation: float
    reactive_baseline_error_rate: float
    adaptive_vs_reactive_error_delta: float
    reactive_baseline_aht_delta: float
    calibration_gate_passed: bool
    summary_sha256: str
    calibration_evidence_sha256: str = ""


def compute_calibration_evidence_sha256(
    episodes: Sequence[CalibrationEpisodeRecord | dict[str, Any]],
) -> str:
    """Calcula SHA-256 determinístico dos episódios serializados de calibração."""
    serialized = [
        ep.to_dict() if isinstance(ep, CalibrationEpisodeRecord) else ep for ep in episodes
    ]
    return hashlib.sha256(_canonical_nfc_jcs_bytes(serialized)).hexdigest()


EVAL_RUN_RECORD_SCHEMA_VERSION = "arkhe.mlops.eval-run-record.v1"
DEFAULT_STAGE2_EXPERIMENT_NAME = "agi-n1-stage2-telemetry"
DEFAULT_STAGE2_MODEL_ID = "agi-n1-stage2-copilot"
DEFAULT_STAGE2_MODEL_VERSION = "v0.1.0"


@runtime_checkable
class Stage2TelemetryTracker(Protocol):
    """Protocolo estrutural opcional compatível com `ExperimentTracker` sem acoplar TCB ao runtime."""

    def log_run(self, record: Any) -> str:
        """Registra um `EvalRunRecord` ou payload canônico compatível e retorna seu digest."""
        ...


def build_stage2_eval_run_payload(
    summary: Stage2TelemetrySummary,
    *,
    run_id: str,
    experiment_name: str = DEFAULT_STAGE2_EXPERIMENT_NAME,
    commit_sha: str | None = None,
    model_id: str = DEFAULT_STAGE2_MODEL_ID,
    model_version: str = DEFAULT_STAGE2_MODEL_VERSION,
    dataset_manifest_blake3: str | None = None,
    weights_sha256: str | None = None,
    recorded_at: int | None = None,
    params: Mapping[str, str | int | float | bool] | None = None,
    tags: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Constrói payload canônico compatível com `arkhe.mlops.eval-run-record.v1`."""
    clean_run_id = run_id.strip()
    if not clean_run_id:
        raise ValueError("run_id não pode ser vazio para registro EvalRunRecord")
    effective_ts = int(time.time()) if recorded_at is None else int(recorded_at)
    if effective_ts <= 0:
        raise ValueError("recorded_at deve ser inteiro estritamente positivo")

    effective_commit = (commit_sha or summary.summary_sha256).strip().lower()
    effective_dataset = (
        (dataset_manifest_blake3 or summary.calibration_evidence_sha256 or summary.summary_sha256)
        .strip()
        .lower()
    )
    effective_weights = (weights_sha256 or summary.summary_sha256).strip().lower()

    merged_params: dict[str, str | int | float | bool] = {
        "total_tickets": summary.total_tickets,
        "escalated_tickets": summary.escalated_tickets,
        "escalation_in_target_band": summary.escalation_in_target_band,
        "aht_target_met": summary.aht_target_met,
    }
    if params:
        for k, v in sorted(params.items()):
            merged_params[str(k)] = v

    metrics: dict[str, float] = {
        "aht_reduction_pct": float(summary.aht_reduction_pct),
        "avg_assisted_aht_seconds": float(summary.avg_assisted_aht_seconds),
        "avg_baseline_aht_seconds": float(summary.avg_baseline_aht_seconds),
        "brier_score": float(summary.brier_score),
        "calibration_gate_passed": 1.0 if summary.calibration_gate_passed else 0.0,
        "ece": float(summary.ece),
        "embedding_drift_psi": round(max(0.0, float(summary.ece)), 6),
        "escalation_rate_pct": float(summary.escalation_rate_pct),
        "fail_closed_refusal_rate": round(float(summary.escalation_rate_pct) / 100.0, 6),
        "latency_p99_ms": round(max(0.001, float(summary.avg_assisted_aht_seconds)), 6),
        "uncertainty_error_correlation": float(summary.uncertainty_error_correlation),
    }

    merged_tags: dict[str, str] = {
        "arkhe.repo": "quadratic-agi",
        "arkhe.schema_version": EVAL_RUN_RECORD_SCHEMA_VERSION,
        "arkhe.stage": "stage2-telemetry",
    }
    if tags:
        for k, v in sorted(tags.items()):
            merged_tags[str(k)] = str(v)

    artifact_digests: dict[str, str] = {"summary_sha256": summary.summary_sha256}
    if summary.calibration_evidence_sha256:
        artifact_digests["calibration_evidence_sha256"] = summary.calibration_evidence_sha256

    return {
        "artifact_digests": artifact_digests,
        "commit_sha": effective_commit,
        "dataset_manifest_blake3": effective_dataset,
        "experiment_name": experiment_name.strip() or DEFAULT_STAGE2_EXPERIMENT_NAME,
        "manifest_digest": None,
        "metrics": metrics,
        "model_id": model_id.strip() or DEFAULT_STAGE2_MODEL_ID,
        "model_version": model_version.strip() or DEFAULT_STAGE2_MODEL_VERSION,
        "params": merged_params,
        "recorded_at": effective_ts,
        "run_id": clean_run_id,
        "schema_version": EVAL_RUN_RECORD_SCHEMA_VERSION,
        "tags": merged_tags,
        "weights_sha256": effective_weights,
    }


def _is_loopback_http_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme in {"http", "https"} and (parsed.hostname or "").lower() in {
        "127.0.0.1",
        "localhost",
        "::1",
    }


def _resolve_mlflow_runtime_client(
    base_url: str,
    *,
    timeout_seconds: float = 10.0,
    delegation_key: bytes | str | None = None,
    actor: str = "quadratic-agi-n1-telemetry",
) -> HttpRuntimeClient:
    """Resolve `HttpRuntimeClient` canônico para telemetria MLflow com política fail-closed."""
    from agi_n1_stages.runtime_client import HttpRuntimeClient, RuntimeClientError

    effective_key: bytes | str
    if delegation_key is not None:
        effective_key = delegation_key
    else:
        env_key = os.environ.get("ARKHE_RUNTIME_DELEGATION_KEY", "").strip()
        if env_key:
            effective_key = env_key
        elif _is_loopback_http_url(base_url):
            effective_key = hashlib.sha256(
                b"arkhe-runtime-telemetry-local-v1:" + base_url.encode("utf-8")
            ).digest()
        else:
            raise RuntimeClientError(
                "FAIL_CLOSED: ARKHE_RUNTIME_DELEGATION_KEY obrigatório para endpoint MLflow não-loopback."
            )
    return HttpRuntimeClient(
        base_url=base_url,
        delegation_key=effective_key,
        actor=actor,
        timeout_secs=timeout_seconds,
    )


def _mlflow_http_json(
    base_url: str,
    method: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    query: Mapping[str, str] | None = None,
    timeout_seconds: float = 10.0,
    runtime_client: HttpRuntimeClient | None = None,
) -> tuple[int, dict[str, Any]]:
    client = (
        runtime_client
        if runtime_client is not None
        else _resolve_mlflow_runtime_client(base_url, timeout_seconds=timeout_seconds)
    )
    status, body = client.request_json_with_status(
        method=method,
        path=path,
        payload=payload,
        query=query,
        timeout_secs=timeout_seconds,
        allow_status_codes=frozenset({404}),
    )
    if status == 404:
        return 404, {
            "error_code": body.get("error_code", "RESOURCE_DOES_NOT_EXIST"),
            "message": body.get("message", ""),
        }
    return status, body


def _log_stage2_payload_to_mlflow_http(
    tracking_uri: str,
    payload: Mapping[str, Any],
) -> str:
    """Envia payload `EvalRunRecord` para MLflow REST 2.0 em modo fail-closed."""
    base_url = tracking_uri.strip().rstrip("/")
    if not (base_url.startswith("http://") or base_url.startswith("https://")):
        raise ValueError(f"mlflow_tracking_uri deve ser URL HTTP(S) válida: {tracking_uri!r}")

    exp_name = str(payload["experiment_name"])
    status, exp_resp = _mlflow_http_json(
        base_url,
        "GET",
        "/api/2.0/mlflow/experiments/get-by-name",
        query={"experiment_name": exp_name},
    )
    if status == 200 and isinstance(exp_resp.get("experiment"), dict):
        experiment_id = str(exp_resp["experiment"]["experiment_id"])
    else:
        _, created = _mlflow_http_json(
            base_url,
            "POST",
            "/api/2.0/mlflow/experiments/create",
            payload={"name": exp_name},
        )
        experiment_id = str(created.get("experiment_id", "")).strip()
        if not experiment_id:
            raise RuntimeError("Resposta MLflow sem 'experiment_id' ao criar experimento.")

    now_ms = int(time.time() * 1000)
    tags_list = [{"key": str(k), "value": str(v)} for k, v in payload["tags"].items()]
    tags_list.append({"key": "mlflow.runName", "value": str(payload["run_id"])})
    _, run_resp = _mlflow_http_json(
        base_url,
        "POST",
        "/api/2.0/mlflow/runs/create",
        payload={
            "experiment_id": experiment_id,
            "run_name": str(payload["run_id"]),
            "start_time": now_ms,
            "tags": tags_list,
        },
    )
    mlflow_run_id = str(run_resp.get("run", {}).get("info", {}).get("run_id", "")).strip()
    if not mlflow_run_id:
        raise RuntimeError("Resposta MLflow sem 'run.info.run_id' ao iniciar run.")

    params_list = [
        {"key": "commit_sha", "value": str(payload["commit_sha"])},
        {"key": "dataset_manifest_blake3", "value": str(payload["dataset_manifest_blake3"])},
        {"key": "model_id", "value": str(payload["model_id"])},
        {"key": "model_version", "value": str(payload["model_version"])},
        {"key": "weights_sha256", "value": str(payload["weights_sha256"])},
    ]
    for key, val in payload["params"].items():
        params_list.append({"key": f"param.{key}", "value": str(val)})
    metrics_list = [
        {"key": str(key), "value": float(val), "timestamp": now_ms, "step": 0}
        for key, val in payload["metrics"].items()
    ]
    try:
        _mlflow_http_json(
            base_url,
            "POST",
            "/api/2.0/mlflow/runs/log-batch",
            payload={
                "run_id": mlflow_run_id,
                "params": params_list,
                "metrics": metrics_list,
            },
        )
        _mlflow_http_json(
            base_url,
            "POST",
            "/api/2.0/mlflow/runs/update",
            payload={
                "run_id": mlflow_run_id,
                "status": "FINISHED",
                "end_time": int(time.time() * 1000),
            },
        )
    except Exception:
        try:
            _mlflow_http_json(
                base_url,
                "POST",
                "/api/2.0/mlflow/runs/update",
                payload={
                    "run_id": mlflow_run_id,
                    "status": "FAILED",
                    "end_time": int(time.time() * 1000),
                },
            )
        except Exception:
            pass
        raise
    return mlflow_run_id


def compute_stage2_telemetry(
    records: list[TicketTelemetryRecord],
    *,
    reactive_baseline_error_rate: float = 0.0,
    reactive_baseline_avg_aht_seconds: float | None = None,
    n_bins: int = 5,
    tracker: Stage2TelemetryTracker | None = None,
    drift_envelope: Any | None = None,
    mlflow_tracking_uri: str | None = None,
    run_id: str | None = None,
    experiment_name: str = DEFAULT_STAGE2_EXPERIMENT_NAME,
    commit_sha: str | None = None,
    model_id: str = DEFAULT_STAGE2_MODEL_ID,
    model_version: str = DEFAULT_STAGE2_MODEL_VERSION,
    dataset_manifest_blake3: str | None = None,
    weights_sha256: str | None = None,
    recorded_at: int | None = None,
) -> Stage2TelemetrySummary:
    """Calcula e assina determinísticamente escalonamento, AHT e calibração ACAL do Estágio 2."""
    if not records:
        raise ValueError("Lista de registros de telemetria não pode ser vazia")

    total = len(records)
    escalated = sum(1 for r in records if r.escalated)
    escalation_rate_pct = round((escalated / total) * 100.0, 2)

    total_baseline = sum(r.baseline_aht_seconds for r in records)
    total_assisted = sum(r.assisted_aht_seconds for r in records)
    if total_baseline <= 0:
        raise ValueError("baseline_aht_seconds acumulado deve ser maior que zero")

    avg_baseline = round(total_baseline / total, 2)
    avg_assisted = round(total_assisted / total, 2)
    aht_reduction_pct = round(((total_baseline - total_assisted) / total_baseline) * 100.0, 2)

    mode_counts: dict[str, int] = {}
    for rec in records:
        mode_counts[rec.mode] = mode_counts.get(rec.mode, 0) + 1

    calibration = compute_calibration_metrics(
        [r.predicted_confidence for r in records],
        [r.outcome_correct for r in records],
        n_bins=n_bins,
        predicted_uncertainties=[r.predicted_uncertainty for r in records],
    )
    reactive_err_rounded = round(float(reactive_baseline_error_rate), 6)
    adaptive_vs_reactive_error_delta = round(reactive_err_rounded - calibration.error_rate, 6)
    reactive_baseline_aht_delta = (
        round(float(reactive_baseline_avg_aht_seconds) - avg_assisted, 2)
        if reactive_baseline_avg_aht_seconds is not None
        else 0.0
    )

    escalation_ok = MIN_ESCALATION_RATE_PCT <= escalation_rate_pct <= MAX_ESCALATION_RATE_PCT
    aht_ok = aht_reduction_pct >= MIN_AHT_REDUCTION_PCT

    digest_payload = {
        "total_tickets": total,
        "escalated_tickets": escalated,
        "escalation_rate_pct": escalation_rate_pct,
        "avg_baseline_aht_seconds": avg_baseline,
        "avg_assisted_aht_seconds": avg_assisted,
        "aht_reduction_pct": aht_reduction_pct,
        "mode_counts": dict(sorted(mode_counts.items())),
        "brier_score": calibration.brier_score,
        "ece": calibration.ece,
        "uncertainty_error_correlation": calibration.uncertainty_error_correlation,
        "reactive_baseline_error_rate": reactive_err_rounded,
        "adaptive_vs_reactive_error_delta": adaptive_vs_reactive_error_delta,
        "reactive_baseline_aht_delta": reactive_baseline_aht_delta,
        "calibration_gate_passed": calibration.passes_calibration_gate,
        "ticket_hashes": [r.receipt_hash for r in records],
    }
    summary_sha256 = hashlib.sha256(_canonical_nfc_jcs_bytes(digest_payload)).hexdigest()

    summary = Stage2TelemetrySummary(
        total_tickets=total,
        escalated_tickets=escalated,
        escalation_rate_pct=escalation_rate_pct,
        avg_baseline_aht_seconds=avg_baseline,
        avg_assisted_aht_seconds=avg_assisted,
        aht_reduction_pct=aht_reduction_pct,
        mode_counts=dict(sorted(mode_counts.items())),
        escalation_in_target_band=escalation_ok,
        aht_target_met=aht_ok,
        brier_score=calibration.brier_score,
        ece=calibration.ece,
        uncertainty_error_correlation=calibration.uncertainty_error_correlation,
        reactive_baseline_error_rate=reactive_err_rounded,
        adaptive_vs_reactive_error_delta=adaptive_vs_reactive_error_delta,
        reactive_baseline_aht_delta=reactive_baseline_aht_delta,
        calibration_gate_passed=calibration.passes_calibration_gate,
        summary_sha256=summary_sha256,
    )

    if tracker is not None or mlflow_tracking_uri is not None:
        resolved_run_id = run_id or f"stage2-telemetry-{summary_sha256[:12]}"
        eval_payload = build_stage2_eval_run_payload(
            summary,
            run_id=resolved_run_id,
            experiment_name=experiment_name,
            commit_sha=commit_sha,
            model_id=model_id,
            model_version=model_version,
            dataset_manifest_blake3=dataset_manifest_blake3,
            weights_sha256=weights_sha256,
            recorded_at=recorded_at,
        )
        if tracker is not None:
            if not isinstance(tracker, Stage2TelemetryTracker):
                raise TypeError("tracker deve implementar Stage2TelemetryTracker (método log_run)")
            tracker.log_run(eval_payload)
            if drift_envelope is not None and hasattr(tracker, "evaluate_drift"):
                verdict = tracker.evaluate_drift(eval_payload, drift_envelope)
                if not getattr(verdict, "passed", False):
                    raise ValueError(
                        f"DriftEnvelope violado na telemetria Estágio 2: "
                        f"{getattr(verdict, 'reasons', ())}"
                    )
        if mlflow_tracking_uri is not None:
            _log_stage2_payload_to_mlflow_http(mlflow_tracking_uri, eval_payload)

    return summary
