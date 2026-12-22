"""Telemetria verificável de escalonamento humano (15%–30%), redução de AHT (>= 30%) e calibração ACAL no Estágio 2."""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

MIN_ESCALATION_RATE_PCT = 15.0
MAX_ESCALATION_RATE_PCT = 30.0
MIN_AHT_REDUCTION_PCT = 30.0
MAX_BRIER_SCORE = 0.15
MAX_ECE = 0.10


@dataclass(frozen=True)
class CalibrationMetrics:
    """Métricas empíricas falsificáveis de calibração ACAL (Brier, ECE e correlação erro-incerteza)."""

    brier_score: float
    ece: float
    uncertainty_error_correlation: float
    error_rate: float
    passes_calibration_gate: bool


def compute_calibration_metrics(
    predicted_confidences: Sequence[float],
    actual_outcomes: Sequence[bool | int | float],
    n_bins: int = 5,
    *,
    predicted_uncertainties: Sequence[float] | None = None,
) -> CalibrationMetrics:
    """Calcula Brier score, ECE e correlação de Pearson entre incerteza prevista e erro real."""
    if not predicted_confidences:
        raise ValueError("predicted_confidences não pode ser vazio")
    if len(predicted_confidences) != len(actual_outcomes):
        raise ValueError("predicted_confidences e actual_outcomes devem ter o mesmo comprimento")
    if isinstance(n_bins, bool) or not isinstance(n_bins, int) or n_bins < 1:
        raise ValueError("n_bins deve ser um inteiro >= 1")

    confidences: list[float] = []
    for idx, raw_conf in enumerate(predicted_confidences):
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
    ece_rounded = round(ece, 6)
    corr_rounded = round(correlation, 6)
    error_rate_rounded = round(mean_e, 6)

    return CalibrationMetrics(
        brier_score=brier_rounded,
        ece=ece_rounded,
        uncertainty_error_correlation=corr_rounded,
        error_rate=error_rate_rounded,
        passes_calibration_gate=(brier_rounded <= MAX_BRIER_SCORE and ece_rounded <= MAX_ECE),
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
    return hashlib.sha256(
        json.dumps(serialized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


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
    raise NotImplementedError("Implementado no commit de implementação")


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
    summary_sha256 = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return Stage2TelemetrySummary(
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
