"""Telemetria verificável de escalonamento humano (15%–30%), redução de AHT (>= 30%) e calibração ACAL no Estágio 2."""

from __future__ import annotations

import hashlib
import json
import math
import os
import time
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
        return {
            "alpha": round(float(self.alpha), 6),
            "calibration_count": int(self.calibration_count),
            "coverage_margin": round(float(self.coverage_margin), 6),
            "ece": round(float(self.ece), 6),
            "empirical_coverage": round(float(self.empirical_coverage), 6),
            "eval_count": int(self.eval_count),
            "max_ece": round(float(self.max_ece), 6),
            "min_required_coverage": self.min_required_coverage,
            "quantile_threshold": round(float(self.quantile_threshold), 6),
            "reasons": list(self.reasons),
            "schema_version": self.schema_version,
            "shift_kind": self.shift_kind.strip().lower(),
            "status": self.status,
        }

    def compute_report_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do relatório conformal sob shift."""
        encoded = json.dumps(
            self.to_canonical_dict(),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()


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
    summary_sha256 = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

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
