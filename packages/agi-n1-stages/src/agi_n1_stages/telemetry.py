"""Telemetria verificável de escalonamento humano (15%–30%) e redução de AHT (>= 30%) no Estágio 2."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

MIN_ESCALATION_RATE_PCT = 15.0
MAX_ESCALATION_RATE_PCT = 30.0
MIN_AHT_REDUCTION_PCT = 30.0

DEFAULT_MAX_ECE = 0.08
DEFAULT_MAX_BRIER = 0.16
DEFAULT_MIN_REACTIVE_DELTA = 0.05
DEFAULT_CALIBRATION_BINS = 10
MIN_CALIBRATION_SEEDS = 5

CALIBRATION_STATUS_APPROVED = "APPROVED"
CALIBRATION_STATUS_REJECTED = "REJECTED_CALIBRATION_FAILED"


@dataclass(frozen=True)
class TicketTelemetryRecord:
    """Telemetria individual de um atendimento N1 assistido."""

    ticket_id: str
    mode: str
    escalated: bool
    baseline_aht_seconds: float
    assisted_aht_seconds: float
    receipt_hash: str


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


def compute_stage2_telemetry(
    records: list[TicketTelemetryRecord],
) -> Stage2TelemetrySummary:
    """Calcula e assina determinísticamente as métricas de escalonamento e AHT do Estágio 2."""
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
        summary_sha256=summary_sha256,
    )
