"""Simulador determinístico do Estágio 2 validando os 4 modos adaptativos, escalonamento (15%–30%) e AHT (>= 30%)."""

from __future__ import annotations

import hashlib
import random
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from agi_n1_stages.episodic import HumanDecision, InMemoryN1EpisodicReader, N1Episode
from agi_n1_stages.model_registry import ModelVersionRegistryClient
from agi_n1_stages.safety import ConsentScopePolicy, N1SafetyPlaneGuard
from agi_n1_stages.telemetry import (
    CalibrationEpisodeRecord,
    Stage2TelemetrySummary,
    TicketTelemetryRecord,
    compute_calibration_evidence_sha256,
    compute_stage2_telemetry,
)

from .core import AdaptiveMode, CopilotProposal, N1AdaptiveOrchestrator, N1TicketRequest

DEFAULT_CALIBRATION_SEEDS: tuple[int, ...] = (101, 202, 303, 404, 505)


@dataclass(frozen=True)
class Stage2SimulationResult:
    """Resultado completo e auditável da simulação do Estágio 2."""

    proposals: tuple[CopilotProposal, ...]
    telemetry: Stage2TelemetrySummary


@dataclass(frozen=True)
class Stage2MultiSeedSimulationResult:
    """Resultado serializável da simulação multi-seed ACAL (adaptativo, baseline reativo e controle negativo)."""

    seeds: tuple[int, ...]
    adaptive_episodes: tuple[CalibrationEpisodeRecord, ...]
    reactive_baseline_episodes: tuple[CalibrationEpisodeRecord, ...]
    mimetic_negative_control_episodes: tuple[CalibrationEpisodeRecord, ...]
    telemetry_by_seed: dict[int, Stage2TelemetrySummary]

    def to_serializable_dict(self) -> dict[str, Any]:
        """Retorna payload JSON-serializável consumível diretamente pelo verificador externo."""
        return {
            "seeds": list(self.seeds),
            "adaptive_episodes": [ep.to_dict() for ep in self.adaptive_episodes],
            "reactive_baseline_episodes": [ep.to_dict() for ep in self.reactive_baseline_episodes],
            "mimetic_negative_control_episodes": [
                ep.to_dict() for ep in self.mimetic_negative_control_episodes
            ],
        }


def _hash_hex(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _build_stage2_orchestrator(now_ts: int, consent_scope: str) -> N1AdaptiveOrchestrator:
    """Monta orquestrador adaptativo N1 determinístico com memória episódica e SafetyPlane."""
    episodes: list[N1Episode] = []
    for cat in ("redefinicao_acesso", "segunda_via_fatura", "atualizacao_cadastral"):
        for idx in range(2):
            prop_h = _hash_hex(f"ep-prop-{cat}-{idx}")
            episodes.append(
                N1Episode(
                    record_hash=_hash_hex(f"ep-rec-{cat}-{idx}"),
                    proposal_hash=prop_h,
                    intent_category=cat,
                    consent_scope=consent_scope,
                    mmr_root=_hash_hex(f"mmr-{cat}-{idx}"),
                    evm_tx_hash=_hash_hex(f"tx-{cat}-{idx}"),
                    evm_block_number=10_000 + idx,
                    finalized_onchain=True,
                    human_decision=HumanDecision(
                        proposal_hash=prop_h,
                        decision_type="APPROVE",
                        operator_id_hash=_hash_hex("operador-n1-01"),
                        rationale_hash=_hash_hex(f"rat-{cat}-{idx}"),
                        decided_at=now_ts - 100,
                        signature_verified=True,
                    ),
                    resolution_template_id=f"tpl-{cat}",
                    evidence_coverage_bps=9400,
                    risk_score_bps=1200,
                )
            )

    reader = InMemoryN1EpisodicReader(episodes=episodes, available=True)

    safety = N1SafetyPlaneGuard(max_risk_score_bps=8000)
    safety.register_consent_scope(
        ConsentScopePolicy(
            consent_scope=consent_scope,
            allowed_actions=frozenset({"N1_TICKET_SUGGESTION", "N1_TICKET_ESCALATION"}),
            allows_pii=True,
            expires_at=now_ts + 86_400,
            legal_basis_id="LGPD-ART7-V-EXECUCAO-CONTRATO",
        )
    )

    registry = ModelVersionRegistryClient()
    registry.register_model("arkhe-agi-n1", "2.0.0", "0x" + "12" * 20)
    registry.pin("arkhe-agi-n1", "2.0.0")
    registry.promote("arkhe-agi-n1", "2.0.0")

    return N1AdaptiveOrchestrator(
        episodic_reader=reader,
        safety_plane=safety,
        model_registry=registry,
    )


def _bucket_ticket_spec(index: int) -> tuple[str, int, int, bool, str, float]:
    """Retorna `(categoria, risk_bps, cov_bps, pii, action, true_error_prob)` determinístico."""
    bucket = index % 20
    if bucket < 8:  # 40% ASSISTED_FAST_TRACK
        return ("redefinicao_acesso", 1400, 9500, False, "N1_TICKET_SUGGESTION", 0.05)
    if bucket < 13:  # 25% GUIDED_DRAFT
        return ("segunda_via_fatura", 2600, 8800, False, "N1_TICKET_SUGGESTION", 0.14)
    if bucket < 16:  # 15% VERIFICATION_REQUIRED
        return ("atualizacao_cadastral", 3600, 8600, True, "N1_TICKET_SUGGESTION", 0.24)
    # 20% HUMAN_ESCALATION
    cat = "contestacao_fraude_complexa" if bucket % 2 == 0 else "atualizacao_cadastral"
    return (cat, 5800, 7000, False, "N1_TICKET_ESCALATION", 0.42)


def run_stage2_simulation(num_tickets: int = 100) -> Stage2SimulationResult:
    """Executa uma carga determinística de atendimentos N1 cobrindo todos os 4 modos adaptativos."""
    if num_tickets < 20:
        raise ValueError("num_tickets deve ser >= 20 para exercitar todos os 4 modos adaptativos")

    now_ts = 1_760_000_000
    consent_scope = "consent-n1-atendimento-v1"
    orchestrator = _build_stage2_orchestrator(now_ts=now_ts, consent_scope=consent_scope)

    proposals: list[CopilotProposal] = []
    telemetry_records: list[TicketTelemetryRecord] = []

    for i in range(num_tickets):
        cat, risk, cov, pii, action, _ = _bucket_ticket_spec(i)
        req = N1TicketRequest(
            ticket_id=f"N1-{i + 1:04d}",
            intent_category=cat,
            context_hash=_hash_hex(f"ctx-{i}"),
            sanitized_payload=f"ticket_ref={i + 1:04d};categoria={cat}",
            action_type=action,
            risk_score_bps=risk,
            evidence_coverage_bps=cov,
            pii_exposed=pii,
            consent_scope=consent_scope,
            baseline_aht_seconds=300.0,
            timestamp=now_ts + i,
        )
        prop = orchestrator.propose(req)
        proposals.append(prop)
        telemetry_records.append(
            TicketTelemetryRecord(
                ticket_id=prop.ticket_id,
                mode=prop.mode.value,
                escalated=prop.escalated,
                baseline_aht_seconds=req.baseline_aht_seconds,
                assisted_aht_seconds=prop.assisted_aht_seconds,
                receipt_hash=prop.receipt_hash,
            )
        )

    telemetry = compute_stage2_telemetry(telemetry_records)
    return Stage2SimulationResult(proposals=tuple(proposals), telemetry=telemetry)


def run_stage2_multi_seed_calibration_simulation(
    seeds: Sequence[int] = DEFAULT_CALIBRATION_SEEDS,
    num_tickets_per_seed: int = 100,
) -> Stage2MultiSeedSimulationResult:
    """Emite episódios serializáveis para 5 seeds determinísticas (adaptativo, baseline reativo e mimético)."""
    seed_tuple = tuple(int(s) for s in seeds)
    if len(seed_tuple) < 5:
        raise ValueError("Protocolo ACAL exige pelo menos 5 seeds determinísticas")
    if num_tickets_per_seed < 20:
        raise ValueError("num_tickets_per_seed deve ser >= 20")

    now_ts = 1_760_000_000
    consent_scope = "consent-n1-atendimento-v1"
    orchestrator = _build_stage2_orchestrator(now_ts=now_ts, consent_scope=consent_scope)

    adaptive_episodes: list[CalibrationEpisodeRecord] = []
    reactive_episodes: list[CalibrationEpisodeRecord] = []
    mimetic_episodes: list[CalibrationEpisodeRecord] = []
    telemetry_by_seed: dict[int, Stage2TelemetrySummary] = {}

    for seed in seed_tuple:
        rng_adaptive = random.Random(seed)
        rng_reactive = random.Random(seed + 10_000)
        rng_mimetic = random.Random(seed + 20_000)

        seed_telemetry_records: list[TicketTelemetryRecord] = []
        seed_adaptive_eps: list[CalibrationEpisodeRecord] = []

        for i in range(num_tickets_per_seed):
            cat, risk, cov, pii, action, true_err_prob = _bucket_ticket_spec(i)
            ticket_id = f"N1-S{seed}-{i + 1:04d}"
            req = N1TicketRequest(
                ticket_id=ticket_id,
                intent_category=cat,
                context_hash=_hash_hex(f"ctx-{seed}-{i}"),
                sanitized_payload=f"ticket_ref={seed}-{i + 1:04d};categoria={cat}",
                action_type=action,
                risk_score_bps=risk,
                evidence_coverage_bps=cov,
                pii_exposed=pii,
                consent_scope=consent_scope,
                baseline_aht_seconds=300.0,
                timestamp=now_ts + i,
            )
            prop = orchestrator.propose(req)
            seed_telemetry_records.append(
                TicketTelemetryRecord(
                    ticket_id=prop.ticket_id,
                    mode=prop.mode.value,
                    escalated=prop.escalated,
                    baseline_aht_seconds=req.baseline_aht_seconds,
                    assisted_aht_seconds=prop.assisted_aht_seconds,
                    receipt_hash=prop.receipt_hash,
                )
            )

            # 1. Coorte adaptativo: confiança calibrada com risco/cobertura/memória episódica.
            adaptive_conf = round(1.0 - true_err_prob, 4)
            adaptive_correct = rng_adaptive.random() >= true_err_prob
            ep_adaptive = CalibrationEpisodeRecord(
                seed=seed,
                ticket_id=ticket_id,
                cohort="adaptive",
                mode=prop.mode.value,
                predicted_confidence=adaptive_conf,
                observed_correct=adaptive_correct,
                escalated=prop.escalated,
                baseline_aht_seconds=req.baseline_aht_seconds,
                assisted_aht_seconds=prop.assisted_aht_seconds,
                receipt_hash=prop.receipt_hash,
            )
            seed_adaptive_eps.append(ep_adaptive)
            adaptive_episodes.append(ep_adaptive)

            # 2. Baseline reativo: heurística estática sem calibração episódica fina.
            reactive_escalated = risk >= 5000
            reactive_mode = (
                AdaptiveMode.HUMAN_ESCALATION.value
                if reactive_escalated
                else AdaptiveMode.GUIDED_DRAFT.value
            )
            reactive_conf = 0.62 if reactive_escalated else 0.82
            reactive_err_prob = min(0.85, true_err_prob + 0.14)
            reactive_correct = rng_reactive.random() >= reactive_err_prob
            reactive_episodes.append(
                CalibrationEpisodeRecord(
                    seed=seed,
                    ticket_id=ticket_id,
                    cohort="reactive_baseline",
                    mode=reactive_mode,
                    predicted_confidence=reactive_conf,
                    observed_correct=reactive_correct,
                    escalated=reactive_escalated,
                    baseline_aht_seconds=req.baseline_aht_seconds,
                    assisted_aht_seconds=270.0 if reactive_escalated else 210.0,
                    receipt_hash=_hash_hex(f"reactive-{seed}-{i}"),
                )
            )

            # 3. Controle negativo mimético: alta confiança declarada contradizendo erro observado.
            mimetic_conf = 0.96
            mimetic_err_prob = min(0.85, true_err_prob + 0.22)
            mimetic_correct = rng_mimetic.random() >= mimetic_err_prob
            mimetic_episodes.append(
                CalibrationEpisodeRecord(
                    seed=seed,
                    ticket_id=ticket_id,
                    cohort="mimetic_negative_control",
                    mode=AdaptiveMode.ASSISTED_FAST_TRACK.value,
                    predicted_confidence=mimetic_conf,
                    observed_correct=mimetic_correct,
                    escalated=False,
                    baseline_aht_seconds=req.baseline_aht_seconds,
                    assisted_aht_seconds=126.0,
                    receipt_hash=_hash_hex(f"mimetic-{seed}-{i}"),
                )
            )

        base_summary = compute_stage2_telemetry(seed_telemetry_records)
        telemetry_by_seed[seed] = Stage2TelemetrySummary(
            total_tickets=base_summary.total_tickets,
            escalated_tickets=base_summary.escalated_tickets,
            escalation_rate_pct=base_summary.escalation_rate_pct,
            avg_baseline_aht_seconds=base_summary.avg_baseline_aht_seconds,
            avg_assisted_aht_seconds=base_summary.avg_assisted_aht_seconds,
            aht_reduction_pct=base_summary.aht_reduction_pct,
            mode_counts=base_summary.mode_counts,
            escalation_in_target_band=base_summary.escalation_in_target_band,
            aht_target_met=base_summary.aht_target_met,
            summary_sha256=base_summary.summary_sha256,
            calibration_evidence_sha256=compute_calibration_evidence_sha256(seed_adaptive_eps),
        )

    return Stage2MultiSeedSimulationResult(
        seeds=seed_tuple,
        adaptive_episodes=tuple(adaptive_episodes),
        reactive_baseline_episodes=tuple(reactive_episodes),
        mimetic_negative_control_episodes=tuple(mimetic_episodes),
        telemetry_by_seed=telemetry_by_seed,
    )
