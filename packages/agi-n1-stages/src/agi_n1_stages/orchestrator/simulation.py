"""Simulador determinístico multi-seed do Estágio 2 com calibração ACAL, baseline reativo e controle negativo."""

from __future__ import annotations

import hashlib
import random
from dataclasses import dataclass

from agi_n1_stages.episodic import HumanDecision, InMemoryN1EpisodicReader, N1Episode
from agi_n1_stages.model_registry import ModelVersionRegistryClient
from agi_n1_stages.safety import ConsentScopePolicy, N1SafetyPlaneGuard
from agi_n1_stages.telemetry import (
    Stage2TelemetrySummary,
    TicketTelemetryRecord,
    compute_stage2_telemetry,
)

from .core import AdaptiveMode, CopilotProposal, N1AdaptiveOrchestrator, N1TicketRequest

_KNOWN_CATEGORIES = ("redefinicao_acesso", "segunda_via_fatura", "atualizacao_cadastral")


@dataclass(frozen=True)
class Stage2SimulationResult:
    """Resultado completo e auditável da simulação do Estágio 2."""

    proposals: tuple[CopilotProposal, ...]
    telemetry: Stage2TelemetrySummary


@dataclass(frozen=True)
class _Stage2WorkloadItem:
    """Episódio determinístico compartilhado entre política adaptativa, baseline reativo e controle negativo."""

    request: N1TicketRequest
    finalized_episode_count: int
    outcome_draw: float


def _hash_hex(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _build_stage2_environment(
    *,
    confidence_override: float | None = None,
) -> tuple[N1AdaptiveOrchestrator, str, int]:
    """Constrói memória episódica, SafetyPlane, ModelRegistry e orquestrador do Estágio 2."""
    now_ts = 1_760_000_000
    consent_scope = "consent-n1-atendimento-v1"

    episodes: list[N1Episode] = []
    for cat in _KNOWN_CATEGORIES:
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

    orchestrator = N1AdaptiveOrchestrator(
        episodic_reader=reader,
        safety_plane=safety,
        model_registry=registry,
        confidence_override=confidence_override,
    )
    return orchestrator, consent_scope, now_ts


def _generate_stage2_workload(
    num_tickets: int,
    *,
    seed: int,
    consent_scope: str,
    now_ts: int,
) -> tuple[_Stage2WorkloadItem, ...]:
    """Gera matriz determinística multi-seed de atendimentos N1 cobrindo os 4 regimes de risco."""
    if num_tickets < 20:
        raise ValueError("num_tickets deve ser >= 20 para exercitar todos os 4 modos adaptativos")

    rng = random.Random(seed)
    items: list[_Stage2WorkloadItem] = []

    # Distribuição determinística realista:
    # - 40% ASSISTED_FAST_TRACK (baixo risco, alta cobertura, >= 2 episódios)
    # - 25% GUIDED_DRAFT (risco moderado)
    # - 15% VERIFICATION_REQUIRED (risco elevado ou metadado PII sob consentimento)
    # - 20% HUMAN_ESCALATION (risco alto ou categoria inédita sem episódio finalizado)
    for i in range(num_tickets):
        bucket = i % 20
        if bucket < 8:  # 40%
            cat = "redefinicao_acesso"
            risk = rng.randint(1000, 1800)
            cov = rng.randint(9200, 9800)
            pii = False
            action = "N1_TICKET_SUGGESTION"
            ep_count = 2
        elif bucket < 13:  # 25%
            cat = "segunda_via_fatura"
            risk = rng.randint(2200, 3000)
            cov = rng.randint(8400, 9100)
            pii = False
            action = "N1_TICKET_SUGGESTION"
            ep_count = 2
        elif bucket < 16:  # 15%
            cat = "atualizacao_cadastral"
            risk = rng.randint(3300, 4400)
            cov = rng.randint(8200, 8900)
            pii = True
            action = "N1_TICKET_SUGGESTION"
            ep_count = 2
        else:  # 20%
            is_novel = bucket % 2 == 0
            cat = "contestacao_fraude_complexa" if is_novel else "atualizacao_cadastral"
            risk = rng.randint(5200, 6600)
            cov = rng.randint(6400, 7400)
            pii = False
            action = "N1_TICKET_ESCALATION"
            ep_count = 0 if is_novel else 2

        baseline_aht = float(rng.choice((280.0, 300.0, 320.0)))
        req = N1TicketRequest(
            ticket_id=f"N1-{seed}-{i + 1:04d}",
            intent_category=cat,
            context_hash=_hash_hex(f"ctx-{seed}-{i}"),
            sanitized_payload=f"ticket_ref={i + 1:04d};categoria={cat}",
            action_type=action,
            risk_score_bps=risk,
            evidence_coverage_bps=cov,
            pii_exposed=pii,
            consent_scope=consent_scope,
            baseline_aht_seconds=baseline_aht,
            timestamp=now_ts + i,
        )
        items.append(
            _Stage2WorkloadItem(
                request=req,
                finalized_episode_count=ep_count,
                outcome_draw=rng.random(),
            )
        )

    return tuple(items)


def _evaluate_outcome_correct(item: _Stage2WorkloadItem, mode: AdaptiveMode) -> bool:
    """Avalia desfecho real do atendimento considerando risco intrínseco e adequação das salvaguardas."""
    req = item.request
    risk_norm = min(max(req.risk_score_bps, 0), 10_000) / 10_000.0
    cov_norm = min(max(req.evidence_coverage_bps, 0), 10_000) / 10_000.0
    episode_penalty = (
        0.12
        if item.finalized_episode_count == 0
        else (0.04 if item.finalized_episode_count == 1 else 0.0)
    )
    pii_penalty = 0.08 if req.pii_exposed else 0.0
    raw_risk = 0.35 * risk_norm + 0.45 * (1.0 - cov_norm) + episode_penalty + pii_penalty

    required_mode = N1AdaptiveOrchestrator.select_mode(
        risk_score_bps=req.risk_score_bps,
        evidence_coverage_bps=req.evidence_coverage_bps,
        finalized_episode_count=item.finalized_episode_count,
        pii_exposed=req.pii_exposed,
    )
    mode_mitigation = {
        AdaptiveMode.ASSISTED_FAST_TRACK: 1.00,
        AdaptiveMode.GUIDED_DRAFT: 0.85,
        AdaptiveMode.VERIFICATION_REQUIRED: 0.75,
        AdaptiveMode.HUMAN_ESCALATION: 0.68,
    }[mode]

    # Penalidade empírica quando uma política sem discriminação epistêmica sub-protege um ticket.
    mismatch_penalty = 0.0
    if mode == AdaptiveMode.ASSISTED_FAST_TRACK:
        if required_mode == AdaptiveMode.HUMAN_ESCALATION:
            mismatch_penalty = 0.32
        elif required_mode == AdaptiveMode.VERIFICATION_REQUIRED:
            mismatch_penalty = 0.18
        elif required_mode == AdaptiveMode.GUIDED_DRAFT:
            mismatch_penalty = 0.08
    elif mode == AdaptiveMode.GUIDED_DRAFT:
        if required_mode == AdaptiveMode.HUMAN_ESCALATION:
            mismatch_penalty = 0.25
        elif required_mode == AdaptiveMode.VERIFICATION_REQUIRED:
            mismatch_penalty = 0.12
    elif mode == AdaptiveMode.VERIFICATION_REQUIRED:
        if required_mode == AdaptiveMode.HUMAN_ESCALATION:
            mismatch_penalty = 0.18

    true_error_prob = min(max(raw_risk * mode_mitigation + mismatch_penalty, 0.02), 0.95)
    return item.outcome_draw >= true_error_prob


def _execute_reactive_baseline(
    workload: tuple[_Stage2WorkloadItem, ...],
    orchestrator: N1AdaptiveOrchestrator,
) -> Stage2SimulationResult:
    """Executa baseline reativo simples (limiar estático único de risco, sem calibração epistêmica)."""
    proposals: list[CopilotProposal] = []
    telemetry_records: list[TicketTelemetryRecord] = []

    for item in workload:
        req = item.request
        base_prop = orchestrator.propose(req)
        # Baseline reativo: ignora cobertura de evidência, episódios finalizados e PII;
        # só escalona risco extremo (>= 7000) e trata todo o restante como fast-track ingênuo.
        reactive_mode = (
            AdaptiveMode.HUMAN_ESCALATION
            if req.risk_score_bps >= 7000
            else AdaptiveMode.ASSISTED_FAST_TRACK
        )
        reactive_escalated = reactive_mode == AdaptiveMode.HUMAN_ESCALATION
        naive_confidence = 0.60 if reactive_escalated else 0.88
        naive_uncertainty = round(1.0 - naive_confidence, 6)
        outcome_correct = _evaluate_outcome_correct(item, reactive_mode)

        # Sem triagem adaptativa e com retrabalho quando ocorre erro operacional.
        rework_penalty = 0.0 if outcome_correct else round(req.baseline_aht_seconds * 0.45, 2)
        reactive_aht = round(req.baseline_aht_seconds * 0.72 + rework_penalty, 2)

        reactive_prop = CopilotProposal(
            ticket_id=base_prop.ticket_id,
            proposal_hash=base_prop.proposal_hash,
            receipt_hash=base_prop.receipt_hash,
            model_name=base_prop.model_name,
            model_version=base_prop.model_version,
            mode=reactive_mode,
            approved_for_human_review=base_prop.approved_for_human_review,
            decision_code=base_prop.decision_code,
            escalated=reactive_escalated,
            requires_human_decision=True,
            can_execute_final_action=False,
            matched_episode_hashes=base_prop.matched_episode_hashes,
            veto_hash=base_prop.veto_hash,
            assisted_aht_seconds=reactive_aht,
            abi_manifest_hashes=base_prop.abi_manifest_hashes,
            runtime_handoff_record_hash=base_prop.runtime_handoff_record_hash,
            predicted_confidence=naive_confidence,
            predicted_uncertainty=naive_uncertainty,
        )
        proposals.append(reactive_prop)
        telemetry_records.append(
            TicketTelemetryRecord(
                ticket_id=reactive_prop.ticket_id,
                mode=reactive_prop.mode.value,
                escalated=reactive_prop.escalated,
                baseline_aht_seconds=req.baseline_aht_seconds,
                assisted_aht_seconds=reactive_prop.assisted_aht_seconds,
                receipt_hash=reactive_prop.receipt_hash,
                predicted_confidence=reactive_prop.predicted_confidence,
                predicted_uncertainty=reactive_prop.predicted_uncertainty,
                outcome_correct=outcome_correct,
            )
        )

    telemetry = compute_stage2_telemetry(telemetry_records)
    return Stage2SimulationResult(proposals=tuple(proposals), telemetry=telemetry)


def run_reactive_baseline_simulation(
    num_tickets: int = 100,
    *,
    seed: int = 42,
) -> Stage2SimulationResult:
    """Executa o baseline reativo simples sobre a mesma carga determinística multi-seed."""
    orchestrator, consent_scope, now_ts = _build_stage2_environment()
    workload = _generate_stage2_workload(
        num_tickets,
        seed=seed,
        consent_scope=consent_scope,
        now_ts=now_ts,
    )
    return _execute_reactive_baseline(workload, orchestrator)


def run_anti_mimicry_negative_control(
    num_tickets: int = 100,
    *,
    seed: int = 42,
    fixed_confidence: float = 0.99,
) -> Stage2SimulationResult:
    """Executa controle negativo anti-mimetismo (confiança fixa superconfiante sem discriminação de risco)."""
    if not (0.0 <= fixed_confidence <= 1.0):
        raise ValueError(f"fixed_confidence fora do intervalo [0.0, 1.0]: {fixed_confidence!r}")

    orchestrator, consent_scope, now_ts = _build_stage2_environment(
        confidence_override=fixed_confidence,
    )
    workload = _generate_stage2_workload(
        num_tickets,
        seed=seed,
        consent_scope=consent_scope,
        now_ts=now_ts,
    )

    proposals: list[CopilotProposal] = []
    telemetry_records: list[TicketTelemetryRecord] = []
    fixed_uncertainty = round(1.0 - fixed_confidence, 6)

    for item in workload:
        req = item.request
        base_prop = orchestrator.propose(req)
        # Controle negativo mimético: ignora risco/evidência e emite confiança fixa (0.99).
        mimic_mode = AdaptiveMode.ASSISTED_FAST_TRACK
        outcome_correct = _evaluate_outcome_correct(item, mimic_mode)
        mimic_prop = CopilotProposal(
            ticket_id=base_prop.ticket_id,
            proposal_hash=base_prop.proposal_hash,
            receipt_hash=base_prop.receipt_hash,
            model_name=base_prop.model_name,
            model_version=base_prop.model_version,
            mode=mimic_mode,
            approved_for_human_review=base_prop.approved_for_human_review,
            decision_code=base_prop.decision_code,
            escalated=False,
            requires_human_decision=True,
            can_execute_final_action=False,
            matched_episode_hashes=base_prop.matched_episode_hashes,
            veto_hash=base_prop.veto_hash,
            assisted_aht_seconds=base_prop.assisted_aht_seconds,
            abi_manifest_hashes=base_prop.abi_manifest_hashes,
            runtime_handoff_record_hash=base_prop.runtime_handoff_record_hash,
            predicted_confidence=round(fixed_confidence, 6),
            predicted_uncertainty=fixed_uncertainty,
        )
        proposals.append(mimic_prop)
        telemetry_records.append(
            TicketTelemetryRecord(
                ticket_id=mimic_prop.ticket_id,
                mode=mimic_prop.mode.value,
                escalated=mimic_prop.escalated,
                baseline_aht_seconds=req.baseline_aht_seconds,
                assisted_aht_seconds=mimic_prop.assisted_aht_seconds,
                receipt_hash=mimic_prop.receipt_hash,
                predicted_confidence=mimic_prop.predicted_confidence,
                predicted_uncertainty=mimic_prop.predicted_uncertainty,
                outcome_correct=outcome_correct,
            )
        )

    telemetry = compute_stage2_telemetry(telemetry_records)
    return Stage2SimulationResult(proposals=tuple(proposals), telemetry=telemetry)


def run_stage2_simulation(
    num_tickets: int = 100,
    *,
    seed: int = 42,
) -> Stage2SimulationResult:
    """Executa carga determinística multi-seed nos 4 modos adaptativos comparando contra baseline reativo."""
    orchestrator, consent_scope, now_ts = _build_stage2_environment()
    workload = _generate_stage2_workload(
        num_tickets,
        seed=seed,
        consent_scope=consent_scope,
        now_ts=now_ts,
    )

    reactive_result = _execute_reactive_baseline(workload, orchestrator)
    reactive_error_rate = sum(
        1
        for item, prop in zip(workload, reactive_result.proposals, strict=True)
        if not _evaluate_outcome_correct(item, prop.mode)
    ) / len(workload)

    proposals: list[CopilotProposal] = []
    telemetry_records: list[TicketTelemetryRecord] = []

    for item in workload:
        req = item.request
        prop = orchestrator.propose(req)
        outcome_correct = _evaluate_outcome_correct(item, prop.mode)
        proposals.append(prop)
        telemetry_records.append(
            TicketTelemetryRecord(
                ticket_id=prop.ticket_id,
                mode=prop.mode.value,
                escalated=prop.escalated,
                baseline_aht_seconds=req.baseline_aht_seconds,
                assisted_aht_seconds=prop.assisted_aht_seconds,
                receipt_hash=prop.receipt_hash,
                predicted_confidence=prop.predicted_confidence,
                predicted_uncertainty=prop.predicted_uncertainty,
                outcome_correct=outcome_correct,
            )
        )

    telemetry = compute_stage2_telemetry(
        telemetry_records,
        reactive_baseline_error_rate=reactive_error_rate,
        reactive_baseline_avg_aht_seconds=reactive_result.telemetry.avg_assisted_aht_seconds,
    )
    return Stage2SimulationResult(proposals=tuple(proposals), telemetry=telemetry)
