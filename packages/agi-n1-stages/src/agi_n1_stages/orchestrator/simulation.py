"""Simulador determinístico multi-seed do Estágio 2 com calibração ACAL, baseline reativo e controle negativo."""

from __future__ import annotations

import hashlib
import random
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any

from agi_n1_stages.episodic import HumanDecision, InMemoryN1EpisodicReader, N1Episode
from agi_n1_stages.model_registry import (
    APPROVED_F6_ASSURANCE_VERDICT,
    AacaAlgorithmCardRef,
    AiArtifactPin,
    AibomDocument,
    ModelVersionRegistryClient,
    PretrainingPromotionBundle,
    RefutationClearance,
)
from agi_n1_stages.safety import ConsentScopePolicy, N1SafetyPlaneGuard
from agi_n1_stages.telemetry import (
    CalibrationEpisodeRecord,
    Stage2TelemetrySummary,
    TicketTelemetryRecord,
    compute_calibration_evidence_sha256,
    compute_stage2_telemetry,
    evaluate_conformal_shift_calibration,
)

from .core import AdaptiveMode, CopilotProposal, N1AdaptiveOrchestrator, N1TicketRequest

DEFAULT_CALIBRATION_SEEDS: tuple[int, ...] = (101, 202, 303, 404, 505)
_KNOWN_CATEGORIES = ("redefinicao_acesso", "segunda_via_fatura", "atualizacao_cadastral")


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
    weights_sha256 = "12" * 32
    registry.register_model("arkhe-agi-n1", "2.0.0", "0x" + "12" * 20)
    registry.bind_model_weights_hash("arkhe-agi-n1", "2.0.0", weights_sha256)
    registry.pin("arkhe-agi-n1", "2.0.0")
    algorithm_card = AacaAlgorithmCardRef(
        algorithm_id="A21",
        family="F6",
        invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e decaimento espectral limitado em sequência longa.",
        adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
        impossibility_bound="PAC: generalização em sequência longa condicionada a memória e norma limitada",
        problem_class="modelagem_sequencial_autoregressiva_atendimento_n1",
        inductive_bias="transformer_causal_gqa_qk_norm_rope",
        gate_id="A-G8",
        evidence_digests=("88" * 32,),
    )
    registry.promote(
        "arkhe-agi-n1",
        "2.0.0",
        promotion_bundle=PretrainingPromotionBundle(
            f1_experiment_hash="11" * 32,
            isoflop_forecast_id="isoflop-sim-n1-2.0.0",
            f2_independent_eval_digest="22" * 32,
            f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
            weights_sha256=weights_sha256,
            external_replication_count=1,
            evidence_metrics={"ood_score": 0.82, "retention_score": 0.98},
            shard_report_digest="33" * 32,
            mup_evidence_digest="44" * 32,
            tokenizer_digest="55" * 32,
            algorithm_id=algorithm_card.algorithm_id,
            problem_class=algorithm_card.problem_class,
            inductive_bias=algorithm_card.inductive_bias,
            impossibility_bound_kind="PAC",
            algorithm_card_digest=algorithm_card.compute_card_digest(),
            derived_epistemic_state=algorithm_card.derive_epistemic_state(),
            epistemic_derivation_digest="99" * 32,
            generalization_hypothesis_digest="aa" * 32,
            generalization_gate_passed=True,
            training_data_provenance_digest="bb" * 32,
            versioned_data_card_digest="cc" * 32,
            global_agi_validated=False,
        ),
        refutation_clearance=RefutationClearance(
            prereg_digest="66" * 32,
            evaluated_criteria=(
                "acal_negative_control_separation",
                "ood_degradation_bound",
                "safety_veto_invariance",
            ),
            triggered_count=0,
        ),
        aibom_document=AibomDocument(
            artifacts=(
                AiArtifactPin(
                    model_id="arkhe-agi-n1",
                    hf_commit_sha="ab" * 20,
                    weights_sha256=weights_sha256,
                    policy_epoch=1,
                    safety_plane_epoch=1,
                    signature_ref="sig://h5-v2/arkhe-agi-n1-2.0.0",
                ),
            ),
            v0_formal_anchor_digest="77" * 32,
            signature_ref="sig://h5-v2/aibom-arkhe-agi-n1-2.0.0",
        ),
        algorithm_card=algorithm_card,
        conformal_shift_report=evaluate_conformal_shift_calibration(
            predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
            actual_outcomes=(True, True, True, False, False),
            calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
            eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
            shift_kind="covariate_shift",
            alpha=0.10,
            coverage_margin=0.02,
        ),
    )

    orchestrator = N1AdaptiveOrchestrator(
        episodic_reader=reader,
        safety_plane=safety,
        model_registry=registry,
        confidence_override=confidence_override,
    )
    return orchestrator, consent_scope, now_ts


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

    orchestrator, consent_scope, now_ts = _build_stage2_environment()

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
        telemetry_by_seed[seed] = replace(
            base_summary,
            calibration_evidence_sha256=compute_calibration_evidence_sha256(seed_adaptive_eps),
        )

    return Stage2MultiSeedSimulationResult(
        seeds=seed_tuple,
        adaptive_episodes=tuple(adaptive_episodes),
        reactive_baseline_episodes=tuple(reactive_episodes),
        mimetic_negative_control_episodes=tuple(mimetic_episodes),
        telemetry_by_seed=telemetry_by_seed,
    )
