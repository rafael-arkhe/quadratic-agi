"""Simulador determinístico do Estágio 2 validando os 4 modos adaptativos, escalonamento (15%–30%) e AHT (>= 30%)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from agi_core.episodic import HumanDecision, InMemoryN1EpisodicReader, N1Episode
from agi_core.model_registry import ModelVersionRegistryClient
from agi_core.safety import ConsentScopePolicy, N1SafetyPlaneGuard
from agi_core.telemetry import (
    Stage2TelemetrySummary,
    TicketTelemetryRecord,
    compute_stage2_telemetry,
)

from .orchestrator import CopilotProposal, N1AdaptiveOrchestrator, N1TicketRequest


@dataclass(frozen=True)
class Stage2SimulationResult:
    """Resultado completo e auditável da simulação do Estágio 2."""

    proposals: tuple[CopilotProposal, ...]
    telemetry: Stage2TelemetrySummary


def _hash_hex(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def run_stage2_simulation(num_tickets: int = 100) -> Stage2SimulationResult:
    """Executa uma carga determinística de atendimentos N1 cobrindo todos os 4 modos adaptativos."""
    if num_tickets < 20:
        raise ValueError(
            "num_tickets deve ser >= 20 para exercitar todos os 4 modos adaptativos"
        )

    now_ts = 1_760_000_000
    consent_scope = "consent-n1-atendimento-v1"

    # 1. Popula episódios finalizados on-chain no WormGraph para 3 categorias conhecidas.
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

    # 2. Configura SafetyPlane Estágio 3 com consent_scope válido.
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

    # 3. Configura ModelVersionRegistry com versão exata fixada e promovida.
    registry = ModelVersionRegistryClient()
    registry.register_model("arkhe-agi-n1", "2.0.0", "0x" + "12" * 20)
    registry.pin("arkhe-agi-n1", "2.0.0")
    registry.promote("arkhe-agi-n1", "2.0.0")

    orchestrator = N1AdaptiveOrchestrator(
        episodic_reader=reader,
        safety_plane=safety,
        model_registry=registry,
    )

    # 4. Distribuição determinística realista:
    #    - 40% ASSISTED_FAST_TRACK (baixo risco, alta cobertura, >=2 episódios)
    #    - 25% GUIDED_DRAFT (risco moderado)
    #    - 15% VERIFICATION_REQUIRED (risco elevado ou metadado PII sob consentimento)
    #    - 20% HUMAN_ESCALATION (risco alto ou categoria inédita sem episódio finalizado)
    proposals: list[CopilotProposal] = []
    telemetry_records: list[TicketTelemetryRecord] = []

    for i in range(num_tickets):
        bucket = i % 20
        if bucket < 8:  # 40%
            cat = "redefinicao_acesso"
            risk = 1400
            cov = 9500
            pii = False
            action = "N1_TICKET_SUGGESTION"
        elif bucket < 13:  # 25%
            cat = "segunda_via_fatura"
            risk = 2600
            cov = 8800
            pii = False
            action = "N1_TICKET_SUGGESTION"
        elif bucket < 16:  # 15%
            cat = "atualizacao_cadastral"
            risk = 3600
            cov = 8600
            pii = True
            action = "N1_TICKET_SUGGESTION"
        else:  # 20%
            cat = (
                "contestacao_fraude_complexa"
                if bucket % 2 == 0
                else "atualizacao_cadastral"
            )
            risk = 5800
            cov = 7000
            pii = False
            action = "N1_TICKET_ESCALATION"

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
