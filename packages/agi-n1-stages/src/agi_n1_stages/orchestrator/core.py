"""Orquestração adaptativa N1 com 4 modos operacionais (Estágio 2).

Salvaguardas constitucionais:
- Consome apenas os ABIs publicados de `arkhe-chain/contracts/agi-n1/`, sem acoplar ao
  planejador HTN robótico de `arkhe-chain/cognition/arkhe-runtime/arkhe_runtime/orchestrator.py`.
- O copiloto NUNCA executa o efeito final da ação: emite apenas `CopilotProposal` com
  `can_execute_final_action = False`, exigindo revisão humana (`HumanDecision`) e portão on-chain.
- Qualquer indisponibilidade da memória episódica, política de consentimento ou plano de
  segurança falha fechada com `REJECTED_INDETERMINATE` ou `SAFETY_VETO`.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum

from agi_n1_stages.abi_client import AgiN1ABIRegistry
from agi_n1_stages.episodic import N1EpisodicReader
from agi_n1_stages.model_registry import ModelVersionRegistryClient
from agi_n1_stages.runtime_client import (
    RUNTIME_HANDOFF_ADMITTED_STATUS,
    CognitionHandoffRequest,
    RuntimeClientError,
    RuntimeEvidenceEnvelope,
    RuntimeHandoffPort,
    RuntimeHandoffRejectedError,
)
from agi_n1_stages.safety import N1SafetyPlaneGuard


class AdaptiveMode(StrEnum):
    """Os 4 modos operacionais adaptativos do copiloto AGI-N1 (Estágio 2)."""

    ASSISTED_FAST_TRACK = "ASSISTED_FAST_TRACK"
    GUIDED_DRAFT = "GUIDED_DRAFT"
    VERIFICATION_REQUIRED = "VERIFICATION_REQUIRED"
    HUMAN_ESCALATION = "HUMAN_ESCALATION"


@dataclass(frozen=True)
class N1TicketRequest:
    """Solicitação de atendimento N1 já sanitizada (sem PII bruto)."""

    ticket_id: str
    intent_category: str
    context_hash: str
    sanitized_payload: str
    action_type: str
    risk_score_bps: int
    evidence_coverage_bps: int
    pii_exposed: bool
    consent_scope: str
    baseline_aht_seconds: float
    timestamp: int


@dataclass(frozen=True)
class CopilotProposal:
    """Proposta emitida pelo copiloto N1; nunca executa o efeito final da ação."""

    ticket_id: str
    proposal_hash: str
    receipt_hash: str
    model_name: str
    model_version: str
    mode: AdaptiveMode
    approved_for_human_review: bool
    decision_code: str
    escalated: bool
    requires_human_decision: bool
    can_execute_final_action: bool
    matched_episode_hashes: tuple[str, ...]
    veto_hash: str | None
    assisted_aht_seconds: float
    abi_manifest_hashes: dict[str, str]
    runtime_handoff_record_hash: str | None = None


class N1AdaptiveOrchestrator:
    """Orquestrador adaptativo N1 (Estágio 2) desacoplado do planejador HTN genérico."""

    def __init__(
        self,
        *,
        episodic_reader: N1EpisodicReader,
        safety_plane: N1SafetyPlaneGuard,
        model_registry: ModelVersionRegistryClient,
        abi_registry: AgiN1ABIRegistry | None = None,
        model_name: str = "arkhe-agi-n1",
        runtime_client: RuntimeHandoffPort | None = None,
    ) -> None:
        self.episodic_reader = episodic_reader
        self.safety_plane = safety_plane
        self.model_registry = model_registry
        self.abi_registry = abi_registry or AgiN1ABIRegistry()
        self.abi_hashes = self.abi_registry.verify_stage_contracts()
        self.model_name = model_name
        self.runtime_client = runtime_client

    def fetch_runtime_evidence(
        self,
        digest: str,
        *,
        actor: str | None = None,
    ) -> RuntimeEvidenceEnvelope:
        """Consulta evidência no `arkhe-runtime` via porta opcional `runtime_client` (fail-closed)."""
        if self.runtime_client is None:
            raise RuntimeClientError(
                "FAIL_CLOSED: runtime_client não configurado em N1AdaptiveOrchestrator."
            )
        return self.runtime_client.get_evidence(digest, actor=actor)

    @staticmethod
    def select_mode(
        *,
        risk_score_bps: int,
        evidence_coverage_bps: int,
        finalized_episode_count: int,
        pii_exposed: bool,
    ) -> AdaptiveMode:
        """Seleciona determinísticamente um dos 4 modos adaptativos do Estágio 2."""
        if risk_score_bps >= 5000 or evidence_coverage_bps < 7500 or finalized_episode_count == 0:
            return AdaptiveMode.HUMAN_ESCALATION
        if pii_exposed or risk_score_bps >= 3200:
            return AdaptiveMode.VERIFICATION_REQUIRED
        if (
            risk_score_bps <= 2000
            and evidence_coverage_bps >= 9000
            and finalized_episode_count >= 2
        ):
            return AdaptiveMode.ASSISTED_FAST_TRACK
        return AdaptiveMode.GUIDED_DRAFT

    @staticmethod
    def estimate_assisted_aht(mode: AdaptiveMode, baseline_aht_seconds: float) -> float:
        """Calcula o AHT assistido esperado para cada modo operacional."""
        factors = {
            AdaptiveMode.ASSISTED_FAST_TRACK: 0.42,  # redução de 58%
            AdaptiveMode.GUIDED_DRAFT: 0.56,  # redução de 44%
            AdaptiveMode.VERIFICATION_REQUIRED: 0.68,  # redução de 32%
            AdaptiveMode.HUMAN_ESCALATION: 0.90,  # triagem prévia economiza ~10%
        }
        return round(baseline_aht_seconds * factors[mode], 2)

    def propose(self, request: N1TicketRequest) -> CopilotProposal:
        """Gera proposta N1 auditável para revisão humana sem nunca executar o efeito final."""
        active_version = self.model_registry.active_version_of(self.model_name)
        resolved = (
            self.model_registry.resolve(self.model_name, active_version) if active_version else None
        )
        if resolved is None:
            return self._build_rejected_proposal(
                request=request,
                model_version="",
                decision_code="REJECTED_INDETERMINATE",
                veto_hash=None,
                matched_episodes=(),
            )

        # 1. Consulta memória episódica finalizada on-chain (fail-closed se indisponível).
        episodic_res = self.episodic_reader.query_finalized_n1_episodes(
            intent_category=request.intent_category,
            consent_scope=request.consent_scope or None,
            limit=8,
        )
        if not episodic_res.available:
            return self._build_rejected_proposal(
                request=request,
                model_version=resolved.model_version,
                decision_code="REJECTED_INDETERMINATE",
                veto_hash=None,
                matched_episodes=(),
            )

        matched_hashes = tuple(ep.record_hash for ep in episodic_res.episodes)

        # 2. Avaliação obrigatória do plano de segurança (guarda de PII + consent_scope).
        safety = self.safety_plane.evaluate(
            context_hash=request.context_hash,
            action_type=request.action_type,
            payload=request.sanitized_payload,
            risk_score_bps=request.risk_score_bps,
            pii_exposed=request.pii_exposed,
            consent_scope=request.consent_scope,
            now_ts=request.timestamp,
        )
        if not safety.approved:
            return self._build_rejected_proposal(
                request=request,
                model_version=resolved.model_version,
                decision_code=safety.decision_code,
                veto_hash=safety.veto_hash,
                matched_episodes=matched_hashes,
            )

        # 3. Seleção determinística de um dos 4 modos adaptativos.
        mode = self.select_mode(
            risk_score_bps=request.risk_score_bps,
            evidence_coverage_bps=request.evidence_coverage_bps,
            finalized_episode_count=len(matched_hashes),
            pii_exposed=request.pii_exposed,
        )
        escalated = mode == AdaptiveMode.HUMAN_ESCALATION
        assisted_aht = self.estimate_assisted_aht(mode, request.baseline_aht_seconds)

        proposal_hash = self._compute_hash(
            "N1_PROPOSAL",
            {
                "ticket_id": request.ticket_id,
                "context_hash": request.context_hash,
                "model_name": self.model_name,
                "model_version": resolved.model_version,
                "mode": mode.value,
                "consent_scope": request.consent_scope,
                "matched_episodes": list(matched_hashes),
            },
        )
        receipt_hash = self._compute_hash(
            "N1_RECEIPT",
            {
                "proposal_hash": proposal_hash,
                "decision_code": "APPROVED",
                "mode": mode.value,
                "risk_score_bps": request.risk_score_bps,
                "evidence_coverage_bps": request.evidence_coverage_bps,
            },
        )

        runtime_handoff_record_hash: str | None = None
        if self.runtime_client is not None:
            evidence_refs = (
                matched_hashes if len(matched_hashes) >= 2 else (proposal_hash, receipt_hash)
            )
            handoff_req = CognitionHandoffRequest(
                module_id=self.model_name,
                module_version=resolved.model_version,
                input_digest=request.context_hash,
                output_digest=proposal_hash,
                evidence_refs=evidence_refs,
                execution_id=request.ticket_id,
                confidence_bps=min(max(request.evidence_coverage_bps, 0), 10_000),
            )
            try:
                handoff_resp = self.runtime_client.submit_cognition_handoff(handoff_req)
            except RuntimeHandoffRejectedError:
                return self._build_rejected_proposal(
                    request=request,
                    model_version=resolved.model_version,
                    decision_code="REJECTED_QUARANTINED",
                    veto_hash=None,
                    matched_episodes=matched_hashes,
                )
            except RuntimeClientError as exc:
                decision_code = (
                    "REJECTED_QUARANTINED" if exc.quarantined else "REJECTED_INDETERMINATE"
                )
                return self._build_rejected_proposal(
                    request=request,
                    model_version=resolved.model_version,
                    decision_code=decision_code,
                    veto_hash=None,
                    matched_episodes=matched_hashes,
                )
            if handoff_resp.status != RUNTIME_HANDOFF_ADMITTED_STATUS:
                return self._build_rejected_proposal(
                    request=request,
                    model_version=resolved.model_version,
                    decision_code="REJECTED_QUARANTINED",
                    veto_hash=None,
                    matched_episodes=matched_hashes,
                )
            runtime_handoff_record_hash = handoff_resp.record_hash

        return CopilotProposal(
            ticket_id=request.ticket_id,
            proposal_hash=proposal_hash,
            receipt_hash=receipt_hash,
            model_name=self.model_name,
            model_version=resolved.model_version,
            mode=mode,
            approved_for_human_review=True,
            decision_code="APPROVED",
            escalated=escalated,
            requires_human_decision=True,
            can_execute_final_action=False,
            matched_episode_hashes=matched_hashes,
            veto_hash=None,
            assisted_aht_seconds=assisted_aht,
            abi_manifest_hashes=dict(self.abi_hashes),
            runtime_handoff_record_hash=runtime_handoff_record_hash,
        )

    def _build_rejected_proposal(
        self,
        *,
        request: N1TicketRequest,
        model_version: str,
        decision_code: str,
        veto_hash: str | None,
        matched_episodes: tuple[str, ...],
    ) -> CopilotProposal:
        proposal_hash = self._compute_hash(
            "N1_PROPOSAL_REJECTED",
            {
                "ticket_id": request.ticket_id,
                "context_hash": request.context_hash,
                "decision_code": decision_code,
                "veto_hash": veto_hash,
            },
        )
        receipt_hash = self._compute_hash(
            "N1_RECEIPT_REJECTED",
            {
                "proposal_hash": proposal_hash,
                "decision_code": decision_code,
                "veto_hash": veto_hash,
            },
        )
        return CopilotProposal(
            ticket_id=request.ticket_id,
            proposal_hash=proposal_hash,
            receipt_hash=receipt_hash,
            model_name=self.model_name,
            model_version=model_version,
            mode=AdaptiveMode.HUMAN_ESCALATION,
            approved_for_human_review=False,
            decision_code=decision_code,
            escalated=True,
            requires_human_decision=True,
            can_execute_final_action=False,
            matched_episode_hashes=matched_episodes,
            veto_hash=veto_hash,
            assisted_aht_seconds=request.baseline_aht_seconds,
            abi_manifest_hashes=dict(self.abi_hashes),
        )

    @staticmethod
    def _compute_hash(domain: str, body: dict[str, object]) -> str:
        raw = json.dumps({"domain": domain, **body}, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        return "0x" + hashlib.sha256(raw).hexdigest()
