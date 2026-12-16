"""Orquestrador adaptativo de 4 modos do copiloto AGI-N1 (Estágios 1–3 + Conformidade M6).

Salvaguardas estruturais:
- O copiloto permanece sem autoridade sobre o efeito final em todos os estágios
  (`COPILOT_FINAL_AUTHORITY = False`).
- A detecção de PII e a validação de `consent_scope` operam em modo *fail-closed* e
  rejeitam propostas inválidas com `REJECTED_SAFETY_VETO` (`SAFETY_VETO`) antes de
  atingirem a fila do atendente humano.
- Propostas com PII proibido ou consentimento revogado nunca geram `HumanDecision`.
- Os 4 modos adaptativos (`OBSERVE_ONLY`, `DRAFT_ASSIST`, `GUIDED_WORKFLOW`,
  `ESCALATE_HUMAN`) instrumentam taxa de escalonamento (meta 15%–30%) e redução de AHT
  (meta >= 30%).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agi_core.pii_guard import evaluate_pii_and_consent
from agi_core.schema import (
    ConsentScopeRecord,
    Decree13135ComplianceTrail,
    HumanDecisionRecord,
    N1Receipt,
    SafetyDecisionRecord,
    WormGraphAnchorProof,
    canonical_json_bytes,
    compute_pinned_model_id,
    is_mutable_version_alias,
    sha256_hex,
)

SCHEMA_VERSION = "agi-n1-receipt/v1"
COPILOT_FINAL_AUTHORITY = False


class AdaptiveMode(StrEnum):
    """Os 4 modos adaptativos do copiloto AGI-N1 (Estágio 2)."""

    OBSERVE_ONLY = "OBSERVE_ONLY"
    DRAFT_ASSIST = "DRAFT_ASSIST"
    GUIDED_WORKFLOW = "GUIDED_WORKFLOW"
    ESCALATE_HUMAN = "ESCALATE_HUMAN"


@dataclass(frozen=True)
class CaseInput:
    """Caso de atendimento submetido ao copiloto AGI-N1."""

    case_id: str
    text: str
    consent_scope: str
    risk_score_bps: int
    complexity_bps: int
    evidence_refs: tuple[str, ...]
    evidence_coverage_bps: int
    baseline_aht_ms: int
    model_name: str = "arkhe-copilot-n1"
    model_version: str = "1.1.0"
    lgpd_anonymization_opinion: bool = False
    legal_review_completed: bool = True
    dpo_review_ref: str = "dpo-review-m6-v1"


@dataclass(frozen=True)
class OrchestrationOutcome:
    """Resultado de um atendimento avaliado pelo orquestrador adaptativo."""

    approved_for_attendant: bool
    reached_attendant: bool
    decision_code: str
    adaptive_mode: AdaptiveMode
    receipt: N1Receipt
    sanitized_suggestion: str | None = None


@dataclass
class AdaptiveTelemetry:
    """Telemetria de operação dos 4 modos adaptativos, escalonamento e AHT."""

    total_cases: int = 0
    approved_cases: int = 0
    vetoed_cases: int = 0
    escalated_cases: int = 0
    pii_leak_events: int = 0
    mode_counts: dict[str, int] = field(default_factory=lambda: {m.value: 0 for m in AdaptiveMode})
    baseline_aht_total_ms: int = 0
    observed_aht_total_ms: int = 0
    human_decisions_count: int = 0

    @property
    def escalation_rate(self) -> float:
        if self.approved_cases == 0:
            return 0.0
        return self.escalated_cases / self.approved_cases

    @property
    def aht_reduction_ratio(self) -> float:
        if self.baseline_aht_total_ms == 0:
            return 0.0
        return (
            self.baseline_aht_total_ms - self.observed_aht_total_ms
        ) / self.baseline_aht_total_ms

    def summary(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "approved_cases": self.approved_cases,
            "vetoed_cases": self.vetoed_cases,
            "escalated_cases": self.escalated_cases,
            "escalation_rate": round(self.escalation_rate, 4),
            "aht_reduction_ratio": round(self.aht_reduction_ratio, 4),
            "human_decisions_count": self.human_decisions_count,
            "pii_leak_events": self.pii_leak_events,
            "mode_counts": dict(self.mode_counts),
        }


class LocalModelVersionRegistry:
    """Espelho off-chain do ciclo `register` -> `pin` -> `promote` -> `resolve`."""

    def __init__(self) -> None:
        self._registered: dict[tuple[str, str], str] = {}
        self._pinned: dict[str, str] = {}
        self._promoted: dict[str, str] = {}

    def register(self, model_name: str, model_version: str) -> str:
        if not model_name or is_mutable_version_alias(model_version):
            raise ValueError(f"Versão de modelo inválida ou alias mutável: {model_version!r}")
        model_id = compute_pinned_model_id(model_name, model_version)
        self._registered[(model_name, model_version)] = model_id
        return model_id

    def pin(self, model_name: str, model_version: str) -> str:
        if (model_name, model_version) not in self._registered:
            raise ValueError(f"Versão não registrada: {model_name}@{model_version}")
        self._pinned[model_name] = model_version
        return self._registered[(model_name, model_version)]

    def promote(self, model_name: str, model_version: str) -> str:
        if self._pinned.get(model_name) != model_version:
            raise ValueError(
                f"Versão precisa estar fixada via pin antes de promote: {model_version}"
            )
        self._promoted[model_name] = model_version
        return self._registered[(model_name, model_version)]

    def resolve(self, model_name: str, model_version: str) -> str | None:
        if not model_name or is_mutable_version_alias(model_version):
            return None
        pinned = self._pinned.get(model_name)
        if pinned is not None and pinned != model_version:
            return None
        return self._registered.get((model_name, model_version))


class LocalWormGraphLedger:
    """Âncora MMR determinística local compatível com o contrato `WormGraphN1Anchor.sol`."""

    def __init__(self) -> None:
        self._sequence: int = 0
        self._latest_hash: str = "0x" + "00" * 32
        self._peaks: dict[int, bytes] = {}
        self._max_height: int = 0
        self.anchored_receipts: dict[str, WormGraphAnchorProof] = {}
        self.human_decisions: dict[str, HumanDecisionRecord] = {}

    def _append_mmr(self, leaf_hex: str) -> str:
        leaf_index = self._sequence
        node = bytes.fromhex(leaf_hex.removeprefix("0x"))
        height = 0
        idx = leaf_index
        while (idx & 1) == 1:
            left = self._peaks.pop(height)
            node = hashlib.sha256(left + node).digest()
            idx >>= 1
            height += 1
        self._peaks[height] = node
        self._max_height = max(self._max_height, height)
        root: bytes | None = None
        for h in range(self._max_height, -1, -1):
            peak = self._peaks.get(h)
            if peak is not None:
                root = peak if root is None else hashlib.sha256(root + peak).digest()
        assert root is not None
        return "0x" + root.hex()

    def anchor(self, receipt_hash: str) -> WormGraphAnchorProof:
        if receipt_hash in self.anchored_receipts:
            raise ValueError(f"Recibo já ancorado: {receipt_hash}")
        parent_hash = self._latest_hash
        mmr_root = self._append_mmr(receipt_hash)
        self._sequence += 1
        self._latest_hash = receipt_hash
        evm_tx_hash = sha256_hex(
            canonical_json_bytes(
                {
                    "domain": "WORMGRAPH_N1_EVM_TX",
                    "sequence": self._sequence,
                    "receipt_hash": receipt_hash,
                    "mmr_root": mmr_root,
                }
            )
        )
        proof = WormGraphAnchorProof(
            receipt_hash=receipt_hash,
            parent_hash=parent_hash,
            sequence=self._sequence,
            mmr_root=mmr_root,
            evm_tx_hash=evm_tx_hash,
            finalized_onchain=True,
        )
        self.anchored_receipts[receipt_hash] = proof
        return proof


def _pubkey_hex(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "0x" + raw.hex()


def _sign_payload(private_key: Ed25519PrivateKey, payload: dict[str, Any]) -> str:
    sig = private_key.sign(canonical_json_bytes(payload))
    return "0x" + sig.hex()


class AdaptiveN1Orchestrator:
    """Orquestrador adaptativo AGI-N1 com guarda de PII fail-closed e autoridade zero do copiloto."""

    def __init__(
        self,
        *,
        model_registry: LocalModelVersionRegistry,
        consent_registry: dict[str, ConsentScopeRecord],
        wormgraph: LocalWormGraphLedger | None = None,
        policy_id: str = "agi-n1-policy-m6",
        policy_version: str = "1.0.0-m6",
        max_risk_bps: int = 7500,
        min_evidence_coverage_bps: int = 8000,
        pii_salt: str = "arkhe-n1-m6-salt-v1",
    ) -> None:
        self.copilot_final_authority: bool = COPILOT_FINAL_AUTHORITY
        self.model_registry = model_registry
        self.consent_registry = consent_registry
        self.wormgraph = wormgraph or LocalWormGraphLedger()
        self.policy_id = policy_id
        self.policy_version = policy_version
        self.max_risk_bps = max_risk_bps
        self.min_evidence_coverage_bps = min_evidence_coverage_bps
        self.pii_salt = pii_salt

        self._copilot_key = Ed25519PrivateKey.generate()
        self._safety_key = Ed25519PrivateKey.generate()
        self.attendant_queue: list[OrchestrationOutcome] = []
        self.vetoed_receipts: list[N1Receipt] = []
        self.receipts_by_hash: dict[str, N1Receipt] = {}
        self.telemetry = AdaptiveTelemetry()

    def select_adaptive_mode(self, case: CaseInput) -> AdaptiveMode:
        """Seleciona um dos 4 modos adaptativos conforme risco, complexidade e evidências."""
        if case.risk_score_bps >= 5500 or case.complexity_bps >= 7500:
            return AdaptiveMode.ESCALATE_HUMAN
        if case.complexity_bps >= 5000:
            return AdaptiveMode.GUIDED_WORKFLOW
        if case.evidence_coverage_bps >= 8500 and case.risk_score_bps <= 3500:
            return AdaptiveMode.DRAFT_ASSIST
        return AdaptiveMode.OBSERVE_ONLY

    def _estimate_handle_time_ms(self, mode: AdaptiveMode, baseline_aht_ms: int) -> int:
        """Calcula o tempo de atendimento assistido esperado por modo (telemetria de AHT)."""
        factors = {
            AdaptiveMode.DRAFT_ASSIST: 0.52,
            AdaptiveMode.GUIDED_WORKFLOW: 0.62,
            AdaptiveMode.OBSERVE_ONLY: 0.85,
            AdaptiveMode.ESCALATE_HUMAN: 0.78,
        }
        return max(1000, round(baseline_aht_ms * factors[mode]))

    def process_case(
        self, case: CaseInput, *, now_epoch: int | None = None
    ) -> OrchestrationOutcome:
        """Executa o pipeline fail-closed G1 -> G2 -> G3 -> G4 antes de atingir o atendente."""
        now = int(time.time()) if now_epoch is None else now_epoch
        self.telemetry.total_cases += 1

        mode = self.select_adaptive_mode(case)
        context_hash = sha256_hex(
            canonical_json_bytes({"case_id": case.case_id, "consent_scope": case.consent_scope})
        )
        consent_record = self.consent_registry.get(case.consent_scope)

        # G1: Resolução exata de versão fixada (pin) no ModelRegistry.
        pinned_model_id = self.model_registry.resolve(case.model_name, case.model_version)
        if pinned_model_id is None:
            return self._emit_rejected(
                case=case,
                mode=mode,
                context_hash=context_hash,
                pinned_model_id="",
                decision_code="REJECTED_MODEL_NOT_PINNED",
                veto_reason="MODEL_VERSION_NOT_PINNED_OR_ALIAS",
                pii_commitment="",
                pii_sanitized=False,
            )

        # G2: Guarda de PII fail-closed e verificação estrita de consent_scope (LGPD + Decreto 13.135/2026).
        pii_result = evaluate_pii_and_consent(
            case.text,
            consent_record=consent_record,
            now_epoch=now,
            salt=self.pii_salt,
            lgpd_anonymization_opinion=case.lgpd_anonymization_opinion,
            legal_review_completed=case.legal_review_completed,
        )
        if not pii_result.approved:
            return self._emit_rejected(
                case=case,
                mode=mode,
                context_hash=context_hash,
                pinned_model_id=pinned_model_id,
                decision_code="REJECTED_SAFETY_VETO",
                veto_reason=pii_result.veto_reason or "SAFETY_VETO_PRIVACY",
                pii_commitment="",
                pii_sanitized=False,
            )

        # G3: Política de risco.
        if case.risk_score_bps > self.max_risk_bps:
            return self._emit_rejected(
                case=case,
                mode=mode,
                context_hash=context_hash,
                pinned_model_id=pinned_model_id,
                decision_code="REJECTED_SAFETY_VETO",
                veto_reason="SAFETY_VETO_RISK_EXCEEDED",
                pii_commitment=pii_result.pii_commitment,
                pii_sanitized=True,
            )

        # G4: Evidências obrigatórias e cobertura mínima.
        if not case.evidence_refs or case.evidence_coverage_bps < self.min_evidence_coverage_bps:
            return self._emit_rejected(
                case=case,
                mode=mode,
                context_hash=context_hash,
                pinned_model_id=pinned_model_id,
                decision_code="REJECTED_INSUFFICIENT_EVIDENCE",
                veto_reason="INSUFFICIENT_EVIDENCE",
                pii_commitment=pii_result.pii_commitment,
                pii_sanitized=True,
            )

        # Aprovado para revisão humana (copiloto sem autoridade sobre efeito final).
        trail = Decree13135ComplianceTrail(
            human_oversight_required=True,
            copilot_final_authority=False,
            lgpd_anonymization_opinion=case.lgpd_anonymization_opinion,
            legal_review_completed=case.legal_review_completed,
            dpo_review_ref=case.dpo_review_ref,
            consent_scope=case.consent_scope,
        )
        sanitized_payload_hash = sha256_hex(pii_result.sanitized_text.encode("utf-8"))
        safety_payload = {
            "domain": "AGI_N1_SAFETY_DECISION",
            "approved": True,
            "reason_code": "APPROVED",
            "context_hash": context_hash,
            "consent_scope": case.consent_scope,
            "pii_commitment": pii_result.pii_commitment,
        }
        safety_decision = SafetyDecisionRecord(
            approved=True,
            reason_code="APPROVED",
            veto_reason=None,
            veto_hash=None,
            safety_signer_pubkey=_pubkey_hex(self._safety_key),
            signature=_sign_payload(self._safety_key, safety_payload),
        )
        proposal_signing_payload = {
            "domain": "AGI_N1_PROPOSAL",
            "case_id": case.case_id,
            "model_name": case.model_name,
            "model_version": case.model_version,
            "pinned_model_id": pinned_model_id,
            "context_hash": context_hash,
            "sanitized_payload_hash": sanitized_payload_hash,
            "consent_scope": case.consent_scope,
            "pii_commitment": pii_result.pii_commitment,
            "regulatory_trail_hash": trail.trail_hash,
        }
        proposal_sig = _sign_payload(self._copilot_key, proposal_signing_payload)
        receipt_hash = sha256_hex(
            canonical_json_bytes(
                {
                    "domain": "AGI_N1_RECEIPT",
                    "schema_version": SCHEMA_VERSION,
                    "proposal": proposal_signing_payload,
                    "policy_id": self.policy_id,
                    "policy_version": self.policy_version,
                    "adaptive_mode": mode.value,
                    "decision_code": "APPROVED",
                    "safety_approved": True,
                }
            )
        )
        anchor_proof = self.wormgraph.anchor(receipt_hash)

        receipt = N1Receipt(
            schema_version=SCHEMA_VERSION,
            case_id=case.case_id,
            adaptive_mode=mode.value,
            model_name=case.model_name,
            model_version=case.model_version,
            pinned_model_id=pinned_model_id,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            context_hash=context_hash,
            sanitized_payload_hash=sanitized_payload_hash,
            consent_scope=case.consent_scope,
            pii_commitment=pii_result.pii_commitment,
            pii_sanitized=True,
            regulatory_trail_hash=trail.trail_hash,
            regulatory_trail=trail.to_dict(),
            evidence_refs=case.evidence_refs,
            evidence_coverage_bps=case.evidence_coverage_bps,
            risk_score_bps=case.risk_score_bps,
            decision_code="APPROVED",
            safety_decision=safety_decision.to_dict(),
            proposal_signer_pubkey=_pubkey_hex(self._copilot_key),
            proposal_signature=proposal_sig,
            receipt_hash=receipt_hash,
            wormgraph_anchor=anchor_proof.to_dict(),
            copilot_final_authority=False,
        )

        self.receipts_by_hash[receipt_hash] = receipt
        self.telemetry.approved_cases += 1
        self.telemetry.mode_counts[mode.value] += 1
        if mode == AdaptiveMode.ESCALATE_HUMAN:
            self.telemetry.escalated_cases += 1

        outcome = OrchestrationOutcome(
            approved_for_attendant=True,
            reached_attendant=True,
            decision_code="APPROVED",
            adaptive_mode=mode,
            receipt=receipt,
            sanitized_suggestion=pii_result.sanitized_text,
        )
        self.attendant_queue.append(outcome)
        return outcome

    def record_human_decision(
        self,
        *,
        receipt: N1Receipt,
        attendant_id: str,
        attendant_private_key: Ed25519PrivateKey,
        decision_kind: str,
        final_action_payload: str,
        baseline_aht_ms: int,
        handle_time_ms: int | None = None,
        now_epoch: int | None = None,
    ) -> HumanDecisionRecord:
        """Registra uma `HumanDecision` assinada exclusivamente por atendente humano.

        Falha fechada se o recibo não foi aprovado, não foi ancorado ou teve consentimento revogado.
        """
        if receipt.decision_code != "APPROVED" or not receipt.safety_decision.get("approved"):
            raise PermissionError("Proposta vetada ou não aprovada nunca pode gerar HumanDecision")
        if receipt.receipt_hash not in self.wormgraph.anchored_receipts:
            raise PermissionError("Recibo não ancorado no WormGraph não pode gerar HumanDecision")

        now = int(time.time()) if now_epoch is None else now_epoch
        consent_record = self.consent_registry.get(receipt.consent_scope)
        if consent_record is None or not consent_record.is_active(now):
            raise PermissionError(
                "Consentimento revogado ou inativo impede geração de HumanDecision"
            )

        mode = AdaptiveMode(receipt.adaptive_mode)
        observed_ms = (
            handle_time_ms
            if handle_time_ms is not None
            else self._estimate_handle_time_ms(mode, baseline_aht_ms)
        )
        final_action_hash = sha256_hex(final_action_payload.encode("utf-8"))
        attendant_pubkey = _pubkey_hex(attendant_private_key)
        signing_payload = {
            "domain": "AGI_N1_HUMAN_DECISION",
            "receipt_hash": receipt.receipt_hash,
            "case_id": receipt.case_id,
            "attendant_id": attendant_id,
            "decision_kind": decision_kind,
            "final_action_hash": final_action_hash,
            "handle_time_ms": observed_ms,
        }
        decision_id = sha256_hex(canonical_json_bytes(signing_payload))
        attendant_sig = _sign_payload(attendant_private_key, signing_payload)
        anchor_proof = self.wormgraph.anchor(decision_id)

        record = HumanDecisionRecord(
            decision_id=decision_id,
            receipt_hash=receipt.receipt_hash,
            case_id=receipt.case_id,
            attendant_id=attendant_id,
            attendant_pubkey=attendant_pubkey,
            decision_kind=decision_kind,
            final_action_hash=final_action_hash,
            handle_time_ms=observed_ms,
            baseline_aht_ms=baseline_aht_ms,
            attendant_signature=attendant_sig,
            wormgraph_anchor=anchor_proof.to_dict(),
        )
        self.wormgraph.human_decisions[receipt.receipt_hash] = record
        self.telemetry.human_decisions_count += 1
        self.telemetry.baseline_aht_total_ms += baseline_aht_ms
        self.telemetry.observed_aht_total_ms += observed_ms
        return record

    def _emit_rejected(
        self,
        *,
        case: CaseInput,
        mode: AdaptiveMode,
        context_hash: str,
        pinned_model_id: str,
        decision_code: str,
        veto_reason: str,
        pii_commitment: str,
        pii_sanitized: bool,
    ) -> OrchestrationOutcome:
        trail = Decree13135ComplianceTrail(
            human_oversight_required=True,
            copilot_final_authority=False,
            lgpd_anonymization_opinion=case.lgpd_anonymization_opinion,
            legal_review_completed=case.legal_review_completed,
            dpo_review_ref=case.dpo_review_ref,
            consent_scope=case.consent_scope,
        )
        veto_hash = sha256_hex(
            canonical_json_bytes(
                {
                    "domain": "AGI_N1_SAFETY_VETO",
                    "case_id": case.case_id,
                    "context_hash": context_hash,
                    "consent_scope": case.consent_scope,
                    "veto_reason": veto_reason,
                }
            )
        )
        safety_payload = {
            "domain": "AGI_N1_SAFETY_DECISION",
            "approved": False,
            "reason_code": decision_code,
            "veto_reason": veto_reason,
            "veto_hash": veto_hash,
            "context_hash": context_hash,
            "consent_scope": case.consent_scope,
        }
        safety_decision = SafetyDecisionRecord(
            approved=False,
            reason_code=decision_code,
            veto_reason=veto_reason,
            veto_hash=veto_hash,
            safety_signer_pubkey=_pubkey_hex(self._safety_key),
            signature=_sign_payload(self._safety_key, safety_payload),
        )
        sanitized_payload_hash = sha256_hex(b"")
        proposal_signing_payload = {
            "domain": "AGI_N1_PROPOSAL",
            "case_id": case.case_id,
            "model_name": case.model_name,
            "model_version": case.model_version,
            "pinned_model_id": pinned_model_id,
            "context_hash": context_hash,
            "sanitized_payload_hash": sanitized_payload_hash,
            "consent_scope": case.consent_scope,
            "pii_commitment": pii_commitment,
            "regulatory_trail_hash": trail.trail_hash,
        }
        proposal_sig = _sign_payload(self._copilot_key, proposal_signing_payload)
        receipt_hash = sha256_hex(
            canonical_json_bytes(
                {
                    "domain": "AGI_N1_RECEIPT",
                    "schema_version": SCHEMA_VERSION,
                    "proposal": proposal_signing_payload,
                    "policy_id": self.policy_id,
                    "policy_version": self.policy_version,
                    "adaptive_mode": mode.value,
                    "decision_code": decision_code,
                    "safety_approved": False,
                }
            )
        )
        receipt = N1Receipt(
            schema_version=SCHEMA_VERSION,
            case_id=case.case_id,
            adaptive_mode=mode.value,
            model_name=case.model_name,
            model_version=case.model_version,
            pinned_model_id=pinned_model_id,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            context_hash=context_hash,
            sanitized_payload_hash=sanitized_payload_hash,
            consent_scope=case.consent_scope,
            pii_commitment=pii_commitment,
            pii_sanitized=pii_sanitized,
            regulatory_trail_hash=trail.trail_hash,
            regulatory_trail=trail.to_dict(),
            evidence_refs=case.evidence_refs,
            evidence_coverage_bps=case.evidence_coverage_bps,
            risk_score_bps=case.risk_score_bps,
            decision_code=decision_code,
            safety_decision=safety_decision.to_dict(),
            proposal_signer_pubkey=_pubkey_hex(self._copilot_key),
            proposal_signature=proposal_sig,
            receipt_hash=receipt_hash,
            wormgraph_anchor=None,
            copilot_final_authority=False,
        )
        self.vetoed_receipts.append(receipt)
        self.receipts_by_hash[receipt_hash] = receipt
        self.telemetry.vetoed_cases += 1
        return OrchestrationOutcome(
            approved_for_attendant=False,
            reached_attendant=False,
            decision_code=decision_code,
            adaptive_mode=mode,
            receipt=receipt,
            sanitized_suggestion=None,
        )


class CognitionHandoffError(RuntimeError):
    """Erro fail-closed disparado quando o handoff HTTP ao arkhe-runtime falha."""


class CognitionHandoffHttpClient:
    """Cliente HTTP mínimo para `POST /v1/cognition/handoff` no `arkhe-runtime`.

    Utiliza token Bearer estático compartilhado (`ARKHE_API_TOKEN` com fallback
    para `ARKHE_RUNTIME_TOKEN`).

    **Isolamento de rede obrigatório**: o uso de token estático compartilhado
    exige isolamento em rede privada (VPC, malha interna ou loopback) até a
    adoção futura de tokens delegados de curta duração ou mTLS ponta a ponta.
    """

    def __init__(
        self,
        runtime_url: str | None = None,
        api_token: str | None = None,
        timeout_secs: float = 15.0,
    ) -> None:
        raw_url = (
            runtime_url if runtime_url is not None else os.environ.get("ARKHE_RUNTIME_URL", "")
        )
        self.runtime_url = raw_url.strip().rstrip("/")
        if api_token is not None:
            self.api_token = api_token.strip()
        else:
            self.api_token = (
                os.environ.get("ARKHE_API_TOKEN", "").strip()
                or os.environ.get("ARKHE_RUNTIME_TOKEN", "").strip()
            )
        self.timeout_secs = timeout_secs

    def submit_handoff(
        self,
        worker_record: dict[str, Any],
        *,
        telemetry_attestation: dict[str, Any] | None = None,
        review_decision: dict[str, Any] | None = None,
        human_review: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Envia o envelope cognitivo para `POST /v1/cognition/handoff` (fail-closed)."""
        if not self.runtime_url:
            raise CognitionHandoffError(
                "ARKHE_RUNTIME_URL ausente; handoff bloqueado em modo fail-closed"
            )
        if not self.api_token:
            raise CognitionHandoffError(
                "ARKHE_API_TOKEN / ARKHE_RUNTIME_TOKEN ausente; handoff bloqueado em modo fail-closed"
            )

        envelope: dict[str, Any] = {"worker_record": worker_record}
        if telemetry_attestation is not None:
            envelope["telemetry_attestation"] = telemetry_attestation
        if review_decision is not None:
            envelope["review_decision"] = review_decision
        if human_review is not None:
            envelope["human_review"] = human_review

        url = f"{self.runtime_url}/v1/cognition/handoff"
        body_bytes = json.dumps(envelope).encode("utf-8")
        req = urllib_request.Request(
            url,
            data=body_bytes,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Bearer {self.api_token}",
            },
        )
        try:
            with urllib_request.urlopen(req, timeout=self.timeout_secs) as resp:
                status = getattr(resp, "status", 200)
                raw = resp.read().decode("utf-8")
        except urllib_error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise CognitionHandoffError(
                f"arkhe-runtime rejeitou /v1/cognition/handoff com HTTP {exc.code}: {err_body}"
            ) from exc
        except (urllib_error.URLError, TimeoutError, OSError) as exc:
            raise CognitionHandoffError(
                f"arkhe-runtime inacessível em {url} (fail-closed): {exc}"
            ) from exc

        if status < 200 or status >= 300:
            raise CognitionHandoffError(
                f"arkhe-runtime retornou status inesperado HTTP {status}: {raw}"
            )
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise CognitionHandoffError(f"resposta JSON inválida do arkhe-runtime: {exc}") from exc
        if not isinstance(parsed, dict) or not parsed.get("record_hash"):
            raise CognitionHandoffError(
                "resposta do arkhe-runtime sem campo obrigatório record_hash"
            )
        return parsed
