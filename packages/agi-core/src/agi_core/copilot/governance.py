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
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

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


FEDERATION_PROTOCOL_VERSION = "arkhe.federation.v1"
_DOMAIN_WORK_INTENT = b"AKG:FEDERATION:WORKINTENT:v1\0"
_DOMAIN_HOST_TELEMETRY = b"AKG:FEDERATION:HOST-TELEMETRY:v1\0"


def _push_len_prefixed(buf: bytearray, data: bytes) -> None:
    buf.extend(len(data).to_bytes(4, "big"))
    buf.extend(data)


def _push_str(buf: bytearray, text: str) -> None:
    _push_len_prefixed(buf, text.encode("utf-8"))


def _push_u64(buf: bytearray, value: int) -> None:
    buf.extend(int(value).to_bytes(8, "big", signed=False))


def _push_i64(buf: bytearray, value: int) -> None:
    buf.extend(int(value).to_bytes(8, "big", signed=True))


def _push_u32(buf: bytearray, value: int) -> None:
    buf.extend(int(value).to_bytes(4, "big", signed=False))


def _blake3_domain(domain: bytes, payload: bytes) -> bytes:
    import blake3 as _blake3

    h = _blake3.blake3()
    h.update(domain)
    h.update(payload)
    return h.digest()


def _sign_work_intent_pb(intent: Any, signing_key_bytes: bytes) -> bytes:
    buf = bytearray()
    _push_str(buf, intent.protocol_version)
    _push_str(buf, intent.requested_by)
    _push_str(buf, intent.intent_type)
    _push_len_prefixed(buf, intent.target_digest)
    _push_len_prefixed(buf, intent.parameters_digest)
    _push_u32(buf, len(intent.context_refs))
    for ref in intent.context_refs:
        _push_len_prefixed(buf, ref)
    _push_len_prefixed(buf, intent.request_identity)
    _push_i64(buf, intent.claimed_created_at)
    _push_str(buf, intent.prompt)
    digest = _blake3_domain(_DOMAIN_WORK_INTENT, bytes(buf))
    priv = Ed25519PrivateKey.from_private_bytes(signing_key_bytes)
    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    sig = priv.sign(_DOMAIN_WORK_INTENT + digest)
    intent.canonical_digest = digest
    intent.signer_public_key = pub
    intent.signature = sig
    return digest


def _sign_host_telemetry_pb(bundle: Any, signing_key_bytes: bytes) -> bytes:
    buf = bytearray()
    _push_str(buf, bundle.protocol_version)
    _push_len_prefixed(buf, bundle.intent_digest)
    _push_u64(buf, bundle.prev_safety_e6)
    _push_u64(buf, bundle.prev_utility_e6)
    _push_u64(buf, bundle.prev_capability_e6)
    _push_u64(buf, bundle.next_safety_e6)
    _push_u64(buf, bundle.next_utility_e6)
    _push_u64(buf, bundle.next_capability_e6)
    _push_i64(buf, bundle.issued_at)
    _push_str(buf, bundle.payload_json)
    digest = _blake3_domain(_DOMAIN_HOST_TELEMETRY, bytes(buf))
    priv = Ed25519PrivateKey.from_private_bytes(signing_key_bytes)
    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    sig = priv.sign(_DOMAIN_HOST_TELEMETRY + digest)
    bundle.canonical_digest = digest
    bundle.signer_public_key = pub
    bundle.signature = sig
    return digest


@dataclass(frozen=True)
class GovernanceGrpcConfig:
    """Configuração mTLS gRPC para comunicação direta do copiloto AGI-N1 com `arkhe-runtime`."""

    runtime_target: str
    server_domain: str
    ca_cert_path: str
    client_cert_path: str
    client_key_path: str
    signing_key_bytes: bytes
    tenant_id: str = "default"
    timeout_secs: float = 5.0

    @classmethod
    def from_env(cls) -> GovernanceGrpcConfig | None:
        import os

        target = (
            os.environ.get("ARKHE_RUNTIME_GRPC_ENDPOINT")
            or os.environ.get("ARKHE_RUNTIME_GRPC_TARGET")
            or ""
        ).strip()
        if not target:
            return None
        ca_path = os.environ.get("ARKHE_MTLS_CA_CERT", "").strip()
        cert_path = os.environ.get("ARKHE_MTLS_CERT", "").strip()
        key_path = os.environ.get("ARKHE_MTLS_KEY", "").strip()
        signing_hex = os.environ.get("ARKHE_SIGNING_KEY_HEX", "").strip()
        if not (ca_path and cert_path and key_path and signing_hex):
            raise ValueError(
                "FAIL_CLOSED: ARKHE_MTLS_CA_CERT, ARKHE_MTLS_CERT, ARKHE_MTLS_KEY e "
                "ARKHE_SIGNING_KEY_HEX são obrigatórios para malha mTLS gRPC."
            )
        target_addr = target.removeprefix("https://").removeprefix("http://")
        return cls(
            runtime_target=target_addr,
            server_domain=os.environ.get("ARKHE_RUNTIME_SERVER_DOMAIN", "arkhe-runtime.local"),
            ca_cert_path=ca_path,
            client_cert_path=cert_path,
            client_key_path=key_path,
            signing_key_bytes=bytes.fromhex(signing_hex),
            tenant_id=os.environ.get("ARKHE_TENANT_ID", "default"),
            timeout_secs=float(os.environ.get("ARKHE_RPC_TIMEOUT_SECS", "5.0")),
        )


class GovernanceGrpcClient:
    """Cliente `grpcio` mTLS canônico apontando para `WorkSubmissionService` e `EvidenceQueryService`."""

    def __init__(self, config: GovernanceGrpcConfig) -> None:
        self.config = config

    def _channel(self) -> Any:
        from pathlib import Path
        import grpc

        ca_pem = Path(self.config.ca_cert_path).read_bytes()
        cert_pem = Path(self.config.client_cert_path).read_bytes()
        key_pem = Path(self.config.client_key_path).read_bytes()
        creds = grpc.ssl_channel_credentials(
            root_certificates=ca_pem,
            private_key=key_pem,
            certificate_chain=cert_pem,
        )
        return grpc.secure_channel(
            self.config.runtime_target,
            creds,
            options=[("grpc.ssl_target_name_override", self.config.server_domain)],
        )

    def submit_work(
        self,
        *,
        prompt: str,
        capability: str = "simulate",
        telemetry: dict[str, Any] | None = None,
        requested_by: str = "quadratic-agi.local",
    ) -> Any:
        import json
        import uuid
        import blake3 as _blake3

        from agi_core.proto.arkhe.federation.v1 import (
            federation_pb2 as pb,
            federation_pb2_grpc as pb_grpc,
        )

        now_unix = int(time.time())
        intent = pb.WorkIntent(
            protocol_version=FEDERATION_PROTOCOL_VERSION,
            requested_by=requested_by,
            intent_type=capability,
            target_digest=_blake3.blake3(prompt.encode("utf-8")).digest(),
            parameters_digest=_blake3.blake3(capability.encode("utf-8")).digest(),
            request_identity=uuid.uuid4().bytes,
            claimed_created_at=now_unix,
            prompt=prompt,
        )
        intent_digest = _sign_work_intent_pb(intent, self.config.signing_key_bytes)

        bundle = pb.SignedHostTelemetryBundle(
            protocol_version=FEDERATION_PROTOCOL_VERSION,
            intent_digest=intent_digest,
            prev_safety_e6=900_000,
            prev_utility_e6=850_000,
            prev_capability_e6=800_000,
            next_safety_e6=920_000,
            next_utility_e6=870_000,
            next_capability_e6=820_000,
            issued_at=now_unix,
            payload_json=json.dumps(telemetry or {}, sort_keys=True),
        )
        _sign_host_telemetry_pb(bundle, self.config.signing_key_bytes)

        req = pb.SubmitWorkRequest(
            protocol_version=FEDERATION_PROTOCOL_VERSION,
            intent=intent,
            telemetry_attestation=bundle,
            capability=capability,
            tenant_id=self.config.tenant_id,
        )
        with self._channel() as ch:
            stub = pb_grpc.WorkSubmissionServiceStub(ch)
            return stub.SubmitWork(req, timeout=self.config.timeout_secs)

    def get_object(self, *, kind: int, digest: bytes) -> Any:
        from agi_core.proto.arkhe.federation.v1 import (
            federation_pb2 as pb,
            federation_pb2_grpc as pb_grpc,
        )

        req = pb.GetObjectRequest(
            protocol_version=FEDERATION_PROTOCOL_VERSION,
            tenant_id=self.config.tenant_id,
            kind=kind,
            digest=digest,
        )
        with self._channel() as ch:
            stub = pb_grpc.EvidenceQueryServiceStub(ch)
            return stub.GetObject(req, timeout=self.config.timeout_secs)

