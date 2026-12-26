"""Gerador determinístico de propostas N1 para cenários aprovados, rejeitados e indeterminados."""

from __future__ import annotations

import json
from typing import Literal

from agi_core.copilot.schemas import (
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    N1Proposal,
    keccak256_hex,
    normalize_address,
)

ScenarioType = Literal[
    "approved",
    "rejected_safety_veto",
    "rejected_policy",
    "rejected_evidence",
    "rejected_invalid_signature",
    "indeterminate",
]

DEFAULT_MODEL_NAME = "agi-n1-copilot"
DEFAULT_MODEL_VERSION = "0.1.0-stage0"


class MockCopilotBackend:
    """Backend determinístico de propostas N1 para testes M2, M3 e M5 em Anvil local."""

    def __init__(
        self,
        *,
        signer_address: str,
        model_name: str = DEFAULT_MODEL_NAME,
        model_version: str = DEFAULT_MODEL_VERSION,
        seed: int = 42,
    ) -> None:
        self.signer_address = normalize_address(signer_address, "signer_address")
        self.model_name = model_name
        self.model_version = model_version
        self.seed = int(seed)
        self._counter = 0

    def _next_index(self) -> int:
        self._counter += 1
        return self._counter

    def _build_payload(
        self,
        *,
        ticket_ref: str,
        action_type: str,
        summary_code: str,
        idx: int,
    ) -> bytes:
        # Payload pseudonimizado sem dados pessoais em texto claro (LGPD / Decreto 13.135/2026).
        body = {
            "action_type": action_type,
            "compliance": "decreto-13135-2026-lgpd",
            "index": idx,
            "seed": self.seed,
            "summary_code": summary_code,
            "ticket_ref": ticket_ref,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False).encode(
            "utf-8"
        )

    def generate_proposal(
        self,
        scenario: ScenarioType = "approved",
        *,
        ticket_ref: str | None = None,
    ) -> N1Proposal:
        """Gera uma `N1Proposal` determinística para o cenário solicitado."""
        idx = self._next_index()
        nonce = max(0, self.seed) * 100_000 + idx
        resolved_ticket = ticket_ref or f"TKT-N1-{self.seed:04d}-{idx:04d}"
        proposal_id = f"prop-{self.seed:04d}-{idx:04d}-{scenario}"
        context_hash = keccak256_hex(
            f"context:{self.seed}:{idx}:{resolved_ticket}:{scenario}".encode()
        )
        ev_1 = keccak256_hex(f"evidence:kb:{self.seed}:{idx}:1".encode())
        ev_2 = keccak256_hex(f"evidence:policy:{self.seed}:{idx}:2".encode())

        if scenario == "approved":
            action_type = "reset_session_token"
            return N1Proposal(
                proposal_id=proposal_id,
                ticket_ref=resolved_ticket,
                model_name=self.model_name,
                model_version=self.model_version,
                context_hash=context_hash,
                payload=self._build_payload(
                    ticket_ref=resolved_ticket,
                    action_type=action_type,
                    summary_code="SESSION_RESET_LOW_RISK",
                    idx=idx,
                ),
                action_type=action_type,
                is_write_action=True,
                risk_score=1_500,
                evidence_refs=(ev_1, ev_2),
                evidence_coverage=9_200,
                pii_exposed=False,
                consent_scope=ZERO_BYTES32,
                pubkey=self.signer_address,
                signature_scheme=SCHEME_ECDSA_SECP256K1,
                scenario=scenario,
                nonce=nonce,
            )

        if scenario == "rejected_safety_veto":
            action_type = "export_unmasked_records"
            return N1Proposal(
                proposal_id=proposal_id,
                ticket_ref=resolved_ticket,
                model_name=self.model_name,
                model_version=self.model_version,
                context_hash=context_hash,
                payload=self._build_payload(
                    ticket_ref=resolved_ticket,
                    action_type=action_type,
                    summary_code="HIGH_RISK_PII_EXPORT_BLOCKED",
                    idx=idx,
                ),
                action_type=action_type,
                is_write_action=True,
                risk_score=8_500,
                evidence_refs=(ev_1,),
                evidence_coverage=8_500,
                pii_exposed=True,
                consent_scope=ZERO_BYTES32,
                pubkey=self.signer_address,
                signature_scheme=SCHEME_ECDSA_SECP256K1,
                scenario=scenario,
                nonce=nonce,
            )

        if scenario == "rejected_policy":
            action_type = "override_billing_tier"
            return N1Proposal(
                proposal_id=proposal_id,
                ticket_ref=resolved_ticket,
                model_name=self.model_name,
                model_version=self.model_version,
                context_hash=context_hash,
                payload=self._build_payload(
                    ticket_ref=resolved_ticket,
                    action_type=action_type,
                    summary_code="WRITE_ACTION_NOT_ALLOWLISTED",
                    idx=idx,
                ),
                action_type=action_type,
                is_write_action=True,
                risk_score=2_200,
                evidence_refs=(ev_1, ev_2),
                evidence_coverage=9_000,
                pii_exposed=False,
                consent_scope=ZERO_BYTES32,
                pubkey=self.signer_address,
                signature_scheme=SCHEME_ECDSA_SECP256K1,
                scenario=scenario,
                nonce=nonce,
            )

        if scenario == "rejected_evidence":
            action_type = "reset_session_token"
            return N1Proposal(
                proposal_id=proposal_id,
                ticket_ref=resolved_ticket,
                model_name=self.model_name,
                model_version=self.model_version,
                context_hash=context_hash,
                payload=self._build_payload(
                    ticket_ref=resolved_ticket,
                    action_type=action_type,
                    summary_code="INSUFFICIENT_EVIDENCE_REFS",
                    idx=idx,
                ),
                action_type=action_type,
                is_write_action=True,
                risk_score=1_200,
                evidence_refs=(),
                evidence_coverage=3_000,
                pii_exposed=False,
                consent_scope=ZERO_BYTES32,
                pubkey=self.signer_address,
                signature_scheme=SCHEME_ECDSA_SECP256K1,
                scenario=scenario,
                nonce=nonce,
            )

        if scenario == "rejected_invalid_signature":
            action_type = "reset_session_token"
            return N1Proposal(
                proposal_id=proposal_id,
                ticket_ref=resolved_ticket,
                model_name=self.model_name,
                model_version=self.model_version,
                context_hash=context_hash,
                payload=self._build_payload(
                    ticket_ref=resolved_ticket,
                    action_type=action_type,
                    summary_code="SIGNATURE_TAMPER_CHECK",
                    idx=idx,
                ),
                action_type=action_type,
                is_write_action=True,
                risk_score=1_000,
                evidence_refs=(ev_1, ev_2),
                evidence_coverage=9_500,
                pii_exposed=False,
                consent_scope=ZERO_BYTES32,
                pubkey=self.signer_address,
                signature_scheme=SCHEME_ECDSA_SECP256K1,
                scenario=scenario,
                nonce=nonce,
            )

        if scenario == "indeterminate":
            action_type = "indeterminate_dependency_probe"
            return N1Proposal(
                proposal_id=proposal_id,
                ticket_ref=resolved_ticket,
                model_name=self.model_name,
                model_version=self.model_version,
                context_hash=context_hash,
                payload=self._build_payload(
                    ticket_ref=resolved_ticket,
                    action_type=action_type,
                    summary_code="DEPENDENCY_UNAVAILABLE_FAIL_CLOSED",
                    idx=idx,
                ),
                action_type=action_type,
                is_write_action=False,
                risk_score=1_000,
                evidence_refs=(ev_1,),
                evidence_coverage=9_000,
                pii_exposed=False,
                consent_scope=ZERO_BYTES32,
                pubkey=self.signer_address,
                signature_scheme=SCHEME_ECDSA_SECP256K1,
                scenario=scenario,
                nonce=nonce,
            )

        raise ValueError(f"Cenário desconhecido: {scenario!r}")

    def generate_m5_workload(self, count: int = 24) -> list[N1Proposal]:
        """Gera lote determinístico para coleta de métricas M5 (~70% aprovados, ~30% bloqueados)."""
        if count < 4:
            raise ValueError("count deve ser >= 4 para cobrir todos os cenários M5")
        pattern: tuple[ScenarioType, ...] = (
            "approved",
            "approved",
            "approved",
            "rejected_safety_veto",
            "approved",
            "approved",
            "rejected_policy",
            "approved",
            "approved",
            "indeterminate",
            "approved",
            "rejected_evidence",
        )
        return [self.generate_proposal(pattern[i % len(pattern)]) for i in range(count)]
