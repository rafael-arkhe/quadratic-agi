"""Testes consumidores de atualização imediata de regras comerciais, LGPD e Decreto 13.135/2026.

Se o enforcement em tempo real de `RealtimeRegulatoryRuleVersion` em
`agi_n1_stages.model_registry` for removido ou enfraquecido, o teste consumidor
`test_enforces_updated_lgpd_and_business_rules_immediately` DEVE falhar imediatamente.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
for _src in (
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "agi-core" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_n1_stages.model_registry import (  # noqa: E402
    REGULATORY_DECISION_APPROVED,
    REGULATORY_DECISION_INDETERMINATE,
    REGULATORY_DECISION_SAFETY_VETO,
    REGULATORY_DECISION_STALE_RULE_VERSION,
    ModelVersionRegistryClient,
    RealtimeRegulatoryRuleVersion,
    RegulatoryRuleShiftRejectedError,
)


def _setup_registered_registry() -> ModelVersionRegistryClient:
    registry = ModelVersionRegistryClient()
    registry.register_model("arkhe-agi-n1", "3.4.0", "0x" + "ab" * 20)
    registry.pin("arkhe-agi-n1", "3.4.0")
    return registry


def test_enforces_updated_lgpd_and_business_rules_immediately() -> None:
    """Garante que alterações em tempo real de regras comerciais, `consent_scope` LGPD e Decreto 13.135/2026 tenham efeito imediato sem janela obsoleta."""
    assert "agi_core.copilot" not in sys.modules
    registry = _setup_registered_registry()

    # Sem nenhuma regra publicada, falha fechada (REJECTED_INDETERMINATE).
    no_rule_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v1",
        action_type="N1_TICKET_SUGGESTION",
        risk_score_bps=2500,
    )
    assert no_rule_res.allowed is False
    assert no_rule_res.decision_code == REGULATORY_DECISION_INDETERMINATE
    assert no_rule_res.reason == "missing_active_regulatory_rule_version"

    # Publica regra v1 permitindo consent_scope v1, N1_TICKET_SUGGESTION e risco até 6000 bps.
    rule_v1 = registry.publish_regulatory_rule_version(
        RealtimeRegulatoryRuleVersion(
            rule_version_id="reg-2026-01-v1",
            sequence=1,
            effective_at="2026-06-01T10:00:00Z",
            allowed_consent_scopes=frozenset(
                {"consent-lgpd-atendimento-v1", "consent-lgpd-atendimento-v2"}
            ),
            allowed_business_actions=frozenset({"N1_TICKET_SUGGESTION", "N1_TICKET_ESCALATION"}),
            max_risk_score_bps=6000,
            lgpd_policy_version="lgpd-2026.1",
            decreto_13135_version="decreto-13135-2026.1",
            human_oversight_mandatory=True,
            raw_pii_allowed_onchain=False,
            business_rules={"refund_limit_brl": 500},
        )
    )
    assert rule_v1.rule_digest
    assert registry.active_regulatory_rule_version() == rule_v1

    # Solicitação conforme sob v1 -> APPROVED.
    approved_v1 = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v1",
        action_type="N1_TICKET_SUGGESTION",
        risk_score_bps=5000,
        expected_rule_version_id="reg-2026-01-v1",
        expected_rule_digest=rule_v1.rule_digest,
    )
    assert approved_v1.allowed is True
    assert approved_v1.decision_code == REGULATORY_DECISION_APPROVED
    assert approved_v1.active_rule_version_id == "reg-2026-01-v1"
    assert approved_v1.active_rule_sequence == 1

    # Alteração em tempo real (v2):
    # - Revoga `consent-lgpd-atendimento-v1` (LGPD)
    # - Bloqueia `N1_TICKET_SUGGESTION` (regra comercial)
    # - Reduz limiar de risco para 3000 bps
    # - Atualiza política do Decreto 13.135/2026
    rule_v2 = registry.publish_regulatory_rule_version(
        RealtimeRegulatoryRuleVersion(
            rule_version_id="reg-2026-01-v2",
            sequence=2,
            effective_at="2026-06-01T10:00:01Z",
            allowed_consent_scopes=frozenset({"consent-lgpd-atendimento-v2"}),
            revoked_consent_scopes=frozenset({"consent-lgpd-atendimento-v1"}),
            allowed_business_actions=frozenset({"N1_TICKET_ESCALATION"}),
            blocked_business_actions=frozenset({"N1_TICKET_SUGGESTION"}),
            max_risk_score_bps=3000,
            lgpd_policy_version="lgpd-2026.2",
            decreto_13135_version="decreto-13135-2026.2",
            human_oversight_mandatory=True,
            raw_pii_allowed_onchain=False,
            business_rules={"refund_limit_brl": 150},
        )
    )
    assert rule_v2.rule_digest != rule_v1.rule_digest
    assert registry.active_regulatory_rule_version() == rule_v2

    # 1. Chamador usando expected_rule_version_id obsoleto (v1) -> rejeição imediata sem janela obsoleta.
    stale_version_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v2",
        action_type="N1_TICKET_ESCALATION",
        risk_score_bps=1000,
        expected_rule_version_id="reg-2026-01-v1",
    )
    assert stale_version_res.allowed is False
    assert stale_version_res.decision_code == REGULATORY_DECISION_STALE_RULE_VERSION
    assert stale_version_res.reason == "stale_regulatory_rule_version"
    assert stale_version_res.active_rule_version_id == "reg-2026-01-v2"

    # 2. Chamador usando expected_rule_digest obsoleto (v1) -> rejeição imediata.
    stale_digest_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v2",
        action_type="N1_TICKET_ESCALATION",
        risk_score_bps=1000,
        expected_rule_digest=rule_v1.rule_digest,
    )
    assert stale_digest_res.allowed is False
    assert stale_digest_res.decision_code == REGULATORY_DECISION_STALE_RULE_VERSION
    assert stale_digest_res.reason == "stale_regulatory_rule_digest"

    # 3. `consent_scope` LGPD revogado em tempo real -> bloqueio imediato (SAFETY_VETO).
    revoked_lgpd_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v1",
        action_type="N1_TICKET_ESCALATION",
        risk_score_bps=1000,
    )
    assert revoked_lgpd_res.allowed is False
    assert revoked_lgpd_res.decision_code == REGULATORY_DECISION_SAFETY_VETO
    assert revoked_lgpd_res.reason == "lgpd_consent_scope_revoked"

    # 4. Ação comercial bloqueada em tempo real -> bloqueio imediato (SAFETY_VETO).
    blocked_action_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v2",
        action_type="N1_TICKET_SUGGESTION",
        risk_score_bps=1000,
    )
    assert blocked_action_res.allowed is False
    assert blocked_action_res.decision_code == REGULATORY_DECISION_SAFETY_VETO
    assert blocked_action_res.reason == "business_action_blocked"

    # 5. Risco que passava em v1 (5000 bps) agora excede o novo teto de v2 (3000 bps) -> bloqueio imediato.
    risk_shifted_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v2",
        action_type="N1_TICKET_ESCALATION",
        risk_score_bps=5000,
    )
    assert risk_shifted_res.allowed is False
    assert risk_shifted_res.decision_code == REGULATORY_DECISION_SAFETY_VETO
    assert risk_shifted_res.reason == "business_risk_threshold_exceeded"

    # 6. Decreto 13.135/2026: ausência de supervisão humana ou PII bruto -> bloqueio imediato.
    no_oversight_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v2",
        action_type="N1_TICKET_ESCALATION",
        risk_score_bps=1500,
        human_oversight_present=False,
    )
    assert no_oversight_res.allowed is False
    assert no_oversight_res.decision_code == REGULATORY_DECISION_SAFETY_VETO
    assert no_oversight_res.reason == "decreto_13135_human_oversight_required"

    raw_pii_res = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v2",
        action_type="N1_TICKET_ESCALATION",
        risk_score_bps=1500,
        raw_pii_present=True,
    )
    assert raw_pii_res.allowed is False
    assert raw_pii_res.decision_code == REGULATORY_DECISION_SAFETY_VETO
    assert raw_pii_res.reason == "decreto_13135_raw_pii_forbidden"

    # 7. Solicitação alinhada às novas regras v2 -> APPROVED imediatamente.
    approved_v2 = registry.resolve_with_regulatory_rules(
        "arkhe-agi-n1",
        "3.4.0",
        consent_scope="consent-lgpd-atendimento-v2",
        action_type="N1_TICKET_ESCALATION",
        risk_score_bps=2500,
        expected_rule_version_id="reg-2026-01-v2",
        expected_rule_digest=rule_v2.rule_digest,
    )
    assert approved_v2.allowed is True
    assert approved_v2.decision_code == REGULATORY_DECISION_APPROVED
    assert approved_v2.active_rule_version_id == "reg-2026-01-v2"
    assert approved_v2.active_rule_sequence == 2

    # Histórico append-only preservado para auditoria e replay.
    assert [r.rule_version_id for r in registry.regulatory_rule_history()] == [
        "reg-2026-01-v1",
        "reg-2026-01-v2",
    ]
    assert registry.resolve_regulatory_rule_version("reg-2026-01-v1") == rule_v1
    assert registry.resolve_regulatory_rule_version("latest") is None
    assert "agi_core.copilot" not in sys.modules


def test_rejects_invalid_mutable_or_non_monotonic_rule_publication() -> None:
    """Garante publicação fail-closed: rejeita aliases mutáveis, rollback de sequência e violações do Decreto 13.135/2026."""
    assert "agi_core.copilot" not in sys.modules
    registry = _setup_registered_registry()

    # Alias mutável proibido
    with pytest.raises(RegulatoryRuleShiftRejectedError) as exc_alias:
        registry.publish_regulatory_rule_version(
            RealtimeRegulatoryRuleVersion(
                rule_version_id="latest",
                sequence=1,
                effective_at="2026-06-01T10:00:00Z",
                allowed_consent_scopes=frozenset({"consent-lgpd-v1"}),
                allowed_business_actions=frozenset({"N1_TICKET_ESCALATION"}),
            )
        )
    assert "invalid_or_mutable_rule_version_id" in exc_alias.value.reasons

    # Violação do Decreto 13.135/2026 (sem supervisão humana ou permitindo PII bruto on-chain)
    with pytest.raises(RegulatoryRuleShiftRejectedError) as exc_decreto:
        registry.publish_regulatory_rule_version(
            RealtimeRegulatoryRuleVersion(
                rule_version_id="reg-invalid-decreto-v1",
                sequence=1,
                effective_at="2026-06-01T10:00:00Z",
                allowed_consent_scopes=frozenset({"consent-lgpd-v1"}),
                allowed_business_actions=frozenset({"N1_TICKET_ESCALATION"}),
                human_oversight_mandatory=False,
                raw_pii_allowed_onchain=True,
            )
        )
    assert "decreto_13135_human_oversight_mandatory_required" in exc_decreto.value.reasons
    assert "decreto_13135_raw_pii_onchain_forbidden" in exc_decreto.value.reasons

    # Publicação válida v1
    registry.publish_regulatory_rule_version(
        RealtimeRegulatoryRuleVersion(
            rule_version_id="reg-monotonic-v1",
            sequence=5,
            effective_at="2026-06-01T10:00:00Z",
            allowed_consent_scopes=frozenset({"consent-lgpd-v1"}),
            allowed_business_actions=frozenset({"N1_TICKET_ESCALATION"}),
        )
    )

    # Tentativa de rollback ou sequência repetida -> rejeição fail-closed
    for bad_seq in (4, 5):
        with pytest.raises(RegulatoryRuleShiftRejectedError) as exc_seq:
            registry.publish_regulatory_rule_version(
                RealtimeRegulatoryRuleVersion(
                    rule_version_id=f"reg-monotonic-rollback-{bad_seq}",
                    sequence=bad_seq,
                    effective_at="2026-06-01T10:01:00Z",
                    allowed_consent_scopes=frozenset({"consent-lgpd-v1"}),
                    allowed_business_actions=frozenset({"N1_TICKET_ESCALATION"}),
                )
            )
        assert "non_monotonic_rule_sequence" in exc_seq.value.reasons

    # Digest adulterado -> rejeição fail-closed
    with pytest.raises(RegulatoryRuleShiftRejectedError) as exc_digest:
        registry.publish_regulatory_rule_version(
            RealtimeRegulatoryRuleVersion(
                rule_version_id="reg-monotonic-v2",
                sequence=6,
                effective_at="2026-06-01T10:02:00Z",
                allowed_consent_scopes=frozenset({"consent-lgpd-v1"}),
                allowed_business_actions=frozenset({"N1_TICKET_ESCALATION"}),
                rule_digest="f" * 64,
            )
        )
    assert exc_digest.value.reason == "rule_digest_mismatch"

    # Mutação externa do dicionário business_rules não altera a regra publicada
    mutable_rules = {"discount_cap_pct": 10}
    published = registry.publish_regulatory_rule_version(
        RealtimeRegulatoryRuleVersion(
            rule_version_id="reg-monotonic-v3",
            sequence=6,
            effective_at="2026-06-01T10:03:00Z",
            allowed_consent_scopes=frozenset({"consent-lgpd-v1"}),
            allowed_business_actions=frozenset({"N1_TICKET_ESCALATION"}),
            business_rules=mutable_rules,
        )
    )
    mutable_rules["discount_cap_pct"] = 99
    assert published.business_rules["discount_cap_pct"] == 10
    assert "agi_core.copilot" not in sys.modules
