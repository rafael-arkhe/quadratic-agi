"""Interface pública inicial do plano de segurança N1 (Estágio 3)."""

from __future__ import annotations

__all__ = [
    "ConsentScopePolicy",
    "N1SafetyPlaneGuard",
    "REASON_APPROVED",
    "REASON_REJECTED_INDETERMINATE",
    "REASON_SAFETY_VETO",
    "SafetyEvaluation",
    "VETO_ACTION_NOT_ALLOWED",
    "VETO_CONSENT_SCOPE_EXPIRED",
    "VETO_CONSENT_SCOPE_INCOMPATIBLE",
    "VETO_CONSENT_SCOPE_INVALID",
    "VETO_CONSENT_SCOPE_MISSING",
    "VETO_PII_WITHOUT_CONSENT",
    "VETO_RAW_PII_IN_PAYLOAD",
    "VETO_RISK_EXCEEDED",
    "detect_raw_pii",
]
