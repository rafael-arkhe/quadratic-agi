"""Subpacote do Ledger AACA M1/M4 v0.6.16 integrado ao `agi_core`.

Preserva o isolamento constitucional: nunca importa `agi_core.copilot`.
"""

from __future__ import annotations

from agi_core.aaca_ledger.contracts import (
    ANCHOR_DEPLOYMENT_SCOPE,
    AUTHORITY_SCOPE,
    EVENT_SIGN_DOMAIN,
    OPERATION_ROLES,
    POLICY_VERSION,
    VALID_ROLES,
    AdjudicationError,
    AnchorAuthorityServiceProtocol,
    AuthorityTrustStoreProtocol,
    FaultInjectedError,
    IntegrityError,
    LedgerV0616Protocol,
    PrincipalSignerProtocol,
)

__all__ = [
    "ANCHOR_DEPLOYMENT_SCOPE",
    "AUTHORITY_SCOPE",
    "AdjudicationError",
    "AnchorAuthorityServiceProtocol",
    "AuthorityTrustStoreProtocol",
    "EVENT_SIGN_DOMAIN",
    "FaultInjectedError",
    "IntegrityError",
    "LedgerV0616Protocol",
    "OPERATION_ROLES",
    "POLICY_VERSION",
    "PrincipalSignerProtocol",
    "VALID_ROLES",
]
