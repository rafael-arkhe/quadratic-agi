"""Subpacote de governança, esquemas M6 e guarda de PII fail-closed (Estágios 1–3 + M6)."""

from __future__ import annotations

from .orchestrator import (
    COPILOT_FINAL_AUTHORITY,
    SCHEMA_VERSION,
    AdaptiveMode,
    AdaptiveN1Orchestrator,
    AdaptiveTelemetry,
    CaseInput,
    LocalModelVersionRegistry,
    LocalWormGraphLedger,
    OrchestrationOutcome,
)
from .pii_guard import (
    PiiGuardResult,
    detect_raw_pii_markers,
    evaluate_pii_and_consent,
    normalize_pii_scan_text,
)
from .retention import (
    DEFAULT_SWEEP_BATCH_SIZE,
    RetentionEngine,
    RetentionSweepBatch,
    execute_retention_sweep,
    iter_retention_sweep_batches,
    load_retention_policies,
)
from .schema import (
    MUTABLE_VERSION_ALIASES,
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

__all__ = [
    "COPILOT_FINAL_AUTHORITY",
    "DEFAULT_SWEEP_BATCH_SIZE",
    "MUTABLE_VERSION_ALIASES",
    "SCHEMA_VERSION",
    "AdaptiveMode",
    "AdaptiveN1Orchestrator",
    "AdaptiveTelemetry",
    "CaseInput",
    "ConsentScopeRecord",
    "Decree13135ComplianceTrail",
    "HumanDecisionRecord",
    "LocalModelVersionRegistry",
    "LocalWormGraphLedger",
    "N1Receipt",
    "OrchestrationOutcome",
    "PiiGuardResult",
    "RetentionEngine",
    "RetentionSweepBatch",
    "SafetyDecisionRecord",
    "WormGraphAnchorProof",
    "canonical_json_bytes",
    "compute_pinned_model_id",
    "detect_raw_pii_markers",
    "evaluate_pii_and_consent",
    "execute_retention_sweep",
    "is_mutable_version_alias",
    "iter_retention_sweep_batches",
    "load_retention_policies",
    "normalize_pii_scan_text",
    "sha256_hex",
]
