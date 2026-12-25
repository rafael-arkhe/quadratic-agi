"""Subpacote de governança, esquemas M6 e guarda de PII fail-closed (Estágios 1–3 + M6)."""

from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "COPILOT_FINAL_AUTHORITY": ("agi_n1_stages.governance.orchestrator", "COPILOT_FINAL_AUTHORITY"),
    "SCHEMA_VERSION": ("agi_n1_stages.governance.orchestrator", "SCHEMA_VERSION"),
    "AdaptiveMode": ("agi_n1_stages.governance.orchestrator", "AdaptiveMode"),
    "AdaptiveN1Orchestrator": ("agi_n1_stages.governance.orchestrator", "AdaptiveN1Orchestrator"),
    "AdaptiveTelemetry": ("agi_n1_stages.governance.orchestrator", "AdaptiveTelemetry"),
    "CaseInput": ("agi_n1_stages.governance.orchestrator", "CaseInput"),
    "LocalModelVersionRegistry": (
        "agi_n1_stages.governance.orchestrator",
        "LocalModelVersionRegistry",
    ),
    "LocalWormGraphLedger": ("agi_n1_stages.governance.orchestrator", "LocalWormGraphLedger"),
    "OrchestrationOutcome": ("agi_n1_stages.governance.orchestrator", "OrchestrationOutcome"),
    "PiiGuardResult": ("agi_n1_stages.governance.pii_guard", "PiiGuardResult"),
    "detect_raw_pii_markers": ("agi_n1_stages.governance.pii_guard", "detect_raw_pii_markers"),
    "evaluate_pii_and_consent": ("agi_n1_stages.governance.pii_guard", "evaluate_pii_and_consent"),
    "normalize_pii_scan_text": ("agi_n1_stages.governance.pii_guard", "normalize_pii_scan_text"),
    "ALLOWED_ONCHAIN_DATA_MINIMIZATION_KEYS": (
        "agi_n1_stages.governance.retention",
        "ALLOWED_ONCHAIN_DATA_MINIMIZATION_KEYS",
    ),
    "ALLOWED_PROCESSING_ACTIVITY_KEYS": (
        "agi_n1_stages.governance.retention",
        "ALLOWED_PROCESSING_ACTIVITY_KEYS",
    ),
    "ALLOWED_REGISTRY_TOP_LEVEL_KEYS": (
        "agi_n1_stages.governance.retention",
        "ALLOWED_REGISTRY_TOP_LEVEL_KEYS",
    ),
    "DEFAULT_SWEEP_BATCH_SIZE": ("agi_n1_stages.governance.retention", "DEFAULT_SWEEP_BATCH_SIZE"),
    "FORBIDDEN_PLACEHOLDER_TOKENS": (
        "agi_n1_stages.governance.retention",
        "FORBIDDEN_PLACEHOLDER_TOKENS",
    ),
    "RetentionEngine": ("agi_n1_stages.governance.retention", "RetentionEngine"),
    "RetentionSweepBatch": ("agi_n1_stages.governance.retention", "RetentionSweepBatch"),
    "execute_retention_sweep": ("agi_n1_stages.governance.retention", "execute_retention_sweep"),
    "iter_retention_sweep_batches": (
        "agi_n1_stages.governance.retention",
        "iter_retention_sweep_batches",
    ),
    "load_retention_policies": ("agi_n1_stages.governance.retention", "load_retention_policies"),
    "CANONICAL_JSON_ENCODING": ("agi_n1_stages.governance.schema", "CANONICAL_JSON_ENCODING"),
    "CANONICAL_JSON_STANDARD": ("agi_n1_stages.governance.schema", "CANONICAL_JSON_STANDARD"),
    "CANONICAL_UNICODE_NORMALIZATION": (
        "agi_n1_stages.governance.schema",
        "CANONICAL_UNICODE_NORMALIZATION",
    ),
    "MUTABLE_VERSION_ALIASES": ("agi_n1_stages.governance.schema", "MUTABLE_VERSION_ALIASES"),
    "ConsentScopeRecord": ("agi_n1_stages.governance.schema", "ConsentScopeRecord"),
    "Decree13135ComplianceTrail": (
        "agi_n1_stages.governance.schema",
        "Decree13135ComplianceTrail",
    ),
    "HumanDecisionRecord": ("agi_n1_stages.governance.schema", "HumanDecisionRecord"),
    "N1Receipt": ("agi_n1_stages.governance.schema", "N1Receipt"),
    "SafetyDecisionRecord": ("agi_n1_stages.governance.schema", "SafetyDecisionRecord"),
    "WormGraphAnchorProof": ("agi_n1_stages.governance.schema", "WormGraphAnchorProof"),
    "canonical_json_bytes": ("agi_n1_stages.governance.schema", "canonical_json_bytes"),
    "canonical_json_text": ("agi_n1_stages.governance.schema", "canonical_json_text"),
    "canonicalize_json_value": ("agi_n1_stages.governance.schema", "canonicalize_json_value"),
    "compute_pinned_model_id": ("agi_n1_stages.governance.schema", "compute_pinned_model_id"),
    "dumps_strict_json": ("agi_n1_stages.governance.schema", "dumps_strict_json"),
    "is_mutable_version_alias": ("agi_n1_stages.governance.schema", "is_mutable_version_alias"),
    "loads_strict_json": ("agi_n1_stages.governance.schema", "loads_strict_json"),
    "loads_strict_json_object": ("agi_n1_stages.governance.schema", "loads_strict_json_object"),
    "sha256_hex": ("agi_n1_stages.governance.schema", "sha256_hex"),
}

__all__ = sorted(_LAZY_EXPORTS)


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    module = importlib.import_module(module_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
