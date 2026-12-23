"""Shim fino de compatibilidade que re-exporta o SDK canônico `agi_core.runtime_client`.

A implementação canônica 100% stdlib reside em `packages/agi-core/src/agi_core/runtime_client.py`
para permitir uso nativo pela wheel isolada `agi-core` sem dependência de pacotes irmãos.
"""

from __future__ import annotations

from agi_core.runtime_client import (
    ADMITTED_HANDOFF_STATUS,
    DEFAULT_DELEGATED_TOKEN_TTL_SECS,
    DEFAULT_MAX_ERROR_BYTES,
    DEFAULT_MAX_RESPONSE_BYTES,
    MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS,
    MAX_DELEGATED_TOKEN_IAT_SKEW_SECS,
    MAX_DELEGATED_TOKEN_TTL_SECS,
    MAX_VISION_RESPONSE_BYTES,
    RUNTIME_DEFAULT_ISSUER,
    RUNTIME_DEFAULT_SCOPE,
    RUNTIME_HANDOFF_ADMITTED_STATUS,
    RUNTIME_TOKEN_AUDIENCE,
    BoundedHttpResponse,
    CognitionHandoffRequest,
    CognitionHandoffResponse,
    DualEpochHeader,
    GovernanceMandate,
    GroundedDocumentResult,
    GroundedRegionRecord,
    HandoffLifecycleState,
    HttpRuntimeClient,
    MediaProvenanceTag,
    MultimodalTriageResult,
    Ring06HandoffEnvelope,
    RuntimeClientError,
    RuntimeEvidenceEnvelope,
    RuntimeEvidencePort,
    RuntimeHandoffPort,
    RuntimeHandoffRejectedError,
    TripwireEvent,
    VisionGatewayClient,
    VisionServingPort,
    fetch_bounded_http_bytes,
    sign_delegated_runtime_token,
    verify_delegated_runtime_token,
)
from agi_core.runtime_client import (
    _b64url_decode as _b64url_decode,
)
from agi_core.runtime_client import (
    _b64url_encode as _b64url_encode,
)

__all__ = [
    "ADMITTED_HANDOFF_STATUS",
    "BoundedHttpResponse",
    "CognitionHandoffRequest",
    "CognitionHandoffResponse",
    "DEFAULT_DELEGATED_TOKEN_TTL_SECS",
    "DEFAULT_MAX_ERROR_BYTES",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DualEpochHeader",
    "GovernanceMandate",
    "GroundedDocumentResult",
    "GroundedRegionRecord",
    "HandoffLifecycleState",
    "HttpRuntimeClient",
    "MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS",
    "MAX_DELEGATED_TOKEN_IAT_SKEW_SECS",
    "MAX_DELEGATED_TOKEN_TTL_SECS",
    "MAX_VISION_RESPONSE_BYTES",
    "MediaProvenanceTag",
    "MultimodalTriageResult",
    "RUNTIME_DEFAULT_ISSUER",
    "RUNTIME_DEFAULT_SCOPE",
    "RUNTIME_HANDOFF_ADMITTED_STATUS",
    "RUNTIME_TOKEN_AUDIENCE",
    "Ring06HandoffEnvelope",
    "RuntimeClientError",
    "RuntimeEvidenceEnvelope",
    "RuntimeEvidencePort",
    "RuntimeHandoffPort",
    "RuntimeHandoffRejectedError",
    "TripwireEvent",
    "VisionGatewayClient",
    "VisionServingPort",
    "fetch_bounded_http_bytes",
    "sign_delegated_runtime_token",
    "verify_delegated_runtime_token",
]
