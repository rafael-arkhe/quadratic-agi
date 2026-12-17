"""Interface canônica e DTOs do cliente HTTP fino para `arkhe-runtime`.

Fornece o contrato fail-closed (`RuntimeHandoffPort`) para:
- `POST /v1/cognition/handoff`
- `GET /v1/evidence/{digest}`

Autenticação exclusivamente via token delegado HMAC-SHA256 (`v1.<b64>.<sig>`),
preservando `can_execute_final_action = False` na camada cognitiva N1.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

RUNTIME_TOKEN_AUDIENCE = "arkhe-runtime"
RUNTIME_DEFAULT_ISSUER = "quadratic-agi-n1"
RUNTIME_DEFAULT_SCOPE = "work:submit evidence:read"
DEFAULT_DELEGATED_TOKEN_TTL_SECS = 60


class RuntimeClientError(RuntimeError):
    """Erro fail-closed em chamadas delegadas ao `arkhe-runtime`."""


@dataclass(frozen=True)
class CognitionHandoffRequest:
    """Payload canônico de `WorkerExecutionRecord` para `POST /v1/cognition/handoff`."""

    module_id: str
    module_version: str
    input_digest: str
    output_digest: str
    evidence_refs: tuple[str, ...]
    execution_id: str
    confidence_bps: int | None = None
    uncertainty_note: str | None = None

    def to_wire_dict(self) -> dict[str, Any]:
        """Serializa no formato JSON esperado por `POST /v1/cognition/handoff`."""
        body: dict[str, Any] = {
            "module_id": self.module_id,
            "module_version": self.module_version,
            "input_digest": self.input_digest,
            "output_digest": self.output_digest,
            "evidence_refs": list(self.evidence_refs),
            "execution_id": self.execution_id,
        }
        if self.confidence_bps is not None:
            body["confidence_bps"] = self.confidence_bps
        if self.uncertainty_note is not None:
            body["uncertainty_note"] = self.uncertainty_note
        return body


@dataclass(frozen=True)
class CognitionHandoffResponse:
    """Resposta normalizada de `POST /v1/cognition/handoff`."""

    status: str
    record_hash: str
    worker_digest: str
    execution_id: str
    intent_digest: str | None = None
    causal_envelopes: tuple[str, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RuntimeEvidenceEnvelope:
    """Envelope de evidência retornado por `GET /v1/evidence/{digest}`."""

    record_hash: str
    kind: str
    subject: Any = None
    payload_digest: Any = None
    policy_digest: Any = None
    causal_parents: tuple[Any, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class RuntimeHandoffPort(Protocol):
    """Porta opcional para handoff cognitivo e consulta de evidência no `arkhe-runtime`."""

    def submit_cognition_handoff(
        self,
        request: CognitionHandoffRequest,
        *,
        actor: str | None = None,
    ) -> CognitionHandoffResponse:
        """Submete proposta cognitiva a `POST /v1/cognition/handoff` com HMAC-SHA256 delegado."""
        ...

    def get_evidence(
        self,
        digest: str,
        *,
        actor: str | None = None,
    ) -> RuntimeEvidenceEnvelope:
        """Consulta envelope de evidência em `GET /v1/evidence/{digest}` com HMAC-SHA256 delegado."""
        ...
