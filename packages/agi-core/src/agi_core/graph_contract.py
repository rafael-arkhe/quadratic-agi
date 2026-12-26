"""Contratos canônicos do grafo de estados resumível e entradas multimodais (`agi-core`).

Define protocolos `@runtime_checkable` e estruturas de dados imutáveis/determinísticas
para execução de agentes orientada a grafo com checkpointing por `checkpoint_digest`
e avaliação multimodal (VLM imagem+texto e áudio ASR->texto) em modo fail-closed.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa
`agi_core.copilot` nem realiza chamadas de rede externas.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from agi_core.langgraph_contract import LangGraphContractError, canonical_json_dumps

GRAPH_CONTRACT_SCHEMA_VERSION: str = "arkhe.stateful-graph.v1"
CHECKPOINT_DIGEST_DOMAIN: bytes = b"ARKHE:STATEFUL_GRAPH:CHECKPOINT:v1\x00"
MULTIMODAL_RECEIPT_DOMAIN: bytes = b"ARKHE:STATEFUL_GRAPH:RECEIPT:v1\x00"

_HEX_LOWER = frozenset("0123456789abcdef")

_ALLOWED_MULTIMODAL_INPUT_KEYS: frozenset[str] = frozenset(
    {
        "mime_type",
        "payload_ref",
        "image_sha256",
        "audio_sha256",
        "text_prompt",
        "transcript",
        "metadata",
    }
)

_ALLOWED_CHECKPOINT_RECORD_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "checkpoint_digest",
        "run_id",
        "node_id",
        "step_index",
        "completed_nodes",
        "next_node_id",
        "parent_digest",
        "state",
    }
)


class GraphContractError(ValueError):
    """Erro determinístico fail-closed para violações do contrato do grafo de estados."""


def validate_sha256_hex(value: Any, field_name: str) -> str:
    """Valida que `value` é um digest SHA-256 de 64 caracteres hexadecimais minúsculos."""
    if not isinstance(value, str) or len(value) != 64 or any(ch not in _HEX_LOWER for ch in value):
        raise GraphContractError(
            f"FAIL_CLOSED: campo {field_name} inválido: "
            "deve conter exatamente 64 caracteres hexadecimais minúsculos (SHA-256)"
        )
    return value


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa `payload` em JSON canônico UTF-8 segundo o contrato F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`).

    Delega a serialização canônica para `agi_core.langgraph_contract.canonical_json_dumps`,
    convertendo `LangGraphContractError` em `GraphContractError` em modo fail-closed.
    """
    try:
        rendered = canonical_json_dumps(payload)
    except LangGraphContractError as exc:
        raise GraphContractError(str(exc)) from exc
    return rendered.encode("utf-8")


def compute_checkpoint_digest(
    *,
    run_id: str,
    node_id: str,
    step_index: int,
    completed_nodes: Sequence[str],
    next_node_id: str | None,
    state: Mapping[str, Any],
    parent_digest: str | None = None,
    schema_version: str = GRAPH_CONTRACT_SCHEMA_VERSION,
) -> str:
    """Calcula o `checkpoint_digest` SHA-256 determinístico com separação de domínio."""
    if not isinstance(run_id, str) or not run_id.strip():
        raise GraphContractError("FAIL_CLOSED: run_id deve ser string não vazia")
    if not isinstance(node_id, str) or not node_id.strip():
        raise GraphContractError("FAIL_CLOSED: node_id deve ser string não vazia")
    if isinstance(step_index, bool) or not isinstance(step_index, int) or step_index < 0:
        raise GraphContractError("FAIL_CLOSED: step_index deve ser inteiro >= 0")
    if parent_digest is not None:
        validate_sha256_hex(parent_digest, "parent_digest")

    canonical_payload = {
        "schema_version": schema_version,
        "run_id": run_id,
        "node_id": node_id,
        "step_index": step_index,
        "completed_nodes": list(completed_nodes),
        "next_node_id": next_node_id,
        "parent_digest": parent_digest,
        "state": dict(state),
    }
    return hashlib.sha256(
        CHECKPOINT_DIGEST_DOMAIN + canonical_json_bytes(canonical_payload)
    ).hexdigest()


def compute_receipt_digest(
    *,
    run_id: str,
    final_checkpoint_digest: str,
    executed_nodes: Sequence[str],
    skipped_nodes: Sequence[str],
    media_digests: Mapping[str, Sequence[str]],
    state: Mapping[str, Any],
    status: str,
    schema_version: str = GRAPH_CONTRACT_SCHEMA_VERSION,
) -> str:
    """Calcula o digest SHA-256 determinístico do recibo final de execução do grafo."""
    validate_sha256_hex(final_checkpoint_digest, "final_checkpoint_digest")
    normalized_media = {key: list(values) for key, values in sorted(media_digests.items())}
    canonical_payload = {
        "schema_version": schema_version,
        "run_id": run_id,
        "final_checkpoint_digest": final_checkpoint_digest,
        "executed_nodes": list(executed_nodes),
        "skipped_nodes": list(skipped_nodes),
        "media_digests": normalized_media,
        "state": dict(state),
        "status": status,
    }
    return hashlib.sha256(
        MULTIMODAL_RECEIPT_DOMAIN + canonical_json_bytes(canonical_payload)
    ).hexdigest()


@dataclass(frozen=True)
class MultimodalInput:
    """Entrada multimodal canônica com digests SHA-256 verificáveis e referência de payload."""

    mime_type: str
    payload_ref: str
    image_sha256: str | None = None
    audio_sha256: str | None = None
    text_prompt: str | None = None
    transcript: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.mime_type, str) or "/" not in self.mime_type.strip():
            raise GraphContractError(
                f"FAIL_CLOSED: mime_type multimodal inválido: {self.mime_type!r}"
            )
        if not isinstance(self.payload_ref, str) or not self.payload_ref.strip():
            raise GraphContractError("FAIL_CLOSED: payload_ref deve ser string não vazia")

        if self.image_sha256 is not None:
            validate_sha256_hex(self.image_sha256, "image_sha256")
        if self.audio_sha256 is not None:
            validate_sha256_hex(self.audio_sha256, "audio_sha256")

        if self.image_sha256 is None and self.audio_sha256 is None:
            raise GraphContractError(
                "FAIL_CLOSED: MultimodalInput exige ao menos image_sha256 ou audio_sha256"
            )

        mime_lower = self.mime_type.strip().lower()
        if mime_lower.startswith("image/") and self.image_sha256 is None:
            raise GraphContractError("FAIL_CLOSED: mime_type image/* exige image_sha256 preenchido")
        if mime_lower.startswith("audio/") and self.audio_sha256 is None:
            raise GraphContractError("FAIL_CLOSED: mime_type audio/* exige audio_sha256 preenchido")

    @property
    def modality(self) -> str:
        """Retorna a modalidade principal derivada de `mime_type` (`image` ou `audio`)."""
        prefix = self.mime_type.strip().lower().split("/", 1)[0]
        return prefix

    @classmethod
    def from_bytes(
        cls,
        payload: bytes,
        *,
        mime_type: str,
        payload_ref: str,
        text_prompt: str | None = None,
        transcript: str | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> MultimodalInput:
        """Constrói `MultimodalInput` computando o SHA-256 real dos bytes do payload."""
        if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
            raise GraphContractError("FAIL_CLOSED: payload multimodal deve conter bytes não vazios")
        digest = hashlib.sha256(bytes(payload)).hexdigest()
        mime_lower = mime_type.strip().lower()
        if mime_lower.startswith("image/"):
            return cls(
                mime_type=mime_type,
                payload_ref=payload_ref,
                image_sha256=digest,
                audio_sha256=None,
                text_prompt=text_prompt,
                transcript=transcript,
                metadata=dict(metadata or {}),
            )
        if mime_lower.startswith("audio/"):
            return cls(
                mime_type=mime_type,
                payload_ref=payload_ref,
                image_sha256=None,
                audio_sha256=digest,
                text_prompt=text_prompt,
                transcript=transcript,
                metadata=dict(metadata or {}),
            )
        raise GraphContractError(
            f"FAIL_CLOSED: mime_type não suportado para MultimodalInput.from_bytes: {mime_type!r}"
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a entrada multimodal em dicionário JSON canônico."""
        return {
            "mime_type": self.mime_type,
            "payload_ref": self.payload_ref,
            "image_sha256": self.image_sha256,
            "audio_sha256": self.audio_sha256,
            "text_prompt": self.text_prompt,
            "transcript": self.transcript,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> MultimodalInput:
        """Reconstrói e valida `MultimodalInput` a partir de mapeamento serializado (esquema fechado)."""
        if not isinstance(raw, Mapping):
            raise GraphContractError("FAIL_CLOSED: MultimodalInput.from_dict exige mapeamento JSON")
        unknown_keys = sorted(
            key if isinstance(key, str) else repr(key)
            for key in raw
            if key not in _ALLOWED_MULTIMODAL_INPUT_KEYS
        )
        if unknown_keys:
            raise GraphContractError(
                "FAIL_CLOSED: campos desconhecidos proibidos em MultimodalInput: "
                f"{', '.join(unknown_keys)}"
            )
        for key in ("mime_type", "payload_ref"):
            if key not in raw:
                raise GraphContractError(
                    f"FAIL_CLOSED: campo obrigatório ausente em MultimodalInput: {key}"
                )
        raw_metadata = raw.get("metadata")
        if raw_metadata is not None and not isinstance(raw_metadata, Mapping):
            raise GraphContractError(
                "FAIL_CLOSED: metadata de MultimodalInput deve ser objeto JSON"
            )
        return cls(
            mime_type=str(raw["mime_type"]),
            payload_ref=str(raw["payload_ref"]),
            image_sha256=raw.get("image_sha256"),
            audio_sha256=raw.get("audio_sha256"),
            text_prompt=raw.get("text_prompt"),
            transcript=raw.get("transcript"),
            metadata=dict(raw_metadata or {}),
        )


@dataclass(frozen=True)
class CheckpointRecord:
    """Snapshot imutável de um checkpoint de nó autenticado por `checkpoint_digest`."""

    checkpoint_digest: str
    run_id: str
    node_id: str
    step_index: int
    completed_nodes: tuple[str, ...]
    next_node_id: str | None
    state: dict[str, Any]
    parent_digest: str | None = None
    schema_version: str = GRAPH_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        expected = compute_checkpoint_digest(
            run_id=self.run_id,
            node_id=self.node_id,
            step_index=self.step_index,
            completed_nodes=self.completed_nodes,
            next_node_id=self.next_node_id,
            state=self.state,
            parent_digest=self.parent_digest,
            schema_version=self.schema_version,
        )
        validate_sha256_hex(self.checkpoint_digest, "checkpoint_digest")
        if self.checkpoint_digest != expected:
            raise GraphContractError(
                "FAIL_CLOSED: divergência de integridade em checkpoint_digest "
                f"(esperado={expected}, obtido={self.checkpoint_digest})"
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o checkpoint em dicionário compatível com WAL/JSONL."""
        return {
            "schema_version": self.schema_version,
            "checkpoint_digest": self.checkpoint_digest,
            "run_id": self.run_id,
            "node_id": self.node_id,
            "step_index": self.step_index,
            "completed_nodes": list(self.completed_nodes),
            "next_node_id": self.next_node_id,
            "parent_digest": self.parent_digest,
            "state": dict(self.state),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> CheckpointRecord:
        """Reconstrói e valida integralmente um `CheckpointRecord` a partir de JSON (esquema fechado)."""
        if not isinstance(raw, Mapping):
            raise GraphContractError(
                "FAIL_CLOSED: CheckpointRecord.from_dict exige mapeamento JSON"
            )
        unknown_keys = sorted(
            key if isinstance(key, str) else repr(key)
            for key in raw
            if key not in _ALLOWED_CHECKPOINT_RECORD_KEYS
        )
        if unknown_keys:
            raise GraphContractError(
                "FAIL_CLOSED: campos desconhecidos proibidos em CheckpointRecord: "
                f"{', '.join(unknown_keys)}"
            )
        required = (
            "checkpoint_digest",
            "run_id",
            "node_id",
            "step_index",
            "completed_nodes",
            "state",
        )
        for key in required:
            if key not in raw:
                raise GraphContractError(
                    f"FAIL_CLOSED: campo obrigatório ausente no checkpoint: {key}"
                )
        raw_step_index = raw["step_index"]
        if isinstance(raw_step_index, bool) or not isinstance(raw_step_index, int):
            raise GraphContractError("FAIL_CLOSED: step_index deve ser inteiro >= 0")
        raw_completed = raw["completed_nodes"]
        if not isinstance(raw_completed, list) or not all(
            isinstance(item, str) for item in raw_completed
        ):
            raise GraphContractError("FAIL_CLOSED: completed_nodes deve ser lista de strings")
        raw_state = raw["state"]
        if not isinstance(raw_state, dict):
            raise GraphContractError("FAIL_CLOSED: state do checkpoint deve ser objeto JSON")
        return cls(
            checkpoint_digest=str(raw["checkpoint_digest"]),
            run_id=str(raw["run_id"]),
            node_id=str(raw["node_id"]),
            step_index=raw_step_index,
            completed_nodes=tuple(raw_completed),
            next_node_id=raw.get("next_node_id"),
            state=dict(raw_state),
            parent_digest=raw.get("parent_digest"),
            schema_version=str(raw.get("schema_version", GRAPH_CONTRACT_SCHEMA_VERSION)),
        )


@dataclass(frozen=True)
class GraphExecutionReceipt:
    """Recibo final determinístico da execução de um `StatefulAgentGraph`."""

    run_id: str
    final_checkpoint_digest: str
    executed_nodes: tuple[str, ...]
    skipped_nodes: tuple[str, ...]
    state: dict[str, Any]
    media_digests: dict[str, list[str]]
    receipt_digest: str
    status: str = "COMPLETED"
    schema_version: str = GRAPH_CONTRACT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Serializa o recibo final em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "final_checkpoint_digest": self.final_checkpoint_digest,
            "executed_nodes": list(self.executed_nodes),
            "skipped_nodes": list(self.skipped_nodes),
            "state": dict(self.state),
            "media_digests": {k: list(v) for k, v in sorted(self.media_digests.items())},
            "receipt_digest": self.receipt_digest,
            "status": self.status,
        }


@runtime_checkable
class GraphNode(Protocol):
    """Protocolo de nó determinístico de um grafo de estados de agente."""

    @property
    def node_id(self) -> str:
        """Identificador único e estável do nó no grafo."""
        ...

    def execute(self, state: dict[str, Any]) -> dict[str, Any]:
        """Executa a transição determinística do nó e retorna o novo estado."""
        ...


@runtime_checkable
class CheckpointStore(Protocol):
    """Protocolo de armazenamento resumível de checkpoints indexados por `checkpoint_digest`."""

    @property
    def checkpoint_digest(self) -> str:
        """Último `checkpoint_digest` persistido no store (ou string vazia se vazio)."""
        ...

    def save(self, record: CheckpointRecord) -> str:
        """Persiste o `CheckpointRecord` e retorna seu `checkpoint_digest`."""
        ...

    def resume(self, checkpoint_digest: str) -> CheckpointRecord:
        """Recupera e valida o `CheckpointRecord` correspondente a `checkpoint_digest`."""
        ...


__all__ = [
    "CHECKPOINT_DIGEST_DOMAIN",
    "GRAPH_CONTRACT_SCHEMA_VERSION",
    "MULTIMODAL_RECEIPT_DOMAIN",
    "CheckpointRecord",
    "CheckpointStore",
    "GraphContractError",
    "GraphExecutionReceipt",
    "GraphNode",
    "MultimodalInput",
    "canonical_json_bytes",
    "compute_checkpoint_digest",
    "compute_receipt_digest",
    "validate_sha256_hex",
]
