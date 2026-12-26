"""Contratos canônicos do grafo de estados resumível e entradas multimodais (`agi-core`).

Define protocolos `@runtime_checkable` e estruturas de dados imutáveis/determinísticas
para execução de agentes orientada a grafo com checkpointing por `checkpoint_digest`
e avaliação multimodal (VLM imagem+texto e áudio ASR->texto) em modo fail-closed.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e `agi_core.langgraph_contract`,
e NUNCA importa `agi_core.copilot` nem `langgraph` nem realiza chamadas de rede externas.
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
MULTIMODAL_INPUT_ALLOWED_KEYS: frozenset[str] = frozenset(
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
CHECKPOINT_RECORD_ALLOWED_KEYS: frozenset[str] = frozenset(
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

_HEX_LOWER = frozenset("0123456789abcdef")
_ALLOWED_MULTIMODAL_INPUT_KEYS: frozenset[str] = MULTIMODAL_INPUT_ALLOWED_KEYS
_ALLOWED_CHECKPOINT_RECORD_KEYS: frozenset[str] = CHECKPOINT_RECORD_ALLOWED_KEYS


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


def _validate_closed_mapping(
    raw: Any,
    *,
    allowed_keys: frozenset[str],
    model_name: str,
) -> Mapping[str, Any]:
    """Valida que `raw` é um mapeamento JSON com esquema fechado (`allowed_keys`)."""
    if not isinstance(raw, Mapping):
        raise GraphContractError(
            f"FAIL_CLOSED: {model_name}.from_dict exige um mapeamento JSON, "
            f"obtido {type(raw).__name__}"
        )
    non_str_keys = [key for key in raw if not isinstance(key, str)]
    if non_str_keys:
        raise GraphContractError(
            f"FAIL_CLOSED: {model_name} contém chaves não-string proibidas: {non_str_keys!r}"
        )
    unknown_keys = sorted(set(raw.keys()) - allowed_keys)
    if unknown_keys:
        raise GraphContractError(
            f"FAIL_CLOSED: campos desconhecidos em {model_name}: {unknown_keys}"
        )
    return raw


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa `payload` em JSON canônico UTF-8 segundo o contrato F0.1 (`UTF-8 -> NFC -> RFC 8785 JCS`).

    Delega a serialização canônica para `agi_core.langgraph_contract.canonical_json_dumps`,
    convertendo falhas em `GraphContractError` em modo fail-closed.
    """
    try:
        rendered = canonical_json_dumps(payload)
    except (LangGraphContractError, TypeError, ValueError) as exc:
        raise GraphContractError(
            f"FAIL_CLOSED: estado ou registro não serializável em JSON canônico: {exc}"
        ) from exc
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
        """Reconstrói e valida `MultimodalInput` em esquema fechado a partir de mapeamento serializado."""
        validated = _validate_closed_mapping(
            raw,
            allowed_keys=MULTIMODAL_INPUT_ALLOWED_KEYS,
            model_name="MultimodalInput",
        )
        for required_key in ("mime_type", "payload_ref"):
            if required_key not in validated:
                raise GraphContractError(
                    f"FAIL_CLOSED: campo obrigatório ausente em MultimodalInput: {required_key}"
                )
        raw_mime = validated["mime_type"]
        if not isinstance(raw_mime, str):
            raise GraphContractError("FAIL_CLOSED: mime_type em MultimodalInput deve ser string")
        raw_ref = validated["payload_ref"]
        if not isinstance(raw_ref, str):
            raise GraphContractError("FAIL_CLOSED: payload_ref em MultimodalInput deve ser string")
        raw_prompt = validated.get("text_prompt")
        if raw_prompt is not None and not isinstance(raw_prompt, str):
            raise GraphContractError(
                "FAIL_CLOSED: text_prompt em MultimodalInput deve ser string ou nulo"
            )
        raw_transcript = validated.get("transcript")
        if raw_transcript is not None and not isinstance(raw_transcript, str):
            raise GraphContractError(
                "FAIL_CLOSED: transcript em MultimodalInput deve ser string ou nulo"
            )
        raw_metadata = validated.get("metadata")
        if raw_metadata is None:
            metadata: dict[str, Any] = {}
        elif isinstance(raw_metadata, Mapping):
            metadata = dict(raw_metadata)
        else:
            raise GraphContractError(
                "FAIL_CLOSED: metadata em MultimodalInput deve ser mapeamento JSON"
            )
        return cls(
            mime_type=raw_mime,
            payload_ref=raw_ref,
            image_sha256=validated.get("image_sha256"),
            audio_sha256=validated.get("audio_sha256"),
            text_prompt=raw_prompt,
            transcript=raw_transcript,
            metadata=metadata,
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
        """Reconstrói e valida integralmente um `CheckpointRecord` em esquema fechado a partir de JSON."""
        validated = _validate_closed_mapping(
            raw,
            allowed_keys=CHECKPOINT_RECORD_ALLOWED_KEYS,
            model_name="CheckpointRecord",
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
            if key not in validated:
                raise GraphContractError(
                    f"FAIL_CLOSED: campo obrigatório ausente no checkpoint: {key}"
                )
        raw_digest = validated["checkpoint_digest"]
        if not isinstance(raw_digest, str):
            raise GraphContractError("FAIL_CLOSED: checkpoint_digest deve ser string")
        raw_run_id = validated["run_id"]
        if not isinstance(raw_run_id, str):
            raise GraphContractError("FAIL_CLOSED: run_id do checkpoint deve ser string")
        raw_node_id = validated["node_id"]
        if not isinstance(raw_node_id, str):
            raise GraphContractError("FAIL_CLOSED: node_id do checkpoint deve ser string")
        raw_step_index = validated["step_index"]
        if (
            isinstance(raw_step_index, bool)
            or not isinstance(raw_step_index, int)
            or raw_step_index < 0
        ):
            raise GraphContractError("FAIL_CLOSED: step_index do checkpoint deve ser inteiro >= 0")
        raw_completed = validated["completed_nodes"]
        if not isinstance(raw_completed, list) or not all(
            isinstance(item, str) for item in raw_completed
        ):
            raise GraphContractError("FAIL_CLOSED: completed_nodes deve ser lista de strings")
        raw_state = validated["state"]
        if not isinstance(raw_state, dict):
            raise GraphContractError("FAIL_CLOSED: state do checkpoint deve ser objeto JSON")
        raw_next_node = validated.get("next_node_id")
        if raw_next_node is not None and not isinstance(raw_next_node, str):
            raise GraphContractError(
                "FAIL_CLOSED: next_node_id do checkpoint deve ser string ou nulo"
            )
        raw_parent_digest = validated.get("parent_digest")
        if raw_parent_digest is not None and not isinstance(raw_parent_digest, str):
            raise GraphContractError(
                "FAIL_CLOSED: parent_digest do checkpoint deve ser string ou nulo"
            )
        raw_schema_version = validated.get("schema_version", GRAPH_CONTRACT_SCHEMA_VERSION)
        if (
            not isinstance(raw_schema_version, str)
            or raw_schema_version != GRAPH_CONTRACT_SCHEMA_VERSION
        ):
            raise GraphContractError(
                "FAIL_CLOSED: schema_version inválido no checkpoint: "
                f"{raw_schema_version!r} (esperado={GRAPH_CONTRACT_SCHEMA_VERSION!r})"
            )
        return cls(
            checkpoint_digest=raw_digest,
            run_id=raw_run_id,
            node_id=raw_node_id,
            step_index=raw_step_index,
            completed_nodes=tuple(raw_completed),
            next_node_id=raw_next_node,
            state=dict(raw_state),
            parent_digest=raw_parent_digest,
            schema_version=raw_schema_version,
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
    "CHECKPOINT_RECORD_ALLOWED_KEYS",
    "GRAPH_CONTRACT_SCHEMA_VERSION",
    "MULTIMODAL_INPUT_ALLOWED_KEYS",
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
