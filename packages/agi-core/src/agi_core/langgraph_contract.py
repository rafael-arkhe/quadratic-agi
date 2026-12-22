"""Contrato canônico de interface para orquestração em grafo (`ArkheGraphAdapter`).

Isola os tipos internos do Arkhe da API externa do LangGraph e garante geração de
digests determinísticos (`SHA-256`) compatíveis com recibos Arkhe, sem depender de
metadados voláteis de runtime.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa `langgraph`
nem `agi_core.copilot`, preservando o isolamento de TCB e a instalação `--no-deps`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import threading
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

LANGGRAPH_CONTRACT_SCHEMA_VERSION: str = "arkhe.langgraph-contract.v1"
LANGGRAPH_STATE_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:STATE:v1\x00"
MULTIMODAL_ATTACHMENT_DIGEST_DOMAIN: bytes = b"ARKHE:MULTIMODAL:ATTACHMENT:v1\x00"
GRAPH_INPUT_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:INPUT:v1\x00"
TOOL_CAPABILITY_POLICY_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:TOOL_POLICY:v1\x00"
VISION_EXTRACTION_DIGEST_DOMAIN: bytes = b"ARKHE:VISION:OCR_EXTRACTION:v1\x00"
VISION_ALLOWED_MIME_TYPES: frozenset[str] = frozenset({"image/png", "image/jpeg", "image/webp"})
DEFAULT_MAX_IMAGE_BYTES: int = 5 * 1024 * 1024
DEFAULT_MAX_IMAGE_WIDTH: int = 4096
DEFAULT_MAX_IMAGE_HEIGHT: int = 4096
VOICE_TURN_REQUEST_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:VOICE_TURN:REQUEST:v1\x00"
DEFAULT_MAX_AUDIO_BYTES: int = 10 * 1024 * 1024
DEFAULT_MAX_AUDIO_DURATION_MS: int = 60_000
_FORBIDDEN_CAPABILITY_WILDCARDS: frozenset[str] = frozenset({"*", "all", "any"})


class LangGraphContractError(ValueError):
    """Erro determinístico fail-closed do contrato de orquestração em grafo Arkhe."""


class MediaModality(StrEnum):
    """Modalidades de entrada suportadas pela ponte multimodal do copiloto."""

    IMAGE = "image"
    AUDIO = "audio"


ALLOWED_MIME_TYPES_BY_MODALITY: Mapping[MediaModality, frozenset[str]] = {
    MediaModality.IMAGE: frozenset({"image/png", "image/jpeg", "image/webp"}),
    MediaModality.AUDIO: frozenset(
        {"audio/wav", "audio/mpeg", "audio/ogg", "audio/flac", "audio/webm"}
    ),
}


class CheckpointerKind(StrEnum):
    """Tipo de persistência de checkpoint configurado no adaptador de grafo."""

    MEMORY = "memory"
    POSTGRES = "postgres"


class GraphExecutionStatus(StrEnum):
    """Estados canônicos de execução de uma thread no grafo declarativo."""

    PENDING = "pending"
    PAUSED = "paused"
    COMPLETED = "completed"
    REJECTED = "rejected"


def _validate_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LangGraphContractError(f"FAIL_CLOSED: campo {field_name} deve ser string não vazia.")
    return value.strip()


def _validate_sha256_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise LangGraphContractError(
            f"FAIL_CLOSED: campo {field_name} deve ser digest hexadecimal de 64 caracteres."
        )
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise LangGraphContractError(
            f"FAIL_CLOSED: campo {field_name} inválido: esperados 64 caracteres hexadecimais minúsculos."
        )
    return cleaned


def _normalize_metadata(
    metadata: Mapping[str, str] | Sequence[tuple[str, str]] | None,
) -> tuple[tuple[str, str], ...]:
    if metadata is None:
        return ()
    items = metadata.items() if isinstance(metadata, Mapping) else metadata
    normalized: list[tuple[str, str]] = []
    for pair in items:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise LangGraphContractError(
                "FAIL_CLOSED: metadata deve conter pares (chave, valor) de strings."
            )
        key, val = pair
        if not isinstance(key, str) or not key.strip():
            raise LangGraphContractError(
                "FAIL_CLOSED: chave de metadata deve ser string não vazia."
            )
        if not isinstance(val, str):
            raise LangGraphContractError(
                f"FAIL_CLOSED: valor de metadata para {key!r} deve ser string."
            )
        normalized.append((key.strip(), val))
    normalized.sort(key=lambda item: item[0])
    return tuple(normalized)


def canonical_json_dumps(payload: Mapping[str, Any]) -> str:
    """Serializa um mapeamento em JSON compacto determinístico com chaves ordenadas."""
    try:
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: payload não serializável em JSON canônico: {exc}"
        ) from exc


def compute_canonical_state_digest(state_payload: Mapping[str, Any]) -> str:
    """Calcula o digest `SHA-256` determinístico do estado canônico para recibos Arkhe."""
    encoded = canonical_json_dumps(state_payload).encode("utf-8")
    return hashlib.sha256(LANGGRAPH_STATE_DIGEST_DOMAIN + encoded).hexdigest()


def verify_canonical_state_digest(
    state_payload: Mapping[str, Any],
    expected_digest: str | None,
) -> str:
    """Verifica `expected_digest` contra o digest canônico do estado em modo estritamente fail-closed."""
    if not isinstance(state_payload, Mapping):
        raise LangGraphContractError(
            "FAIL_CLOSED: state_payload deve ser um Mapping para verificação de digest."
        )
    normalized_expected = _validate_sha256_hex(expected_digest, "state_digest_sha256")
    actual_digest = compute_canonical_state_digest(state_payload)
    if not hmac.compare_digest(actual_digest, normalized_expected):
        raise LangGraphContractError(
            "FAIL_CLOSED: state_digest_sha256 divergente do estado carregado do checkpoint "
            f"(esperado={normalized_expected}, calculado={actual_digest})."
        )
    return actual_digest


def verify_thread_context_binding(
    prior_context_hash: str | None,
    requested_context_hash: str,
) -> str:
    """Garante imutabilidade de `context_hash` em uma thread já inicializada (fail-closed)."""
    normalized_requested = _validate_sha256_hex(requested_context_hash, "context_hash")
    if prior_context_hash is None:
        return normalized_requested
    normalized_prior = _validate_sha256_hex(prior_context_hash, "prior_context_hash")
    if not hmac.compare_digest(normalized_prior, normalized_requested):
        raise LangGraphContractError(
            "FAIL_CLOSED: context_hash drift detectado na thread "
            f"(anterior={normalized_prior}, solicitado={normalized_requested})."
        )
    return normalized_requested


@dataclass(frozen=True)
class MultimodalAttachment:
    """Descritor imutável e auditável de entrada multimodal (imagem ou áudio)."""

    modality: MediaModality
    mime_type: str
    content_sha256: str
    size_bytes: int
    storage_uri: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()
    payload_bytes: bytes | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if isinstance(self.modality, str) and not isinstance(self.modality, MediaModality):
            try:
                parsed_modality = MediaModality(self.modality.strip().lower())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: modalidade multimodal não suportada: {self.modality!r}"
                ) from exc
            object.__setattr__(self, "modality", parsed_modality)
        elif not isinstance(self.modality, MediaModality):
            raise LangGraphContractError(
                f"FAIL_CLOSED: modalidade multimodal inválida: {self.modality!r}"
            )

        mime = _validate_non_empty_str(self.mime_type, "mime_type").lower()
        allowed_mimes = ALLOWED_MIME_TYPES_BY_MODALITY[self.modality]
        if mime not in allowed_mimes:
            raise LangGraphContractError(
                f"FAIL_CLOSED: mime_type {mime!r} não permitido para modalidade {self.modality.value!r}."
            )
        object.__setattr__(self, "mime_type", mime)

        digest = _validate_sha256_hex(self.content_sha256, "content_sha256")
        object.__setattr__(self, "content_sha256", digest)

        if (
            isinstance(self.size_bytes, bool)
            or not isinstance(self.size_bytes, int)
            or self.size_bytes <= 0
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: size_bytes do anexo multimodal deve ser inteiro > 0."
            )

        if self.storage_uri is not None:
            object.__setattr__(
                self, "storage_uri", _validate_non_empty_str(self.storage_uri, "storage_uri")
            )

        object.__setattr__(self, "metadata", _normalize_metadata(self.metadata))

        if self.payload_bytes is not None:
            if (
                not isinstance(self.payload_bytes, (bytes, bytearray))
                or len(self.payload_bytes) == 0
            ):
                raise LangGraphContractError(
                    "FAIL_CLOSED: payload_bytes do anexo multimodal deve ser bytes não vazios."
                )
            raw_bytes = bytes(self.payload_bytes)
            if len(raw_bytes) != self.size_bytes:
                raise LangGraphContractError(
                    "FAIL_CLOSED: size_bytes divergente do tamanho real de payload_bytes "
                    f"(declarado={self.size_bytes}, real={len(raw_bytes)})."
                )
            actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if not hmac.compare_digest(actual_sha256, self.content_sha256):
                raise LangGraphContractError(
                    "FAIL_CLOSED: content_sha256 divergente do SHA-256 real de payload_bytes "
                    f"(declarado={self.content_sha256}, calculado={actual_sha256})."
                )
            object.__setattr__(self, "payload_bytes", raw_bytes)

    @classmethod
    def from_bytes(
        cls,
        *,
        modality: MediaModality | str,
        mime_type: str,
        payload: bytes,
        storage_uri: str | None = None,
        metadata: Mapping[str, str] | None = None,
    ) -> MultimodalAttachment:
        """Constrói `MultimodalAttachment` calculando `SHA-256` determinístico a partir dos bytes."""
        if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
            raise LangGraphContractError(
                "FAIL_CLOSED: payload binário do anexo multimodal deve ser bytes não vazios."
            )
        raw = bytes(payload)
        parsed_modality = (
            modality
            if isinstance(modality, MediaModality)
            else MediaModality(_validate_non_empty_str(modality, "modality").lower())
        )
        return cls(
            modality=parsed_modality,
            mime_type=mime_type,
            content_sha256=hashlib.sha256(raw).hexdigest(),
            size_bytes=len(raw),
            storage_uri=storage_uri,
            metadata=_normalize_metadata(metadata),
            payload_bytes=raw,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do anexo multimodal."""
        return {
            "content_sha256": self.content_sha256,
            "metadata": dict(self.metadata),
            "mime_type": self.mime_type,
            "modality": self.modality.value,
            "size_bytes": self.size_bytes,
            "storage_uri": self.storage_uri,
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` canônico do descritor de anexo multimodal."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(MULTIMODAL_ATTACHMENT_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class ArkheGraphInput:
    """Entrada canônica Arkhe para execução ou retomada de um turno no grafo."""

    thread_id: str
    step_input: str
    context_hash: str
    attachments: tuple[MultimodalAttachment, ...] = ()
    checkpoint_id: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "thread_id", _validate_non_empty_str(self.thread_id, "thread_id"))
        object.__setattr__(
            self, "step_input", _validate_non_empty_str(self.step_input, "step_input")
        )
        object.__setattr__(
            self, "context_hash", _validate_sha256_hex(self.context_hash, "context_hash")
        )
        if not isinstance(self.attachments, tuple):
            object.__setattr__(self, "attachments", tuple(self.attachments))
        for item in self.attachments:
            if not isinstance(item, MultimodalAttachment):
                raise LangGraphContractError(
                    "FAIL_CLOSED: todos os anexos devem ser instâncias de MultimodalAttachment."
                )
        if self.checkpoint_id is not None:
            object.__setattr__(
                self, "checkpoint_id", _validate_non_empty_str(self.checkpoint_id, "checkpoint_id")
            )
        object.__setattr__(self, "metadata", _normalize_metadata(self.metadata))

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da entrada do grafo."""
        return {
            "attachments": [item.to_canonical_dict() for item in self.attachments],
            "checkpoint_id": self.checkpoint_id,
            "context_hash": self.context_hash,
            "metadata": dict(self.metadata),
            "step_input": self.step_input,
            "thread_id": self.thread_id,
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` canônico da entrada do grafo."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(GRAPH_INPUT_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class GraphStepRecord:
    """Registro determinístico de uma etapa executada no grafo declarativo."""

    step_index: int
    node_name: str
    input_digest: str
    output_digest: str
    status: GraphExecutionStatus

    def __post_init__(self) -> None:
        if (
            isinstance(self.step_index, bool)
            or not isinstance(self.step_index, int)
            or self.step_index < 0
        ):
            raise LangGraphContractError("FAIL_CLOSED: step_index deve ser inteiro >= 0.")
        object.__setattr__(self, "node_name", _validate_non_empty_str(self.node_name, "node_name"))
        object.__setattr__(
            self, "input_digest", _validate_sha256_hex(self.input_digest, "input_digest")
        )
        object.__setattr__(
            self, "output_digest", _validate_sha256_hex(self.output_digest, "output_digest")
        )
        if isinstance(self.status, str) and not isinstance(self.status, GraphExecutionStatus):
            object.__setattr__(self, "status", GraphExecutionStatus(self.status))
        elif not isinstance(self.status, GraphExecutionStatus):
            raise LangGraphContractError(f"FAIL_CLOSED: status de etapa inválido: {self.status!r}")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do registro de etapa."""
        return {
            "input_digest": self.input_digest,
            "node_name": self.node_name,
            "output_digest": self.output_digest,
            "status": self.status.value,
            "step_index": self.step_index,
        }


@dataclass(frozen=True)
class ArkheGraphResult:
    """Resultado canônico isolado da API externa do LangGraph com digest de recibo Arkhe."""

    thread_id: str
    checkpoint_id: str
    status: GraphExecutionStatus
    steps_executed: tuple[GraphStepRecord, ...]
    output_payload: dict[str, Any]
    attachment_digests: tuple[str, ...]
    state_digest_sha256: str
    resumed_from_checkpoint: bool = False
    schema_version: str = LANGGRAPH_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "thread_id", _validate_non_empty_str(self.thread_id, "thread_id"))
        object.__setattr__(
            self, "checkpoint_id", _validate_non_empty_str(self.checkpoint_id, "checkpoint_id")
        )
        if isinstance(self.status, str) and not isinstance(self.status, GraphExecutionStatus):
            object.__setattr__(self, "status", GraphExecutionStatus(self.status))
        elif not isinstance(self.status, GraphExecutionStatus):
            raise LangGraphContractError(f"FAIL_CLOSED: status inválido: {self.status!r}")
        if not isinstance(self.steps_executed, tuple):
            object.__setattr__(self, "steps_executed", tuple(self.steps_executed))
        for step in self.steps_executed:
            if not isinstance(step, GraphStepRecord):
                raise LangGraphContractError(
                    "FAIL_CLOSED: steps_executed deve conter apenas GraphStepRecord."
                )
        if not isinstance(self.output_payload, dict):
            raise LangGraphContractError("FAIL_CLOSED: output_payload deve ser dicionário.")
        object.__setattr__(
            self,
            "attachment_digests",
            tuple(
                _validate_sha256_hex(digest, "attachment_digests")
                for digest in self.attachment_digests
            ),
        )
        object.__setattr__(
            self,
            "state_digest_sha256",
            _validate_sha256_hex(self.state_digest_sha256, "state_digest_sha256"),
        )
        object.__setattr__(self, "resumed_from_checkpoint", bool(self.resumed_from_checkpoint))
        if self.schema_version != LANGGRAPH_CONTRACT_SCHEMA_VERSION:
            raise LangGraphContractError(
                f"FAIL_CLOSED: schema_version divergente: esperado "
                f"{LANGGRAPH_CONTRACT_SCHEMA_VERSION!r}, recebido {self.schema_version!r}"
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica do resultado de execução em grafo."""
        return {
            "attachment_digests": list(self.attachment_digests),
            "checkpoint_id": self.checkpoint_id,
            "output_payload": self.output_payload,
            "resumed_from_checkpoint": self.resumed_from_checkpoint,
            "schema_version": self.schema_version,
            "state_digest_sha256": self.state_digest_sha256,
            "status": self.status.value,
            "steps_executed": [step.to_canonical_dict() for step in self.steps_executed],
            "thread_id": self.thread_id,
        }

    def to_canonical_json(self) -> str:
        """Serializa o resultado em JSON compacto determinístico."""
        return canonical_json_dumps(self.to_canonical_dict())


def _validate_capability_name(value: Any, field_name: str) -> str:
    cleaned = _validate_non_empty_str(value, field_name).lower()
    if cleaned in _FORBIDDEN_CAPABILITY_WILDCARDS or "*" in cleaned:
        raise LangGraphContractError(
            f"FAIL_CLOSED: wildcard proibido em {field_name}: {cleaned!r}."
        )
    return cleaned


@dataclass(frozen=True)
class ToolCapabilityPolicy:
    """Política determinística e fail-closed de capabilities mínimas por ferramenta."""

    allowed_capabilities: frozenset[str] = frozenset()
    tool_capabilities: tuple[tuple[str, tuple[str, ...]], ...] = ()

    def __post_init__(self) -> None:
        raw_allowed = self.allowed_capabilities
        if isinstance(raw_allowed, (str, bytes)) or not isinstance(raw_allowed, Iterable):
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_capabilities deve ser coleção iterável de strings."
            )
        normalized_allowed = frozenset(
            _validate_capability_name(cap, "allowed_capabilities") for cap in raw_allowed
        )
        object.__setattr__(self, "allowed_capabilities", normalized_allowed)

        raw_tools: Any = self.tool_capabilities
        items = raw_tools.items() if isinstance(raw_tools, Mapping) else raw_tools
        if isinstance(items, (str, bytes)) or not isinstance(items, Iterable):
            raise LangGraphContractError(
                "FAIL_CLOSED: tool_capabilities deve ser mapeamento ou sequência de pares."
            )
        normalized_tools: dict[str, tuple[str, ...]] = {}
        for pair in items:
            if not isinstance(pair, tuple) or len(pair) != 2:
                raise LangGraphContractError(
                    "FAIL_CLOSED: cada entrada de tool_capabilities deve ser par (tool, capabilities)."
                )
            tool_name, raw_caps = pair
            clean_tool = _validate_non_empty_str(tool_name, "tool_name")
            if isinstance(raw_caps, (str, bytes)) or not isinstance(raw_caps, Iterable):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: capabilities da ferramenta {clean_tool!r} devem ser coleção de strings."
                )
            clean_caps = tuple(
                sorted(
                    {
                        _validate_capability_name(cap, f"tool_capabilities[{clean_tool}]")
                        for cap in raw_caps
                    }
                )
            )
            if not clean_caps:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: ferramenta {clean_tool!r} deve declarar ao menos uma capability."
                )
            normalized_tools[clean_tool] = clean_caps
        object.__setattr__(
            self,
            "tool_capabilities",
            tuple(sorted(normalized_tools.items(), key=lambda entry: entry[0])),
        )

    def is_capability_allowed(self, capability: str) -> bool:
        """Retorna True se a capability informada constar explicitamente em `allowed_capabilities`."""
        clean_cap = _validate_capability_name(capability, "capability")
        return clean_cap in self.allowed_capabilities

    def required_capabilities_for_tool(self, tool_name: str) -> tuple[str, ...]:
        """Retorna as capabilities declaradas para `tool_name` ou falha fechado se não declarada."""
        clean_tool = _validate_non_empty_str(tool_name, "tool_name")
        for declared_tool, caps in self.tool_capabilities:
            if declared_tool == clean_tool:
                return caps
        raise LangGraphContractError(
            f"FAIL_CLOSED: ferramenta não declarada na ToolCapabilityPolicy: {clean_tool!r}."
        )

    def authorize_tool_call(
        self,
        tool_name: str,
        requested_capabilities: Sequence[str] = (),
    ) -> tuple[str, ...]:
        """Autoriza chamada de ferramenta em modo estritamente fail-closed."""
        clean_tool = _validate_non_empty_str(tool_name, "tool_name")
        declared_caps = self.required_capabilities_for_tool(clean_tool)
        if isinstance(requested_capabilities, (str, bytes)) or not isinstance(
            requested_capabilities, Iterable
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: requested_capabilities deve ser sequência de strings."
            )
        extra_caps = tuple(
            _validate_capability_name(cap, "requested_capabilities")
            for cap in requested_capabilities
        )
        effective_caps = tuple(sorted(set(declared_caps).union(extra_caps)))
        missing = tuple(cap for cap in effective_caps if cap not in self.allowed_capabilities)
        if missing:
            raise LangGraphContractError(
                f"FAIL_CLOSED: capability não autorizada para ferramenta {clean_tool!r}: "
                f"{', '.join(missing)}."
            )
        return effective_caps

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da política de capabilities."""
        return {
            "allowed_capabilities": sorted(self.allowed_capabilities),
            "tool_capabilities": {tool: list(caps) for tool, caps in self.tool_capabilities},
        }

    def policy_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico da política de capabilities."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(TOOL_CAPABILITY_POLICY_DIGEST_DOMAIN + encoded).hexdigest()


def _validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise LangGraphContractError(
            f"FAIL_CLOSED: campo {field_name} deve ser inteiro positivo (> 0)."
        )
    return value


@dataclass(frozen=True)
class VisionPayloadLimits:
    """Limites determinísticos fail-closed de payload visual para OCR/VLM."""

    max_image_bytes: int = DEFAULT_MAX_IMAGE_BYTES
    max_width: int = DEFAULT_MAX_IMAGE_WIDTH
    max_height: int = DEFAULT_MAX_IMAGE_HEIGHT
    allowed_mime_types: frozenset[str] = VISION_ALLOWED_MIME_TYPES

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "max_image_bytes",
            _validate_positive_int(self.max_image_bytes, "max_image_bytes"),
        )
        object.__setattr__(
            self,
            "max_width",
            _validate_positive_int(self.max_width, "max_width"),
        )
        object.__setattr__(
            self,
            "max_height",
            _validate_positive_int(self.max_height, "max_height"),
        )
        raw_mimes = self.allowed_mime_types
        if isinstance(raw_mimes, (str, bytes)) or not isinstance(raw_mimes, Iterable):
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_mime_types deve ser coleção iterável de strings."
            )
        normalized = frozenset(
            _validate_non_empty_str(mime, "allowed_mime_types").lower() for mime in raw_mimes
        )
        if not normalized:
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_mime_types de visão não pode ser vazio."
            )
        unsupported = normalized - VISION_ALLOWED_MIME_TYPES
        if unsupported:
            raise LangGraphContractError(
                "FAIL_CLOSED: mime_type de visão fora da allowlist canônica "
                f"({', '.join(sorted(VISION_ALLOWED_MIME_TYPES))}): "
                f"{', '.join(sorted(unsupported))}."
            )
        object.__setattr__(self, "allowed_mime_types", normalized)

    def validate_payload(
        self,
        *,
        mime_type: str,
        size_bytes: int,
        width: int | None = None,
        height: int | None = None,
    ) -> None:
        """Valida MIME, tamanho em bytes e dimensões da imagem em modo estritamente fail-closed."""
        cleaned_mime = _validate_non_empty_str(mime_type, "mime_type").lower()
        if cleaned_mime not in self.allowed_mime_types:
            raise LangGraphContractError(
                f"FAIL_CLOSED: mime_type de imagem não permitido: {cleaned_mime!r} "
                f"(permitidos: {', '.join(sorted(self.allowed_mime_types))})."
            )
        validated_size = _validate_positive_int(size_bytes, "size_bytes")
        if validated_size > self.max_image_bytes:
            raise LangGraphContractError(
                f"FAIL_CLOSED: payload de imagem excede max_image_bytes "
                f"({validated_size} > {self.max_image_bytes})."
            )
        if width is not None:
            validated_width = _validate_positive_int(width, "width")
            if validated_width > self.max_width:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: largura da imagem excede max_width "
                    f"({validated_width} > {self.max_width})."
                )
        if height is not None:
            validated_height = _validate_positive_int(height, "height")
            if validated_height > self.max_height:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: altura da imagem excede max_height "
                    f"({validated_height} > {self.max_height})."
                )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível dos limites de payload visual."""
        return {
            "allowed_mime_types": sorted(self.allowed_mime_types),
            "max_height": self.max_height,
            "max_image_bytes": self.max_image_bytes,
            "max_width": self.max_width,
        }


@dataclass(frozen=True)
class GroundedTextRegion:
    """Região textual extraída por OCR/VLM com bounding box `(x, y, w, h)` ancorada ao `image_sha256`."""

    bbox: tuple[int, int, int, int]
    text: str
    confidence: float
    image_sha256: str

    def __post_init__(self) -> None:
        raw_bbox = self.bbox
        if (
            isinstance(raw_bbox, (str, bytes))
            or not isinstance(raw_bbox, Sequence)
            or len(raw_bbox) != 4
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: bbox de GroundedTextRegion deve conter exatamente 4 inteiros (x, y, w, h)."
            )
        coords: list[int] = []
        for idx, value in enumerate(raw_bbox):
            if isinstance(value, bool) or not isinstance(value, int):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: bbox[{idx}] deve ser inteiro não booleano."
                )
            coords.append(value)
        if coords[0] < 0 or coords[1] < 0 or coords[2] <= 0 or coords[3] <= 0:
            raise LangGraphContractError(
                f"FAIL_CLOSED: bbox inválido {tuple(coords)!r}: esperado x >= 0, y >= 0, w > 0, h > 0."
            )
        object.__setattr__(self, "bbox", (coords[0], coords[1], coords[2], coords[3]))
        object.__setattr__(self, "text", _validate_non_empty_str(self.text, "text"))

        raw_conf = self.confidence
        if (
            isinstance(raw_conf, bool)
            or not isinstance(raw_conf, (int, float))
            or not math.isfinite(float(raw_conf))
            or not (0.0 <= float(raw_conf) <= 1.0)
        ):
            raise LangGraphContractError(
                f"FAIL_CLOSED: confidence deve ser número finito em [0.0, 1.0], obtido {raw_conf!r}."
            )
        object.__setattr__(self, "confidence", float(raw_conf))
        object.__setattr__(
            self,
            "image_sha256",
            _validate_sha256_hex(self.image_sha256, "image_sha256"),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da região textual ancorada."""
        return {
            "bbox": list(self.bbox),
            "confidence": round(self.confidence, 6),
            "image_sha256": self.image_sha256,
            "text": self.text,
        }


@dataclass(frozen=True)
class VisionDocumentExtraction:
    """Resultado canônico fail-closed da extração visual/OCR ancorado ao `image_sha256`."""

    image_sha256: str
    mime_type: str
    size_bytes: int
    width: int
    height: int
    grounded_regions: tuple[GroundedTextRegion, ...]
    adapter_name: str

    def __post_init__(self) -> None:
        normalized_sha = _validate_sha256_hex(self.image_sha256, "image_sha256")
        object.__setattr__(self, "image_sha256", normalized_sha)

        cleaned_mime = _validate_non_empty_str(self.mime_type, "mime_type").lower()
        if cleaned_mime not in VISION_ALLOWED_MIME_TYPES:
            raise LangGraphContractError(
                f"FAIL_CLOSED: mime_type não permitido em VisionDocumentExtraction: {cleaned_mime!r}."
            )
        object.__setattr__(self, "mime_type", cleaned_mime)
        object.__setattr__(
            self, "size_bytes", _validate_positive_int(self.size_bytes, "size_bytes")
        )
        validated_width = _validate_positive_int(self.width, "width")
        validated_height = _validate_positive_int(self.height, "height")
        object.__setattr__(self, "width", validated_width)
        object.__setattr__(self, "height", validated_height)
        object.__setattr__(
            self, "adapter_name", _validate_non_empty_str(self.adapter_name, "adapter_name")
        )

        raw_regions = self.grounded_regions
        if isinstance(raw_regions, (str, bytes)) or not isinstance(raw_regions, Sequence):
            raise LangGraphContractError(
                "FAIL_CLOSED: grounded_regions deve ser sequência não vazia de GroundedTextRegion."
            )
        regions_tuple = tuple(raw_regions)
        if not regions_tuple:
            raise LangGraphContractError(
                "FAIL_CLOSED: grounded_regions não pode ser vazio em VisionDocumentExtraction."
            )
        for idx, region in enumerate(regions_tuple):
            if not isinstance(region, GroundedTextRegion):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: grounded_regions[{idx}] deve ser instância de GroundedTextRegion."
                )
            if not hmac.compare_digest(region.image_sha256, normalized_sha):
                raise LangGraphContractError(
                    "FAIL_CLOSED: image_sha256 adulterado ou divergente em "
                    f"grounded_regions[{idx}] (esperado={normalized_sha}, "
                    f"recebido={region.image_sha256})."
                )
            x, y, w, h = region.bbox
            if x + w > validated_width or y + h > validated_height:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: bbox {region.bbox!r} em grounded_regions[{idx}] "
                    f"excede dimensões da imagem ({validated_width}x{validated_height})."
                )
        object.__setattr__(self, "grounded_regions", regions_tuple)

    def verify_image_binding(self, expected_image_sha256: str) -> str:
        """Verifica que a extração e todas as regiões estão ancoradas em `expected_image_sha256`."""
        normalized_expected = _validate_sha256_hex(expected_image_sha256, "expected_image_sha256")
        if not hmac.compare_digest(self.image_sha256, normalized_expected):
            raise LangGraphContractError(
                "FAIL_CLOSED: image_sha256 da extração visual divergente do anexo "
                f"(esperado={normalized_expected}, extracao={self.image_sha256})."
            )
        for idx, region in enumerate(self.grounded_regions):
            if not hmac.compare_digest(region.image_sha256, normalized_expected):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: grounded_regions[{idx}].image_sha256 divergente do anexo "
                    f"(esperado={normalized_expected}, regiao={region.image_sha256})."
                )
        return normalized_expected

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da extração visual."""
        return {
            "adapter_name": self.adapter_name,
            "grounded_regions": [region.to_canonical_dict() for region in self.grounded_regions],
            "height": self.height,
            "image_sha256": self.image_sha256,
            "mime_type": self.mime_type,
            "size_bytes": self.size_bytes,
            "width": self.width,
        }

    def extraction_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico da extração visual ancorada."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(VISION_EXTRACTION_DIGEST_DOMAIN + encoded).hexdigest()


@runtime_checkable
class VisionOcrAdapter(Protocol):
    """Protocolo plugável de OCR/VLM com limites fail-closed e grounding ancorado ao `image_sha256`."""

    @property
    def limits(self) -> VisionPayloadLimits:
        """Limites fail-closed de tamanho, resolução e MIME aplicados pelo adaptador."""
        ...

    def extract(
        self,
        attachment: MultimodalAttachment,
        *,
        payload_bytes: bytes | None = None,
    ) -> VisionDocumentExtraction:
        """Valida payload e extrai regiões textuais ancoradas ao `image_sha256` do anexo."""
        ...


class CancellationToken:
    """Token thread-safe de cancelamento por turno para suporte a `barge-in`."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str | None = None

    def cancel(self, reason: str = "barge_in") -> None:
        """Sinaliza cancelamento do turno (ex.: interrupção por `barge-in`)."""
        cleaned_reason = _validate_non_empty_str(reason, "cancel_reason")
        with self._lock:
            if not self._event.is_set():
                self._reason = cleaned_reason
                self._event.set()

    @property
    def is_cancelled(self) -> bool:
        """Retorna `True` se o cancelamento do turno já foi sinalizado."""
        return self._event.is_set()

    @property
    def reason(self) -> str | None:
        """Motivo do cancelamento, quando sinalizado."""
        with self._lock:
            return self._reason

    def wait(self, timeout: float | None = None) -> bool:
        """Aguarda a sinalização do cancelamento até `timeout` segundos."""
        return self._event.wait(timeout=timeout)


class VoiceTurnEventKind(StrEnum):
    """Tipos canônicos de eventos emitidos durante um turno de voz (STT -> LLM -> TTS)."""

    STT_PARTIAL = "stt_partial"
    STT_FINAL = "stt_final"
    LLM_TOKEN = "llm_token"
    TTS_AUDIO_CHUNK = "tts_audio_chunk"
    BARGE_IN_ABORTED = "barge_in_aborted"
    TURN_COMPLETED = "turn_completed"


@dataclass(frozen=True)
class VoiceTurnRequest:
    """Requisição canônica fail-closed de um turno de voz (STT -> LLM -> TTS)."""

    turn_id: str
    audio_mime_type: str
    audio_sha256: str
    audio_size_bytes: int
    audio_duration_ms: int
    audio_bytes: bytes | None = None
    locale: str = "pt-BR"
    max_audio_bytes: int = DEFAULT_MAX_AUDIO_BYTES
    max_audio_duration_ms: int = DEFAULT_MAX_AUDIO_DURATION_MS
    storage_uri: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "turn_id", _validate_non_empty_str(self.turn_id, "turn_id"))
        mime = _validate_non_empty_str(self.audio_mime_type, "audio_mime_type").lower()
        if mime not in ALLOWED_MIME_TYPES_BY_MODALITY[MediaModality.AUDIO]:
            raise LangGraphContractError(
                f"FAIL_CLOSED: audio_mime_type {mime!r} não permitido para turno de voz."
            )
        object.__setattr__(self, "audio_mime_type", mime)
        object.__setattr__(
            self, "audio_sha256", _validate_sha256_hex(self.audio_sha256, "audio_sha256")
        )
        max_bytes = _validate_positive_int(self.max_audio_bytes, "max_audio_bytes")
        max_duration = _validate_positive_int(self.max_audio_duration_ms, "max_audio_duration_ms")
        size_bytes = _validate_positive_int(self.audio_size_bytes, "audio_size_bytes")
        duration_ms = _validate_positive_int(self.audio_duration_ms, "audio_duration_ms")
        if size_bytes > max_bytes:
            raise LangGraphContractError(
                "FAIL_CLOSED: tamanho do áudio excede limite máximo permitido "
                f"({size_bytes}B > {max_bytes}B)."
            )
        if duration_ms > max_duration:
            raise LangGraphContractError(
                "FAIL_CLOSED: duração do áudio excede limite máximo permitido "
                f"({duration_ms}ms > {max_duration}ms)."
            )
        object.__setattr__(self, "max_audio_bytes", max_bytes)
        object.__setattr__(self, "max_audio_duration_ms", max_duration)
        object.__setattr__(self, "audio_size_bytes", size_bytes)
        object.__setattr__(self, "audio_duration_ms", duration_ms)

        if self.audio_bytes is not None:
            if not isinstance(self.audio_bytes, (bytes, bytearray)) or len(self.audio_bytes) == 0:
                raise LangGraphContractError(
                    "FAIL_CLOSED: audio_bytes do turno de voz deve ser bytes não vazios."
                )
            raw_bytes = bytes(self.audio_bytes)
            if len(raw_bytes) != size_bytes:
                raise LangGraphContractError(
                    "FAIL_CLOSED: audio_size_bytes divergente do tamanho real de audio_bytes "
                    f"(declarado={size_bytes}, real={len(raw_bytes)})."
                )
            actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
            if not hmac.compare_digest(actual_sha256, self.audio_sha256):
                raise LangGraphContractError(
                    "FAIL_CLOSED: audio_sha256 divergente do digest real de audio_bytes "
                    f"(declarado={self.audio_sha256}, real={actual_sha256})."
                )
            object.__setattr__(self, "audio_bytes", raw_bytes)

        object.__setattr__(self, "locale", _validate_non_empty_str(self.locale, "locale"))
        if self.storage_uri is not None:
            object.__setattr__(
                self, "storage_uri", _validate_non_empty_str(self.storage_uri, "storage_uri")
            )
        object.__setattr__(self, "metadata", _normalize_metadata(self.metadata))

    @classmethod
    def from_bytes(
        cls,
        *,
        turn_id: str,
        audio_mime_type: str,
        payload: bytes,
        audio_duration_ms: int,
        locale: str = "pt-BR",
        max_audio_bytes: int = DEFAULT_MAX_AUDIO_BYTES,
        max_audio_duration_ms: int = DEFAULT_MAX_AUDIO_DURATION_MS,
        storage_uri: str | None = None,
        metadata: Mapping[str, str] | Sequence[tuple[str, str]] | None = None,
    ) -> VoiceTurnRequest:
        """Constrói `VoiceTurnRequest` validando bytes brutos, SHA-256 e limites de áudio."""
        if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
            raise LangGraphContractError(
                "FAIL_CLOSED: payload de áudio do turno de voz deve ser bytes não vazios."
            )
        raw = bytes(payload)
        return cls(
            turn_id=turn_id,
            audio_mime_type=audio_mime_type,
            audio_sha256=hashlib.sha256(raw).hexdigest(),
            audio_size_bytes=len(raw),
            audio_duration_ms=audio_duration_ms,
            audio_bytes=raw,
            locale=locale,
            max_audio_bytes=max_audio_bytes,
            max_audio_duration_ms=max_audio_duration_ms,
            storage_uri=storage_uri,
            metadata=_normalize_metadata(metadata),
        )

    @classmethod
    def from_attachment(
        cls,
        attachment: MultimodalAttachment,
        *,
        turn_id: str,
        audio_duration_ms: int,
        audio_bytes: bytes | None = None,
        locale: str = "pt-BR",
        max_audio_bytes: int = DEFAULT_MAX_AUDIO_BYTES,
        max_audio_duration_ms: int = DEFAULT_MAX_AUDIO_DURATION_MS,
    ) -> VoiceTurnRequest:
        """Constrói `VoiceTurnRequest` a partir de um `MultimodalAttachment` de áudio."""
        if not isinstance(attachment, MultimodalAttachment):
            raise LangGraphContractError(
                "FAIL_CLOSED: attachment deve ser instância de MultimodalAttachment."
            )
        if attachment.modality != MediaModality.AUDIO:
            raise LangGraphContractError(
                "FAIL_CLOSED: VoiceTurnRequest exige anexo com modalidade 'audio', "
                f"recebido {attachment.modality.value!r}."
            )
        return cls(
            turn_id=turn_id,
            audio_mime_type=attachment.mime_type,
            audio_sha256=attachment.content_sha256,
            audio_size_bytes=attachment.size_bytes,
            audio_duration_ms=audio_duration_ms,
            audio_bytes=audio_bytes,
            locale=locale,
            max_audio_bytes=max_audio_bytes,
            max_audio_duration_ms=max_audio_duration_ms,
            storage_uri=attachment.storage_uri,
            metadata=attachment.metadata,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da requisição (sem bytes brutos)."""
        return {
            "audio_duration_ms": self.audio_duration_ms,
            "audio_mime_type": self.audio_mime_type,
            "audio_sha256": self.audio_sha256,
            "audio_size_bytes": self.audio_size_bytes,
            "locale": self.locale,
            "max_audio_bytes": self.max_audio_bytes,
            "max_audio_duration_ms": self.max_audio_duration_ms,
            "metadata": dict(self.metadata),
            "storage_uri": self.storage_uri,
            "turn_id": self.turn_id,
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` canônico da requisição de turno de voz."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(VOICE_TURN_REQUEST_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class VoiceTurnEvent:
    """Evento imutável emitido em streaming durante um turno de voz (STT -> LLM -> TTS)."""

    turn_id: str
    sequence: int
    kind: VoiceTurnEventKind
    text: str | None = None
    audio_chunk: bytes | None = None
    audio_chunk_sha256: str | None = None
    cancel_reason: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "turn_id", _validate_non_empty_str(self.turn_id, "turn_id"))
        if (
            isinstance(self.sequence, bool)
            or not isinstance(self.sequence, int)
            or self.sequence < 0
        ):
            raise LangGraphContractError("FAIL_CLOSED: sequence deve ser inteiro >= 0.")
        if isinstance(self.kind, str) and not isinstance(self.kind, VoiceTurnEventKind):
            try:
                parsed_kind = VoiceTurnEventKind(self.kind.strip().lower())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: tipo de evento de voz inválido: {self.kind!r}"
                ) from exc
            object.__setattr__(self, "kind", parsed_kind)
        elif not isinstance(self.kind, VoiceTurnEventKind):
            raise LangGraphContractError(
                f"FAIL_CLOSED: tipo de evento de voz inválido: {self.kind!r}"
            )

        if self.audio_chunk is not None:
            if not isinstance(self.audio_chunk, (bytes, bytearray)) or len(self.audio_chunk) == 0:
                raise LangGraphContractError(
                    "FAIL_CLOSED: audio_chunk deve ser bytes não vazios quando informado."
                )
            raw_chunk = bytes(self.audio_chunk)
            computed_digest = hashlib.sha256(raw_chunk).hexdigest()
            if self.audio_chunk_sha256 is not None:
                expected_digest = _validate_sha256_hex(
                    self.audio_chunk_sha256, "audio_chunk_sha256"
                )
                if not hmac.compare_digest(computed_digest, expected_digest):
                    raise LangGraphContractError(
                        "FAIL_CLOSED: audio_chunk_sha256 divergente do digest real de audio_chunk."
                    )
            object.__setattr__(self, "audio_chunk", raw_chunk)
            object.__setattr__(self, "audio_chunk_sha256", computed_digest)
        elif self.audio_chunk_sha256 is not None:
            object.__setattr__(
                self,
                "audio_chunk_sha256",
                _validate_sha256_hex(self.audio_chunk_sha256, "audio_chunk_sha256"),
            )

        if self.kind == VoiceTurnEventKind.STT_FINAL:
            if not isinstance(self.text, str) or not self.text.strip():
                raise LangGraphContractError(
                    "FAIL_CLOSED: evento STT_FINAL exige transcrição não vazia em 'text'."
                )
        elif self.kind == VoiceTurnEventKind.TTS_AUDIO_CHUNK:
            if self.audio_chunk is None and self.audio_chunk_sha256 is None:
                raise LangGraphContractError(
                    "FAIL_CLOSED: evento TTS_AUDIO_CHUNK exige audio_chunk ou audio_chunk_sha256."
                )
        elif self.kind == VoiceTurnEventKind.BARGE_IN_ABORTED:
            resolved_reason = (
                _validate_non_empty_str(self.cancel_reason, "cancel_reason")
                if self.cancel_reason is not None
                else "barge_in"
            )
            object.__setattr__(self, "cancel_reason", resolved_reason)

        if self.cancel_reason is not None and self.kind != VoiceTurnEventKind.BARGE_IN_ABORTED:
            object.__setattr__(
                self, "cancel_reason", _validate_non_empty_str(self.cancel_reason, "cancel_reason")
            )

        object.__setattr__(self, "metadata", _normalize_metadata(self.metadata))

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do evento de voz (sem bytes brutos)."""
        return {
            "audio_chunk_sha256": self.audio_chunk_sha256,
            "audio_chunk_size_bytes": len(self.audio_chunk) if self.audio_chunk is not None else 0,
            "cancel_reason": self.cancel_reason,
            "kind": self.kind.value,
            "metadata": dict(self.metadata),
            "sequence": self.sequence,
            "text": self.text,
            "turn_id": self.turn_id,
        }


@runtime_checkable
class VoiceTurnAdapter(Protocol):
    """Protocolo plugável de turno de voz (STT -> LLM -> TTS) com cancelamento por `barge-in`."""

    def stream_turn(
        self,
        request: VoiceTurnRequest,
        *,
        cancellation_token: CancellationToken | None = None,
    ) -> Iterator[VoiceTurnEvent]:
        """Executa o turno de voz em streaming, abortando imediatamente se o token for cancelado."""
        ...


@runtime_checkable
class ArkheGraphAdapter(Protocol):
    """Protocolo de adaptação que isola o núcleo Arkhe da API externa do LangGraph."""

    @property
    def checkpointer_kind(self) -> CheckpointerKind:
        """Indica o tipo de checkpointer ativo (`memory` ou `postgres`)."""
        ...

    def invoke(self, request: ArkheGraphInput) -> ArkheGraphResult:
        """Executa um fluxo declarativo em grafo e persiste o checkpoint da thread."""
        ...

    def resume(
        self,
        thread_id: str,
        *,
        step_input: str | None = None,
        attachments: Sequence[MultimodalAttachment] = (),
    ) -> ArkheGraphResult:
        """Retoma uma thread existente a partir do último checkpoint persistido (fail-closed)."""
        ...

    def get_state_digest(self, thread_id: str) -> str | None:
        """Retorna o digest `SHA-256` determinístico do último checkpoint da thread, se existir."""
        ...

    def get_checkpoint_history(self, thread_id: str) -> tuple[str, ...]:
        """Lista os identificadores de checkpoint persistidos para a thread informada."""
        ...


__all__ = [
    "ALLOWED_MIME_TYPES_BY_MODALITY",
    "DEFAULT_MAX_AUDIO_BYTES",
    "DEFAULT_MAX_AUDIO_DURATION_MS",
    "DEFAULT_MAX_IMAGE_BYTES",
    "DEFAULT_MAX_IMAGE_HEIGHT",
    "DEFAULT_MAX_IMAGE_WIDTH",
    "GRAPH_INPUT_DIGEST_DOMAIN",
    "LANGGRAPH_CONTRACT_SCHEMA_VERSION",
    "LANGGRAPH_STATE_DIGEST_DOMAIN",
    "MULTIMODAL_ATTACHMENT_DIGEST_DOMAIN",
    "TOOL_CAPABILITY_POLICY_DIGEST_DOMAIN",
    "VISION_ALLOWED_MIME_TYPES",
    "VISION_EXTRACTION_DIGEST_DOMAIN",
    "VOICE_TURN_REQUEST_DIGEST_DOMAIN",
    "ArkheGraphAdapter",
    "ArkheGraphInput",
    "ArkheGraphResult",
    "CancellationToken",
    "CheckpointerKind",
    "GraphExecutionStatus",
    "GraphStepRecord",
    "GroundedTextRegion",
    "LangGraphContractError",
    "MediaModality",
    "MultimodalAttachment",
    "ToolCapabilityPolicy",
    "VisionDocumentExtraction",
    "VisionOcrAdapter",
    "VisionPayloadLimits",
    "VoiceTurnAdapter",
    "VoiceTurnEvent",
    "VoiceTurnEventKind",
    "VoiceTurnRequest",
    "canonical_json_dumps",
    "compute_canonical_state_digest",
    "verify_canonical_state_digest",
    "verify_thread_context_binding",
]
