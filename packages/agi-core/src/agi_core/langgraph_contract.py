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
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlparse

LANGGRAPH_CONTRACT_SCHEMA_VERSION: str = "arkhe.langgraph-contract.v1"
LANGGRAPH_STATE_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:STATE:v1\x00"
MULTIMODAL_ATTACHMENT_DIGEST_DOMAIN: bytes = b"ARKHE:MULTIMODAL:ATTACHMENT:v1\x00"
GRAPH_INPUT_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:INPUT:v1\x00"
TOOL_CAPABILITY_POLICY_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:TOOL_POLICY:v1\x00"
BROWSER_SANDBOX_CONFIG_DIGEST_DOMAIN: bytes = b"ARKHE:MCP:BROWSER_SANDBOX:v1\x00"
_FORBIDDEN_CAPABILITY_WILDCARDS: frozenset[str] = frozenset({"*", "all", "any"})
_FORBIDDEN_BROWSER_METADATA_HOSTS: frozenset[str] = frozenset(
    {"169.254.169.254", "metadata.google.internal", "0.0.0.0", "::", "[::]"}
)

MCP_BROWSER_TOOL_NAMES: tuple[str, ...] = (
    "browser.navigate",
    "browser.click",
    "browser.fill",
    "browser.extract_dom",
)

MCP_BROWSER_TOOL_SCHEMAS: Mapping[str, Mapping[str, Any]] = {
    "browser.navigate": {
        "type": "object",
        "additionalProperties": False,
        "required": ["session_id", "url"],
        "properties": {
            "session_id": {"type": "string", "minLength": 1},
            "url": {"type": "string", "minLength": 1},
        },
    },
    "browser.click": {
        "type": "object",
        "additionalProperties": False,
        "required": ["session_id", "selector"],
        "properties": {
            "session_id": {"type": "string", "minLength": 1},
            "selector": {"type": "string", "minLength": 1},
        },
    },
    "browser.fill": {
        "type": "object",
        "additionalProperties": False,
        "required": ["session_id", "selector", "value"],
        "properties": {
            "session_id": {"type": "string", "minLength": 1},
            "selector": {"type": "string", "minLength": 1},
            "value": {"type": "string"},
        },
    },
    "browser.extract_dom": {
        "type": "object",
        "additionalProperties": False,
        "required": ["session_id"],
        "properties": {
            "session_id": {"type": "string", "minLength": 1},
            "selector": {"type": "string", "minLength": 1},
        },
    },
}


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


def _normalize_allowed_browser_domain(raw: Any) -> str:
    if not isinstance(raw, str):
        raise LangGraphContractError(
            "FAIL_CLOSED: cada entrada em allowed_domains deve ser string."
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise LangGraphContractError(
            "FAIL_CLOSED: domínio em allowed_domains não pode conter caracteres de controle."
        )
    cleaned = raw.strip().lower()
    if not cleaned:
        raise LangGraphContractError("FAIL_CLOSED: domínio vazio em allowed_domains.")
    if "*" in cleaned:
        raise LangGraphContractError(
            f"FAIL_CLOSED: wildcard proibido em allowed_domains: {cleaned!r}."
        )
    if any(token in cleaned for token in ("://", "/", "\\", "@", "?", "#", ":")):
        raise LangGraphContractError(
            f"FAIL_CLOSED: entrada inválida em allowed_domains: {cleaned!r} "
            "(informe apenas o host, sem esquema, porta ou caminho)."
        )
    if cleaned in _FORBIDDEN_BROWSER_METADATA_HOSTS:
        raise LangGraphContractError(
            f"FAIL_CLOSED: host {cleaned!r} bloqueado pela proteção anti-SSRF."
        )
    return cleaned


@dataclass(frozen=True)
class BrowserSandboxConfig:
    """Política fail-closed de sandbox para o sidecar MCP `browser.*`."""

    allowed_domains: tuple[str, ...]
    max_concurrent_sessions: int = 4
    session_ttl_ms: int = 30_000
    max_response_bytes: int = 262_144
    request_timeout_ms: int = 5_000

    def __post_init__(self) -> None:
        raw_domains = self.allowed_domains
        if isinstance(raw_domains, (str, bytes)) or not isinstance(raw_domains, Iterable):
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_domains deve ser coleção iterável de hosts."
            )
        normalized_domains = tuple(
            sorted({_normalize_allowed_browser_domain(item) for item in raw_domains})
        )
        if not normalized_domains:
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_domains é obrigatório e não pode estar vazio."
            )
        object.__setattr__(self, "allowed_domains", normalized_domains)

        for field_name in (
            "max_concurrent_sessions",
            "session_ttl_ms",
            "max_response_bytes",
            "request_timeout_ms",
        ):
            val = getattr(self, field_name)
            if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
                raise LangGraphContractError(f"FAIL_CLOSED: {field_name} deve ser inteiro > 0.")

    def is_domain_allowed(self, host: str) -> bool:
        """Retorna True se `host` normalizado constar exatamente em `allowed_domains`."""
        cleaned = host.strip().lower()
        if cleaned in _FORBIDDEN_BROWSER_METADATA_HOSTS:
            return False
        return cleaned in self.allowed_domains

    def validate_url(self, raw_url: str) -> str:
        """Valida URL com as regras anti-SSRF de `FetchUrlTool` + allowlist obrigatória."""
        if not isinstance(raw_url, str):
            raise LangGraphContractError("FAIL_CLOSED: url deve ser string não vazia.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_url):
            raise LangGraphContractError(
                "FAIL_CLOSED: a URL não pode conter caracteres de controle."
            )
        trimmed = raw_url.strip()
        if not trimmed:
            raise LangGraphContractError("FAIL_CLOSED: a URL não pode ser vazia.")
        if "\\" in trimmed:
            raise LangGraphContractError(
                f"FAIL_CLOSED: URL {trimmed!r} contém barra invertida, não permitida."
            )
        if "@" in trimmed:
            raise LangGraphContractError(
                f"FAIL_CLOSED: URL {trimmed!r} contém '@' (userinfo), não permitido."
            )
        lowered = trimmed.lower()
        if (
            ".." in trimmed
            or "%2e%2e" in lowered
            or "%2e." in lowered
            or ".%2e" in lowered
            or "%5c" in lowered
        ):
            raise LangGraphContractError(
                f"FAIL_CLOSED: URL {trimmed!r} contém sequência de path traversal, não permitida."
            )

        parsed = urlparse(trimmed)
        if parsed.scheme not in ("http", "https"):
            raise LangGraphContractError(
                f"FAIL_CLOSED: esquema {parsed.scheme!r} não permitido; use apenas 'http' ou 'https'."
            )
        if parsed.username is not None or parsed.password is not None:
            raise LangGraphContractError(
                "FAIL_CLOSED: credenciais embutidas na URL não são permitidas."
            )
        if "//" in (parsed.path or ""):
            raise LangGraphContractError(
                f"FAIL_CLOSED: caminho {parsed.path!r} contém '//', não permitido."
            )
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise LangGraphContractError(f"FAIL_CLOSED: URL {trimmed!r} sem host.")
        if host in _FORBIDDEN_BROWSER_METADATA_HOSTS:
            raise LangGraphContractError(
                f"FAIL_CLOSED: host {host!r} bloqueado pela proteção anti-SSRF."
            )
        if not self.is_domain_allowed(host):
            raise LangGraphContractError(
                f"FAIL_CLOSED: domínio {host!r} fora da allowlist configurada."
            )
        return trimmed

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da política de sandbox DOM."""
        return {
            "allowed_domains": list(self.allowed_domains),
            "max_concurrent_sessions": self.max_concurrent_sessions,
            "max_response_bytes": self.max_response_bytes,
            "request_timeout_ms": self.request_timeout_ms,
            "session_ttl_ms": self.session_ttl_ms,
        }

    def config_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico da política de sandbox DOM."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(BROWSER_SANDBOX_CONFIG_DIGEST_DOMAIN + encoded).hexdigest()


def validate_browser_tool_arguments(
    tool_name: str,
    arguments: Mapping[str, Any],
) -> dict[str, Any]:
    """Valida argumentos contra os schemas JSON estritos das 4 tools MCP `browser.*`."""
    schema = MCP_BROWSER_TOOL_SCHEMAS.get(tool_name)
    if schema is None:
        raise LangGraphContractError(
            f"FAIL_CLOSED: ferramenta browser MCP desconhecida: {tool_name!r}."
        )
    if not isinstance(arguments, Mapping):
        raise LangGraphContractError(
            f"FAIL_CLOSED: argumentos de {tool_name!r} devem ser um Mapping."
        )
    properties: Mapping[str, Mapping[str, Any]] = schema["properties"]
    required: Sequence[str] = schema["required"]
    unknown = sorted(set(arguments.keys()) - set(properties.keys()))
    if unknown:
        raise LangGraphContractError(
            f"FAIL_CLOSED: campos desconhecidos em {tool_name!r}: {', '.join(unknown)}."
        )
    normalized: dict[str, Any] = {}
    for req in required:
        if req not in arguments:
            raise LangGraphContractError(
                f"FAIL_CLOSED: campo obrigatório {req!r} ausente em {tool_name!r}."
            )
    for key, val in arguments.items():
        if key == "selector" and tool_name == "browser.extract_dom" and val is None:
            continue
        if not isinstance(val, str):
            raise LangGraphContractError(
                f"FAIL_CLOSED: campo {key!r} em {tool_name!r} deve ser string."
            )
        min_length = int(properties[key].get("minLength", 0))
        cleaned = val.strip() if min_length > 0 else val
        if len(cleaned) < min_length:
            raise LangGraphContractError(
                f"FAIL_CLOSED: campo {key!r} em {tool_name!r} deve ser string não vazia."
            )
        normalized[key] = cleaned
    return normalized


@runtime_checkable
class McpBrowserSidecarAdapter(Protocol):
    """Protocolo do cliente/adaptador MCP para o sidecar DOM sandboxed."""

    @property
    def config(self) -> BrowserSandboxConfig:
        """Política de sandbox ativa no sidecar MCP."""
        ...

    def list_tools(self) -> tuple[str, ...]:
        """Retorna os nomes das ferramentas expostas pelo servidor MCP sidecar."""
        ...

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Invoca uma ferramenta `browser.*` no processo sidecar MCP."""
        ...

    def close(self) -> None:
        """Encerra o processo sidecar MCP e libera recursos."""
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
    "BROWSER_SANDBOX_CONFIG_DIGEST_DOMAIN",
    "GRAPH_INPUT_DIGEST_DOMAIN",
    "LANGGRAPH_CONTRACT_SCHEMA_VERSION",
    "LANGGRAPH_STATE_DIGEST_DOMAIN",
    "MCP_BROWSER_TOOL_NAMES",
    "MCP_BROWSER_TOOL_SCHEMAS",
    "MULTIMODAL_ATTACHMENT_DIGEST_DOMAIN",
    "TOOL_CAPABILITY_POLICY_DIGEST_DOMAIN",
    "ArkheGraphAdapter",
    "ArkheGraphInput",
    "ArkheGraphResult",
    "BrowserSandboxConfig",
    "CheckpointerKind",
    "GraphExecutionStatus",
    "GraphStepRecord",
    "LangGraphContractError",
    "McpBrowserSidecarAdapter",
    "MediaModality",
    "MultimodalAttachment",
    "ToolCapabilityPolicy",
    "canonical_json_dumps",
    "compute_canonical_state_digest",
    "validate_browser_tool_arguments",
    "verify_canonical_state_digest",
    "verify_thread_context_binding",
]
