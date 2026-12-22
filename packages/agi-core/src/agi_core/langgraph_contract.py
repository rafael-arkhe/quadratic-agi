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
CODE_INTERPRETER_TOOL_NAME: str = "code_interpreter"
CODE_INTERPRETER_EXEC_CAPABILITY: str = "code_interpreter:exec"
WASM_LINEAR_MEMORY_PAGE_BYTES: int = 64 * 1024
DEFAULT_CODE_INTERPRETER_MAX_FUEL: int = 1_000_000
MAX_CODE_INTERPRETER_FUEL: int = 50_000_000
DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES: int = 16 * 1024 * 1024
MAX_CODE_INTERPRETER_MEMORY_BYTES: int = 64 * 1024 * 1024
DEFAULT_CODE_INTERPRETER_TIMEOUT_MS: int = 5_000
MAX_CODE_INTERPRETER_TIMEOUT_MS: int = 30_000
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


def _validate_strict_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LangGraphContractError(
            f"FAIL_CLOSED: campo {field_name} deve ser inteiro (não bool): {value!r}."
        )
    return value


@dataclass(frozen=True)
class CodeInterpreterLimits:
    """Limites rígidos fail-closed para execução determinística em sandbox WASM (`egress = 0`)."""

    max_fuel: int = DEFAULT_CODE_INTERPRETER_MAX_FUEL
    max_memory_bytes: int = DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES
    timeout_ms: int = DEFAULT_CODE_INTERPRETER_TIMEOUT_MS
    allow_network: bool = False

    def __post_init__(self) -> None:
        max_fuel = _validate_strict_int(self.max_fuel, "max_fuel")
        max_memory_bytes = _validate_strict_int(self.max_memory_bytes, "max_memory_bytes")
        timeout_ms = _validate_strict_int(self.timeout_ms, "timeout_ms")
        if not isinstance(self.allow_network, bool) or self.allow_network:
            raise LangGraphContractError(
                "FAIL_CLOSED: allow_network deve ser False (egress = 0) no code_interpreter."
            )
        if max_fuel <= 0 or max_fuel > MAX_CODE_INTERPRETER_FUEL:
            raise LangGraphContractError(
                f"FAIL_CLOSED: max_fuel ({max_fuel}) fora do intervalo permitido "
                f"(1..={MAX_CODE_INTERPRETER_FUEL})."
            )
        if (
            max_memory_bytes < WASM_LINEAR_MEMORY_PAGE_BYTES
            or max_memory_bytes > MAX_CODE_INTERPRETER_MEMORY_BYTES
        ):
            raise LangGraphContractError(
                f"FAIL_CLOSED: max_memory_bytes ({max_memory_bytes}) fora do intervalo permitido "
                f"({WASM_LINEAR_MEMORY_PAGE_BYTES}..={MAX_CODE_INTERPRETER_MEMORY_BYTES})."
            )
        if timeout_ms <= 0 or timeout_ms > MAX_CODE_INTERPRETER_TIMEOUT_MS:
            raise LangGraphContractError(
                f"FAIL_CLOSED: timeout_ms ({timeout_ms}) fora do intervalo permitido "
                f"(1..={MAX_CODE_INTERPRETER_TIMEOUT_MS})."
            )

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> CodeInterpreterLimits:
        """Constrói `CodeInterpreterLimits` a partir de um dicionário em modo fail-closed."""
        if not isinstance(raw, Mapping):
            raise LangGraphContractError(
                "FAIL_CLOSED: campo 'limits' de code_interpreter deve ser um Mapping."
            )
        allowed_keys = frozenset({"max_fuel", "max_memory_bytes", "timeout_ms", "allow_network"})
        unknown = sorted(set(raw.keys()) - allowed_keys)
        if unknown:
            raise LangGraphContractError(
                f"FAIL_CLOSED: chaves desconhecidas em limits de code_interpreter: {', '.join(unknown)}."
            )
        return cls(
            max_fuel=raw.get("max_fuel", DEFAULT_CODE_INTERPRETER_MAX_FUEL),
            max_memory_bytes=raw.get("max_memory_bytes", DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES),
            timeout_ms=raw.get("timeout_ms", DEFAULT_CODE_INTERPRETER_TIMEOUT_MS),
            allow_network=raw.get("allow_network", False),
        )

    def enforce_within_ceiling(self, ceiling: CodeInterpreterLimits) -> None:
        """Garante que os limites solicitados não excedam o teto da política (fail-closed)."""
        if self.max_fuel > ceiling.max_fuel:
            raise LangGraphContractError(
                f"FAIL_CLOSED: max_fuel solicitado ({self.max_fuel}) excede o teto ({ceiling.max_fuel})."
            )
        if self.max_memory_bytes > ceiling.max_memory_bytes:
            raise LangGraphContractError(
                f"FAIL_CLOSED: max_memory_bytes solicitado ({self.max_memory_bytes}) "
                f"excede o teto ({ceiling.max_memory_bytes})."
            )
        if self.timeout_ms > ceiling.timeout_ms:
            raise LangGraphContractError(
                f"FAIL_CLOSED: timeout_ms solicitado ({self.timeout_ms}) "
                f"excede o teto ({ceiling.timeout_ms})."
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível dos limites do sandbox."""
        return {
            "allow_network": self.allow_network,
            "max_fuel": self.max_fuel,
            "max_memory_bytes": self.max_memory_bytes,
            "timeout_ms": self.timeout_ms,
        }


@dataclass(frozen=True)
class CodeInterpreterRequest:
    """Contrato determinístico de entrada para execução em sandbox WebAssembly (`wasmtime`)."""

    wasm_wat: str | None = None
    wasm_hex: str | None = None
    limits: CodeInterpreterLimits = field(default_factory=CodeInterpreterLimits)

    def __post_init__(self) -> None:
        if not isinstance(self.limits, CodeInterpreterLimits):
            raise LangGraphContractError(
                "FAIL_CLOSED: limits deve ser instância de CodeInterpreterLimits."
            )
        has_wat = self.wasm_wat is not None
        has_hex = self.wasm_hex is not None
        if has_wat == has_hex:
            raise LangGraphContractError(
                "FAIL_CLOSED: informe exatamente um entre 'wasm_wat' ou 'wasm_hex'."
            )
        if self.wasm_wat is not None:
            object.__setattr__(self, "wasm_wat", _validate_non_empty_str(self.wasm_wat, "wasm_wat"))
        if self.wasm_hex is not None:
            cleaned_hex = _validate_non_empty_str(self.wasm_hex, "wasm_hex").lower()
            try:
                bytes.fromhex(cleaned_hex)
            except ValueError as exc:
                raise LangGraphContractError(
                    "FAIL_CLOSED: wasm_hex deve conter hexadecimal válido."
                ) from exc
            object.__setattr__(self, "wasm_hex", cleaned_hex)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da requisição de sandbox."""
        payload: dict[str, Any] = {"limits": self.limits.to_canonical_dict()}
        if self.wasm_wat is not None:
            payload["wasm_wat"] = self.wasm_wat
        if self.wasm_hex is not None:
            payload["wasm_hex"] = self.wasm_hex
        return payload


@dataclass(frozen=True)
class CodeInterpreterOutput:
    """Contrato determinístico de saída de uma execução concluída no sandbox WASM."""

    stdout: str
    stdout_sha256: str
    fuel_consumed: int
    exit_code: int

    def __post_init__(self) -> None:
        if not isinstance(self.stdout, str):
            raise LangGraphContractError("FAIL_CLOSED: stdout deve ser string.")
        digest = _validate_sha256_hex(self.stdout_sha256, "stdout_sha256")
        expected_digest = hashlib.sha256(self.stdout.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(digest, expected_digest):
            raise LangGraphContractError(
                "FAIL_CLOSED: stdout_sha256 divergente do digest SHA-256 de stdout."
            )
        object.__setattr__(self, "stdout_sha256", digest)
        fuel = _validate_strict_int(self.fuel_consumed, "fuel_consumed")
        if fuel < 0:
            raise LangGraphContractError(
                f"FAIL_CLOSED: fuel_consumed não pode ser negativo: {fuel}."
            )
        _validate_strict_int(self.exit_code, "exit_code")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da saída do sandbox."""
        return {
            "exit_code": self.exit_code,
            "fuel_consumed": self.fuel_consumed,
            "stdout": self.stdout,
            "stdout_sha256": self.stdout_sha256,
        }


@dataclass(frozen=True)
class ToolCapabilityPolicy:
    """Política determinística e fail-closed de capabilities mínimas por ferramenta."""

    allowed_capabilities: frozenset[str] = frozenset()
    tool_capabilities: tuple[tuple[str, tuple[str, ...]], ...] = ()
    code_interpreter_limits: CodeInterpreterLimits | None = None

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
            if (
                clean_tool == CODE_INTERPRETER_TOOL_NAME
                and CODE_INTERPRETER_EXEC_CAPABILITY not in clean_caps
            ):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: ferramenta {CODE_INTERPRETER_TOOL_NAME!r} exige a capability "
                    f"obrigatória {CODE_INTERPRETER_EXEC_CAPABILITY!r}."
                )
            normalized_tools[clean_tool] = clean_caps
        object.__setattr__(
            self,
            "tool_capabilities",
            tuple(sorted(normalized_tools.items(), key=lambda entry: entry[0])),
        )
        if self.code_interpreter_limits is not None and not isinstance(
            self.code_interpreter_limits, CodeInterpreterLimits
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: code_interpreter_limits deve ser instância de CodeInterpreterLimits."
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
        required_set = set(declared_caps).union(extra_caps)
        if clean_tool == CODE_INTERPRETER_TOOL_NAME:
            required_set.add(CODE_INTERPRETER_EXEC_CAPABILITY)
        effective_caps = tuple(sorted(required_set))
        missing = tuple(cap for cap in effective_caps if cap not in self.allowed_capabilities)
        if missing:
            raise LangGraphContractError(
                f"FAIL_CLOSED: capability não autorizada para ferramenta {clean_tool!r}: "
                f"{', '.join(missing)}."
            )
        return effective_caps

    def validate_code_interpreter_arguments(
        self,
        arguments: Mapping[str, Any],
    ) -> CodeInterpreterLimits:
        """Valida argumentos e limites do `code_interpreter` contra o teto da política (fail-closed)."""
        if not isinstance(arguments, Mapping):
            raise LangGraphContractError(
                "FAIL_CLOSED: arguments de code_interpreter deve ser um Mapping."
            )
        ceiling = self.code_interpreter_limits or CodeInterpreterLimits()
        raw_limits = arguments.get("limits")
        if raw_limits is None:
            effective_limits = ceiling
        elif isinstance(raw_limits, CodeInterpreterLimits):
            effective_limits = raw_limits
        else:
            effective_limits = CodeInterpreterLimits.from_mapping(raw_limits)
        effective_limits.enforce_within_ceiling(ceiling)
        return effective_limits

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da política de capabilities."""
        payload: dict[str, Any] = {
            "allowed_capabilities": sorted(self.allowed_capabilities),
            "tool_capabilities": {tool: list(caps) for tool, caps in self.tool_capabilities},
        }
        if self.code_interpreter_limits is not None:
            payload["code_interpreter_limits"] = self.code_interpreter_limits.to_canonical_dict()
        return payload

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
    "CODE_INTERPRETER_EXEC_CAPABILITY",
    "CODE_INTERPRETER_TOOL_NAME",
    "DEFAULT_CODE_INTERPRETER_MAX_FUEL",
    "DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES",
    "DEFAULT_CODE_INTERPRETER_TIMEOUT_MS",
    "DEFAULT_MAX_AUDIO_BYTES",
    "DEFAULT_MAX_AUDIO_DURATION_MS",
    "GRAPH_INPUT_DIGEST_DOMAIN",
    "LANGGRAPH_CONTRACT_SCHEMA_VERSION",
    "LANGGRAPH_STATE_DIGEST_DOMAIN",
    "MAX_CODE_INTERPRETER_FUEL",
    "MAX_CODE_INTERPRETER_MEMORY_BYTES",
    "MAX_CODE_INTERPRETER_TIMEOUT_MS",
    "MULTIMODAL_ATTACHMENT_DIGEST_DOMAIN",
    "TOOL_CAPABILITY_POLICY_DIGEST_DOMAIN",
    "VOICE_TURN_REQUEST_DIGEST_DOMAIN",
    "WASM_LINEAR_MEMORY_PAGE_BYTES",
    "ArkheGraphAdapter",
    "ArkheGraphInput",
    "ArkheGraphResult",
    "CancellationToken",
    "CheckpointerKind",
    "CodeInterpreterLimits",
    "CodeInterpreterOutput",
    "CodeInterpreterRequest",
    "GraphExecutionStatus",
    "GraphStepRecord",
    "LangGraphContractError",
    "MediaModality",
    "MultimodalAttachment",
    "ToolCapabilityPolicy",
    "VoiceTurnAdapter",
    "VoiceTurnEvent",
    "VoiceTurnEventKind",
    "VoiceTurnRequest",
    "canonical_json_dumps",
    "compute_canonical_state_digest",
    "verify_canonical_state_digest",
    "verify_thread_context_binding",
]
