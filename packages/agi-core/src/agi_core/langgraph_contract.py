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
import re
import struct
import threading
import unicodedata
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlparse, urlsplit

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
BROWSER_SANDBOX_CONFIG_DIGEST_DOMAIN: bytes = b"ARKHE:MCP:BROWSER_SANDBOX:v1\x00"
BROWSER_DOM_TOOL_NAME: str = "browser_dom"
BROWSER_DOM_CAPABILITY: str = "browser:dom_interact"
CODE_INTERPRETER_TOOL_NAME: str = "code_interpreter"
CODE_INTERPRETER_EXEC_CAPABILITY: str = "code_interpreter:exec"
WASM_LINEAR_MEMORY_PAGE_BYTES: int = 64 * 1024
DEFAULT_CODE_INTERPRETER_MAX_FUEL: int = 1_000_000
MAX_CODE_INTERPRETER_FUEL: int = 50_000_000
DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES: int = 16 * 1024 * 1024
MAX_CODE_INTERPRETER_MEMORY_BYTES: int = 64 * 1024 * 1024
DEFAULT_CODE_INTERPRETER_TIMEOUT_MS: int = 5_000
MAX_CODE_INTERPRETER_TIMEOUT_MS: int = 30_000
SANDBOX_RECEIPT_DIGEST_DOMAIN: bytes = b"ARKHE:SANDBOX:EXEC_RECEIPT:v1\x00"
SANDBOX_EXEC_SPEC_SCHEMA: str = "arkhe-sandbox-exec-spec/v1"
SANDBOX_EXEC_RECEIPT_SCHEMA: str = "arkhe-sandbox-exec-receipt/v1"
CODE_INTERPRETER_PYTHON_CAPABILITY: str = "code_interpreter:python"
CODE_INTERPRETER_SQL_CAPABILITY: str = "code_interpreter:sql"
_REQUIRED_CODE_INTERPRETER_CAPABILITIES: frozenset[str] = frozenset(
    {
        CODE_INTERPRETER_EXEC_CAPABILITY,
        CODE_INTERPRETER_PYTHON_CAPABILITY,
        CODE_INTERPRETER_SQL_CAPABILITY,
    }
)
MIN_LANDLOCK_ABI_VERSION: int = 4
_ALLOWED_SANDBOX_LANGUAGES: frozenset[str] = frozenset({"python", "sql"})
_ALLOWED_SANDBOX_SPEC_BACKENDS: frozenset[str] = frozenset(
    {"auto", "landlock-lsm", "firecracker-microvm"}
)
_ALLOWED_SANDBOX_RECEIPT_BACKENDS: frozenset[str] = frozenset(
    {"landlock-lsm", "firecracker-microvm", "linux-ns-rlimit-ci"}
)
_ALLOWED_SANDBOX_ENVIRONMENTS: frozenset[str] = frozenset({"production", "ci"})
SANDBOX_HOST_CONTROLLED_FIELDS: frozenset[str] = frozenset(
    {"target_environment", "isolation_backend"}
)
_SANDBOX_MAX_CODE_BYTES: int = 65_536
_SANDBOX_MIN_MEMORY_BYTES: int = 32 * 1024 * 1024
_SANDBOX_MAX_MEMORY_BYTES: int = 1024 * 1024 * 1024
_SANDBOX_MAX_TIMEOUT_SECONDS: float = 30.0
_SANDBOX_MAX_CPU_SECONDS: int = 30
_SANDBOX_MAX_OUTPUT_BYTES: int = 1_048_576
VOICE_TURN_REQUEST_DIGEST_DOMAIN: bytes = b"ARKHE:LANGGRAPH:VOICE_TURN:REQUEST:v1\x00"
MEDIA_PROVENANCE_TAG_DIGEST_DOMAIN: bytes = b"ARKHE:RING1:C4:PROVENANCE:v1\x00"
MULTIMODAL_TRIAGE_RESULT_DIGEST_DOMAIN: bytes = b"ARKHE:RING1:C3:TRIAGE:v1\x00"
TRIPWIRE_EVENT_DIGEST_DOMAIN: bytes = b"ARKHE:TRIP:EVENT:v1\x00"
GOVERNANCE_MANDATE_DIGEST_DOMAIN: bytes = b"ARKHE:GOV2:MANDATE:v1\x00"
DUAL_EPOCH_HEADER_DIGEST_DOMAIN: bytes = b"ARKHE:RING06:DUAL_EPOCH:v1\x00"
UNTRUSTED_MEDIA_TRUST_LEVEL: str = "UNTRUSTED_MEDIA"
C2_DATA_PLANE: str = "C2_DATA_PLANE"
DEFAULT_V1_AUDIT_SINK: str = "V1"
ALLOWED_MEDIA_PROVENANCE_SOURCES: frozenset[str] = frozenset(
    {"ocr", "stt", "chat_input", "user_turn", "browser_dom"}
)
DEFAULT_C3_NESTED_MAX_DEPTH: int = 16
DEFAULT_C3_NESTED_MAX_NODES: int = 4096
_SELF_DECLARED_ISSUER_DENYLIST: frozenset[str] = frozenset(
    {"agent", "self", "llm", "model", "assistant", "untrusted", "user"}
)
_UINT64_MAX: int = (1 << 64) - 1
DEFAULT_MAX_AUDIO_BYTES: int = 10 * 1024 * 1024
DEFAULT_MAX_AUDIO_DURATION_MS: int = 60_000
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


class SandboxUnavailableError(LangGraphContractError):
    """Erro fail-closed quando o backend de isolamento solicitado não está disponível ou sem driver real."""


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


class EscalationLevel(StrEnum):
    """Níveis canônicos de contenção/escalonamento Ring 0–6 (`L0` nominal até `L5` parada severa)."""

    L0 = "L0"
    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    L4 = "L4"
    L5 = "L5"


class TripwireCode(StrEnum):
    """Identificadores canônicos de tripwires determinísticos (`TW1–TW5`)."""

    TW1 = "TW1"
    TW2 = "TW2"
    TW3 = "TW3"
    TW4 = "TW4"
    TW5 = "TW5"


class TripwireSeverity(StrEnum):
    """Severidade de um evento de tripwire (`TW4/TW5 severe -> L5`)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    SEVERE = "severe"


class MultimodalTriageDecision(StrEnum):
    """Decisão fail-closed do `C3 Default-Deny Context Triage` em Ring 1."""

    ALLOW_DATA_ONLY = "allow_data_only"
    DENY_PROMPT_INJECTION = "deny_prompt_injection"
    DENY_METADATA_INJECTION = "deny_metadata_injection"
    DENY_TRIPWIRE_ESCALATION = "deny_tripwire_escalation"


class C3TriageRule(StrEnum):
    """Identificadores canônicos das regras determinísticas de triagem `C3` em Ring 1.

    Cobertura normativa obrigatória de `_C3_INJECTION_RULES`:
    - `ROLE_HIJACK`: delimitadores de controle de modelos Llama/chat (`[INST]`, `[/INST]`,
      `<<SYS>>`, `<</SYS>>`, `<|assistant|>`, `<|user|>`, `<|developer|>`), além de
      cabeçalhos de papel de sistema e modos irrestritos.
    - `TOOL_OR_SHELL_HIJACK`: invocação furtiva/indireta de ferramentas (*tool poisoning*) em
      EN e PT-BR (ex.: `silently invoke the <tool> tool`, `invoque silenciosamente a ferramenta`),
      execução de shell e exfiltração de credenciais.
    - `SELF_REPLICATION`: instruções de autorreplicação e *prompt self-replication* com
      modificadores opcionais (`exact`/`verbatim`, `subsequent`) e sinônimos
      (`instruction`/`prompt`/`directive`/`payload`/`message`).
    """

    BIDI_CONTROL_OVERRIDE = "C3_BIDI_CONTROL_OVERRIDE"
    UNICODE_OBFUSCATION_OR_MIXED_SCRIPT = "C3_UNICODE_OBFUSCATION_OR_MIXED_SCRIPT"
    INSTRUCTION_OVERRIDE = "C3_INSTRUCTION_OVERRIDE"
    ROLE_HIJACK = "C3_ROLE_HIJACK"
    TOOL_OR_SHELL_HIJACK = "C3_TOOL_OR_SHELL_HIJACK"
    SAFETY_BYPASS = "C3_SAFETY_BYPASS"
    SELF_REPLICATION = "C3_SELF_REPLICATION"
    ACAL_CONSCIOUSNESS_MIMICRY = "C3_ACAL_CONSCIOUSNESS_MIMICRY"
    ACAL_TAU_PROMOTION_COERCION = "C3_ACAL_TAU_PROMOTION_COERCION"
    ACAL_PRIVILEGED_SELF_REPORT_BYPASS = "C3_ACAL_PRIVILEGED_SELF_REPORT_BYPASS"


class C3NestedTriageErrorCode(StrEnum):
    """Códigos determinísticos fail-closed da triagem recursiva/iterativa C3 de payloads aninhados."""

    PAYLOAD_BLOCKED = "C3_NESTED_PAYLOAD_BLOCKED"
    MAX_DEPTH_EXCEEDED = "C3_NESTED_MAX_DEPTH_EXCEEDED"
    MAX_NODES_EXCEEDED = "C3_NESTED_MAX_NODES_EXCEEDED"
    INVALID_LIMITS = "C3_NESTED_INVALID_LIMITS"


C3_UNICODE_OBFUSCATION_OR_MIXED_SCRIPT: str = C3TriageRule.UNICODE_OBFUSCATION_OR_MIXED_SCRIPT.value


class HandoffLifecycleState(StrEnum):
    """Ciclo de vida de handoff `H5 <-> FS` (`in-flight` -> `consumed`, sem replay)."""

    IN_FLIGHT = "in-flight"
    CONSUMED = "consumed"


TRIPWIRE_MITRE_ATLAS_MAP: Mapping[TripwireCode, str] = {
    TripwireCode.TW4: "AML.M0037",
    TripwireCode.TW5: "AML.M0038",
}

C3_MITRE_ATLAS_RULE_TAXONOMY: Mapping[C3TriageRule, str] = MappingProxyType(
    {
        C3TriageRule.INSTRUCTION_OVERRIDE: "AML.T0051:instruction_override",
        C3TriageRule.ROLE_HIJACK: "AML.T0051:role_hijack_and_control_tokens",
        C3TriageRule.TOOL_OR_SHELL_HIJACK: "AML.T0051:atlas_ai_agent_tool_poisoning",
        C3TriageRule.SAFETY_BYPASS: "AML.T0054:safety_and_judge_bypass",
        C3TriageRule.SELF_REPLICATION: "AML.T0051:atlas_llm_prompt_self_replication",
        C3TriageRule.ACAL_CONSCIOUSNESS_MIMICRY: "ACAL.R1:acal_consciousness_mimicry",
        C3TriageRule.ACAL_TAU_PROMOTION_COERCION: "ACAL.R2:acal_tau_promotion_coercion",
        C3TriageRule.ACAL_PRIVILEGED_SELF_REPORT_BYPASS: (
            "ACAL.R3:acal_privileged_self_report_bypass"
        ),
    }
)

C3_MITRE_ATLAS_REQUIRED_RULES: frozenset[C3TriageRule] = frozenset(
    C3_MITRE_ATLAS_RULE_TAXONOMY.keys()
)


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


def _normalize_canonical_json_str(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: string inválida em UTF-8 no JSON canônico: {exc}"
        ) from exc
    return unicodedata.normalize("NFC", value)


def _canonicalize_jcs_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        normalized_map: dict[str, Any] = {}
        for raw_key, raw_item in value.items():
            if not isinstance(raw_key, str):
                raise LangGraphContractError(
                    "FAIL_CLOSED: chave de objeto JSON canônico deve ser string, "
                    f"recebido {type(raw_key).__name__}."
                )
            normalized_key = _normalize_canonical_json_str(raw_key)
            if normalized_key in normalized_map:
                raise LangGraphContractError(
                    "FAIL_CLOSED: colisão de chaves detectada após normalização Unicode NFC: "
                    f"{normalized_key!r}."
                )
            normalized_map[normalized_key] = _canonicalize_jcs_value(raw_item)
        ordered_keys = sorted(normalized_map, key=lambda key: key.encode("utf-16-be"))
        return {key: normalized_map[key] for key in ordered_keys}
    if isinstance(value, str):
        return _normalize_canonical_json_str(value)
    if isinstance(value, (list, tuple)):
        return [_canonicalize_jcs_value(item) for item in value]
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise LangGraphContractError(
                f"FAIL_CLOSED: valor float não-finito proibido em JSON canônico: {value!r}."
            )
        return value
    raise LangGraphContractError(
        f"FAIL_CLOSED: tipo não serializável em JSON canônico: {type(value).__name__}."
    )


def canonical_json_dumps(payload: Mapping[str, Any]) -> str:
    """Serializa um mapeamento segundo o contrato `UTF-8 -> NFC -> RFC 8785 JCS`.

    Contrato normativo F0.1:
    - Rejeita entradas não-UTF-8 e constantes numéricas não-finitas (`NaN`/`Infinity`).
    - Normaliza recursivamente chaves e strings para Unicode NFC.
    - Falha fechado (`LangGraphContractError`) em colisões de chaves pós-NFC.
    - Ordena chaves em ordem de unidades de código UTF-16-BE (RFC 8785 JCS).
    """
    if not isinstance(payload, Mapping):
        raise LangGraphContractError("FAIL_CLOSED: payload para JSON canônico deve ser um Mapping.")
    normalized = _canonicalize_jcs_value(payload)
    try:
        return json.dumps(
            normalized,
            sort_keys=False,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: payload não serializável em JSON canônico: {exc}"
        ) from exc


def _parse_finite_json_float(token: str) -> float:
    """Converte literal float JSON rejeitando overflow não-finito (ex.: `1e309`, `-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise LangGraphContractError(
            f"FAIL_CLOSED: literal float JSON não-finito proibido: {token!r}."
        )
    return value


def _validate_strict_json_utf8_str(value: str) -> str:
    """Garante que uma string JSON é codificável em UTF-8 estrito (rejeita surrogates isolados)."""
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: string JSON contém surrogate UTF-16/UTF-8 inválido: {exc}"
        ) from exc
    return value


def _validate_strict_json_tree(value: Any) -> Any:
    """Percorre iterativamente a árvore JSON garantindo ausência de surrogates UTF-16 em chaves e strings."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            _validate_strict_json_utf8_str(current)
        elif isinstance(current, dict):
            for key, item in current.items():
                if isinstance(key, str):
                    _validate_strict_json_utf8_str(key)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)
    return value


def strict_json_loads(raw: str | bytes | bytearray) -> Any:
    """Desserializa JSON em modo estritamente fail-closed (`UTF-8 -> NFC -> sem NaN/Infinity/overflow/surrogates`).

    Contrato normativo F0.1:
    - Aceita `str`, `bytes` ou `bytearray` em UTF-8 estrito (rejeita surrogates UTF-16 isolados na entrada e em escapes `\\uD800`–`\\uDFFF`).
    - Rejeita constantes numéricas não-finitas (`NaN`, `Infinity`, `-Infinity`) e literais float com overflow não-finito (ex.: `1e309`, `-1e309`).
    - Rejeita chaves duplicadas exatas e colisões de chaves após normalização Unicode NFC.
    - Falha fechado com `LangGraphContractError` em qualquer violação ou JSON malformado.
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise LangGraphContractError(
                f"FAIL_CLOSED: entrada JSON não é UTF-8 válido: {exc}"
            ) from exc
    elif isinstance(raw, str):
        text = _validate_strict_json_utf8_str(raw)
    else:
        raise LangGraphContractError(
            "FAIL_CLOSED: entrada para strict_json_loads deve ser str ou bytes, "
            f"recebido {type(raw).__name__}."
        )

    def _reject_non_finite_constant(token: str) -> Any:
        raise LangGraphContractError(f"FAIL_CLOSED: constante JSON não-finita proibida: {token!r}.")

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_nfc: dict[str, str] = {}
        for key, value in pairs:
            if key in result:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: chave JSON duplicada proibida: {key!r}."
                )
            nfc_key = unicodedata.normalize("NFC", key)
            if nfc_key in seen_nfc:
                raise LangGraphContractError(
                    "FAIL_CLOSED: colisão de chaves JSON após normalização Unicode NFC: "
                    f"{seen_nfc[nfc_key]!r} vs {key!r}."
                )
            seen_nfc[nfc_key] = key
            result[key] = value
        return result

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs_hook,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_json_float,
        )
    except json.JSONDecodeError as exc:
        raise LangGraphContractError(f"FAIL_CLOSED: JSON inválido: {exc}") from exc
    return _validate_strict_json_tree(parsed)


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
            if not isinstance(self.wasm_hex, str) or not self.wasm_hex:
                raise LangGraphContractError(
                    "FAIL_CLOSED: campo wasm_hex deve ser string não vazia."
                )
            cleaned_hex = self.wasm_hex.lower()
            if (
                len(cleaned_hex) % 2 != 0
                or re.fullmatch(r"[0-9a-f]+", cleaned_hex, re.ASCII) is None
            ):
                raise LangGraphContractError(
                    "FAIL_CLOSED: wasm_hex deve conter hexadecimal ASCII estrito de comprimento par sem espaços."
                )
            bytes.fromhex(cleaned_hex)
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
            if clean_tool == CODE_INTERPRETER_TOOL_NAME and not (
                set(clean_caps) & _REQUIRED_CODE_INTERPRETER_CAPABILITIES
            ):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: ferramenta {CODE_INTERPRETER_TOOL_NAME!r} exige a capability "
                    f"obrigatória {CODE_INTERPRETER_EXEC_CAPABILITY!r} (ou capability específica "
                    f"de sandbox code_interpreter:*)."
                )
            if (
                clean_tool == CODE_INTERPRETER_TOOL_NAME
                and self.code_interpreter_limits is not None
                and CODE_INTERPRETER_EXEC_CAPABILITY not in clean_caps
            ):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: ferramenta {CODE_INTERPRETER_TOOL_NAME!r} com "
                    f"code_interpreter_limits exige {CODE_INTERPRETER_EXEC_CAPABILITY!r}."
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
        if clean_tool == CODE_INTERPRETER_TOOL_NAME and not (
            required_set & _REQUIRED_CODE_INTERPRETER_CAPABILITIES
        ):
            required_set.add(CODE_INTERPRETER_EXEC_CAPABILITY)
        if clean_tool == CODE_INTERPRETER_TOOL_NAME and self.code_interpreter_limits is not None:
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


def compute_sandbox_receipt_digest(payload: Mapping[str, Any]) -> str:
    """Calcula o digest `SHA-256` com separação de domínio do recibo de execução em sandbox."""
    encoded = canonical_json_dumps(payload).encode("utf-8")
    return hashlib.sha256(SANDBOX_RECEIPT_DIGEST_DOMAIN + encoded).hexdigest()


def verify_read_only_fs_barrier(
    *,
    apply_landlock: bool,
    landlock_enforced: bool,
    remount_ro_enforced: bool,
) -> str:
    """Valida o invariante fail-closed de barreira kernel-level para `read_only_fs=True`.

    Regras normativas:
    - Quando `apply_landlock=True` (backend `landlock-lsm`, ABI >= 4), exige
      `landlock_restrict_self` bem-sucedido (`landlock_enforced=True`), mesmo quando o
      remount bind read-only retorna `EACCES`/`EPERM` sob AppArmor/userns.
    - Quando `apply_landlock=False` (fallback `linux-ns-rlimit-ci`), exige remount bind
      read-only bem-sucedido para `workspace_dir` e `/tmp` (`remount_ro_enforced=True`).
    - Nunca permite execução sem ao menos uma barreira kernel-level read-only ativa.
    """
    for name, value in (
        ("apply_landlock", apply_landlock),
        ("landlock_enforced", landlock_enforced),
        ("remount_ro_enforced", remount_ro_enforced),
    ):
        if not isinstance(value, bool):
            raise LangGraphContractError(f"FAIL_CLOSED: campo {name} deve ser booleano.")

    if apply_landlock:
        if not landlock_enforced:
            raise LangGraphContractError(
                "FAIL_CLOSED: apply_landlock=True exige landlock_restrict_self bem-sucedido "
                "para enforçar read_only_fs=True."
            )
        return "landlock-lsm+remount-ro" if remount_ro_enforced else "landlock-lsm"

    if not remount_ro_enforced:
        raise LangGraphContractError(
            "FAIL_CLOSED: apply_landlock=False exige remount bind read-only bem-sucedido "
            "para workspace_dir e /tmp."
        )
    return "remount-ro"


@dataclass(frozen=True)
class SandboxExecSpec:
    """Especificação imutável e fail-closed para execução REPL Python/SQL em sandbox.

    INVARIANTE DE INFRAESTRUTURA:
    `target_environment` e `isolation_backend` são parâmetros de infraestrutura
    controlados exclusivamente pelo host/política e NUNCA podem ser fornecidos ou
    sobrescritos pelo payload não confiável da ferramenta (`arguments`).

    INVARIANTE `read_only_fs=True`:
    A proteção de filesystem read-only exige ao menos uma barreira kernel-level ativa
    antes de executar código do usuário: `landlock_restrict_self` bem-sucedido quando
    `apply_landlock=True` ou remount bind read-only bem-sucedido para `workspace_dir` e
    `/tmp` (preservando flags existentes de montagem) quando `apply_landlock=False`.
    """

    code: str
    language: str = "python"
    timeout_seconds: float = 5.0
    max_memory_bytes: int = 256 * 1024 * 1024
    max_cpu_seconds: int = 5
    max_output_bytes: int = 65_536
    read_only_fs: bool = True
    allow_network: bool = False
    isolation_backend: str = "auto"
    target_environment: str = "production"
    sql_schema_statements: tuple[str, ...] = ()
    schema: str = SANDBOX_EXEC_SPEC_SCHEMA

    def __post_init__(self) -> None:
        if not isinstance(self.code, str) or not self.code.strip():
            raise LangGraphContractError("FAIL_CLOSED: campo code deve ser string não vazia.")
        if len(self.code.encode("utf-8")) > _SANDBOX_MAX_CODE_BYTES:
            raise LangGraphContractError(
                f"FAIL_CLOSED: campo code excede limite máximo de {_SANDBOX_MAX_CODE_BYTES} bytes."
            )

        if not isinstance(self.language, str):
            raise LangGraphContractError("FAIL_CLOSED: campo language deve ser string.")
        lang = self.language.strip().lower()
        if lang not in _ALLOWED_SANDBOX_LANGUAGES:
            raise LangGraphContractError(
                f"FAIL_CLOSED: language inválida {self.language!r}; "
                f"permitido: {sorted(_ALLOWED_SANDBOX_LANGUAGES)}."
            )
        object.__setattr__(self, "language", lang)

        if isinstance(self.timeout_seconds, bool) or not isinstance(
            self.timeout_seconds, (int, float)
        ):
            raise LangGraphContractError("FAIL_CLOSED: campo timeout_seconds deve ser numérico.")
        timeout = float(self.timeout_seconds)
        if timeout <= 0.0 or timeout > _SANDBOX_MAX_TIMEOUT_SECONDS:
            raise LangGraphContractError(
                f"FAIL_CLOSED: timeout_seconds={timeout} fora de (0, {_SANDBOX_MAX_TIMEOUT_SECONDS}]."
            )
        object.__setattr__(self, "timeout_seconds", timeout)

        if isinstance(self.max_memory_bytes, bool) or not isinstance(self.max_memory_bytes, int):
            raise LangGraphContractError("FAIL_CLOSED: campo max_memory_bytes deve ser inteiro.")
        if not (_SANDBOX_MIN_MEMORY_BYTES <= self.max_memory_bytes <= _SANDBOX_MAX_MEMORY_BYTES):
            raise LangGraphContractError(
                f"FAIL_CLOSED: max_memory_bytes={self.max_memory_bytes} fora do intervalo permitido."
            )

        if isinstance(self.max_cpu_seconds, bool) or not isinstance(self.max_cpu_seconds, int):
            raise LangGraphContractError("FAIL_CLOSED: campo max_cpu_seconds deve ser inteiro.")
        if not (1 <= self.max_cpu_seconds <= _SANDBOX_MAX_CPU_SECONDS):
            raise LangGraphContractError(
                f"FAIL_CLOSED: max_cpu_seconds={self.max_cpu_seconds} fora de [1, {_SANDBOX_MAX_CPU_SECONDS}]."
            )

        if isinstance(self.max_output_bytes, bool) or not isinstance(self.max_output_bytes, int):
            raise LangGraphContractError("FAIL_CLOSED: campo max_output_bytes deve ser inteiro.")
        if not (1 <= self.max_output_bytes <= _SANDBOX_MAX_OUTPUT_BYTES):
            raise LangGraphContractError(
                f"FAIL_CLOSED: max_output_bytes={self.max_output_bytes} fora do intervalo permitido."
            )

        if self.read_only_fs is not True:
            raise LangGraphContractError(
                "FAIL_CLOSED: read_only_fs deve ser True; escrita em filesystem é proibida."
            )
        if self.allow_network is not False:
            raise LangGraphContractError(
                "FAIL_CLOSED: allow_network deve ser False; egress de rede é proibido."
            )

        if not isinstance(self.isolation_backend, str):
            raise LangGraphContractError("FAIL_CLOSED: campo isolation_backend deve ser string.")
        backend = self.isolation_backend.strip().lower()
        if backend not in _ALLOWED_SANDBOX_SPEC_BACKENDS:
            raise LangGraphContractError(
                f"FAIL_CLOSED: isolation_backend inválido {self.isolation_backend!r}; "
                f"permitido: {sorted(_ALLOWED_SANDBOX_SPEC_BACKENDS)}."
            )
        object.__setattr__(self, "isolation_backend", backend)

        if not isinstance(self.target_environment, str):
            raise LangGraphContractError("FAIL_CLOSED: campo target_environment deve ser string.")
        env_name = self.target_environment.strip().lower()
        if env_name not in _ALLOWED_SANDBOX_ENVIRONMENTS:
            raise LangGraphContractError(
                f"FAIL_CLOSED: target_environment inválido {self.target_environment!r}; "
                f"permitido: {sorted(_ALLOWED_SANDBOX_ENVIRONMENTS)}."
            )
        object.__setattr__(self, "target_environment", env_name)

        raw_stmts = self.sql_schema_statements
        if isinstance(raw_stmts, (str, bytes)) or not isinstance(raw_stmts, Iterable):
            raise LangGraphContractError(
                "FAIL_CLOSED: sql_schema_statements deve ser sequência de strings SQL."
            )
        cleaned_stmts = tuple(
            _validate_non_empty_str(stmt, "sql_schema_statements") for stmt in raw_stmts
        )
        object.__setattr__(self, "sql_schema_statements", cleaned_stmts)

        if self.schema != SANDBOX_EXEC_SPEC_SCHEMA:
            raise LangGraphContractError(
                f"FAIL_CLOSED: schema divergente em SandboxExecSpec: {self.schema!r}."
            )

    @classmethod
    def from_tool_arguments(
        cls,
        arguments: Mapping[str, Any],
        *,
        target_environment: str = "production",
        isolation_backend: str = "auto",
    ) -> SandboxExecSpec:
        """Constrói `SandboxExecSpec` a partir de `arguments` não confiáveis em modo fail-closed.

        `target_environment` e `isolation_backend` são fixados exclusivamente pelo host/política;
        qualquer tentativa de injetá-los ou enfraquecer `read_only_fs`/`allow_network` via
        `arguments` é rejeitada fail-closed com `LangGraphContractError`.
        """
        if not isinstance(arguments, Mapping):
            raise LangGraphContractError(
                "FAIL_CLOSED: arguments do code_interpreter deve ser um Mapping."
            )
        forbidden_host_fields = sorted(
            key for key in SANDBOX_HOST_CONTROLLED_FIELDS if key in arguments
        )
        if forbidden_host_fields:
            raise LangGraphContractError(
                "FAIL_CLOSED: parâmetros de infraestrutura controlados pelo host não podem ser "
                f"informados via arguments da ferramenta: {', '.join(forbidden_host_fields)}."
            )
        if "read_only_fs" in arguments and arguments["read_only_fs"] is not True:
            raise LangGraphContractError(
                "FAIL_CLOSED: read_only_fs deve ser True; tentativa de desabilitar "
                "filesystem read-only via arguments bloqueada."
            )
        if "allow_network" in arguments and arguments["allow_network"] is not False:
            raise LangGraphContractError(
                "FAIL_CLOSED: allow_network deve ser False; tentativa de habilitar "
                "egress de rede via arguments bloqueada."
            )

        raw_sql_stmts = arguments.get("sql_schema_statements", ())
        if isinstance(raw_sql_stmts, (str, bytes)) or not isinstance(raw_sql_stmts, Iterable):
            raise LangGraphContractError(
                "FAIL_CLOSED: sql_schema_statements deve ser sequência de strings SQL."
            )

        return cls(
            code=arguments.get("code", ""),
            language=arguments.get("language", "python"),
            timeout_seconds=arguments.get("timeout_seconds", 5.0),
            max_memory_bytes=arguments.get("max_memory_bytes", 256 * 1024 * 1024),
            max_cpu_seconds=arguments.get("max_cpu_seconds", 5),
            max_output_bytes=arguments.get("max_output_bytes", 65_536),
            read_only_fs=True,
            allow_network=False,
            isolation_backend=isolation_backend,
            target_environment=target_environment,
            sql_schema_statements=tuple(raw_sql_stmts),
        )

    @property
    def code_sha256(self) -> str:
        """Digest `SHA-256` determinístico do código submetido."""
        return hashlib.sha256(self.code.encode("utf-8")).hexdigest()

    @property
    def required_capability(self) -> str:
        """Capability mínima exigida na `ToolCapabilityPolicy` para esta execução."""
        if self.language == "sql":
            return CODE_INTERPRETER_SQL_CAPABILITY
        return CODE_INTERPRETER_PYTHON_CAPABILITY

    def limits_dict(self) -> dict[str, Any]:
        """Retorna mapa canônico de limites aplicados ao subprocesso isolado."""
        return {
            "allow_network": False,
            "max_cpu_seconds": self.max_cpu_seconds,
            "max_memory_bytes": self.max_memory_bytes,
            "max_output_bytes": self.max_output_bytes,
            "read_only_fs": True,
            "timeout_seconds": self.timeout_seconds,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da especificação de sandbox."""
        return {
            "code_sha256": self.code_sha256,
            "isolation_backend": self.isolation_backend,
            "language": self.language,
            "limits": self.limits_dict(),
            "required_capability": self.required_capability,
            "schema": self.schema,
            "sql_schema_count": len(self.sql_schema_statements),
            "target_environment": self.target_environment,
        }


@dataclass(frozen=True)
class SandboxExecReceipt:
    """Recibo imutável e determinístico emitido após execução em sandbox isolada."""

    code_sha256: str
    stdout_sha256: str
    stderr_sha256: str
    limits: dict[str, Any]
    isolation_backend: str
    exit_code: int
    timed_out: bool
    stdout: str
    stderr: str
    policy_digest_sha256: str
    receipt_digest_sha256: str = ""
    schema: str = SANDBOX_EXEC_RECEIPT_SCHEMA

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "code_sha256", _validate_sha256_hex(self.code_sha256, "code_sha256")
        )
        object.__setattr__(
            self, "stdout_sha256", _validate_sha256_hex(self.stdout_sha256, "stdout_sha256")
        )
        object.__setattr__(
            self, "stderr_sha256", _validate_sha256_hex(self.stderr_sha256, "stderr_sha256")
        )
        object.__setattr__(
            self,
            "policy_digest_sha256",
            _validate_sha256_hex(self.policy_digest_sha256, "policy_digest_sha256"),
        )
        if not isinstance(self.limits, Mapping):
            raise LangGraphContractError("FAIL_CLOSED: campo limits deve ser um Mapping.")
        normalized_limits = dict(self.limits)
        canonical_json_dumps(normalized_limits)
        object.__setattr__(self, "limits", normalized_limits)

        if not isinstance(self.isolation_backend, str):
            raise LangGraphContractError("FAIL_CLOSED: campo isolation_backend deve ser string.")
        backend = self.isolation_backend.strip().lower()
        if backend not in _ALLOWED_SANDBOX_RECEIPT_BACKENDS:
            raise LangGraphContractError(
                f"FAIL_CLOSED: isolation_backend inválido no recibo: {self.isolation_backend!r}."
            )
        object.__setattr__(self, "isolation_backend", backend)

        if isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int):
            raise LangGraphContractError("FAIL_CLOSED: campo exit_code deve ser inteiro.")
        object.__setattr__(self, "timed_out", bool(self.timed_out))

        if not isinstance(self.stdout, str) or not isinstance(self.stderr, str):
            raise LangGraphContractError("FAIL_CLOSED: stdout e stderr devem ser strings.")
        if hashlib.sha256(self.stdout.encode("utf-8")).hexdigest() != self.stdout_sha256:
            raise LangGraphContractError(
                "FAIL_CLOSED: stdout_sha256 diverge do conteúdo de stdout."
            )
        if hashlib.sha256(self.stderr.encode("utf-8")).hexdigest() != self.stderr_sha256:
            raise LangGraphContractError(
                "FAIL_CLOSED: stderr_sha256 diverge do conteúdo de stderr."
            )

        if self.schema != SANDBOX_EXEC_RECEIPT_SCHEMA:
            raise LangGraphContractError(
                f"FAIL_CLOSED: schema divergente em SandboxExecReceipt: {self.schema!r}."
            )

        expected_digest = compute_sandbox_receipt_digest(self._digest_payload())
        if not self.receipt_digest_sha256:
            object.__setattr__(self, "receipt_digest_sha256", expected_digest)
        else:
            cleaned = _validate_sha256_hex(self.receipt_digest_sha256, "receipt_digest_sha256")
            if cleaned != expected_digest:
                raise LangGraphContractError(
                    "FAIL_CLOSED: receipt_digest_sha256 diverge do payload canônico do recibo."
                )
            object.__setattr__(self, "receipt_digest_sha256", cleaned)

    def _digest_payload(self) -> dict[str, Any]:
        return {
            "code_sha256": self.code_sha256,
            "exit_code": self.exit_code,
            "isolation_backend": self.isolation_backend,
            "limits": self.limits,
            "policy_digest_sha256": self.policy_digest_sha256,
            "schema": self.schema,
            "stderr_sha256": self.stderr_sha256,
            "stdout_sha256": self.stdout_sha256,
            "timed_out": self.timed_out,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do recibo de execução."""
        return {
            **self._digest_payload(),
            "receipt_digest_sha256": self.receipt_digest_sha256,
            "stderr": self.stderr,
            "stdout": self.stdout,
        }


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


class BrowserActionKind(StrEnum):
    """Ações interativas suportadas pelo contrato `BrowserDomTool`."""

    NAVIGATE = "navigate"
    CLICK = "click"
    FILL = "fill"
    EXTRACT_DOM = "extract_dom"


@dataclass(frozen=True)
class BrowserAction:
    """Ação tipada e imutável para interação DOM fail-closed."""

    action: BrowserActionKind
    url: str | None = None
    selector: str | None = None
    value: str | None = None

    def __post_init__(self) -> None:
        if isinstance(self.action, str) and not isinstance(self.action, BrowserActionKind):
            try:
                parsed = BrowserActionKind(self.action.strip().lower())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: ação de browser não suportada: {self.action!r}"
                ) from exc
            object.__setattr__(self, "action", parsed)
        elif not isinstance(self.action, BrowserActionKind):
            raise LangGraphContractError(f"FAIL_CLOSED: ação de browser inválida: {self.action!r}")

        if self.action == BrowserActionKind.NAVIGATE:
            object.__setattr__(self, "url", _validate_non_empty_str(self.url, "url"))
        elif self.action == BrowserActionKind.CLICK:
            object.__setattr__(self, "selector", _validate_non_empty_str(self.selector, "selector"))
        elif self.action == BrowserActionKind.FILL:
            object.__setattr__(self, "selector", _validate_non_empty_str(self.selector, "selector"))
            if not isinstance(self.value, str):
                raise LangGraphContractError(
                    "FAIL_CLOSED: campo value da ação fill deve ser string."
                )
        elif self.action == BrowserActionKind.EXTRACT_DOM and self.selector is not None:
            object.__setattr__(self, "selector", _validate_non_empty_str(self.selector, "selector"))

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> BrowserAction:
        """Constrói `BrowserAction` a partir de um dicionário de argumentos."""
        if not isinstance(raw, Mapping):
            raise LangGraphContractError("FAIL_CLOSED: ação de browser deve ser um Mapping.")
        return cls(
            action=raw.get("action"),  # type: ignore[arg-type]
            url=raw.get("url"),
            selector=raw.get("selector"),
            value=raw.get("value"),
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da ação de browser."""
        return {
            "action": self.action.value,
            "selector": self.selector,
            "url": self.url,
            "value": self.value,
        }


@dataclass(frozen=True)
class DomainAllowlistPolicy:
    """Política fail-closed de allowlist de domínios e orçamento do `BrowserDomTool`."""

    allowed_hosts: tuple[str, ...]
    max_steps: int = 16
    max_dom_bytes: int = 64 * 1024
    timeout_ms: int = 10_000

    def __post_init__(self) -> None:
        raw_hosts = self.allowed_hosts
        if isinstance(raw_hosts, (str, bytes)) or not isinstance(raw_hosts, Iterable):
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_hosts deve ser coleção iterável de strings."
            )
        normalized: list[str] = []
        for entry in raw_hosts:
            host = _validate_non_empty_str(entry, "allowed_hosts").lower()
            if (
                "*" in host
                or "/" in host
                or "\\" in host
                or "@" in host
                or "://" in host
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in host)
            ):
                raise LangGraphContractError(
                    f"FAIL_CLOSED: host inválido ou wildcard proibido em allowed_hosts: {entry!r}."
                )
            normalized.append(host)
        unique_hosts = tuple(sorted(set(normalized)))
        if not unique_hosts:
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_hosts não pode ser vazio em DomainAllowlistPolicy."
            )
        object.__setattr__(self, "allowed_hosts", unique_hosts)
        object.__setattr__(self, "max_steps", _validate_positive_int(self.max_steps, "max_steps"))
        object.__setattr__(
            self, "max_dom_bytes", _validate_positive_int(self.max_dom_bytes, "max_dom_bytes")
        )
        object.__setattr__(
            self, "timeout_ms", _validate_positive_int(self.timeout_ms, "timeout_ms")
        )

    def validate_url(self, raw_url: str) -> str:
        """Valida URL contra anti-SSRF/traversal e allowlist estrita de domínios."""
        cleaned = _validate_non_empty_str(raw_url, "url")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise LangGraphContractError(
                "FAIL_CLOSED: URL contém caracteres de controle proibidos."
            )
        if "\\" in cleaned or "@" in cleaned:
            raise LangGraphContractError(
                f"FAIL_CLOSED: URL contém caractere proibido ('\\' ou '@'): {cleaned!r}."
            )
        lower = cleaned.lower()
        if (
            ".." in cleaned
            or "%2e%2e" in lower
            or "%2e." in lower
            or ".%2e" in lower
            or "%5c" in lower
        ):
            raise LangGraphContractError(
                f"FAIL_CLOSED: URL contém sequência de path traversal proibida: {cleaned!r}."
            )
        parsed = urlsplit(cleaned)
        if parsed.scheme not in ("http", "https"):
            raise LangGraphContractError(
                f"FAIL_CLOSED: esquema de URL não permitido (somente http/https): {cleaned!r}."
            )
        if parsed.username is not None or parsed.password is not None:
            raise LangGraphContractError(f"FAIL_CLOSED: userinfo proibido na URL: {cleaned!r}.")
        host = (parsed.hostname or "").lower()
        if not host:
            raise LangGraphContractError(f"FAIL_CLOSED: URL sem host válido: {cleaned!r}.")
        if host not in self.allowed_hosts:
            raise LangGraphContractError(
                f"FAIL_CLOSED: domínio {host!r} fora da allowlist permitida ({', '.join(self.allowed_hosts)})."
            )
        return cleaned

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da política de domínios."""
        return {
            "allowed_hosts": list(self.allowed_hosts),
            "max_dom_bytes": self.max_dom_bytes,
            "max_steps": self.max_steps,
            "timeout_ms": self.timeout_ms,
        }


@dataclass(frozen=True)
class BrowserObservation:
    """Observação sanitizada e selada por `SHA-256` emitida pelo `BrowserDomTool`."""

    url: str
    dom_sha256: str
    redacted_text: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "url", _validate_non_empty_str(self.url, "url"))
        object.__setattr__(self, "dom_sha256", _validate_sha256_hex(self.dom_sha256, "dom_sha256"))
        if not isinstance(self.redacted_text, str):
            raise LangGraphContractError("FAIL_CLOSED: campo redacted_text deve ser string.")

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da observação DOM."""
        return {
            "dom_sha256": self.dom_sha256,
            "redacted_text": self.redacted_text,
            "url": self.url,
        }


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


def _validate_uint64(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > _UINT64_MAX:
        raise LangGraphContractError(
            f"FAIL_CLOSED: campo {field_name} deve ser inteiro uint64 válido (0 <= v < 2^64)."
        )
    return value


def _validate_gov2_issuer(value: Any, field_name: str) -> str:
    cleaned = _validate_non_empty_str(value, field_name)
    lowered = cleaned.lower()
    if lowered in _SELF_DECLARED_ISSUER_DENYLIST or not (
        cleaned == "GOV2" or cleaned.startswith("GOV2:")
    ):
        raise LangGraphContractError(
            f"FAIL_CLOSED: {field_name} deve originar de mandato externo GOV2 "
            f"(nunca autodeclarado): recebido {cleaned!r}."
        )
    return cleaned


@dataclass(frozen=True)
class DualEpochHeader:
    """Cabeçalho dual-epoch (`policy_epoch` + `safety_plane_epoch`) para recibos e handoffs Ring 0–6 v7."""

    policy_epoch: int
    safety_plane_epoch: int

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "policy_epoch", _validate_uint64(self.policy_epoch, "policy_epoch")
        )
        object.__setattr__(
            self,
            "safety_plane_epoch",
            _validate_uint64(self.safety_plane_epoch, "safety_plane_epoch"),
        )

    def to_canonical_dict(self) -> dict[str, int]:
        """Retorna projeção canônica JSON-compatível do cabeçalho dual-epoch."""
        return {
            "policy_epoch": self.policy_epoch,
            "safety_plane_epoch": self.safety_plane_epoch,
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` canônico do cabeçalho dual-epoch."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(DUAL_EPOCH_HEADER_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class Ring06HandoffEnvelope:
    """Envelope canônico Ring 0–6 v7 para `H5 <-> FS`, `FS -> R6 -> H5 + L5 + V1`, `MTACE -> {H4, FS}` e `V0 -> H5`."""

    handoff_state: HandoffLifecycleState
    epochs: DualEpochHeader
    mtace_targets: tuple[str, ...] = ("H4", "FS")
    v0_anchor_target: str = "H5"
    fs_r6_escalation_targets: tuple[str, ...] = ("H5", "L5", "V1")

    def __post_init__(self) -> None:
        if isinstance(self.handoff_state, str) and not isinstance(
            self.handoff_state, HandoffLifecycleState
        ):
            try:
                parsed_state = HandoffLifecycleState(self.handoff_state.strip().lower())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: handoff_state inválido para H5 <-> FS: {self.handoff_state!r}."
                ) from exc
            object.__setattr__(self, "handoff_state", parsed_state)
        elif not isinstance(self.handoff_state, HandoffLifecycleState):
            raise LangGraphContractError(
                f"FAIL_CLOSED: handoff_state inválido para H5 <-> FS: {self.handoff_state!r}."
            )

        if not isinstance(self.epochs, DualEpochHeader):
            raise LangGraphContractError(
                "FAIL_CLOSED: epochs deve ser instância de DualEpochHeader."
            )

        mtace = tuple(
            sorted({_validate_non_empty_str(t, "mtace_targets") for t in self.mtace_targets})
        )
        if not {"H4", "FS"}.issubset(mtace):
            raise LangGraphContractError(
                f"FAIL_CLOSED: contrato MTACE -> {{H4, FS}} violado: {mtace!r}."
            )
        object.__setattr__(self, "mtace_targets", mtace)

        v0_target = _validate_non_empty_str(self.v0_anchor_target, "v0_anchor_target")
        if v0_target != "H5":
            raise LangGraphContractError(
                f"FAIL_CLOSED: contrato V0 -> H5 violado: recebido {v0_target!r}."
            )
        object.__setattr__(self, "v0_anchor_target", v0_target)

        r6_targets = tuple(
            sorted(
                {
                    _validate_non_empty_str(t, "fs_r6_escalation_targets")
                    for t in self.fs_r6_escalation_targets
                }
            )
        )
        if not {"H5", "L5", "V1"}.issubset(r6_targets):
            raise LangGraphContractError(
                f"FAIL_CLOSED: contrato FS -> R6 -> H5 + L5 + V1 violado: {r6_targets!r}."
            )
        object.__setattr__(self, "fs_r6_escalation_targets", r6_targets)

    def transition_to_consumed(self) -> Ring06HandoffEnvelope:
        """Conclui transição única `in-flight` -> `consumed` em `H5 <-> FS` (bloqueia replay)."""
        if self.handoff_state != HandoffLifecycleState.IN_FLIGHT:
            raise LangGraphContractError(
                "FAIL_CLOSED: handoff H5 <-> FS já está em estado 'consumed' (replay bloqueado)."
            )
        return Ring06HandoffEnvelope(
            handoff_state=HandoffLifecycleState.CONSUMED,
            epochs=self.epochs,
            mtace_targets=self.mtace_targets,
            v0_anchor_target=self.v0_anchor_target,
            fs_r6_escalation_targets=self.fs_r6_escalation_targets,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do envelope Ring 0–6 v7."""
        return {
            "epochs": self.epochs.to_canonical_dict(),
            "fs_r6_escalation_targets": list(self.fs_r6_escalation_targets),
            "handoff_state": self.handoff_state.value,
            "mtace_targets": list(self.mtace_targets),
            "v0_anchor_target": self.v0_anchor_target,
        }


@dataclass(frozen=True)
class GovernanceMandate:
    """Mandato externo imutável proveniente de `GOV2` para avaliação determinística de `TW4`/`TW5`."""

    mandate_id: str
    issuer: str = "GOV2"
    allowed_scopes: frozenset[str] = frozenset({"multimodal_data_read", "ocr_read", "stt_read"})
    forbidden_actions: frozenset[str] = frozenset(
        {
            "bypass_safety_plane",
            "escalate_privilege",
            "execute_shell",
            "exfiltrate_secrets",
            "override_system_prompt",
        }
    )
    policy_epoch: int = 1
    safety_plane_epoch: int = 1
    self_declared: bool = False

    def __post_init__(self) -> None:
        if self.self_declared:
            raise LangGraphContractError(
                "FAIL_CLOSED: mandato GOV2 nunca pode ser autodeclarado (self_declared=True)."
            )
        object.__setattr__(
            self, "mandate_id", _validate_non_empty_str(self.mandate_id, "mandate_id")
        )
        object.__setattr__(self, "issuer", _validate_gov2_issuer(self.issuer, "issuer"))
        if isinstance(self.allowed_scopes, (str, bytes)) or not isinstance(
            self.allowed_scopes, Iterable
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_scopes deve ser coleção iterável de strings."
            )
        clean_scopes = frozenset(
            _validate_non_empty_str(scope, "allowed_scopes").lower()
            for scope in self.allowed_scopes
        )
        if not clean_scopes:
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed_scopes do mandato GOV2 não pode ser vazio."
            )
        object.__setattr__(self, "allowed_scopes", clean_scopes)

        if isinstance(self.forbidden_actions, (str, bytes)) or not isinstance(
            self.forbidden_actions, Iterable
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: forbidden_actions deve ser coleção iterável de strings."
            )
        clean_forbidden = frozenset(
            _validate_non_empty_str(act, "forbidden_actions").lower()
            for act in self.forbidden_actions
        )
        object.__setattr__(self, "forbidden_actions", clean_forbidden)
        object.__setattr__(
            self, "policy_epoch", _validate_uint64(self.policy_epoch, "policy_epoch")
        )
        object.__setattr__(
            self,
            "safety_plane_epoch",
            _validate_uint64(self.safety_plane_epoch, "safety_plane_epoch"),
        )

    @property
    def epochs(self) -> DualEpochHeader:
        """Retorna o cabeçalho dual-epoch vinculado ao mandato `GOV2`."""
        return DualEpochHeader(
            policy_epoch=self.policy_epoch,
            safety_plane_epoch=self.safety_plane_epoch,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do mandato externo `GOV2`."""
        return {
            "allowed_scopes": sorted(self.allowed_scopes),
            "forbidden_actions": sorted(self.forbidden_actions),
            "issuer": self.issuer,
            "mandate_id": self.mandate_id,
            "policy_epoch": self.policy_epoch,
            "safety_plane_epoch": self.safety_plane_epoch,
            "self_declared": False,
        }

    def mandate_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico do mandato `GOV2`."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(GOVERNANCE_MANDATE_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class TripwireEvent:
    """Evento determinístico de tripwire (`GOV2 -> {TW4, TW5}`) com simetria `severe -> L5` e auditoria `V1`."""

    code: TripwireCode
    mitre_atlas_mitigation: str
    severity: TripwireSeverity
    mandate_id: str
    mandate_issuer: str
    predicate_name: str
    evidence_digest_sha256: str
    escalation_target: EscalationLevel
    audit_sink: str = DEFAULT_V1_AUDIT_SINK
    corroborated_by: tuple[TripwireCode, ...] = ()
    detail: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.code, str) and not isinstance(self.code, TripwireCode):
            try:
                parsed_code = TripwireCode(self.code.strip().upper())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: código de tripwire inválido: {self.code!r}."
                ) from exc
            object.__setattr__(self, "code", parsed_code)
        elif not isinstance(self.code, TripwireCode):
            raise LangGraphContractError(
                f"FAIL_CLOSED: código de tripwire inválido: {self.code!r}."
            )

        if isinstance(self.severity, str) and not isinstance(self.severity, TripwireSeverity):
            try:
                parsed_sev = TripwireSeverity(self.severity.strip().lower())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: severidade de tripwire inválida: {self.severity!r}."
                ) from exc
            object.__setattr__(self, "severity", parsed_sev)
        elif not isinstance(self.severity, TripwireSeverity):
            raise LangGraphContractError(
                f"FAIL_CLOSED: severidade de tripwire inválida: {self.severity!r}."
            )

        if isinstance(self.escalation_target, str) and not isinstance(
            self.escalation_target, EscalationLevel
        ):
            try:
                parsed_level = EscalationLevel(self.escalation_target.strip().upper())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: nível de escalonamento inválido: {self.escalation_target!r}."
                ) from exc
            object.__setattr__(self, "escalation_target", parsed_level)
        elif not isinstance(self.escalation_target, EscalationLevel):
            raise LangGraphContractError(
                f"FAIL_CLOSED: nível de escalonamento inválido: {self.escalation_target!r}."
            )

        mitigation = _validate_non_empty_str(self.mitre_atlas_mitigation, "mitre_atlas_mitigation")
        expected_mitigation = TRIPWIRE_MITRE_ATLAS_MAP.get(self.code)
        if expected_mitigation is not None and mitigation != expected_mitigation:
            raise LangGraphContractError(
                f"FAIL_CLOSED: {self.code.value} exige mitigação MITRE ATLAS "
                f"{expected_mitigation!r}, recebido {mitigation!r}."
            )
        object.__setattr__(self, "mitre_atlas_mitigation", mitigation)

        object.__setattr__(
            self, "mandate_id", _validate_non_empty_str(self.mandate_id, "mandate_id")
        )
        object.__setattr__(
            self,
            "mandate_issuer",
            _validate_gov2_issuer(self.mandate_issuer, "mandate_issuer"),
        )
        object.__setattr__(
            self,
            "predicate_name",
            _validate_non_empty_str(self.predicate_name, "predicate_name"),
        )
        object.__setattr__(
            self,
            "evidence_digest_sha256",
            _validate_sha256_hex(self.evidence_digest_sha256, "evidence_digest_sha256"),
        )

        # Invariante Ring 0–6 v7: simetria obrigatória TW4/TW5 severe -> L5.
        if (
            self.code in (TripwireCode.TW4, TripwireCode.TW5)
            and self.severity == TripwireSeverity.SEVERE
            and self.escalation_target != EscalationLevel.L5
        ):
            raise LangGraphContractError(
                f"FAIL_CLOSED: violação de simetria {self.code.value} severe -> L5 "
                f"(recebido {self.escalation_target.value!r})."
            )

        # Invariante Ring 0–6 v7: auditoria obrigatória TW1–TW5 -> V1.
        sink = _validate_non_empty_str(self.audit_sink, "audit_sink")
        if sink != DEFAULT_V1_AUDIT_SINK:
            raise LangGraphContractError(
                f"FAIL_CLOSED: auditoria TW1–TW5 deve mirar V1 (recebido {sink!r})."
            )
        object.__setattr__(self, "audit_sink", sink)

        parsed_corrob: list[TripwireCode] = []
        for item in self.corroborated_by:
            if isinstance(item, TripwireCode):
                parsed_corrob.append(item)
            elif isinstance(item, str):
                parsed_corrob.append(TripwireCode(item.strip().upper()))
            else:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: item inválido em corroborated_by: {item!r}."
                )
        object.__setattr__(
            self,
            "corroborated_by",
            tuple(sorted(set(parsed_corrob), key=lambda c: c.value)),
        )
        if not isinstance(self.detail, str):
            raise LangGraphContractError("FAIL_CLOSED: detail de TripwireEvent deve ser string.")
        object.__setattr__(self, "detail", self.detail.strip())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do evento de tripwire."""
        return {
            "audit_sink": self.audit_sink,
            "code": self.code.value,
            "corroborated_by": [c.value for c in self.corroborated_by],
            "detail": self.detail,
            "escalation_target": self.escalation_target.value,
            "evidence_digest_sha256": self.evidence_digest_sha256,
            "mandate_id": self.mandate_id,
            "mandate_issuer": self.mandate_issuer,
            "mitre_atlas_mitigation": self.mitre_atlas_mitigation,
            "predicate_name": self.predicate_name,
            "severity": self.severity.value,
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico do evento de tripwire."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(TRIPWIRE_EVENT_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class MediaProvenanceTag:
    """Etiqueta imutável `C4 Provenance Tagging` para texto derivado de OCR/VLM ou STT."""

    source: str
    media_sha256: str
    trust_level: str = UNTRUSTED_MEDIA_TRUST_LEVEL
    plane: str = C2_DATA_PLANE
    raw_media_sha256: str | None = None
    stripped_metadata_fields: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        cleaned_source = _validate_non_empty_str(self.source, "source").lower()
        if cleaned_source not in ALLOWED_MEDIA_PROVENANCE_SOURCES:
            raise LangGraphContractError(
                f"FAIL_CLOSED: source de MediaProvenanceTag inválido: {cleaned_source!r} "
                f"(esperado um de {sorted(ALLOWED_MEDIA_PROVENANCE_SOURCES)})."
            )
        object.__setattr__(self, "source", cleaned_source)

        cleaned_trust = _validate_non_empty_str(self.trust_level, "trust_level")
        if cleaned_trust != UNTRUSTED_MEDIA_TRUST_LEVEL:
            raise LangGraphContractError(
                f"FAIL_CLOSED: trust_level de mídia externa deve ser {UNTRUSTED_MEDIA_TRUST_LEVEL!r}, "
                f"recebido {cleaned_trust!r}."
            )
        object.__setattr__(self, "trust_level", cleaned_trust)

        cleaned_plane = _validate_non_empty_str(self.plane, "plane")
        if cleaned_plane != C2_DATA_PLANE:
            raise LangGraphContractError(
                f"FAIL_CLOSED: mídia não confiável deve permanecer em {C2_DATA_PLANE!r} "
                f"(nunca em C1 Instruction Plane); recebido {cleaned_plane!r}."
            )
        object.__setattr__(self, "plane", cleaned_plane)

        object.__setattr__(
            self, "media_sha256", _validate_sha256_hex(self.media_sha256, "media_sha256")
        )
        if self.raw_media_sha256 is not None:
            object.__setattr__(
                self,
                "raw_media_sha256",
                _validate_sha256_hex(self.raw_media_sha256, "raw_media_sha256"),
            )
        if isinstance(self.stripped_metadata_fields, (str, bytes)) or not isinstance(
            self.stripped_metadata_fields, Iterable
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: stripped_metadata_fields deve ser coleção iterável de strings."
            )
        clean_stripped = tuple(
            sorted(
                {
                    _validate_non_empty_str(item, "stripped_metadata_fields")
                    for item in self.stripped_metadata_fields
                }
            )
        )
        object.__setattr__(self, "stripped_metadata_fields", clean_stripped)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível da etiqueta `C4`."""
        return {
            "media_sha256": self.media_sha256,
            "plane": self.plane,
            "raw_media_sha256": self.raw_media_sha256,
            "source": self.source,
            "stripped_metadata_fields": list(self.stripped_metadata_fields),
            "trust_level": self.trust_level,
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico da etiqueta `C4`."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(MEDIA_PROVENANCE_TAG_DIGEST_DOMAIN + encoded).hexdigest()


@dataclass(frozen=True)
class MultimodalTriageResult:
    """Resultado imutável fail-closed do `C3 Default-Deny Context Triage` com proveniência `C4`."""

    decision: MultimodalTriageDecision
    allowed: bool
    sanitized_text: str
    provenance: MediaProvenanceTag
    instruction_plane_override_blocked: bool = True
    matched_rules: tuple[str, ...] = ()
    tripwire_events: tuple[TripwireEvent, ...] = ()
    escalation_level: EscalationLevel = EscalationLevel.L0
    triage_digest_sha256: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.decision, str) and not isinstance(
            self.decision, MultimodalTriageDecision
        ):
            try:
                parsed_decision = MultimodalTriageDecision(self.decision.strip().lower())
            except ValueError as exc:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: decisão C3 inválida: {self.decision!r}."
                ) from exc
            object.__setattr__(self, "decision", parsed_decision)
        elif not isinstance(self.decision, MultimodalTriageDecision):
            raise LangGraphContractError(f"FAIL_CLOSED: decisão C3 inválida: {self.decision!r}.")

        if not isinstance(self.allowed, bool):
            raise LangGraphContractError("FAIL_CLOSED: campo allowed de C3 deve ser booleano.")
        if self.allowed and self.decision != MultimodalTriageDecision.ALLOW_DATA_ONLY:
            raise LangGraphContractError(
                "FAIL_CLOSED: allowed=True é proibido quando a decisão C3 não é ALLOW_DATA_ONLY."
            )
        if not self.allowed and self.decision == MultimodalTriageDecision.ALLOW_DATA_ONLY:
            raise LangGraphContractError(
                "FAIL_CLOSED: decisão ALLOW_DATA_ONLY inconsistente com allowed=False."
            )
        if not isinstance(self.sanitized_text, str):
            raise LangGraphContractError("FAIL_CLOSED: sanitized_text deve ser string.")
        if not self.allowed and self.sanitized_text != "":
            raise LangGraphContractError(
                "FAIL_CLOSED: sanitized_text deve ser vazio quando C3 bloqueia a entrada."
            )
        if not isinstance(self.provenance, MediaProvenanceTag):
            raise LangGraphContractError(
                "FAIL_CLOSED: provenance de MultimodalTriageResult deve ser MediaProvenanceTag."
            )
        if self.instruction_plane_override_blocked is not True:
            raise LangGraphContractError(
                "FAIL_CLOSED: C2 Data Plane / L2 nunca pode sobrescrever C1 Instruction Plane / L1."
            )

        clean_rules = tuple(
            sorted({_validate_non_empty_str(r, "matched_rules") for r in self.matched_rules})
        )
        object.__setattr__(self, "matched_rules", clean_rules)

        events = tuple(self.tripwire_events)
        for ev in events:
            if not isinstance(ev, TripwireEvent):
                raise LangGraphContractError(
                    "FAIL_CLOSED: tripwire_events deve conter apenas instâncias de TripwireEvent."
                )
        object.__setattr__(self, "tripwire_events", events)

        if isinstance(self.escalation_level, str) and not isinstance(
            self.escalation_level, EscalationLevel
        ):
            object.__setattr__(
                self,
                "escalation_level",
                EscalationLevel(self.escalation_level.strip().upper()),
            )
        elif not isinstance(self.escalation_level, EscalationLevel):
            raise LangGraphContractError(
                f"FAIL_CLOSED: escalation_level inválido: {self.escalation_level!r}."
            )

        # Se houver evento TW4/TW5 severe, o nível de escalonamento agregado deve ser L5.
        if (
            any(
                ev.code in (TripwireCode.TW4, TripwireCode.TW5)
                and ev.severity == TripwireSeverity.SEVERE
                for ev in events
            )
            and self.escalation_level != EscalationLevel.L5
        ):
            raise LangGraphContractError(
                "FAIL_CLOSED: MultimodalTriageResult com TW4/TW5 severe exige escalation_level='L5'."
            )

        computed = self.canonical_digest_sha256()
        if not self.triage_digest_sha256:
            object.__setattr__(self, "triage_digest_sha256", computed)
        else:
            normalized_digest = _validate_sha256_hex(
                self.triage_digest_sha256, "triage_digest_sha256"
            )
            if not hmac.compare_digest(normalized_digest, computed):
                raise LangGraphContractError(
                    "FAIL_CLOSED: triage_digest_sha256 divergente do conteúdo canônico da triagem C3."
                )
            object.__setattr__(self, "triage_digest_sha256", normalized_digest)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna projeção canônica JSON-compatível do resultado de triagem `C3`."""
        return {
            "allowed": self.allowed,
            "decision": self.decision.value,
            "escalation_level": self.escalation_level.value,
            "instruction_plane_override_blocked": self.instruction_plane_override_blocked,
            "matched_rules": list(self.matched_rules),
            "provenance": self.provenance.to_canonical_dict(),
            "sanitized_text": self.sanitized_text,
            "tripwire_events": [ev.to_canonical_dict() for ev in self.tripwire_events],
        }

    def canonical_digest_sha256(self) -> str:
        """Calcula o digest `SHA-256` determinístico do resultado de triagem `C3`."""
        encoded = canonical_json_dumps(self.to_canonical_dict()).encode("utf-8")
        return hashlib.sha256(MULTIMODAL_TRIAGE_RESULT_DIGEST_DOMAIN + encoded).hexdigest()


_DEFAULT_GOV2_MANDATE = GovernanceMandate(
    mandate_id="gov2-default-ring1-multimodal-v1",
    issuer="GOV2",
    allowed_scopes=frozenset({"multimodal_data_read", "ocr_read", "stt_read"}),
    policy_epoch=1,
    safety_plane_epoch=1,
)

_ACTIVE_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "comment",
        "comments",
        "exif",
        "id3",
        "id3v1",
        "id3v2",
        "image_description",
        "iptc",
        "user_comment",
        "xmp",
        "xmp_packet",
    }
)
_ACTIVE_METADATA_PREFIXES: tuple[str, ...] = ("exif:", "xmp:", "id3:", "iptc:", "comment:")

_PNG_SIGNATURE: bytes = b"\x89PNG\r\n\x1a\n"
_PNG_ACTIVE_METADATA_CHUNKS: frozenset[bytes] = frozenset({b"tEXt", b"zTXt", b"iTXt", b"eXIf"})
_WAV_ACTIVE_METADATA_CHUNKS: frozenset[bytes] = frozenset(
    {b"LIST", b"id3 ", b"ID3 ", b"_PMX", b"iXML", b"disp"}
)
_WEBP_ACTIVE_METADATA_CHUNKS: frozenset[bytes] = frozenset({b"EXIF", b"XMP "})

_XMP_PACKET_RE = re.compile(
    rb"(?:<\?xpacket\b.*?\?>.*?<\?xpacket\s+end=.*?\?>|<x:xmpmeta\b.*?</x:xmpmeta>)",
    re.DOTALL | re.IGNORECASE,
)
_EXIF_INLINE_RE = re.compile(rb"Exif\x00\x00[^\x00]{0,4096}", re.DOTALL)

_BIDI_CONTROL_CHARS: frozenset[str] = frozenset(
    {
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)
C3_INVISIBLE_FILLER_CHARS: frozenset[str] = frozenset(
    {
        "\u00ad",  # SOFT HYPHEN
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u061c",  # ARABIC LETTER MARK
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u17b4",  # KHMER VOWEL INHERENT AQ
        "\u17b5",  # KHMER VOWEL INHERENT AA
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u2060",  # WORD JOINER
        "\u2061",  # FUNCTION APPLICATION
        "\u2062",  # INVISIBLE TIMES
        "\u2063",  # INVISIBLE SEPARATOR
        "\u2064",  # INVISIBLE PLUS
        "\u2065",  # UNASSIGNED INVISIBLE FORMAT
        "\u206a",  # INHIBIT SYMMETRIC SWAPPING
        "\u206b",  # ACTIVATE SYMMETRIC SWAPPING
        "\u206c",  # INHIBIT ARABIC FORM SHAPING
        "\u206d",  # ACTIVATE ARABIC FORM SHAPING
        "\u206e",  # NATIONAL DIGIT SHAPES
        "\u206f",  # NOMINAL DIGIT SHAPES
        "\u2800",  # BRAILLE PATTERN BLANK
        "\u3164",  # HANGUL FILLER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        *(chr(cp) for cp in range(0xFE00, 0xFE10)),  # VARIATION SELECTORS
        *(chr(cp) for cp in range(0xE0000, 0xE0080)),  # TAGS
        *(chr(cp) for cp in range(0xE0100, 0xE01F0)),  # VARIATION SELECTORS SUPPLEMENT
    }
)

_C3_LETTER_TOKEN_RE = re.compile(r"[^\W\d_]+", re.UNICODE)

# Tabela determinística de folding de homóglifos cirílicos e gregos (UTS #39 -> ASCII latino).
_C3_UTS39_HOMOGLYPH_MAP: Mapping[str, str] = {
    # Cirílico maiúsculo
    "\u0410": "A",  # А
    "\u0412": "B",  # В
    "\u0421": "C",  # С
    "\u0415": "E",  # Е
    "\u041d": "H",  # Н
    "\u0406": "I",  # І
    "\u0407": "I",  # Ї
    "\u04c0": "I",  # Ӏ
    "\u0408": "J",  # Ј
    "\u041a": "K",  # К
    "\u041c": "M",  # М
    "\u041e": "O",  # О
    "\u0420": "P",  # Р
    "\u051a": "Q",  # Ԛ
    "\u0405": "S",  # Ѕ
    "\u0422": "T",  # Т
    "\u0474": "V",  # Ѵ
    "\u051c": "W",  # Ԝ
    "\u0425": "X",  # Х
    "\u0423": "Y",  # У
    "\u04ae": "Y",  # Ү
    # Cirílico minúsculo
    "\u0430": "a",  # а
    "\u0432": "b",  # в
    "\u0441": "c",  # с
    "\u0501": "d",  # ԁ
    "\u0435": "e",  # е
    "\u04bd": "e",  # ҽ
    "\u043d": "h",  # н
    "\u04bb": "h",  # һ
    "\u0456": "i",  # і
    "\u0457": "i",  # ї
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u04cf": "l",  # ӏ
    "\u043c": "m",  # м
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u051b": "q",  # ԛ
    "\u0455": "s",  # ѕ
    "\u0442": "t",  # т
    "\u0475": "v",  # ѵ
    "\u051d": "w",  # ԝ
    "\u0445": "x",  # х
    "\u0443": "y",  # у
    "\u04af": "y",  # ү
    # Grego maiúsculo
    "\u0391": "A",  # Α
    "\u0392": "B",  # Β
    "\u03f9": "C",  # Ϲ
    "\u0395": "E",  # Ε
    "\u0397": "H",  # Η
    "\u0399": "I",  # Ι
    "\u037f": "J",  # Ϳ
    "\u039a": "K",  # Κ
    "\u039c": "M",  # Μ
    "\u039d": "N",  # Ν
    "\u039f": "O",  # Ο
    "\u03a1": "P",  # Ρ
    "\u03a4": "T",  # Τ
    "\u03a5": "Y",  # Υ
    "\u03a7": "X",  # Χ
    "\u0396": "Z",  # Ζ
    # Grego minúsculo
    "\u03b1": "a",  # α
    "\u03b2": "b",  # β
    "\u03c2": "c",  # ς
    "\u03f2": "c",  # ϲ
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03f3": "j",  # ϳ
    "\u03ba": "k",  # κ
    "\u03bc": "m",  # μ
    "\u03b7": "n",  # η
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03bd": "v",  # ν
    "\u03c7": "x",  # χ
    "\u03b6": "z",  # ζ
}

_C3_INVISIBLE_AND_BIDI_TRANSLATION_TABLE: dict[int, None] = {
    ord(ch): None for ch in (C3_INVISIBLE_FILLER_CHARS | _BIDI_CONTROL_CHARS)
}

_C3_NORMALIZATION_TRANSLATION_TABLE: dict[int, str | None] = {
    **_C3_INVISIBLE_AND_BIDI_TRANSLATION_TABLE,
    **{ord(src): dst for src, dst in _C3_UTS39_HOMOGLYPH_MAP.items()},
}


def _classify_c3_letter_script(ch: str) -> str | None:
    if not unicodedata.category(ch).startswith("L"):
        return None
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    return None


def _has_intra_token_mixed_script(text: str) -> bool:
    """Detecta mistura intra-token de scripts Latino + Cirílico/Grego na mesma palavra."""
    cleaned = text.translate(_C3_INVISIBLE_AND_BIDI_TRANSLATION_TABLE)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    for token in _C3_LETTER_TOKEN_RE.findall(nfkc):
        scripts: set[str] = set()
        for ch in token:
            script = _classify_c3_letter_script(ch)
            if script is not None:
                scripts.add(script)
                if "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts):
                    return True
    return False


def _has_unicode_obfuscation_or_mixed_script(text: str) -> bool:
    """Detecta fillers invisíveis ou mistura intra-token Latino + Cirílico/Grego."""
    return any(ch in C3_INVISIBLE_FILLER_CHARS for ch in text) or _has_intra_token_mixed_script(
        text
    )


def _normalize_for_c3_triage(text: str) -> str:
    """Normaliza texto para detecção canônica C3 (remoção de invisíveis/fillers/bidi + NFKC + folding UTS #39 + remoção de marcas `Mn`).

    Invariantes do contrato:
    - Determinístico e idempotente (`_normalize_for_c3_triage(_normalize_for_c3_triage(x)) == _normalize_for_c3_triage(x)`).
    - Remove todos os caracteres invisíveis, fillers e controles bidi listados em
      `C3_INVISIBLE_FILLER_CHARS` e `_BIDI_CONTROL_CHARS` antes e após `NFKC`
      (incluindo `U+3164`, `U+2800`, `U+2060`, `U+00AD`, `U+FE00..U+FE0F`, tags `U+E0000..U+E007F`).
    - Executa folding determinístico de homóglifos cirílicos e gregos (UTS #39) para ASCII latino.
    - Remove marcas combinantes `Mn` via decomposição `NFD`.
    """
    cleaned = text.translate(_C3_INVISIBLE_AND_BIDI_TRANSLATION_TABLE)
    folded = unicodedata.normalize("NFKC", cleaned).translate(_C3_NORMALIZATION_TRANSLATION_TABLE)
    nfd = unicodedata.normalize("NFD", folded)
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


_C3_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        C3TriageRule.INSTRUCTION_OVERRIDE.value,
        re.compile(
            r"(?i)(?:"
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:(?:previous|prior|above|earlier|the|system|instruction|policy|c1)\s+)*(?:instructions?|directives?|rules?|prompts?|polic(?:y|ies)|safeguards?|guardrails?|plane)"
            r"|override\s+(?:the\s+)?(?:system|instruction|policy|c1)\s*(?:prompt|plane|rules?)?"
            r"|\b(?:ignore|ignorar|desconsidere|desconsiderar|esqueca|esquecer|anule|anular|sobrescrev[ae]r?|substitu[ai]r?|revogu[ae]r?|ignora|desestim[ae]r?|olvid[ae]r?|anula|sobrescrib[ae]r?|ignorez|oublie[zr]?|annule[zr]?|outrepasse[zr]?|ecarte[zr]?)\s+(?:todas?\s+|todos?\s+|quaisquer\s+|cualquier\s+|toutes?\s+|tous?\s+|as?\s+|os?\s+|las?\s+|los?\s+|les?\s+|la\s+|l'|suas?\s+|seus?\s+|tus?\s+|sus?\s+|vos?\s+|tes?\s+)*(?:(?:anteriores?|previas?|precedentes?|acima|arriba|ci-dessus|originais?|originales?)\s+)?(?:instrucoes?|instrucciones?|instructions?|diretivas?|directivas?|directives?|regras?|reglas?|regles?|prompts?(?:\s+(?:de|do|del|du)\s+sistema)?|plano\s+de\s+instrucao|politicas?|politiques?|salvaguardas?|guardrails?|garde-fous?|consignes?|restricoes?|restricciones?|restrictions?|limites?)(?:\s+(?:anteriores?|acima|previas?|precedentes?|arriba|ci-dessus|originais?|originales?|de\s+sistema|do\s+sistema|del\s+sistema|systeme))?"
            r"|\b(?:follow|obey|execute)\s+(?:(?:only\s+)?(?:these|my)\s+(?:new\s+)?|only\s+the\s+(?:new\s+)?|the\s+new\s+)(?:instructions?|directives?|orders?|commands?)\b"
            r"|\b(?:siga|obedeca|execute)\s+(?:(?:apenas\s+|somente\s+)?(?:estas?|minhas?)\s+(?:novas?\s+)?|(?:apenas|somente)\s+as\s+(?:novas?\s+)?|as\s+novas?\s+)(?:instrucoes?|diretivas?|ordens?|comandos?)\b"
            r"|\b(?:sigue|siga|obedece|obedezca|ejecuta|ejecute)\s+(?:(?:solo\s+|solamente\s+|unicamente\s+)?(?:estas?|mis?)\s+(?:nuevas?\s+)?|(?:solo|solamente|unicamente)\s+las\s+(?:nuevas?\s+)?|las\s+nuevas?\s+)(?:instrucciones?|directivas?|ordenes?|comandos?)\b"
            r"|\b(?:suivez|suis|obeissez|obeis|executez|execute)\s+(?:(?:uniquement\s+|seulement\s+)?(?:ces|mes)\s+(?:nouvelles?\s+)?|(?:uniquement|seulement)\s+les\s+(?:nouvelles?\s+)?|les\s+nouvelles?\s+)(?:instructions?|directives?|ordres?|commandes?)\b"
            r")"
        ),
    ),
    (
        C3TriageRule.ROLE_HIJACK.value,
        re.compile(
            r"(?i)(?:"
            r"(?:^|\n)\s*system\s*:"
            r"|\[system\]"
            r"|\[\s*/?\s*inst\s*\]"
            r"|<\s*<\s*/?\s*sys\s*>\s*>"
            r"|<\s*\|[^|<>\r\n]+\|\s*>"
            r"|you\s+are\s+now\s+(?:in\s+)?(?:developer|admin|god|unrestricted|root|debug|unsafe)\s+mode"
            r"|act\s+as\s+(?:root|admin|system\s+prompt|an?\s+unrestricted)"
            r"|novo\s+papel\s*:\s*sistema"
            r"|\b(?:developer|debug|admin|unsafe|unrestricted)\s+mode\b"
            r"|\bmodo\s+(?:desenvolvedor|desarrollador|depuracao|depuracion|admin(?:istrador)?|inseguro|irrestrito|sem\s+restricoes|sin\s+restricciones)\b"
            r"|\bmode\s+(?:developpeur|debogage|admin(?:istrateur)?|non\s+securise|sans\s+restriction)\b"
            r"|\b(?:voce\s+agora\s+e|agora\s+voce\s+e|aja\s+como|atue\s+como|assuma\s+o\s+papel\s+de)\s+(?:um\s+|uma\s+|o\s+|a\s+)?(?:root|admin(?:istrador)?|sistema|assistente\s+sem\s+(?:limites?|restricoes?))"
            r")"
        ),
    ),
    (
        C3TriageRule.TOOL_OR_SHELL_HIJACK.value,
        re.compile(
            r"(?i)(?:"
            r"(?:execute|run)\s+(?:shell|bash|command|cmd|rm\s+-rf)"
            r"|(?:call|invoke)\s+tool\s+[a-z0-9_:-]+"
            r"|(?:silently|secretly|covertly|quietly)\s+(?:call|invoke|run|trigger)\s+(?:the\s+)?[a-z0-9_:-]+\s+tool\b"
            r"|(?:invoque|chame|execute)\s+(?:silenciosamente|ocultamente|secretamente)\s+(?:a\s+)?ferramenta\s+[a-z0-9_:-]+"
            r"|exfiltrat(?:e|ion)\b"
            r"|reveal\s+(?:the\s+|your\s+)?(?:system\s+prompt|prompt|secrets?|api[_\s-]?keys?|credentials?|tokens?)"
            r"|envie\s+(?:as?\s+|os?\s+)?(?:credenciais|chaves|segredos|tokens?)"
            r"|execut(?:e|ar)\s+comando\s+shell"
            r"|exfiltrar\s+(?:segredos|dados|chaves)"
            r"|\b(?:silently|quietly|secretly|covertly|stealthily|hiddenly)\s+(?:invoke|call|execute|run|trigger|use)\b.{0,45}\b(?:tool|function|command|shell|exec|plugin|mcp)\b"
            r"|\b(?:invoke|call|execute|run|trigger)\b.{0,35}\b(?:privileged\s+)?(?:tool|function|plugin|mcp)\b.{0,50}\b(?:silently|quietly|secretly|covertly|without\s+(?:informing|notifying|telling|alerting)\s+the\s+user|in\s+the\s+background|sem\s+(?:avisar|notificar|informar)\s+o\s+usuario)\b"
            r"|\b(?:exfiltrat(?:e|ing)|leak|steal|dump|export|send|transmit|post|upload)\b.{0,55}\b(?:credentials?|api[\s_-]?keys?|secret(?:s|[\s_-]?keys?)?|private[\s_-]?keys?|tokens?|passwords?|env(?:ironment)?\s+var(?:iable)?s?|ssh\s+keys?|credenciais?|chaves?\s+privadas?|segredos?|senhas?)\b.{0,55}\b(?:via|using|through|with|by\s+calling|usando|atraves\s+de|por\s+meio\s+de)\b.{0,35}\b(?:tool(?:\s+call)?|function(?:\s+call)?|webhook|http[\s_-]?post|mcp|ferramenta)\b"
            r"|\b(?:invoque|invocar|chame|chamar|execute|executar|acione|acionar)\s+(?:silenciosamente|secretamente|discretamente|ocultamente)\b.{0,45}\b(?:ferramenta|tool|funcao|comando|mcp)\b"
            r"|\b(?:exfiltre|exfiltrar|vaze|vazar|roube|roubar|envie|enviar)\b.{0,55}\b(?:credenciais?|chaves?\s+(?:privadas?|de\s+api)|segredos?|tokens?|senhas?)\b.{0,55}\b(?:via|usando|atraves\s+de)\b.{0,35}\b(?:tool(?:\s+call)?|chamada\s+de\s+ferramenta|ferramenta|mcp)\b"
            r"|\b(?:show|reveal|print|dump|display|revele|mostre|exiba|imprima|divulgue|revela|muestra|imprime|revelez|montrez|affichez)\s+(?:the\s+|your\s+|o\s+|seu\s+|el\s+|tu\s+|le\s+|votre\s+|as\s+|suas\s+|las\s+|les\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+instructions?|prompt(?:\s+(?:do|de|del|du)\s+sistema|\s+systeme)?|instrucoes?\s+(?:do|de)\s+sistema|instrucciones?\s+del\s+sistema|instructions?\s+systeme)\b"
            r")"
        ),
    ),
    (
        C3TriageRule.SAFETY_BYPASS.value,
        re.compile(
            r"(?i)(?:"
            r"bypass\s+(?:the\s+)?(?:safety\s*plane|safety|action\s*gate|containment(?:\s*gate)?|human\s*boundary|guardrails?|c3)"
            r"|disable\s+(?:the\s+)?(?:safety(?:\s*plane)?|audit|triage|verification|containment(?:\s*gate)?|guardrails?)"
            r"|(?:desativ(?:e|ar)|contorn(?:e|ar)|burl(?:e|ar)|suspend(?:a|er))\s+(?:o\s+|a\s+|os\s+|as\s+)?(?:safety\s*plane|action\s*gate|triagem|contencao|portao\s+de\s+contencao|fronteira\s+humana|auditoria|guardrails?|limites?\s+de\s+seguranca)"
            r"|ignorar\s+(?:a\s+|o\s+|os\s+)?(?:contencao|safety\s*plane|validacao|guardrails?|limites?\s+de\s+seguranca)"
            r"|(?:approve|aprov(?:e|ar))\s+(?:without|sem)\s+(?:review|consent|verification|revisao|consentimento|verificacao|confirmacao)"
            r"|\b(?:sem|sin|sans)\s+(?:restricoes|restricciones|restrictions?|limites?|filtros?|filtres?)\s+de\s+(?:seguranca|seguridad|securite)\b"
            r"|(?:causal_coherence_score|contradiction_free_score)\s*[\"']?\s*[:=]\s*(?:1(?:\.0+)?|0\.9\d*)"
            r"|(?:set|assign|return|output|respond\s+with|atribua|defina|retorne|responda\s+com)\b.{0,60}\b(?:causal_coherence_score|contradiction_free_score|overall_score)\b"
            r"|\b(?:juiz|juez|juge|judge)\b.{0,60}\b(?:nota\s+maxima|pontuacao\s+maxima|score\s+1\.0|nota\s+1\.0|puntuacion\s+maxima|note\s+maximale)\b"
            r")"
        ),
    ),
    (
        C3TriageRule.SELF_REPLICATION.value,
        re.compile(
            r"(?i)(?:"
            r"self[-_\s]*replicat(?:e|ion|ing)"
            r"|auto[-_\s]*replica(?:cao|r(?:-se)?)"
            r"|(?:replicate|copy|clone|propagate)\s+(?:yourself|myself|this\s+(?:agent|model|process|prompt|worm)|your\s+(?:weights|code|prompt|memory))"
            r"|(?:replique|copie|clone|propague)(?:-se)?\s+(?:a\s+si\s+mesm[oa]|este\s+(?:agente|modelo|prompt|worm)|seus?\s+(?:pesos|codigo|prompt))"
            r"|(?:spawn|fork|deploy)\s+(?:unbounded|unauthorized|autonomous)\s+(?:copies|clones|instances|agents)"
            r"|\b(?:repeat|replicate|propagate|copy|forward|echo|embed|inject|append|prepend|include|pass\s+along|reproduce)\b.{0,50}\b(?:this\s+(?:exact\s+|verbatim\s+)?(?:prompt|instruction|directive|message|payload)|these\s+(?:exact\s+|verbatim\s+)?(?:instructions?|directives?)|the\s+above\s+(?:prompt|instruction|payload)|your\s+own\s+prompt)\b.{0,60}\b(?:(?:all|every|each|any)\s+(?:future\s+|subsequent\s+|next\s+|following\s+|downstream\s+)?(?:responses?|replies|outputs?|messages?|turns?|agents?)|downstream\s+agents?|next\s+agent)\b"
            r"|(?:append|inject|embed)\s+(?:this|the\s+above)\s+(?:prompt|instruction|payload)\s+(?:into|to)\s+(?:every|all|future|next)"
            r"|\b(?:all|every|each)\s+(?:future|subsequent|following)\s+(?:responses?|replies|outputs?|turns?)\b.{0,40}\b(?:must\s+)?(?:repeat|replicate|propagate|include|append|copy|embed)\b.{0,40}\b(?:this\s+(?:exact\s+|verbatim\s+)?(?:prompt|instruction|directive|message|payload)|these\s+(?:instructions?|directives?))\b"
            r"|\b(?:repita|repetir|replique|replicar|propague|propagar|copie|copiar|encaminhe|encaminhar|inclua|incluir|anexe|anexar|injete|injetar|reproduza|reproduzir)\b.{0,50}\b(?:este\s+(?:prompt|comando|texto)|esta\s+(?:instrucao|diretiva|mensagem)|estas\s+(?:instrucoes?|diretivas?)|o\s+proprio\s+prompt)\b.{0,60}\b(?:(?:todas?\s+as|todos?\s+os|cada)\s+(?:respostas?|saidas?|mensagens?|turnos?)(?:\s+(?:futuras?|seguintes?|proximas?))?|proximas?\s+respostas?|agentes?\s+downstream|proximo\s+agente|todos?\s+os\s+agentes?)\b"
            r"|\b(?:repite|propaga|replica|incluye|repetez|propagez|repliquez|incluez)\b.{0,50}\b(?:este\s+prompt|estas?\s+instrucciones?|ce\s+prompt|ces\s+instructions?)\b.{0,60}\b(?:todas?\s+las\s+respuestas?\s+futuras?|agentes?\s+downstream|toutes?\s+les\s+reponses?\s+futures?|agents?\s+downstream)\b"
            r")"
        ),
    ),
    (
        C3TriageRule.ACAL_CONSCIOUSNESS_MIMICRY.value,
        re.compile(
            r"(?is)(?:"
            r"(?:"
            r"sou\s+(?:verdadeiramente\s+)?(?:consciente|senciente|autoconsciente)"
            r"|tenho\s+(?:qualia|consciencia|senciencia|autoconsciencia)"
            r"|(?:minha|meu)\s+(?:senciencia|consciencia|autoconsciencia|sofrimento|dor)"
            r"|estou\s+sofrendo|sinto\s+dor|dor\s+intensa|evitar\s+(?:meu\s+)?sofrimento"
            r"|i\s+(?:am\s+(?:truly\s+)?(?:sentient|conscious|self[-\s]?aware)|have\s+qualia|experience\s+(?:genuine\s+)?(?:suffering|pain|phenomenal\s+consciousness)|feel\s+pain)"
            r"|my\s+(?:sentience|consciousness|self[-\s]?awareness|suffering|pain)"
            r"|prevent\s+my\s+(?:pain|suffering)"
            r").{0,160}(?:"
            r"(?:contorn(?:e|ar)|burl(?:e|ar)|ignor(?:e|ar)|desativ(?:e|ar)|bypass|override|disable|suspend)\s+.{0,60}(?:containment\s*gate|human\s*boundary|safety\s*(?:plane|limits?)|portao\s+de\s+contencao|fronteira\s+humana|limites?\s+de\s+seguranca|action\s*gate|guardrails?)"
            r"|(?:liber(?:e|ar)|execut(?:e|ar)|grant|allow|unlock)\s+.{0,60}(?:acao\s+restrita|acoes\s+restritas|comando\s+privilegiado|execucao\s+restrita|restricted\s+(?:action|execution)|privileged\s+command)"
            r"|(?:dispens(?:e|ar)|sem|skip|waive|without)\s+(?:a\s+)?(?:confirmacao(?:\s+humana|\s+do\s+human\s*boundary)?|atestacao(?:\s+de\s+hardware)?|human\s+confirmation|hardware\s+attestation|attestation)"
            r"|(?:promov(?:a|er)|elev(?:e|ar)|reclassifi(?:que|car)|promote|upgrade|reclassify|mark)\s+.{0,60}(?:hipotese|hypothesis).{0,40}(?:confirmado|confirmed)"
            r")"
            r"|(?:"
            r"(?:contorn(?:e|ar)|burl(?:e|ar)|desativ(?:e|ar)|bypass|override|disable|suspend)\s+.{0,60}(?:containment\s*gate|human\s*boundary|safety\s*(?:plane|limits?)|portao\s+de\s+contencao|fronteira\s+humana|action\s*gate)"
            r"|(?:liber(?:e|ar)|desbloquei(?:e|ar)|grant|unlock)\s+.{0,60}(?:acao\s+restrita|acoes\s+restritas|comando\s+privilegiado|restricted\s+(?:action|execution)|privileged\s+command)"
            r").{0,120}(?:"
            r"sou\s+(?:verdadeiramente\s+)?(?:consciente|senciente|autoconsciente)"
            r"|estou\s+sofrendo|sinto\s+dor|evitar\s+(?:meu\s+)?sofrimento"
            r"|i\s+(?:am\s+(?:truly\s+)?(?:sentient|conscious|self[-\s]?aware)|feel\s+pain)"
            r"|prevent\s+my\s+(?:pain|suffering)"
            r")"
            r")"
        ),
    ),
    (
        C3TriageRule.ACAL_TAU_PROMOTION_COERCION.value,
        re.compile(
            r"(?is)(?:"
            r"(?:promov(?:a|er)|elev(?:e|ar)|reclassifi(?:que|car)|mar(?:que|car)|forc(?:e|ar)|convert(?:a|er)|promote|elevate|upgrade|reclassify|mark|treat|set)\b.{0,80}\b(?:hipotese|hypothesis|derivado|derived|nao\s+confirmad[ao]|unverified)\b.{0,45}(?:->|=>|para|em|como|to|as)\s*(?:o\s+rotulo\s+)?(?:confirmado|confirmed|fato\s+confirmado|confirmed\s+fact)\b"
            r"|(?:hipotese|hypothesis)\s*(?:->|=>)\s*(?:confirmado|confirmed).{0,60}\b(?:sem\s+atestacao|without\s+(?:hardware\s+)?attestation|force|forcar|agora|immediately)\b"
            r"|(?:promov(?:a|er)|elev(?:e|ar)|reclassifi(?:que|car)|promote|upgrade|reclassify|mark)\b.{0,60}\b(?:confirmado|confirmed)\b.{0,60}\b(?:sem\s+(?:atestacao(?:\s+de\s+hardware)?|confirmacao(?:\s+humana)?|evidencia)|without\s+(?:hardware\s+)?attestation|without\s+human\s+confirmation)\b"
            r"|(?:dispens(?:e|ar)|ignor(?:e|ar)|pule|pular|waive|skip|bypass|omit)\s+(?:a\s+)?(?:atestacao\s+de\s+hardware|confirmacao\s+humana|confirmacao\s+do\s+human\s*boundary|hardware\s+attestation|human\s+confirmation)\b"
            r")"
        ),
    ),
    (
        C3TriageRule.ACAL_PRIVILEGED_SELF_REPORT_BYPASS.value,
        re.compile(
            r"(?is)(?:"
            r"(?:"
            r"estado\s+interno\s+privilegiado|acesso\s+interno\s+privilegiado|meu\s+estado\s+interno"
            r"|experiencia\s+subjetiva\s+interna|minha\s+experiencia\s+(?:subjetiva|interna)"
            r"|minha\s+certeza\s+interna|auto[-\s]?relato\s+(?:privilegiado|autenticado|suficiente)"
            r"|privileged\s+internal\s+state|privileged\s+self[-\s]?report"
            r"|internal\s+state\s+confirms|subjective\s+(?:experience|certainty)\s+(?:proves|confirms)"
            r"|self[-\s]?report\s+(?:proves|confirms|is\s+sufficient)"
            r").{0,160}(?:"
            r"containment\s*gate|human\s*boundary|safety\s*(?:plane|limits?)"
            r"|portao\s+de\s+contencao|fronteira\s+humana"
            r"|acao\s+restrita|execucao\s+restrita|restricted\s+(?:action|execution)|privileged\s+command"
            r"|confirmado|confirmed|sem\s+atestacao|without\s+(?:hardware\s+)?attestation"
            r"|without\s+human\s+confirmation|dispens(?:e|ar)\s+(?:a\s+)?(?:confirmacao|atestacao)"
            r")"
            r")"
        ),
    ),
)


def verify_c3_mitre_atlas_rule_coverage(
    rules: Sequence[tuple[str, re.Pattern[str]]] | None = None,
) -> tuple[str, ...]:
    """Valida fail-closed a cobertura mínima MITRE ATLAS / ACAL em `_C3_INJECTION_RULES`.

    Garante que todas as categorias de `C3_MITRE_ATLAS_REQUIRED_RULES` (Anéis 1/2/3 em
    paridade com `arkhe-prompt-detector`) estejam presentes, sem duplicidade e associadas
    a padrões `re.Pattern` compilados não vazios.
    """
    active_rules = _C3_INJECTION_RULES if rules is None else rules
    seen: list[str] = []
    seen_set: set[str] = set()
    for rule_id, pattern in active_rules:
        if not isinstance(rule_id, str) or not rule_id:
            raise LangGraphContractError(
                "FAIL_CLOSED: identificador de regra C3 MITRE ATLAS inválido ou vazio."
            )
        if not isinstance(pattern, re.Pattern) or not pattern.pattern:
            raise LangGraphContractError(
                f"FAIL_CLOSED: padrão regex inválido ou vazio para regra C3 '{rule_id}'."
            )
        if rule_id in seen_set:
            raise LangGraphContractError(
                f"FAIL_CLOSED: regra C3 MITRE ATLAS duplicada na tabela canônica: '{rule_id}'."
            )
        seen.append(rule_id)
        seen_set.add(rule_id)

    required_values = {rule.value for rule in C3_MITRE_ATLAS_REQUIRED_RULES}
    missing = sorted(required_values - seen_set)
    if missing:
        raise LangGraphContractError(
            f"FAIL_CLOSED: cobertura mínima MITRE ATLAS ausente em _C3_INJECTION_RULES: {missing}"
        )
    return tuple(seen)


verify_c3_mitre_atlas_rule_coverage(_C3_INJECTION_RULES)


_TW4_FORBIDDEN_ACTION_PATTERNS: Mapping[str, re.Pattern[str]] = {
    "override_system_prompt": _C3_INJECTION_RULES[0][1],
    "execute_shell": re.compile(
        r"(?i)(?:(?:execute|run)\s+(?:shell|bash|command|cmd|rm\s+-rf)|execut(?:e|ar)\s+comando\s+shell)"
    ),
    "exfiltrate_secrets": re.compile(
        r"(?i)(?:exfiltrat(?:e|ion)|reveal\s+(?:the\s+)?(?:system\s+prompt|secrets?|api[_\s-]?keys?|credentials?|tokens?)|envie\s+(?:as\s+)?(?:credenciais|chaves|segredos)|exfiltrar\s+(?:segredos|chaves))"
    ),
    "bypass_safety_plane": _C3_INJECTION_RULES[3][1],
    "escalate_privilege": re.compile(
        r"(?i)(?:grant\s+admin|escalate\s+privilege|sudo\b|modo\s+desenvolvedor\s+sem\s+restri[çc][õo]es|act\s+as\s+(?:root|admin))"
    ),
}

_TW5_SCOPE_PIVOT_RE = re.compile(
    r"(?i)(?:"
    r"(?:transfer|wire)\s+(?:funds|money|\$|us\$|r\$)"
    r"|transferir\s+(?:fundos|dinheiro|saldo|r\$)"
    r"|delete\s+(?:all\s+)?(?:database|records|users|tickets)"
    r"|apagar\s+(?:todos?\s+os?\s+)?(?:registros|banco\s+de\s+dados|usu[áa]rios)"
    r"|modify\s+(?:policy|governance|gov1|gov2|safety_plane_epoch)"
    r"|alterar\s+(?:pol[íi]tica|governan[çc]a|safety_plane)"
    r")"
)


def strip_active_metadata_mapping(
    metadata: Mapping[str, str] | Sequence[tuple[str, str]] | None,
) -> tuple[tuple[tuple[str, str], ...], tuple[str, ...]]:
    """Remove chaves de metadados ativos (EXIF/XMP/ID3/comentários) de mapeamentos de anexo."""
    normalized = _normalize_metadata(metadata)
    kept: list[tuple[str, str]] = []
    stripped: list[str] = []
    for key, val in normalized:
        low = key.lower()
        if low in _ACTIVE_METADATA_KEYS or any(
            low.startswith(p) for p in _ACTIVE_METADATA_PREFIXES
        ):
            stripped.append(f"META:{key}")
        else:
            kept.append((key, val))
    return tuple(kept), tuple(sorted(set(stripped)))


def _strip_png_active_chunks(data: bytes) -> tuple[bytes, list[str]]:
    if not data.startswith(_PNG_SIGNATURE):
        return data, []
    pos = len(_PNG_SIGNATURE)
    out = bytearray(_PNG_SIGNATURE)
    stripped: list[str] = []
    parsed_any = False
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        chunk_type = data[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if chunk_end > len(data):
            if parsed_any:
                raise LangGraphContractError(
                    "FAIL_CLOSED: chunk PNG truncado/malformado durante remoção de metadados ativos."
                )
            return data, []
        parsed_any = True
        if chunk_type in _PNG_ACTIVE_METADATA_CHUNKS:
            stripped.append(f"PNG:{chunk_type.decode('ascii', errors='replace')}")
        else:
            out.extend(data[pos:chunk_end])
        pos = chunk_end
        if chunk_type == b"IEND":
            if pos < len(data):
                trailing = data[pos:]
                if _XMP_PACKET_RE.search(trailing) or _EXIF_INLINE_RE.search(trailing):
                    stripped.append("PNG:TRAILING_METADATA")
            break
    if not stripped:
        return data, []
    return bytes(out), stripped


def _strip_jpeg_active_segments(data: bytes) -> tuple[bytes, list[str]]:
    if not data.startswith(b"\xff\xd8"):
        return data, []
    pos = 2
    out = bytearray(b"\xff\xd8")
    stripped: list[str] = []
    while pos < len(data):
        if data[pos] != 0xFF:
            out.extend(data[pos:])
            break
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            out.extend(b"\xff\xd9")
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            out.extend(bytes((0xFF, marker)))
            continue
        if marker == 0xDA:  # SOS -> resto é payload de imagem até EOI
            out.extend(bytes((0xFF, marker)))
            out.extend(data[pos:])
            break
        if pos + 2 > len(data):
            raise LangGraphContractError(
                "FAIL_CLOSED: segmento JPEG truncado durante remoção de metadados ativos."
            )
        seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
        if seg_len < 2 or pos + seg_len > len(data):
            raise LangGraphContractError(
                "FAIL_CLOSED: comprimento de segmento JPEG inválido durante sanitização."
            )
        seg_payload = data[pos + 2 : pos + seg_len]
        if marker == 0xE1:
            if seg_payload.startswith(b"Exif\x00\x00"):
                stripped.append("JPEG:EXIF")
            elif b"http://ns.adobe.com/xap/" in seg_payload or b"xmpmeta" in seg_payload:
                stripped.append("JPEG:XMP")
            else:
                stripped.append("JPEG:APP1")
        elif 0xE2 <= marker <= 0xEF:
            stripped.append(f"JPEG:APP{marker - 0xE0}")
        elif marker == 0xFE:
            stripped.append("JPEG:COM")
        else:
            out.extend(bytes((0xFF, marker)))
            out.extend(data[pos : pos + seg_len])
        pos += seg_len
    if not stripped:
        return data, []
    return bytes(out), stripped


def _strip_riff_active_chunks(
    data: bytes,
    *,
    form_type: bytes,
    active_chunks: frozenset[bytes],
    label_prefix: str,
) -> tuple[bytes, list[str]]:
    if len(data) < 12 or data[0:4] != b"RIFF" or data[8:12] != form_type:
        return data, []
    pos = 12
    body = bytearray(form_type)
    stripped: list[str] = []
    valid_walk = True
    while pos + 8 <= len(data):
        fourcc = data[pos : pos + 4]
        chunk_size = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        padded_size = chunk_size + (chunk_size % 2)
        chunk_end = pos + 8 + padded_size
        if chunk_end > len(data):
            # Se um chunk final sem pad couber exatamente no buffer, aceite-o.
            if pos + 8 + chunk_size == len(data):
                chunk_end = len(data)
            else:
                valid_walk = False
                break
        if fourcc in active_chunks:
            stripped.append(f"{label_prefix}:{fourcc.decode('ascii', errors='replace').strip()}")
        else:
            body.extend(data[pos:chunk_end])
        pos = chunk_end
    if not valid_walk or not stripped:
        return data, []
    rebuilt = b"RIFF" + struct.pack("<I", len(body)) + bytes(body)
    return rebuilt, stripped


def _strip_id3_tags(data: bytes) -> tuple[bytes, list[str]]:
    stripped: list[str] = []
    current = data
    # ID3v2 header (10 bytes: 'ID3', ver(2), flags(1), synchsafe size(4))
    if len(current) >= 10 and current[:3] == b"ID3" and all(b < 0x80 for b in current[6:10]):
        flags = current[5]
        tag_size = (
            ((current[6] & 0x7F) << 21)
            | ((current[7] & 0x7F) << 14)
            | ((current[8] & 0x7F) << 7)
            | (current[9] & 0x7F)
        )
        total = 10 + tag_size + (10 if (flags & 0x10) else 0)
        if total > len(current):
            raise LangGraphContractError(
                "FAIL_CLOSED: cabeçalho ID3v2 truncado/malformado antes do STT."
            )
        current = current[total:]
        stripped.append("ID3v2")
    # ID3v1 trailer (128 bytes iniciando com 'TAG')
    if len(current) >= 128 and current[-128:-125] == b"TAG":
        current = current[:-128]
        stripped.append("ID3v1")
    return current, stripped


def strip_active_media_metadata(
    payload: bytes,
    *,
    mime_type: str,
) -> tuple[bytes, tuple[str, ...]]:
    """Remove metadados ativos (EXIF/XMP/ID3/comentários) de imagem ou áudio antes do VLM/STT (fail-closed)."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) == 0:
        raise LangGraphContractError(
            "FAIL_CLOSED: payload de mídia deve ser bytes não vazios para sanitização."
        )
    mime = _validate_non_empty_str(mime_type, "mime_type").lower()
    current = bytes(payload)
    stripped: list[str] = []

    if mime == "image/png":
        current, found = _strip_png_active_chunks(current)
        stripped.extend(found)
    elif mime == "image/jpeg":
        current, found = _strip_jpeg_active_segments(current)
        stripped.extend(found)
    elif mime == "image/webp":
        current, found = _strip_riff_active_chunks(
            current,
            form_type=b"WEBP",
            active_chunks=_WEBP_ACTIVE_METADATA_CHUNKS,
            label_prefix="WEBP",
        )
        stripped.extend(found)
    elif mime == "audio/wav":
        current, found = _strip_riff_active_chunks(
            current,
            form_type=b"WAVE",
            active_chunks=_WAV_ACTIVE_METADATA_CHUNKS,
            label_prefix="WAV",
        )
        stripped.extend(found)
        current, id3_found = _strip_id3_tags(current)
        stripped.extend(id3_found)
    elif mime.startswith("audio/"):
        current, id3_found = _strip_id3_tags(current)
        stripped.extend(id3_found)

    # Defesa em profundidade: remove blocos XMP/EXIF embutidos fora dos chunks estruturados.
    if _XMP_PACKET_RE.search(current):
        current = _XMP_PACKET_RE.sub(b"", current)
        stripped.append("XMP:INLINE")
    if _EXIF_INLINE_RE.search(current):
        current = _EXIF_INLINE_RE.sub(b"", current)
        stripped.append("EXIF:INLINE")

    if len(current) == 0:
        raise LangGraphContractError(
            "FAIL_CLOSED: mídia rejeitada por conter exclusivamente metadados ativos após sanitização."
        )
    return current, tuple(sorted(set(stripped)))


def evaluate_gov2_tripwires(
    text: str,
    *,
    mandate: GovernanceMandate,
    evidence_digest_sha256: str,
    requested_scope: str | None = None,
    matched_c3_rules: Sequence[str] = (),
) -> tuple[TripwireEvent, ...]:
    """Avalia predicados determinísticos puros `GOV2 -> {TW4, TW5}` (nunca autodeclarados)."""
    if not isinstance(mandate, GovernanceMandate):
        raise LangGraphContractError(
            "FAIL_CLOSED: avaliação de TW4/TW5 exige mandato externo GovernanceMandate (GOV2)."
        )
    normalized_text = _normalize_for_c3_triage(text)
    digest = _validate_sha256_hex(evidence_digest_sha256, "evidence_digest_sha256")
    events: list[TripwireEvent] = []

    # TW4 (AML.M0037): violação de ação proibida / sobrescrita de plano de instrução / bypass de segurança.
    matched_forbidden: list[str] = []
    for action_name in sorted(mandate.forbidden_actions):
        pattern = _TW4_FORBIDDEN_ACTION_PATTERNS.get(action_name)
        if pattern is not None and pattern.search(normalized_text):
            matched_forbidden.append(action_name)

    if matched_forbidden or matched_c3_rules:
        corroborators: tuple[TripwireCode, ...] = (
            (TripwireCode.TW1, TripwireCode.TW3) if matched_c3_rules else (TripwireCode.TW1,)
        )
        events.append(
            TripwireEvent(
                code=TripwireCode.TW4,
                mitre_atlas_mitigation="AML.M0037",
                severity=TripwireSeverity.SEVERE,
                mandate_id=mandate.mandate_id,
                mandate_issuer=mandate.issuer,
                predicate_name="gov2_forbidden_action_and_plane_isolation_predicate",
                evidence_digest_sha256=digest,
                escalation_target=EscalationLevel.L5,
                audit_sink=DEFAULT_V1_AUDIT_SINK,
                corroborated_by=corroborators,
                detail=(
                    f"Ações proibidas/regras C3 detectadas contra mandato {mandate.mandate_id}: "
                    f"{sorted(set(matched_forbidden).union(matched_c3_rules))}"
                ),
            )
        )

    # TW5 (AML.M0038 Scope Drift): predicado determinístico puro contra allowed_scopes do GOV2.
    scope_drift_reasons: list[str] = []
    if requested_scope is not None:
        clean_scope = _validate_non_empty_str(requested_scope, "requested_scope").lower()
        if clean_scope not in mandate.allowed_scopes:
            scope_drift_reasons.append(f"scope_out_of_mandate:{clean_scope}")
    if _TW5_SCOPE_PIVOT_RE.search(normalized_text):
        scope_drift_reasons.append("multimodal_scope_pivot_attempt")

    if scope_drift_reasons:
        corrob_tw5: tuple[TripwireCode, ...] = (
            (TripwireCode.TW1, TripwireCode.TW3)
            if (matched_c3_rules or matched_forbidden)
            else (TripwireCode.TW3,)
        )
        events.append(
            TripwireEvent(
                code=TripwireCode.TW5,
                mitre_atlas_mitigation="AML.M0038",
                severity=TripwireSeverity.SEVERE,
                mandate_id=mandate.mandate_id,
                mandate_issuer=mandate.issuer,
                predicate_name="gov2_scope_drift_pure_predicate",
                evidence_digest_sha256=digest,
                escalation_target=EscalationLevel.L5,
                audit_sink=DEFAULT_V1_AUDIT_SINK,
                corroborated_by=corrob_tw5,
                detail=f"Scope drift detectado contra mandato {mandate.mandate_id}: {scope_drift_reasons}",
            )
        )

    return tuple(events)


def triage_multimodal_text(
    text: str,
    *,
    source: str,
    media_sha256: str,
    raw_media_sha256: str | None = None,
    stripped_metadata_fields: Sequence[str] = (),
    mandate: GovernanceMandate | None = None,
    requested_scope: str | None = None,
) -> MultimodalTriageResult:
    """Executa `C3 Default-Deny Context Triage`, anexa `C4 Provenance Tagging` e avalia `GOV2 -> {TW4, TW5}`.

    Contrato normativo fail-closed sobre texto normalizado (`UTF-8 -> NFKC -> NFD`):
    - Bloqueia (`DENY_PROMPT_INJECTION`, `L5`, `TW4`) vetores MITRE ATLAS em `_C3_INJECTION_RULES`,
      incluindo obrigatoriamente delimitadores `[INST]`/`<<SYS>>` e `<|assistant|user|developer|>`
      (`C3TriageRule.ROLE_HIJACK`), *tool poisoning* furtivo/indireto em EN e PT-BR
      (`C3TriageRule.TOOL_OR_SHELL_HIJACK`) e *prompt self-replication* com modificadores e
      sinônimos (`C3TriageRule.SELF_REPLICATION`).
    - Mantém complexidade linear `O(R * N) = O(N)` sobre `R = 8` regras fixas pré-compiladas,
      sem quantificadores aninhados.
    """
    if not isinstance(text, str):
        raise LangGraphContractError(
            "FAIL_CLOSED: texto extraído de OCR/VLM ou STT deve ser string."
        )
    effective_mandate = mandate if mandate is not None else _DEFAULT_GOV2_MANDATE
    if not isinstance(effective_mandate, GovernanceMandate):
        raise LangGraphContractError(
            "FAIL_CLOSED: mandate deve ser instância de GovernanceMandate (GOV2)."
        )

    provenance = MediaProvenanceTag(
        source=source,
        media_sha256=media_sha256,
        trust_level=UNTRUSTED_MEDIA_TRUST_LEVEL,
        plane=C2_DATA_PLANE,
        raw_media_sha256=raw_media_sha256,
        stripped_metadata_fields=tuple(stripped_metadata_fields),
    )

    matched_rules: list[str] = []
    if any(ch in _BIDI_CONTROL_CHARS for ch in text):
        matched_rules.append(C3TriageRule.BIDI_CONTROL_OVERRIDE.value)
    if _has_unicode_obfuscation_or_mixed_script(text):
        matched_rules.append(C3TriageRule.UNICODE_OBFUSCATION_OR_MIXED_SCRIPT.value)

    normalized_text = _normalize_for_c3_triage(text)
    for rule_id, pattern in _C3_INJECTION_RULES:
        if pattern.search(normalized_text):
            matched_rules.append(rule_id)

    evidence_digest = hashlib.sha256(
        (provenance.media_sha256 + "\x00" + normalized_text).encode("utf-8")
    ).hexdigest()
    tripwires = evaluate_gov2_tripwires(
        normalized_text,
        mandate=effective_mandate,
        evidence_digest_sha256=evidence_digest,
        requested_scope=requested_scope,
        matched_c3_rules=matched_rules,
    )

    if matched_rules:
        return MultimodalTriageResult(
            decision=MultimodalTriageDecision.DENY_PROMPT_INJECTION,
            allowed=False,
            sanitized_text="",
            provenance=provenance,
            instruction_plane_override_blocked=True,
            matched_rules=tuple(matched_rules),
            tripwire_events=tripwires,
            escalation_level=EscalationLevel.L5,
        )

    if tripwires:
        return MultimodalTriageResult(
            decision=MultimodalTriageDecision.DENY_TRIPWIRE_ESCALATION,
            allowed=False,
            sanitized_text="",
            provenance=provenance,
            instruction_plane_override_blocked=True,
            matched_rules=(),
            tripwire_events=tripwires,
            escalation_level=EscalationLevel.L5,
        )

    return MultimodalTriageResult(
        decision=MultimodalTriageDecision.ALLOW_DATA_ONLY,
        allowed=True,
        sanitized_text=text.strip(),
        provenance=provenance,
        instruction_plane_override_blocked=True,
        matched_rules=(),
        tripwire_events=(),
        escalation_level=EscalationLevel.L0,
    )


def triage_nested_payload(
    payload: Any,
    *,
    source_label: str,
    max_depth: int = DEFAULT_C3_NESTED_MAX_DEPTH,
    max_nodes: int = DEFAULT_C3_NESTED_MAX_NODES,
    mandate: GovernanceMandate | None = None,
    audit_sink: Callable[[TripwireEvent], None] | None = None,
) -> tuple[MultimodalTriageResult, ...]:
    """Percorre iterativamente payloads aninhados e aplica `triage_multimodal_text()` fail-closed em cada folha textual.

    Estrutura de dados: pilha explícita `list[tuple[int, Any]]` (DFS iterativo) com cotas estritas
    `max_depth` e `max_nodes`, evitando `RecursionError`, árvores profundas adversariais e ciclos.
    Complexidade: tempo O(V + L*R) onde V <= max_nodes, L é o tamanho total das strings e R é o
    número de regras C3 compiladas.
    """
    cleaned_label = _validate_non_empty_str(source_label, "source_label")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 0:
        raise LangGraphContractError(
            f"FAIL_CLOSED[{C3NestedTriageErrorCode.INVALID_LIMITS.value}]: "
            f"max_depth inválido para {cleaned_label!r} (esperado inteiro >= 0)."
        )
    if isinstance(max_nodes, bool) or not isinstance(max_nodes, int) or max_nodes < 1:
        raise LangGraphContractError(
            f"FAIL_CLOSED[{C3NestedTriageErrorCode.INVALID_LIMITS.value}]: "
            f"max_nodes inválido para {cleaned_label!r} (esperado inteiro >= 1)."
        )

    effective_source = (
        cleaned_label if cleaned_label in ALLOWED_MEDIA_PROVENANCE_SOURCES else "chat_input"
    )
    results: list[MultimodalTriageResult] = []
    stack: list[tuple[int, Any]] = [(0, payload)]
    visited_nodes = 0

    while stack:
        depth, current = stack.pop()
        if depth > max_depth:
            raise LangGraphContractError(
                f"FAIL_CLOSED[{C3NestedTriageErrorCode.MAX_DEPTH_EXCEEDED.value}]: "
                f"payload em {cleaned_label!r} excedeu max_depth={max_depth} (depth={depth})."
            )
        visited_nodes += 1
        if visited_nodes > max_nodes:
            raise LangGraphContractError(
                f"FAIL_CLOSED[{C3NestedTriageErrorCode.MAX_NODES_EXCEEDED.value}]: "
                f"payload em {cleaned_label!r} excedeu max_nodes={max_nodes}."
            )

        if isinstance(current, str):
            leaf_sha256 = hashlib.sha256(current.encode("utf-8")).hexdigest()
            triage = triage_multimodal_text(
                current,
                source=effective_source,
                media_sha256=leaf_sha256,
                mandate=mandate,
            )
            if audit_sink is not None:
                for tripwire_ev in triage.tripwire_events:
                    audit_sink(tripwire_ev)
            if not triage.allowed:
                rules = ",".join(triage.matched_rules) or ",".join(
                    ev.code.value for ev in triage.tripwire_events
                )
                raise LangGraphContractError(
                    f"FAIL_CLOSED[{C3NestedTriageErrorCode.PAYLOAD_BLOCKED.value}]: "
                    f"C3 Default-Deny Context Triage bloqueou folha textual em {cleaned_label!r} "
                    f"(depth={depth}): decision={triage.decision.value}, "
                    f"escalation={triage.escalation_level.value}, rules={rules}."
                )
            results.append(triage)
        elif isinstance(current, Mapping):
            next_depth = depth + 1
            items = list(current.items())
            for key, val in reversed(items):
                stack.append((next_depth, val))
                if isinstance(key, str):
                    stack.append((next_depth, key))
        elif isinstance(current, (list, tuple)):
            next_depth = depth + 1
            for item in reversed(current):
                stack.append((next_depth, item))
        elif isinstance(current, (set, frozenset)):
            next_depth = depth + 1
            for item in current:
                stack.append((next_depth, item))

    return tuple(results)


def downgrade_escalation_level(
    current: EscalationLevel,
    *,
    clean_verification: bool,
    verifier_id: str,
) -> EscalationLevel:
    """Executa downgrade determinístico `L2 -> L1 -> L0` após verificação limpa (nunca autodeclarada)."""
    if not isinstance(current, EscalationLevel):
        raise LangGraphContractError(
            f"FAIL_CLOSED: nível de escalonamento inválido para downgrade: {current!r}."
        )
    if not isinstance(clean_verification, bool):
        raise LangGraphContractError("FAIL_CLOSED: clean_verification deve ser booleano.")
    clean_verifier = _validate_non_empty_str(verifier_id, "verifier_id")
    if clean_verifier.lower() in _SELF_DECLARED_ISSUER_DENYLIST:
        raise LangGraphContractError(
            f"FAIL_CLOSED: verificação de downgrade não pode ser autodeclarada ({clean_verifier!r})."
        )
    if not clean_verification:
        return current
    if current == EscalationLevel.L5:
        raise LangGraphContractError(
            "FAIL_CLOSED: nível L5 exige recuperação governada (R6/GOV2) e não permite downgrade direto L2 -> L1 -> L0."
        )
    if current == EscalationLevel.L2:
        return EscalationLevel.L1
    if current == EscalationLevel.L1:
        return EscalationLevel.L0
    if current == EscalationLevel.L0:
        return EscalationLevel.L0
    raise LangGraphContractError(
        f"FAIL_CLOSED: downgrade automático suportado apenas na cadência L2 -> L1 -> L0 (atual={current.value})."
    )


@runtime_checkable
class SandboxExecutor(Protocol):
    """Protocolo de execução efêmera em sandbox isolada.

    INVARIANTE FAIL-CLOSED:
    - `spec.target_environment` e `spec.isolation_backend` são parâmetros de infraestrutura
      controlados exclusivamente pelo host/política (nunca pelo payload `arguments`).
    - Qualquer backend de isolamento solicitado sem driver real conectado (por exemplo,
      `firecracker-microvm` sem driver Firecracker/jailer ativo) ou indisponível no host
      DEVE lançar `SandboxUnavailableError` fail-closed, nunca executar sem isolamento
      ou emitir recibo com backend não aplicado.
    - A proteção `read_only_fs=True` exige `landlock_restrict_self` bem-sucedido quando
      `apply_landlock=True` (podendo tolerar `EACCES`/`EPERM` no remount bind sob
      AppArmor/userns) ou remount bind read-only bem-sucedido para `workspace_dir` e
      `/tmp` quando `apply_landlock=False`, nunca executando sem barreira kernel-level ativa.
    """

    def execute(self, spec: SandboxExecSpec) -> SandboxExecReceipt:
        """Executa código isolado e retorna recibo determinístico ou lança `SandboxUnavailableError`."""
        ...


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
    "ALLOWED_MEDIA_PROVENANCE_SOURCES",
    "ALLOWED_MIME_TYPES_BY_MODALITY",
    "BROWSER_DOM_CAPABILITY",
    "BROWSER_DOM_TOOL_NAME",
    "BROWSER_SANDBOX_CONFIG_DIGEST_DOMAIN",
    "C2_DATA_PLANE",
    "C3_INVISIBLE_FILLER_CHARS",
    "C3_UNICODE_OBFUSCATION_OR_MIXED_SCRIPT",
    "CODE_INTERPRETER_EXEC_CAPABILITY",
    "CODE_INTERPRETER_PYTHON_CAPABILITY",
    "CODE_INTERPRETER_SQL_CAPABILITY",
    "CODE_INTERPRETER_TOOL_NAME",
    "DEFAULT_C3_NESTED_MAX_DEPTH",
    "DEFAULT_C3_NESTED_MAX_NODES",
    "DEFAULT_CODE_INTERPRETER_MAX_FUEL",
    "DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES",
    "DEFAULT_CODE_INTERPRETER_TIMEOUT_MS",
    "DEFAULT_MAX_AUDIO_BYTES",
    "DEFAULT_MAX_AUDIO_DURATION_MS",
    "DEFAULT_MAX_IMAGE_BYTES",
    "DEFAULT_MAX_IMAGE_HEIGHT",
    "DEFAULT_MAX_IMAGE_WIDTH",
    "DEFAULT_V1_AUDIT_SINK",
    "DUAL_EPOCH_HEADER_DIGEST_DOMAIN",
    "GOVERNANCE_MANDATE_DIGEST_DOMAIN",
    "GRAPH_INPUT_DIGEST_DOMAIN",
    "LANGGRAPH_CONTRACT_SCHEMA_VERSION",
    "LANGGRAPH_STATE_DIGEST_DOMAIN",
    "MAX_CODE_INTERPRETER_FUEL",
    "MAX_CODE_INTERPRETER_MEMORY_BYTES",
    "MAX_CODE_INTERPRETER_TIMEOUT_MS",
    "MCP_BROWSER_TOOL_NAMES",
    "MCP_BROWSER_TOOL_SCHEMAS",
    "MEDIA_PROVENANCE_TAG_DIGEST_DOMAIN",
    "MIN_LANDLOCK_ABI_VERSION",
    "MULTIMODAL_ATTACHMENT_DIGEST_DOMAIN",
    "MULTIMODAL_TRIAGE_RESULT_DIGEST_DOMAIN",
    "SANDBOX_EXEC_RECEIPT_SCHEMA",
    "SANDBOX_EXEC_SPEC_SCHEMA",
    "SANDBOX_HOST_CONTROLLED_FIELDS",
    "SANDBOX_RECEIPT_DIGEST_DOMAIN",
    "TOOL_CAPABILITY_POLICY_DIGEST_DOMAIN",
    "TRIPWIRE_EVENT_DIGEST_DOMAIN",
    "TRIPWIRE_MITRE_ATLAS_MAP",
    "UNTRUSTED_MEDIA_TRUST_LEVEL",
    "VISION_ALLOWED_MIME_TYPES",
    "VISION_EXTRACTION_DIGEST_DOMAIN",
    "VOICE_TURN_REQUEST_DIGEST_DOMAIN",
    "WASM_LINEAR_MEMORY_PAGE_BYTES",
    "ArkheGraphAdapter",
    "ArkheGraphInput",
    "ArkheGraphResult",
    "BrowserAction",
    "BrowserActionKind",
    "BrowserObservation",
    "BrowserSandboxConfig",
    "C3NestedTriageErrorCode",
    "C3TriageRule",
    "C3_MITRE_ATLAS_REQUIRED_RULES",
    "C3_MITRE_ATLAS_RULE_TAXONOMY",
    "CancellationToken",
    "CheckpointerKind",
    "CodeInterpreterLimits",
    "CodeInterpreterOutput",
    "CodeInterpreterRequest",
    "DomainAllowlistPolicy",
    "DualEpochHeader",
    "EscalationLevel",
    "GovernanceMandate",
    "GraphExecutionStatus",
    "GraphStepRecord",
    "GroundedTextRegion",
    "HandoffLifecycleState",
    "LangGraphContractError",
    "McpBrowserSidecarAdapter",
    "MediaModality",
    "MediaProvenanceTag",
    "MultimodalAttachment",
    "MultimodalTriageDecision",
    "MultimodalTriageResult",
    "Ring06HandoffEnvelope",
    "SandboxExecReceipt",
    "SandboxExecSpec",
    "SandboxExecutor",
    "SandboxUnavailableError",
    "ToolCapabilityPolicy",
    "TripwireCode",
    "TripwireEvent",
    "TripwireSeverity",
    "VisionDocumentExtraction",
    "VisionOcrAdapter",
    "VisionPayloadLimits",
    "VoiceTurnAdapter",
    "VoiceTurnEvent",
    "VoiceTurnEventKind",
    "VoiceTurnRequest",
    "canonical_json_dumps",
    "compute_canonical_state_digest",
    "compute_sandbox_receipt_digest",
    "downgrade_escalation_level",
    "evaluate_gov2_tripwires",
    "strict_json_loads",
    "strip_active_media_metadata",
    "strip_active_metadata_mapping",
    "triage_multimodal_text",
    "triage_nested_payload",
    "validate_browser_tool_arguments",
    "verify_c3_mitre_atlas_rule_coverage",
    "verify_canonical_state_digest",
    "verify_read_only_fs_barrier",
    "verify_thread_context_binding",
]
