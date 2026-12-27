"""Contrato e implementação canônica da guarda fail-closed de artefatos e anti-pickle (`agi-core`).

Define a interface normativa (`ArtifactGuardPort`), códigos determinísticos de
rejeição (`ArtifactRejectionCode`), taxonomia de formatos portáteis suportados
(`ArtifactFormat`), implementação fail-closed (`FailClosedArtifactGuard`) contra
desserialização insegura de `.pkl`/`.pickle` (por extensão, magic bytes dos
protocolos 0–5 e payloads embutidos em ZIP), validação de formatos portáteis
(`.jinja`/`.j2` anti-SSTI, `.prompt`/`.mdc`, `.mtok`/`merges.txt`/`vocab.json`,
`.tflite`/`.keras`/`.mlmodel`) e verificação SHA-256 / smoke tests do manifesto
local de release de `quadratic-agi`.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa
`agi_core.copilot`, `agi_n1_stages`, `langgraph` nem módulos de rede.
"""

from __future__ import annotations

import hashlib
import io
import pickletools
import re
import sys
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable
from urllib.parse import urlsplit

from agi_core.langgraph_contract import (
    LangGraphContractError,
    strict_json_loads,
)
from agi_core.release_manifest import (
    RELEASE_MANIFEST_ALLOWED_KEYS as RELEASE_MANIFEST_ALLOWED_KEYS,
)
from agi_core.release_manifest import (
    RELEASE_MANIFEST_ENTRY_ALLOWED_KEYS as RELEASE_MANIFEST_ENTRY_ALLOWED_KEYS,
)
from agi_core.release_manifest import (
    RELEASE_SMOKE_CHECK_ALLOWED_KEYS as RELEASE_SMOKE_CHECK_ALLOWED_KEYS,
)
from agi_core.release_manifest import (
    build_local_release_manifest as build_local_release_manifest,
)
from agi_core.release_manifest import (
    main as main,
)
from agi_core.release_manifest import (
    run_local_release_smoke_checks as run_local_release_smoke_checks,
)
from agi_core.release_manifest import (
    verify_local_release_manifest as verify_local_release_manifest,
)

ARTIFACT_GUARD_SCHEMA_VERSION: str = "arkhe.artifact-guard.v1"
RELEASE_MANIFEST_SCHEMA_VERSION: str = "arkhe.local-release-manifest.v1"
DEFAULT_MAX_ARTIFACT_BYTES: int = 256 * 1024 * 1024  # 256 MiB
DEFAULT_MAX_TEMPLATE_BYTES: int = 512 * 1024  # 512 KiB
DEFAULT_MAX_JINJA_BLOCKS: int = 512
DEFAULT_MAX_JINJA_AST_DEPTH: int = 24
_ZIP_MEMBER_PROBE_BYTES: int = 4096

# Política fechada anti-SSTI para blocos Jinja (`{{ ... }}`, `{% ... %}`, `{# ... #}`).
DEFAULT_FORBIDDEN_JINJA_DIRECTIVES: frozenset[str] = frozenset(
    {
        "call",
        "do",
        "extends",
        "from",
        "import",
        "include",
        "macro",
        "print",
    }
)
DEFAULT_ALLOWED_JINJA_DIRECTIVES: frozenset[str] = frozenset(
    {
        "block",
        "elif",
        "else",
        "endblock",
        "endfilter",
        "endfor",
        "endif",
        "endraw",
        "endset",
        "endwith",
        "filter",
        "for",
        "if",
        "raw",
        "set",
        "with",
    }
)
DEFAULT_FORBIDDEN_JINJA_IDENTIFIERS: frozenset[str] = frozenset(
    {
        "breakpoint",
        "builtins",
        "compile",
        "config",
        "cycler",
        "delattr",
        "eval",
        "exec",
        "get_flashed_messages",
        "getattr",
        "globals",
        "importlib",
        "input",
        "joiner",
        "lipsum",
        "locals",
        "namespace",
        "open",
        "os",
        "popen",
        "range",
        "request",
        "self",
        "setattr",
        "subprocess",
        "sys",
        "system",
        "url_for",
        "vars",
    }
)
DEFAULT_FORBIDDEN_JINJA_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "ag_frame",
        "application",
        "cr_frame",
        "environ",
        "f_back",
        "f_builtins",
        "f_globals",
        "f_locals",
        "format",
        "format_map",
        "func_globals",
        "gi_frame",
        "tb_frame",
    }
)
DEFAULT_FORBIDDEN_JINJA_FILTERS: frozenset[str] = frozenset(
    {
        "attr",
        "format",
    }
)
DEFAULT_ALLOWED_JINJA_FILTERS: frozenset[str] = frozenset(
    {
        "abs",
        "bool",
        "capitalize",
        "center",
        "d",
        "default",
        "e",
        "escape",
        "first",
        "float",
        "indent",
        "int",
        "last",
        "length",
        "lower",
        "reverse",
        "round",
        "string",
        "striptags",
        "title",
        "to_nice_yaml",
        "tojson",
        "trim",
        "truncate",
        "unique",
        "upper",
        "urlencode",
        "wordcount",
    }
)
DEFAULT_ALLOWED_JINJA_CALLABLES: frozenset[str] = frozenset(
    {
        "abs",
        "bool",
        "float",
        "int",
        "len",
        "max",
        "min",
        "round",
        "str",
        "sum",
    }
)
DEFAULT_ALLOWED_JINJA_METHODS: frozenset[str] = frozenset(
    {
        "capitalize",
        "count",
        "endswith",
        "get",
        "isalnum",
        "isalpha",
        "isdigit",
        "islower",
        "isspace",
        "isupper",
        "items",
        "keys",
        "lower",
        "lstrip",
        "rstrip",
        "startswith",
        "strip",
        "title",
        "upper",
        "values",
    }
)
DEFAULT_ALLOWED_JINJA_TESTS: frozenset[str] = frozenset(
    {
        "boolean",
        "defined",
        "divisibleby",
        "eq",
        "even",
        "false",
        "float",
        "ge",
        "gt",
        "in",
        "integer",
        "iterable",
        "le",
        "lower",
        "lt",
        "mapping",
        "ne",
        "none",
        "number",
        "odd",
        "sameas",
        "sequence",
        "string",
        "true",
        "undefined",
        "upper",
    }
)

# Extensões de desserialização insegura proibidas em modo fail-closed.
FORBIDDEN_PICKLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pkl",
        ".pickle",
        ".dill",
        ".joblib",
    }
)

# Magic bytes canônicos de pickle protocolos 2..5 (opcode PROTO 0x80 + versão).
PICKLE_PROTO_2_TO_5_MAGICS: tuple[bytes, ...] = (
    b"\x80\x02",
    b"\x80\x03",
    b"\x80\x04",
    b"\x80\x05",
)

# Magic FlatBuffer de modelos TensorFlow Lite (.tflite) no offset 4..8.
TFLITE_FLATBUFFER_MAGIC: bytes = b"TFL3"
_ZIP_LOCAL_HEADER_MAGIC: bytes = b"PK\x03\x04"
_GGUF_MAGIC: bytes = b"GGUF"
_SHA256_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")

# Protocolo 0/1: padrão GLOBAL (`c<module>\n<attr>\n`), e bytes iniciais válidos de opcodes pickle.
_PICKLE_PROTO0_GLOBAL_RE: re.Pattern[bytes] = re.compile(
    rb"^c[A-Za-z_][A-Za-z0-9_.]*\r?\n[A-Za-z_][A-Za-z0-9_.]*\r?\n"
)
_PICKLE_PROTO01_LEADING_BYTES: frozenset[int] = frozenset(b"c(}])NIFLSUVKJMGBTXqrp")
_PICKLE_TRUNCATED_PROTO01_PREFIXES: tuple[bytes, ...] = (
    b"(dp",
    b"(lp",
    b"}q\x00",
    b"]q\x00",
    b")q\x00",
)

# Padrões proibidos anti-SSTI para templates `.jinja`/`.j2` e prompts dinâmicos.
_SSTI_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "dunder_attribute_access",
        re.compile(
            r"__(?:class|mro|bases|subclasses|globals|builtins|import|init|dict|code|"
            r"closure|reduce|reduce_ex|getattribute|setattr|delattr|loader|spec)__",
            re.IGNORECASE,
        ),
    ),
    (
        "jinja_dangerous_gadget",
        re.compile(
            r"\{\{[^}]*\b(?:cycler|joiner|namespace|lipsum)\b[^}]*\}\}",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "jinja_request_or_config_gadget",
        re.compile(
            r"\{\{[^}]*(?:request\.(?:application|environ)|config\.items|self\._TemplateReference)[^}]*\}\}",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "jinja_attr_filter_bypass",
        re.compile(r"\|\s*attr\s*\(", re.IGNORECASE),
    ),
    (
        "jinja_import_statement",
        re.compile(r"\{%-?\s*(?:import|from\s+\S+\s+import)\b", re.IGNORECASE),
    ),
    (
        "python_code_exec_call",
        re.compile(
            r"\b(?:os\.popen|os\.system|subprocess\.(?:Popen|run|call|check_output)|eval|exec)\s*\(",
            re.IGNORECASE,
        ),
    ),
)

_PROMPT_DUNDER_RE: re.Pattern[str] = re.compile(
    r"__(?:class|mro|bases|subclasses|globals|builtins|import|reduce|reduce_ex)__",
    re.IGNORECASE,
)


class ArtifactRejectionCode(StrEnum):
    """Códigos determinísticos de rejeição fail-closed da guarda de artefatos."""

    PICKLE_EXTENSION_FORBIDDEN = "FAIL_CLOSED_PICKLE_EXTENSION_FORBIDDEN"
    PICKLE_MAGIC_BYTES_DETECTED = "FAIL_CLOSED_PICKLE_MAGIC_BYTES_DETECTED"
    PICKLE_EMBEDDED_IN_ARCHIVE = "FAIL_CLOSED_PICKLE_EMBEDDED_IN_ARCHIVE"
    UNSUPPORTED_ARTIFACT_FORMAT = "FAIL_CLOSED_UNSUPPORTED_ARTIFACT_FORMAT"
    TEMPLATE_SSTI_DETECTED = "FAIL_CLOSED_TEMPLATE_SSTI_DETECTED"
    INVALID_PROMPT_ARTIFACT = "FAIL_CLOSED_INVALID_PROMPT_ARTIFACT"
    INVALID_TOKENIZER_ARTIFACT = "FAIL_CLOSED_INVALID_TOKENIZER_ARTIFACT"
    INVALID_PORTABLE_MODEL_FORMAT = "FAIL_CLOSED_INVALID_PORTABLE_MODEL_FORMAT"
    CHECKSUM_MISMATCH = "FAIL_CLOSED_CHECKSUM_MISMATCH"
    EMPTY_ARTIFACT = "FAIL_CLOSED_EMPTY_ARTIFACT"
    ARTIFACT_TOO_LARGE = "FAIL_CLOSED_ARTIFACT_TOO_LARGE"


class ArtifactFormat(StrEnum):
    """Formatos portáteis e estruturados validados pela guarda central."""

    JSON = "json"
    JSONL = "jsonl"
    CBOR = "cbor"
    TOML = "toml"
    SAFETENSORS = "safetensors"
    GGUF = "gguf"
    ONNX = "onnx"
    JINJA = "jinja"
    PROMPT = "prompt"
    TOKENIZER_MTOK = "mtok"
    TOKENIZER_MERGES = "merges.txt"
    TOKENIZER_VOCAB = "vocab.json"
    TFLITE = "tflite"
    KERAS = "keras"
    MLMODEL = "mlmodel"


PORTABLE_EXTENSION_TO_FORMAT: Mapping[str, ArtifactFormat] = {
    ".json": ArtifactFormat.JSON,
    ".jsonl": ArtifactFormat.JSONL,
    ".cbor": ArtifactFormat.CBOR,
    ".toml": ArtifactFormat.TOML,
    ".safetensors": ArtifactFormat.SAFETENSORS,
    ".gguf": ArtifactFormat.GGUF,
    ".onnx": ArtifactFormat.ONNX,
    ".jinja": ArtifactFormat.JINJA,
    ".j2": ArtifactFormat.JINJA,
    ".prompt": ArtifactFormat.PROMPT,
    ".mdc": ArtifactFormat.PROMPT,
    ".mtok": ArtifactFormat.TOKENIZER_MTOK,
    ".tflite": ArtifactFormat.TFLITE,
    ".keras": ArtifactFormat.KERAS,
    ".mlmodel": ArtifactFormat.MLMODEL,
}


class ArtifactGuardError(ValueError):
    """Erro determinístico fail-closed disparado quando um artefato viola a política."""

    def __init__(
        self,
        message: str,
        *,
        code: ArtifactRejectionCode,
        source_name: str = "",
        detail: str = "",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.source_name = source_name
        self.detail = detail or message


@dataclass(frozen=True)
class JinjaSstiPolicy:
    """Política fechada e determinística do scanner anti-SSTI para blocos Jinja."""

    max_template_bytes: int = DEFAULT_MAX_TEMPLATE_BYTES
    max_jinja_blocks: int = DEFAULT_MAX_JINJA_BLOCKS
    max_ast_depth: int = DEFAULT_MAX_JINJA_AST_DEPTH
    forbidden_directives: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_DIRECTIVES
    allowed_directives: frozenset[str] = DEFAULT_ALLOWED_JINJA_DIRECTIVES
    forbidden_identifiers: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_IDENTIFIERS
    forbidden_attributes: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_ATTRIBUTES
    forbidden_filters: frozenset[str] = DEFAULT_FORBIDDEN_JINJA_FILTERS
    allowed_filters: frozenset[str] = DEFAULT_ALLOWED_JINJA_FILTERS
    allowed_callables: frozenset[str] = DEFAULT_ALLOWED_JINJA_CALLABLES
    allowed_methods: frozenset[str] = DEFAULT_ALLOWED_JINJA_METHODS
    allowed_tests: frozenset[str] = DEFAULT_ALLOWED_JINJA_TESTS
    allow_dynamic_subscript: bool = False
    allow_arbitrary_calls: bool = False


@dataclass(frozen=True)
class ArtifactValidationResult:
    """Resultado imutável de validação fail-closed de um artefato."""

    source_name: str
    detected_format: ArtifactFormat
    sha256: str
    size_bytes: int
    safe: bool = True
    schema_version: str = ARTIFACT_GUARD_SCHEMA_VERSION


@dataclass(frozen=True)
class ReleaseManifestEntry:
    """Entrada verificável por SHA-256 no manifesto local de release."""

    path: str
    sha256: str
    size_bytes: int
    kind: str


@dataclass(frozen=True)
class ReleaseSmokeCheckResult:
    """Resultado individual de um smoke test de SDK, CLI ou superfície MCP."""

    name: str
    surface: str
    passed: bool
    detail: str = ""


@dataclass(frozen=True)
class ReleaseManifest:
    """Manifesto local determinístico de release com checksums SHA-256 e smoke tests."""

    schema_version: str
    entries: tuple[ReleaseManifestEntry, ...]
    smoke_checks: tuple[ReleaseSmokeCheckResult, ...] = field(default_factory=tuple)
    manifest_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o manifesto de release para dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "entries": [
                {
                    "path": entry.path,
                    "sha256": entry.sha256,
                    "size_bytes": entry.size_bytes,
                    "kind": entry.kind,
                }
                for entry in self.entries
            ],
            "smoke_checks": [
                {
                    "name": check.name,
                    "surface": check.surface,
                    "passed": check.passed,
                    "detail": check.detail,
                }
                for check in self.smoke_checks
            ],
            "manifest_sha256": self.manifest_sha256,
        }


@runtime_checkable
class ArtifactGuardPort(Protocol):
    """Contrato estrutural da guarda fail-closed de artefatos e política anti-pickle."""

    def assert_not_pickle(self, data: bytes, *, source_name: str = "") -> None:
        """Rejeita fail-closed extensões `.pkl`/`.pickle` e magic bytes pickle (protocolos 0–5)."""
        ...

    def validate_artifact_bytes(
        self,
        data: bytes,
        *,
        source_name: str,
        expected_format: ArtifactFormat | None = None,
        expected_sha256: str | None = None,
    ) -> ArtifactValidationResult:
        """Valida bytes de artefato contra anti-pickle, formato portátil e SHA-256 opcional."""
        ...

    def validate_artifact_file(
        self,
        path: Path | str,
        *,
        expected_format: ArtifactFormat | None = None,
        expected_sha256: str | None = None,
    ) -> ArtifactValidationResult:
        """Lê e valida um arquivo em disco sob a política fail-closed anti-pickle."""
        ...


# ---------------------------------------------------------------------------
# Implementação fail-closed anti-pickle e validação de formatos portáteis
# ---------------------------------------------------------------------------


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _extract_clean_path_name(source_name: str) -> str:
    cleaned = source_name.strip()
    if "://" in cleaned:
        cleaned = urlsplit(cleaned).path
    return cleaned.split("?", 1)[0].split("#", 1)[0]


def has_forbidden_pickle_extension(source_name: str) -> bool:
    """Retorna True se o caminho/URI possuir extensão `.pkl`/`.pickle` (inclusive composta)."""
    if not source_name:
        return False
    clean_name = _extract_clean_path_name(source_name)
    suffixes = tuple(s.lower() for s in Path(clean_name).suffixes)
    return any(suffix in FORBIDDEN_PICKLE_EXTENSIONS for suffix in suffixes)


def detect_pickle_magic_bytes(data: bytes) -> str | None:
    """Detecta magic bytes / fluxo de opcodes pickle (protocolos 0–5) sem executar código."""
    if not data:
        return None

    # Protocolos 2, 3, 4 e 5: opcode PROTO (0x80) seguido do número do protocolo.
    if len(data) >= 2 and data[:2] in PICKLE_PROTO_2_TO_5_MAGICS:
        return f"pickle_protocol_{data[1]}_magic"

    # Protocolo 0/1: cabeçalho GLOBAL (`c<module>\n<attr>\n`) ou prefixos truncados de dict/list.
    if _PICKLE_PROTO0_GLOBAL_RE.match(data[:256]):
        return "pickle_protocol_0_global_opcode"

    if any(data.startswith(prefix) for prefix in _PICKLE_TRUNCATED_PROTO01_PREFIXES):
        return "pickle_protocol_0_or_1_prefix"

    # Protocolo 0 e 1 completos: desmontagem segura (sem execução) via `pickletools.genops`.
    if len(data) >= 2 and data[-1] == 0x2E and data[0] in _PICKLE_PROTO01_LEADING_BYTES:
        try:
            ops: list[str] = []
            for op, _arg, _pos in pickletools.genops(data):
                ops.append(op.name)
                if len(ops) > 4096:
                    break
            if len(ops) >= 2 and ops[-1] == "STOP":
                return "pickle_protocol_0_or_1_stream"
        except (ValueError, KeyError, IndexError, EOFError):
            pass

    return None


def _detect_pickle_in_zip_archive(data: bytes) -> str | None:
    """Inspeciona arquivos ZIP (ex.: `.pt`/`.keras` disfarçados) contra `.pkl`/`.pickle` embutidos."""
    if not data.startswith(_ZIP_LOCAL_HEADER_MAGIC):
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            for info in zf.infolist():
                if has_forbidden_pickle_extension(info.filename):
                    return f"embedded_pickle_member:{info.filename}"
                if info.is_dir() or info.file_size == 0:
                    continue
                with zf.open(info, "r") as member_fh:
                    head = member_fh.read(_ZIP_MEMBER_PROBE_BYTES)
                magic_reason = detect_pickle_magic_bytes(head)
                if magic_reason is not None:
                    return f"embedded_pickle_magic:{info.filename}:{magic_reason}"
    except zipfile.BadZipFile:
        return None
    return None


def _infer_artifact_format(source_name: str) -> ArtifactFormat | None:
    clean_name = _extract_clean_path_name(source_name)
    basename = Path(clean_name).name.lower()
    if basename == "merges.txt":
        return ArtifactFormat.TOKENIZER_MERGES
    if basename == "vocab.json":
        return ArtifactFormat.TOKENIZER_VOCAB
    suffix = Path(clean_name).suffix.lower()
    return PORTABLE_EXTENSION_TO_FORMAT.get(suffix)


def _decode_utf8_strict(
    data: bytes,
    *,
    source_name: str,
    code: ArtifactRejectionCode,
    label: str,
) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: {label} {source_name!r} não contém UTF-8 válido: {exc}",
            code=code,
            source_name=source_name,
        ) from exc


def _loads_json_strict(
    raw: bytes | bytearray | str,
    *,
    source_name: str,
    code: ArtifactRejectionCode,
    label: str,
) -> Any:
    """Desserializa JSON sob o contrato F0.1 (UTF-8 estrito, sem NaN/Infinity, sem chaves duplicadas/NFC)."""
    try:
        return strict_json_loads(raw)
    except LangGraphContractError as exc:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: {label} inválido em {source_name!r}: {exc}",
            code=code,
            source_name=source_name,
        ) from exc


def _validate_protobuf_wire_header(data: bytes) -> bool:
    """Valida cabeçalho mínimo de wire-format Protobuf (campo >= 1, wire_type em {0,1,2,5})."""
    if len(data) < 2:
        return False
    first = data[0]
    wire_type = first & 0x07
    field_number = first >> 3
    return field_number >= 1 and wire_type in {0, 1, 2, 5}


def validate_jinja_template(
    content: bytes | str,
    *,
    source_name: str = "template.jinja",
    policy: JinjaSstiPolicy | None = None,
) -> str:
    """Valida template `.jinja`/`.j2` em modo fail-closed contra pickle e SSTI."""
    _ = policy
    raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    assert_not_pickle(raw, source_name=source_name)
    if not raw.strip():
        raise ArtifactGuardError(
            f"FAIL_CLOSED: template Jinja vazio rejeitado: {source_name!r}",
            code=ArtifactRejectionCode.EMPTY_ARTIFACT,
            source_name=source_name,
        )
    text = _decode_utf8_strict(
        raw,
        source_name=source_name,
        code=ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED,
        label="template Jinja",
    )
    for rule_name, pattern in _SSTI_FORBIDDEN_PATTERNS:
        if pattern.search(text):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: padrão SSTI proibido ({rule_name}) detectado em {source_name!r}",
                code=ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED,
                source_name=source_name,
                detail=rule_name,
            )
    return text


def validate_prompt_artifact(
    data: bytes,
    *,
    source_name: str = "system.prompt",
    policy: JinjaSstiPolicy | None = None,
) -> str:
    """Valida artefatos `.prompt` e `.mdc` (UTF-8, frontmatter YAML balanceado, anti-pickle/SSTI)."""
    _ = policy
    assert_not_pickle(data, source_name=source_name)
    text = _decode_utf8_strict(
        data,
        source_name=source_name,
        code=ArtifactRejectionCode.INVALID_PROMPT_ARTIFACT,
        label="artefato de prompt",
    )
    if not text.strip():
        raise ArtifactGuardError(
            f"FAIL_CLOSED: artefato de prompt vazio rejeitado: {source_name!r}",
            code=ArtifactRejectionCode.EMPTY_ARTIFACT,
            source_name=source_name,
        )
    if _PROMPT_DUNDER_RE.search(text):
        raise ArtifactGuardError(
            f"FAIL_CLOSED: expressão dunder perigosa detectada em {source_name!r}",
            code=ArtifactRejectionCode.TEMPLATE_SSTI_DETECTED,
            source_name=source_name,
        )
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        closing_idx = None
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                closing_idx = idx
                break
        if closing_idx is None:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: frontmatter YAML não fechado em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PROMPT_ARTIFACT,
                source_name=source_name,
            )
        body = "\n".join(lines[closing_idx + 1 :]).strip()
        if not body:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: corpo de prompt vazio após frontmatter em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PROMPT_ARTIFACT,
                source_name=source_name,
            )
    return text


def validate_tokenizer_artifact(
    data: bytes,
    *,
    source_name: str,
    fmt: ArtifactFormat,
) -> None:
    """Valida artefatos portáteis de tokenizador (`.mtok`, `merges.txt`, `vocab.json`)."""
    assert_not_pickle(data, source_name=source_name)
    if not data:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: artefato de tokenizador vazio: {source_name!r}",
            code=ArtifactRejectionCode.EMPTY_ARTIFACT,
            source_name=source_name,
        )

    if fmt == ArtifactFormat.TOKENIZER_VOCAB:
        parsed = _loads_json_strict(
            data,
            source_name=source_name,
            code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
            label="vocab.json",
        )
        if not isinstance(parsed, dict) or not parsed:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: vocab.json deve ser objeto JSON não vazio em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
                source_name=source_name,
            )
        for token, token_id in parsed.items():
            if (
                not isinstance(token, str)
                or isinstance(token_id, bool)
                or not isinstance(token_id, int)
            ):
                raise ArtifactGuardError(
                    f"FAIL_CLOSED: entrada inválida em vocab.json ({token!r}: {token_id!r})",
                    code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
                    source_name=source_name,
                )
        return

    if fmt == ArtifactFormat.TOKENIZER_MERGES:
        text = _decode_utf8_strict(
            data,
            source_name=source_name,
            code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
            label="merges.txt",
        )
        merge_count = 0
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if len(parts) != 2:
                raise ArtifactGuardError(
                    f"FAIL_CLOSED: regra BPE inválida na linha {line_no} de {source_name!r}",
                    code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
                    source_name=source_name,
                )
            merge_count += 1
        if merge_count == 0:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: merges.txt sem pares BPE válidos em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
                source_name=source_name,
            )
        return

    if fmt == ArtifactFormat.TOKENIZER_MTOK:
        if len(data) < 4 or all(byte == 0 for byte in data[: min(len(data), 32)]):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: cabeçalho inválido ou nulo em arquivo .mtok {source_name!r}",
                code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
                source_name=source_name,
            )
        return

    raise ArtifactGuardError(
        f"FAIL_CLOSED: formato de tokenizador não suportado: {fmt!r}",
        code=ArtifactRejectionCode.INVALID_TOKENIZER_ARTIFACT,
        source_name=source_name,
    )


def validate_portable_model_bytes(
    data: bytes,
    *,
    source_name: str,
    fmt: ArtifactFormat,
) -> None:
    """Valida cabeçalho e integridade estrutural de formatos portáteis de modelo (anti-pickle)."""
    assert_not_pickle(data, source_name=source_name)
    if not data:
        raise ArtifactGuardError(
            f"FAIL_CLOSED: modelo portátil vazio rejeitado: {source_name!r}",
            code=ArtifactRejectionCode.EMPTY_ARTIFACT,
            source_name=source_name,
        )

    if fmt == ArtifactFormat.TFLITE:
        if len(data) < 8 or data[4:8] != TFLITE_FLATBUFFER_MAGIC:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: magic FlatBuffer TFL3 ausente em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            )
        return

    if fmt == ArtifactFormat.KERAS:
        if not data.startswith(_ZIP_LOCAL_HEADER_MAGIC):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: arquivo .keras deve ser contêiner ZIP válido: {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            )
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                names = set(zf.namelist())
                if "config.json" not in names:
                    raise ArtifactGuardError(
                        f"FAIL_CLOSED: contêiner .keras sem config.json obrigatório: {source_name!r}",
                        code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                        source_name=source_name,
                    )
                config_raw = zf.read("config.json")
                parsed_cfg = _loads_json_strict(
                    config_raw,
                    source_name=source_name,
                    code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                    label="config.json em .keras",
                )
                if not isinstance(parsed_cfg, dict):
                    raise ArtifactGuardError(
                        f"FAIL_CLOSED: config.json em .keras deve ser objeto JSON: {source_name!r}",
                        code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                        source_name=source_name,
                    )
        except ArtifactGuardError:
            raise
        except zipfile.BadZipFile as exc:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: contêiner .keras corrompido em {source_name!r}: {exc}",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            ) from exc
        return

    if fmt in (ArtifactFormat.MLMODEL, ArtifactFormat.ONNX):
        if not _validate_protobuf_wire_header(data):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: cabeçalho protobuf inválido em {source_name!r} ({fmt.value})",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            )
        return

    if fmt == ArtifactFormat.SAFETENSORS:
        if len(data) < 8:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: cabeçalho safetensors truncado em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            )
        header_len = int.from_bytes(data[:8], "little")
        if header_len <= 0 or header_len > len(data) - 8:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: tamanho de cabeçalho safetensors inválido em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            )
        header = _loads_json_strict(
            data[8 : 8 + header_len],
            source_name=source_name,
            code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
            label="cabeçalho JSON safetensors",
        )
        if not isinstance(header, dict):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: cabeçalho safetensors deve ser objeto JSON em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            )
        return

    if fmt == ArtifactFormat.GGUF:
        if len(data) < 4 or data[:4] != _GGUF_MAGIC:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: magic GGUF ausente em {source_name!r}",
                code=ArtifactRejectionCode.INVALID_PORTABLE_MODEL_FORMAT,
                source_name=source_name,
            )
        return

    raise ArtifactGuardError(
        f"FAIL_CLOSED: formato de modelo portátil não suportado: {fmt!r}",
        code=ArtifactRejectionCode.UNSUPPORTED_ARTIFACT_FORMAT,
        source_name=source_name,
    )


class FailClosedArtifactGuard:
    """Implementação canônica fail-closed de `ArtifactGuardPort`."""

    def __init__(self, *, max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES) -> None:
        if isinstance(max_artifact_bytes, bool) or max_artifact_bytes <= 0:
            raise ValueError("max_artifact_bytes deve ser inteiro positivo")
        self._max_artifact_bytes = max_artifact_bytes

    def assert_not_pickle(self, data: bytes, *, source_name: str = "") -> None:
        """Rejeita fail-closed extensões `.pkl`/`.pickle` e magic bytes pickle (protocolos 0–5)."""
        if has_forbidden_pickle_extension(source_name):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: extensão pickle proibida rejeitada: {source_name!r}",
                code=ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN,
                source_name=source_name,
            )
        magic_reason = detect_pickle_magic_bytes(data)
        if magic_reason is not None:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: assinatura/magic bytes de pickle ({magic_reason}) "
                f"detectados em {source_name or '<bytes>'!r}",
                code=ArtifactRejectionCode.PICKLE_MAGIC_BYTES_DETECTED,
                source_name=source_name,
                detail=magic_reason,
            )
        zip_reason = _detect_pickle_in_zip_archive(data)
        if zip_reason is not None:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: payload pickle embutido em arquivo ZIP ({zip_reason}) "
                f"detectado em {source_name or '<bytes>'!r}",
                code=ArtifactRejectionCode.PICKLE_EMBEDDED_IN_ARCHIVE,
                source_name=source_name,
                detail=zip_reason,
            )

    def validate_artifact_bytes(
        self,
        data: bytes,
        *,
        source_name: str,
        expected_format: ArtifactFormat | None = None,
        expected_sha256: str | None = None,
    ) -> ArtifactValidationResult:
        """Valida bytes de artefato contra anti-pickle, formato portátil e SHA-256 opcional."""
        if len(data) > self._max_artifact_bytes:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: artefato {source_name!r} excede teto de {self._max_artifact_bytes} bytes",
                code=ArtifactRejectionCode.ARTIFACT_TOO_LARGE,
                source_name=source_name,
            )

        self.assert_not_pickle(data, source_name=source_name)

        if not data:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: artefato vazio rejeitado: {source_name!r}",
                code=ArtifactRejectionCode.EMPTY_ARTIFACT,
                source_name=source_name,
            )

        actual_sha256 = _sha256_bytes(data)
        if expected_sha256 is not None:
            norm_expected = expected_sha256.strip().lower().removeprefix("0x")
            if not _SHA256_HEX_RE.match(norm_expected) or actual_sha256 != norm_expected:
                raise ArtifactGuardError(
                    f"FAIL_CLOSED: SHA-256 de {source_name!r} diverge do esperado "
                    f"(esperado={norm_expected}, obtido={actual_sha256})",
                    code=ArtifactRejectionCode.CHECKSUM_MISMATCH,
                    source_name=source_name,
                )

        detected = expected_format or _infer_artifact_format(source_name)
        if detected is None:
            raise ArtifactGuardError(
                f"FAIL_CLOSED: formato de artefato não suportado ou não reconhecido: {source_name!r}",
                code=ArtifactRejectionCode.UNSUPPORTED_ARTIFACT_FORMAT,
                source_name=source_name,
            )

        if detected == ArtifactFormat.JINJA:
            validate_jinja_template(data, source_name=source_name)
        elif detected == ArtifactFormat.PROMPT:
            validate_prompt_artifact(data, source_name=source_name)
        elif detected in (
            ArtifactFormat.TOKENIZER_MTOK,
            ArtifactFormat.TOKENIZER_MERGES,
            ArtifactFormat.TOKENIZER_VOCAB,
        ):
            validate_tokenizer_artifact(data, source_name=source_name, fmt=detected)
        elif detected in (
            ArtifactFormat.TFLITE,
            ArtifactFormat.KERAS,
            ArtifactFormat.MLMODEL,
            ArtifactFormat.SAFETENSORS,
            ArtifactFormat.GGUF,
            ArtifactFormat.ONNX,
        ):
            validate_portable_model_bytes(data, source_name=source_name, fmt=detected)
        elif detected == ArtifactFormat.JSON:
            _loads_json_strict(
                data,
                source_name=source_name,
                code=ArtifactRejectionCode.UNSUPPORTED_ARTIFACT_FORMAT,
                label="JSON",
            )
        elif detected == ArtifactFormat.JSONL:
            text = _decode_utf8_strict(
                data,
                source_name=source_name,
                code=ArtifactRejectionCode.UNSUPPORTED_ARTIFACT_FORMAT,
                label="JSONL",
            )
            for line_no, raw_line in enumerate(text.splitlines(), start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                _loads_json_strict(
                    stripped,
                    source_name=source_name,
                    code=ArtifactRejectionCode.UNSUPPORTED_ARTIFACT_FORMAT,
                    label=f"linha {line_no} em JSONL",
                )

        return ArtifactValidationResult(
            source_name=source_name,
            detected_format=detected,
            sha256=actual_sha256,
            size_bytes=len(data),
            safe=True,
        )

    def validate_artifact_file(
        self,
        path: Path | str,
        *,
        expected_format: ArtifactFormat | None = None,
        expected_sha256: str | None = None,
    ) -> ArtifactValidationResult:
        """Lê e valida um arquivo em disco sob a política fail-closed anti-pickle."""
        file_path = Path(path)
        if has_forbidden_pickle_extension(str(file_path)):
            raise ArtifactGuardError(
                f"FAIL_CLOSED: extensão pickle proibida rejeitada: {file_path}",
                code=ArtifactRejectionCode.PICKLE_EXTENSION_FORBIDDEN,
                source_name=str(file_path),
            )
        if not file_path.is_file():
            raise FileNotFoundError(f"Artefato não encontrado: {file_path}")
        raw_bytes = file_path.read_bytes()
        return self.validate_artifact_bytes(
            raw_bytes,
            source_name=str(file_path),
            expected_format=expected_format,
            expected_sha256=expected_sha256,
        )


_DEFAULT_GUARD = FailClosedArtifactGuard()


def assert_not_pickle(data: bytes, *, source_name: str = "") -> None:
    """Atalho canônico fail-closed para rejeitar `.pkl`/`.pickle` por extensão e magic bytes."""
    _DEFAULT_GUARD.assert_not_pickle(data, source_name=source_name)


def validate_artifact_bytes(
    data: bytes,
    *,
    source_name: str,
    expected_format: ArtifactFormat | None = None,
    expected_sha256: str | None = None,
) -> ArtifactValidationResult:
    """Atalho canônico para validação fail-closed de bytes de artefato."""
    return _DEFAULT_GUARD.validate_artifact_bytes(
        data,
        source_name=source_name,
        expected_format=expected_format,
        expected_sha256=expected_sha256,
    )


def validate_artifact_file(
    path: Path | str,
    *,
    expected_format: ArtifactFormat | None = None,
    expected_sha256: str | None = None,
) -> ArtifactValidationResult:
    """Atalho canônico para validação fail-closed de arquivo de artefato em disco."""
    return _DEFAULT_GUARD.validate_artifact_file(
        path,
        expected_format=expected_format,
        expected_sha256=expected_sha256,
    )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ArtifactGuardError as exc:
        print(f"[{exc.code.value}] {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
