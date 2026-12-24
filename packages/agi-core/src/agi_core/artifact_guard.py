"""Contrato e política canônica da guarda fail-closed de artefatos e anti-pickle (`agi-core`).

Define a interface normativa (`ArtifactGuardPort`), códigos determinísticos de
rejeição (`ArtifactRejectionCode`), taxonomia de formatos portáteis suportados
(`ArtifactFormat`) e contratos de manifesto de release com integridade SHA-256.

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e NUNCA importa
`agi_core.copilot`, `agi_n1_stages`, `langgraph` nem módulos de rede.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol, runtime_checkable

ARTIFACT_GUARD_SCHEMA_VERSION: str = "arkhe.artifact-guard.v1"
RELEASE_MANIFEST_SCHEMA_VERSION: str = "arkhe.local-release-manifest.v1"
DEFAULT_MAX_ARTIFACT_BYTES: int = 256 * 1024 * 1024  # 256 MiB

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
