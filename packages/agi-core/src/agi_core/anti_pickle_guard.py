"""Guarda fail-closed anti-pickle por extensão e magic bytes (protocolos 0–5).

Impede o carregamento e a validação de artefatos `.pkl`/`.pickle` e de payloads pickle
disfarçados com extensões alternativas (`.pt`, `.bin`, `.safetensors`, `.jsonl`, etc.)
antes que qualquer desserializador, store de checkpoints ou loader de modelo seja invocado.
"""

from __future__ import annotations

import os
import pickletools
import re
import struct
from pathlib import Path
from urllib.parse import urlsplit

FORBIDDEN_PICKLE_EXTENSIONS: frozenset[str] = frozenset({".pkl", ".pickle"})
PICKLE_PROTO_VERSIONS: frozenset[int] = frozenset({2, 3, 4, 5})
DEFAULT_HEAD_BYTES_LIMIT: int = 4096

_DANGEROUS_PICKLE_OPCODES: frozenset[str] = frozenset(
    {
        "PROTO",
        "GLOBAL",
        "STACK_GLOBAL",
        "REDUCE",
        "INST",
        "OBJ",
        "NEWOBJ",
        "NEWOBJ_EX",
        "BUILD",
    }
)
_STACK_CONSUMING_DANGEROUS_OPCODES: frozenset[str] = frozenset(
    {
        "STACK_GLOBAL",
        "REDUCE",
        "OBJ",
        "NEWOBJ",
        "NEWOBJ_EX",
        "BUILD",
    }
)
_STRUCTURAL_PICKLE_OPCODES: frozenset[str] = frozenset(
    {
        "PUT",
        "BINPUT",
        "LONG_BINPUT",
        "SETITEM",
        "SETITEMS",
        "APPENDS",
        "EMPTY_DICT",
        "EMPTY_LIST",
        "EMPTY_TUPLE",
        "DICT",
        "LIST",
    }
)
_MEMO_OPCODES: frozenset[str] = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_CONTAINER_OPCODES: frozenset[str] = frozenset(
    {"EMPTY_DICT", "EMPTY_LIST", "DICT", "LIST", "SETITEM", "SETITEMS", "APPENDS"}
)
_GLOBAL_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


class UnsafePickleArtifactError(ValueError):
    """Erro fail-closed ao detectar artefato pickle proibido por extensão ou magic bytes."""

    def __init__(
        self,
        message: str,
        *,
        artifact_path: str = "",
        reason: str = "unsafe_pickle_artifact",
    ) -> None:
        super().__init__(message)
        self.artifact_path = artifact_path
        self.reason = reason


def _normalize_path_for_extension_check(path: str | os.PathLike[str]) -> str:
    raw = os.fspath(path).strip()
    if "://" in raw:
        parsed = urlsplit(raw)
        return parsed.path
    without_fragment = raw.split("#", 1)[0]
    return without_fragment.split("?", 1)[0]


def _has_forbidden_pickle_extension(path: str | os.PathLike[str]) -> str | None:
    clean_path = _normalize_path_for_extension_check(path)
    if not clean_path:
        return None
    suffixes = [suffix.lower() for suffix in Path(clean_path).suffixes]
    for suffix in suffixes:
        if suffix in FORBIDDEN_PICKLE_EXTENSIONS:
            return suffix
    return None


def _looks_like_safetensors_header(head: bytes) -> bool:
    """Retorna True se `head` corresponder a cabeçalho safetensors (uint64 LE + JSON '{')."""
    if len(head) < 9:
        return False
    header_len = struct.unpack("<Q", head[:8])[0]
    return 2 <= header_len <= 100_000_000 and head[8:9] == b"{"


def _detect_pickle_magic_or_opcodes(head: bytes) -> str | None:
    if not head:
        return None

    if (
        len(head) >= 2
        and head[0] == 0x80
        and head[1] in PICKLE_PROTO_VERSIONS
        and not (head[2:8] == b"\x00\x00\x00\x00\x00\x00" and _looks_like_safetensors_header(head))
    ):
        return f"pickle_protocol_{head[1]}_magic_bytes"

    seen: list[str] = []
    reached_stop = False
    try:
        for opcode, arg, pos in pickletools.genops(head):
            op_name = opcode.name
            if op_name == "PROTO":
                if isinstance(arg, int) and arg in PICKLE_PROTO_VERSIONS:
                    return f"pickle_opcode_PROTO_{arg}"
                return "pickle_opcode_PROTO"
            if op_name in {"GLOBAL", "INST"}:
                if isinstance(arg, str):
                    parts = arg.split(" ", 1)
                    if (
                        len(parts) == 2
                        and _GLOBAL_IDENT_RE.fullmatch(parts[0])
                        and _GLOBAL_IDENT_RE.fullmatch(parts[1])
                    ):
                        return f"pickle_opcode_{op_name}"
                continue
            if op_name in _STACK_CONSUMING_DANGEROUS_OPCODES:
                if pos is not None and pos > 0 and len(seen) >= 1:
                    return f"pickle_opcode_{op_name}"
                return None

            seen.append(op_name)
            if op_name == "STOP":
                reached_stop = True
                break
            if len(seen) >= 64:
                break
    except ValueError:
        pass

    if reached_stop and len(seen) >= 3 and any(name in _STRUCTURAL_PICKLE_OPCODES for name in seen):
        return "pickle_protocol_0_1_stream"
    if (
        len(seen) >= 4
        and any(name in _MEMO_OPCODES for name in seen)
        and any(name in _CONTAINER_OPCODES for name in seen)
    ):
        return "pickle_protocol_0_1_prefix"
    return None


def assert_not_pickle_artifact(
    path: str | os.PathLike[str],
    head_bytes: bytes | bytearray | memoryview = b"",
) -> None:
    """Valida em modo fail-closed que o artefato não é `.pkl`/`.pickle` nem payload pickle 0–5."""
    path_str = os.fspath(path)
    forbidden_ext = _has_forbidden_pickle_extension(path_str)
    if forbidden_ext is not None:
        raise UnsafePickleArtifactError(
            f"FAIL_CLOSED: artefato com extensão pickle proibida ({forbidden_ext!r}) rejeitado: {path_str!r}",
            artifact_path=path_str,
            reason="forbidden_pickle_extension",
        )

    if not isinstance(head_bytes, (bytes, bytearray, memoryview)):
        raise UnsafePickleArtifactError(
            f"FAIL_CLOSED: head_bytes inválido para inspeção anti-pickle em {path_str!r}: "
            f"esperado bytes, recebido {type(head_bytes).__name__}",
            artifact_path=path_str,
            reason="invalid_head_bytes_type",
        )

    raw_head = bytes(head_bytes)
    detected = _detect_pickle_magic_or_opcodes(raw_head)
    if detected is not None:
        raise UnsafePickleArtifactError(
            f"FAIL_CLOSED: payload pickle disfarçado detectado ({detected}) em {path_str!r}",
            artifact_path=path_str,
            reason=detected,
        )


def assert_not_pickle_file(
    path: str | os.PathLike[str],
    *,
    max_head_bytes: int = DEFAULT_HEAD_BYTES_LIMIT,
) -> None:
    """Valida extensão e lê o cabeçalho de um arquivo local para rejeitar payloads pickle."""
    path_str = os.fspath(path)
    assert_not_pickle_artifact(path_str, b"")
    file_path = Path(path_str)
    if not file_path.is_file():
        return
    with file_path.open("rb") as handle:
        head = handle.read(max_head_bytes)
    assert_not_pickle_artifact(path_str, head)


__all__ = [
    "DEFAULT_HEAD_BYTES_LIMIT",
    "FORBIDDEN_PICKLE_EXTENSIONS",
    "PICKLE_PROTO_VERSIONS",
    "UnsafePickleArtifactError",
    "assert_not_pickle_artifact",
    "assert_not_pickle_file",
]
