"""Codec RFC 8785 JCS/F0.1, guarda anti-pickle, hashing de skill e carregador de ABI pinada.

Consolida a camada de codec e integridade extraída de `juno_skill_mcp.py`:
- Normalização `bytes32` e serialização canônica RFC 8785 (JCS) com normalização Unicode NFC.
- Desserialização JSON estrita fail-closed conforme contrato normativo AACA/F0.1.
- Cálculo determinístico de `skillId` (`keccak256`) e `skillHash` (`SHA-256`) com guarda anti-pickle.
- Modelos de registro (`JunoSkillRecord`, `SkillPinVerification`) e carregador/validador
  determinístico da ABI pinada `AegisPolicyRegistry.json` (`PinnedSkillRegistryAbi`).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import pickletools
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .crypto import keccak256, keccak256_hex
from .messages_ptbr import (
    MCP_REASON_APPROVED,
    MCP_REASON_CODE_NAMES,
    MCP_REASON_UNKNOWN,
    MCP_REASON_UNPINNED_SKILL,
    format_operator_message,
)

JUNO_MAINNET_CHAIN_ID = "juno-1"
JUNO_SKILL_REGISTRY_CODE_ID = 5145
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT = "AegisPolicyRegistry"

REASON_CODE_NAMES: tuple[str, ...] = MCP_REASON_CODE_NAMES

REASON_CODE_HASH_TO_NAME: dict[str, str] = {
    keccak256_hex(name.encode("utf-8")): name for name in REASON_CODE_NAMES
}

REASON_CODE_NAME_TO_HASH: dict[str, str] = {
    name: digest for digest, name in REASON_CODE_HASH_TO_NAME.items()
}


class JunoSkillMcpError(RuntimeError):
    """Erro fail-closed de descoberta MCP, integridade de ABI ou verificação de pin."""


class AbiLoadError(JunoSkillMcpError):
    """Erro fail-closed ao carregar ou validar a integridade de uma ABI exportada."""


def normalize_bytes32(value: str | bytes) -> str:
    """Normaliza um valor `bytes32` para o formato canônico `0x` + 64 dígitos hex minúsculos."""
    if isinstance(value, (bytes, bytearray)):
        raw_bytes = bytes(value)
        if len(raw_bytes) != 32:
            raise JunoSkillMcpError(
                format_operator_message("mcp.bytes32.invalid_byte_length", length=len(raw_bytes))
            )
        return "0x" + raw_bytes.hex()
    if not isinstance(value, str):
        raise JunoSkillMcpError(
            format_operator_message("mcp.bytes32.invalid_type", type_name=type(value).__name__)
        )
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if len(raw) != 64:
        raise JunoSkillMcpError(
            format_operator_message("mcp.bytes32.invalid_hex_length", value=value)
        )
    try:
        bytes.fromhex(raw)
    except ValueError as exc:
        raise JunoSkillMcpError(
            format_operator_message("mcp.bytes32.invalid_hex", value=value)
        ) from exc
    return "0x" + raw


def _serialize_jcs_value(value: Any) -> str:
    """Serializa recursivamente um valor JSON segundo RFC 8785 (JCS) com normalização Unicode NFC."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(
                "Valores NaN/Infinity não são permitidos na serialização JCS canônica."
            )
        if value == 0.0 and math.copysign(1.0, value) < 0:
            return "0"
        return json.dumps(value, ensure_ascii=False, allow_nan=False)
    if isinstance(value, str):
        normalized = unicodedata.normalize("NFC", value)
        return json.dumps(normalized, ensure_ascii=False, allow_nan=False)
    if isinstance(value, Mapping):
        normalized_items: list[tuple[str, Any]] = []
        seen_nfc_keys: dict[str, str] = {}
        for raw_key, item_value in value.items():
            if not isinstance(raw_key, str):
                raise ValueError(
                    f"Chaves de objeto JCS devem ser strings; obtido {type(raw_key).__name__}."
                )
            nfc_key = unicodedata.normalize("NFC", raw_key)
            if nfc_key in seen_nfc_keys:
                raise ValueError(f"Colisão de chaves após normalização Unicode NFC: {nfc_key!r}.")
            seen_nfc_keys[nfc_key] = raw_key
            normalized_items.append((nfc_key, item_value))
        normalized_items.sort(key=lambda pair: pair[0].encode("utf-16-be"))
        encoded_pairs = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_serialize_jcs_value(v)}"
            for k, v in normalized_items
        ]
        return "{" + ",".join(encoded_pairs) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_serialize_jcs_value(item) for item in value) + "]"
    raise TypeError(f"Tipo não serializável em JCS canônico: {type(value).__name__}")


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serializa `payload` em bytes UTF-8 canônicos RFC 8785 (JCS) com normalização NFC.

    Contrato normativo AACA/F0.1:
    UTF-8 -> normalização Unicode NFC -> detecção fail-closed de colisão de chaves NFC
    -> ordenação de chaves por UTF-16-BE -> RFC 8785 JCS com `allow_nan=False`.
    """
    return _serialize_jcs_value(payload).encode("utf-8")


def _parse_strict_finite_float(raw_num: str) -> float:
    """Converte literal float JSON em O(1) rejeitando overflow IEEE-754 (`1e309`, `-1e309`)."""
    parsed = float(raw_num)
    if not math.isfinite(parsed):
        raise json.JSONDecodeError(
            "Literal numérico JSON não-finito (overflow IEEE-754) proibido (AACA/F0.1): "
            f"{raw_num!r}.",
            raw_num,
            0,
        )
    return parsed


def _validate_and_normalize_json_value(value: Any) -> Any:
    """Valida UTF-8 estrito (sem surrogates) e normaliza strings/chaves em NFC em O(N)."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise json.JSONDecodeError(
                "Sequência UTF-8/surrogate inválida proibida (AACA/F0.1).",
                "",
                0,
            ) from exc
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_validate_and_normalize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {
            _validate_and_normalize_json_value(k): _validate_and_normalize_json_value(v)
            for k, v in value.items()
        }
    return value


def strict_json_loads(raw: str | bytes) -> Any:
    """Desserializa JSON em modo fail-closed conforme contrato normativo AACA/F0.1.

    Rejeita com `json.JSONDecodeError` (subclasse de `ValueError`):
    - chaves duplicadas exatas em qualquer objeto JSON (*JSON key smuggling*);
    - chaves distintas que colidem após normalização Unicode NFC (ex.: `caf\\u00e9` vs `cafe\\u0301`);
    - literais numéricos não-finitos (`NaN`, `Infinity`, `-Infinity`) e overflow IEEE-754
      (`1e309`, `-1e309`);
    - sequências UTF-8 inválidas e *lone surrogates* (`\\ud800`..`\\udfff`, literais ou escapados)
      na entrada `str`/`bytes` e em chaves ou valores string decodificados.

    Normaliza todas as chaves e valores string decodificados para Unicode NFC.
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise json.JSONDecodeError(
                "Sequência UTF-8 inválida proibida (AACA/F0.1).",
                "",
                0,
            ) from exc
    elif isinstance(raw, str):
        text = raw
        try:
            text.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise json.JSONDecodeError(
                "Sequência UTF-8/surrogate inválida proibida (AACA/F0.1).",
                "",
                0,
            ) from exc
    else:
        raise TypeError(f"strict_json_loads espera str ou bytes; obtido {type(raw).__name__}.")

    def _reject_non_finite_constant(token: str) -> Any:
        raise json.JSONDecodeError(
            f"Literal JSON não-finito proibido (AACA/F0.1): {token!r}.",
            text,
            0,
        )

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_raw: set[str] = set()
        seen_nfc: dict[str, str] = {}
        for key, value in pairs:
            try:
                key.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise json.JSONDecodeError(
                    "Chave JSON contém sequência UTF-8/surrogate inválida proibida (AACA/F0.1).",
                    text,
                    0,
                ) from exc
            if key in seen_raw:
                raise json.JSONDecodeError(
                    f"Chave JSON duplicada proibida (AACA/F0.1): {key!r}.",
                    text,
                    0,
                )
            nfc_key = unicodedata.normalize("NFC", key)
            if nfc_key in seen_nfc:
                raise json.JSONDecodeError(
                    f"Colisão de chaves JSON após normalização Unicode NFC (AACA/F0.1): "
                    f"{seen_nfc[nfc_key]!r} vs {key!r}.",
                    text,
                    0,
                )
            seen_raw.add(key)
            seen_nfc[nfc_key] = key
            result[nfc_key] = value
        return result

    parsed = json.loads(
        text,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_strict_finite_float,
    )
    return _validate_and_normalize_json_value(parsed)


def _assert_not_pickle_bytes(
    raw: bytes,
    *,
    source_name: str = "",
    error_cls: type[JunoSkillMcpError] = JunoSkillMcpError,
) -> None:
    """Rejeita fail-closed extensões `.pkl`/`.pickle` e magic bytes pickle (protocolos 0–5)."""
    try:
        from agi_core.artifact_guard import ArtifactGuardError, assert_not_pickle
    except ImportError:
        suffixes = tuple(s.lower() for s in Path(source_name).suffixes) if source_name else ()
        if any(s in {".pkl", ".pickle", ".dill", ".joblib"} for s in suffixes):
            raise error_cls(f"FAIL_CLOSED: extensão pickle proibida rejeitada: {source_name!r}")
        if len(raw) >= 2 and raw[:2] in (b"\x80\x02", b"\x80\x03", b"\x80\x04", b"\x80\x05"):
            raise error_cls(
                f"FAIL_CLOSED: magic bytes de pickle detectados em {source_name or '<payload>'!r}"
            )
        if len(raw) >= 2 and raw[-1] == 0x2E:
            try:
                ops = [op.name for op, _arg, _pos in pickletools.genops(raw)]
            except (ValueError, KeyError, IndexError, EOFError):
                ops = []
            if len(ops) >= 2 and ops[-1] == "STOP":
                raise error_cls(
                    f"FAIL_CLOSED: stream pickle protocolo 0/1 detectado em {source_name or '<payload>'!r}"
                )
        return

    try:
        assert_not_pickle(raw, source_name=source_name)
    except ArtifactGuardError as exc:
        raise error_cls(str(exc)) from exc


def canonical_skill_payload_bytes(payload: bytes | str | Mapping[str, Any]) -> bytes:
    """Converte o conteúdo de um skill para bytes UTF-8 canônicos determinísticos."""
    if isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
        _assert_not_pickle_bytes(raw, source_name="skill_payload")
        return raw
    if isinstance(payload, str):
        raw = unicodedata.normalize("NFC", payload).encode("utf-8")
        _assert_not_pickle_bytes(raw, source_name="skill_payload")
        return raw
    if isinstance(payload, Mapping):
        return canonical_jcs_bytes(payload)
    raise JunoSkillMcpError(
        format_operator_message(
            "mcp.skill.unsupported_payload_type", type_name=type(payload).__name__
        )
    )


def compute_skill_id(skill_name: str) -> str:
    """Calcula o `skillId` canônico `keccak256(bytes(NFC(skill_name)))` compatível com `AegisPolicyRegistry`."""
    if not isinstance(skill_name, str) or not skill_name.strip():
        raise JunoSkillMcpError(format_operator_message("mcp.skill.empty_name"))
    normalized_name = unicodedata.normalize("NFC", skill_name)
    return keccak256_hex(normalized_name.encode("utf-8"))


def compute_skill_hash(payload: bytes | str | Mapping[str, Any]) -> str:
    """Calcula o `skillHash` canônico SHA-256 (`0x` + 64 hex) sobre o payload normalizado do skill."""
    raw = canonical_skill_payload_bytes(payload)
    if not raw:
        raise JunoSkillMcpError(format_operator_message("mcp.skill.empty_payload"))
    return "0x" + hashlib.sha256(raw).hexdigest()


def resolve_default_abi_path(env: Mapping[str, str] | None = None) -> Path | None:
    """Resolve o caminho de `AegisPolicyRegistry.json` via `AEGIS_POLICY_REGISTRY_ABI_PATH`."""
    source = env if env is not None else os.environ
    raw = source.get("AEGIS_POLICY_REGISTRY_ABI_PATH", "").strip()
    if raw:
        return Path(raw)
    return None


@dataclass(frozen=True)
class JunoSkillRecord:
    """Registro de skill descoberto no `skill-registry` (`codeId 5145`) da mainnet Juno (`juno-1`)."""

    skill_name: str
    skill_id: str
    skill_hash: str
    version: str
    content_uri: str = ""
    contract_address: str = ""
    publisher: str = ""
    chain_id: str = JUNO_MAINNET_CHAIN_ID
    code_id: int = JUNO_SKILL_REGISTRY_CODE_ID
    declared_skill_hash: str | None = None

    @property
    def has_upstream_hash_mismatch(self) -> bool:
        """Indica divergência entre o hash declarado pela Juno e o hash calculado localmente."""
        return (
            self.declared_skill_hash is not None
            and self.declared_skill_hash.lower() != self.skill_hash.lower()
        )


@dataclass(frozen=True)
class SkillPinVerification:
    """Resultado da verificação on-chain via `AegisPolicyRegistry.verifySkill(bytes32,bytes32)`."""

    skill_id: str
    skill_hash: str
    allowed: bool
    reason_code: str
    reason_code_hash: str
    abi_sha256: str


@dataclass(frozen=True)
class PinnedSkillRegistryAbi:
    """ABI validada e determinística de `AegisPolicyRegistry.json` exportada por `arkhe-chain`."""

    contract: str
    schema_version: str
    solc_version: str
    evm_version: str
    abi_sha256: str
    abi: tuple[Mapping[str, Any], ...]
    verify_skill_selector: str

    @classmethod
    def from_file(cls, abi_path: str | Path) -> PinnedSkillRegistryAbi:
        """Carrega e valida `AegisPolicyRegistry.json` diretamente de um caminho em disco."""
        return load_pinned_skill_registry_abi(abi_path)

    def has_function(self, name: str) -> bool:
        """Indica se a ABI contém uma função pública com o nome especificado."""
        return any(
            isinstance(entry, Mapping)
            and entry.get("type") == "function"
            and entry.get("name") == name
            for entry in self.abi
        )

    def encode_verify_skill(self, skill_id: str | bytes, skill_hash: str | bytes) -> str:
        """Codifica calldata ABI para `verifySkill(bytes32,bytes32)`."""
        norm_id = normalize_bytes32(skill_id)[2:]
        norm_hash = normalize_bytes32(skill_hash)[2:]
        return f"{self.verify_skill_selector}{norm_id}{norm_hash}"

    def decode_verify_skill_result(
        self, raw_hex: str, *, skill_id: str | bytes, skill_hash: str | bytes
    ) -> SkillPinVerification:
        """Decodifica o retorno ABI `(bool allowed, bytes32 reasonCode)` em modo fail-closed."""
        norm_id = normalize_bytes32(skill_id)
        norm_hash = normalize_bytes32(skill_hash)

        def _reject_unpinned() -> SkillPinVerification:
            return SkillPinVerification(
                skill_id=norm_id,
                skill_hash=norm_hash,
                allowed=False,
                reason_code=MCP_REASON_UNPINNED_SKILL,
                reason_code_hash=REASON_CODE_NAME_TO_HASH[MCP_REASON_UNPINNED_SKILL],
                abi_sha256=self.abi_sha256,
            )

        if not isinstance(raw_hex, str):
            return _reject_unpinned()

        cleaned = raw_hex.strip().lower().removeprefix("0x")
        if len(cleaned) != 128:
            return _reject_unpinned()

        try:
            raw_bytes = bytes.fromhex(cleaned)
        except ValueError:
            return _reject_unpinned()

        bool_word = int.from_bytes(raw_bytes[:32], "big")
        if bool_word not in (0, 1):
            return _reject_unpinned()

        allowed = bool_word == 1
        reason_hash = "0x" + raw_bytes[32:64].hex()
        reason_name = REASON_CODE_HASH_TO_NAME.get(reason_hash, MCP_REASON_UNKNOWN)

        if allowed and reason_name != MCP_REASON_APPROVED:
            # Defesa em profundidade fail-closed: aprovação exige razão canônica APPROVED.
            allowed = False

        return SkillPinVerification(
            skill_id=norm_id,
            skill_hash=norm_hash,
            allowed=allowed,
            reason_code=reason_name,
            reason_code_hash=reason_hash,
            abi_sha256=self.abi_sha256,
        )


def load_pinned_skill_registry_abi(
    source: str | Path | Mapping[str, Any],
    *,
    expected_contract: str = EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT,
    expected_schema_version: str = EXPECTED_ABI_SCHEMA_VERSION,
) -> PinnedSkillRegistryAbi:
    """Carrega e valida o artefato JSON `AegisPolicyRegistry.json` exportado por `arkhe-chain`."""
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.is_file():
            raise AbiLoadError(format_operator_message("mcp.abi.file_not_found", path=path))
        try:
            raw_bytes = path.read_bytes()
            _assert_not_pickle_bytes(raw_bytes, source_name=str(path), error_cls=AbiLoadError)
            payload = strict_json_loads(raw_bytes)
        except AbiLoadError:
            raise
        except json.JSONDecodeError as exc:
            raise AbiLoadError(
                format_operator_message(
                    "mcp.abi.invalid_json",
                    path=path,
                    lineno=exc.lineno,
                    colno=exc.colno,
                )
            ) from exc
        except Exception as exc:
            raise AbiLoadError(
                format_operator_message("mcp.abi.read_failed", path=path, detail=exc)
            ) from exc
        if not isinstance(payload, Mapping):
            raise AbiLoadError(format_operator_message("mcp.abi.not_json_object", path=path))
    elif isinstance(source, Mapping):
        payload = dict(source)
    else:
        raise AbiLoadError(
            format_operator_message("mcp.abi.invalid_source", type_name=type(source).__name__)
        )

    schema_version = str(payload.get("schema_version", ""))
    if schema_version != expected_schema_version:
        raise AbiLoadError(
            format_operator_message(
                "mcp.abi.schema_mismatch",
                expected=expected_schema_version,
                actual=schema_version,
            )
        )

    contract = str(payload.get("contract", ""))
    if contract != expected_contract:
        raise AbiLoadError(
            format_operator_message(
                "mcp.abi.contract_mismatch",
                expected=expected_contract,
                actual=contract,
            )
        )

    abi_entries = payload.get("abi")
    if not isinstance(abi_entries, list) or not abi_entries:
        raise AbiLoadError(
            format_operator_message("mcp.abi.missing_entries", contract=expected_contract)
        )

    declared_raw = payload.get("abi_sha256")
    if not isinstance(declared_raw, str):
        raise AbiLoadError(
            format_operator_message("mcp.abi.invalid_sha256", contract=expected_contract)
        )
    declared_sha256 = declared_raw.strip().lower()
    if len(declared_sha256) != 64:
        raise AbiLoadError(
            format_operator_message("mcp.abi.invalid_sha256", contract=expected_contract)
        )

    canonical_abi = json.dumps(
        abi_entries, separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode("utf-8")
    computed_sha256 = hashlib.sha256(canonical_abi).hexdigest()
    if declared_sha256 != computed_sha256:
        raise AbiLoadError(
            format_operator_message(
                "mcp.abi.integrity_violation",
                contract=expected_contract,
                declared=declared_sha256,
                computed=computed_sha256,
            )
        )

    verify_fn: Mapping[str, Any] | None = None
    for entry in abi_entries:
        if (
            isinstance(entry, Mapping)
            and entry.get("type") == "function"
            and entry.get("name") == "verifySkill"
        ):
            inputs = entry.get("inputs", [])
            outputs = entry.get("outputs", [])
            input_types = [
                str(item.get("type", "")) for item in inputs if isinstance(item, Mapping)
            ]
            output_types = [
                str(item.get("type", "")) for item in outputs if isinstance(item, Mapping)
            ]
            if input_types == ["bytes32", "bytes32"] and output_types == ["bool", "bytes32"]:
                verify_fn = entry
                break

    if verify_fn is None:
        raise AbiLoadError(format_operator_message("mcp.abi.missing_verify_skill"))

    selector = "0x" + keccak256(b"verifySkill(bytes32,bytes32)")[:4].hex()
    return PinnedSkillRegistryAbi(
        contract=contract,
        schema_version=schema_version,
        solc_version=str(payload.get("solc_version", "")),
        evm_version=str(payload.get("evm_version", "")),
        abi_sha256=computed_sha256,
        abi=tuple(abi_entries),
        verify_skill_selector=selector,
    )


__all__ = [
    "EXPECTED_ABI_SCHEMA_VERSION",
    "EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT",
    "JUNO_MAINNET_CHAIN_ID",
    "JUNO_SKILL_REGISTRY_CODE_ID",
    "REASON_CODE_HASH_TO_NAME",
    "REASON_CODE_NAME_TO_HASH",
    "REASON_CODE_NAMES",
    "AbiLoadError",
    "JunoSkillMcpError",
    "JunoSkillRecord",
    "PinnedSkillRegistryAbi",
    "SkillPinVerification",
    "canonical_jcs_bytes",
    "canonical_skill_payload_bytes",
    "compute_skill_hash",
    "compute_skill_id",
    "load_pinned_skill_registry_abi",
    "normalize_bytes32",
    "resolve_default_abi_path",
    "strict_json_loads",
]
