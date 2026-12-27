"""Cliente MCP e de descoberta Juno (`juno-1`, `codeId 5145`) com verificação contra `AegisPolicyRegistry`.

Consolida a fronteira off-chain da Fase 1 da integração Arkhe–Juno:
- Consulta o registro `skill-registry` (`codeId 5145`) na mainnet Juno (`juno-1`) via MCP.
- Calcula `skillId` (`keccak256`) e `skillHash` (`SHA-256`) canônicos reutilizando `crypto.py`.
- Carrega e valida a integridade SHA-256 da ABI exportada `AegisPolicyRegistry.json` de `arkhe-chain`.
- Codifica chamadas `verifySkill(bytes32,bytes32)` e decodifica veredictos fail-closed
  (`APPROVED`, `REJECTED_UNPINNED_SKILL`, `REJECTED_REVOKED_SKILL`, `REJECTED_SKILL_HASH_MISMATCH`).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import pickletools
import threading
import unicodedata
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx

from .crypto import keccak256, keccak256_hex
from .messages_ptbr import (
    MCP_REASON_APPROVED,
    MCP_REASON_CODE_NAMES,
    MCP_REASON_SKILL_HASH_MISMATCH,
    MCP_REASON_UNKNOWN,
    MCP_REASON_UNPINNED_SKILL,
    format_operator_message,
)
from .transport import (
    MAX_RPC_RESPONSE_BYTES,
    read_bounded_httpx_response,
    validate_rpc_url,
)

JUNO_MAINNET_CHAIN_ID = "juno-1"
JUNO_SKILL_REGISTRY_CODE_ID = 5145
JUNO_SKILL_REGISTRY_NAME = "skill-registry"
DEFAULT_MCP_DISCOVERY_TOOL = "juno_query_skill_registry"
DEFAULT_JUNO_LCD_URL = "https://rest.cosmos.directory/juno"
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT = "AegisPolicyRegistry"
EXPECTED_CONTRACT_NAME = EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT
EVM_RPC_BATCH_CHUNK_SIZE = 25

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


@runtime_checkable
class McpTransport(Protocol):
    """Protocolo de transporte para invocação de ferramentas MCP."""

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        """Invoca uma ferramenta MCP e retorna o payload JSON estruturado."""
        ...


@runtime_checkable
class EvmRpcTransport(Protocol):
    """Protocolo mínimo de transporte JSON-RPC EVM para chamadas `eth_call`."""

    def eth_call(self, to: str, data: str) -> str:
        """Executa leitura `eth_call` e retorna os bytes de saída em hexadecimal (`0x...`)."""
        ...


@runtime_checkable
class BatchEvmRpcTransport(EvmRpcTransport, Protocol):
    """Protocolo opcional de transporte JSON-RPC EVM com suporte a lotes `eth_call`."""

    def eth_call_batch(self, calls: Sequence[tuple[str, str]]) -> list[str]:
        """Executa leituras `eth_call` em lote e retorna as saídas hexadecimais na mesma ordem."""
        ...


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


def strict_json_loads(raw: str | bytes) -> Any:
    """Desserializa JSON em modo fail-closed conforme contrato normativo AACA/F0.1.

    Rejeita com `json.JSONDecodeError` (subclasse de `ValueError`):
    - chaves duplicadas exatas em qualquer objeto JSON (*JSON key smuggling*);
    - chaves distintas que colidem após normalização Unicode NFC (ex.: `caf\\u00e9` vs `cafe\\u0301`);
    - literais numéricos não-finitos (`NaN`, `Infinity`, `-Infinity`).
    """
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8")
    elif isinstance(raw, str):
        text = raw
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
        seen_nfc: dict[str, str] = {}
        for key, value in pairs:
            if key in result:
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
            seen_nfc[nfc_key] = key
            result[key] = value
        return result

    return json.loads(
        text,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_non_finite_constant,
    )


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


class HttpMcpTransport:
    """Transporte MCP HTTP JSON-RPC 2.0 (`tools/call`) com pool de conexões `httpx.Client`."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        timeout_secs: float = 10.0,
        max_connections: int = 16,
        max_keepalive_connections: int = 8,
        client: httpx.Client | None = None,
    ) -> None:
        try:
            validated_url = validate_rpc_url(endpoint_url)
        except ValueError as exc:
            raise JunoSkillMcpError(
                f"{format_operator_message('mcp.transport.invalid_mcp_endpoint', endpoint_url=endpoint_url)} ({exc})"
            ) from exc
        if isinstance(timeout_secs, bool) or timeout_secs <= 0:
            raise JunoSkillMcpError(format_operator_message("mcp.transport.invalid_timeout"))
        self.endpoint_url = validated_url
        self.timeout_secs = timeout_secs
        self._req_id = 0
        self._req_id_lock = threading.Lock()
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                headers={"Content-Type": "application/json"},
                limits=httpx.Limits(
                    max_connections=max_connections,
                    max_keepalive_connections=max_keepalive_connections,
                ),
                timeout=timeout_secs,
                follow_redirects=False,
                trust_env=False,
            )
            self._owns_client = True

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo transporte."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> HttpMcpTransport:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        with self._req_id_lock:
            self._req_id += 1
            req_id = self._req_id
        envelope = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": dict(arguments)},
        }
        body = json.dumps(envelope, sort_keys=True, allow_nan=False).encode("utf-8")
        try:
            with self._client.stream(
                "POST",
                self.endpoint_url,
                content=body,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_secs,
                follow_redirects=False,
            ) as resp:
                raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES).decode("utf-8")
        except (httpx.HTTPError, OSError, RuntimeError, UnicodeDecodeError) as exc:
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.transport.mcp_call_failed",
                    endpoint_url=self.endpoint_url,
                    detail=exc,
                )
            ) from exc

        try:
            parsed = strict_json_loads(raw)
        except json.JSONDecodeError as exc:
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.transport.mcp_invalid_json",
                    lineno=exc.lineno,
                    colno=exc.colno,
                )
            ) from exc

        if not isinstance(parsed, Mapping):
            raise JunoSkillMcpError(format_operator_message("mcp.transport.mcp_expected_object"))
        if "error" in parsed and parsed["error"] is not None:
            raise JunoSkillMcpError(
                format_operator_message("mcp.transport.mcp_server_error", error=parsed["error"])
            )
        result = parsed.get("result")
        if not isinstance(result, Mapping):
            raise JunoSkillMcpError(format_operator_message("mcp.transport.mcp_missing_result"))
        return result


class HttpEvmRpcTransport:
    """Transporte JSON-RPC 2.0 HTTP com pool de conexões `httpx.Client` para leituras `eth_call`."""

    def __init__(
        self,
        rpc_url: str,
        *,
        timeout_secs: float = 10.0,
        max_connections: int = 16,
        max_keepalive_connections: int = 8,
        client: httpx.Client | None = None,
    ) -> None:
        try:
            validated_url = validate_rpc_url(rpc_url)
        except ValueError as exc:
            raise JunoSkillMcpError(
                f"{format_operator_message('mcp.transport.invalid_rpc_url', rpc_url=rpc_url)} ({exc})"
            ) from exc
        if isinstance(timeout_secs, bool) or timeout_secs <= 0:
            raise JunoSkillMcpError(format_operator_message("mcp.transport.invalid_timeout"))
        self.rpc_url = validated_url
        self.timeout_secs = timeout_secs
        self._req_id = 0
        self._req_id_lock = threading.Lock()
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                headers={"Content-Type": "application/json"},
                limits=httpx.Limits(
                    max_connections=max_connections,
                    max_keepalive_connections=max_keepalive_connections,
                ),
                timeout=timeout_secs,
                follow_redirects=False,
                trust_env=False,
            )
            self._owns_client = True

    def _next_req_id(self) -> int:
        with self._req_id_lock:
            self._req_id += 1
            return self._req_id

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo transporte."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> HttpEvmRpcTransport:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def eth_call(self, to: str, data: str) -> str:
        envelope = {
            "jsonrpc": "2.0",
            "id": self._next_req_id(),
            "method": "eth_call",
            "params": [{"to": to, "data": data}, "latest"],
        }
        body = json.dumps(envelope, sort_keys=True, allow_nan=False).encode("utf-8")
        try:
            with self._client.stream(
                "POST",
                self.rpc_url,
                content=body,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_secs,
                follow_redirects=False,
            ) as resp:
                raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES).decode("utf-8")
        except (httpx.HTTPError, OSError, RuntimeError, UnicodeDecodeError) as exc:
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.transport.eth_call_failed", rpc_url=self.rpc_url, detail=exc
                )
            ) from exc

        try:
            parsed = strict_json_loads(raw)
        except json.JSONDecodeError as exc:
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.transport.rpc_invalid_json",
                    lineno=exc.lineno,
                    colno=exc.colno,
                )
            ) from exc

        if not isinstance(parsed, Mapping):
            raise JunoSkillMcpError(format_operator_message("mcp.transport.rpc_expected_object"))
        if "error" in parsed and parsed["error"] is not None:
            raise JunoSkillMcpError(
                format_operator_message("mcp.transport.eth_call_error", error=parsed["error"])
            )
        result = parsed.get("result")
        if not isinstance(result, str):
            raise JunoSkillMcpError(
                format_operator_message("mcp.transport.eth_call_invalid_result")
            )
        return result

    def eth_call_batch(self, calls: Sequence[tuple[str, str]]) -> list[str]:
        """Executa chamadas `eth_call` em lotes JSON-RPC 2.0 (blocos de 25 chamadas)."""
        if not calls:
            return []

        results: list[str] = []
        for start in range(0, len(calls), EVM_RPC_BATCH_CHUNK_SIZE):
            chunk = calls[start : start + EVM_RPC_BATCH_CHUNK_SIZE]
            envelopes: list[dict[str, Any]] = []
            req_ids: list[int] = []
            for to, data in chunk:
                req_id = self._next_req_id()
                req_ids.append(req_id)
                envelopes.append(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "eth_call",
                        "params": [{"to": to, "data": data}, "latest"],
                    }
                )
            body = json.dumps(envelopes, sort_keys=True, allow_nan=False).encode("utf-8")
            try:
                with self._client.stream(
                    "POST",
                    self.rpc_url,
                    content=body,
                    headers={"Content-Type": "application/json"},
                    timeout=self.timeout_secs,
                    follow_redirects=False,
                ) as resp:
                    raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES).decode("utf-8")
            except (httpx.HTTPError, OSError, RuntimeError, UnicodeDecodeError) as exc:
                raise JunoSkillMcpError(
                    format_operator_message(
                        "mcp.transport.eth_call_batch_failed",
                        rpc_url=self.rpc_url,
                        detail=exc,
                    )
                ) from exc

            try:
                parsed = strict_json_loads(raw)
            except json.JSONDecodeError as exc:
                raise JunoSkillMcpError(
                    format_operator_message(
                        "mcp.transport.rpc_batch_invalid_json",
                        lineno=exc.lineno,
                        colno=exc.colno,
                    )
                ) from exc

            if not isinstance(parsed, list) or len(parsed) != len(chunk):
                raise JunoSkillMcpError(
                    format_operator_message("mcp.transport.rpc_batch_expected_array")
                )

            by_id: dict[int, Mapping[str, Any]] = {}
            for item in parsed:
                if not isinstance(item, Mapping):
                    raise JunoSkillMcpError(
                        format_operator_message("mcp.transport.rpc_batch_invalid_item")
                    )
                item_id = item.get("id")
                if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id in by_id:
                    raise JunoSkillMcpError(
                        format_operator_message("mcp.transport.rpc_batch_invalid_id")
                    )
                by_id[item_id] = item

            for req_id in req_ids:
                item = by_id.get(req_id)
                if item is None:
                    raise JunoSkillMcpError(
                        format_operator_message("mcp.transport.rpc_batch_missing_id", req_id=req_id)
                    )
                if "error" in item and item["error"] is not None:
                    raise JunoSkillMcpError(
                        format_operator_message(
                            "mcp.transport.eth_call_batch_error", error=item["error"]
                        )
                    )
                res = item.get("result")
                if not isinstance(res, str):
                    raise JunoSkillMcpError(
                        format_operator_message("mcp.transport.eth_call_batch_invalid_result")
                    )
                results.append(res)
        return results


def _validate_evm_address(address: str) -> str:
    if not isinstance(address, str) or not address.startswith("0x") or len(address) != 42:
        raise JunoSkillMcpError(
            format_operator_message("mcp.registry.invalid_address", address=address)
        )
    try:
        bytes.fromhex(address[2:])
    except ValueError as exc:
        raise JunoSkillMcpError(
            format_operator_message("mcp.registry.invalid_address", address=address)
        ) from exc
    return address


class JunoSkillMcpClient:
    """Cliente MCP de descoberta na Juno (`juno-1`, `codeId 5145`) e verificação via `AegisPolicyRegistry`."""

    def __init__(
        self,
        *,
        mcp_transport: McpTransport,
        evm_transport: EvmRpcTransport,
        registry_address: str,
        abi: PinnedSkillRegistryAbi | str | Path | Mapping[str, Any],
        chain_id: str = JUNO_MAINNET_CHAIN_ID,
        code_id: int = JUNO_SKILL_REGISTRY_CODE_ID,
        discovery_tool: str = DEFAULT_MCP_DISCOVERY_TOOL,
        max_workers: int = 8,
    ) -> None:
        if chain_id != JUNO_MAINNET_CHAIN_ID:
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.client.unsupported_chain",
                    expected=JUNO_MAINNET_CHAIN_ID,
                    actual=chain_id,
                )
            )
        if (
            isinstance(code_id, bool)
            or not isinstance(code_id, int)
            or code_id != JUNO_SKILL_REGISTRY_CODE_ID
        ):
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.client.incompatible_code_id",
                    expected=JUNO_SKILL_REGISTRY_CODE_ID,
                    actual=code_id,
                )
            )
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers <= 0:
            raise JunoSkillMcpError(
                format_operator_message("mcp.client.invalid_max_workers", value=max_workers)
            )

        self.mcp_transport = mcp_transport
        self.evm_transport = evm_transport
        self.registry_address = _validate_evm_address(registry_address)
        self.abi = (
            abi if isinstance(abi, PinnedSkillRegistryAbi) else load_pinned_skill_registry_abi(abi)
        )
        self.chain_id = chain_id
        self.code_id = code_id
        self.discovery_tool = discovery_tool
        self.max_workers = max_workers

    def close(self) -> None:
        """Fecha transportes configurados que exponham o método `close()`."""
        for transport in (self.mcp_transport, self.evm_transport):
            close_fn = getattr(transport, "close", None)
            if callable(close_fn):
                close_fn()

    def __enter__(self) -> JunoSkillMcpClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def discover_skills(
        self,
        *,
        contract_address: str = "",
        limit: int = 50,
    ) -> list[JunoSkillRecord]:
        """Consulta o `skill-registry` (`codeId 5145`) em `juno-1` via MCP e calcula hashes canônicos."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise JunoSkillMcpError(
                format_operator_message("mcp.client.invalid_limit", value=limit)
            )

        arguments: dict[str, Any] = {
            "chain_id": self.chain_id,
            "code_id": self.code_id,
            "registry": JUNO_SKILL_REGISTRY_NAME,
            "limit": limit,
        }
        if contract_address:
            arguments["contract_address"] = contract_address

        response = self.mcp_transport.call_tool(self.discovery_tool, arguments)
        if not isinstance(response, Mapping):
            raise JunoSkillMcpError(
                format_operator_message("mcp.client.invalid_discovery_response")
            )

        resp_chain_id = str(response.get("chain_id", ""))
        if resp_chain_id != self.chain_id:
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.client.chain_id_mismatch",
                    expected=self.chain_id,
                    actual=resp_chain_id,
                )
            )

        resp_code_id = response.get("code_id")
        if isinstance(resp_code_id, bool) or resp_code_id != self.code_id:
            raise JunoSkillMcpError(
                format_operator_message(
                    "mcp.client.code_id_mismatch",
                    expected=self.code_id,
                    actual=resp_code_id,
                )
            )

        raw_skills = response.get("skills")
        if not isinstance(raw_skills, Sequence) or isinstance(raw_skills, (str, bytes, bytearray)):
            raise JunoSkillMcpError(format_operator_message("mcp.client.missing_skills"))

        records: list[JunoSkillRecord] = []
        for item in raw_skills:
            if not isinstance(item, Mapping):
                raise JunoSkillMcpError(
                    format_operator_message("mcp.client.malformed_skill_record")
                )

            skill_name = str(item.get("name") or item.get("skill_name") or "").strip()
            if not skill_name:
                raise JunoSkillMcpError(format_operator_message("mcp.client.missing_skill_name"))

            raw_skill_id = item.get("skill_id")
            skill_id = (
                normalize_bytes32(str(raw_skill_id))
                if raw_skill_id is not None and str(raw_skill_id).strip()
                else compute_skill_id(skill_name)
            )

            payload = item.get("payload")
            if payload is None:
                payload = item.get("content")
            if payload is None:
                raise JunoSkillMcpError(
                    format_operator_message(
                        "mcp.client.missing_skill_payload", skill_name=skill_name
                    )
                )

            computed_hash = compute_skill_hash(payload)

            declared_raw = item.get("skill_hash")
            declared_hash = (
                normalize_bytes32(str(declared_raw))
                if declared_raw is not None and str(declared_raw).strip()
                else None
            )

            records.append(
                JunoSkillRecord(
                    skill_name=skill_name,
                    skill_id=skill_id,
                    skill_hash=computed_hash,
                    version=str(item.get("version", "1")),
                    content_uri=str(item.get("content_uri", "")),
                    contract_address=str(item.get("contract_address", contract_address)),
                    publisher=str(item.get("publisher", "")),
                    chain_id=resp_chain_id,
                    code_id=int(resp_code_id),
                    declared_skill_hash=declared_hash,
                )
            )

        return records

    def verify_skill_pin(
        self, skill_id: str | bytes, skill_hash: str | bytes
    ) -> SkillPinVerification:
        """Verifica em modo fail-closed o status de pin em `AegisPolicyRegistry.verifySkill`."""
        norm_id = normalize_bytes32(skill_id)
        norm_hash = normalize_bytes32(skill_hash)
        calldata = self.abi.encode_verify_skill(norm_id, norm_hash)

        try:
            raw_return = self.evm_transport.eth_call(self.registry_address, calldata)
        except Exception:
            return SkillPinVerification(
                skill_id=norm_id,
                skill_hash=norm_hash,
                allowed=False,
                reason_code=MCP_REASON_UNPINNED_SKILL,
                reason_code_hash=REASON_CODE_NAME_TO_HASH[MCP_REASON_UNPINNED_SKILL],
                abi_sha256=self.abi.abi_sha256,
            )

        return self.abi.decode_verify_skill_result(
            raw_return, skill_id=norm_id, skill_hash=norm_hash
        )

    def verify_discovered_skill(self, record: JunoSkillRecord) -> SkillPinVerification:
        """Valida consistência local de hash e verifica o pin on-chain para um `JunoSkillRecord`."""
        if record.has_upstream_hash_mismatch:
            return SkillPinVerification(
                skill_id=record.skill_id,
                skill_hash=record.skill_hash,
                allowed=False,
                reason_code=MCP_REASON_SKILL_HASH_MISMATCH,
                reason_code_hash=REASON_CODE_NAME_TO_HASH[MCP_REASON_SKILL_HASH_MISMATCH],
                abi_sha256=self.abi.abi_sha256,
            )
        return self.verify_skill_pin(record.skill_id, record.skill_hash)

    def discover_and_verify_skills(
        self,
        *,
        contract_address: str = "",
        limit: int = 50,
    ) -> list[tuple[JunoSkillRecord, SkillPinVerification]]:
        """Executa descoberta completa na Juno `juno-1` (`codeId 5145`) e verificação on-chain dos pins."""
        records = self.discover_skills(contract_address=contract_address, limit=limit)
        if not records:
            return []
        verifications: dict[int, SkillPinVerification] = {}
        pending: list[tuple[int, JunoSkillRecord]] = []
        for idx, record in enumerate(records):
            if record.has_upstream_hash_mismatch:
                verifications[idx] = SkillPinVerification(
                    skill_id=record.skill_id,
                    skill_hash=record.skill_hash,
                    allowed=False,
                    reason_code=MCP_REASON_SKILL_HASH_MISMATCH,
                    reason_code_hash=REASON_CODE_NAME_TO_HASH[MCP_REASON_SKILL_HASH_MISMATCH],
                    abi_sha256=self.abi.abi_sha256,
                )
            else:
                pending.append((idx, record))

        batch_resolved = False
        if pending and isinstance(self.evm_transport, BatchEvmRpcTransport):
            batch_calls = [
                (
                    self.registry_address,
                    self.abi.encode_verify_skill(record.skill_id, record.skill_hash),
                )
                for _, record in pending
            ]
            try:
                raw_returns = self.evm_transport.eth_call_batch(batch_calls)
            except Exception:
                raw_returns = None

            if raw_returns is not None and len(raw_returns) == len(pending):
                for (idx, record), raw_return in zip(pending, raw_returns, strict=True):
                    verifications[idx] = self.abi.decode_verify_skill_result(
                        raw_return,
                        skill_id=record.skill_id,
                        skill_hash=record.skill_hash,
                    )
                batch_resolved = True

        if pending and not batch_resolved:
            if len(pending) == 1:
                idx, record = pending[0]
                verifications[idx] = self.verify_skill_pin(record.skill_id, record.skill_hash)
            else:
                worker_count = min(self.max_workers, len(pending))
                with ThreadPoolExecutor(max_workers=worker_count) as executor:
                    pending_records = [record for _, record in pending]
                    pending_results = list(
                        executor.map(
                            lambda rec: self.verify_skill_pin(rec.skill_id, rec.skill_hash),
                            pending_records,
                        )
                    )
                for (idx, _), verification in zip(pending, pending_results, strict=True):
                    verifications[idx] = verification

        return [(record, verifications[idx]) for idx, record in enumerate(records)]

    def list_mcp_tools(self) -> list[dict[str, Any]]:
        """Retorna os descritores de ferramentas MCP expostas pelo cliente de descoberta."""
        return [
            {
                "name": "discover_juno_skills",
                "description": format_operator_message("mcp.tool.discover_description"),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "contract_address": {"type": "string"},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 200},
                    },
                },
            },
            {
                "name": "verify_skill_pin",
                "description": format_operator_message("mcp.tool.verify_description"),
                "inputSchema": {
                    "type": "object",
                    "required": ["skill_id", "skill_hash"],
                    "properties": {
                        "skill_id": {"type": "string"},
                        "skill_hash": {"type": "string"},
                    },
                },
            },
        ]

    def handle_mcp_request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Processa uma requisição MCP JSON-RPC 2.0 (`tools/list` ou `tools/call`)."""
        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}
        if not isinstance(params, Mapping):
            raise JunoSkillMcpError(format_operator_message("mcp.request.params_not_object"))

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_mcp_tools()}}

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, Mapping):
                raise JunoSkillMcpError(format_operator_message("mcp.request.arguments_not_object"))

            if tool_name == "discover_juno_skills":
                results = self.discover_and_verify_skills(
                    contract_address=str(arguments.get("contract_address") or ""),
                    limit=int(arguments.get("limit", 50)),
                )
                serialized = [
                    {
                        "chain_id": record.chain_id,
                        "code_id": record.code_id,
                        "contract_address": record.contract_address,
                        "skill_name": record.skill_name,
                        "version": record.version,
                        "content_uri": record.content_uri,
                        "publisher": record.publisher,
                        "skill_id": record.skill_id,
                        "skill_hash": record.skill_hash,
                        "pin_status": {
                            "allowed": verification.allowed,
                            "reason_code": verification.reason_code,
                            "reason_code_hash": verification.reason_code_hash,
                            "abi_sha256": verification.abi_sha256,
                        },
                    }
                    for record, verification in results
                ]
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(serialized, sort_keys=True, allow_nan=False),
                            }
                        ],
                        "skills": serialized,
                    },
                }

            if tool_name == "verify_skill_pin":
                if "skill_id" not in arguments or "skill_hash" not in arguments:
                    raise JunoSkillMcpError(
                        format_operator_message("mcp.request.missing_verify_args")
                    )
                verification = self.verify_skill_pin(
                    arguments["skill_id"],
                    arguments["skill_hash"],
                )
                payload = {
                    "allowed": verification.allowed,
                    "reason_code": verification.reason_code,
                    "reason_code_hash": verification.reason_code_hash,
                    "skill_id": verification.skill_id,
                    "skill_hash": verification.skill_hash,
                    "abi_sha256": verification.abi_sha256,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, sort_keys=True, allow_nan=False),
                            }
                        ],
                        "pin_status": payload,
                    },
                }

            raise JunoSkillMcpError(
                format_operator_message("mcp.request.unknown_tool", tool_name=tool_name)
            )

        raise JunoSkillMcpError(
            format_operator_message("mcp.request.unsupported_method", method=method)
        )
