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
import os
import threading
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import httpx

from .crypto import keccak256, keccak256_hex

JUNO_MAINNET_CHAIN_ID = "juno-1"
JUNO_SKILL_REGISTRY_CODE_ID = 5145
JUNO_SKILL_REGISTRY_NAME = "skill-registry"
DEFAULT_MCP_DISCOVERY_TOOL = "juno_query_skill_registry"
DEFAULT_JUNO_LCD_URL = "https://rest.cosmos.directory/juno"
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT = "AegisPolicyRegistry"
EXPECTED_CONTRACT_NAME = EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT
EVM_RPC_BATCH_CHUNK_SIZE = 25

REASON_CODE_NAMES: tuple[str, ...] = (
    "APPROVED",
    "REJECTED_UNPINNED_SKILL",
    "REJECTED_REVOKED_SKILL",
    "REJECTED_SKILL_HASH_MISMATCH",
)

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
                f"Valor bytes32 deve possuir exatamente 32 bytes: obtido {len(raw_bytes)}."
            )
        return "0x" + raw_bytes.hex()
    if not isinstance(value, str):
        raise JunoSkillMcpError(
            f"Valor bytes32 inválido: esperado str ou bytes, recebido {type(value).__name__}."
        )
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if len(raw) != 64:
        raise JunoSkillMcpError(
            f"Valor bytes32 deve possuir exatamente 64 dígitos hexadecimais: {value!r}"
        )
    try:
        bytes.fromhex(raw)
    except ValueError as exc:
        raise JunoSkillMcpError(f"Valor bytes32 não é hexadecimal válido: {value!r}") from exc
    return "0x" + raw


def canonical_skill_payload_bytes(payload: bytes | str | Mapping[str, Any]) -> bytes:
    """Converte o conteúdo de um skill para bytes UTF-8 canônicos determinísticos."""
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload)
    if isinstance(payload, str):
        return payload.encode("utf-8")
    if isinstance(payload, Mapping):
        return json.dumps(
            dict(payload),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    raise JunoSkillMcpError(f"Tipo de payload de skill não suportado: {type(payload).__name__}")


def compute_skill_id(skill_name: str) -> str:
    """Calcula o `skillId` canônico `keccak256(bytes(skill_name))` compatível com `AegisPolicyRegistry`."""
    if not isinstance(skill_name, str) or not skill_name.strip():
        raise JunoSkillMcpError("skill_name deve ser uma string não vazia.")
    return keccak256_hex(skill_name.encode("utf-8"))


def compute_skill_hash(payload: bytes | str | Mapping[str, Any]) -> str:
    """Calcula o `skillHash` canônico SHA-256 (`0x` + 64 hex) sobre o payload normalizado do skill."""
    raw = canonical_skill_payload_bytes(payload)
    if not raw:
        raise JunoSkillMcpError("Payload do skill não pode ser vazio.")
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
                reason_code="REJECTED_UNPINNED_SKILL",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_UNPINNED_SKILL"],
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
        reason_name = REASON_CODE_HASH_TO_NAME.get(reason_hash, "REJECTED_UNKNOWN_REASON")

        if allowed and reason_name != "APPROVED":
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
            raise AbiLoadError(f"Arquivo de ABI não encontrado: {path}")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise AbiLoadError(f"Falha ao ler JSON de ABI em {path}: {exc}") from exc
        if not isinstance(payload, Mapping):
            raise AbiLoadError(f"Conteúdo de '{path}' não é um objeto JSON.")
    elif isinstance(source, Mapping):
        payload = dict(source)
    else:
        raise AbiLoadError(f"Origem de ABI inválida: {type(source).__name__}")

    schema_version = str(payload.get("schema_version", ""))
    if schema_version != expected_schema_version:
        raise AbiLoadError(
            f"schema_version incompatível: esperado {expected_schema_version!r}, "
            f"recebido {schema_version!r}"
        )

    contract = str(payload.get("contract", ""))
    if contract != expected_contract:
        raise AbiLoadError(
            f"Contrato ABI incompatível: esperado {expected_contract!r}, recebido {contract!r}"
        )

    abi_entries = payload.get("abi")
    if not isinstance(abi_entries, list) or not abi_entries:
        raise AbiLoadError(f"Campo `abi` ausente ou vazio em {expected_contract}.json.")

    declared_raw = payload.get("abi_sha256")
    if not isinstance(declared_raw, str):
        raise AbiLoadError(f"Campo `abi_sha256` inválido em {expected_contract}.json.")
    declared_sha256 = declared_raw.strip().lower()
    if len(declared_sha256) != 64:
        raise AbiLoadError(f"Campo `abi_sha256` inválido em {expected_contract}.json.")

    canonical_abi = json.dumps(abi_entries, separators=(",", ":"), sort_keys=True).encode("utf-8")
    computed_sha256 = hashlib.sha256(canonical_abi).hexdigest()
    if declared_sha256 != computed_sha256:
        raise AbiLoadError(
            f"Integridade de ABI violada em {expected_contract}.json: "
            f"abi_sha256 declarado ({declared_sha256}) != calculado ({computed_sha256})."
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
        raise AbiLoadError(
            "Função obrigatória `verifySkill(bytes32,bytes32) returns (bool,bytes32)` ausente na ABI."
        )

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
        if not endpoint_url or not endpoint_url.startswith(("http://", "https://")):
            raise JunoSkillMcpError(f"Endpoint MCP inválido: {endpoint_url!r}")
        if isinstance(timeout_secs, bool) or timeout_secs <= 0:
            raise JunoSkillMcpError("timeout_secs deve ser positivo.")
        self.endpoint_url = endpoint_url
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
        body = json.dumps(envelope, sort_keys=True).encode("utf-8")
        try:
            resp = self._client.post(
                self.endpoint_url,
                content=body,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_secs,
            )
            resp.raise_for_status()
            raw = resp.text
        except (httpx.HTTPError, OSError) as exc:
            raise JunoSkillMcpError(
                f"Falha ao consultar servidor MCP em {self.endpoint_url}: {exc}"
            ) from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise JunoSkillMcpError(f"Resposta MCP não é JSON válido: {exc}") from exc

        if not isinstance(parsed, Mapping):
            raise JunoSkillMcpError("Resposta MCP inválida: objeto JSON esperado.")
        if "error" in parsed and parsed["error"] is not None:
            raise JunoSkillMcpError(f"Servidor MCP retornou erro: {parsed['error']}")
        result = parsed.get("result")
        if not isinstance(result, Mapping):
            raise JunoSkillMcpError("Resposta MCP ausente ou sem objeto `result`.")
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
        if not rpc_url or not rpc_url.startswith(("http://", "https://")):
            raise JunoSkillMcpError(f"URL RPC EVM inválida: {rpc_url!r}")
        if isinstance(timeout_secs, bool) or timeout_secs <= 0:
            raise JunoSkillMcpError("timeout_secs deve ser positivo.")
        self.rpc_url = rpc_url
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
        body = json.dumps(envelope, sort_keys=True).encode("utf-8")
        try:
            resp = self._client.post(
                self.rpc_url,
                content=body,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_secs,
            )
            resp.raise_for_status()
            raw = resp.text
        except (httpx.HTTPError, OSError) as exc:
            raise JunoSkillMcpError(f"Falha em `eth_call` para {self.rpc_url}: {exc}") from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise JunoSkillMcpError(f"Resposta EVM RPC inválida: {exc}") from exc

        if not isinstance(parsed, Mapping):
            raise JunoSkillMcpError("Resposta EVM RPC inválida: objeto JSON esperado.")
        if "error" in parsed and parsed["error"] is not None:
            raise JunoSkillMcpError(f"Erro retornado por `eth_call`: {parsed['error']}")
        result = parsed.get("result")
        if not isinstance(result, str):
            raise JunoSkillMcpError("Campo `result` inválido na resposta de `eth_call`.")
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
            body = json.dumps(envelopes, sort_keys=True).encode("utf-8")
            try:
                resp = self._client.post(
                    self.rpc_url,
                    content=body,
                    headers={"Content-Type": "application/json"},
                    timeout=self.timeout_secs,
                )
                resp.raise_for_status()
                raw = resp.text
            except (httpx.HTTPError, OSError) as exc:
                raise JunoSkillMcpError(
                    f"Falha em lote `eth_call` para {self.rpc_url}: {exc}"
                ) from exc

            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise JunoSkillMcpError(f"Resposta EVM RPC em lote inválida: {exc}") from exc

            if not isinstance(parsed, list) or len(parsed) != len(chunk):
                raise JunoSkillMcpError(
                    "Resposta EVM RPC em lote inválida: array JSON com tamanho compatível esperado."
                )

            by_id: dict[int, Mapping[str, Any]] = {}
            for item in parsed:
                if not isinstance(item, Mapping):
                    raise JunoSkillMcpError("Item inválido na resposta EVM RPC em lote.")
                item_id = item.get("id")
                if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id in by_id:
                    raise JunoSkillMcpError(
                        "Identificador inválido ou duplicado na resposta EVM RPC em lote."
                    )
                by_id[item_id] = item

            for req_id in req_ids:
                item = by_id.get(req_id)
                if item is None:
                    raise JunoSkillMcpError(
                        f"Resposta ausente para id {req_id} no lote `eth_call`."
                    )
                if "error" in item and item["error"] is not None:
                    raise JunoSkillMcpError(
                        f"Erro retornado por `eth_call` em lote: {item['error']}"
                    )
                res = item.get("result")
                if not isinstance(res, str):
                    raise JunoSkillMcpError(
                        "Campo `result` inválido na resposta em lote de `eth_call`."
                    )
                results.append(res)
        return results


def _validate_evm_address(address: str) -> str:
    if not isinstance(address, str) or not address.startswith("0x") or len(address) != 42:
        raise JunoSkillMcpError(f"Endereço de AegisPolicyRegistry inválido: {address!r}")
    try:
        bytes.fromhex(address[2:])
    except ValueError as exc:
        raise JunoSkillMcpError(f"Endereço de AegisPolicyRegistry inválido: {address!r}") from exc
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
                f"Cadeia Juno não suportada: esperado {JUNO_MAINNET_CHAIN_ID!r}, recebido {chain_id!r}."
            )
        if (
            isinstance(code_id, bool)
            or not isinstance(code_id, int)
            or code_id != JUNO_SKILL_REGISTRY_CODE_ID
        ):
            raise JunoSkillMcpError(
                f"codeId do skill-registry incompatível: esperado {JUNO_SKILL_REGISTRY_CODE_ID}, recebido {code_id!r}."
            )
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers <= 0:
            raise JunoSkillMcpError(f"max_workers deve ser um inteiro positivo: {max_workers!r}")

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
            raise JunoSkillMcpError(f"limit deve ser inteiro positivo: {limit!r}")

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
            raise JunoSkillMcpError("Resposta de descoberta MCP inválida.")

        resp_chain_id = str(response.get("chain_id", ""))
        if resp_chain_id != self.chain_id:
            raise JunoSkillMcpError(
                f"chain_id divergente na resposta MCP: esperado {self.chain_id!r}, recebido {resp_chain_id!r}."
            )

        resp_code_id = response.get("code_id")
        if isinstance(resp_code_id, bool) or resp_code_id != self.code_id:
            raise JunoSkillMcpError(
                f"code_id divergente na resposta MCP: esperado {self.code_id}, recebido {resp_code_id!r}."
            )

        raw_skills = response.get("skills")
        if not isinstance(raw_skills, Sequence) or isinstance(raw_skills, (str, bytes, bytearray)):
            raise JunoSkillMcpError("Campo `skills` ausente ou inválido na resposta MCP.")

        records: list[JunoSkillRecord] = []
        for item in raw_skills:
            if not isinstance(item, Mapping):
                raise JunoSkillMcpError("Registro de skill malformado na resposta MCP.")

            skill_name = str(item.get("name") or item.get("skill_name") or "").strip()
            if not skill_name:
                raise JunoSkillMcpError("Registro de skill sem `name` ou `skill_name`.")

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
                    f"Registro de skill {skill_name!r} sem `payload` ou `content`."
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
                reason_code="REJECTED_UNPINNED_SKILL",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_UNPINNED_SKILL"],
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
                reason_code="REJECTED_SKILL_HASH_MISMATCH",
                reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_SKILL_HASH_MISMATCH"],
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
                    reason_code="REJECTED_SKILL_HASH_MISMATCH",
                    reason_code_hash=REASON_CODE_NAME_TO_HASH["REJECTED_SKILL_HASH_MISMATCH"],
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
                "description": (
                    "Descobre skills no skill-registry da Juno mainnet (juno-1, codeId 5145) "
                    "e verifica o pin no AegisPolicyRegistry."
                ),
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
                "description": (
                    "Verifica em modo fail-closed (skillId, skillHash) contra "
                    "AegisPolicyRegistry.verifySkill."
                ),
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
            raise JunoSkillMcpError("Campo 'params' MCP deve ser um objeto.")

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_mcp_tools()}}

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, Mapping):
                raise JunoSkillMcpError("Campo 'arguments' MCP deve ser um objeto.")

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
                            {"type": "text", "text": json.dumps(serialized, sort_keys=True)}
                        ],
                        "skills": serialized,
                    },
                }

            if tool_name == "verify_skill_pin":
                if "skill_id" not in arguments or "skill_hash" not in arguments:
                    raise JunoSkillMcpError(
                        "Argumentos obrigatórios 'skill_id' e 'skill_hash' ausentes."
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
                        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                        "pin_status": payload,
                    },
                }

            raise JunoSkillMcpError(f"Ferramenta MCP desconhecida: {tool_name!r}")

        raise JunoSkillMcpError(f"Método MCP não suportado: {method!r}")
