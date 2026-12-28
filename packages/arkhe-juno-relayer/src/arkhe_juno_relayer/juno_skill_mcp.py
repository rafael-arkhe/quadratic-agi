"""Cliente MCP e de descoberta Juno (`juno-1`, `codeId 5145`) com verificação contra `AegisPolicyRegistry`.

Consolida a fronteira off-chain da Fase 1 da integração Arkhe–Juno:
- Consulta o registro `skill-registry` (`codeId 5145`) na mainnet Juno (`juno-1`) via MCP.
- Calcula `skillId` (`keccak256`) e `skillHash` (`SHA-256`) canônicos reutilizando `crypto.py`.
- Carrega e valida a integridade SHA-256 da ABI exportada `AegisPolicyRegistry.json` de `arkhe-chain`.
- Codifica chamadas `verifySkill(bytes32,bytes32)` e decodifica veredictos fail-closed
  (`APPROVED`, `REJECTED_UNPINNED_SKILL`, `REJECTED_REVOKED_SKILL`, `REJECTED_SKILL_HASH_MISMATCH`).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .juno_skill_codec import (
    EXPECTED_ABI_SCHEMA_VERSION as EXPECTED_ABI_SCHEMA_VERSION,
)
from .juno_skill_codec import (
    EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT as EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT,
)
from .juno_skill_codec import (
    JUNO_MAINNET_CHAIN_ID as JUNO_MAINNET_CHAIN_ID,
)
from .juno_skill_codec import (
    JUNO_SKILL_REGISTRY_CODE_ID as JUNO_SKILL_REGISTRY_CODE_ID,
)
from .juno_skill_codec import (
    REASON_CODE_HASH_TO_NAME as REASON_CODE_HASH_TO_NAME,
)
from .juno_skill_codec import (
    REASON_CODE_NAME_TO_HASH as REASON_CODE_NAME_TO_HASH,
)
from .juno_skill_codec import (
    REASON_CODE_NAMES as REASON_CODE_NAMES,
)
from .juno_skill_codec import (
    AbiLoadError as AbiLoadError,
)
from .juno_skill_codec import (
    JunoSkillMcpError as JunoSkillMcpError,
)
from .juno_skill_codec import (
    JunoSkillRecord as JunoSkillRecord,
)
from .juno_skill_codec import (
    PinnedSkillRegistryAbi as PinnedSkillRegistryAbi,
)
from .juno_skill_codec import (
    SkillPinVerification as SkillPinVerification,
)
from .juno_skill_codec import (
    canonical_jcs_bytes as canonical_jcs_bytes,
)
from .juno_skill_codec import (
    canonical_skill_payload_bytes as canonical_skill_payload_bytes,
)
from .juno_skill_codec import (
    compute_skill_hash as compute_skill_hash,
)
from .juno_skill_codec import (
    compute_skill_id as compute_skill_id,
)
from .juno_skill_codec import (
    load_pinned_skill_registry_abi as load_pinned_skill_registry_abi,
)
from .juno_skill_codec import (
    normalize_bytes32 as normalize_bytes32,
)
from .juno_skill_codec import (
    resolve_default_abi_path as resolve_default_abi_path,
)
from .juno_skill_codec import (
    strict_json_loads as strict_json_loads,
)
from .juno_skill_transports import (
    EVM_RPC_BATCH_CHUNK_SIZE as EVM_RPC_BATCH_CHUNK_SIZE,
)
from .juno_skill_transports import (
    HttpEvmRpcTransport as HttpEvmRpcTransport,
)
from .juno_skill_transports import (
    HttpMcpTransport as HttpMcpTransport,
)
from .messages_ptbr import (
    MCP_REASON_SKILL_HASH_MISMATCH,
    MCP_REASON_UNPINNED_SKILL,
    format_operator_message,
)

JUNO_SKILL_REGISTRY_NAME = "skill-registry"
DEFAULT_MCP_DISCOVERY_TOOL = "juno_query_skill_registry"
DEFAULT_JUNO_LCD_URL = "https://rest.cosmos.directory/juno"
EXPECTED_CONTRACT_NAME = EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT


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


__all__ = [
    "DEFAULT_JUNO_LCD_URL",
    "DEFAULT_MCP_DISCOVERY_TOOL",
    "EVM_RPC_BATCH_CHUNK_SIZE",
    "EXPECTED_ABI_SCHEMA_VERSION",
    "EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT",
    "EXPECTED_CONTRACT_NAME",
    "JUNO_MAINNET_CHAIN_ID",
    "JUNO_SKILL_REGISTRY_CODE_ID",
    "JUNO_SKILL_REGISTRY_NAME",
    "REASON_CODE_HASH_TO_NAME",
    "REASON_CODE_NAME_TO_HASH",
    "REASON_CODE_NAMES",
    "AbiLoadError",
    "BatchEvmRpcTransport",
    "EvmRpcTransport",
    "HttpEvmRpcTransport",
    "HttpMcpTransport",
    "JunoSkillMcpClient",
    "JunoSkillMcpError",
    "JunoSkillRecord",
    "McpTransport",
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
