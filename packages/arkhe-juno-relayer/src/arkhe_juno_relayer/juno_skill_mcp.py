"""Contratos, protocolos e modelos de dados para descoberta MCP na Juno (`juno-1`, `codeId 5145`).

Define a fronteira de interface fail-closed para consulta ao `skill-registry` (`codeId 5145`)
na mainnet Juno (`juno-1`) e verificação de pin contra `AegisPolicyRegistry` (`arkhe-chain`),
reutilizando `keccak256` e `keccak256_hex` de `arkhe_juno_relayer.crypto`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from .crypto import keccak256_hex

JUNO_MAINNET_CHAIN_ID = "juno-1"
JUNO_SKILL_REGISTRY_CODE_ID = 5145
JUNO_SKILL_REGISTRY_NAME = "skill-registry"
DEFAULT_MCP_DISCOVERY_TOOL = "juno_query_skill_registry"
DEFAULT_JUNO_LCD_URL = "https://rest.cosmos.directory/juno"
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT = "AegisPolicyRegistry"
EXPECTED_CONTRACT_NAME = EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT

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
