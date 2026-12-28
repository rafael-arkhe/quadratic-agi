"""Codec RFC 8785 JCS/F0.1, guarda anti-pickle, hashing de skill e carregador de ABI pinada.

Define a fronteira de contrato público extraída de `juno_skill_mcp.py` para:
- Normalização `bytes32` e serialização canônica RFC 8785 (JCS) com normalização Unicode NFC.
- Desserialização JSON estrita fail-closed conforme contrato normativo AACA/F0.1.
- Cálculo determinístico de `skillId` (`keccak256`) e `skillHash` (`SHA-256`) com guarda anti-pickle.
- Modelos de registro (`JunoSkillRecord`, `SkillPinVerification`) e carregador/validador
  determinístico da ABI pinada `AegisPolicyRegistry.json` (`PinnedSkillRegistryAbi`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .crypto import keccak256_hex
from .messages_ptbr import MCP_REASON_CODE_NAMES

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
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


def canonical_jcs_bytes(payload: Any) -> bytes:
    """Serializa `payload` em bytes UTF-8 canônicos RFC 8785 (JCS) com normalização NFC."""
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


def strict_json_loads(raw: str | bytes) -> Any:
    """Desserializa JSON em modo fail-closed conforme contrato normativo AACA/F0.1."""
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


def canonical_skill_payload_bytes(payload: bytes | str | Mapping[str, Any]) -> bytes:
    """Converte o conteúdo de um skill para bytes UTF-8 canônicos determinísticos."""
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


def compute_skill_id(skill_name: str) -> str:
    """Calcula o `skillId` canônico `keccak256(bytes(NFC(skill_name)))` compatível com `AegisPolicyRegistry`."""
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


def compute_skill_hash(payload: bytes | str | Mapping[str, Any]) -> str:
    """Calcula o `skillHash` canônico SHA-256 (`0x` + 64 hex) sobre o payload normalizado do skill."""
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


def resolve_default_abi_path(env: Mapping[str, str] | None = None) -> Path | None:
    """Resolve o caminho de `AegisPolicyRegistry.json` via `AEGIS_POLICY_REGISTRY_ABI_PATH`."""
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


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
        raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")

    def encode_verify_skill(self, skill_id: str | bytes, skill_hash: str | bytes) -> str:
        """Codifica calldata ABI para `verifySkill(bytes32,bytes32)`."""
        raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")

    def decode_verify_skill_result(
        self, raw_hex: str, *, skill_id: str | bytes, skill_hash: str | bytes
    ) -> SkillPinVerification:
        """Decodifica o retorno ABI `(bool allowed, bytes32 reasonCode)` em modo fail-closed."""
        raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


def load_pinned_skill_registry_abi(
    source: str | Path | Mapping[str, Any],
    *,
    expected_contract: str = EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT,
    expected_schema_version: str = EXPECTED_ABI_SCHEMA_VERSION,
) -> PinnedSkillRegistryAbi:
    """Carrega e valida o artefato JSON `AegisPolicyRegistry.json` exportado por `arkhe-chain`."""
    raise NotImplementedError("Contrato de interface; implementação movida no Commit 2.")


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
