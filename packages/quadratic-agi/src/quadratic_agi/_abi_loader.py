"""Carregador compartilhado e determinístico de ABIs exportadas de `arkhe-chain`.

Centraliza a validação fail-closed de `schema_version`, `contract`, integridade
`abi_sha256` e assinatura `verifySkill(bytes32,bytes32) -> (bool,bytes32)` para os
clientes `juno_skill_mcp` e `mcp_discovery`, sem duplicar contratos Solidity.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT = "AegisPolicyRegistry"


class AbiLoadError(ValueError):
    """Erro fail-closed ao carregar ou validar integridade de uma ABI exportada."""


@dataclass(frozen=True)
class ValidatedAbiArtifact:
    """Artefato ABI validado de forma determinística quanto ao contrato e `abi_sha256`."""

    contract: str
    schema_version: str
    solc_version: str
    evm_version: str
    abi_sha256: str
    abi: tuple[Mapping[str, Any], ...]
    verify_skill_entry: Mapping[str, Any]


def load_aegis_policy_registry_abi(
    source: str | Path | Mapping[str, Any],
    *,
    expected_contract: str = EXPECTED_AEGIS_POLICY_REGISTRY_CONTRACT,
    expected_schema_version: str = EXPECTED_ABI_SCHEMA_VERSION,
) -> ValidatedAbiArtifact:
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
            f"Integridade de ABI violada (falha de integridade em {expected_contract}.json): "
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

    return ValidatedAbiArtifact(
        contract=contract,
        schema_version=schema_version,
        solc_version=str(payload.get("solc_version", "")),
        evm_version=str(payload.get("evm_version", "")),
        abi_sha256=computed_sha256,
        abi=tuple(abi_entries),
        verify_skill_entry=verify_fn,
    )
