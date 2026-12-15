"""Carregamento e validação dos artefatos JSON de ABI fixados (`agievm-abi-v1`)."""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from typing import Any

from web3 import Web3

EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"


def load_abi_manifest() -> dict[str, Any]:
    """Carrega o manifesto `agievm-abi-v1` sincronizado de `rafael-arkhe/arkhe-chain`."""
    manifest_file = resources.files("agievm_client.abi").joinpath("manifest.json")
    return json.loads(manifest_file.read_text(encoding="utf-8"))


def load_abi_artifact(contract_name: str) -> dict[str, Any]:
    """Carrega o envelope JSON `agievm-abi-v1` de um contrato AGIEVM."""
    abi_file = resources.files("agievm_client.abi").joinpath(f"{contract_name}.json")
    if not abi_file.is_file():
        raise FileNotFoundError(f"ABI fixada não encontrada para contrato: {contract_name}")
    parsed = json.loads(abi_file.read_text(encoding="utf-8"))
    if isinstance(parsed, list):
        return {"contract": contract_name, "abi": parsed}
    return parsed


def load_abi(contract_name: str) -> list[dict[str, Any]]:
    """Carrega a lista ABI JSON fixada de um contrato AGIEVM."""
    artifact = load_abi_artifact(contract_name)
    abi = artifact.get("abi")
    if not isinstance(abi, list):
        raise ValueError(f"Campo 'abi' inválido no artefato de contrato: {contract_name}")
    return abi


def canonical_abi_hashes(abi: list[dict[str, Any]]) -> tuple[str, str]:
    """Calcula `(keccak256_hex, sha256_hex)` sobre o JSON canônico minificado da ABI."""
    canonical = json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    keccak_hex = "0x" + Web3.keccak(canonical).hex().removeprefix("0x")
    sha256_hex = hashlib.sha256(canonical).hexdigest()
    return keccak_hex, sha256_hex


def verify_pinned_abis() -> dict[str, tuple[str, str]]:
    """Valida todas as ABIs empacotadas contra os hashes `agievm-abi-v1` em `manifest.json`.

    Retorna `{contract_name: (abi_sha256, file_sha256)}` para cada contrato verificado.
    """
    manifest = load_abi_manifest()
    schema_version = manifest.get("schema_version")
    if schema_version != EXPECTED_ABI_SCHEMA_VERSION:
        raise ValueError(
            f"schema_version inválido em manifest.json: esperado {EXPECTED_ABI_SCHEMA_VERSION!r}, "
            f"obtido {schema_version!r}"
        )

    contracts: dict[str, dict[str, str]] = manifest["contracts"]
    verified: dict[str, tuple[str, str]] = {}

    for contract_name, expected in contracts.items():
        abi_file = resources.files("agievm_client.abi").joinpath(expected["file"])
        if not abi_file.is_file():
            raise FileNotFoundError(f"Arquivo de ABI ausente no pacote: {expected['file']}")

        raw_bytes = abi_file.read_bytes()
        file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        artifact = json.loads(raw_bytes.decode("utf-8"))
        abi = artifact["abi"]
        _keccak_hex, abi_sha256 = canonical_abi_hashes(abi)

        if (
            file_sha256 != expected["file_sha256"]
            or abi_sha256 != expected["abi_sha256"]
            or artifact.get("abi_sha256") != expected["abi_sha256"]
        ):
            raise ValueError(
                f"Divergência de hash na ABI fixada {contract_name}: "
                f"obtido=(abi={abi_sha256}, file={file_sha256}), "
                f"esperado=(abi={expected['abi_sha256']}, file={expected['file_sha256']})"
            )
        verified[contract_name] = (abi_sha256, file_sha256)

    return verified
