"""Carregamento e validação dos artefatos JSON de ABI fixados (`agievm-abi-v1`)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from importlib import resources
from typing import Any

from web3 import Web3

EXPECTED_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_ABI_SCHEMA_VERSION = EXPECTED_SCHEMA_VERSION
CANONICAL_CONTRACTS: tuple[str, ...] = (
    "ActionGate",
    "AegisPolicyRegistry",
    "AgiN1GateFacade",
    "AutomataDcapQuoteAdapter",
    "Bls12381VerifierAdapter",
    "Bn254Groth16Adapter",
    "IChatModel",
    "IOpenACVerifier",
    "ISeamS6",
    "ISeamS7",
    "LeanIMTPlus",
    "MetacognitiveGate",
    "ModelRegistry",
    "PqStarkVerifierAdapter",
    "ProofSchemeRouter",
    "SafetyPlane",
    "SeamS6AxiomaticCore",
    "SeamS7AuthorityVerifier",
    "Uni7BridgeReceiver",
    "WavsSgxTeeVerifier",
)


def load_abi_manifest() -> dict[str, Any]:
    """Carrega o manifesto `agievm-abi-v1` sincronizado de `rafael-arkhe/arkhe-chain`."""
    manifest_file = resources.files("agievm_client.abi").joinpath("manifest.json")
    return json.loads(manifest_file.read_text(encoding="utf-8"))


def _read_abi_artifact_bytes(file_name: str) -> bytes:
    abi_file = resources.files("agievm_client.abi").joinpath(file_name)
    if not abi_file.is_file():
        raise FileNotFoundError(f"ABI fixada não encontrada: {file_name}")
    return abi_file.read_bytes()


def load_abi_artifact(contract_name: str) -> dict[str, Any]:
    """Carrega o envelope JSON `agievm-abi-v1` de um contrato AGIEVM."""
    raw = _read_abi_artifact_bytes(f"{contract_name}.json")
    parsed = json.loads(raw.decode("utf-8"))
    if isinstance(parsed, list):
        return {"contract": contract_name, "abi": parsed}
    if isinstance(parsed, dict):
        return parsed
    raise ValueError(f"Formato inválido de artefato ABI para contrato: {contract_name}")


def load_abi(contract_name: str) -> list[dict[str, Any]]:
    """Carrega a lista ABI JSON fixada de um contrato AGIEVM (`agievm-abi-v1`)."""
    artifact = load_abi_artifact(contract_name)
    abi = artifact.get("abi")
    if isinstance(abi, list):
        return abi
    raise ValueError(f"Formato inválido de artefato ABI para contrato: {contract_name}")


def canonical_abi_hashes(abi: list[dict[str, Any]]) -> tuple[str, str]:
    """Calcula `(keccak256_hex, abi_sha256_hex)` sobre o JSON canônico minificado da ABI."""
    canonical = json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    keccak_hex = "0x" + Web3.keccak(canonical).hex().removeprefix("0x")
    sha256_hex = hashlib.sha256(canonical).hexdigest()
    return keccak_hex, sha256_hex


def compute_artifact_hashes(raw_bytes: bytes) -> tuple[str, str]:
    """Calcula `(abi_sha256, file_sha256)` conforme o esquema `agievm-abi-v1`."""
    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    parsed = json.loads(raw_bytes.decode("utf-8"))
    abi = (
        parsed["abi"]
        if isinstance(parsed, dict) and isinstance(parsed.get("abi"), list)
        else parsed
    )
    if not isinstance(abi, list):
        raise ValueError("Artefato ABI não contém uma lista 'abi' válida")
    _, abi_sha256 = canonical_abi_hashes(abi)
    return abi_sha256, file_sha256


def verify_pinned_abis() -> dict[str, tuple[str, str]]:
    """Valida todas as ABIs empacotadas contra `abi_sha256` e `file_sha256` em `manifest.json`."""
    manifest = load_abi_manifest()
    schema_version = manifest.get("schema_version")
    if schema_version != EXPECTED_SCHEMA_VERSION:
        raise ValueError(
            f"schema_version incompatível em manifest.json: "
            f"obtido={schema_version!r}, esperado={EXPECTED_SCHEMA_VERSION!r}"
        )

    contracts: dict[str, dict[str, str]] = manifest["contracts"]
    verified: dict[str, tuple[str, str]] = {}

    for contract_name, expected in contracts.items():
        file_name = expected.get("file", f"{contract_name}.json")
        expected_abi_sha256 = expected.get("abi_sha256")
        expected_file_sha256 = expected.get("file_sha256")
        if not expected_abi_sha256 or not expected_file_sha256:
            raise ValueError(
                f"Entrada incompleta no manifesto para {contract_name}: "
                "campos 'abi_sha256' e 'file_sha256' são obrigatórios"
            )

        raw_bytes = _read_abi_artifact_bytes(file_name)
        parsed = json.loads(raw_bytes.decode("utf-8"))
        abi_sha256, file_sha256 = compute_artifact_hashes(raw_bytes)

        if isinstance(parsed, dict) and parsed.get("abi_sha256") is not None:
            if parsed["abi_sha256"] != abi_sha256:
                raise ValueError(
                    f"Divergência interna de abi_sha256 em {file_name}: "
                    f"calculado={abi_sha256}, declarado={parsed['abi_sha256']}"
                )

        if abi_sha256 != expected_abi_sha256 or file_sha256 != expected_file_sha256:
            raise ValueError(
                f"Divergência de hash na ABI fixada {contract_name}: "
                f"obtido=(abi_sha256={abi_sha256}, file_sha256={file_sha256}), "
                f"esperado=(abi_sha256={expected_abi_sha256}, file_sha256={expected_file_sha256})"
            )

        verified[contract_name] = (abi_sha256, file_sha256)

    abi_dir = resources.files("agievm_client.abi")
    expected_files = {"manifest.json"} | {
        entry.get("file", f"{name}.json") for name, entry in contracts.items()
    }
    actual_files = {
        entry.name
        for entry in abi_dir.iterdir()
        if entry.is_file() and entry.name.endswith(".json")
    }
    extra_files = sorted(actual_files - expected_files)
    if extra_files:
        raise ValueError(f"Artefatos ABI obsoletos ou não listados no manifesto: {extra_files}")

    return verified


def compare_abi_manifests(
    local_manifest: Mapping[str, Any],
    upstream_manifest: Mapping[str, Any],
) -> list[str]:
    """Compara um manifesto local com o manifesto canônico de `arkhe-chain` e retorna divergências."""
    errors: list[str] = []
    if local_manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(f"schema_version local inválido: {local_manifest.get('schema_version')!r}")
    if upstream_manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(
            f"schema_version upstream inválido: {upstream_manifest.get('schema_version')!r}"
        )

    local_contracts = local_manifest.get("contracts", {})
    upstream_contracts = upstream_manifest.get("contracts", {})

    missing = sorted(set(upstream_contracts) - set(local_contracts))
    extra = sorted(set(local_contracts) - set(upstream_contracts))
    if missing:
        errors.append(f"contratos ausentes no manifesto local: {missing}")
    if extra:
        errors.append(f"contratos extras no manifesto local: {extra}")

    for name in sorted(set(local_contracts) & set(upstream_contracts)):
        local_entry = local_contracts[name]
        upstream_entry = upstream_contracts[name]
        for field in ("file", "abi_sha256", "file_sha256"):
            if local_entry.get(field) != upstream_entry.get(field):
                errors.append(
                    f"{name}.{field} divergente: "
                    f"local={local_entry.get(field)!r}, upstream={upstream_entry.get(field)!r}"
                )

    return errors
