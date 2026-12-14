"""Carregamento e validação dos artefatos JSON de ABI fixados."""

from __future__ import annotations

import hashlib
import json
from importlib import resources
from typing import Any

from web3 import Web3


def load_abi_manifest() -> dict[str, Any]:
    """Carrega o manifesto de ABIs fixados sincronizados de rafael-arkhe/arkhe-chain."""
    manifest_file = resources.files("agievm_client.abi").joinpath("manifest.json")
    return json.loads(manifest_file.read_text(encoding="utf-8"))


def load_abi(contract_name: str) -> list[dict[str, Any]]:
    """Carrega a ABI JSON fixada de um contrato AGIEVM Stage 0."""
    abi_file = resources.files("agievm_client.abi").joinpath(f"{contract_name}.json")
    if not abi_file.is_file():
        raise FileNotFoundError(f"ABI fixada não encontrada para contrato: {contract_name}")
    return json.loads(abi_file.read_text(encoding="utf-8"))


def canonical_abi_hashes(abi: list[dict[str, Any]]) -> tuple[str, str]:
    """Calcula `(keccak256_hex, sha256_hex)` sobre o JSON canônico minificado da ABI."""
    canonical = json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    keccak_hex = "0x" + Web3.keccak(canonical).hex().removeprefix("0x")
    sha256_hex = hashlib.sha256(canonical).hexdigest()
    return keccak_hex, sha256_hex


def verify_pinned_abis() -> dict[str, tuple[str, str]]:
    """Valida todas as ABIs empacotadas contra os hashes fixados em `manifest.json`."""
    manifest = load_abi_manifest()
    contracts: dict[str, dict[str, str]] = manifest["contracts"]
    verified: dict[str, tuple[str, str]] = {}

    for contract_name, expected in contracts.items():
        abi = load_abi(contract_name)
        keccak_hex, sha256_hex = canonical_abi_hashes(abi)
        if keccak_hex != expected["keccak256"] or sha256_hex != expected["sha256"]:
            raise ValueError(
                f"Divergência de hash na ABI fixada {contract_name}: "
                f"obtido=({keccak_hex}, {sha256_hex}), "
                f"esperado=({expected['keccak256']}, {expected['sha256']})"
            )
        verified[contract_name] = (keccak_hex, sha256_hex)

    return verified
