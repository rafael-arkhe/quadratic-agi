#!/usr/bin/env python3
"""Detector de drift de ABI `agievm-abi-v1` (stdlib puro).

Valida que os artefatos de ABI sincronizados em:
- `packages/agievm-client/src/agievm_client/abi/`
- `tools/agievm_verifier/src/agievm_verifier/abi/`

cumprem todas as invariantes canônicas:
1. Schema `agievm-abi-v1` e exatamente os 7 contratos Stage 3 esperados.
2. Ausência de `SafetyPlaneStub.json` em ambos os diretórios.
3. Integridade criptográfica de `file_sha256` (bytes brutos) e `abi_sha256` (JSON canônico).
4. Paridade exata byte-a-byte entre `agievm-client` e `agievm_verifier`.
5. Opcionalmente (`--canonical-manifest`), paridade exata contra o manifesto canônico de
   `rafael-arkhe/arkhe-chain/contracts/agievm/abi/manifest.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

EXPECTED_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_CONTRACTS = (
    "ActionGate",
    "AegisPolicyRegistry",
    "AgiN1GateFacade",
    "IChatModel",
    "ModelRegistry",
    "SafetyPlane",
    "WavsSgxTeeVerifier",
)
FORBIDDEN_FILES = ("SafetyPlaneStub.json",)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLIENT_ABI_DIR = REPO_ROOT / "packages" / "agievm-client" / "src" / "agievm_client" / "abi"
VERIFIER_ABI_DIR = REPO_ROOT / "tools" / "agievm_verifier" / "src" / "agievm_verifier" / "abi"


def _canonical_abi_sha256(abi: list[dict[str, Any]]) -> str:
    canonical = json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_abi_dir(abi_dir: Path, label: str) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    manifest_path = abi_dir / "manifest.json"
    if not manifest_path.is_file():
        return {}, [f"[{label}] manifest.json ausente em {abi_dir}"]

    for forbidden in FORBIDDEN_FILES:
        if (abi_dir / forbidden).exists():
            errors.append(f"[{label}] arquivo legado proibido encontrado: {abi_dir / forbidden}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(
            f"[{label}] schema_version inválido: esperado {EXPECTED_SCHEMA_VERSION!r}, "
            f"obtido {manifest.get('schema_version')!r}"
        )

    contracts = manifest.get("contracts")
    if not isinstance(contracts, dict):
        errors.append(f"[{label}] campo 'contracts' ausente ou inválido em manifest.json")
        return manifest, errors

    actual_names = tuple(sorted(contracts.keys()))
    if actual_names != EXPECTED_CONTRACTS:
        errors.append(
            f"[{label}] conjunto de contratos divergente: esperado {EXPECTED_CONTRACTS}, "
            f"obtido {actual_names}"
        )

    for contract_name, meta in contracts.items():
        filename = meta.get("file", f"{contract_name}.json")
        artifact_path = abi_dir / filename
        if not artifact_path.is_file():
            errors.append(f"[{label}] artefato ausente: {artifact_path}")
            continue

        actual_file_sha = _file_sha256(artifact_path)
        expected_file_sha = meta.get("file_sha256")
        if actual_file_sha != expected_file_sha:
            errors.append(
                f"[{label}] drift em file_sha256 de {contract_name}: "
                f"manifesto={expected_file_sha}, atual={actual_file_sha}"
            )

        payload = json.loads(artifact_path.read_text(encoding="utf-8"))
        if payload.get("schema_version") != EXPECTED_SCHEMA_VERSION:
            errors.append(
                f"[{label}] schema_version inválido em {filename}: {payload.get('schema_version')!r}"
            )
        abi = payload.get("abi")
        if not isinstance(abi, list):
            errors.append(f"[{label}] campo 'abi' inválido em {filename}")
            continue

        actual_abi_sha = _canonical_abi_sha256(abi)
        expected_abi_sha = meta.get("abi_sha256")
        if actual_abi_sha != expected_abi_sha:
            errors.append(
                f"[{label}] drift em abi_sha256 de {contract_name}: "
                f"manifesto={expected_abi_sha}, atual={actual_abi_sha}"
            )
        if payload.get("abi_sha256") != actual_abi_sha:
            errors.append(
                f"[{label}] abi_sha256 interno divergente em {filename}: "
                f"payload={payload.get('abi_sha256')}, atual={actual_abi_sha}"
            )

    return manifest, errors


def check_parity(
    manifest_a: dict[str, Any],
    label_a: str,
    manifest_b: dict[str, Any],
    label_b: str,
) -> list[str]:
    errors: list[str] = []
    contracts_a = manifest_a.get("contracts", {})
    contracts_b = manifest_b.get("contracts", {})
    for name in EXPECTED_CONTRACTS:
        meta_a = contracts_a.get(name, {})
        meta_b = contracts_b.get(name, {})
        if meta_a.get("abi_sha256") != meta_b.get("abi_sha256"):
            errors.append(
                f"[paridade {label_a} vs {label_b}] abi_sha256 divergente para {name}: "
                f"{meta_a.get('abi_sha256')} != {meta_b.get('abi_sha256')}"
            )
        if meta_a.get("file_sha256") != meta_b.get("file_sha256"):
            errors.append(
                f"[paridade {label_a} vs {label_b}] file_sha256 divergente para {name}: "
                f"{meta_a.get('file_sha256')} != {meta_b.get('file_sha256')}"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica integridade e ausência de drift nos artefatos agievm-abi-v1."
    )
    parser.add_argument(
        "--canonical-manifest",
        type=Path,
        default=None,
        help="Caminho opcional para arkhe-chain/contracts/agievm/abi/manifest.json",
    )
    args = parser.parse_args(argv)

    all_errors: list[str] = []
    client_manifest, client_errors = validate_abi_dir(CLIENT_ABI_DIR, "agievm-client")
    verifier_manifest, verifier_errors = validate_abi_dir(VERIFIER_ABI_DIR, "agievm-verifier")
    all_errors.extend(client_errors)
    all_errors.extend(verifier_errors)

    if not client_errors and not verifier_errors:
        all_errors.extend(
            check_parity(client_manifest, "agievm-client", verifier_manifest, "agievm-verifier")
        )

    if args.canonical_manifest is not None:
        canonical_manifest, canonical_errors = validate_abi_dir(
            args.canonical_manifest.parent, "arkhe-chain"
        )
        all_errors.extend(canonical_errors)
        if not canonical_errors and not client_errors:
            all_errors.extend(
                check_parity(client_manifest, "agievm-client", canonical_manifest, "arkhe-chain")
            )

    if all_errors:
        for err in all_errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(EXPECTED_CONTRACTS)} contratos {EXPECTED_SCHEMA_VERSION} validados sem drift "
        f"(agievm-client == agievm-verifier)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
