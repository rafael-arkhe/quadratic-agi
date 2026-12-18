#!/usr/bin/env python3
"""Detector de drift de ABI `agievm-abi-v1` e `agi-n1-abi-v1` (stdlib puro).

Valida que os artefatos de ABI sincronizados em:
- `packages/agievm-client/src/agievm_client/abi/` (`agievm-abi-v1`, 16 contratos)
- `packages/agi-n1-stages/src/agi_n1_stages/abi/` (`agi-n1-abi-v1`, 4 contratos, compartilhando
  `AgiN1GateFacade`, `ModelRegistry` e `SafetyPlane`)
- `packages/agi-core/src/agi_core/abi/` (subconjunto Estágio 0: `AgiN1GateFacade.json` e `manifest.json`)

cumprem todas as invariantes canônicas:
1. Schema `agievm-abi-v1` e exatamente os 16 contratos canônicos esperados em `agievm-client`.
2. Schema `agi-n1-abi-v1` e exatamente os 4 contratos canônicos esperados em `agi-n1-stages`,
   além da paridade byte-a-byte de `AgiN1GateFacade.json` e `manifest.json` em `agi-core`.
3. Ausência de arquivos legados proibidos (`SafetyPlaneStub.json` e `.abi.json` obsoletos)
   e de arquivos JSON obsoletos não listados no manifesto.
4. Integridade criptográfica de `file_sha256` (bytes brutos) e `abi_sha256` (JSON canônico).
5. Paridade de `abi_sha256` nos contratos compartilhados entre `agievm-client` e `agi-core`.
6. Opcionalmente (`--canonical-manifest` / `--upstream-manifest` ou `ARKHE_CHAIN_ABI_MANIFEST`),
   paridade exata contra o manifesto canônico de
   `rafael-arkhe/arkhe-chain/contracts/agievm/abi/manifest.json` (e, quando presente no
   mesmo clone, `contracts/agi-n1/abi/manifest.json`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

EXPECTED_SCHEMA_VERSION = "agievm-abi-v1"
CANONICAL_CONTRACTS = (
    "ActionGate",
    "AegisPolicyRegistry",
    "AgiN1GateFacade",
    "Bls12381VerifierAdapter",
    "Bn254Groth16Adapter",
    "IChatModel",
    "IOpenACVerifier",
    "ISeamS6",
    "LeanIMTPlus",
    "MetacognitiveGate",
    "ModelRegistry",
    "PqStarkVerifierAdapter",
    "ProofSchemeRouter",
    "SafetyPlane",
    "Uni7BridgeReceiver",
    "WavsSgxTeeVerifier",
)
EXPECTED_CONTRACTS = CANONICAL_CONTRACTS
EXPECTED_AGI_CORE_SCHEMA_VERSION = "agi-n1-abi-v1"
EXPECTED_AGI_CORE_CONTRACTS = (
    "AgiN1GateFacade",
    "ModelRegistry",
    "N1EpisodeAnchor",
    "SafetyPlane",
)
AGI_CORE_SHARED_CONTRACTS = (
    "AgiN1GateFacade",
    "ModelRegistry",
    "SafetyPlane",
)
FORBIDDEN_FILES = (
    "SafetyPlaneStub.json",
    "AgiN1ActionGate.abi.json",
    "AgiN1SafetyPlane.abi.json",
    "AgiN1Stage3SafetyPlane.abi.json",
    "ModelVersionRegistry.abi.json",
    "N1EpisodeAnchor.abi.json",
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CLIENT_ABI_DIR = REPO_ROOT / "packages" / "agievm-client" / "src" / "agievm_client" / "abi"
DEFAULT_ABI_DIR = CLIENT_ABI_DIR
AGI_N1_STAGES_ABI_DIR = REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "abi"
AGI_CORE_ABI_DIR = REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "abi"
AGI_CORE_STAGE0_FILES = ("AgiN1GateFacade.json", "manifest.json")


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _compute_hashes(raw_bytes: bytes) -> tuple[str, str]:
    file_sha = hashlib.sha256(raw_bytes).hexdigest()
    parsed = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(parsed, dict) or not isinstance(parsed.get("abi"), list):
        raise ValueError("artefato ABI não segue o envelope canônico")
    canonical = json.dumps(parsed["abi"], separators=(",", ":"), sort_keys=True).encode("utf-8")
    abi_sha = hashlib.sha256(canonical).hexdigest()
    return abi_sha, file_sha


def validate_abi_dir(
    abi_dir: Path,
    label: str,
    *,
    expected_schema_version: str = EXPECTED_SCHEMA_VERSION,
    expected_contracts: tuple[str, ...] = EXPECTED_CONTRACTS,
) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    manifest_path = abi_dir / "manifest.json"
    if not manifest_path.is_file():
        return {}, [f"[{label}] manifesto ABI ausente: {manifest_path}"]

    for forbidden in FORBIDDEN_FILES:
        if (abi_dir / forbidden).exists():
            errors.append(f"[{label}] arquivo legado proibido encontrado: {abi_dir / forbidden}")

    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != expected_schema_version:
        errors.append(
            f"[{label}] schema_version inválido: esperado {expected_schema_version!r}, "
            f"obtido {manifest.get('schema_version')!r}"
        )

    contracts = manifest.get("contracts")
    if not isinstance(contracts, dict):
        errors.append(f"[{label}] campo 'contracts' ausente ou inválido em manifest.json")
        return manifest, errors

    actual_names = tuple(sorted(contracts.keys()))
    if actual_names != expected_contracts:
        errors.append(
            f"[{label}] conjunto de contratos divergente: esperado {expected_contracts}, "
            f"obtido {actual_names}"
        )

    expected_files = {"manifest.json"}
    for contract_name, meta in sorted(contracts.items()):
        filename = str(meta.get("file", f"{contract_name}.json"))
        expected_files.add(filename)
        artifact_path = abi_dir / filename
        if not artifact_path.is_file():
            errors.append(f"[{label}] arquivo ABI ausente: {artifact_path}")
            continue

        raw_bytes = artifact_path.read_bytes()
        try:
            actual_abi_sha, actual_file_sha = _compute_hashes(raw_bytes)
        except (ValueError, json.JSONDecodeError) as exc:
            errors.append(f"[{label}] {filename}: {exc}")
            continue

        expected_file_sha = meta.get("file_sha256")
        if actual_file_sha != expected_file_sha:
            errors.append(
                f"[{label}] drift em file_sha256 de {contract_name}: "
                f"manifesto={expected_file_sha}, atual={actual_file_sha}"
            )

        payload = json.loads(raw_bytes.decode("utf-8"))
        if payload.get("schema_version") != expected_schema_version:
            errors.append(
                f"[{label}] schema_version inválido em {filename}: {payload.get('schema_version')!r}"
            )
        if payload.get("abi_sha256") != actual_abi_sha:
            errors.append(
                f"[{label}] abi_sha256 interno divergente em {filename}: "
                f"arquivo={payload.get('abi_sha256')}, calculado={actual_abi_sha}"
            )
        expected_abi_sha = meta.get("abi_sha256")
        if actual_abi_sha != expected_abi_sha:
            errors.append(
                f"[{label}] drift em abi_sha256 de {contract_name}: "
                f"manifesto={expected_abi_sha}, atual={actual_abi_sha}"
            )

    actual_files = {p.name for p in abi_dir.glob("*.json")}
    stale_files = sorted(actual_files - expected_files)
    if stale_files:
        errors.append(f"[{label}] arquivos ABI obsoletos em {abi_dir}: {stale_files}")

    return manifest, errors


def check_parity(
    manifest_a: dict[str, Any],
    label_a: str,
    manifest_b: dict[str, Any],
    label_b: str,
    *,
    contracts: tuple[str, ...] = EXPECTED_CONTRACTS,
    check_file_sha: bool = True,
) -> list[str]:
    errors: list[str] = []
    contracts_a = manifest_a.get("contracts", {})
    contracts_b = manifest_b.get("contracts", {})
    for name in contracts:
        meta_a = contracts_a.get(name, {})
        meta_b = contracts_b.get(name, {})
        if meta_a.get("abi_sha256") != meta_b.get("abi_sha256"):
            errors.append(
                f"[paridade {label_a} vs {label_b}] abi_sha256 divergente para {name}: "
                f"{meta_a.get('abi_sha256')} != {meta_b.get('abi_sha256')}"
            )
        if check_file_sha and meta_a.get("file_sha256") != meta_b.get("file_sha256"):
            errors.append(
                f"[paridade {label_a} vs {label_b}] file_sha256 divergente para {name}: "
                f"{meta_a.get('file_sha256')} != {meta_b.get('file_sha256')}"
            )
    return errors


def validate_agi_core_stage0_abi_dir(
    agi_core_dir: Path,
    agi_n1_stages_dir: Path,
) -> list[str]:
    """Valida o subconjunto Estágio 0 em `agi-core` contra `agi-n1-stages`."""
    errors: list[str] = []
    for forbidden in FORBIDDEN_FILES:
        if (agi_core_dir / forbidden).exists():
            errors.append(
                f"[agi-core] arquivo legado proibido encontrado: {agi_core_dir / forbidden}"
            )
    for filename in AGI_CORE_STAGE0_FILES:
        core_path = agi_core_dir / filename
        stages_path = agi_n1_stages_dir / filename
        if not core_path.is_file():
            errors.append(f"[agi-core] artefato Estágio 0 ausente: {core_path}")
            continue
        if not stages_path.is_file():
            errors.append(f"[agi-n1-stages] artefato ausente para paridade: {stages_path}")
            continue
        if _file_sha256(core_path) != _file_sha256(stages_path):
            errors.append(
                f"[paridade agi-core vs agi-n1-stages] file_sha256 divergente para {filename}"
            )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica integridade e ausência de drift nos artefatos agievm-abi-v1 e agi-n1-abi-v1."
    )
    parser.add_argument(
        "--abi-dir",
        type=Path,
        default=CLIENT_ABI_DIR,
        help="Diretório de ABIs fixados do agievm-client.",
    )
    parser.add_argument(
        "--canonical-manifest",
        "--upstream-manifest",
        dest="canonical_manifest",
        type=Path,
        default=None,
        help="Caminho opcional para arkhe-chain/contracts/agievm/abi/manifest.json.",
    )
    args = parser.parse_args(argv)

    canonical_manifest_path = args.canonical_manifest
    if canonical_manifest_path is None and os.environ.get("ARKHE_CHAIN_ABI_MANIFEST"):
        canonical_manifest_path = Path(os.environ["ARKHE_CHAIN_ABI_MANIFEST"])

    all_errors: list[str] = []
    client_manifest, client_errors = validate_abi_dir(args.abi_dir, "agievm-client")
    agi_n1_manifest, agi_n1_errors = validate_abi_dir(
        AGI_N1_STAGES_ABI_DIR,
        "agi-n1-stages",
        expected_schema_version=EXPECTED_AGI_CORE_SCHEMA_VERSION,
        expected_contracts=EXPECTED_AGI_CORE_CONTRACTS,
    )
    agi_core_stage0_errors = validate_agi_core_stage0_abi_dir(
        AGI_CORE_ABI_DIR, AGI_N1_STAGES_ABI_DIR
    )
    all_errors.extend(client_errors)
    all_errors.extend(agi_n1_errors)
    all_errors.extend(agi_core_stage0_errors)

    if not client_errors and not agi_n1_errors:
        all_errors.extend(
            check_parity(
                client_manifest,
                "agievm-client",
                agi_n1_manifest,
                "agi-n1-stages",
                contracts=AGI_CORE_SHARED_CONTRACTS,
                check_file_sha=False,
            )
        )

    if canonical_manifest_path is not None:
        canonical_manifest, canonical_errors = validate_abi_dir(
            canonical_manifest_path.parent, "arkhe-chain"
        )
        all_errors.extend(canonical_errors)
        if not canonical_errors and not client_errors:
            all_errors.extend(
                check_parity(client_manifest, "agievm-client", canonical_manifest, "arkhe-chain")
            )
        if not canonical_errors and not agi_n1_errors:
            all_errors.extend(
                check_parity(
                    agi_n1_manifest,
                    "agi-n1-stages",
                    canonical_manifest,
                    "arkhe-chain",
                    contracts=AGI_CORE_SHARED_CONTRACTS,
                    check_file_sha=False,
                )
            )
        sibling_agi_n1_manifest = (
            canonical_manifest_path.resolve().parents[2] / "agi-n1" / "abi" / "manifest.json"
        )
        if sibling_agi_n1_manifest.is_file():
            canonical_n1_manifest, canonical_n1_errors = validate_abi_dir(
                sibling_agi_n1_manifest.parent,
                "arkhe-chain/agi-n1",
                expected_schema_version=EXPECTED_AGI_CORE_SCHEMA_VERSION,
                expected_contracts=EXPECTED_AGI_CORE_CONTRACTS,
            )
            all_errors.extend(canonical_n1_errors)
            if not canonical_n1_errors and not agi_n1_errors:
                all_errors.extend(
                    check_parity(
                        agi_n1_manifest,
                        "agi-n1-stages",
                        canonical_n1_manifest,
                        "arkhe-chain/agi-n1",
                        contracts=EXPECTED_AGI_CORE_CONTRACTS,
                        check_file_sha=True,
                    )
                )

    if all_errors:
        for err in all_errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(EXPECTED_CONTRACTS)} contratos {EXPECTED_SCHEMA_VERSION} "
        f"e {len(EXPECTED_AGI_CORE_CONTRACTS)} contratos {EXPECTED_AGI_CORE_SCHEMA_VERSION} "
        f"validados sem drift (agievm-client, agi-n1-stages e agi-core alinhados)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
