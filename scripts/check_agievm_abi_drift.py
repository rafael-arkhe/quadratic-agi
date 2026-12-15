#!/usr/bin/env python3
"""Verificação de deriva de manifesto ABI AGIEVM (`agievm-abi-v1`).

Valida que `packages/agievm-client/src/agievm_client/abi/manifest.json`:
1. Usa `schema_version == "agievm-abi-v1"` e contém exatamente os 7 contratos canônicos.
2. Possui `abi_sha256` e `file_sha256` idênticos aos artefatos JSON em disco.
3. Não contém arquivos ABI obsoletos (por exemplo, `SafetyPlaneStub.json`).
4. Quando `--upstream-manifest` (ou `ARKHE_CHAIN_ABI_MANIFEST`) é fornecido, confere
   correspondência exata de todos os hashes contra `arkhe-chain/contracts/agievm/abi/manifest.json`.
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
    "IChatModel",
    "ModelRegistry",
    "SafetyPlane",
    "WavsSgxTeeVerifier",
)
REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ABI_DIR = REPO_ROOT / "packages" / "agievm-client" / "src" / "agievm_client" / "abi"


def _compute_hashes(raw_bytes: bytes) -> tuple[str, str]:
    file_sha = hashlib.sha256(raw_bytes).hexdigest()
    parsed = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(parsed, dict) or not isinstance(parsed.get("abi"), list):
        raise ValueError("artefato ABI não segue o envelope agievm-abi-v1")
    canonical = json.dumps(parsed["abi"], separators=(",", ":"), sort_keys=True).encode("utf-8")
    abi_sha = hashlib.sha256(canonical).hexdigest()
    return abi_sha, file_sha


def check_abi_drift(
    abi_dir: Path = DEFAULT_ABI_DIR,
    upstream_manifest_path: Path | None = None,
) -> list[str]:
    errors: list[str] = []
    manifest_path = abi_dir / "manifest.json"
    if not manifest_path.is_file():
        return [f"manifesto ABI ausente: {manifest_path}"]

    manifest: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        errors.append(
            f"schema_version inválido: {manifest.get('schema_version')!r} "
            f"(esperado {EXPECTED_SCHEMA_VERSION!r})"
        )

    contracts: dict[str, dict[str, Any]] = manifest.get("contracts", {})
    if set(contracts.keys()) != set(CANONICAL_CONTRACTS):
        errors.append(
            f"conjunto de contratos divergente: obtido={sorted(contracts.keys())}, "
            f"esperado={list(CANONICAL_CONTRACTS)}"
        )

    expected_files = {"manifest.json"}
    for name, entry in sorted(contracts.items()):
        file_name = str(entry.get("file", f"{name}.json"))
        expected_files.add(file_name)
        artifact_path = abi_dir / file_name
        if not artifact_path.is_file():
            errors.append(f"arquivo ABI ausente: {artifact_path}")
            continue
        raw_bytes = artifact_path.read_bytes()
        try:
            abi_sha, file_sha = _compute_hashes(raw_bytes)
        except (ValueError, json.JSONDecodeError) as exc:
            errors.append(f"{file_name}: {exc}")
            continue
        parsed = json.loads(raw_bytes.decode("utf-8"))
        if parsed.get("abi_sha256") != abi_sha:
            errors.append(
                f"{file_name}: abi_sha256 interno ({parsed.get('abi_sha256')}) != calculado ({abi_sha})"
            )
        if entry.get("abi_sha256") != abi_sha:
            errors.append(
                f"{name}: manifest abi_sha256 ({entry.get('abi_sha256')}) != calculado ({abi_sha})"
            )
        if entry.get("file_sha256") != file_sha:
            errors.append(
                f"{name}: manifest file_sha256 ({entry.get('file_sha256')}) != calculado ({file_sha})"
            )

    actual_files = {p.name for p in abi_dir.glob("*.json")}
    stale_files = sorted(actual_files - expected_files)
    if stale_files:
        errors.append(f"arquivos ABI obsoletos em {abi_dir}: {stale_files}")

    if upstream_manifest_path is not None:
        if not upstream_manifest_path.is_file():
            errors.append(f"manifesto upstream não encontrado: {upstream_manifest_path}")
        else:
            upstream: dict[str, Any] = json.loads(
                upstream_manifest_path.read_text(encoding="utf-8")
            )
            if upstream.get("schema_version") != EXPECTED_SCHEMA_VERSION:
                errors.append(
                    f"schema_version upstream inválido: {upstream.get('schema_version')!r}"
                )
            up_contracts: dict[str, dict[str, Any]] = upstream.get("contracts", {})
            if set(contracts.keys()) != set(up_contracts.keys()):
                errors.append(
                    f"contratos divergem de arkhe-chain: local={sorted(contracts)}, "
                    f"upstream={sorted(up_contracts)}"
                )
            for name in sorted(set(contracts) & set(up_contracts)):
                for field in ("file", "abi_sha256", "file_sha256"):
                    if contracts[name].get(field) != up_contracts[name].get(field):
                        errors.append(
                            f"deriva em {name}.{field}: local={contracts[name].get(field)!r} "
                            f"!= arkhe-chain={up_contracts[name].get(field)!r}"
                        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica deriva de manifesto ABI agievm-abi-v1 em agievm-client."
    )
    parser.add_argument(
        "--abi-dir",
        type=Path,
        default=DEFAULT_ABI_DIR,
        help="Diretório de ABIs fixados do agievm-client.",
    )
    parser.add_argument(
        "--upstream-manifest",
        type=Path,
        default=None,
        help="Caminho opcional para arkhe-chain/contracts/agievm/abi/manifest.json.",
    )
    args = parser.parse_args(argv)

    upstream = args.upstream_manifest
    if upstream is None and os.environ.get("ARKHE_CHAIN_ABI_MANIFEST"):
        upstream = Path(os.environ["ARKHE_CHAIN_ABI_MANIFEST"])

    errors = check_abi_drift(abi_dir=args.abi_dir, upstream_manifest_path=upstream)
    if errors:
        for err in errors:
            print(f"ERRO ABI DRIFT: {err}", file=sys.stderr)
        return 1
    print(f"OK: {len(CANONICAL_CONTRACTS)} contratos agievm-abi-v1 validados sem deriva.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
