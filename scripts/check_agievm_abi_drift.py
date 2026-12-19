#!/usr/bin/env python3
"""Detector de drift de ABI `agievm-abi-v1` e `agi-n1-abi-v1` (stdlib puro).

Valida que os artefatos de ABI sincronizados em:
- `packages/agievm-client/src/agievm_client/abi/` (`agievm-abi-v1`, 18 contratos)
- `tools/agievm_verifier/src/agievm_verifier/abi/` (`agievm-abi-v1`, 18 contratos)
- `packages/agi-n1-stages/src/agi_n1_stages/abi/` (`agi-n1-abi-v1`, 4 contratos, compartilhando
  `AgiN1GateFacade`, `ModelRegistry` e `SafetyPlane`)
- `packages/agi-core/src/agi_core/abi/` (subconjunto Estágio 0: `AgiN1GateFacade.json` e `manifest.json`)

cumprem todas as invariantes canônicas:
1. Schema `agievm-abi-v1` e exatamente os 18 contratos canônicos esperados em
   `agievm-client` e `agievm_verifier`.
2. Schema `agi-n1-abi-v1` e exatamente os 4 contratos canônicos esperados em `agi-n1-stages`,
   além da paridade byte-a-byte de `AgiN1GateFacade.json` e `manifest.json` em `agi-core`.
3. Ausência de arquivos legados proibidos (`SafetyPlaneStub.json` e `.abi.json` obsoletos).
4. Integridade criptográfica de `file_sha256` (bytes brutos) e `abi_sha256` (JSON canônico).
5. Paridade exata byte-a-byte entre `agievm-client` e `agievm_verifier`, e paridade de
   `abi_sha256` nos contratos compartilhados com `agi-core`.
6. Opcionalmente (`--canonical-manifest`), paridade exata contra o manifesto canônico de
   `rafael-arkhe/arkhe-chain/contracts/agievm/abi/manifest.json` (e, quando presente no
   mesmo clone, `contracts/agi-n1/abi/manifest.json`).
7. Unicidade fail-closed de `ARKHE_CHAIN_PINNED_REV` (SHA-1 de 40 caracteres hexadecimais)
   em todos os workflows de `.github/workflows/`, exigindo presença explícita em
   `ci-python.yml`, `ci.yml` e `agi-core-release.yml`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

EXPECTED_SCHEMA_VERSION = "agievm-abi-v1"
EXPECTED_CONTRACTS = (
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
VERIFIER_ABI_DIR = REPO_ROOT / "tools" / "agievm_verifier" / "src" / "agievm_verifier" / "abi"
AGI_N1_STAGES_ABI_DIR = REPO_ROOT / "packages" / "agi-n1-stages" / "src" / "agi_n1_stages" / "abi"
AGI_CORE_ABI_DIR = REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "abi"
AGI_CORE_STAGE0_FILES = ("AgiN1GateFacade.json", "manifest.json")
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
REQUIRED_PINNED_WORKFLOWS = (
    "agi-core-release.yml",
    "ci-python.yml",
    "ci.yml",
)
_PINNED_REV_LINE_RE = re.compile(r"^\s*ARKHE_CHAIN_PINNED_REV\s*:(.*)$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


def _canonical_abi_sha256(abi: list[dict[str, Any]]) -> str:
    canonical = json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
        return {}, [f"[{label}] manifest.json ausente em {abi_dir}"]

    for forbidden in FORBIDDEN_FILES:
        if (abi_dir / forbidden).exists():
            errors.append(f"[{label}] arquivo legado proibido encontrado: {abi_dir / forbidden}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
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
        if payload.get("schema_version") != expected_schema_version:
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


def validate_workflow_pinned_revs(
    workflows_dir: Path = WORKFLOWS_DIR,
    *,
    required_workflows: tuple[str, ...] = REQUIRED_PINNED_WORKFLOWS,
) -> tuple[str | None, list[str]]:
    """Valida unicidade fail-closed de `ARKHE_CHAIN_PINNED_REV` nos workflows de CI."""
    errors: list[str] = []
    if not workflows_dir.is_dir():
        return None, [f"[workflow-pin] diretório de workflows ausente: {workflows_dir}"]

    workflow_files = sorted(
        path
        for path in workflows_dir.iterdir()
        if path.is_file() and path.suffix in {".yml", ".yaml"}
    )
    workflow_names = {path.name for path in workflow_files}
    for required in required_workflows:
        if required not in workflow_names:
            errors.append(
                f"[workflow-pin] workflow obrigatório ausente para verificação de "
                f"ARKHE_CHAIN_PINNED_REV: {required}"
            )

    pins_by_sha: dict[str, list[str]] = {}
    counts_by_file: dict[str, int] = {}

    for wf_path in workflow_files:
        for line_no, raw_line in enumerate(
            wf_path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            match = _PINNED_REV_LINE_RE.match(raw_line)
            if match is None:
                continue
            counts_by_file[wf_path.name] = counts_by_file.get(wf_path.name, 0) + 1
            raw_value = match.group(1).split("#", 1)[0].strip()
            if len(raw_value) >= 2 and raw_value[0] == raw_value[-1] and raw_value[0] in {'"', "'"}:
                value = raw_value[1:-1].strip()
            else:
                value = raw_value
            location = f"{wf_path.name}:{line_no}"
            if not _HEX40_RE.fullmatch(value):
                errors.append(
                    f"[workflow-pin] ARKHE_CHAIN_PINNED_REV inválido em {location}: "
                    f"esperado SHA de 40 caracteres hexadecimais minúsculos, obtido {value!r}"
                )
                continue
            pins_by_sha.setdefault(value, []).append(location)

    for required in required_workflows:
        if required in workflow_names and counts_by_file.get(required, 0) == 0:
            errors.append(
                f"[workflow-pin] workflow obrigatório {required} não define ARKHE_CHAIN_PINNED_REV"
            )

    if len(pins_by_sha) > 1:
        details = "; ".join(
            f"{sha} ({', '.join(locations)})" for sha, locations in sorted(pins_by_sha.items())
        )
        errors.append(
            f"[workflow-pin] pins ARKHE_CHAIN_PINNED_REV divergentes entre workflows: {details}"
        )
    elif not pins_by_sha and not errors:
        errors.append(
            f"[workflow-pin] nenhuma definição de ARKHE_CHAIN_PINNED_REV encontrada em {workflows_dir}"
        )

    if errors or len(pins_by_sha) != 1:
        return None, errors

    return next(iter(pins_by_sha.keys())), []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica integridade e ausência de drift nos artefatos agievm-abi-v1 e agi-n1-abi-v1."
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
    all_errors.extend(verifier_errors)
    all_errors.extend(agi_n1_errors)
    all_errors.extend(agi_core_stage0_errors)

    if not client_errors and not verifier_errors:
        all_errors.extend(
            check_parity(client_manifest, "agievm-client", verifier_manifest, "agievm-verifier")
        )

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

    if args.canonical_manifest is not None:
        canonical_manifest, canonical_errors = validate_abi_dir(
            args.canonical_manifest.parent, "arkhe-chain"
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
            args.canonical_manifest.resolve().parents[2] / "agi-n1" / "abi" / "manifest.json"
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

    pinned_rev, pin_errors = validate_workflow_pinned_revs()
    all_errors.extend(pin_errors)

    if all_errors:
        for err in all_errors:
            print(f"ERRO: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: {len(EXPECTED_CONTRACTS)} contratos {EXPECTED_SCHEMA_VERSION} "
        f"e {len(EXPECTED_AGI_CORE_CONTRACTS)} contratos {EXPECTED_AGI_CORE_SCHEMA_VERSION} "
        f"validados sem drift (agievm-client == agievm-verifier; agi-n1-stages e agi-core alinhados; "
        f"ARKHE_CHAIN_PINNED_REV único={pinned_rev})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
