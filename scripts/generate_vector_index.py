#!/usr/bin/env python3
"""Gerador do índice único de versões de vetores unificados (`tests/vectors/index.json`).

Consolida metadados, versões, contagens de vetores e digests SHA-256 de todos
os manifestos normativos por domínio em `tests/vectors/` no esquema v2, sem
dependência obrigatória de `legacy_golden_vectors`.

Uso:
    python3 scripts/generate_vector_index.py --write
    python3 scripts/generate_vector_index.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_VERIFIER_SRC = REPO_ROOT / "tools" / "agievm_verifier" / "src"
if _VERIFIER_SRC.is_dir() and str(_VERIFIER_SRC) not in sys.path:
    sys.path.insert(0, str(_VERIFIER_SRC))

from agievm_verifier.agi_n1_receipt_canon import loads_strict_json_object  # noqa: E402

VECTORS_DIR = REPO_ROOT / "tests" / "vectors"
INDEX_FILE = VECTORS_DIR / "index.json"

DOMAIN_MANIFESTS = [
    ("blake3", "tests/vectors/blake3_v1.json"),
    ("gguf_cbor", "tests/vectors/gguf_cbor_v1.json"),
    ("wormgraph_mmr", "tests/vectors/wormgraph_mmr_v2.json"),
    ("c2pa_manifest", "tests/vectors/c2pa_manifest_v1.json"),
    ("afir_mldsa65", "tests/vectors/afir_mldsa65_v1.json"),
    ("tee_collateral", "tests/vectors/tee_collateral_v1.json"),
    ("rfc0002_conformance", "tests/vectors/rfc0002_conformance_v1.json"),
    ("acal_conformance", "tests/vectors/acal_conformance_v1.json"),
    ("jcs_parity", "tests/vectors/jcs_parity_v1.json"),
]

FEDERATED_CONFORMANCE_CATALOGS = [
    (
        "aaca_conformance",
        "tests/vectors/aaca_conformance_v1.json",
        "arkhe.aaca.conformance-golden-vectors.v1",
        "rafael-arkhe/arkhe-chain:tests/vectors/aaca_conformance_v1.json",
    ),
]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_index() -> dict:
    manifests = []
    for expected_domain, rel_path in DOMAIN_MANIFESTS:
        full_path = REPO_ROOT / rel_path
        if not full_path.exists():
            raise FileNotFoundError(
                f"Manifesto de domínio ausente: {rel_path}. "
                "Execute `cargo run --locked -p arkhe-crypto --bin generate_fips204_vectors -- --write all` antes do índice."
            )
        data = loads_strict_json_object(full_path.read_text(encoding="utf-8"), context=rel_path)
        if data.get("domain") != expected_domain:
            raise ValueError(
                f"Domínio inesperado em {rel_path}: esperado '{expected_domain}', encontrado '{data.get('domain')}'"
            )
        manifests.append(
            {
                "domain": data["domain"],
                "manifest_id": data["manifest_id"],
                "version": data["version"],
                "schema_version": data["schema_version"],
                "path": rel_path,
                "generator": data["generator"],
                "vector_count": len(data.get("vectors", [])),
                "sha256": _sha256_file(full_path),
            }
        )

    federated_conformance_catalogs = []
    for (
        expected_domain,
        rel_path,
        expected_schema_version,
        canonical_source,
    ) in FEDERATED_CONFORMANCE_CATALOGS:
        full_path = REPO_ROOT / rel_path
        if not full_path.exists():
            raise FileNotFoundError(
                f"Catálogo de conformidade federado ausente: {rel_path}. "
                f"Espelhe byte-a-byte a partir de `{canonical_source}` antes de regenerar o índice."
            )
        data = loads_strict_json_object(full_path.read_text(encoding="utf-8"), context=rel_path)
        if data.get("schema_version") != expected_schema_version:
            raise ValueError(
                f"schema_version inesperado em {rel_path}: esperado '{expected_schema_version}', "
                f"encontrado '{data.get('schema_version')}'"
            )
        federated_conformance_catalogs.append(
            {
                "domain": expected_domain,
                "schema_version": data["schema_version"],
                "standard": data["standard"],
                "path": rel_path,
                "canonical_source": canonical_source,
                "sha256": _sha256_file(full_path),
            }
        )

    return {
        "schema_version": 2,
        "index_id": "arkhe-unified-vectors-index-v2",
        "version": "2.0.0",
        "generator": "scripts/generate_vector_index.py",
        "unified_entrypoint": "arkhe/crates/arkhe-crypto/src/bin/generate_fips204_vectors.rs",
        "fips204_contexts_spec": "spec/fips-204-contexts-v1.md",
        "deprecation_notice": (
            "tests/golden_vectors.json está descontinuado e mantido apenas para período de "
            "transição de consumidores legados; utilize os manifestos de domínio registrados "
            "neste índice (schema_version=2)."
        ),
        "fips204_contexts": [
            {
                "id": "wormgraph-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-wormgraph-v1",
                "fips204_context_hex": "61726b68652d776f726d67726170682d7631",
            },
            {
                "id": "evidential-v2",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-evidential-v2",
                "fips204_context_hex": "61726b68652d65766964656e7469616c2d7632",
            },
            {
                "id": "evidential-v3",
                "source": "arkhe-evidence-client/src/types.rs",
                "ascii": "arkhe-evidential-v3",
                "fips204_context_hex": "61726b68652d65766964656e7469616c2d7633",
            },
            {
                "id": "afir-v2",
                "source": "arkhe-afir/src/signer.rs",
                "ascii": "arkhe-afir-v2",
                "fips204_context_hex": "61726b68652d616669722d7632",
            },
            {
                "id": "rfc0002-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-rfc0002-v1",
                "fips204_context_hex": "61726b68652d726663303030322d7631",
            },
            {
                "id": "c2pa-claim-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-c2pa-claim-v1",
                "fips204_context_hex": "61726b68652d633270612d636c61696d2d7631",
            },
            {
                "id": "rbb-evidence-v3",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "ARKHE_RBB_EVIDENCE_V3",
                "fips204_context_hex": "41524b48455f5242425f45564944454e43455f5633",
            },
            {
                "id": "rbb-attest-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "ARKHE_RBB_ATTEST_V1",
                "fips204_context_hex": "41524b48455f5242425f4154544553545f5631",
            },
            {
                "id": "chain-mldsa65-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "AKG:CHAIN:MLDSA65:v1",
                "fips204_context_hex": "414b473a434841494e3a4d4c44534136353a7631",
            },
            {
                "id": "receipt-envelope-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-receipt-envelope-v1",
                "fips204_context_hex": "61726b68652d726563656970742d656e76656c6f70652d7631",
            },
            {
                "id": "hybrid-pqc-v1",
                "source": "arkhe-crypto-pqc/src/signature.rs",
                "ascii": "arkhe-hybrid-pqc-v1",
                "fips204_context_hex": "61726b68652d6879627269642d7071632d7631",
            },
            {
                "id": "pqc-mldsa87-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-pqc-mldsa87-v1",
                "fips204_context_hex": "61726b68652d7071632d6d6c64736138372d7631",
            },
            {
                "id": "arkhe-pqc-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-pqc-v1",
                "fips204_context_hex": "61726b68652d7071632d7631",
            },
            {
                "id": "identity-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-identity-v1",
                "fips204_context_hex": "61726b68652d6964656e746974792d7631",
            },
            {
                "id": "aid-v1",
                "source": "arkhe-verify-primitives/src/signature.rs",
                "ascii": "arkhe-aid-v1",
                "fips204_context_hex": "61726b68652d6169642d7631",
            },
        ],
        "manifests": manifests,
        "federated_conformance_catalogs": federated_conformance_catalogs,
    }


def generate_content() -> str:
    return json.dumps(build_index(), indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida o índice único de vetores federados."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Gera/atualiza o índice em disco.")
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verifica se o índice em disco corresponde exatamente aos manifestos.",
    )
    args = parser.parse_args()

    expected = generate_content()
    if args.write:
        INDEX_FILE.parent.mkdir(parents=True, exist_ok=True)
        INDEX_FILE.write_text(expected, encoding="utf-8")
        print(f"OK: índice atualizado em {INDEX_FILE.relative_to(REPO_ROOT)}")
        return 0

    if not INDEX_FILE.exists():
        print(
            f"ERRO: índice ausente: {INDEX_FILE.relative_to(REPO_ROOT)}",
            file=sys.stderr,
        )
        return 1

    actual = INDEX_FILE.read_text(encoding="utf-8")
    if actual != expected:
        print(
            f"ERRO: divergência detectada em {INDEX_FILE.relative_to(REPO_ROOT)}. "
            "Execute `python3 scripts/generate_vector_index.py --write`.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: {INDEX_FILE.relative_to(REPO_ROOT)} está sincronizado com os manifestos.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
