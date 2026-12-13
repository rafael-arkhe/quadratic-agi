#!/usr/bin/env python3
"""Ponto de entrada único e determinístico para gerar e verificar todos os
manifestos de vetores de domínio e o índice unificado (`tests/vectors/index.json`).

Uso:
    python3 scripts/sync_vectors.py --write
    python3 scripts/sync_vectors.py --check
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
VECTORS_DIR = REPO_ROOT / "tests" / "vectors"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import generate_afir_vectors  # noqa: E402
import generate_rfc0002_vectors  # noqa: E402
import generate_tee_vectors  # noqa: E402
import generate_vector_index  # noqa: E402
import generate_vectors  # noqa: E402


def _legacy_vectors_by_prefix() -> dict[str, list[dict]]:
    """Extrai os vetores exclusivos de golden_vectors.py agrupados por domínio."""
    doc = generate_vectors.generate_golden_vectors()
    groups: dict[str, list[dict]] = {
        "blake3": [],
        "gguf_cbor": [],
        "wormgraph_mmr": [],
        "c2pa_manifest": [],
    }
    for vec in doc["vectors"]:
        vid = vec["id"]
        if vid.startswith("BLAKE3-"):
            groups["blake3"].append(vec)
        elif vid.startswith("GGUF-CANON-"):
            groups["gguf_cbor"].append(vec)
        elif vid.startswith("MMR-"):
            groups["wormgraph_mmr"].append(vec)
        elif vid.startswith("C2PA-"):
            groups["c2pa_manifest"].append(vec)
    return groups


def build_migrated_manifests() -> dict[str, dict]:
    groups = _legacy_vectors_by_prefix()

    # Adiciona caso negativo de ponto flutuante proibido em AKG-CBOR-v1.
    gguf_vectors = list(groups["gguf_cbor"])
    gguf_vectors.append(
        {
            "id": "GGUF-CANON-NEG-001",
            "component": "GGUF Canonicalization",
            "normative_source": "AKG-CBOR-v1 (RFC 8949 §4.2.1)",
            "description": "Floating-point values in GGUF metadata must be rejected by AKG-CBOR-v1",
            "input": {"metadata": {"temperature": 0.75}},
            "expected_output": {
                "valid": False,
                "error": "float_forbidden",
            },
        }
    )

    return {
        "tests/vectors/blake3_v1.json": {
            "schema_version": 1,
            "domain": "blake3",
            "manifest_id": "blake3_v1",
            "version": "1.0.0",
            "hash_algorithm": "BLAKE3-256",
            "generator": "scripts/sync_vectors.py",
            "vectors": groups["blake3"],
        },
        "tests/vectors/gguf_cbor_v1.json": {
            "schema_version": 1,
            "domain": "gguf_cbor",
            "manifest_id": "gguf_cbor_v1",
            "version": "1.0.0",
            "encoding_profile": "AKG-CBOR-v1",
            "generator": "scripts/sync_vectors.py",
            "vectors": gguf_vectors,
        },
        "tests/vectors/wormgraph_mmr_v2.json": {
            "schema_version": 1,
            "domain": "wormgraph_mmr",
            "manifest_id": "wormgraph_mmr_v2",
            "version": "2.0.0",
            "profile": generate_vectors.PROFILE_ID,
            "generator": "scripts/sync_vectors.py",
            "vectors": groups["wormgraph_mmr"],
        },
        "tests/vectors/c2pa_manifest_v1.json": {
            "schema_version": 1,
            "domain": "c2pa_manifest",
            "manifest_id": "c2pa_manifest_v1",
            "version": "1.0.0",
            "spec": "C2PA 2.3 (Claim Canonicalization)",
            "generator": "scripts/sync_vectors.py",
            "vectors": groups["c2pa_manifest"],
        },
    }


def _render_json(payload: dict) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def sync_write() -> int:
    migrated = build_migrated_manifests()
    for rel_path, payload in migrated.items():
        target = REPO_ROOT / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_render_json(payload), encoding="utf-8")
        print(f"OK: manifesto atualizado em {rel_path}")

    for name, module in [
        ("afir_mldsa65", generate_afir_vectors),
        ("tee_collateral", generate_tee_vectors),
        ("rfc0002_conformance", generate_rfc0002_vectors),
    ]:
        content = module.generate_content()
        module.TARGET_FILE.parent.mkdir(parents=True, exist_ok=True)
        module.TARGET_FILE.write_text(content, encoding="utf-8")
        print(
            f"OK: manifesto {name} atualizado em "
            f"{module.TARGET_FILE.relative_to(REPO_ROOT)}"
        )

    index_content = generate_vector_index.generate_content()
    generate_vector_index.INDEX_FILE.parent.mkdir(parents=True, exist_ok=True)
    generate_vector_index.INDEX_FILE.write_text(index_content, encoding="utf-8")
    print(
        f"OK: índice unificado atualizado em "
        f"{generate_vector_index.INDEX_FILE.relative_to(REPO_ROOT)}"
    )
    return 0


def sync_check() -> int:
    errors: list[str] = []

    migrated = build_migrated_manifests()
    for rel_path, payload in migrated.items():
        target = REPO_ROOT / rel_path
        expected = _render_json(payload)
        if not target.exists():
            errors.append(f"Manifesto ausente: {rel_path}")
        elif target.read_text(encoding="utf-8") != expected:
            errors.append(f"Divergência detectada em {rel_path}")
        else:
            print(f"OK: {rel_path} sincronizado.")

    for name, module in [
        ("afir_mldsa65", generate_afir_vectors),
        ("tee_collateral", generate_tee_vectors),
        ("rfc0002_conformance", generate_rfc0002_vectors),
    ]:
        rel = module.TARGET_FILE.relative_to(REPO_ROOT).as_posix()
        expected = module.generate_content()
        if not module.TARGET_FILE.exists():
            errors.append(f"Manifesto ausente ({name}): {rel}")
        elif module.TARGET_FILE.read_text(encoding="utf-8") != expected:
            errors.append(f"Divergência detectada em {rel} ({name})")
        else:
            print(f"OK: {rel} sincronizado.")

    index_path = generate_vector_index.INDEX_FILE
    index_rel = index_path.relative_to(REPO_ROOT).as_posix()
    try:
        expected_index = generate_vector_index.generate_content()
        if not index_path.exists():
            errors.append(f"Índice ausente: {index_rel}")
        elif index_path.read_text(encoding="utf-8") != expected_index:
            errors.append(f"Divergência detectada em {index_rel}")
        else:
            print(f"OK: {index_rel} sincronizado com todos os manifestos.")
    except Exception as exc:
        errors.append(f"Falha ao validar {index_rel}: {exc}")

    if errors:
        print(
            "ERRO: divergências detectadas nos vetores unificados. "
            "Execute `python3 scripts/sync_vectors.py --write`:",
            file=sys.stderr,
        )
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Gera ou verifica todos os manifestos de domínio e "
            "tests/vectors/index.json de forma atômica e determinística."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write",
        action="store_true",
        help="Atualiza todos os manifestos de domínio e tests/vectors/index.json.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verifica todos os manifestos de domínio e tests/vectors/index.json sem alterar arquivos.",
    )
    args = parser.parse_args(argv)
    return sync_write() if args.write else sync_check()


if __name__ == "__main__":
    raise SystemExit(main())
