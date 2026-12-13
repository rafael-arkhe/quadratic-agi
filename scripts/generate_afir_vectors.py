#!/usr/bin/env python3
"""Gerador determinístico do manifesto AFiR ML-DSA-65 (`tests/vectors/afir_mldsa65_v1.json`).

Invoca o binário Rust `generate_fips204_vectors` em `arkhe/crates/arkhe-crypto`
(baseado em `fips204` determinístico) e grava ou valida o manifesto normativo.

Uso:
    python3 scripts/generate_afir_vectors.py --write
    python3 scripts/generate_afir_vectors.py --check
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_FILE = REPO_ROOT / "tests" / "vectors" / "afir_mldsa65_v1.json"
MANIFEST_PATH = REPO_ROOT / "arkhe" / "Cargo.toml"

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_vectors  # noqa: E402


def _resolve_fips204_helper() -> list[str]:
    debug_bin = REPO_ROOT / "arkhe" / "target" / "debug" / "generate_fips204_vectors"
    if debug_bin.is_file():
        return [str(debug_bin)]
    release_bin = REPO_ROOT / "arkhe" / "target" / "release" / "generate_fips204_vectors"
    if release_bin.is_file():
        return [str(release_bin)]
    return [
        "cargo",
        "run",
        "--quiet",
        "--manifest-path",
        str(MANIFEST_PATH),
        "-p",
        "arkhe-crypto",
        "--bin",
        "generate_fips204_vectors",
        "--",
    ]


def _migrated_afir_receipt_vectors() -> list[dict]:
    """Migra os recibos AFiR (perfis 0x01 e 0x03) de golden_vectors.json,
    deduplicando os casos negativos já cobertos por AFIR-MLDSA65-004..006."""
    migrated = []
    for vec in generate_vectors._build_afir_vectors():
        if vec["id"] not in {"AFIR-001", "AFIR-003"}:
            continue
        inp = vec["input"]
        migrated.append(
            {
                "id": vec["id"],
                "description": vec["description"],
                "algorithm": inp["algorithm"],
                "context_id": "afir-v2",
                "fips204_context_hex": inp["fips204_context_hex"],
                "fips204_context_ascii": inp["fips204_context"],
                "profile_byte": inp["profile_byte"],
                "receipt": inp["receipt"],
                "seed_hex": inp["keygen_seed_hex"],
                "sign_seed_hex": inp["sign_seed_hex"],
                "message_hex": inp["payload_hex"],
                "payload_blake3_hex": inp["payload_blake3_hex"],
                "public_key_hex": inp["public_key_hex"],
                "signature_hex": inp["signature_hex"],
                "expected_valid": vec["expected_output"]["valid"],
            }
        )
    return migrated


def generate_content() -> str:
    result = subprocess.run(
        _resolve_fips204_helper() + ["afir"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    parsed = json.loads(result.stdout)
    active_contexts = parsed.setdefault("active_contexts", [])
    if not any(ctx.get("id") == "afir-v2" for ctx in active_contexts):
        active_contexts.append(
            {
                "id": "afir-v2",
                "source": "scripts/generate_vectors.py:L386",
                "ascii": "arkhe-afir-v2",
                "fips204_context_hex": b"arkhe-afir-v2".hex(),
                "length_bytes": len(b"arkhe-afir-v2"),
            }
        )
    parsed["vectors"].extend(_migrated_afir_receipt_vectors())
    # Garante invariante normativa: todo vetor ML-DSA-65 possui fips204_context_hex.
    for vec in parsed.get("vectors", []):
        if "fips204_context_hex" not in vec:
            raise ValueError(
                f"Vetor {vec.get('id')} sem campo obrigatório fips204_context_hex"
            )
    return json.dumps(parsed, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida o manifesto normativo AFiR ML-DSA-65."
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--write", action="store_true", help="Gera/atualiza o manifesto em disco."
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Verifica se o manifesto em disco corresponde exatamente ao gerador.",
    )
    args = parser.parse_args()

    expected = generate_content()
    if args.write:
        TARGET_FILE.parent.mkdir(parents=True, exist_ok=True)
        TARGET_FILE.write_text(expected, encoding="utf-8")
        print(f"OK: manifesto atualizado em {TARGET_FILE.relative_to(REPO_ROOT)}")
        return 0

    if not TARGET_FILE.exists():
        print(
            f"ERRO: manifesto ausente: {TARGET_FILE.relative_to(REPO_ROOT)}",
            file=sys.stderr,
        )
        return 1

    actual = TARGET_FILE.read_text(encoding="utf-8")
    if actual != expected:
        print(
            f"ERRO: divergência detectada em {TARGET_FILE.relative_to(REPO_ROOT)}. "
            "Execute `python3 scripts/generate_afir_vectors.py --write`.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: {TARGET_FILE.relative_to(REPO_ROOT)} está sincronizado com o gerador.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
