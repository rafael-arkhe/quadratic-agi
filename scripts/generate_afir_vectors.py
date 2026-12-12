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


def generate_content() -> str:
    result = subprocess.run(
        [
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
            "afir",
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    parsed = json.loads(result.stdout)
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
