#!/usr/bin/env python3
"""Gerador determinístico do manifesto de conformidade RFC-0002 (`tests/vectors/rfc0002_conformance_v1.json`).

Invoca o binário Rust `generate_fips204_vectors` em `arkhe/crates/arkhe-crypto`
(baseado em `fips204` determinístico) e grava ou valida o manifesto normativo.

Uso:
    python3 scripts/generate_rfc0002_vectors.py --write
    python3 scripts/generate_rfc0002_vectors.py --check
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_FILE = REPO_ROOT / "tests" / "vectors" / "rfc0002_conformance_v1.json"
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


def _migrated_rfc0002_appendix_vectors() -> list[dict]:
    """Migra os 8 vetores de conformidade RFC-0002 Appendix B.1 de golden_vectors.json."""
    migrated = []
    for vec in generate_vectors._build_rfc0002_vectors():
        entry = {
            "id": vec["id"],
            "kind": "appendix_b1",
            "normative_source": vec["normative_source"],
            "description": vec["description"],
            "input": vec["input"],
            "expected_output": vec["expected_output"],
        }
        if "fips204_context_hex" in vec["input"]:
            entry["fips204_context_hex"] = vec["input"]["fips204_context_hex"]
        migrated.append(entry)
    return migrated


def generate_content() -> str:
    result = subprocess.run(
        _resolve_fips204_helper() + ["rfc0002"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    parsed = json.loads(result.stdout)
    active_contexts = parsed.setdefault("active_contexts", [])
    if not any(ctx.get("id") == "rfc0002-v1" for ctx in active_contexts):
        active_contexts.append(
            {
                "id": "rfc0002-v1",
                "source": "scripts/generate_vectors.py:L623",
                "ascii": "arkhe-rfc0002-v1",
                "fips204_context_hex": b"arkhe-rfc0002-v1".hex(),
                "length_bytes": len(b"arkhe-rfc0002-v1"),
            }
        )
    for vec in parsed.get("vectors", []):
        vec["kind"] = "mldsa65_signature"
        if "fips204_context_hex" not in vec:
            raise ValueError(
                f"Vetor {vec.get('id')} sem campo obrigatório fips204_context_hex"
            )
    parsed["vectors"].extend(_migrated_rfc0002_appendix_vectors())
    return json.dumps(parsed, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida o manifesto normativo RFC-0002."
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
            "Execute `python3 scripts/generate_rfc0002_vectors.py --write`.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: {TARGET_FILE.relative_to(REPO_ROOT)} está sincronizado com o gerador.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
