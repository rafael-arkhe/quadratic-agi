#!/usr/bin/env python3
"""Gerador determinístico do manifesto de colateral TEE (`tests/vectors/tee_collateral_v1.json`).

Define os casos normativos de seleção de colateral (`select_collateral`),
verificação permissiva (`verify_async`) e verificação fail-closed em produção
(`verify_async_strict`) para o verificador Intel TDX (`arkhe-tee`).

Uso:
    python3 scripts/generate_tee_vectors.py --write
    python3 scripts/generate_tee_vectors.py --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET_FILE = REPO_ROOT / "tests" / "vectors" / "tee_collateral_v1.json"


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def build_manifest() -> dict:
    return {
        "schema_version": 1,
        "domain": "tee_collateral",
        "manifest_id": "tee_collateral_v1",
        "version": "1.0.0",
        "platform": "intel-tdx-dcap",
        "generator": "scripts/generate_tee_vectors.py",
        "policy_contract": {
            "select_collateral_preserved": True,
            "verify_async_preserved": True,
            "strict_entrypoint": "TdxVerifier::verify_async_strict",
            "strict_rejects_on": ["degraded == true", "collateral_validity == StaleCache"],
        },
        "vectors": [
            {
                "id": "TEE-COL-001",
                "description": "Colateral fresco obtido via PCCS online é aceito por verify_async e verify_async_strict",
                "quote_sha256": _digest("arkhe:tee:tdx:quote:fresh-pccs:v1"),
                "pccs_available": True,
                "cache_state": "Fresh",
                "collateral_validity": "Fresh",
                "degraded": False,
                "expected_verify_async": "accept",
                "expected_verify_async_strict": "accept",
                "expected_error": None,
            },
            {
                "id": "TEE-COL-002",
                "description": "Cache local válido em modo degradado (PCCS indisponível) é aceito por verify_async e rejeitado por verify_async_strict",
                "quote_sha256": _digest("arkhe:tee:tdx:quote:degraded-local-cache:v1"),
                "pccs_available": False,
                "cache_state": "LocalCache",
                "collateral_validity": "LocalCache",
                "degraded": True,
                "expected_verify_async": "accept",
                "expected_verify_async_strict": "reject",
                "expected_error": "StrictCollateralRejected",
            },
            {
                "id": "TEE-COL-003",
                "description": "Cache expirado (StaleCache) em modo degradado é aceito por verify_async (testes offline) e rejeitado em fail-closed por verify_async_strict",
                "quote_sha256": _digest("arkhe:tee:tdx:quote:stale-cache:v1"),
                "pccs_available": False,
                "cache_state": "StaleCache",
                "collateral_validity": "StaleCache",
                "degraded": True,
                "expected_verify_async": "accept",
                "expected_verify_async_strict": "reject",
                "expected_error": "StrictCollateralRejected",
            },
            {
                "id": "TEE-COL-004",
                "description": "Cache expirado (StaleCache) mesmo sem sinalização degraded=true é rejeitado em fail-closed por verify_async_strict",
                "quote_sha256": _digest("arkhe:tee:tdx:quote:stale-cache-non-degraded:v1"),
                "pccs_available": True,
                "cache_state": "StaleCache",
                "collateral_validity": "StaleCache",
                "degraded": False,
                "expected_verify_async": "accept",
                "expected_verify_async_strict": "reject",
                "expected_error": "StrictCollateralRejected",
            },
            {
                "id": "TEE-COL-005",
                "description": "Ausência total de colateral (PCCS indisponível e cache vazio) falha em ambos os modos com NoCollateralAvailable",
                "quote_sha256": _digest("arkhe:tee:tdx:quote:no-collateral:v1"),
                "pccs_available": False,
                "cache_state": "Missing",
                "collateral_validity": None,
                "degraded": True,
                "expected_verify_async": "reject",
                "expected_verify_async_strict": "reject",
                "expected_error": "NoCollateralAvailable",
            },
        ],
    }


def generate_content() -> str:
    return json.dumps(build_manifest(), indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Gera ou valida o manifesto normativo de colateral TEE."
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
            "Execute `python3 scripts/generate_tee_vectors.py --write`.",
            file=sys.stderr,
        )
        return 1

    print(f"OK: {TARGET_FILE.relative_to(REPO_ROOT)} está sincronizado com o gerador.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
