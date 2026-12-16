#!/usr/bin/env python3
"""Verificador externo autônomo de recibos AGI-N1 (Stage 0).

Ferramenta independente que re-deriva hashes e recibos usando exclusivamente a
biblioteca padrão Python, consulta o evento `ReceiptSealed` via JSON-RPC em Anvil
e garante isolamento estrito do código do copiloto (`agi_core.copilot`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

# Salvaguarda obrigatória de isolamento: este verificador nunca pode importar `agi_core.copilot`.
assert "agi_core.copilot" not in sys.modules

FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(
    {
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)

_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"(?:\+?55\s?)?\(?\d{2}\)?\s?9?\d{4}-\d{4}\b"),
)


def _json_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"Erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def _assert_isolation() -> None:
    """Garante em tempo de execução que nenhum módulo de `agi_core.copilot` foi importado."""
    assert "agi_core.copilot" not in sys.modules
    leaked = [mod for mod in sys.modules if mod == "agi_core" or mod.startswith("agi_core.")]
    if leaked:
        raise AssertionError(f"Violação de isolamento: módulos proibidos carregados: {leaked}")


def verify_receipt(
    receipt: dict[str, Any],
    *,
    rpc_url: str | None = None,
    timeout_secs: float = 10.0,
) -> tuple[bool, list[str]]:
    """Valida integridade criptográfica, conformidade LGPD e ancoragem on-chain do recibo."""
    _assert_isolation()
    raise NotImplementedError("Migração para receipt_kernel implementada no Commit 3")


def main(argv: list[str] | None = None) -> int:
    _assert_isolation()
    parser = argparse.ArgumentParser(
        description="Auditoria independente de recibos AGI-N1 sem importar agi_core.copilot."
    )
    parser.add_argument(
        "--receipt",
        required=True,
        help="Caminho para o arquivo JSON do recibo on-chain.",
    )
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="URL JSON-RPC do nó Anvil local para validar o evento ReceiptSealed on-chain.",
    )
    args = parser.parse_args(argv)

    receipt_path = Path(args.receipt)
    if not receipt_path.is_file():
        print(f"ERRO: arquivo de recibo não encontrado: {receipt_path}", file=sys.stderr)
        return 1

    try:
        receipt_data = json.loads(receipt_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"ERRO: JSON inválido em {receipt_path}: {exc}", file=sys.stderr)
        return 1

    ok, errors = verify_receipt(receipt_data, rpc_url=args.rpc_url)
    _assert_isolation()

    if not ok:
        print("FALHA na verificação independente do recibo:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"OK: recibo verificado com isolamento estrito "
        f"(receipt_hash={receipt_data['receipt_hash']}, "
        f"decision={receipt_data.get('decision_label', receipt_data['decision_code'])}, "
        f"agi_core.copilot_loaded={('agi_core.copilot' in sys.modules)})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
