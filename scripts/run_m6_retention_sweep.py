#!/usr/bin/env python3
"""CLI determinístico de varredura de retenção, anonimização e expurgo LGPD (Marco M6).

Lê registros em NDJSON (`.jsonl`/`.ndjson`) ou JSON (lista de objetos), aplica
`execute_retention_sweep()` contra `docs/compliance/m6/registro-base-legal-finalidade.json`
e emite um recibo determinístico de descarte/anonimização sem importar `agi_core.copilot`.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agi_n1_stages.compliance import DEFAULT_COMPLIANCE_DIR

M6_RETENTION_SWEEP_RECEIPT_SCHEMA_VERSION = "1.0.0"
DEFAULT_REGISTRY_PATH = DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json"
DEFAULT_ANONYMIZATION_SALT = "lgpd-m6-retention-v1"


@dataclass(frozen=True)
class RetentionSweepCliReceipt:
    """Contrato do recibo determinístico emitido pelo CLI de retenção M6."""

    schema_version: str
    milestone: str
    status: str
    registry_path: str
    input_format: str
    output_format: str
    evaluated_count: int
    retained_count: int
    anonymized_count: int
    purged_count: int
    crypto_shredded_count: int
    policy_sha256: str
    swept_at: str
    report_sha256: str
    output_records_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o recibo em dicionário JSON-compatível."""
        return asdict(self)


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI para a varredura de retenção LGPD M6."""
    parser = argparse.ArgumentParser(
        description=(
            "Executa varredura determinística de retenção, anonimização e expurgo LGPD (Marco M6) "
            "contra docs/compliance/m6/registro-base-legal-finalidade.json."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help="Caminho do arquivo de entrada em formato JSON (array) ou NDJSON/JSONL.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar os registros resultantes após descarte/anonimização.",
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Caminho opcional para salvar o recibo determinístico de retenção em JSON.",
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY_PATH,
        help="Caminho para registro-base-legal-finalidade.json (padrão: docs/compliance/m6/...).",
    )
    parser.add_argument(
        "--now",
        type=str,
        default=None,
        help="Timestamp UTC de referência (ISO-8601 ou epoch) para execução determinística.",
    )
    parser.add_argument(
        "--salt",
        type=str,
        default=DEFAULT_ANONYMIZATION_SALT,
        help="Sal determinístico aplicado aos compromissos de anonimização.",
    )
    parser.add_argument(
        "--output-format",
        choices=("auto", "json", "jsonl"),
        default="auto",
        help="Formato de serialização do arquivo --output (padrão: auto).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do CLI de varredura de retenção M6."""
    parser = build_parser()
    _ = parser.parse_args(argv)
    assert "agi_core.copilot" not in sys.modules
    print(
        "FAIL_CLOSED: execução do CLI de retenção M6 ainda não implementada (contrato apenas).",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
