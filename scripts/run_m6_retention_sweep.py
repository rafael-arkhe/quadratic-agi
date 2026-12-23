#!/usr/bin/env python3
"""CLI determinístico de varredura de retenção, anonimização e expurgo LGPD (Marco M6).

Lê registros em NDJSON (`.jsonl`/`.ndjson`) ou JSON (lista de objetos), aplica
`execute_retention_sweep()` contra `docs/compliance/m6/registro-base-legal-finalidade.json`
e emite um recibo determinístico de descarte/anonimização sem importar `agi_core.copilot`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agi_n1_stages.compliance import DEFAULT_COMPLIANCE_DIR
from agi_n1_stages.governance.retention import execute_retention_sweep
from agi_n1_stages.governance.schema import canonical_json_bytes

M6_RETENTION_SWEEP_RECEIPT_SCHEMA_VERSION = "1.0.0"
DEFAULT_REGISTRY_PATH = DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json"
DEFAULT_ANONYMIZATION_SALT = "lgpd-m6-retention-v1"
DEFAULT_BATCH_SIZE = 4096
SUPPORTED_FORMATS: frozenset[str] = frozenset({"json", "jsonl", "parquet"})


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
    batch_size: int = DEFAULT_BATCH_SIZE

    def __post_init__(self) -> None:
        if self.input_format not in SUPPORTED_FORMATS:
            raise ValueError(
                f"input_format não suportado no contrato de recibo M6: {self.input_format!r}"
            )
        if self.output_format not in SUPPORTED_FORMATS:
            raise ValueError(
                f"output_format não suportado no contrato de recibo M6: {self.output_format!r}"
            )
        if (
            isinstance(self.batch_size, bool)
            or not isinstance(self.batch_size, int)
            or self.batch_size < 1
        ):
            raise ValueError(f"batch_size deve ser inteiro >= 1, recebido: {self.batch_size!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o recibo em dicionário JSON-compatível."""
        return asdict(self)


def _load_records(input_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Lê registros de entrada em JSON (array) ou NDJSON/JSONL de forma fail-closed."""
    if not input_path.is_file():
        raise ValueError(f"Arquivo de entrada ausente: {input_path}")

    raw_text = input_path.read_text(encoding="utf-8")
    stripped = raw_text.strip()
    if not stripped:
        raise ValueError(f"Arquivo de entrada vazio: {input_path}")

    suffix = input_path.suffix.lower()
    if suffix in {".jsonl", ".ndjson"}:
        records: list[dict[str, Any]] = []
        for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError(
                    f"Linha {line_no} de {input_path} deve conter um objeto JSON, recebido {type(item).__name__}"
                )
            records.append(item)
        return records, "jsonl"

    parsed = json.loads(stripped)
    if not isinstance(parsed, list):
        raise ValueError(
            f"Arquivo JSON {input_path} deve conter uma lista de objetos, recebido {type(parsed).__name__}"
        )
    records = []
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise ValueError(
                f"Elemento {idx} de {input_path} deve ser um objeto JSON, recebido {type(item).__name__}"
            )
        records.append(item)
    return records, "json"


def _resolve_output_format(
    requested: str,
    *,
    input_format: str,
    output_path: Path | None,
) -> str:
    if requested in {"json", "jsonl"}:
        return requested
    if output_path is not None:
        suffix = output_path.suffix.lower()
        if suffix in {".jsonl", ".ndjson"}:
            return "jsonl"
        if suffix == ".json":
            return "json"
    return input_format


def _write_records(
    records: list[dict[str, Any]],
    *,
    output_path: Path,
    output_format: str,
) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if output_format == "jsonl":
        lines = [
            json.dumps(rec, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for rec in records
        ]
        content = ("\n".join(lines) + "\n") if lines else ""
        output_path.write_text(content, encoding="utf-8")
        return

    output_path.write_text(
        json.dumps(records, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )


def _canonical_records_sha256(records: list[dict[str, Any]]) -> str:
    return hashlib.sha256(canonical_json_bytes({"records": records})).hexdigest()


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
    args = parser.parse_args(argv)

    assert "agi_core.copilot" not in sys.modules

    try:
        records, input_format = _load_records(args.input)
        output_format = _resolve_output_format(
            args.output_format,
            input_format=input_format,
            output_path=args.output,
        )
        resulting_records, report = execute_retention_sweep(
            records,
            registry_path=args.registry,
            now=args.now,
            anonymization_salt=args.salt,
        )
        if args.output is not None:
            _write_records(
                resulting_records,
                output_path=args.output,
                output_format=output_format,
            )

        receipt = RetentionSweepCliReceipt(
            schema_version=M6_RETENTION_SWEEP_RECEIPT_SCHEMA_VERSION,
            milestone="M6",
            status="OK",
            registry_path=str(args.registry),
            input_format=input_format,
            output_format=output_format,
            evaluated_count=report.evaluated_count,
            retained_count=report.retained_count,
            anonymized_count=report.anonymized_count,
            purged_count=report.purged_count,
            crypto_shredded_count=report.crypto_shredded_count,
            policy_sha256=report.policy_sha256,
            swept_at=report.swept_at,
            report_sha256=report.report_sha256,
            output_records_sha256=_canonical_records_sha256(resulting_records),
        )
        serialized_receipt = json.dumps(receipt.to_dict(), ensure_ascii=False, sort_keys=True)
        if args.receipt is not None:
            args.receipt.parent.mkdir(parents=True, exist_ok=True)
            args.receipt.write_text(serialized_receipt + "\n", encoding="utf-8")
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"FAIL_CLOSED: varredura de retenção M6 rejeitada: {exc}", file=sys.stderr)
        return 1

    assert "agi_core.copilot" not in sys.modules
    print(serialized_receipt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
