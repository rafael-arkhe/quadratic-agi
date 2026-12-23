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
import os
import sys
import tempfile
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from agi_n1_stages.compliance import DEFAULT_COMPLIANCE_DIR
from agi_n1_stages.governance.retention import RetentionEngine
from agi_n1_stages.governance.schema import canonical_json_bytes

M6_RETENTION_SWEEP_RECEIPT_SCHEMA_VERSION = "1.0.0"
DEFAULT_REGISTRY_PATH = DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json"
DEFAULT_ANONYMIZATION_SALT = "lgpd-m6-retention-v1"
DEFAULT_BATCH_SIZE = 1000


@dataclass(frozen=True)
class RetentionSweepCliReceipt:
    """Contrato do recibo determinístico emitido pelo CLI de retenção M6."""

    schema_version: str
    milestone: str
    status: str
    registry_path: str
    input_format: str
    output_format: str
    batch_size: int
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


def _detect_input_format(input_path: Path) -> str:
    """Valida existência e determina o formato de entrada (`jsonl` ou `json`)."""
    if not input_path.is_file():
        raise ValueError(f"Arquivo de entrada ausente: {input_path}")
    suffix = input_path.suffix.lower()
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    return "json"


def _iter_ndjson_batches(
    input_path: Path,
    *,
    batch_size: int,
) -> Iterator[list[dict[str, Any]]]:
    """Lê NDJSON/JSONL em streaming linha a linha via `input_path.open(...)` em lotes."""
    if batch_size <= 0:
        raise ValueError(f"--batch-size deve ser um inteiro positivo, recebido {batch_size}")

    seen_any = False
    batch: list[dict[str, Any]] = []
    with input_path.open("r", encoding="utf-8") as handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(line)
            if not isinstance(item, dict):
                raise ValueError(
                    f"Linha {line_no} de {input_path} deve conter um objeto JSON, recebido {type(item).__name__}"
                )
            seen_any = True
            batch.append(item)
            if len(batch) >= batch_size:
                yield batch
                batch = []
    if batch:
        yield batch
    if not seen_any:
        raise ValueError(f"Arquivo de entrada vazio: {input_path}")


def _iter_json_batches(
    input_path: Path,
    *,
    batch_size: int,
) -> Iterator[list[dict[str, Any]]]:
    """Lê arquivo JSON (array de objetos) via `input_path.open(...)` e emite lotes."""
    if batch_size <= 0:
        raise ValueError(f"--batch-size deve ser um inteiro positivo, recebido {batch_size}")

    with input_path.open("r", encoding="utf-8") as handle:
        stripped = handle.read().strip()
    if not stripped:
        raise ValueError(f"Arquivo de entrada vazio: {input_path}")

    parsed = json.loads(stripped)
    if not isinstance(parsed, list):
        raise ValueError(
            f"Arquivo JSON {input_path} deve conter uma lista de objetos, recebido {type(parsed).__name__}"
        )

    batch: list[dict[str, Any]] = []
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise ValueError(
                f"Elemento {idx} de {input_path} deve ser um objeto JSON, recebido {type(item).__name__}"
            )
        batch.append(item)
        if len(batch) >= batch_size:
            yield batch
            batch = []
    if batch:
        yield batch


def _iter_record_batches(
    input_path: Path,
    *,
    input_format: str,
    batch_size: int,
) -> Iterator[list[dict[str, Any]]]:
    """Itera lotes de registros no formato detectado sem carregar NDJSON inteiro em RAM."""
    if input_format == "jsonl":
        yield from _iter_ndjson_batches(input_path, batch_size=batch_size)
        return
    yield from _iter_json_batches(input_path, batch_size=batch_size)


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


class _StreamingOutputWriter:
    """Escritor incremental e atômico (fail-closed) para saída NDJSON ou JSON."""

    def __init__(self, output_path: Path | None, *, output_format: str) -> None:
        self._output_path = output_path
        self._output_format = output_format
        self._tmp_path: Path | None = None
        self._handle: IO[str] | None = None
        self._count = 0

    def __enter__(self) -> _StreamingOutputWriter:
        if self._output_path is not None:
            self._output_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_file = tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self._output_path.parent,
                prefix=f".{self._output_path.name}.",
                suffix=".tmp",
                delete=False,
            )
            self._tmp_path = Path(tmp_file.name)
            self._handle = tmp_file
        return self

    def write_record(self, record: dict[str, Any], canonical_line: str) -> None:
        if self._handle is None:
            return
        if self._output_format == "jsonl":
            self._handle.write(canonical_line + "\n")
        else:
            if self._count == 0:
                self._handle.write("[\n")
            else:
                self._handle.write(",\n")
            formatted = json.dumps(record, ensure_ascii=False, sort_keys=True, indent=2)
            indented = "\n".join(f"  {line}" for line in formatted.splitlines())
            self._handle.write(indented)
        self._count += 1

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: object,
    ) -> None:
        if self._handle is None or self._tmp_path is None or self._output_path is None:
            return
        try:
            if exc_type is None:
                if self._output_format == "json":
                    self._handle.write("[]\n" if self._count == 0 else "\n]\n")
                self._handle.flush()
                self._handle.close()
                os.replace(self._tmp_path, self._output_path)
            else:
                self._handle.close()
                self._tmp_path.unlink(missing_ok=True)
        except Exception:
            self._handle.close()
            self._tmp_path.unlink(missing_ok=True)
            raise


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
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=(
            "Tamanho máximo de cada lote processado em streaming para arquivos NDJSON/JSONL "
            f"(padrão: {DEFAULT_BATCH_SIZE})."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do CLI de varredura de retenção M6."""
    parser = build_parser()
    args = parser.parse_args(argv)

    assert "agi_core.copilot" not in sys.modules

    try:
        if args.batch_size <= 0:
            raise ValueError(
                f"--batch-size deve ser um inteiro positivo, recebido {args.batch_size}"
            )
        input_format = _detect_input_format(args.input)
        output_format = _resolve_output_format(
            args.output_format,
            input_format=input_format,
            output_path=args.output,
        )
        engine = RetentionEngine.from_registry(
            registry_path=args.registry,
            anonymization_salt=args.salt,
        )
        sweep_now: datetime | str = datetime.now(UTC) if args.now is None else args.now

        evaluated_count = 0
        retained_count = 0
        anonymized_count = 0
        purged_count = 0
        crypto_shredded_count = 0
        swept_at: str | None = None

        records_hasher = hashlib.sha256()
        records_hasher.update(b'{"records":[')
        emitted_records = 0

        with _StreamingOutputWriter(args.output, output_format=output_format) as writer:
            for batch in _iter_record_batches(
                args.input,
                input_format=input_format,
                batch_size=args.batch_size,
            ):
                batch_resulting, batch_report = engine.sweep(batch, now=sweep_now)
                if swept_at is None:
                    swept_at = batch_report.swept_at
                evaluated_count += batch_report.evaluated_count
                retained_count += batch_report.retained_count
                anonymized_count += batch_report.anonymized_count
                purged_count += batch_report.purged_count
                crypto_shredded_count += batch_report.crypto_shredded_count

                for rec in batch_resulting:
                    canonical_line = json.dumps(
                        rec,
                        ensure_ascii=False,
                        sort_keys=True,
                        separators=(",", ":"),
                    )
                    if emitted_records > 0:
                        records_hasher.update(b",")
                    records_hasher.update(canonical_line.encode("utf-8"))
                    writer.write_record(rec, canonical_line)
                    emitted_records += 1

        records_hasher.update(b"]}")
        if swept_at is None:
            _, empty_report = engine.sweep([], now=sweep_now)
            swept_at = empty_report.swept_at

        report_body: dict[str, Any] = {
            "evaluated_count": evaluated_count,
            "retained_count": retained_count,
            "anonymized_count": anonymized_count,
            "purged_count": purged_count,
            "crypto_shredded_count": crypto_shredded_count,
            "policy_sha256": engine.policy_sha256,
            "swept_at": swept_at,
        }
        report_sha256 = hashlib.sha256(canonical_json_bytes(report_body)).hexdigest()

        receipt = RetentionSweepCliReceipt(
            schema_version=M6_RETENTION_SWEEP_RECEIPT_SCHEMA_VERSION,
            milestone="M6",
            status="OK",
            registry_path=str(args.registry),
            input_format=input_format,
            output_format=output_format,
            batch_size=args.batch_size,
            evaluated_count=evaluated_count,
            retained_count=retained_count,
            anonymized_count=anonymized_count,
            purged_count=purged_count,
            crypto_shredded_count=crypto_shredded_count,
            policy_sha256=engine.policy_sha256,
            swept_at=swept_at,
            report_sha256=report_sha256,
            output_records_sha256=records_hasher.hexdigest(),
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
