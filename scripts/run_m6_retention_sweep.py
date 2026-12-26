#!/usr/bin/env python3
"""CLI determinístico de varredura de retenção, anonimização e expurgo LGPD (Marco M6).

Lê registros em streaming por lotes de NDJSON (`.jsonl`/`.ndjson`), Parquet (`.parquet`)
ou JSON legado (lista de objetos), aplica `iter_retention_sweep_batches()` contra
`docs/compliance/m6/registro-base-legal-finalidade.json` e emite recibo determinístico
de descarte/anonimização sem importar `agi_core.copilot`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import tempfile
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from agi_n1_stages.compliance import DEFAULT_COMPLIANCE_DIR, RetentionSweepReport
from agi_n1_stages.governance.retention import (
    DEFAULT_SWEEP_BATCH_SIZE,
    RetentionEngine,
    iter_retention_sweep_batches,
)
from agi_n1_stages.governance.schema import (
    canonical_json_bytes,
    canonical_json_text,
    canonicalize_json_value,
)

M6_RETENTION_SWEEP_RECEIPT_SCHEMA_VERSION = "1.0.0"
DEFAULT_REGISTRY_PATH = DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json"
DEFAULT_ANONYMIZATION_SALT = "lgpd-m6-retention-v1"
DEFAULT_BATCH_SIZE = DEFAULT_SWEEP_BATCH_SIZE
SUPPORTED_FORMATS: frozenset[str] = frozenset({"json", "jsonl", "parquet"})
PARQUET_REQUIRED_COLUMNS: tuple[str, ...] = ("activity_id", "created_at")
PARQUET_STANDARD_FIELDS: tuple[str, ...] = (
    "record_id",
    "activity_id",
    "created_at",
    "payload",
    "retention_status",
    "anonymized_at",
    "pii_commitment",
    "shredded_at",
    "shred_commitment",
)
ALLOWED_RECORD_FIELDS: frozenset[str] = frozenset(PARQUET_STANDARD_FIELDS)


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


def _import_pyarrow() -> tuple[Any, Any]:
    """Importa `pyarrow` e `pyarrow.parquet` sob demanda de forma fail-closed."""
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise ValueError(
            "Suporte colunar Parquet requer o pacote 'pyarrow' instalado no ambiente"
        ) from exc
    return pa, pq


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Constante JSON não finita proibida no CLI M6: {token!r}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves JSON duplicadas exatas ou colisões pós-normalização Unicode NFC."""
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida no CLI M6: {key!r}")
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise ValueError(
                "FAIL_CLOSED: colisão de chaves JSON pós-NFC proibida no CLI M6: "
                f"{seen_nfc[nfc_key]!r} vs {key!r}"
            )
        seen_nfc[nfc_key] = key
        result[key] = value
    return result


def _normalize_parquet_value(value: Any) -> Any:
    """Normaliza valores Arrow/Python para tipos JSON-canônicos determinísticos (UTF-8 -> NFC)."""
    if isinstance(value, datetime):
        dt = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
        return dt.isoformat().replace("+00:00", "Z")
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Valor float não finito proibido em entrada Parquet M6: {value!r}")
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"String UTF-8 inválida em entrada Parquet M6: {exc}") from exc
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_normalize_parquet_value(item) for item in value]
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for raw_k, raw_v in value.items():
            norm_k = _normalize_parquet_value(str(raw_k))
            if norm_k in normalized:
                raise ValueError(f"Colisão de chave após normalização NFC em Parquet: {norm_k!r}")
            normalized[norm_k] = _normalize_parquet_value(raw_v)
        return normalized
    return value


def _validate_record_schema(record: Mapping[str, Any], *, strict_schema: bool) -> dict[str, Any]:
    """Valida canonicalidade (UTF-8 -> NFC -> JCS, sem NaN) e semântica fechada quando strict_schema=True."""
    normalized = canonicalize_json_value(dict(record))
    assert isinstance(normalized, dict)
    if strict_schema:
        unknown_keys = sorted(set(normalized.keys()) - ALLOWED_RECORD_FIELDS)
        if unknown_keys:
            raise ValueError(
                f"Chaves não declaradas no schema M6 (--strict-schema ativo): {unknown_keys}"
            )
    return normalized


def _validate_parquet_input_schema(schema: Any, *, pa: Any, input_path: Path) -> None:
    """Valida fail-closed o schema Arrow de entrada antes de ler lotes Parquet."""
    column_names = set(schema.names)
    missing = [col for col in PARQUET_REQUIRED_COLUMNS if col not in column_names]
    if missing:
        raise ValueError(
            f"Schema Parquet inválido em {input_path}: colunas obrigatórias ausentes: "
            f"{', '.join(missing)}"
        )

    activity_type = schema.field("activity_id").type
    if pa.types.is_dictionary(activity_type):
        activity_type = activity_type.value_type
    if not (
        pa.types.is_string(activity_type)
        or pa.types.is_large_string(activity_type)
        or (hasattr(pa.types, "is_string_view") and pa.types.is_string_view(activity_type))
    ):
        raise ValueError(
            f"Schema Parquet inválido em {input_path}: coluna 'activity_id' deve ser string, "
            f"recebido {schema.field('activity_id').type}"
        )

    created_type = schema.field("created_at").type
    if pa.types.is_dictionary(created_type):
        created_type = created_type.value_type
    created_supported = (
        pa.types.is_string(created_type)
        or pa.types.is_large_string(created_type)
        or (hasattr(pa.types, "is_string_view") and pa.types.is_string_view(created_type))
        or pa.types.is_timestamp(created_type)
        or pa.types.is_integer(created_type)
        or pa.types.is_floating(created_type)
    )
    if not created_supported:
        raise ValueError(
            f"Schema Parquet inválido em {input_path}: coluna 'created_at' deve ser "
            f"string, timestamp ou numérico, recebido {schema.field('created_at').type}"
        )


def _detect_input_format(input_path: Path) -> str:
    """Detecta o formato de entrada de forma determinística e fail-closed."""
    if not input_path.is_file():
        raise ValueError(f"Arquivo de entrada ausente: {input_path}")

    suffix = input_path.suffix.lower()
    if suffix in {".jsonl", ".ndjson"}:
        return "jsonl"
    if suffix in {".parquet", ".pq"}:
        return "parquet"
    return "json"


def _iter_jsonl_records(input_path: Path) -> Iterator[dict[str, Any]]:
    """Itera registros NDJSON/JSONL linha a linha sem carregar o arquivo inteiro em RAM."""
    seen_any = False
    with input_path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            item = json.loads(
                line,
                parse_constant=_reject_non_finite_json_constant,
                object_pairs_hook=_reject_duplicate_json_keys,
            )
            if not isinstance(item, dict):
                raise ValueError(
                    f"Linha {line_no} de {input_path} deve conter um objeto JSON, "
                    f"recebido {type(item).__name__}"
                )
            seen_any = True
            yield item
    if not seen_any:
        raise ValueError(f"Arquivo de entrada vazio: {input_path}")


def _iter_parquet_records(input_path: Path, *, batch_size: int) -> Iterator[dict[str, Any]]:
    """Itera registros de arquivo Parquet em lotes via PyArrow com validação fail-closed."""
    pa, pq = _import_pyarrow()
    try:
        parquet_file = pq.ParquetFile(input_path)
    except Exception as exc:  # noqa: BLE001 - falha fechada em Parquet corrompido
        raise ValueError(f"Arquivo Parquet inválido {input_path}: {exc}") from exc

    _validate_parquet_input_schema(parquet_file.schema_arrow, pa=pa, input_path=input_path)
    if parquet_file.metadata is None or parquet_file.metadata.num_rows == 0:
        raise ValueError(f"Arquivo de entrada vazio: {input_path}")

    for record_batch in parquet_file.iter_batches(batch_size=batch_size):
        for row in record_batch.to_pylist():
            yield {str(k): _normalize_parquet_value(v) for k, v in row.items()}


def _iter_json_array_records(input_path: Path) -> Iterator[dict[str, Any]]:
    """Itera registros de arquivo JSON array legado sem usar `read_text()`."""
    with input_path.open("r", encoding="utf-8") as fh:
        first_chunk = fh.read(1)
        if not first_chunk:
            raise ValueError(f"Arquivo de entrada vazio: {input_path}")
        fh.seek(0)
        parsed = json.load(
            fh,
            parse_constant=_reject_non_finite_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )

    if not isinstance(parsed, list):
        raise ValueError(
            f"Arquivo JSON {input_path} deve conter uma lista de objetos, "
            f"recebido {type(parsed).__name__}"
        )
    for idx, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise ValueError(
                f"Elemento {idx} de {input_path} deve ser um objeto JSON, "
                f"recebido {type(item).__name__}"
            )
        yield item


def _iter_input_records(
    input_path: Path,
    *,
    batch_size: int,
) -> tuple[Iterator[dict[str, Any]], str]:
    """Retorna iterador streaming de registros e o formato de entrada detectado."""
    input_format = _detect_input_format(input_path)
    if input_format == "jsonl":
        return _iter_jsonl_records(input_path), input_format
    if input_format == "parquet":
        return _iter_parquet_records(input_path, batch_size=batch_size), input_format
    return _iter_json_array_records(input_path), input_format


def _resolve_output_format(
    requested: str,
    *,
    input_format: str,
    output_path: Path | None,
) -> str:
    if requested in SUPPORTED_FORMATS:
        return requested
    if output_path is not None:
        suffix = output_path.suffix.lower()
        if suffix in {".jsonl", ".ndjson"}:
            return "jsonl"
        if suffix in {".parquet", ".pq"}:
            return "parquet"
        if suffix == ".json":
            return "json"
    return input_format


def _build_parquet_output_schema(pa: Any) -> Any:
    """Retorna o schema Arrow canônico explícito de saída para arquivos Parquet M6."""
    return pa.schema(
        [
            pa.field("record_id", pa.string(), nullable=True),
            pa.field("activity_id", pa.string(), nullable=False),
            pa.field("created_at", pa.string(), nullable=False),
            pa.field("payload", pa.string(), nullable=True),
            pa.field("retention_status", pa.string(), nullable=True),
            pa.field("anonymized_at", pa.string(), nullable=True),
            pa.field("pii_commitment", pa.string(), nullable=True),
            pa.field("shredded_at", pa.string(), nullable=True),
            pa.field("shred_commitment", pa.string(), nullable=True),
            pa.field("extra_json", pa.string(), nullable=True),
        ]
    )


def _stringify_optional_field(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return str(canonicalize_json_value(value))
    return canonical_json_text(value)


def _project_record_to_parquet_row(
    record: Mapping[str, Any],
    *,
    strict_schema: bool = True,
) -> dict[str, str | None]:
    """Projeta um registro resultante para o schema Arrow canônico de saída."""
    normalized = _validate_record_schema(record, strict_schema=strict_schema)
    row: dict[str, str | None] = {
        "record_id": _stringify_optional_field(normalized.get("record_id")),
        "activity_id": str(normalized["activity_id"]),
        "created_at": str(normalized["created_at"]),
        "payload": _stringify_optional_field(normalized.get("payload")),
        "retention_status": _stringify_optional_field(normalized.get("retention_status")),
        "anonymized_at": _stringify_optional_field(normalized.get("anonymized_at")),
        "pii_commitment": _stringify_optional_field(normalized.get("pii_commitment")),
        "shredded_at": _stringify_optional_field(normalized.get("shredded_at")),
        "shred_commitment": _stringify_optional_field(normalized.get("shred_commitment")),
        "extra_json": None,
    }
    extras = {k: v for k, v in normalized.items() if k not in ALLOWED_RECORD_FIELDS}
    if extras:
        row["extra_json"] = canonical_json_text(extras)
    return row


class _IncrementalCanonicalRecordsHasher:
    """Calcula SHA-256 canônico incremental de registros sem manter lista completa em RAM."""

    def __init__(self) -> None:
        self._hasher = hashlib.sha256(b'{"records":[')
        self._count = 0

    def update(self, record: Mapping[str, Any]) -> None:
        if self._count > 0:
            self._hasher.update(b",")
        self._hasher.update(canonical_json_bytes(dict(record)))
        self._count += 1

    def hexdigest(self) -> str:
        final_hasher = self._hasher.copy()
        final_hasher.update(b"]}")
        return final_hasher.hexdigest()


class _IncrementalRecordWriter:
    """Escritor incremental e atômico (fail-closed) para NDJSON, Parquet (Arrow) e JSON legado."""

    def __init__(
        self,
        *,
        output_path: Path,
        output_format: str,
        strict_schema: bool = True,
    ) -> None:
        if output_format not in SUPPORTED_FORMATS:
            raise ValueError(f"output_format não suportado: {output_format!r}")
        self._output_path = output_path
        self._output_format = output_format
        self._tmp_path: Path | None = None
        self._strict_schema = strict_schema
        self._file: IO[str] | None = None
        self._parquet_writer: Any = None
        self._parquet_schema: Any = None
        self._pa: Any = None
        self._written_count = 0

    def __enter__(self) -> _IncrementalRecordWriter:
        self._output_path.parent.mkdir(parents=True, exist_ok=True)
        if self._output_format == "parquet":
            pa, pq = _import_pyarrow()
            self._pa = pa
            self._parquet_schema = _build_parquet_output_schema(pa)
            with tempfile.NamedTemporaryFile(
                dir=self._output_path.parent,
                prefix=f".{self._output_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                self._tmp_path = Path(tmp_file.name)
            try:
                self._parquet_writer = pq.ParquetWriter(
                    self._tmp_path,
                    self._parquet_schema,
                )
            except Exception:
                self._tmp_path.unlink(missing_ok=True)
                self._tmp_path = None
                raise
        else:
            tmp_text = tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=self._output_path.parent,
                prefix=f".{self._output_path.name}.",
                suffix=".tmp",
                delete=False,
            )
            self._tmp_path = Path(tmp_text.name)
            self._file = tmp_text
        return self

    def write_batch(self, records: list[dict[str, Any]]) -> None:
        if not records:
            return
        if self._output_format == "jsonl":
            assert self._file is not None
            for rec in records:
                validated = _validate_record_schema(rec, strict_schema=self._strict_schema)
                self._file.write(canonical_json_text(validated) + "\n")
                self._written_count += 1
            return
        if self._output_format == "json":
            assert self._file is not None
            for rec in records:
                validated = _validate_record_schema(rec, strict_schema=self._strict_schema)
                if self._written_count == 0:
                    self._file.write("[\n")
                else:
                    self._file.write(",\n")
                serialized = json.dumps(
                    validated,
                    ensure_ascii=False,
                    sort_keys=False,
                    indent=2,
                    allow_nan=False,
                )
                indented = "\n".join(f"  {line}" for line in serialized.splitlines())
                self._file.write(indented)
                self._written_count += 1
            return
        if self._output_format == "parquet":
            assert self._parquet_writer is not None
            assert self._pa is not None
            rows = [
                _project_record_to_parquet_row(rec, strict_schema=self._strict_schema)
                for rec in records
            ]
            table = self._pa.Table.from_pylist(rows, schema=self._parquet_schema)
            self._parquet_writer.write_table(table)
            self._written_count += len(rows)

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        committed = False
        try:
            if exc_type is None:
                if self._output_format == "json" and self._file is not None:
                    if self._written_count == 0:
                        self._file.write("[]\n")
                    else:
                        self._file.write("\n]\n")
                elif self._output_format == "parquet" and self._parquet_writer is not None:
                    if self._written_count == 0:
                        empty_table = self._pa.Table.from_pylist([], schema=self._parquet_schema)
                        self._parquet_writer.write_table(empty_table)
                if self._file is not None:
                    self._file.flush()
                    self._file.close()
                    self._file = None
                if self._parquet_writer is not None:
                    self._parquet_writer.close()
                    self._parquet_writer = None
                if self._tmp_path is not None:
                    os.replace(self._tmp_path, self._output_path)
                    committed = True
        finally:
            if self._file is not None:
                self._file.close()
                self._file = None
            if self._parquet_writer is not None:
                self._parquet_writer.close()
                self._parquet_writer = None
            if not committed and self._tmp_path is not None:
                self._tmp_path.unlink(missing_ok=True)
            self._tmp_path = None


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI para a varredura de retenção LGPD M6."""
    parser = argparse.ArgumentParser(
        description=(
            "Executa varredura determinística em streaming de retenção, anonimização e expurgo "
            "LGPD (Marco M6) contra docs/compliance/m6/registro-base-legal-finalidade.json."
        )
    )
    parser.add_argument(
        "--input",
        required=True,
        type=Path,
        help=(
            "Caminho do arquivo de entrada em formato NDJSON/JSONL (`.jsonl`/`.ndjson`), "
            "Parquet (`.parquet`) ou JSON array legado (`.json`)."
        ),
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
        choices=("auto", "json", "jsonl", "parquet"),
        default="auto",
        help="Formato de serialização do arquivo --output (padrão: auto).",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=DEFAULT_BATCH_SIZE,
        help=f"Quantidade de registros processados por lote em streaming (padrão: {DEFAULT_BATCH_SIZE}).",
    )
    parser.add_argument(
        "--strict-schema",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Rejeita em modo fail-closed chaves não declaradas no schema M6 "
            "na ingestão e projeção Parquet/NDJSON/JSON (padrão: ativo)."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do CLI de varredura de retenção M6."""
    parser = build_parser()
    args = parser.parse_args(argv)

    assert "agi_core.copilot" not in sys.modules

    try:
        if isinstance(args.batch_size, bool) or args.batch_size < 1:
            raise ValueError(f"--batch-size deve ser inteiro >= 1, recebido: {args.batch_size!r}")

        records_iter, input_format = _iter_input_records(
            args.input,
            batch_size=args.batch_size,
        )
        validated_records_iter = (
            _validate_record_schema(rec, strict_schema=args.strict_schema) for rec in records_iter
        )
        output_format = _resolve_output_format(
            args.output_format,
            input_format=input_format,
            output_path=args.output,
        )

        hasher = _IncrementalCanonicalRecordsHasher()
        report: RetentionSweepReport | None = None

        batches = iter_retention_sweep_batches(
            validated_records_iter,
            batch_size=args.batch_size,
            registry_path=args.registry,
            now=args.now,
            anonymization_salt=args.salt,
        )

        if args.output is not None:
            with _IncrementalRecordWriter(
                output_path=args.output,
                output_format=output_format,
                strict_schema=args.strict_schema,
            ) as writer:
                for batch in batches:
                    for rec in batch.records:
                        hasher.update(rec)
                    writer.write_batch(batch.records)
                    report = batch.cumulative_report
        else:
            for batch in batches:
                for rec in batch.records:
                    hasher.update(rec)
                report = batch.cumulative_report

        if report is None:
            _, report = RetentionEngine.from_registry(
                registry_path=args.registry,
                anonymization_salt=args.salt,
            ).sweep([], now=args.now)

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
            output_records_sha256=hasher.hexdigest(),
            batch_size=args.batch_size,
        )
        serialized_receipt = canonical_json_text(receipt.to_dict())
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
