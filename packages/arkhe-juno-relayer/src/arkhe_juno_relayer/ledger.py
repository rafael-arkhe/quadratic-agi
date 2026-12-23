"""Interface e contrato do ledger de efeitos idempotente do `arkhe-juno-relayer`.

Define a máquina de estados explícita (`PREPARED -> BROADCASTED -> CONFIRMED |
RECONCILIATION_REQUIRED`), a derivação determinística da chave de idempotência
(`sha256(receipt_digest || chain_id || contract_addr)`) e o protocolo `EffectLedger`.
"""

from __future__ import annotations

import hashlib
import math
import sqlite3
import threading
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

REDACTED_AFTER_TTL_MARKER: str = "[REDACTED_AFTER_TTL]"


def _redact_payload_after_ttl(value: str) -> str:
    """Substitui payload sensível expirado por marcador determinístico + SHA-256."""
    if value.startswith(REDACTED_AFTER_TTL_MARKER):
        return value
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"{REDACTED_AFTER_TTL_MARKER}:sha256:{digest}"


class AnchorEffectState(StrEnum):
    """Estados canônicos do ciclo de vida de uma ancoragem no ledger de efeitos."""

    PREPARED = "PREPARED"
    BROADCASTED = "BROADCASTED"
    CONFIRMED = "CONFIRMED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"


@dataclass(frozen=True)
class EffectRecord:
    """Registro persistido de um efeito de ancoragem indexado por `idempotency_key`."""

    idempotency_key: str
    receipt_hash: str
    source_chain: str
    chain_id: str
    contract_addr: str
    state: AnchorEffectState
    tx_hash: str | None = None
    juno_sequence: int | None = None
    juno_mmr_root: str | None = None
    reason_code: str | None = None
    details: str = ""
    created_at: float = 0.0
    updated_at: float = 0.0


@dataclass(frozen=True)
class LedgerScrubReceipt:
    """Recibo determinístico do expurgo de payloads terminais após o prazo de retenção (TTL)."""

    scrubbed_rows: int
    scrubbed_fields: int
    cutoff_epoch: float
    now_epoch: float
    max_age_seconds: float
    redacted_marker: str = REDACTED_AFTER_TTL_MARKER

    def __post_init__(self) -> None:
        if (
            isinstance(self.scrubbed_rows, bool)
            or not isinstance(self.scrubbed_rows, int)
            or self.scrubbed_rows < 0
        ):
            raise ValueError("scrubbed_rows deve ser inteiro >= 0.")
        if (
            isinstance(self.scrubbed_fields, bool)
            or not isinstance(self.scrubbed_fields, int)
            or self.scrubbed_fields < 0
        ):
            raise ValueError("scrubbed_fields deve ser inteiro >= 0.")
        if (
            isinstance(self.max_age_seconds, bool)
            or not isinstance(self.max_age_seconds, (int, float))
            or not math.isfinite(self.max_age_seconds)
            or self.max_age_seconds < 0
        ):
            raise ValueError("max_age_seconds deve ser finito e >= 0.")
        if (
            isinstance(self.now_epoch, bool)
            or not isinstance(self.now_epoch, (int, float))
            or not math.isfinite(self.now_epoch)
        ):
            raise ValueError("now_epoch deve ser finito.")
        if (
            isinstance(self.cutoff_epoch, bool)
            or not isinstance(self.cutoff_epoch, (int, float))
            or not math.isfinite(self.cutoff_epoch)
        ):
            raise ValueError("cutoff_epoch deve ser finito.")
        if not isinstance(self.redacted_marker, str) or not self.redacted_marker.strip():
            raise ValueError("redacted_marker deve ser uma string não vazia.")


@dataclass(frozen=True)
class RelayerLedgerPurgeReceipt:
    """Recibo auditável da purga transacional de efeitos `CONFIRMED` expirados no relayer."""

    purged_effects: int
    cutoff_epoch: float
    executed_at_epoch: float
    max_age_seconds: float
    preserved_non_terminal: int = 0

    def __post_init__(self) -> None:
        for field_name, value in (
            ("purged_effects", self.purged_effects),
            ("preserved_non_terminal", self.preserved_non_terminal),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(
                    f"FAIL_CLOSED: {field_name} no RelayerLedgerPurgeReceipt deve ser inteiro >= 0"
                )
        if (
            isinstance(self.max_age_seconds, bool)
            or not isinstance(self.max_age_seconds, (int, float))
            or not math.isfinite(self.max_age_seconds)
            or self.max_age_seconds <= 0.0
        ):
            raise ValueError(
                "FAIL_CLOSED: max_age_seconds no RelayerLedgerPurgeReceipt deve ser finito e > 0"
            )
        if (
            isinstance(self.executed_at_epoch, bool)
            or not isinstance(self.executed_at_epoch, (int, float))
            or not math.isfinite(self.executed_at_epoch)
            or self.executed_at_epoch < 0.0
        ):
            raise ValueError(
                "FAIL_CLOSED: executed_at_epoch no RelayerLedgerPurgeReceipt deve ser finito e >= 0"
            )
        if (
            isinstance(self.cutoff_epoch, bool)
            or not isinstance(self.cutoff_epoch, (int, float))
            or not math.isfinite(self.cutoff_epoch)
        ):
            raise ValueError(
                "FAIL_CLOSED: cutoff_epoch no RelayerLedgerPurgeReceipt deve ser número finito"
            )


def compute_idempotency_key(
    *,
    receipt_digest: bytes | str,
    chain_id: str,
    contract_addr: str,
) -> str:
    """Calcula `sha256(receipt_digest || chain_id || contract_addr)` em hex minúsculo."""
    if isinstance(receipt_digest, str):
        clean_digest = receipt_digest.strip()
        if not clean_digest:
            raise ValueError("receipt_digest deve ser não vazio.")
        digest_bytes = clean_digest.encode("utf-8")
    elif isinstance(receipt_digest, (bytes, bytearray)):
        digest_bytes = bytes(receipt_digest)
        if not digest_bytes:
            raise ValueError("receipt_digest deve ser não vazio.")
    else:
        raise TypeError("receipt_digest deve ser bytes ou str.")

    if not isinstance(chain_id, str) or not chain_id.strip():
        raise ValueError("chain_id deve ser uma string não vazia.")
    if not isinstance(contract_addr, str) or not contract_addr.strip():
        raise ValueError("contract_addr deve ser uma string não vazia.")

    hasher = hashlib.sha256()
    hasher.update(digest_bytes)
    hasher.update(b"||")
    hasher.update(chain_id.strip().encode("utf-8"))
    hasher.update(b"||")
    hasher.update(contract_addr.strip().encode("utf-8"))
    return hasher.hexdigest()


@runtime_checkable
class EffectLedger(Protocol):
    """Protocolo do ledger de efeitos idempotente persistido para ancoragem de recibos."""

    def reserve(
        self,
        *,
        idempotency_key: str,
        receipt_hash: str,
        source_chain: str,
        chain_id: str,
        contract_addr: str,
    ) -> tuple[EffectRecord, bool]:
        """Reserva atomicamente o efeito em estado `PREPARED`.

        Retorna `(registro, created)`, onde `created=True` indica nova reserva e
        `created=False` retorna o registro já persistido sem sobrescrevê-lo.
        """
        ...

    def mark_broadcasted(
        self,
        idempotency_key: str,
        *,
        tx_hash: str | None = None,
        details: str = "",
    ) -> EffectRecord:
        """Transiciona o efeito para `BROADCASTED` após submissão à rede Juno."""
        ...

    def mark_confirmed(
        self,
        idempotency_key: str,
        *,
        tx_hash: str | None = None,
        juno_sequence: int | None = None,
        juno_mmr_root: str | None = None,
        details: str = "",
    ) -> EffectRecord:
        """Transiciona o efeito para o estado terminal `CONFIRMED`."""
        ...

    def mark_reconciliation_required(
        self,
        idempotency_key: str,
        *,
        reason_code: str | None = None,
        details: str = "",
        tx_hash: str | None = None,
    ) -> EffectRecord:
        """Marca o efeito como `RECONCILIATION_REQUIRED` para checagem on-chain obrigatória."""
        ...

    def list_pending_reconciliation(self) -> list[EffectRecord]:
        """Lista todos os efeitos pendentes de reconciliação (`RECONCILIATION_REQUIRED`)."""
        ...

    def scrub_expired_terminal_payloads(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerScrubReceipt:
        """Redata `details` de efeitos terminais (`CONFIRMED`) expirados sem remover linhas."""
        ...

    def purge_expired_terminal(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> RelayerLedgerPurgeReceipt:
        """Remove atomicamente efeitos terminais (`CONFIRMED`) expirados preservando estados ativos."""
        ...


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS anchor_effects (
    idempotency_key TEXT PRIMARY KEY,
    receipt_hash TEXT NOT NULL,
    source_chain TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    contract_addr TEXT NOT NULL,
    state TEXT NOT NULL CHECK (
        state IN ('PREPARED', 'BROADCASTED', 'CONFIRMED', 'RECONCILIATION_REQUIRED')
    ),
    tx_hash TEXT,
    juno_sequence INTEGER,
    juno_mmr_root TEXT,
    reason_code TEXT,
    details TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_anchor_effects_state
    ON anchor_effects(state);
CREATE INDEX IF NOT EXISTS idx_anchor_effects_dest_state
    ON anchor_effects(chain_id, contract_addr, state);
CREATE INDEX IF NOT EXISTS idx_anchor_effects_state_updated
    ON anchor_effects(state, updated_at);
"""

_SELECT_COLUMNS = (
    "idempotency_key, receipt_hash, source_chain, chain_id, contract_addr, "
    "state, tx_hash, juno_sequence, juno_mmr_root, reason_code, details, "
    "created_at, updated_at"
)


def _row_to_record(row: sqlite3.Row | tuple[Any, ...]) -> EffectRecord:
    return EffectRecord(
        idempotency_key=str(row[0]),
        receipt_hash=str(row[1]),
        source_chain=str(row[2]),
        chain_id=str(row[3]),
        contract_addr=str(row[4]),
        state=AnchorEffectState(str(row[5])),
        tx_hash=str(row[6]) if row[6] is not None else None,
        juno_sequence=int(row[7]) if row[7] is not None else None,
        juno_mmr_root=str(row[8]) if row[8] is not None else None,
        reason_code=str(row[9]) if row[9] is not None else None,
        details=str(row[10]) if row[10] is not None else "",
        created_at=float(row[11]),
        updated_at=float(row[12]),
    )


class SqliteEffectLedger:
    """Implementação atômica em SQLite com modo WAL do protocolo `EffectLedger`."""

    def __init__(self, db_path: str | Path) -> None:
        self._raw_path = str(db_path)
        self._is_memory = self._raw_path == ":memory:" or self._raw_path.startswith("file::memory:")
        if not self._is_memory:
            path = Path(self._raw_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            self.db_path: str | Path = path
        else:
            self.db_path = self._raw_path

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._raw_path,
            timeout=5.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._configure_connection()

    def _configure_connection(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout=5000;")
            if not self._is_memory:
                self._conn.execute("PRAGMA journal_mode=WAL;")
                self._conn.execute("PRAGMA synchronous=FULL;")
            self._conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        """Fecha a conexão SQLite subjacente."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> SqliteEffectLedger:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def get(self, idempotency_key: str) -> EffectRecord | None:
        """Consulta um registro pelo `idempotency_key` ou retorna `None`."""
        with self._lock:
            cur = self._conn.execute(
                f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                (idempotency_key,),
            )
            row = cur.fetchone()
            return _row_to_record(row) if row is not None else None

    def reserve(
        self,
        *,
        idempotency_key: str,
        receipt_hash: str,
        source_chain: str,
        chain_id: str,
        contract_addr: str,
    ) -> tuple[EffectRecord, bool]:
        """Reserva atomicamente um novo efeito em `PREPARED` ou retorna o existente."""
        if not idempotency_key or not idempotency_key.strip():
            raise ValueError("idempotency_key deve ser uma string não vazia.")
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    INSERT OR IGNORE INTO anchor_effects (
                        idempotency_key,
                        receipt_hash,
                        source_chain,
                        chain_id,
                        contract_addr,
                        state,
                        details,
                        created_at,
                        updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)
                    """,
                    (
                        idempotency_key,
                        receipt_hash,
                        source_chain,
                        chain_id,
                        contract_addr,
                        AnchorEffectState.PREPARED.value,
                        now,
                        now,
                    ),
                )
                created = cur.rowcount == 1
                row = self._conn.execute(
                    f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            assert row is not None
            return _row_to_record(row), created

    def mark_broadcasted(
        self,
        idempotency_key: str,
        *,
        tx_hash: str | None = None,
        details: str = "",
    ) -> EffectRecord:
        """Transiciona `PREPARED` ou `RECONCILIATION_REQUIRED` para `BROADCASTED`."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"efeito não encontrado no ledger: {idempotency_key}")
                current = _row_to_record(row)
                if current.state == AnchorEffectState.CONFIRMED:
                    raise ValueError(
                        f"transição inválida: efeito {idempotency_key} já está CONFIRMED"
                    )
                self._conn.execute(
                    """
                    UPDATE anchor_effects
                    SET state = ?,
                        tx_hash = COALESCE(?, tx_hash),
                        reason_code = NULL,
                        details = ?,
                        updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (
                        AnchorEffectState.BROADCASTED.value,
                        tx_hash,
                        details,
                        now,
                        idempotency_key,
                    ),
                )
                updated_row = self._conn.execute(
                    f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            assert updated_row is not None
            return _row_to_record(updated_row)

    def mark_confirmed(
        self,
        idempotency_key: str,
        *,
        tx_hash: str | None = None,
        juno_sequence: int | None = None,
        juno_mmr_root: str | None = None,
        details: str = "",
    ) -> EffectRecord:
        """Transiciona o efeito para o estado terminal `CONFIRMED`."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"efeito não encontrado no ledger: {idempotency_key}")
                self._conn.execute(
                    """
                    UPDATE anchor_effects
                    SET state = ?,
                        tx_hash = COALESCE(?, tx_hash),
                        juno_sequence = COALESCE(?, juno_sequence),
                        juno_mmr_root = COALESCE(?, juno_mmr_root),
                        reason_code = NULL,
                        details = CASE WHEN ? != '' THEN ? ELSE details END,
                        updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (
                        AnchorEffectState.CONFIRMED.value,
                        tx_hash,
                        juno_sequence,
                        juno_mmr_root,
                        details,
                        details,
                        now,
                        idempotency_key,
                    ),
                )
                updated_row = self._conn.execute(
                    f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            assert updated_row is not None
            return _row_to_record(updated_row)

    def mark_reconciliation_required(
        self,
        idempotency_key: str,
        *,
        reason_code: str | None = None,
        details: str = "",
        tx_hash: str | None = None,
    ) -> EffectRecord:
        """Transiciona o efeito para `RECONCILIATION_REQUIRED`."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"efeito não encontrado no ledger: {idempotency_key}")
                current = _row_to_record(row)
                if current.state == AnchorEffectState.CONFIRMED:
                    raise ValueError(
                        f"transição inválida: efeito {idempotency_key} já está CONFIRMED"
                    )
                self._conn.execute(
                    """
                    UPDATE anchor_effects
                    SET state = ?,
                        tx_hash = COALESCE(?, tx_hash),
                        reason_code = COALESCE(?, reason_code),
                        details = ?,
                        updated_at = ?
                    WHERE idempotency_key = ?
                    """,
                    (
                        AnchorEffectState.RECONCILIATION_REQUIRED.value,
                        tx_hash,
                        reason_code,
                        details,
                        now,
                        idempotency_key,
                    ),
                )
                updated_row = self._conn.execute(
                    f"SELECT {_SELECT_COLUMNS} FROM anchor_effects WHERE idempotency_key = ?",
                    (idempotency_key,),
                ).fetchone()
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            assert updated_row is not None
            return _row_to_record(updated_row)

    def mark_incomplete_for_reconciliation(
        self,
        *,
        chain_id: str | None = None,
        contract_addr: str | None = None,
        details: str = "reinício após crash entre PREPARED e confirmação on-chain",
    ) -> list[EffectRecord]:
        """Promove efeitos em `PREPARED` ou `BROADCASTED` para `RECONCILIATION_REQUIRED`."""
        now = time.time()
        clauses = ["state IN (?, ?)"]
        params: list[object] = [
            AnchorEffectState.PREPARED.value,
            AnchorEffectState.BROADCASTED.value,
        ]
        if chain_id is not None:
            clauses.append("chain_id = ?")
            params.append(chain_id)
        if contract_addr is not None:
            clauses.append("contract_addr = ?")
            params.append(contract_addr)
        where_sql = " AND ".join(clauses)

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    f"SELECT idempotency_key FROM anchor_effects WHERE {where_sql} "
                    "ORDER BY created_at ASC, idempotency_key ASC",
                    tuple(params),
                ).fetchall()
                keys = [str(r[0]) for r in rows]
                if keys:
                    placeholders = ",".join("?" for _ in keys)
                    self._conn.execute(
                        f"""
                        UPDATE anchor_effects
                        SET state = ?,
                            details = CASE WHEN details = '' THEN ? ELSE details || '; ' || ? END,
                            updated_at = ?
                        WHERE idempotency_key IN ({placeholders})
                        """,
                        (
                            AnchorEffectState.RECONCILIATION_REQUIRED.value,
                            details,
                            details,
                            now,
                            *keys,
                        ),
                    )
                    updated_rows = self._conn.execute(
                        f"SELECT {_SELECT_COLUMNS} FROM anchor_effects "
                        f"WHERE idempotency_key IN ({placeholders}) "
                        "ORDER BY created_at ASC, idempotency_key ASC",
                        tuple(keys),
                    ).fetchall()
                else:
                    updated_rows = []
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            return [_row_to_record(r) for r in updated_rows]

    def list_pending_reconciliation(self) -> list[EffectRecord]:
        """Lista efeitos no estado `RECONCILIATION_REQUIRED` ordenados por criação."""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_SELECT_COLUMNS} FROM anchor_effects "
                "WHERE state = ? ORDER BY created_at ASC, idempotency_key ASC",
                (AnchorEffectState.RECONCILIATION_REQUIRED.value,),
            ).fetchall()
            return [_row_to_record(r) for r in rows]

    def scrub_expired_terminal_payloads(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerScrubReceipt:
        """Redata `details` de efeitos `CONFIRMED` expirados sem deletar linhas de idempotência."""
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or not math.isfinite(max_age_seconds)
            or max_age_seconds < 0
        ):
            raise ValueError("max_age_seconds deve ser finito e >= 0.")
        effective_now = time.time() if now_epoch is None else now_epoch
        if (
            isinstance(effective_now, bool)
            or not isinstance(effective_now, (int, float))
            or not math.isfinite(effective_now)
            or effective_now < 0
        ):
            raise ValueError("now_epoch deve ser finito e >= 0.")
        cutoff_epoch = float(effective_now) - float(max_age_seconds)

        scrubbed_rows = 0
        scrubbed_fields = 0
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    """
                    SELECT idempotency_key, details
                    FROM anchor_effects
                    WHERE state = ? AND updated_at <= ?
                    """,
                    (AnchorEffectState.CONFIRMED.value, cutoff_epoch),
                ).fetchall()
                for row in rows:
                    key = str(row[0])
                    raw_details = str(row[1]) if row[1] is not None else ""
                    if raw_details and not raw_details.startswith(REDACTED_AFTER_TTL_MARKER):
                        redacted = _redact_payload_after_ttl(raw_details)
                        self._conn.execute(
                            "UPDATE anchor_effects SET details = ? WHERE idempotency_key = ?",
                            (redacted, key),
                        )
                        scrubbed_rows += 1
                        scrubbed_fields += 1
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

        return LedgerScrubReceipt(
            scrubbed_rows=scrubbed_rows,
            scrubbed_fields=scrubbed_fields,
            cutoff_epoch=cutoff_epoch,
            now_epoch=float(effective_now),
            max_age_seconds=float(max_age_seconds),
        )

    def purge_expired_terminal(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> RelayerLedgerPurgeReceipt:
        """Expurga atomicamente apenas efeitos `CONFIRMED` expirados (`updated_at <= cutoff`).

        Garantias fail-closed:
        - Rejeita `max_age_seconds` não finito ou `<= 0` e `now_epoch` não finito ou `< 0`.
        - Jamais toca registros em `PREPARED`, `BROADCASTED` ou `RECONCILIATION_REQUIRED`.
        """
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or not math.isfinite(max_age_seconds)
            or max_age_seconds <= 0.0
        ):
            raise ValueError(
                "FAIL_CLOSED: max_age_seconds deve ser número finito > 0 para purga do ledger"
            )
        if now_epoch is None:
            effective_now = time.time()
        else:
            if (
                isinstance(now_epoch, bool)
                or not isinstance(now_epoch, (int, float))
                or not math.isfinite(now_epoch)
                or now_epoch < 0.0
            ):
                raise ValueError(
                    "FAIL_CLOSED: now_epoch deve ser número finito >= 0 para purga do ledger"
                )
            effective_now = float(now_epoch)

        ttl_seconds = float(max_age_seconds)
        cutoff_epoch = effective_now - ttl_seconds

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    """
                    DELETE FROM anchor_effects
                    WHERE state = ? AND updated_at <= ?
                    """,
                    (AnchorEffectState.CONFIRMED.value, cutoff_epoch),
                )
                purged_effects = max(0, int(cur.rowcount))
                preserved_row = self._conn.execute(
                    """
                    SELECT COUNT(*)
                    FROM anchor_effects
                    WHERE state != ?
                    """,
                    (AnchorEffectState.CONFIRMED.value,),
                ).fetchone()
                preserved_non_terminal = int(preserved_row[0]) if preserved_row is not None else 0
                self._conn.execute("COMMIT")
            except BaseException:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            return RelayerLedgerPurgeReceipt(
                purged_effects=purged_effects,
                cutoff_epoch=cutoff_epoch,
                executed_at_epoch=effective_now,
                max_age_seconds=ttl_seconds,
                preserved_non_terminal=preserved_non_terminal,
            )
