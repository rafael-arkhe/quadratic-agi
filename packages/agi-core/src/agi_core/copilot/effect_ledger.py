"""Contrato e protocolo do Effect Ledger idempotente no acoplamento proposta -> HumanDecision.

Reutiliza diretamente o schema canônico cross-language v1 (`arkhe.effect-ledger.v1`)
estabelecido em `agi_core.receipt_kernel`, evitando duplicação de enums ou máquinas
de estado paralelas.
"""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol, runtime_checkable

from agi_core.copilot.schemas import ZERO_BYTES32, HumanDecision, OnChainReceipt
from agi_core.receipt_kernel import (
    CANONICAL_EFFECT_TRANSITIONS,
    EFFECT_LEDGER_SCHEMA_VERSION,
    EffectLedgerError,
    EffectLedgerState,
    EffectLedgerTransitionRecord,
    parse_effect_ledger_transition_json,
    parse_effect_state,
    serialize_effect_ledger_transition_json,
    validate_effect_transition,
)

COPILOT_IDEMPOTENCY_DOMAIN: bytes = b"ARKHE:COPILOT:EFFECT_LEDGER:IDEMPOTENCY:v1\x00"
REDACTED_AFTER_TTL_MARKER: str = "[REDACTED_AFTER_TTL]"

ALLOWED_EFFECT_TRANSITIONS: frozenset[tuple[EffectLedgerState, EffectLedgerState]] = frozenset(
    CANONICAL_EFFECT_TRANSITIONS
) | {(EffectLedgerState.PREPARE, EffectLedgerState.RECONCILIATION_REQUIRED)}


def _redact_payload_after_ttl(value: str) -> str:
    """Substitui payload sensível expirado por marcador determinístico + SHA-256."""
    if value.startswith(REDACTED_AFTER_TTL_MARKER):
        return value
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
    return f"{REDACTED_AFTER_TTL_MARKER}:sha256:{digest}"


def derive_operation_id(idempotency_key: str) -> str:
    """Deriva o `operation_id` canônico (64 hex minúsculos) a partir da `idempotency_key`."""
    if not isinstance(idempotency_key, str) or not idempotency_key.strip():
        raise EffectLedgerError(
            "FAIL_CLOSED: idempotency_key deve ser string não vazia para o Effect Ledger"
        )
    normalized = idempotency_key.strip()
    return hashlib.sha256(COPILOT_IDEMPOTENCY_DOMAIN + normalized.encode("utf-8")).hexdigest()


class EffectReservationStatus(StrEnum):
    """Resultado determinístico da tentativa de reserva por `idempotency_key`."""

    RESERVED = "RESERVED"
    REPLAY_COMMITTED = "REPLAY_COMMITTED"
    REPLAY_COMPENSATED = "REPLAY_COMPENSATED"
    BLOCKED_RECONCILIATION_REQUIRED = "BLOCKED_RECONCILIATION_REQUIRED"
    BLOCKED_IN_FLIGHT = "BLOCKED_IN_FLIGHT"


@dataclass(frozen=True)
class ProposalEffectRecord:
    """Registro persistido de efeito vinculando proposta do copiloto a `HumanDecision`."""

    idempotency_key: str
    operation_id: str
    proposal_id: str
    proposal_hash: str
    gate_address: str
    state: EffectLedgerState
    fence: int
    forwarded_to_attendant: bool
    receipt: OnChainReceipt | None = None
    human_decision: HumanDecision | None = None
    reason: str | None = None
    transitions: tuple[EffectLedgerTransitionRecord, ...] = ()
    schema_version: str = EFFECT_LEDGER_SCHEMA_VERSION
    created_at_epoch: float = 0.0
    updated_at_epoch: float = 0.0

    def __post_init__(self) -> None:
        if not isinstance(self.idempotency_key, str) or not self.idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        if self.schema_version != EFFECT_LEDGER_SCHEMA_VERSION:
            raise EffectLedgerError(
                "FAIL_CLOSED: schema_version divergente no registro do Effect Ledger: "
                f"esperado {EFFECT_LEDGER_SCHEMA_VERSION!r}, recebido {self.schema_version!r}"
            )
        if isinstance(self.fence, bool) or not isinstance(self.fence, int) or self.fence < 0:
            raise EffectLedgerError("FAIL_CLOSED: fence do registro deve ser inteiro >= 0")


@dataclass(frozen=True)
class EffectReservation:
    """Retorno atômico de reserva no Effect Ledger antes de qualquer despacho externo."""

    status: EffectReservationStatus
    record: ProposalEffectRecord

    @property
    def can_dispatch(self) -> bool:
        """Indica se o chamador adquiriu reserva exclusiva para despachar o efeito."""
        return self.status == EffectReservationStatus.RESERVED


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
            raise EffectLedgerError("FAIL_CLOSED: scrubbed_rows deve ser inteiro >= 0")
        if (
            isinstance(self.scrubbed_fields, bool)
            or not isinstance(self.scrubbed_fields, int)
            or self.scrubbed_fields < 0
        ):
            raise EffectLedgerError("FAIL_CLOSED: scrubbed_fields deve ser inteiro >= 0")
        if (
            isinstance(self.max_age_seconds, bool)
            or not isinstance(self.max_age_seconds, (int, float))
            or not math.isfinite(self.max_age_seconds)
            or self.max_age_seconds < 0
        ):
            raise EffectLedgerError("FAIL_CLOSED: max_age_seconds deve ser finito e >= 0")
        if (
            isinstance(self.now_epoch, bool)
            or not isinstance(self.now_epoch, (int, float))
            or not math.isfinite(self.now_epoch)
        ):
            raise EffectLedgerError("FAIL_CLOSED: now_epoch deve ser finito")
        if (
            isinstance(self.cutoff_epoch, bool)
            or not isinstance(self.cutoff_epoch, (int, float))
            or not math.isfinite(self.cutoff_epoch)
        ):
            raise EffectLedgerError("FAIL_CLOSED: cutoff_epoch deve ser finito")
        if not isinstance(self.redacted_marker, str) or not self.redacted_marker.strip():
            raise EffectLedgerError("FAIL_CLOSED: redacted_marker deve ser string não vazia")


@dataclass(frozen=True)
class LedgerPurgeReceipt:
    """Recibo auditável da purga transacional de registros terminais expirados no Effect Ledger."""

    purged_effects: int
    purged_transitions: int
    cutoff_epoch: float
    executed_at_epoch: float
    max_age_seconds: float
    preserved_non_terminal: int = 0

    def __post_init__(self) -> None:
        for field_name, value in (
            ("purged_effects", self.purged_effects),
            ("purged_transitions", self.purged_transitions),
            ("preserved_non_terminal", self.preserved_non_terminal),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise EffectLedgerError(
                    f"FAIL_CLOSED: {field_name} no LedgerPurgeReceipt deve ser inteiro >= 0"
                )
        if (
            isinstance(self.max_age_seconds, bool)
            or not isinstance(self.max_age_seconds, (int, float))
            or not math.isfinite(self.max_age_seconds)
            or self.max_age_seconds <= 0.0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: max_age_seconds no LedgerPurgeReceipt deve ser finito e > 0"
            )
        if (
            isinstance(self.executed_at_epoch, bool)
            or not isinstance(self.executed_at_epoch, (int, float))
            or not math.isfinite(self.executed_at_epoch)
            or self.executed_at_epoch < 0.0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: executed_at_epoch no LedgerPurgeReceipt deve ser finito e >= 0"
            )
        if (
            isinstance(self.cutoff_epoch, bool)
            or not isinstance(self.cutoff_epoch, (int, float))
            or not math.isfinite(self.cutoff_epoch)
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: cutoff_epoch no LedgerPurgeReceipt deve ser número finito"
            )


@runtime_checkable
class CopilotEffectLedgerPort(Protocol):
    """Contrato fail-closed do Effect Ledger persistido no acoplamento proposta -> HumanDecision."""

    def get(self, idempotency_key: str) -> ProposalEffectRecord | None:
        """Consulta o estado atual persistido para `idempotency_key`, ou `None` se inexistente."""
        ...

    def reserve(
        self,
        *,
        idempotency_key: str,
        proposal_id: str,
        proposal_hash: str,
        gate_address: str,
    ) -> EffectReservation:
        """Reserva atomicamente uma `idempotency_key` em `Prepare` ou retorna estado existente."""
        ...

    def transition(
        self,
        *,
        idempotency_key: str,
        to_state: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
        expected_fence: int | None = None,
        expected_from_state: EffectLedgerState | None = None,
    ) -> ProposalEffectRecord:
        """Executa transição validada contra `ALLOWED_EFFECT_TRANSITIONS` com fencing CAS.

        Contratos fail-closed:
        - `expected_fence` e `expected_from_state`, quando informados, exigem correspondência
          atômica (CAS) com o registro persistido antes da atualização.
        - Transições válidas pertencem a `ALLOWED_EFFECT_TRANSITIONS` (incluindo
          `Prepare -> RECONCILIATION_REQUIRED` para recuperação de crash pré-`Execute`).
        - Em `to_state == Commit`, exige-se vínculo estrito do recibo com o registro reservado:
          `receipt.{proposal_id, proposal_hash, gate_address} == existing.{proposal_id, proposal_hash, gate_address}`.
        """
        ...

    def reconcile(
        self,
        *,
        idempotency_key: str,
        resolution: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
    ) -> ProposalEffectRecord:
        """Reconcilia explicitamente um registro em `RECONCILIATION_REQUIRED` para `Commit` ou `Compensate`."""
        ...

    def scrub_expired_terminal_payloads(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerScrubReceipt:
        """Redata `human_decision_json` e `reason` de registros terminais expirados sem deletar linhas."""
        ...

    def purge_expired_terminal(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerPurgeReceipt:
        """Remove atomicamente registros terminais (`Commit`/`Compensate`) expirados e suas transições."""
        ...


class SqliteProposalEffectLedger:
    """Implementação persistida (SQLite WAL) fail-closed de `CopilotEffectLedgerPort`.

    Garante atomicidade por `idempotency_key` entre processos/restarts usando
    `BEGIN IMMEDIATE` e histórico imutável de `EffectLedgerTransitionRecord`.
    """

    def __init__(self, db_path: str | Path) -> None:
        resolved = Path(db_path)
        if not str(resolved).strip() or str(resolved) == ":memory:":
            raise EffectLedgerError(
                "FAIL_CLOSED: SqliteProposalEffectLedger exige caminho persistido em disco "
                "(modos voláteis em memória são proibidos)"
            )
        resolved.parent.mkdir(parents=True, exist_ok=True)
        self._db_path = resolved
        self._init_schema()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=10.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS proposal_effects (
                    idempotency_key TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL UNIQUE,
                    proposal_id TEXT NOT NULL,
                    proposal_hash TEXT NOT NULL,
                    gate_address TEXT NOT NULL,
                    state TEXT NOT NULL,
                    fence INTEGER NOT NULL,
                    forwarded_to_attendant INTEGER NOT NULL,
                    receipt_json TEXT,
                    human_decision_json TEXT,
                    reason TEXT,
                    schema_version TEXT NOT NULL,
                    created_at_epoch REAL NOT NULL,
                    updated_at_epoch REAL NOT NULL
                )
                """
            )
            existing_columns = {
                str(row["name"])
                for row in conn.execute("PRAGMA table_info(proposal_effects)").fetchall()
            }
            migration_now = time.time()
            if "created_at_epoch" not in existing_columns:
                conn.execute(
                    """
                    ALTER TABLE proposal_effects
                    ADD COLUMN created_at_epoch REAL NOT NULL DEFAULT 0.0
                    """
                )
                conn.execute(
                    """
                    UPDATE proposal_effects
                    SET created_at_epoch = ?
                    WHERE created_at_epoch <= 0.0
                    """,
                    (migration_now,),
                )
            if "updated_at_epoch" not in existing_columns:
                conn.execute(
                    """
                    ALTER TABLE proposal_effects
                    ADD COLUMN updated_at_epoch REAL NOT NULL DEFAULT 0.0
                    """
                )
                conn.execute(
                    """
                    UPDATE proposal_effects
                    SET updated_at_epoch = CASE
                        WHEN created_at_epoch > 0.0 THEN created_at_epoch
                        ELSE ?
                    END
                    WHERE updated_at_epoch <= 0.0
                    """,
                    (migration_now,),
                )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_proposal_effects_state_updated
                    ON proposal_effects(state, updated_at_epoch)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS effect_transitions (
                    idempotency_key TEXT NOT NULL,
                    fence INTEGER NOT NULL,
                    transition_json TEXT NOT NULL,
                    transition_digest TEXT NOT NULL,
                    PRIMARY KEY (idempotency_key, fence),
                    FOREIGN KEY (idempotency_key) REFERENCES proposal_effects(idempotency_key)
                )
                """
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _load_record_locked(
        self, conn: sqlite3.Connection, idempotency_key: str
    ) -> ProposalEffectRecord | None:
        row = conn.execute(
            """
            SELECT
                idempotency_key,
                operation_id,
                proposal_id,
                proposal_hash,
                gate_address,
                state,
                fence,
                forwarded_to_attendant,
                receipt_json,
                human_decision_json,
                reason,
                schema_version,
                created_at_epoch,
                updated_at_epoch
            FROM proposal_effects
            WHERE idempotency_key = ?
            """,
            (idempotency_key,),
        ).fetchone()
        if row is None:
            return None

        tr_rows = conn.execute(
            """
            SELECT transition_json
            FROM effect_transitions
            WHERE idempotency_key = ?
            ORDER BY fence ASC
            """,
            (idempotency_key,),
        ).fetchall()
        transitions = tuple(
            parse_effect_ledger_transition_json(str(item["transition_json"])) for item in tr_rows
        )
        receipt = (
            OnChainReceipt.from_dict(json.loads(str(row["receipt_json"])))
            if row["receipt_json"] is not None
            else None
        )
        raw_human_decision = row["human_decision_json"]
        if raw_human_decision is None or str(raw_human_decision).startswith(
            REDACTED_AFTER_TTL_MARKER
        ):
            human_decision = None
        else:
            human_decision = HumanDecision.from_dict(json.loads(str(raw_human_decision)))
        return ProposalEffectRecord(
            idempotency_key=str(row["idempotency_key"]),
            operation_id=str(row["operation_id"]),
            proposal_id=str(row["proposal_id"]),
            proposal_hash=str(row["proposal_hash"]),
            gate_address=str(row["gate_address"]),
            state=parse_effect_state(str(row["state"])),
            fence=int(row["fence"]),
            forwarded_to_attendant=bool(row["forwarded_to_attendant"]),
            receipt=receipt,
            human_decision=human_decision,
            reason=str(row["reason"]) if row["reason"] is not None else None,
            transitions=transitions,
            schema_version=str(row["schema_version"]),
            created_at_epoch=float(row["created_at_epoch"]),
            updated_at_epoch=float(row["updated_at_epoch"]),
        )

    def get(self, idempotency_key: str) -> ProposalEffectRecord | None:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        normalized_key = idempotency_key.strip()
        conn = self._connect()
        try:
            return self._load_record_locked(conn, normalized_key)
        finally:
            conn.close()

    def reserve(
        self,
        *,
        idempotency_key: str,
        proposal_id: str,
        proposal_hash: str,
        gate_address: str,
    ) -> EffectReservation:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        normalized_key = idempotency_key.strip()
        operation_id = derive_operation_id(normalized_key)
        norm_proposal_hash = proposal_hash.lower()
        norm_gate_address = gate_address.lower()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = self._load_record_locked(conn, normalized_key)
            if existing is not None:
                if (
                    existing.proposal_hash.lower() != norm_proposal_hash
                    or existing.gate_address.lower() != norm_gate_address
                ):
                    raise EffectLedgerError(
                        "FAIL_CLOSED: conflito de idempotency_key no Effect Ledger "
                        f"para {normalized_key!r}: proposta ou gate divergente"
                    )
                conn.execute("COMMIT")
                if existing.state == EffectLedgerState.COMMIT:
                    status = EffectReservationStatus.REPLAY_COMMITTED
                elif existing.state == EffectLedgerState.COMPENSATE:
                    status = EffectReservationStatus.REPLAY_COMPENSATED
                elif existing.state == EffectLedgerState.RECONCILIATION_REQUIRED:
                    status = EffectReservationStatus.BLOCKED_RECONCILIATION_REQUIRED
                else:
                    status = EffectReservationStatus.BLOCKED_IN_FLIGHT
                return EffectReservation(status=status, record=existing)

            now_epoch = time.time()
            conn.execute(
                """
                INSERT INTO proposal_effects (
                    idempotency_key,
                    operation_id,
                    proposal_id,
                    proposal_hash,
                    gate_address,
                    state,
                    fence,
                    forwarded_to_attendant,
                    receipt_json,
                    human_decision_json,
                    reason,
                    schema_version,
                    created_at_epoch,
                    updated_at_epoch
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_key,
                    operation_id,
                    proposal_id,
                    norm_proposal_hash,
                    norm_gate_address,
                    EffectLedgerState.PREPARE.value,
                    0,
                    0,
                    None,
                    None,
                    None,
                    EFFECT_LEDGER_SCHEMA_VERSION,
                    now_epoch,
                    now_epoch,
                ),
            )
            created = self._load_record_locked(conn, normalized_key)
            if created is None:
                raise EffectLedgerError(
                    "FAIL_CLOSED: falha ao carregar registro recém-reservado no Effect Ledger"
                )
            conn.execute("COMMIT")
            return EffectReservation(status=EffectReservationStatus.RESERVED, record=created)
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def transition(
        self,
        *,
        idempotency_key: str,
        to_state: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
        expected_fence: int | None = None,
        expected_from_state: EffectLedgerState | None = None,
    ) -> ProposalEffectRecord:
        """Executa transição validada contra `ALLOWED_EFFECT_TRANSITIONS` com CAS e vínculo de recibo.

        Invariantes de contrato:
        - `expected_fence` e `expected_from_state` protegem contra sobrescrita por worker zumbi
          via CAS (`WHERE idempotency_key = ? AND fence = ?`).
        - Em `Commit`, `receipt.proposal_id`, `receipt.proposal_hash` e `receipt.gate_address`
          devem coincidir com `existing.proposal_id`, `existing.proposal_hash` e
          `existing.gate_address`.
        """
        if not isinstance(idempotency_key, str) or not idempotency_key.strip():
            raise EffectLedgerError("FAIL_CLOSED: idempotency_key não pode ser vazio")
        if expected_fence is not None and (
            isinstance(expected_fence, bool)
            or not isinstance(expected_fence, int)
            or expected_fence < 0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: expected_fence deve ser inteiro >= 0 no Effect Ledger"
            )
        expected_src = (
            parse_effect_state(expected_from_state) if expected_from_state is not None else None
        )
        normalized_key = idempotency_key.strip()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = self._load_record_locked(conn, normalized_key)
            if existing is None:
                raise EffectLedgerError(
                    f"FAIL_CLOSED: registro inexistente no Effect Ledger para {normalized_key!r}"
                )

            if expected_src is not None and existing.state != expected_src:
                raise EffectLedgerError(
                    "FAIL_CLOSED: estado divergente no CAS do Effect Ledger para "
                    f"{normalized_key!r}: esperado {expected_src.value!r}, "
                    f"atual {existing.state.value!r}"
                )
            if expected_fence is not None and existing.fence != expected_fence:
                raise EffectLedgerError(
                    "FAIL_CLOSED: fence obsoleto no CAS do Effect Ledger para "
                    f"{normalized_key!r}: esperado {expected_fence}, atual {existing.fence}"
                )

            src = parse_effect_state(existing.state)
            dst = parse_effect_state(to_state)
            if (src, dst) not in ALLOWED_EFFECT_TRANSITIONS:
                raise EffectLedgerError(
                    f"FAIL_CLOSED: transição inválida do Effect Ledger: {src.value} -> {dst.value}"
                )

            effective_receipt = receipt if receipt is not None else existing.receipt
            effective_human_decision = (
                human_decision if human_decision is not None else existing.human_decision
            )
            effective_forwarded = (
                existing.forwarded_to_attendant
                if forwarded_to_attendant is None
                else bool(forwarded_to_attendant)
            )

            receipt_digest: str | None = None
            if dst == EffectLedgerState.COMMIT:
                if effective_receipt is None or not effective_receipt.approved:
                    raise EffectLedgerError(
                        "FAIL_CLOSED: transição para Commit exige OnChainReceipt aprovado"
                    )
                if effective_receipt.receipt_hash == ZERO_BYTES32:
                    raise EffectLedgerError(
                        "FAIL_CLOSED: transição para Commit exige receipt_hash não nulo"
                    )
                if effective_receipt.proposal_id != existing.proposal_id:
                    raise EffectLedgerError(
                        "FAIL_CLOSED: OnChainReceipt divergente no Commit "
                        f"(proposal_id esperado={existing.proposal_id!r}, "
                        f"recebido={effective_receipt.proposal_id!r})"
                    )
                if effective_receipt.proposal_hash.lower() != existing.proposal_hash.lower():
                    raise EffectLedgerError(
                        "FAIL_CLOSED: OnChainReceipt divergente no Commit "
                        f"(proposal_hash esperado={existing.proposal_hash.lower()!r}, "
                        f"recebido={effective_receipt.proposal_hash.lower()!r})"
                    )
                if effective_receipt.gate_address.lower() != existing.gate_address.lower():
                    raise EffectLedgerError(
                        "FAIL_CLOSED: OnChainReceipt divergente no Commit "
                        f"(gate_address esperado={existing.gate_address.lower()!r}, "
                        f"recebido={effective_receipt.gate_address.lower()!r})"
                    )
                if effective_human_decision is not None:
                    if effective_human_decision.proposal_id != effective_receipt.proposal_id:
                        raise EffectLedgerError(
                            "FAIL_CLOSED: HumanDecision órfã/divergente (proposal_id incompatível)"
                        )
                    if effective_human_decision.receipt_hash != effective_receipt.receipt_hash:
                        raise EffectLedgerError(
                            "FAIL_CLOSED: HumanDecision órfã/divergente (receipt_hash incompatível)"
                        )
                receipt_digest = effective_receipt.receipt_hash[2:].lower()
            elif dst in (EffectLedgerState.COMPENSATE, EffectLedgerState.RECONCILIATION_REQUIRED):
                effective_forwarded = False
                effective_human_decision = None

            transition_records: list[EffectLedgerTransitionRecord]
            if (src, dst) == (
                EffectLedgerState.PREPARE,
                EffectLedgerState.RECONCILIATION_REQUIRED,
            ):
                # Mantém paridade estrita com as 7 arestas canônicas de `arkhe.effect-ledger.v1`
                # no histórico persistido (`Prepare -> Execute -> RECONCILIATION_REQUIRED`).
                promote_record = EffectLedgerTransitionRecord(
                    fence=existing.fence + 1,
                    from_state=EffectLedgerState.PREPARE,
                    operation_id=existing.operation_id,
                    reason="interrupted_prepare_promoted_for_reconciliation",
                    receipt_digest=None,
                    schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                    to_state=EffectLedgerState.EXECUTE,
                )
                reconcile_record = EffectLedgerTransitionRecord(
                    fence=existing.fence + 2,
                    from_state=EffectLedgerState.EXECUTE,
                    operation_id=existing.operation_id,
                    reason=reason,
                    receipt_digest=None,
                    schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                    to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
                )
                transition_records = [promote_record, reconcile_record]
                next_fence = existing.fence + 2
            else:
                next_fence = existing.fence + 1
                transition_records = [
                    EffectLedgerTransitionRecord(
                        fence=next_fence,
                        from_state=src,
                        operation_id=existing.operation_id,
                        reason=reason,
                        receipt_digest=receipt_digest,
                        schema_version=EFFECT_LEDGER_SCHEMA_VERSION,
                        to_state=dst,
                    )
                ]

            receipt_json = (
                json.dumps(effective_receipt.to_dict(), sort_keys=True, separators=(",", ":"))
                if effective_receipt is not None
                else None
            )
            human_decision_json = (
                json.dumps(
                    effective_human_decision.to_dict(), sort_keys=True, separators=(",", ":")
                )
                if effective_human_decision is not None
                else None
            )

            cas_fence = expected_fence if expected_fence is not None else existing.fence
            now_epoch = time.time()
            cursor = conn.execute(
                """
                UPDATE proposal_effects
                SET
                    state = ?,
                    fence = ?,
                    forwarded_to_attendant = ?,
                    receipt_json = ?,
                    human_decision_json = ?,
                    reason = ?,
                    updated_at_epoch = ?
                WHERE idempotency_key = ? AND fence = ?
                """,
                (
                    dst.value,
                    next_fence,
                    1 if effective_forwarded else 0,
                    receipt_json,
                    human_decision_json,
                    reason,
                    now_epoch,
                    normalized_key,
                    cas_fence,
                ),
            )
            if cursor.rowcount != 1:
                raise EffectLedgerError(
                    "FAIL_CLOSED: conflito CAS ao atualizar Effect Ledger para "
                    f"{normalized_key!r} (expected_fence={cas_fence})"
                )
            for transition_record in transition_records:
                transition_json = serialize_effect_ledger_transition_json(transition_record)
                transition_digest = transition_record.canonical_digest_sha256()
                conn.execute(
                    """
                    INSERT INTO effect_transitions (
                        idempotency_key,
                        fence,
                        transition_json,
                        transition_digest
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (
                        normalized_key,
                        transition_record.fence,
                        transition_json,
                        transition_digest,
                    ),
                )
            updated = self._load_record_locked(conn, normalized_key)
            if updated is None:
                raise EffectLedgerError(
                    "FAIL_CLOSED: falha ao recarregar registro após transição no Effect Ledger"
                )
            conn.execute("COMMIT")
            return updated
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def reconcile(
        self,
        *,
        idempotency_key: str,
        resolution: EffectLedgerState,
        reason: str | None = None,
        receipt: OnChainReceipt | None = None,
        human_decision: HumanDecision | None = None,
        forwarded_to_attendant: bool | None = None,
    ) -> ProposalEffectRecord:
        existing = self.get(idempotency_key)
        if existing is None:
            raise EffectLedgerError(
                f"FAIL_CLOSED: registro inexistente para reconciliação: {idempotency_key!r}"
            )
        if existing.state != EffectLedgerState.RECONCILIATION_REQUIRED:
            raise EffectLedgerError(
                "FAIL_CLOSED: reconciliação permitida apenas a partir de "
                f"RECONCILIATION_REQUIRED, estado atual={existing.state.value!r}"
            )
        if resolution not in (EffectLedgerState.COMMIT, EffectLedgerState.COMPENSATE):
            raise EffectLedgerError(
                "FAIL_CLOSED: resolução de reconciliação deve ser Commit ou Compensate, "
                f"recebido {resolution!r}"
            )
        effective_forwarded = (
            True
            if (resolution == EffectLedgerState.COMMIT and forwarded_to_attendant is None)
            else forwarded_to_attendant
        )
        return self.transition(
            idempotency_key=idempotency_key,
            to_state=resolution,
            reason=reason,
            receipt=receipt,
            human_decision=human_decision,
            forwarded_to_attendant=effective_forwarded,
            expected_fence=existing.fence,
            expected_from_state=EffectLedgerState.RECONCILIATION_REQUIRED,
        )

    def scrub_expired_terminal_payloads(
        self,
        *,
        max_age_seconds: float,
        now_epoch: float | None = None,
    ) -> LedgerScrubReceipt:
        """Substitui `human_decision_json` e `reason` expirados em estados terminais preservando a linha."""
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or not math.isfinite(max_age_seconds)
            or max_age_seconds < 0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: max_age_seconds deve ser finito e >= 0 no Effect Ledger"
            )
        effective_now = time.time() if now_epoch is None else now_epoch
        if (
            isinstance(effective_now, bool)
            or not isinstance(effective_now, (int, float))
            or not math.isfinite(effective_now)
            or effective_now < 0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: now_epoch deve ser finito e >= 0 no Effect Ledger"
            )
        cutoff_epoch = float(effective_now) - float(max_age_seconds)

        conn = self._connect()
        scrubbed_rows = 0
        scrubbed_fields = 0
        try:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                """
                SELECT idempotency_key, human_decision_json, reason
                FROM proposal_effects
                WHERE state IN (?, ?) AND updated_at_epoch <= ?
                """,
                (
                    EffectLedgerState.COMMIT.value,
                    EffectLedgerState.COMPENSATE.value,
                    cutoff_epoch,
                ),
            ).fetchall()
            for row in rows:
                raw_hd = row["human_decision_json"]
                raw_reason = row["reason"]
                new_hd = raw_hd
                new_reason = raw_reason
                row_fields = 0

                if raw_hd is not None:
                    hd_str = str(raw_hd)
                    if hd_str and not hd_str.startswith(REDACTED_AFTER_TTL_MARKER):
                        new_hd = _redact_payload_after_ttl(hd_str)
                        row_fields += 1

                if raw_reason is not None:
                    reason_str = str(raw_reason)
                    if reason_str and not reason_str.startswith(REDACTED_AFTER_TTL_MARKER):
                        new_reason = _redact_payload_after_ttl(reason_str)
                        row_fields += 1

                if row_fields > 0:
                    conn.execute(
                        """
                        UPDATE proposal_effects
                        SET human_decision_json = ?, reason = ?
                        WHERE idempotency_key = ?
                        """,
                        (new_hd, new_reason, str(row["idempotency_key"])),
                    )
                    scrubbed_rows += 1
                    scrubbed_fields += row_fields
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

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
    ) -> LedgerPurgeReceipt:
        """Remove atomicamente registros terminais (`Commit`/`Compensate`) expirados e suas transições.

        Garantias fail-closed:
        - Rejeita `max_age_seconds` não finito ou `<= 0` e `now_epoch` não finito ou `< 0`.
        - Executa sob `BEGIN IMMEDIATE`, removendo primeiro `effect_transitions` (respeitando
          `PRAGMA foreign_keys=ON`) e em seguida `proposal_effects` apenas para estados terminais
          (`Commit` / `Compensate`) com `updated_at_epoch <= cutoff_epoch`.
        - Preserva integralmente `Prepare`, `Execute` e `RECONCILIATION_REQUIRED`.
        """
        if (
            isinstance(max_age_seconds, bool)
            or not isinstance(max_age_seconds, (int, float))
            or not math.isfinite(max_age_seconds)
            or max_age_seconds <= 0.0
        ):
            raise EffectLedgerError(
                "FAIL_CLOSED: max_age_seconds deve ser número finito > 0 para purga do Effect Ledger"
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
                raise EffectLedgerError(
                    "FAIL_CLOSED: now_epoch deve ser número finito >= 0 para purga do Effect Ledger"
                )
            effective_now = float(now_epoch)

        ttl_seconds = float(max_age_seconds)
        cutoff_epoch = effective_now - ttl_seconds
        terminal_states = (
            EffectLedgerState.COMMIT.value,
            EffectLedgerState.COMPENSATE.value,
        )

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            tr_cursor = conn.execute(
                """
                DELETE FROM effect_transitions
                WHERE idempotency_key IN (
                    SELECT idempotency_key
                    FROM proposal_effects
                    WHERE state IN (?, ?) AND updated_at_epoch <= ?
                )
                """,
                (*terminal_states, cutoff_epoch),
            )
            purged_transitions = max(0, int(tr_cursor.rowcount))

            eff_cursor = conn.execute(
                """
                DELETE FROM proposal_effects
                WHERE state IN (?, ?) AND updated_at_epoch <= ?
                """,
                (*terminal_states, cutoff_epoch),
            )
            purged_effects = max(0, int(eff_cursor.rowcount))

            preserved_row = conn.execute(
                """
                SELECT COUNT(*)
                FROM proposal_effects
                WHERE state NOT IN (?, ?)
                """,
                terminal_states,
            ).fetchone()
            preserved_non_terminal = int(preserved_row[0]) if preserved_row is not None else 0
            conn.execute("COMMIT")
            return LedgerPurgeReceipt(
                purged_effects=purged_effects,
                purged_transitions=purged_transitions,
                cutoff_epoch=cutoff_epoch,
                executed_at_epoch=effective_now,
                max_age_seconds=ttl_seconds,
                preserved_non_terminal=preserved_non_terminal,
            )
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


__all__ = [
    "ALLOWED_EFFECT_TRANSITIONS",
    "COPILOT_IDEMPOTENCY_DOMAIN",
    "CopilotEffectLedgerPort",
    "EFFECT_LEDGER_SCHEMA_VERSION",
    "EffectLedgerError",
    "EffectLedgerState",
    "EffectLedgerTransitionRecord",
    "EffectReservation",
    "EffectReservationStatus",
    "LedgerPurgeReceipt",
    "LedgerScrubReceipt",
    "ProposalEffectRecord",
    "REDACTED_AFTER_TTL_MARKER",
    "SqliteProposalEffectLedger",
    "derive_operation_id",
    "validate_effect_transition",
]
