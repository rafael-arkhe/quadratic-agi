"""Contrato e protocolo do Effect Ledger idempotente no acoplamento proposta -> HumanDecision.

Reutiliza diretamente o schema canônico cross-language v1 (`arkhe.effect-ledger.v1`)
estabelecido em `agi_core.receipt_kernel`, evitando duplicação de enums ou máquinas
de estado paralelas.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from agi_core.copilot.schemas import HumanDecision, OnChainReceipt
from agi_core.receipt_kernel import (
    EFFECT_LEDGER_SCHEMA_VERSION,
    EffectLedgerError,
    EffectLedgerState,
    EffectLedgerTransitionRecord,
    validate_effect_transition,
)

COPILOT_IDEMPOTENCY_DOMAIN: bytes = b"ARKHE:COPILOT:EFFECT_LEDGER:IDEMPOTENCY:v1\x00"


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
    ) -> ProposalEffectRecord:
        """Executa transição validada contra as 7 arestas canônicas do Effect Ledger v1."""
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


__all__ = [
    "COPILOT_IDEMPOTENCY_DOMAIN",
    "CopilotEffectLedgerPort",
    "EFFECT_LEDGER_SCHEMA_VERSION",
    "EffectLedgerError",
    "EffectLedgerState",
    "EffectLedgerTransitionRecord",
    "EffectReservation",
    "EffectReservationStatus",
    "ProposalEffectRecord",
    "derive_operation_id",
    "validate_effect_transition",
]
