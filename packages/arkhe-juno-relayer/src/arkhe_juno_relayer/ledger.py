"""Interface e contrato do ledger de efeitos idempotente do `arkhe-juno-relayer`.

Define a máquina de estados explícita (`PREPARED -> BROADCASTED -> CONFIRMED |
RECONCILIATION_REQUIRED`), a derivação determinística da chave de idempotência
(`sha256(receipt_digest || chain_id || contract_addr)`) e o protocolo `EffectLedger`.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable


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
