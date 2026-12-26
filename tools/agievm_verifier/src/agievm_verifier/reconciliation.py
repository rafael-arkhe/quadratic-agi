"""Máquina de estados e contratos de reconciliação idempotente de recibos AGIEVM (zero-web3, zero-arkhe)."""

from __future__ import annotations

from collections.abc import MutableMapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from .rpc import JsonRpcClient

if TYPE_CHECKING:
    from .client import (
        AutoReceiptVerificationResult,
        ReceiptVerificationResult,
        Stage3VerificationResult,
    )


class ReconciliationState(StrEnum):
    """Estado estruturado do ciclo de reconciliação de um recibo AGIEVM."""

    CONFIRMED = "CONFIRMED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    RECONCILED = "RECONCILED"
    TERMINAL_FAILURE = "TERMINAL_FAILURE"


@dataclass(frozen=True)
class ReceiptReconciliationRecord:
    """Registro imutável de reconciliação idempotente de recibo AGIEVM."""

    idempotency_key: str
    tx_hash: str
    mode: str
    state: ReconciliationState
    attempts: int = 1
    error_code: str | None = None
    detail: str | None = None
    receipt_hash: str | None = None
    gate_address: str | None = None
    model_address: str | None = None
    result: (
        ReceiptVerificationResult | Stage3VerificationResult | AutoReceiptVerificationResult | None
    ) = None

    @property
    def verified(self) -> bool:
        """Retorna True somente quando o recibo foi confirmado ou reconciliado."""
        return self.state in {
            ReconciliationState.CONFIRMED,
            ReconciliationState.RECONCILED,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa o registro de reconciliação em dicionário compatível com JSON."""
        payload: dict[str, Any] = {
            "idempotency_key": self.idempotency_key,
            "tx_hash": self.tx_hash,
            "mode": self.mode,
            "state": self.state.value,
            "reconciliation_state": self.state.value,
            "verified": self.verified,
            "attempts": self.attempts,
        }
        if self.error_code is not None:
            payload["error_code"] = self.error_code
        if self.detail is not None:
            payload["detail"] = self.detail
        if self.receipt_hash is not None:
            payload["receipt_hash"] = self.receipt_hash
        if self.gate_address is not None:
            payload["gate_address"] = self.gate_address
        if self.model_address is not None:
            payload["model_address"] = self.model_address
        return payload


def reconcile_tx_receipt(
    rpc_client: JsonRpcClient,
    *,
    tx_hash: str,
    prompt: bytes,
    mode: str = "stage0",
    reconciliation_store: MutableMapping[str, ReceiptReconciliationRecord] | None = None,
    treat_missing_as_pending: bool = True,
    gate_address: str | None = None,
    model_registry_address: str | None = None,
    model_address: str | None = None,
    nonce: int | None = None,
    skill_id: bytes | str | None = None,
    skill_hash: bytes | str | None = None,
    expected_chat_seed: bytes | str | None = None,
    expected_model_id: bytes | str | None = None,
    expected_receipt_hash: bytes | str | None = None,
    expected_constitutional_root: bytes | str | None = None,
    require_seam_s6: bool = False,
    reason_code: bytes | str | None = None,
    block: str | None = None,
    allow_legacy_stage3: bool = True,
) -> ReceiptReconciliationRecord:
    """Executa verificação S3 com detecção de timeout/pendente e reconciliação idempotente."""
    from .client import reconcile_tx_receipt as _reconcile_tx_receipt

    return _reconcile_tx_receipt(
        rpc_client,
        tx_hash=tx_hash,
        prompt=prompt,
        mode=mode,
        reconciliation_store=reconciliation_store,
        treat_missing_as_pending=treat_missing_as_pending,
        gate_address=gate_address,
        model_registry_address=model_registry_address,
        model_address=model_address,
        nonce=nonce,
        skill_id=skill_id,
        skill_hash=skill_hash,
        expected_chat_seed=expected_chat_seed,
        expected_model_id=expected_model_id,
        expected_receipt_hash=expected_receipt_hash,
        expected_constitutional_root=expected_constitutional_root,
        require_seam_s6=require_seam_s6,
        reason_code=reason_code,
        block=block,
        allow_legacy_stage3=allow_legacy_stage3,
    )


__all__ = [
    "ReceiptReconciliationRecord",
    "ReconciliationState",
    "reconcile_tx_receipt",
]
