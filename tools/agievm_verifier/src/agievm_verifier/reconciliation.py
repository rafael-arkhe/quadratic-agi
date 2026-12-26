"""Máquina de estados e contratos de reconciliação idempotente de recibos AGIEVM (zero-web3, zero-arkhe)."""

from __future__ import annotations

import hashlib
import json
from collections.abc import MutableMapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from .abi import bytes_to_hex
from .agi_n1_receipt_canon import assert_tcb_isolated
from .rpc import JsonRpcClient, JsonRpcError, is_timeout_exception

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


_RECONCILIATION_KEY_DOMAIN = b"agievm-verifier:reconciliation:v1:"


def compute_reconciliation_idempotency_key(
    *,
    mode: str,
    tx_hash: str | None = None,
    prompt: bytes | None = None,
    gate_address: str | None = None,
    anchor_address: str | None = None,
    nonce: int | None = None,
) -> str:
    """Deriva chave determinística e reproduzível de idempotência para reconciliação S3."""
    canonical = {
        "mode": mode.strip().lower(),
        "tx_hash": tx_hash.strip().lower() if tx_hash is not None else None,
        "gate_address": gate_address.strip().lower() if gate_address is not None else None,
        "anchor_address": anchor_address.strip().lower() if anchor_address is not None else None,
        "nonce": nonce,
        "prompt_sha256": hashlib.sha256(prompt).hexdigest() if prompt is not None else None,
    }
    encoded = json.dumps(
        canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    digest = hashlib.sha256(_RECONCILIATION_KEY_DOMAIN + encoded).hexdigest()
    return f"0x{digest}"


def is_rpc_timeout_error(exc: BaseException) -> bool:
    """Retorna True quando a exceção representa timeout transiente de RPC."""
    if isinstance(exc, JsonRpcError) and exc.is_timeout:
        return True
    return is_timeout_exception(exc)


def _extract_verified_receipt_metadata(
    result: AutoReceiptVerificationResult,
) -> tuple[str | None, str | None, str | None]:
    if result.stage0 is not None:
        return (
            bytes_to_hex(result.stage0.event.receipt_hash),
            result.stage0.gate_address,
            result.stage0.model_address,
        )
    if result.stage3 is not None:
        return (
            bytes_to_hex(result.stage3.event.receipt_hash),
            result.stage3.gate_address,
            result.stage3.model_address,
        )
    if result.stage1 is not None and result.stage1.receipts:
        return (
            bytes_to_hex(result.stage1.receipts[-1].receipt_hash),
            result.stage1.anchor_address,
            result.model_address,
        )
    return None, result.gate_address, result.model_address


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
    """Executa verificação S3 com detecção de timeout/pendente e reconciliação idempotente.

    - Timeout de RPC ou recibo ainda não minerado (`treat_missing_as_pending=True`) emite
      `ReconciliationState.RECONCILIATION_REQUIRED` vinculado a `idempotency_key`.
    - Re-execução com o recibo `ReceiptAnchored` confirmado atualiza o mesmo registro no
      `reconciliation_store` para `ReconciliationState.RECONCILED` sem duplicar nem perder
      o recibo.
    - Chamadas subsequentes para uma `idempotency_key` já confirmada/reconciliada retornam
      o registro existente sem novas chamadas RPC.
    """
    from .client import ReceiptVerificationError, verify_tx_receipt_auto

    assert_tcb_isolated(allow_receipt_kernel=False)
    resolved_mode = mode.strip().lower()
    idempotency_key = compute_reconciliation_idempotency_key(
        mode=resolved_mode,
        tx_hash=tx_hash,
        prompt=prompt,
        gate_address=gate_address,
        nonce=nonce,
    )

    existing = (
        reconciliation_store.get(idempotency_key) if reconciliation_store is not None else None
    )
    if existing is not None and existing.verified:
        return existing

    previous_attempts = existing.attempts if existing is not None else 0
    was_pending = (
        existing is not None and existing.state == ReconciliationState.RECONCILIATION_REQUIRED
    )

    try:
        auto_result = verify_tx_receipt_auto(
            rpc_client,
            mode=resolved_mode,
            tx_hash=tx_hash,
            prompt=prompt,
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
    except (JsonRpcError, TimeoutError) as exc:
        if is_rpc_timeout_error(exc):
            record = ReceiptReconciliationRecord(
                idempotency_key=idempotency_key,
                tx_hash=tx_hash,
                mode=resolved_mode,
                state=ReconciliationState.RECONCILIATION_REQUIRED,
                attempts=previous_attempts + 1,
                error_code="RECONCILIATION_REQUIRED",
                detail=str(exc),
                gate_address=gate_address.lower() if gate_address else None,
            )
        else:
            err_code = (
                "RPC_TRANSPORT_ERROR"
                if isinstance(exc, JsonRpcError) and exc.is_transport
                else "RPC_PROTOCOL_ERROR"
            )
            record = ReceiptReconciliationRecord(
                idempotency_key=idempotency_key,
                tx_hash=tx_hash,
                mode=resolved_mode,
                state=ReconciliationState.TERMINAL_FAILURE,
                attempts=previous_attempts + 1,
                error_code=err_code,
                detail=str(exc),
                gate_address=gate_address.lower() if gate_address else None,
            )
        if reconciliation_store is not None:
            reconciliation_store[idempotency_key] = record
        return record
    except ReceiptVerificationError as exc:
        if treat_missing_as_pending and exc.error_code == "RECEIPT_NOT_FOUND":
            record = ReceiptReconciliationRecord(
                idempotency_key=idempotency_key,
                tx_hash=tx_hash,
                mode=resolved_mode,
                state=ReconciliationState.RECONCILIATION_REQUIRED,
                attempts=previous_attempts + 1,
                error_code="RECONCILIATION_REQUIRED",
                detail=str(exc),
                gate_address=gate_address.lower() if gate_address else None,
            )
        else:
            record = ReceiptReconciliationRecord(
                idempotency_key=idempotency_key,
                tx_hash=tx_hash,
                mode=resolved_mode,
                state=ReconciliationState.TERMINAL_FAILURE,
                attempts=previous_attempts + 1,
                error_code=exc.error_code or "VERIFICATION_MISMATCH",
                detail=str(exc),
                gate_address=gate_address.lower() if gate_address else None,
            )
        if reconciliation_store is not None:
            reconciliation_store[idempotency_key] = record
        return record

    receipt_hash, resolved_gate, resolved_model = _extract_verified_receipt_metadata(auto_result)
    record = ReceiptReconciliationRecord(
        idempotency_key=idempotency_key,
        tx_hash=tx_hash,
        mode=auto_result.mode,
        state=(ReconciliationState.RECONCILED if was_pending else ReconciliationState.CONFIRMED),
        attempts=previous_attempts + 1,
        receipt_hash=receipt_hash,
        gate_address=resolved_gate,
        model_address=resolved_model,
        result=auto_result,
    )
    if reconciliation_store is not None:
        reconciliation_store[idempotency_key] = record
    return record


__all__ = [
    "ReceiptReconciliationRecord",
    "ReconciliationState",
    "compute_reconciliation_idempotency_key",
    "is_rpc_timeout_error",
    "reconcile_tx_receipt",
]
