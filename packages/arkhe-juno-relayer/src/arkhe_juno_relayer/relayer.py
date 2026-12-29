"""Relayer unificado de ancoragem de recibos EVM -> Juno `ReceiptAnchor`.

Suporta:
- `AnchorRelayer`: orquestrador com telemetria, `x/feepay` (`wallet_limit = 100`, `--fees 0ujuno`),
  validação fail-closed da declaração de confiança Axelar GMP e submissão tanto em modo
  `axelar_gmp` (`ExecuteMsg::ExecuteAxelarGmp`) quanto em modo `direct` (`ExecuteMsg::AnchorReceipt`).
- `JunoAnchorRelayer` / `anchor_receipt`: cliente fail-closed via `junod tx wasm execute` com
  normalização/validação `low-s`, retry apenas para falhas transitórias e retorno imediato para
  todas as rejeições terminais de `error.rs` (incluindo `REJECTED_DUPLICATE_RECEIPT` e
  `REJECTED_AXELAR_NOT_CONFIGURED`).
- `DirectAnchorRelayer`: orquestrador direto ponta a ponta com confirmação `GetReceipt` /
  `GetAnchorState`.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from .crypto import (
    canonical_receipt_digest,
    normalize_low_s,
    verify_secp256k1_low_s,
)
from .errors import (
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RPC_UNAVAILABLE,
    REJECTED_SPONSOR_EXHAUSTED,
    RelayerRejectionError,
    extract_rejection_reason_code,
)
from .juno_cli_relayer import (
    AnchorReceiptPayload,
    JunoAnchorRelayer,
    anchor_receipt,
)
from .ledger import (
    AnchorEffectState,
    EffectLedger,
    EffectRecord,
    RelayerLedgerPurgeReceipt,
    SqliteEffectLedger,
    compute_idempotency_key,
)
from .transport import (
    DEFAULT_CHAIN_ID,
    DEFAULT_FEEPAY_ZERO_FEE,
    JunoAxelarTransport,
    JunoReceiptAnchorClient,
    JunoReceiptTransport,
    build_anchor_receipt_msg,
    build_axelar_gmp_execute_msg,
)
from .trust import DEFAULT_FEEPAY_WALLET_LIMIT, validate_trust_declaration
from .watcher import EvmActionGateWatcher, EvmAnchoredReceiptEvent, EvmReceiptEvent

LOGGER = logging.getLogger("arkhe.juno_relayer")


# ---------------------------------------------------------------------------
# Telemetria estruturada e resultados
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RejectionEvent:
    """Registro estruturado de telemetria para qualquer rejeição do relayer ou contrato."""

    timestamp_secs: int
    reason_code: str
    receipt_hash: str
    source_chain: str
    relayer_address: str
    details: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp_secs": self.timestamp_secs,
            "reason_code": self.reason_code,
            "receipt_hash": self.receipt_hash,
            "source_chain": self.source_chain,
            "relayer_address": self.relayer_address,
            "details": self.details,
        }


class RelayerTelemetry:
    """Coletor de telemetria estruturada de ancoragens e rejeições."""

    def __init__(self) -> None:
        self.anchored_total: int = 0
        self.normalized_low_s_total: int = 0
        self.rejection_counts: Counter[str] = Counter()
        self.rejection_events: list[RejectionEvent] = []

    def record_anchored(self) -> None:
        self.anchored_total += 1

    def record_low_s_normalized(self) -> None:
        self.normalized_low_s_total += 1

    def record_rejection(
        self,
        *,
        reason_code: str,
        receipt_hash: str,
        source_chain: str,
        relayer_address: str,
        details: str,
    ) -> RejectionEvent:
        self.rejection_counts[reason_code] += 1
        event = RejectionEvent(
            timestamp_secs=int(time.time()),
            reason_code=reason_code,
            receipt_hash=receipt_hash,
            source_chain=source_chain,
            relayer_address=relayer_address,
            details=details,
        )
        self.rejection_events.append(event)
        return event

    def snapshot(self) -> dict[str, Any]:
        return {
            "anchored_total": self.anchored_total,
            "normalized_low_s_total": self.normalized_low_s_total,
            "rejection_counts": dict(self.rejection_counts),
            "recent_rejections": [e.to_dict() for e in self.rejection_events[-50:]],
        }


@dataclass(frozen=True)
class RelaySubmissionResult:
    """Resultado determinístico da submissão de um recibo ao `ReceiptAnchor` na Juno."""

    status: str  # "ANCHORED" | "REJECTED" | "PENDING_SPONSOR"
    receipt_hash: str
    juno_tx_hash: str | None = None
    juno_sequence: int | None = None
    juno_mmr_root: str | None = None
    reason_code: str | None = None
    details: str = ""
    fee_paid: str = DEFAULT_FEEPAY_ZERO_FEE


@dataclass(frozen=True)
class RelayVerificationResult:
    """Resultado ponta a ponta da ancoragem e verificação pós-consulta no contrato Juno."""

    receipt_hash: str
    sequence: int
    mmr_root: str
    tx_hash: str
    verified: bool
    reason_code: str | None = None


# ---------------------------------------------------------------------------
# Relayer unificado (`AnchorRelayer`: direto + Axelar GMP)
# ---------------------------------------------------------------------------


@dataclass
class AnchorRelayerConfig:
    """Configuração operacional do relayer unificado EVM -> Juno `ReceiptAnchor`."""

    juno_contract_address: str
    relayer_address: str
    trust_declaration: Mapping[str, Any]
    juno_chain_id: str = DEFAULT_CHAIN_ID
    feepay_wallet_limit: int = DEFAULT_FEEPAY_WALLET_LIMIT
    auto_normalize_low_s: bool = True
    require_zero_fee_feepay: bool = True
    transport_mode: Literal["axelar_gmp", "direct"] = "axelar_gmp"
    ledger_path: str | Path | None = None
    ledger_retention_seconds: int | None = None

    def __post_init__(self) -> None:
        if self.ledger_retention_seconds is not None and (
            isinstance(self.ledger_retention_seconds, bool)
            or not isinstance(self.ledger_retention_seconds, int)
            or self.ledger_retention_seconds <= 0
        ):
            raise ValueError("FAIL_CLOSED: ledger_retention_seconds deve ser um inteiro > 0.")


def _extract_onchain_receipt(response: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """Extrai o payload do recibo retornado por `QueryMsg::GetReceipt`, se presente."""
    if not isinstance(response, Mapping):
        return None
    if "receipt" in response:
        inner = response.get("receipt")
        return inner if isinstance(inner, Mapping) and inner else None
    if "receipt_hash" in response:
        return response
    return None


class AnchorRelayer:
    """Relayer off-chain unificado (direto e Axelar GMP) com ledger idempotente e reconciliação."""

    def __init__(
        self,
        *,
        config: AnchorRelayerConfig,
        transport: JunoAxelarTransport | JunoReceiptTransport,
        telemetry: RelayerTelemetry | None = None,
        ledger: EffectLedger | None = None,
    ) -> None:
        validation = validate_trust_declaration(config.trust_declaration)
        if not validation.valid:
            raise ValueError(f"{validation.reason_code}: {validation.details}")
        if config.feepay_wallet_limit < 1 or config.feepay_wallet_limit > 1_000_000:
            raise ValueError(
                f"feepay_wallet_limit fora do intervalo [1, 1000000]: {config.feepay_wallet_limit}"
            )
        if config.transport_mode not in ("axelar_gmp", "direct"):
            raise ValueError(f"transport_mode inválido: {config.transport_mode!r}")
        self.config = config
        self.transport = transport
        self.telemetry = telemetry or RelayerTelemetry()
        self.feepay_tx_count: int = 0
        if ledger is not None:
            self.ledger: EffectLedger = ledger
        elif config.ledger_path is not None:
            self.ledger = SqliteEffectLedger(config.ledger_path)
        else:
            self.ledger = SqliteEffectLedger(":memory:")

        # Em reinício após crash entre PREPARED e confirmação on-chain, promover
        # efeitos incompletos para RECONCILIATION_REQUIRED antes de qualquer envio.
        if isinstance(self.ledger, SqliteEffectLedger):
            self.ledger.mark_incomplete_for_reconciliation(
                chain_id=self.config.juno_chain_id,
                contract_addr=self.config.juno_contract_address,
            )
        self.last_purge_receipt: RelayerLedgerPurgeReceipt | None = None
        if self.config.ledger_retention_seconds is not None:
            self.last_purge_receipt = self.ledger.purge_expired_terminal(
                max_age_seconds=self.config.ledger_retention_seconds
            )

    def compute_event_idempotency_key(self, event: EvmReceiptEvent) -> str:
        """Deriva `sha256(receipt_digest || chain_id || contract_addr)` para o evento."""
        receipt_digest = canonical_receipt_digest(
            event.source_chain,
            event.receipt_hash,
            event.timestamp,
        )
        return compute_idempotency_key(
            receipt_digest=receipt_digest,
            chain_id=self.config.juno_chain_id,
            contract_addr=self.config.juno_contract_address,
        )

    def _reconcile_record_on_chain(
        self,
        record: EffectRecord,
    ) -> tuple[EffectRecord, bool, str | None]:
        """Consulta `ReceiptAnchor` on-chain antes de qualquer reenvio.

        Retorna `(registro_atualizado, confirmado_on_chain, erro_rpc)`.
        """
        try:
            resp = self.transport.query_receipt(
                contract_address=self.config.juno_contract_address,
                receipt_hash=record.receipt_hash,
            )
        except Exception as exc:
            err_msg = str(exc)
            reason_code = extract_rejection_reason_code(err_msg, default=REJECTED_RPC_UNAVAILABLE)
            updated = self.ledger.mark_reconciliation_required(
                record.idempotency_key,
                reason_code=reason_code,
                details=f"falha ao consultar ReceiptAnchor na reconciliação: {err_msg}",
            )
            return updated, False, err_msg

        onchain = _extract_onchain_receipt(resp)
        if onchain is not None:
            seq_val = onchain.get("sequence")
            juno_seq = int(seq_val) if seq_val is not None else record.juno_sequence
            mmr_val = onchain.get("mmr_root")
            juno_mmr = str(mmr_val) if mmr_val is not None else record.juno_mmr_root
            confirmed = self.ledger.mark_confirmed(
                record.idempotency_key,
                tx_hash=record.tx_hash,
                juno_sequence=juno_seq,
                juno_mmr_root=juno_mmr,
                details="confirmado on-chain via GetReceipt durante reconciliação",
            )
            return confirmed, True, None

        return record, False, None

    def reconcile_pending(self) -> list[EffectRecord]:
        """Reconcilia efeitos em `RECONCILIATION_REQUIRED` consultando `ReceiptAnchor` on-chain."""
        results: list[EffectRecord] = []
        for record in self.ledger.list_pending_reconciliation():
            if (
                record.chain_id != self.config.juno_chain_id
                or record.contract_addr != self.config.juno_contract_address
            ):
                continue
            updated, _, _ = self._reconcile_record_on_chain(record)
            results.append(updated)
        return results

    def build_anchor_receipt_execute_msg(
        self,
        *,
        event: EvmReceiptEvent,
        emitter_pubkey_hex: str,
        signature_64b: bytes,
    ) -> dict[str, Any]:
        """Monta `ExecuteMsg::AnchorReceipt` no formato exato de `msg.rs:L58-L70`."""
        return build_anchor_receipt_msg(
            source_chain=event.source_chain,
            receipt_hash=event.receipt_hash,
            timestamp=event.timestamp,
            emitter_address=emitter_pubkey_hex,
            signature=signature_64b,
            model_id=event.model_id,
            chat_seed=event.chat_seed,
        )

    def build_axelar_gmp_execute_msg(
        self,
        *,
        event: EvmReceiptEvent,
        emitter_pubkey_hex: str,
        signature_64b: bytes,
    ) -> dict[str, Any]:
        """Monta `ExecuteMsg::ExecuteAxelarGmp` no formato exato de `msg.rs:L75-L79`."""
        return build_axelar_gmp_execute_msg(
            source_chain=event.source_chain,
            source_address=event.source_address,
            receipt_hash=event.receipt_hash,
            timestamp=event.timestamp,
            emitter_address=emitter_pubkey_hex,
            signature=signature_64b,
            model_id=event.model_id,
            chat_seed=event.chat_seed,
        )

    def relay_event(
        self,
        *,
        event: EvmReceiptEvent,
        emitter_pubkey_hex: str,
        signature: bytes,
    ) -> RelaySubmissionResult:
        """Valida low-`s`, reserva no ledger idempotente, reconcilia se necessário e submete."""
        # 1. Verificação/normalização low-s antes de reservar ou submeter.
        raw_sig: Any = (
            signature[:64]
            if isinstance(signature, (bytes, bytearray)) and len(signature) == 65
            else signature
        )
        try:
            raw_sig, was_normalized = normalize_low_s(
                raw_sig, normalize=self.config.auto_normalize_low_s
            )
            if was_normalized:
                self.telemetry.record_low_s_normalized()
        except (TypeError, ValueError) as exc:
            err_detail = str(exc)
            reason_code = (
                REJECTED_HIGH_S_SIGNATURE
                if REJECTED_HIGH_S_SIGNATURE in err_detail
                else REJECTED_INVALID_SIGNATURE
            )
            self.telemetry.record_rejection(
                reason_code=reason_code,
                receipt_hash=event.receipt_hash,
                source_chain=event.source_chain,
                relayer_address=self.config.relayer_address,
                details=err_detail,
            )
            return RelaySubmissionResult(
                status="REJECTED",
                receipt_hash=event.receipt_hash,
                reason_code=reason_code,
                details=err_detail,
            )

        # 2. Reserva atômica no ledger de efeitos idempotente por `idempotency_key`.
        idempotency_key = self.compute_event_idempotency_key(event)
        record, created = self.ledger.reserve(
            idempotency_key=idempotency_key,
            receipt_hash=event.receipt_hash,
            source_chain=event.source_chain,
            chain_id=self.config.juno_chain_id,
            contract_addr=self.config.juno_contract_address,
        )

        # 2a. Efeito já confirmado no ledger: bloquear reenvio duplicado imediatamente.
        if not created and record.state == AnchorEffectState.CONFIRMED:
            return RelaySubmissionResult(
                status="ANCHORED",
                receipt_hash=event.receipt_hash,
                juno_tx_hash=record.tx_hash,
                juno_sequence=record.juno_sequence,
                juno_mmr_root=record.juno_mmr_root,
                details="efeito já confirmado no ledger idempotente; reenvio duplicado bloqueado",
                fee_paid=DEFAULT_FEEPAY_ZERO_FEE,
            )

        # 2b. Efeito pré-existente não confirmado (PREPARED/BROADCASTED/RECONCILIATION_REQUIRED):
        #     marcar RECONCILIATION_REQUIRED e consultar ReceiptAnchor on-chain antes de reenviar.
        if not created:
            if record.state in (AnchorEffectState.PREPARED, AnchorEffectState.BROADCASTED):
                record = self.ledger.mark_reconciliation_required(
                    idempotency_key,
                    details="estado incompleto detectado antes do reenvio; reconciliação on-chain obrigatória",
                )
            reconciled, confirmed_on_chain, rpc_error = self._reconcile_record_on_chain(record)
            if confirmed_on_chain:
                return RelaySubmissionResult(
                    status="ANCHORED",
                    receipt_hash=event.receipt_hash,
                    juno_tx_hash=reconciled.tx_hash,
                    juno_sequence=reconciled.juno_sequence,
                    juno_mmr_root=reconciled.juno_mmr_root,
                    details="reconciliado on-chain via GetReceipt; reenvio duplicado bloqueado",
                    fee_paid=DEFAULT_FEEPAY_ZERO_FEE,
                )
            if rpc_error is not None:
                reason_code = reconciled.reason_code or REJECTED_RPC_UNAVAILABLE
                self.telemetry.record_rejection(
                    reason_code=reason_code,
                    receipt_hash=event.receipt_hash,
                    source_chain=event.source_chain,
                    relayer_address=self.config.relayer_address,
                    details=rpc_error,
                )
                return RelaySubmissionResult(
                    status="REJECTED",
                    receipt_hash=event.receipt_hash,
                    reason_code=reason_code,
                    details=rpc_error,
                )

        # 3. Proteção local contra esgotamento de `wallet_limit` do `x/feepay` (fail-closed).
        if (
            self.config.require_zero_fee_feepay
            and self.feepay_tx_count >= self.config.feepay_wallet_limit
        ):
            details = (
                f"limite x/feepay atingido ({self.feepay_tx_count}/{self.config.feepay_wallet_limit}); "
                "efeito preservado no ledger em RECONCILIATION_REQUIRED em modo fail-closed"
            )
            self.ledger.mark_reconciliation_required(
                idempotency_key,
                reason_code=REJECTED_SPONSOR_EXHAUSTED,
                details=details,
            )
            self.telemetry.record_rejection(
                reason_code=REJECTED_SPONSOR_EXHAUSTED,
                receipt_hash=event.receipt_hash,
                source_chain=event.source_chain,
                relayer_address=self.config.relayer_address,
                details=details,
            )
            return RelaySubmissionResult(
                status="PENDING_SPONSOR",
                receipt_hash=event.receipt_hash,
                reason_code=REJECTED_SPONSOR_EXHAUSTED,
                details=details,
            )

        # 4. Submeter via modo direto (`AnchorReceipt`) ou Axelar GMP (`ExecuteAxelarGmp`).
        try:
            if self.config.transport_mode == "direct":
                execute_msg = self.build_anchor_receipt_execute_msg(
                    event=event,
                    emitter_pubkey_hex=emitter_pubkey_hex,
                    signature_64b=raw_sig,
                )
                tx_resp = self.transport.submit_anchor_receipt(  # type: ignore[union-attr]
                    contract_address=self.config.juno_contract_address,
                    sender_address=self.config.relayer_address,
                    execute_msg=execute_msg,
                    fee=DEFAULT_FEEPAY_ZERO_FEE,
                )
            else:
                execute_msg = self.build_axelar_gmp_execute_msg(
                    event=event,
                    emitter_pubkey_hex=emitter_pubkey_hex,
                    signature_64b=raw_sig,
                )
                tx_resp = self.transport.submit_axelar_gmp(
                    contract_address=self.config.juno_contract_address,
                    sender_address=self.config.relayer_address,
                    execute_msg=execute_msg,
                    fee=DEFAULT_FEEPAY_ZERO_FEE,
                )
        except Exception as exc:
            err_msg = str(exc)
            reason_code = extract_rejection_reason_code(err_msg, default=REJECTED_RPC_UNAVAILABLE)
            self.ledger.mark_reconciliation_required(
                idempotency_key,
                reason_code=reason_code,
                details=err_msg,
            )
            self.telemetry.record_rejection(
                reason_code=reason_code,
                receipt_hash=event.receipt_hash,
                source_chain=event.source_chain,
                relayer_address=self.config.relayer_address,
                details=err_msg,
            )
            status = "PENDING_SPONSOR" if reason_code == REJECTED_SPONSOR_EXHAUSTED else "REJECTED"
            return RelaySubmissionResult(
                status=status,
                receipt_hash=event.receipt_hash,
                reason_code=reason_code,
                details=err_msg,
            )

        tx_hash = str(tx_resp.get("tx_hash", ""))
        self.ledger.mark_broadcasted(idempotency_key, tx_hash=tx_hash or None)
        self.feepay_tx_count += 1

        try:
            state = self.transport.query_anchor_state(
                contract_address=self.config.juno_contract_address
            )
        except (TimeoutError, ConnectionError, OSError) as exc:
            err_msg = str(exc)
            reason_code = extract_rejection_reason_code(err_msg, default=REJECTED_RPC_UNAVAILABLE)
            self.ledger.mark_reconciliation_required(
                idempotency_key,
                reason_code=reason_code,
                details=err_msg,
                tx_hash=tx_hash or None,
            )
            self.telemetry.record_rejection(
                reason_code=reason_code,
                receipt_hash=event.receipt_hash,
                source_chain=event.source_chain,
                relayer_address=self.config.relayer_address,
                details=err_msg,
            )
            return RelaySubmissionResult(
                status="REJECTED",
                receipt_hash=event.receipt_hash,
                juno_tx_hash=tx_hash or None,
                reason_code=reason_code,
                details=err_msg,
            )

        juno_sequence = int(state.get("sequence", 0))
        juno_mmr_root = str(state.get("mmr_root", ""))
        self.ledger.mark_confirmed(
            idempotency_key,
            tx_hash=tx_hash or None,
            juno_sequence=juno_sequence,
            juno_mmr_root=juno_mmr_root,
        )
        self.telemetry.record_anchored()

        return RelaySubmissionResult(
            status="ANCHORED",
            receipt_hash=event.receipt_hash,
            juno_tx_hash=tx_hash,
            juno_sequence=juno_sequence,
            juno_mmr_root=juno_mmr_root,
            fee_paid=DEFAULT_FEEPAY_ZERO_FEE,
        )


# ---------------------------------------------------------------------------
# Orquestrador direto ponta a ponta (`DirectAnchorRelayer`)
# ---------------------------------------------------------------------------


@dataclass
class DirectRelayerConfig:
    """Configuração operacional do relayer direto EVM -> Juno `ReceiptAnchor`."""

    evm_rpc_url: str
    evm_anchor_address: str
    source_chain: str
    juno_lcd_url: str
    juno_rpc_url: str
    juno_contract_address: str
    juno_chain_id: str = DEFAULT_CHAIN_ID
    relayer_key_name: str = "arkhe-relayer"
    feepay_wallet_limit: int = DEFAULT_FEEPAY_WALLET_LIMIT
    timeout_secs: float = 15.0
    axelar_trust_manifest_path: str | None = None


@dataclass
class DirectAnchorRelayer:
    """Relayer direto com verificação criptográfica local e confirmação pós-ancoragem na Juno."""

    watcher: EvmActionGateWatcher
    juno_client: JunoReceiptAnchorClient
    config: DirectRelayerConfig | None = None
    feepay_wallet_limit: int | None = None
    feepay_tx_count: int = 0
    pending_receipts: list[EvmAnchoredReceiptEvent] = field(default_factory=list)
    rejection_log: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.feepay_wallet_limit is None:
            if self.config is not None:
                self.feepay_wallet_limit = self.config.feepay_wallet_limit
            else:
                self.feepay_wallet_limit = DEFAULT_FEEPAY_WALLET_LIMIT
        if (
            isinstance(self.feepay_wallet_limit, bool)
            or not isinstance(self.feepay_wallet_limit, int)
            or self.feepay_wallet_limit < 1
            or self.feepay_wallet_limit > 1_000_000
        ):
            raise ValueError(
                f"feepay_wallet_limit fora do intervalo [1, 1000000]: {self.feepay_wallet_limit}"
            )
        if (
            isinstance(self.feepay_tx_count, bool)
            or not isinstance(self.feepay_tx_count, int)
            or self.feepay_tx_count < 0
        ):
            raise ValueError(f"feepay_tx_count deve ser um inteiro >= 0: {self.feepay_tx_count}")

    def _record_rejection(self, receipt_hash: str, reason_code: str, detail: str) -> None:
        entry = {
            "receipt_hash": receipt_hash,
            "reason_code": reason_code,
            "detail": detail,
        }
        self.rejection_log.append(entry)
        LOGGER.warning(
            "Recibo rejeitado na ancoragem Juno: reason_code=%s receipt_hash=%s detail=%s",
            reason_code,
            receipt_hash,
            detail,
        )

    def relay_event(self, event: EvmAnchoredReceiptEvent) -> RelayVerificationResult:
        """Verifica assinatura low-`s`, envia `AnchorReceipt` à Juno e valida o estado ancorado."""
        digest = canonical_receipt_digest(
            event.source_chain,
            event.receipt_hash,
            event.timestamp,
        )
        try:
            verify_secp256k1_low_s(digest, event.signature, event.emitter_address)
        except RelayerRejectionError as exc:
            self._record_rejection(event.receipt_hash, exc.reason_code, exc.detail)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=event.sequence,
                mmr_root=event.mmr_root,
                tx_hash="",
                verified=False,
                reason_code=exc.reason_code,
            )

        assert self.feepay_wallet_limit is not None
        if self.feepay_tx_count >= self.feepay_wallet_limit:
            detail = (
                f"limite x/feepay atingido ({self.feepay_tx_count}/{self.feepay_wallet_limit}); "
                "recibo preservado em pending_receipts em modo fail-closed"
            )
            self.pending_receipts.append(event)
            self._record_rejection(event.receipt_hash, REJECTED_SPONSOR_EXHAUSTED, detail)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=event.sequence,
                mmr_root=event.mmr_root,
                tx_hash="",
                verified=False,
                reason_code=REJECTED_SPONSOR_EXHAUSTED,
            )

        try:
            tx_hash = self.juno_client.submit_anchor_receipt(
                source_chain=event.source_chain,
                receipt_hash=event.receipt_hash,
                timestamp=event.timestamp,
                emitter_address=event.emitter_address,
                signature=event.signature,
            )
        except RelayerRejectionError as exc:
            self._record_rejection(event.receipt_hash, exc.reason_code, exc.detail)
            if exc.reason_code == REJECTED_SPONSOR_EXHAUSTED:
                self.pending_receipts.append(event)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=event.sequence,
                mmr_root=event.mmr_root,
                tx_hash="",
                verified=False,
                reason_code=exc.reason_code,
            )

        self.feepay_tx_count += 1

        anchored = self.juno_client.query_receipt(event.receipt_hash)
        anchor_state = self.juno_client.query_anchor_state()
        if anchored is None:
            detail = "recibo não encontrado em GetReceipt após broadcast"
            self._record_rejection(event.receipt_hash, "REJECTED_ANCHOR_MISMATCH", detail)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=event.sequence,
                mmr_root=event.mmr_root,
                tx_hash=tx_hash,
                verified=False,
                reason_code="REJECTED_ANCHOR_MISMATCH",
            )

        matches = (
            anchored.get("receipt_hash") == event.receipt_hash
            and int(anchored.get("sequence", -1)) == event.sequence
            and str(anchored.get("mmr_root", "")).lower() == event.mmr_root.lower()
            and int(anchor_state.get("sequence", -1)) >= event.sequence
        )
        if not matches:
            detail = (
                f"divergência pós-ancoragem: esperado seq={event.sequence} mmr={event.mmr_root}, "
                f"obtido seq={anchored.get('sequence')} mmr={anchored.get('mmr_root')}"
            )
            self._record_rejection(event.receipt_hash, "REJECTED_ANCHOR_MISMATCH", detail)
            return RelayVerificationResult(
                receipt_hash=event.receipt_hash,
                sequence=int(anchored.get("sequence", 0)),
                mmr_root=str(anchored.get("mmr_root", "")),
                tx_hash=tx_hash,
                verified=False,
                reason_code="REJECTED_ANCHOR_MISMATCH",
            )

        return RelayVerificationResult(
            receipt_hash=event.receipt_hash,
            sequence=int(anchored["sequence"]),
            mmr_root=str(anchored["mmr_root"]),
            tx_hash=tx_hash,
            verified=True,
            reason_code=None,
        )


__all__ = [
    "AnchorReceiptPayload",
    "AnchorRelayer",
    "AnchorRelayerConfig",
    "DirectAnchorRelayer",
    "DirectRelayerConfig",
    "JunoAnchorRelayer",
    "LOGGER",
    "RejectionEvent",
    "RelayerTelemetry",
    "RelaySubmissionResult",
    "RelayVerificationResult",
    "anchor_receipt",
]
