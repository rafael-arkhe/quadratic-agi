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

import base64
import binascii
import json
import logging
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal

from .crypto import (
    canonical_receipt_digest,
    normalize_low_s,
    verify_secp256k1_low_s,
)
from .errors import (
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_INPUT,
    REJECTED_INVALID_PREREG_COMMITMENT,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RPC_UNAVAILABLE,
    REJECTED_SPONSOR_EXHAUSTED,
    RelayerRejectionError,
    classify_fail_closed_rejection,
    extract_rejection_reason_code,
)
from .juno_skill_mcp import strict_json_loads
from .ledger import (
    AnchorEffectState,
    EffectLedger,
    EffectRecord,
    RelayerLedgerPurgeReceipt,
    SqliteEffectLedger,
    compute_idempotency_key,
)
from .transport import (
    DEFAULT_BROADCAST_MODE,
    DEFAULT_CHAIN_ID,
    DEFAULT_FEEPAY_ZERO_FEE,
    DEFAULT_GAS,
    DEFAULT_JUNOD_BIN,
    DEFAULT_MAX_RETRIES,
    DEFAULT_NODE,
    DEFAULT_RETRY_BACKOFF_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    CommandResult,
    CommandRunner,
    FunctionalEvidencePayload,
    JunoAxelarTransport,
    JunoReceiptAnchorClient,
    JunoReceiptTransport,
    JunoRelayerConfig,
    build_anchor_receipt_msg,
    build_axelar_gmp_execute_msg,
    build_commit_prereg_msg,
    build_junod_execute_cmd,
    default_command_runner,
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
# Relayer direto CLI (`JunoAnchorRelayer` + `anchor_receipt`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AnchorReceiptPayload:
    """Payload canônico para execução de `anchor_receipt` no `ReceiptAnchor`."""

    source_chain: str
    receipt_hash: str
    timestamp: int
    emitter_address: str
    signature: str
    model_id: str | None = None
    chat_seed: str | None = None
    functional_evidence: FunctionalEvidencePayload | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.source_chain, str) or not self.source_chain.strip():
            raise ValueError("source_chain deve ser uma string não vazia.")
        if not isinstance(self.receipt_hash, str) or not self.receipt_hash.strip():
            raise ValueError("receipt_hash deve ser uma string não vazia.")
        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, int)
            or self.timestamp < 0
        ):
            raise ValueError("timestamp deve ser um inteiro não negativo.")
        if not isinstance(self.emitter_address, str) or not self.emitter_address.strip():
            raise ValueError("emitter_address deve ser uma string não vazia.")
        if not isinstance(self.signature, str) or not self.signature.strip():
            raise ValueError("signature deve ser uma string não vazia.")

    def to_execute_msg(self) -> dict[str, dict[str, Any]]:
        """Serializa o payload no formato `ExecuteMsg::AnchorReceipt` do `ReceiptAnchor`."""
        return build_anchor_receipt_msg(
            source_chain=self.source_chain,
            receipt_hash=self.receipt_hash,
            timestamp=self.timestamp,
            emitter_address=self.emitter_address,
            signature=self.signature,
            model_id=self.model_id,
            chat_seed=self.chat_seed,
            functional_evidence=self.functional_evidence,
        )


def _prepare_signature_b64(signature: str, *, normalize: bool = True) -> tuple[str, bool]:
    stripped = signature.strip()
    try:
        decoded = base64.b64decode(stripped, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Assinatura base64 malformada: {exc}") from exc

    normalized_bytes, was_normalized = normalize_low_s(decoded, normalize=normalize)
    encoded = base64.b64encode(normalized_bytes).decode("ascii")
    return encoded, was_normalized


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _missing_emitter_fields(
    *,
    emitter_address: str | None,
    signature: str | None,
) -> list[str]:
    missing: list[str] = []
    if not isinstance(emitter_address, str) or not emitter_address.strip():
        missing.append("emitter_address")
    if not isinstance(signature, str) or not signature.strip():
        missing.append("signature")
    return missing


def _extract_exception_text(exc: BaseException) -> str:
    parts = [str(exc)]
    stdout = getattr(exc, "stdout", None)
    stderr = getattr(exc, "stderr", None)
    if stdout:
        parts.append(_coerce_text(stdout))
    if stderr:
        parts.append(_coerce_text(stderr))
    return "\n".join(part for part in parts if part)


def _parse_json_object(text: str) -> dict[str, Any] | None:
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = strict_json_loads(stripped)
    except json.JSONDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


class JunoAnchorRelayer:
    """Relayer fail-closed via `junod` para ancoragem de recibos na Juno com `x/feepay`."""

    def __init__(
        self,
        config: JunoRelayerConfig,
        *,
        runner: CommandRunner | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        logger: logging.Logger | None = None,
        ledger: EffectLedger | None = None,
    ) -> None:
        self.config = config
        self._runner = runner or default_command_runner
        self._sleep = sleep_fn
        self._logger = logger or LOGGER
        self.ledger: EffectLedger | None = ledger
        self.last_purge_receipt: RelayerLedgerPurgeReceipt | None = None
        if self.ledger is not None:
            if isinstance(self.ledger, SqliteEffectLedger):
                self.ledger.mark_incomplete_for_reconciliation(
                    chain_id=self.config.chain_id,
                    contract_addr=self.config.contract_address,
                )
            if self.config.ledger_retention_seconds is not None:
                self.last_purge_receipt = self.ledger.purge_expired_terminal(
                    max_age_seconds=self.config.ledger_retention_seconds
                )
        self._nodes: tuple[str, ...] = config.endpoints
        self._active_node_index: int = 0
        self.last_rejection_code: str | None = None
        self.last_error_detail: str = ""
        self.last_tx_hash: str | None = None
        self.last_node_used: str | None = None

    def submit_receipt(self, payload: AnchorReceiptPayload) -> bool:
        """Submete `AnchorReceiptPayload` ao `ReceiptAnchor` na Juno em modo fail-closed."""
        self.last_rejection_code = None
        self.last_error_detail = ""
        self.last_tx_hash = None

        missing = _missing_emitter_fields(
            emitter_address=getattr(payload, "emitter_address", None),
            signature=getattr(payload, "signature", None),
        )
        if missing:
            self.last_rejection_code = REJECTED_INVALID_INPUT
            self.last_error_detail = f"campos obrigatórios ausentes ou vazios: {', '.join(missing)}"
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos obrigatórios ausentes ou vazios: %s",
                getattr(payload, "receipt_hash", ""),
                getattr(payload, "source_chain", ""),
                ", ".join(missing),
            )
            return False

        try:
            prepared_sig, was_normalized = _prepare_signature_b64(
                payload.signature,
                normalize=self.config.normalize_signature,
            )
        except ValueError as exc:
            detail = str(exc)
            self.last_rejection_code = (
                REJECTED_HIGH_S_SIGNATURE
                if REJECTED_HIGH_S_SIGNATURE in detail
                else REJECTED_INVALID_SIGNATURE
            )
            self.last_error_detail = detail
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): assinatura inválida: %s",
                payload.receipt_hash,
                payload.source_chain,
                exc,
            )
            return False

        if was_normalized:
            self._logger.info(
                "Assinatura high-S normalizada para forma canônica low-S antes do "
                "broadcast para o recibo %s (source_chain=%s).",
                payload.receipt_hash,
                payload.source_chain,
            )

        effective_payload = (
            replace(payload, signature=prepared_sig)
            if prepared_sig != payload.signature
            else payload
        )
        msg = effective_payload.to_execute_msg()
        return self._execute_msg_with_retries(
            msg,
            action_desc=f"ancorar recibo {payload.receipt_hash} (source_chain={payload.source_chain})",
        )

    def _execute_msg_with_retries(
        self,
        msg: Mapping[str, Any],
        *,
        action_desc: str,
    ) -> bool:
        """Executa uma `ExecuteMsg` via `junod` com rotação de `fallback_nodes` e fail-closed em `REJECTED_*`."""
        endpoints = self.config.endpoints
        num_endpoints = len(endpoints)
        total_attempts = 1 + self.config.max_retries
        last_transient_detail = ""

        for attempt in range(1, total_attempts + 1):
            endpoint_idx = (self._active_node_index + (attempt - 1)) % num_endpoints
            target_node = endpoints[endpoint_idx]
            self.last_node_used = target_node
            cmd = build_junod_execute_cmd(self.config, msg, node=target_node)
            try:
                result = self._runner(cmd, self.config.timeout_seconds)
            except Exception as exc:
                detail = _extract_exception_text(exc)
                rejection = classify_fail_closed_rejection(detail)
                if rejection is not None:
                    self.last_rejection_code = rejection
                    self.last_error_detail = detail
                    self._logger.error(
                        "%s: falha fechada ao %s (node=%s): %s",
                        rejection,
                        action_desc,
                        target_node,
                        detail,
                    )
                    return False

                last_transient_detail = detail
                self._logger.warning(
                    "Erro transitório na tentativa %d/%d ao %s (node=%s): %s",
                    attempt,
                    total_attempts,
                    action_desc,
                    target_node,
                    detail,
                )
            else:
                outcome, detail = self._evaluate_result(result)
                if outcome == "ok":
                    self._active_node_index = endpoint_idx
                    parsed = _parse_json_object(detail)
                    if parsed is not None:
                        tx_hash = parsed.get("txhash") or parsed.get("tx_hash")
                        if isinstance(tx_hash, str) and tx_hash.strip():
                            self.last_tx_hash = tx_hash.strip()
                    self._logger.info(
                        "Operação concluída com sucesso na Juno ao %s (tentativa=%d/%d, node=%s).",
                        action_desc,
                        attempt,
                        total_attempts,
                        target_node,
                    )
                    return True

                if outcome != "transient":
                    self.last_rejection_code = outcome
                    self.last_error_detail = detail
                    self._logger.error(
                        "%s: falha fechada ao %s (node=%s): %s",
                        outcome,
                        action_desc,
                        target_node,
                        detail,
                    )
                    return False

                last_transient_detail = detail
                self._logger.warning(
                    "Falha transitória na tentativa %d/%d ao %s (node=%s): %s",
                    attempt,
                    total_attempts,
                    action_desc,
                    target_node,
                    detail,
                )

            if attempt < total_attempts and self.config.retry_backoff_seconds > 0:
                backoff = self.config.retry_backoff_seconds * (2 ** (attempt - 1))
                self._sleep(backoff)

        self.last_rejection_code = REJECTED_RPC_UNAVAILABLE
        self.last_error_detail = (
            last_transient_detail or f"tentativas esgotadas ({total_attempts}/{total_attempts})"
        )
        self._logger.error(
            "Tentativas esgotadas (%d/%d) ao %s.",
            total_attempts,
            total_attempts,
            action_desc,
        )
        return False

    def anchor_receipt(
        self,
        *,
        source_chain: str,
        receipt_hash: str,
        timestamp: int,
        emitter_address: str | None = None,
        signature: str | None = None,
        model_id: str | None = None,
        chat_seed: str | None = None,
        functional_evidence: FunctionalEvidencePayload | None = None,
    ) -> bool:
        """Valida campos obrigatórios e submete `anchor_receipt` ao `ReceiptAnchor`."""
        self.last_rejection_code = None
        self.last_error_detail = ""
        self.last_tx_hash = None

        missing = _missing_emitter_fields(
            emitter_address=emitter_address,
            signature=signature,
        )
        if missing:
            self.last_rejection_code = REJECTED_INVALID_INPUT
            self.last_error_detail = f"campos obrigatórios ausentes ou vazios: {', '.join(missing)}"
            self._logger.error(
                "Falha fechada antes do broadcast ao ancorar recibo %s "
                "(source_chain=%s): campos obrigatórios ausentes ou vazios: %s",
                receipt_hash,
                source_chain,
                ", ".join(missing),
            )
            return False

        assert emitter_address is not None
        assert signature is not None
        payload = AnchorReceiptPayload(
            source_chain=source_chain,
            receipt_hash=receipt_hash,
            timestamp=timestamp,
            emitter_address=emitter_address,
            signature=signature,
            model_id=model_id,
            chat_seed=chat_seed,
            functional_evidence=functional_evidence,
        )
        return self.submit_receipt(payload)

    def commit_prereg(
        self,
        prereg_id: str,
        protocol_hash: str,
        seed_count: int,
    ) -> bool:
        """Submete `ExecuteMsg::CommitPrereg` ao `ReceiptAnchor` em modo fail-closed."""
        self.last_rejection_code = None
        self.last_error_detail = ""
        self.last_tx_hash = None

        try:
            msg = build_commit_prereg_msg(
                prereg_id=prereg_id,
                protocol_hash=protocol_hash,
                seed_count=seed_count,
            )
        except ValueError as exc:
            detail = str(exc)
            self.last_rejection_code = (
                REJECTED_INVALID_INPUT
                if "não pode ser vazio" in detail
                else REJECTED_INVALID_PREREG_COMMITMENT
            )
            self.last_error_detail = detail
            self._logger.error(
                "%s: falha fechada antes do broadcast ao comprometer pré-registro %r: %s",
                self.last_rejection_code,
                prereg_id,
                detail,
            )
            return False

        return self._execute_msg_with_retries(
            msg,
            action_desc=f"comprometer pré-registro {prereg_id.strip()}",
        )

    @staticmethod
    def _evaluate_result(result: CommandResult) -> tuple[str, str]:
        stdout = _coerce_text(result.stdout)
        stderr = _coerce_text(result.stderr)
        combined = "\n".join(part for part in (stdout, stderr) if part).strip()

        parsed = _parse_json_object(stdout)
        if parsed is not None:
            raw_log = str(parsed.get("raw_log", "") or "")
            error_msg = str(parsed.get("error", "") or "")
            code = parsed.get("code")
            tx_failed = (code not in (None, 0, "0")) or bool(error_msg)
            diagnostic = "\n".join(part for part in (raw_log, error_msg, combined) if part).strip()

            rejection = classify_fail_closed_rejection(diagnostic)
            if rejection is not None:
                return rejection, diagnostic
            if result.returncode != 0 or tx_failed:
                return (
                    "transient",
                    diagnostic or f"returncode={result.returncode}, code={code}",
                )
            return "ok", stdout

        rejection = classify_fail_closed_rejection(combined)
        if rejection is not None:
            return rejection, combined
        if result.returncode != 0:
            return "transient", combined or f"returncode={result.returncode}"
        return "ok", combined


def anchor_receipt(
    *,
    contract_address: str,
    from_key: str,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str | None = None,
    signature: str | None = None,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | None = None,
    chain_id: str = DEFAULT_CHAIN_ID,
    node: str = DEFAULT_NODE,
    junod_bin: str = DEFAULT_JUNOD_BIN,
    gas: str = DEFAULT_GAS,
    broadcast_mode: str = DEFAULT_BROADCAST_MODE,
    keyring_backend: str | None = None,
    max_retries: int = DEFAULT_MAX_RETRIES,
    retry_backoff_seconds: float = DEFAULT_RETRY_BACKOFF_SECONDS,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    normalize_signature: bool = True,
    fallback_nodes: tuple[str, ...] = (),
    runner: CommandRunner | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> bool:
    """Função utilitária de alto nível para submeter `anchor_receipt` via `x/feepay`."""
    config = JunoRelayerConfig(
        contract_address=contract_address,
        from_key=from_key,
        chain_id=chain_id,
        node=node,
        junod_bin=junod_bin,
        gas=gas,
        broadcast_mode=broadcast_mode,
        keyring_backend=keyring_backend,
        max_retries=max_retries,
        retry_backoff_seconds=retry_backoff_seconds,
        timeout_seconds=timeout_seconds,
        normalize_signature=normalize_signature,
        fallback_nodes=fallback_nodes,
    )
    relayer = JunoAnchorRelayer(config, runner=runner, sleep_fn=sleep_fn)
    return relayer.anchor_receipt(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
        model_id=model_id,
        chat_seed=chat_seed,
        functional_evidence=functional_evidence,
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
