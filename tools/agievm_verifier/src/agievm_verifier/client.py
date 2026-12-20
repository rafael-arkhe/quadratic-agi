"""Cliente verificador S3 (zero-web3) do AGIEVM sobre JSON-RPC puro."""

from __future__ import annotations

import hashlib
import json
from collections.abc import MutableMapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from .abi import (
    SELECTOR_MODEL_REGISTRY,
    WORMGRAPH_RECEIPT_ANCHORED_TOPIC,
    ActionReceiptAnchoredEvent,
    ActionReceiptV2AnchoredEvent,
    Answer,
    ReasonCodes,
    ReceiptAnchoredEvent,
    WormGraphReceiptAnchoredEvent,
    bytes_to_hex,
    compute_receipt_hash,
    compute_receipt_hash_v2,
    compute_skill_bound_receipt_hash,
    compute_typed_receipt_hash,
    decode_action_receipt_anchored_log,
    decode_action_receipt_v2_anchored_log,
    decode_address,
    decode_answer,
    decode_receipt_anchored_log,
    decode_resolve,
    decode_wormgraph_receipt_log,
    encode_replay,
    encode_resolve,
    hex_to_bytes,
)
from .agi_n1_receipt_canon import assert_tcb_isolated
from .mmr import verify_anchored_receipt_bundle, verify_wormgraph_receipt_chain
from .replay_oracle import (
    ERR_REPLAY_TRANSCRIPT_MISMATCH,
    ReplayOracleError,
    verify_replay_answer,
)
from .rpc import JsonRpcClient, JsonRpcError, is_timeout_exception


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


class ReceiptVerificationError(ValueError):
    """Erro levantado quando a verificação S3 de um recibo AGIEVM falha."""

    def __init__(self, message: str, *, error_code: str | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code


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


@dataclass(frozen=True)
class ReceiptVerificationResult:
    """Resultado consolidado da verificação S3 de um recibo AGIEVM."""

    tx_hash: str
    gate_address: str
    model_address: str
    event: ReceiptAnchoredEvent
    replay_answer: Answer
    computed_reply_hash: bytes
    computed_receipt_hash: bytes | None
    replay_transcript_hash: bytes | None = None


def _verify_replay_via_oracle(
    *,
    prompt: bytes,
    expected_seed: bytes,
    replay_answer: Answer,
    expected_reply_hash: bytes | None,
) -> tuple[bytes, bytes]:
    """Valida `IChatModel.replay()` via contrato diferencial canônico (fail-closed)."""
    try:
        verdict = verify_replay_answer(
            prompt=prompt,
            expected_seed=expected_seed,
            answer=replay_answer,
            expected_reply_hash=expected_reply_hash,
        )
    except ReplayOracleError as exc:
        raise ReceiptVerificationError(
            str(exc),
            error_code=exc.error_code or ERR_REPLAY_TRANSCRIPT_MISMATCH,
        ) from exc
    return verdict.reply_hash, verdict.transcript_hash


def extract_receipt_anchored_event(
    tx_receipt: dict[str, Any],
    gate_address: str | None = None,
) -> ReceiptAnchoredEvent:
    """Localiza e decodifica o evento `ReceiptAnchored` em um recibo de transação JSON-RPC."""
    status = tx_receipt.get("status")
    if status is not None and int(status, 16) != 1:
        raise ReceiptVerificationError(
            f"Transação falhou on-chain (status={status!r})",
            error_code="TX_REVERTED",
        )

    target_gate = gate_address.lower() if gate_address else None
    logs = tx_receipt.get("logs", [])
    if not isinstance(logs, list):
        raise ReceiptVerificationError("Campo 'logs' ausente ou inválido no recibo")

    for log in logs:
        if not isinstance(log, dict):
            continue
        emitter = str(log.get("address", "")).lower()
        if target_gate is not None and emitter != target_gate:
            continue
        try:
            return decode_receipt_anchored_log(log)
        except Exception:
            continue

    raise ReceiptVerificationError("Evento ReceiptAnchored não encontrado nos logs da transação")


def verify_stage0_receipt(
    rpc_client: JsonRpcClient,
    *,
    tx_hash: str,
    prompt: bytes,
    gate_address: str | None = None,
    model_registry_address: str | None = None,
    model_address: str | None = None,
    nonce: int | None = None,
    expected_chat_seed: bytes | str | None = None,
    expected_model_id: bytes | str | None = None,
    expected_receipt_hash: bytes | str | None = None,
    block: str | None = None,
) -> ReceiptVerificationResult:
    """Executa a verificação S3 completa: rederiva `chat_seed` e `model_id` e valida `replay()`."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    tx_receipt = rpc_client.eth_get_transaction_receipt(tx_hash)
    if tx_receipt is None:
        raise ReceiptVerificationError(
            f"Recibo de transação não encontrado para {tx_hash}",
            error_code="RECEIPT_NOT_FOUND",
        )

    event = extract_receipt_anchored_event(tx_receipt, gate_address=gate_address)
    resolved_gate = (gate_address or event.emitter or "").lower()
    if not resolved_gate:
        raise ReceiptVerificationError("Endereço do ActionGate não encontrado no recibo")

    if expected_chat_seed is not None:
        exp_seed = hex_to_bytes(expected_chat_seed, expected_len=32)
        if event.chat_seed != exp_seed:
            raise ReceiptVerificationError(
                f"Divergência em chat_seed: esperado {bytes_to_hex(exp_seed)}, "
                f"ancorado {bytes_to_hex(event.chat_seed)}"
            )

    if expected_model_id is not None:
        exp_model_id = hex_to_bytes(expected_model_id, expected_len=32)
        if event.model_id != exp_model_id:
            raise ReceiptVerificationError(
                f"Divergência em model_id: esperado {bytes_to_hex(exp_model_id)}, "
                f"ancorado {bytes_to_hex(event.model_id)}"
            )

    if expected_receipt_hash is not None:
        exp_receipt = hex_to_bytes(expected_receipt_hash, expected_len=32)
        if event.receipt_hash != exp_receipt:
            raise ReceiptVerificationError(
                f"Divergência em receipt_hash: esperado {bytes_to_hex(exp_receipt)}, "
                f"ancorado {bytes_to_hex(event.receipt_hash)}"
            )

    computed_receipt: bytes | None = None
    if nonce is not None:
        computed_receipt = compute_receipt_hash(
            proposal_hash=event.proposal_hash,
            model_id=event.model_id,
            nonce=nonce,
            chat_seed=event.chat_seed,
            reply_hash=event.reply_hash,
            gate_version=event.gate_version,
            policy_id=event.policy_id,
            signature_scheme=event.signature_scheme,
        )
        if computed_receipt != event.receipt_hash:
            raise ReceiptVerificationError(
                f"receiptHash rederivado ({bytes_to_hex(computed_receipt)}) "
                f"diverge do ancorado ({bytes_to_hex(event.receipt_hash)})"
            )

    call_block = block or tx_receipt.get("blockNumber") or "latest"

    resolved_model = model_address.lower() if model_address else None
    if resolved_model is None:
        registry_addr = model_registry_address
        if registry_addr is None:
            raw_registry = rpc_client.eth_call(
                resolved_gate, SELECTOR_MODEL_REGISTRY, block=call_block
            )
            registry_addr = decode_address(raw_registry)
        raw_model = rpc_client.eth_call(
            registry_addr, encode_resolve(event.model_id), block=call_block
        )
        resolved_model = decode_resolve(raw_model)

    if resolved_model == "0x" + ("00" * 20):
        raise ReceiptVerificationError(
            f"model_id {bytes_to_hex(event.model_id)} resolveu para address(0)"
        )

    replay_calldata = encode_replay(prompt, event.chat_seed)
    raw_answer = rpc_client.eth_call(resolved_model, replay_calldata, block=call_block)
    replay_answer = decode_answer(raw_answer)

    computed_reply_hash, replay_transcript_hash = _verify_replay_via_oracle(
        prompt=prompt,
        expected_seed=event.chat_seed,
        replay_answer=replay_answer,
        expected_reply_hash=event.reply_hash,
    )

    return ReceiptVerificationResult(
        tx_hash=tx_hash,
        gate_address=resolved_gate,
        model_address=resolved_model,
        event=event,
        replay_answer=replay_answer,
        computed_reply_hash=computed_reply_hash,
        computed_receipt_hash=computed_receipt,
        replay_transcript_hash=replay_transcript_hash,
    )


@dataclass(frozen=True)
class Stage1VerificationResult:
    """Resultado da verificação Stage 1 (`WormGraphReceiptAnchor` + MMR Keccak-256)."""

    anchor_address: str
    receipts: tuple[WormGraphReceiptAnchoredEvent, ...]
    latest_mmr_root: bytes
    replay_answer: Answer | None = None
    computed_reply_hash: bytes | None = None
    replay_transcript_hash: bytes | None = None


@dataclass(frozen=True)
class Stage3VerificationResult:
    """Resultado da verificação Stage 3 / V2 (`ActionReceiptV2Anchored` 15 campos, `ActionReceiptAnchored` 11 campos ou `ReceiptAnchored` 10 campos)."""

    tx_hash: str
    variant: str
    gate_address: str
    model_address: str
    event: ReceiptAnchoredEvent | ActionReceiptAnchoredEvent | ActionReceiptV2AnchoredEvent
    replay_answer: Answer
    computed_reply_hash: bytes
    computed_receipt_hash: bytes | None
    replay_transcript_hash: bytes | None = None


@dataclass(frozen=True)
class OfflineMmrVerificationResult:
    """Resultado da verificação offline de bundle AKG-MMR-v2 (BLAKE3-256)."""

    verified: bool
    onchain_root: str
    leaf_digest: str
    receipt_hash: str


@dataclass(frozen=True)
class AutoReceiptVerificationResult:
    """Resultado estruturado unificado da verificação S3 (`stage0`, `stage1` ou `stage3`)."""

    mode: str
    verified: bool
    variant: str
    tx_hash: str | None = None
    gate_address: str | None = None
    anchor_address: str | None = None
    model_address: str | None = None
    stage0: ReceiptVerificationResult | None = None
    stage1: Stage1VerificationResult | None = None
    stage3: Stage3VerificationResult | None = None


def extract_stage3_event(
    tx_receipt: dict[str, Any],
    gate_address: str | None = None,
    *,
    allow_legacy: bool = True,
) -> tuple[str, ReceiptAnchoredEvent | ActionReceiptAnchoredEvent | ActionReceiptV2AnchoredEvent]:
    """Extrai `ActionReceiptV2Anchored` (canônico V2) e, se `allow_legacy=True`, eventos legados."""
    status = tx_receipt.get("status")
    if status is not None and int(status, 16) != 1:
        raise ReceiptVerificationError(
            f"Transação falhou on-chain (status={status!r})",
            error_code="TX_REVERTED",
        )

    target_gate = gate_address.lower() if gate_address else None
    logs = tx_receipt.get("logs", [])
    if not isinstance(logs, list):
        raise ReceiptVerificationError("Campo 'logs' ausente ou inválido no recibo")

    fallback_typed: ActionReceiptAnchoredEvent | None = None
    fallback_receipt: ReceiptAnchoredEvent | None = None
    for log in logs:
        if not isinstance(log, dict):
            continue
        emitter = str(log.get("address", "")).lower()
        if target_gate is not None and emitter != target_gate:
            continue
        try:
            return "v2-15", decode_action_receipt_v2_anchored_log(log)
        except Exception:
            pass
        if not allow_legacy:
            continue
        if fallback_typed is None:
            try:
                fallback_typed = decode_action_receipt_anchored_log(log)
                continue
            except Exception:
                pass
        if fallback_receipt is None:
            try:
                fallback_receipt = decode_receipt_anchored_log(log)
            except Exception:
                continue

    if fallback_typed is not None:
        return "typed-11", fallback_typed
    if fallback_receipt is not None:
        return "skill-bound-10", fallback_receipt

    if not allow_legacy:
        raise ReceiptVerificationError(
            "Evento canônico ActionReceiptV2Anchored não encontrado nos logs da transação"
        )
    raise ReceiptVerificationError(
        "Evento ActionReceiptV2Anchored, ActionReceiptAnchored ou ReceiptAnchored não encontrado nos logs da transação"
    )


def verify_stage1_receipts(
    rpc_client: JsonRpcClient,
    *,
    anchor_address: str,
    from_block: str = "0x0",
    to_block: str = "latest",
    model_address: str | None = None,
    prompt: bytes | None = None,
    expected_reply_hash: bytes | str | None = None,
    block: str | None = None,
) -> Stage1VerificationResult:
    """Verifica cadeia Stage 1 (`WormGraphReceiptAnchor`) via `eth_getLogs` + MMR Keccak-256 + `replay()`."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    logs = rpc_client.eth_get_logs(
        {
            "address": anchor_address.lower(),
            "fromBlock": from_block,
            "toBlock": to_block,
            "topics": [bytes_to_hex(WORMGRAPH_RECEIPT_ANCHORED_TOPIC)],
        }
    )
    if not logs:
        raise ReceiptVerificationError(
            f"Nenhum log ReceiptAnchored Stage 1 encontrado para {anchor_address}",
            error_code="RECEIPT_NOT_FOUND",
        )

    events = tuple(decode_wormgraph_receipt_log(log) for log in logs)
    ok_chain, chain_errors = verify_wormgraph_receipt_chain(events)
    if not ok_chain:
        raise ReceiptVerificationError(
            "Falha na cadeia Stage 1 WormGraphReceiptAnchor: " + "; ".join(chain_errors),
            error_code="MMR_PROOF_INVALID",
        )

    latest = events[-1]
    replay_answer: Answer | None = None
    computed_reply_hash: bytes | None = None
    replay_transcript_hash: bytes | None = None
    if model_address is not None and prompt is not None:
        call_block = block or (
            hex(latest.block_number) if latest.block_number is not None else "latest"
        )
        raw_answer = rpc_client.eth_call(
            model_address.lower(),
            encode_replay(prompt, latest.chat_seed),
            block=call_block,
        )
        replay_answer = decode_answer(raw_answer)
        exp_reply = (
            hex_to_bytes(expected_reply_hash, expected_len=32)
            if expected_reply_hash is not None
            else None
        )
        computed_reply_hash, replay_transcript_hash = _verify_replay_via_oracle(
            prompt=prompt,
            expected_seed=latest.chat_seed,
            replay_answer=replay_answer,
            expected_reply_hash=exp_reply,
        )

    return Stage1VerificationResult(
        anchor_address=anchor_address.lower(),
        receipts=events,
        latest_mmr_root=latest.mmr_root,
        replay_answer=replay_answer,
        computed_reply_hash=computed_reply_hash,
        replay_transcript_hash=replay_transcript_hash,
    )


def verify_stage3_receipt(
    rpc_client: JsonRpcClient,
    *,
    tx_hash: str,
    prompt: bytes,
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
    allow_legacy: bool = True,
) -> Stage3VerificationResult:
    """Verifica recibo Stage 3 / V2 (com validação fail-closed do Seam S6) + `IChatModel.replay()`."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    if reason_code is not None:
        rc = hex_to_bytes(reason_code, expected_len=32)
        if rc == ReasonCodes.WARDEN_HOLD:
            raise ReceiptVerificationError(
                "Recibo rejeitado fail-closed pelo Seam S6: estado WARDEN_HOLD ativo"
            )
        if rc == ReasonCodes.REJECTED_AXIOMATIC_INVARIANT:
            raise ReceiptVerificationError(
                "Recibo rejeitado fail-closed pelo Seam S6: REJECTED_AXIOMATIC_INVARIANT"
            )
        if rc == ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE:
            raise ReceiptVerificationError(
                "Recibo rejeitado fail-closed pelo Seam S6: REJECTED_SEAM_S6_UNAVAILABLE"
            )

    tx_receipt = rpc_client.eth_get_transaction_receipt(tx_hash)
    if tx_receipt is None:
        raise ReceiptVerificationError(
            f"Recibo de transação não encontrado para {tx_hash}",
            error_code="RECEIPT_NOT_FOUND",
        )

    variant, event = extract_stage3_event(
        tx_receipt,
        gate_address=gate_address,
        allow_legacy=allow_legacy,
    )
    resolved_gate = (gate_address or event.emitter or "").lower()
    if not resolved_gate:
        raise ReceiptVerificationError("Endereço do ActionGate não encontrado no recibo")

    if expected_chat_seed is not None:
        exp_seed = hex_to_bytes(expected_chat_seed, expected_len=32)
        if event.chat_seed != exp_seed:
            raise ReceiptVerificationError(
                f"Divergência em chat_seed: esperado {bytes_to_hex(exp_seed)}, "
                f"ancorado {bytes_to_hex(event.chat_seed)}"
            )

    if expected_model_id is not None:
        exp_model_id = hex_to_bytes(expected_model_id, expected_len=32)
        if event.model_id != exp_model_id:
            raise ReceiptVerificationError(
                f"Divergência em model_id: esperado {bytes_to_hex(exp_model_id)}, "
                f"ancorado {bytes_to_hex(event.model_id)}"
            )

    if expected_receipt_hash is not None:
        exp_receipt = hex_to_bytes(expected_receipt_hash, expected_len=32)
        if event.receipt_hash != exp_receipt:
            raise ReceiptVerificationError(
                f"Divergência em receipt_hash: esperado {bytes_to_hex(exp_receipt)}, "
                f"ancorado {bytes_to_hex(event.receipt_hash)}"
            )

    computed_receipt: bytes | None = None
    if isinstance(event, ActionReceiptV2AnchoredEvent):
        if nonce is not None and event.nonce != nonce:
            raise ReceiptVerificationError(
                f"Divergência em nonce: esperado {nonce}, ancorado {event.nonce}"
            )
        if skill_id is not None:
            exp_skill_id = hex_to_bytes(skill_id, expected_len=32)
            if event.skill_id != exp_skill_id:
                raise ReceiptVerificationError(
                    f"Divergência em skill_id: esperado {bytes_to_hex(exp_skill_id)}, "
                    f"ancorado {bytes_to_hex(event.skill_id)}"
                )
        if skill_hash is not None:
            exp_skill_hash = hex_to_bytes(skill_hash, expected_len=32)
            if event.skill_hash != exp_skill_hash:
                raise ReceiptVerificationError(
                    f"Divergência em skill_hash: esperado {bytes_to_hex(exp_skill_hash)}, "
                    f"ancorado {bytes_to_hex(event.skill_hash)}"
                )
        zero32 = b"\x00" * 32
        if expected_constitutional_root is not None:
            exp_root = hex_to_bytes(expected_constitutional_root, expected_len=32)
            if exp_root == zero32:
                raise ReceiptVerificationError(
                    "expected_constitutional_root não pode ser zero no Seam S6"
                )
            if event.constitutional_root != exp_root:
                raise ReceiptVerificationError(
                    f"Divergência em constitutionalRoot (Seam S6): esperado {bytes_to_hex(exp_root)}, "
                    f"ancorado {bytes_to_hex(event.constitutional_root)}"
                )
        if require_seam_s6:
            if event.constitutional_root == zero32:
                raise ReceiptVerificationError(
                    "Recibo rejeitado fail-closed: constitutionalRoot nulo com Seam S6 obrigatório"
                )
            if event.quorum_digest == zero32:
                raise ReceiptVerificationError(
                    "Recibo rejeitado fail-closed: quorumDigest nulo com Seam S6 obrigatório"
                )
        elif event.constitutional_root != zero32 and event.quorum_digest == zero32:
            raise ReceiptVerificationError(
                "Recibo rejeitado fail-closed: constitutionalRoot ancorado sem quorumDigest"
            )
        computed_receipt = compute_receipt_hash_v2(
            proposal_hash=event.proposal_hash,
            model_id=event.model_id,
            nonce=event.nonce,
            chat_seed=event.chat_seed,
            reply_hash=event.reply_hash,
            gate_version=event.gate_version,
            policy_id=event.policy_id,
            signature_scheme=event.signature_scheme,
            capability_flags=event.capability_flags,
            action_type=event.action_type,
            dapp_name=event.dapp_name,
            skill_id=event.skill_id,
            skill_hash=event.skill_hash,
            proof_scheme_id=event.proof_scheme_id,
            proof_digest=event.proof_digest,
            constitutional_root=event.constitutional_root,
            quorum_digest=event.quorum_digest,
        )
        if computed_receipt != event.receipt_hash:
            raise ReceiptVerificationError(
                f"receiptHash V2 rederivado ({bytes_to_hex(computed_receipt)}) "
                f"diverge do ancorado ({bytes_to_hex(event.receipt_hash)})"
            )
    elif isinstance(event, ActionReceiptAnchoredEvent):
        if skill_hash is not None:
            exp_skill_hash = hex_to_bytes(skill_hash, expected_len=32)
            if event.skill_hash != exp_skill_hash:
                raise ReceiptVerificationError(
                    f"Divergência em skill_hash: esperado {bytes_to_hex(exp_skill_hash)}, "
                    f"ancorado {bytes_to_hex(event.skill_hash)}"
                )
        if nonce is not None:
            computed_receipt = compute_typed_receipt_hash(
                proposal_hash=event.proposal_hash,
                model_id=event.model_id,
                nonce=nonce,
                chat_seed=event.chat_seed,
                reply_hash=event.reply_hash,
                gate_version=event.gate_version,
                policy_id=event.policy_id,
                signature_scheme=event.signature_scheme,
                action_type=event.action_type,
                dapp_name=event.dapp_name,
                skill_hash=event.skill_hash,
            )
            if computed_receipt != event.receipt_hash:
                raise ReceiptVerificationError(
                    f"receiptHash tipado rederivado ({bytes_to_hex(computed_receipt)}) "
                    f"diverge do ancorado ({bytes_to_hex(event.receipt_hash)})"
                )
    elif nonce is not None:
        if skill_id is None or skill_hash is None:
            raise ReceiptVerificationError(
                "skill_id e skill_hash são obrigatórios para rederivar receiptHash skill-bound (10 campos)"
            )
        computed_receipt = compute_skill_bound_receipt_hash(
            proposal_hash=event.proposal_hash,
            model_id=event.model_id,
            nonce=nonce,
            skill_id=skill_id,
            skill_hash=skill_hash,
            chat_seed=event.chat_seed,
            reply_hash=event.reply_hash,
            gate_version=event.gate_version,
            policy_id=event.policy_id,
            signature_scheme=event.signature_scheme,
        )
        if computed_receipt != event.receipt_hash:
            raise ReceiptVerificationError(
                f"receiptHash skill-bound rederivado ({bytes_to_hex(computed_receipt)}) "
                f"diverge do ancorado ({bytes_to_hex(event.receipt_hash)})"
            )

    call_block = block or tx_receipt.get("blockNumber") or "latest"

    resolved_model = model_address.lower() if model_address else None
    if resolved_model is None:
        registry_addr = model_registry_address
        if registry_addr is None:
            raw_registry = rpc_client.eth_call(
                resolved_gate, SELECTOR_MODEL_REGISTRY, block=call_block
            )
            registry_addr = decode_address(raw_registry)
        raw_model = rpc_client.eth_call(
            registry_addr, encode_resolve(event.model_id), block=call_block
        )
        resolved_model = decode_resolve(raw_model)

    if resolved_model == "0x" + ("00" * 20):
        raise ReceiptVerificationError(
            f"model_id {bytes_to_hex(event.model_id)} resolveu para address(0)"
        )

    raw_answer = rpc_client.eth_call(
        resolved_model, encode_replay(prompt, event.chat_seed), block=call_block
    )
    replay_answer = decode_answer(raw_answer)

    computed_reply_hash, replay_transcript_hash = _verify_replay_via_oracle(
        prompt=prompt,
        expected_seed=event.chat_seed,
        replay_answer=replay_answer,
        expected_reply_hash=event.reply_hash,
    )

    return Stage3VerificationResult(
        tx_hash=tx_hash,
        variant=variant,
        gate_address=resolved_gate,
        model_address=resolved_model,
        event=event,
        replay_answer=replay_answer,
        computed_reply_hash=computed_reply_hash,
        computed_receipt_hash=computed_receipt,
        replay_transcript_hash=replay_transcript_hash,
    )


def verify_tx_receipt_auto(
    rpc_client: JsonRpcClient,
    *,
    mode: str = "auto",
    tx_hash: str | None = None,
    prompt: bytes | None = None,
    gate_address: str | None = None,
    anchor_address: str | None = None,
    from_block: str = "0x0",
    to_block: str = "latest",
    model_registry_address: str | None = None,
    model_address: str | None = None,
    nonce: int | None = None,
    skill_id: bytes | str | None = None,
    skill_hash: bytes | str | None = None,
    expected_chat_seed: bytes | str | None = None,
    expected_model_id: bytes | str | None = None,
    expected_receipt_hash: bytes | str | None = None,
    expected_reply_hash: bytes | str | None = None,
    expected_constitutional_root: bytes | str | None = None,
    require_seam_s6: bool = False,
    reason_code: bytes | str | None = None,
    block: str | None = None,
    allow_legacy_stage3: bool = False,
) -> AutoReceiptVerificationResult:
    """Ponto de entrada unificado S3 para `stage0`, `stage1`, `stage3` ou detecção `auto`.

    No modo `stage3` (ou `auto`), aceita o evento canônico `ActionReceiptV2Anchored` por padrão
    e só habilita fallback para eventos legados (`ActionReceiptAnchored` 11 campos ou
    `ReceiptAnchored` skill-bound 10 campos) quando `allow_legacy_stage3=True` é solicitado.
    """
    resolved_mode = mode.strip().lower()
    if resolved_mode not in {"auto", "stage0", "stage1", "stage3"}:
        raise ReceiptVerificationError(
            f"Modo de verificação inválido: {mode!r} (esperado: auto, stage0, stage1 ou stage3)"
        )

    if resolved_mode == "stage1" or (
        resolved_mode == "auto" and anchor_address is not None and tx_hash is None
    ):
        if not anchor_address:
            raise ReceiptVerificationError("anchor_address é obrigatório no modo stage1")
        stage1_res = verify_stage1_receipts(
            rpc_client,
            anchor_address=anchor_address,
            from_block=from_block,
            to_block=to_block,
            model_address=model_address,
            prompt=prompt,
            expected_reply_hash=expected_reply_hash,
            block=block,
        )
        return AutoReceiptVerificationResult(
            mode="stage1",
            verified=True,
            variant="wormgraph-6",
            anchor_address=stage1_res.anchor_address,
            model_address=model_address.lower() if model_address else None,
            stage1=stage1_res,
        )

    if not tx_hash:
        raise ReceiptVerificationError(f"tx_hash é obrigatório no modo {resolved_mode}")
    if prompt is None:
        raise ReceiptVerificationError(f"prompt é obrigatório no modo {resolved_mode}")

    if resolved_mode == "auto":
        tx_receipt = rpc_client.eth_get_transaction_receipt(tx_hash)
        if tx_receipt is None:
            raise ReceiptVerificationError(
                f"Recibo de transação não encontrado para {tx_hash}",
                error_code="RECEIPT_NOT_FOUND",
            )
        try:
            extract_stage3_event(
                tx_receipt,
                gate_address=gate_address,
                allow_legacy=False,
            )
            resolved_mode = "stage3"
        except ReceiptVerificationError:
            if allow_legacy_stage3:
                try:
                    variant, _ = extract_stage3_event(
                        tx_receipt,
                        gate_address=gate_address,
                        allow_legacy=True,
                    )
                    if variant == "typed-11" or (
                        variant == "skill-bound-10"
                        and skill_id is not None
                        and skill_hash is not None
                    ):
                        resolved_mode = "stage3"
                    else:
                        resolved_mode = "stage0"
                except ReceiptVerificationError:
                    resolved_mode = "stage0"
            else:
                resolved_mode = "stage0"

    if resolved_mode == "stage0":
        stage0_res = verify_stage0_receipt(
            rpc_client,
            tx_hash=tx_hash,
            prompt=prompt,
            gate_address=gate_address,
            model_registry_address=model_registry_address,
            model_address=model_address,
            nonce=nonce,
            expected_chat_seed=expected_chat_seed,
            expected_model_id=expected_model_id,
            expected_receipt_hash=expected_receipt_hash,
            block=block,
        )
        return AutoReceiptVerificationResult(
            mode="stage0",
            verified=True,
            variant="stage0-8",
            tx_hash=stage0_res.tx_hash,
            gate_address=stage0_res.gate_address,
            model_address=stage0_res.model_address,
            stage0=stage0_res,
        )

    stage3_res = verify_stage3_receipt(
        rpc_client,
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
        allow_legacy=allow_legacy_stage3,
    )
    return AutoReceiptVerificationResult(
        mode="stage3",
        verified=True,
        variant=stage3_res.variant,
        tx_hash=stage3_res.tx_hash,
        gate_address=stage3_res.gate_address,
        model_address=stage3_res.model_address,
        stage3=stage3_res,
    )


def verify_offline_mmr_bundle(bundle: dict[str, Any]) -> OfflineMmrVerificationResult:
    """Verifica offline um bundle de recibo `ActionGate` + prova de inclusão AKG-MMR-v2."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    ok, errors = verify_anchored_receipt_bundle(bundle)
    if not ok:
        raise ReceiptVerificationError(
            "Falha na verificação offline AKG-MMR-v2: " + "; ".join(errors),
            error_code="MMR_PROOF_INVALID",
        )
    return OfflineMmrVerificationResult(
        verified=True,
        onchain_root=str(bundle["onchain_root"]),
        leaf_digest=str(bundle["mmr_proof"]["leaf_digest"]),
        receipt_hash=str(bundle["receipt"]["receipt_hash"]),
    )
