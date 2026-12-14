"""Cliente S1/S3 do AGIEVM Stage 0 sobre JSON-RPC puro."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .abi import (
    SELECTOR_MODEL_REGISTRY,
    Answer,
    ReasonCodes,
    ReceiptAnchoredEvent,
    bytes_to_hex,
    compute_message_hash_local,
    compute_receipt_hash,
    decode_address,
    decode_answer,
    decode_receipt_anchored_log,
    decode_resolve,
    encode_execute_action,
    encode_replay,
    encode_resolve,
    hex_to_bytes,
    keccak256,
)
from .rpc import JsonRpcClient
from .signing import derive_signer_address, sign_digest_low_s


class ReceiptVerificationError(ValueError):
    """Erro levantado quando a verificação S3 de um recibo Stage 0 falha."""


@dataclass(frozen=True)
class SignedActionRequest:
    """Requisição S1 pronta para envio ao contrato `ActionGate.executeAction`."""

    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes
    calldata: bytes


@dataclass(frozen=True)
class ReceiptVerificationResult:
    """Resultado consolidado da verificação S3 de um recibo Stage 0."""

    tx_hash: str
    gate_address: str
    model_address: str
    event: ReceiptAnchoredEvent
    replay_answer: Answer
    computed_reply_hash: bytes
    computed_receipt_hash: bytes | None


def build_signed_action_request(
    *,
    chain_id: int,
    gate_address: str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    private_key: bytes | str,
    signature_scheme: bytes | str = ReasonCodes.SCHEME_ECDSA_SECP256K1,
) -> SignedActionRequest:
    """Constrói e assina (S1) uma chamada `ActionGate.executeAction` com low-s estrito."""
    digest = compute_message_hash_local(
        chain_id=chain_id,
        gate_address=gate_address,
        gate_version=gate_version,
        policy_id=policy_id,
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
    )
    signature = sign_digest_low_s(private_key, digest)
    pubkey = derive_signer_address(private_key)
    scheme_bytes = hex_to_bytes(signature_scheme, expected_len=32)
    calldata = encode_execute_action(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
        signature=signature,
        pubkey=pubkey,
        signature_scheme=scheme_bytes,
    )
    return SignedActionRequest(
        message_hash=digest,
        signature=signature,
        pubkey=pubkey,
        signature_scheme=scheme_bytes,
        calldata=calldata,
    )


def extract_receipt_anchored_event(
    tx_receipt: dict[str, Any],
    gate_address: str | None = None,
) -> ReceiptAnchoredEvent:
    """Localiza e decodifica o evento `ReceiptAnchored` em um recibo de transação JSON-RPC."""
    status = tx_receipt.get("status")
    if status is not None and int(status, 16) != 1:
        raise ReceiptVerificationError(f"Transação falhou on-chain (status={status!r})")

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
    tx_receipt = rpc_client.eth_get_transaction_receipt(tx_hash)
    if tx_receipt is None:
        raise ReceiptVerificationError(f"Recibo de transação não encontrado para {tx_hash}")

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

    if replay_answer.seed != event.chat_seed:
        raise ReceiptVerificationError(
            f"replay().seed ({bytes_to_hex(replay_answer.seed)}) "
            f"diverge de chat_seed ({bytes_to_hex(event.chat_seed)})"
        )

    computed_reply_hash = keccak256(replay_answer.reply)
    if computed_reply_hash != event.reply_hash:
        raise ReceiptVerificationError(
            f"keccak256(replay().reply) ({bytes_to_hex(computed_reply_hash)}) "
            f"diverge de replyHash ({bytes_to_hex(event.reply_hash)})"
        )

    if replay_answer.read != prompt:
        raise ReceiptVerificationError("replay().read diverge do prompt original")

    return ReceiptVerificationResult(
        tx_hash=tx_hash,
        gate_address=resolved_gate,
        model_address=resolved_model,
        event=event,
        replay_answer=replay_answer,
        computed_reply_hash=computed_reply_hash,
        computed_receipt_hash=computed_receipt,
    )
