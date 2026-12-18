"""Cliente verificador S3 (zero-web3) do AGIEVM sobre JSON-RPC puro."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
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
    keccak256,
)
from .mmr import verify_anchored_receipt_bundle, verify_wormgraph_receipt_chain
from .rpc import JsonRpcClient


class ReceiptVerificationError(ValueError):
    """Erro levantado quando a verificação S3 de um recibo AGIEVM falha."""

    def __init__(self, message: str, *, error_code: str | None = None) -> None:
        super().__init__(message)
        self.error_code = error_code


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


@dataclass(frozen=True)
class Stage1VerificationResult:
    """Resultado da verificação Stage 1 (`WormGraphReceiptAnchor` + MMR Keccak-256)."""

    anchor_address: str
    receipts: tuple[WormGraphReceiptAnchoredEvent, ...]
    latest_mmr_root: bytes
    replay_answer: Answer | None = None
    computed_reply_hash: bytes | None = None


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


@dataclass(frozen=True)
class OfflineMmrVerificationResult:
    """Resultado da verificação offline de bundle AKG-MMR-v2 (BLAKE3-256)."""

    verified: bool
    onchain_root: str
    leaf_digest: str
    receipt_hash: str


def extract_stage3_event(
    tx_receipt: dict[str, Any],
    gate_address: str | None = None,
) -> tuple[str, ReceiptAnchoredEvent | ActionReceiptAnchoredEvent | ActionReceiptV2AnchoredEvent]:
    """Extrai `ActionReceiptV2Anchored` (V2, 15 campos), `ActionReceiptAnchored` (tipado, 11 campos) ou `ReceiptAnchored` (skill-bound, 10 campos)."""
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
        if replay_answer.seed != latest.chat_seed:
            raise ReceiptVerificationError(
                f"replay().seed ({bytes_to_hex(replay_answer.seed)}) "
                f"diverge de chat_seed ({bytes_to_hex(latest.chat_seed)})"
            )
        if replay_answer.read != prompt:
            raise ReceiptVerificationError("replay().read diverge do prompt original")
        computed_reply_hash = keccak256(replay_answer.reply)
        if expected_reply_hash is not None:
            exp_reply = hex_to_bytes(expected_reply_hash, expected_len=32)
            if computed_reply_hash != exp_reply:
                raise ReceiptVerificationError(
                    f"keccak256(replay().reply) ({bytes_to_hex(computed_reply_hash)}) "
                    f"diverge de replyHash esperado ({bytes_to_hex(exp_reply)})"
                )

    return Stage1VerificationResult(
        anchor_address=anchor_address.lower(),
        receipts=events,
        latest_mmr_root=latest.mmr_root,
        replay_answer=replay_answer,
        computed_reply_hash=computed_reply_hash,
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
) -> Stage3VerificationResult:
    """Verifica recibo Stage 3 / V2 (com validação fail-closed do Seam S6) + `IChatModel.replay()`."""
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

    variant, event = extract_stage3_event(tx_receipt, gate_address=gate_address)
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
            plan_id=event.plan_id,
            step_index=event.step_index,
            parent_receipt_hash=event.parent_receipt_hash,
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

    return Stage3VerificationResult(
        tx_hash=tx_hash,
        variant=variant,
        gate_address=resolved_gate,
        model_address=resolved_model,
        event=event,
        replay_answer=replay_answer,
        computed_reply_hash=computed_reply_hash,
        computed_receipt_hash=computed_receipt,
    )


def verify_htn_causal_chain(
    events: Sequence[ActionReceiptV2AnchoredEvent],
    *,
    expected_plan_id: bytes | str | None = None,
) -> tuple[bool, list[str]]:
    """Reconstrói e valida a cadeia causal HTN (`parentReceiptHash`, `planId`, `stepIndex`) sem importar `arkhe-runtime`."""
    errors: list[str] = []
    if not events:
        return False, ["cadeia HTN vazia"]

    zero_bytes32 = b"\x00" * 32
    target_plan = (
        hex_to_bytes(expected_plan_id, expected_len=32)
        if expected_plan_id is not None
        else events[0].plan_id
    )
    if target_plan == zero_bytes32:
        errors.append("plan_id nulo no passo inicial da cadeia HTN")

    prev_receipt_hash = zero_bytes32
    prev_step_index: int | None = None
    for idx, event in enumerate(events):
        if event.plan_id != target_plan:
            errors.append(
                f"passo {idx}: divergência em plan_id "
                f"(esperado {bytes_to_hex(target_plan)}, obtido {bytes_to_hex(event.plan_id)})"
            )
        if prev_step_index is not None and event.step_index <= prev_step_index:
            errors.append(
                f"passo {idx}: step_index não estritamente crescente "
                f"({event.step_index} <= {prev_step_index})"
            )
        if event.parent_receipt_hash != prev_receipt_hash:
            errors.append(
                f"passo {idx}: parent_receipt_hash diverge "
                f"(esperado {bytes_to_hex(prev_receipt_hash)}, "
                f"obtido {bytes_to_hex(event.parent_receipt_hash)})"
            )
        prev_receipt_hash = event.receipt_hash
        prev_step_index = event.step_index

    return len(errors) == 0, errors


def verify_offline_mmr_bundle(bundle: dict[str, Any]) -> OfflineMmrVerificationResult:
    """Verifica offline um bundle de recibo `ActionGate` + prova de inclusão AKG-MMR-v2."""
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
