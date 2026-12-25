#!/usr/bin/env python3
"""Verificador externo unificado de recibos AGIEVM (Seam S3 — wrapper fino sobre `agievm_verifier`).

Delega toda a codificação/decodificação ABI (incluindo `ActionReceiptV2Anchored` de 18 parâmetros),
rederivação de `receiptHash`, MMR e validação `IChatModel.replay()` para a fonte canônica única
`tools/agievm_verifier`, preservando a CLI (`--mode stage0|stage1|stage3|offline-mmr`), a
compatibilidade `eth_hash`/stdlib e a regra estrita de zero importações de `arkhe` ou `web3`.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Permite executar `python3 scripts/verify_receipt.py` sem instalação prévia do pacote.
_VERIFIER_SRC = Path(__file__).resolve().parents[1] / "tools" / "agievm_verifier" / "src"
if _VERIFIER_SRC.is_dir() and str(_VERIFIER_SRC) not in sys.path:
    sys.path.insert(0, str(_VERIFIER_SRC))

from agievm_verifier.abi import (  # noqa: E402
    ACTION_RECEIPT_V2_ANCHORED_SIGNATURE,
    ACTION_RECEIPT_V2_ANCHORED_TOPIC,
    RECEIPT_ANCHORED_SIGNATURE,
    RECEIPT_ANCHORED_TOPIC,
    SELECTOR_MODEL_REGISTRY,
    SELECTOR_REPLAY,
    SELECTOR_RESOLVE,
    WORMGRAPH_RECEIPT_ANCHORED_SIGNATURE,
    WORMGRAPH_RECEIPT_ANCHORED_TOPIC,
    AbiError,
    ActionReceiptV2AnchoredEvent,
    bytes_to_hex,
    compute_receipt_hash,
    compute_receipt_hash_v2,
    compute_skill_bound_receipt_hash,
    compute_typed_receipt_hash,
    decode_action_receipt_v2_anchored_log,
    decode_answer,
    decode_resolve,
    decode_wormgraph_receipt_log,
    encode_replay,
    encode_resolve,
    hex_to_bytes,
    keccak256,
)
from agievm_verifier.abi import (  # noqa: E402
    ActionReceiptAnchoredEvent as _LegacyActionReceiptAnchoredEvent,
)
from agievm_verifier.agi_n1_receipt_canon import loads_strict_json_object  # noqa: E402
from agievm_verifier.client import (  # noqa: E402
    AutoReceiptVerificationResult,
    ReceiptVerificationError,
    verify_tx_receipt_auto,
)
from agievm_verifier.mmr import (  # noqa: E402
    ZERO_BYTES32_HEX,
    bag_mmr_peaks,
    blake3_hash,
    compute_wormgraph_mmr_root,
    hash_mmr_leaf,
    hash_mmr_node,
    verify_action_gate_receipt,
    verify_anchored_receipt_bundle,
    verify_mmr_inclusion_proof,
    verify_wormgraph_receipt_chain,
)
from agievm_verifier.rpc import JsonRpcClient, JsonRpcError  # noqa: E402

ZERO_ADDRESS = "0x" + ("00" * 20)

# Assinaturas e tópicos derivados da fonte canônica `agievm_verifier.abi`
STAGE0_RECEIPT_ANCHORED_SIGNATURE = RECEIPT_ANCHORED_SIGNATURE
RECEIPT_ANCHORED_EVENT_SIGNATURE = WORMGRAPH_RECEIPT_ANCHORED_SIGNATURE
STAGE0_RECEIPT_ANCHORED_TOPIC0 = bytes_to_hex(RECEIPT_ANCHORED_TOPIC)
RECEIPT_ANCHORED_TOPIC0 = bytes_to_hex(WORMGRAPH_RECEIPT_ANCHORED_TOPIC)
ACTION_RECEIPT_V2_ANCHORED_TOPIC0 = bytes_to_hex(ACTION_RECEIPT_V2_ANCHORED_TOPIC)
REPLAY_SELECTOR = SELECTOR_REPLAY
RESOLVE_SELECTOR = SELECTOR_RESOLVE
MODEL_REGISTRY_SELECTOR = SELECTOR_MODEL_REGISTRY

_STAGE3_VARIANT_LABELS = {
    "v2-15": "v2-anchored",
    "typed-11": "typed-11-field",
    "skill-bound-10": "skill-bound-10-field",
}


class VerificationError(RuntimeError):
    """Erro levantado quando a verificação do recibo falha (fail-closed)."""


class _TransportRpcClient(JsonRpcClient):
    """Adaptador de `transport(method, params)` para `agievm_verifier.rpc.JsonRpcClient`."""

    def __init__(self, transport: Callable[[str, list[Any]], Any]) -> None:
        super().__init__("https://transport.invalid")
        self._transport = transport

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        return self._transport(method, params if params is not None else [])


def _build_rpc_client(
    *,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    timeout_secs: float = 15.0,
) -> JsonRpcClient:
    if transport is not None:
        return _TransportRpcClient(transport)
    if rpc_url:
        return JsonRpcClient(rpc_url, timeout=timeout_secs)
    raise ValueError("rpc_url ou transport deve ser informado")


def keccak256_hex(data: bytes) -> str:
    return bytes_to_hex(keccak256(data))


def _normalize_hex32(value: str) -> str:
    return bytes_to_hex(hex_to_bytes(value, expected_len=32))


def _normalize_address(value: str) -> str:
    return bytes_to_hex(hex_to_bytes(value, expected_len=20))


def compute_action_gate_receipt_hash(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
) -> str:
    """Delega o cálculo de `receiptHash` (8 campos) para `agievm_verifier.abi`."""
    return bytes_to_hex(
        compute_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=int(nonce),
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=signature_scheme,
        )
    )


def compute_stage3_skill_receipt_hash(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
    skill_id: str,
    skill_hash: str,
) -> str:
    """Delega o cálculo de `receiptHash` skill-bound (10 campos) para `agievm_verifier.abi`."""
    return bytes_to_hex(
        compute_skill_bound_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=int(nonce),
            skill_id=skill_id,
            skill_hash=skill_hash,
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=signature_scheme,
        )
    )


def compute_stage3_typed_receipt_hash(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
    action_type: int,
    dapp_name: str,
    skill_hash: str,
) -> str:
    """Delega o cálculo de `receiptHash` tipado (11 campos) para `agievm_verifier.abi`."""
    return bytes_to_hex(
        compute_typed_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=int(nonce),
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=signature_scheme,
            action_type=int(action_type),
            dapp_name=dapp_name,
            skill_hash=skill_hash,
        )
    )


def compute_stage3_v2_receipt_hash(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
    capability_flags: int = 0,
    action_type: int = 0,
    dapp_name: str = "",
    skill_id: str = ZERO_BYTES32_HEX,
    skill_hash: str = ZERO_BYTES32_HEX,
    proof_scheme_id: str = ZERO_BYTES32_HEX,
    proof_digest: str = ZERO_BYTES32_HEX,
    constitutional_root: str = ZERO_BYTES32_HEX,
    quorum_digest: str = ZERO_BYTES32_HEX,
) -> str:
    """Delega o cálculo de `receiptHash` V2 canônico (17 campos) para `agievm_verifier.abi`."""
    return bytes_to_hex(
        compute_receipt_hash_v2(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=int(nonce),
            chat_seed=chat_seed,
            reply_hash=reply_hash,
            gate_version=gate_version,
            policy_id=policy_id,
            signature_scheme=signature_scheme,
            capability_flags=int(capability_flags),
            action_type=int(action_type),
            dapp_name=dapp_name,
            skill_id=skill_id,
            skill_hash=skill_hash,
            proof_scheme_id=proof_scheme_id,
            proof_digest=proof_digest,
            constitutional_root=constitutional_root,
            quorum_digest=quorum_digest,
        )
    )


def compute_mmr_root(receipt_hashes_hex: Sequence[str]) -> str:
    """Delega a raiz MMR Keccak-256 de `WormGraphReceiptAnchor` para `agievm_verifier.mmr`."""
    return bytes_to_hex(compute_wormgraph_mmr_root(receipt_hashes_hex))


def verify_stage0_tx_receipt(
    *,
    tx_hash: str,
    prompt: bytes,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    gate_address: str | None = None,
    model_registry: str | None = None,
    model_address: str | None = None,
    nonce: int | None = None,
    block: str | None = None,
) -> dict[str, Any]:
    """Verifica recibo Stage 0 delegando para `agievm_verifier.client.verify_tx_receipt_auto`."""
    rpc_client = _build_rpc_client(rpc_url=rpc_url, transport=transport)
    try:
        auto_res = verify_tx_receipt_auto(
            rpc_client,
            mode="stage0",
            tx_hash=tx_hash,
            prompt=prompt,
            gate_address=gate_address,
            model_registry_address=model_registry,
            model_address=model_address,
            nonce=nonce,
            block=block,
        )
    except (ReceiptVerificationError, JsonRpcError, ValueError) as exc:
        raise VerificationError(str(exc)) from exc

    assert auto_res.stage0 is not None
    res = auto_res.stage0
    return {
        "valid": True,
        "ok": True,
        "mode": "stage0",
        "tx_hash": res.tx_hash,
        "block": block or "latest",
        "gate_address": res.gate_address,
        "model_address": res.model_address,
        "model_id": bytes_to_hex(res.event.model_id),
        "chat_seed": bytes_to_hex(res.event.chat_seed),
        "reply_hash": bytes_to_hex(res.computed_reply_hash),
        "receipt_hash": bytes_to_hex(res.event.receipt_hash),
        "proposal_hash": bytes_to_hex(res.event.proposal_hash),
        "gate_version": bytes_to_hex(res.event.gate_version),
        "policy_id": bytes_to_hex(res.event.policy_id),
        "signature_scheme": bytes_to_hex(res.event.signature_scheme),
        "replay_reply_hex": bytes_to_hex(res.replay_answer.reply),
        "receipt_hash_rederived": res.computed_receipt_hash is not None,
    }


def verify_stage0_json_receipt(
    receipt: Mapping[str, Any],
    *,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    model_address_override: str | None = None,
    model_registry_override: str | None = None,
) -> dict[str, Any]:
    """Valida recibo Stage 0 em JSON usando os codecs canônicos de `agievm_verifier.abi`."""
    try:
        prompt = hex_to_bytes(receipt["prompt"])
        expected_reply = hex_to_bytes(receipt["reply"])
        proposal_hash = _normalize_hex32(str(receipt["proposal_hash"]))
        receipt_model_id = _normalize_hex32(str(receipt["model_id"]))
        receipt_chat_seed = _normalize_hex32(str(receipt["chat_seed"]))
        expected_reply_hash = _normalize_hex32(str(receipt["reply_hash"]))
        expected_receipt_hash = _normalize_hex32(str(receipt["receipt_hash"]))
        gate_version = _normalize_hex32(str(receipt["gate_version"]))
        policy_id = _normalize_hex32(str(receipt["policy_id"]))
        signature_scheme = _normalize_hex32(str(receipt["signature_scheme"]))
        nonce = int(receipt["nonce"])
    except (KeyError, ValueError, TypeError) as exc:
        raise VerificationError(f"Recibo JSON Stage 0 inválido: {exc}") from exc

    model_name = receipt.get("model_name")
    if model_name is not None:
        if not isinstance(model_name, str) or not model_name:
            raise VerificationError("Campo 'model_name' deve ser string não vazia")
        derived_model_id = keccak256_hex(model_name.encode("utf-8"))
        if derived_model_id != receipt_model_id:
            raise VerificationError(
                f"Divergência de model_id: keccak256({model_name!r})={derived_model_id} != {receipt_model_id}"
            )
    else:
        derived_model_id = receipt_model_id

    seed_salt_raw = receipt.get("seed_salt")
    if seed_salt_raw is not None:
        seed_salt = hex_to_bytes(str(seed_salt_raw), expected_len=32)
        derived_chat_seed = keccak256_hex(seed_salt + prompt)
        if derived_chat_seed != receipt_chat_seed:
            raise VerificationError(
                f"Divergência de chat_seed: keccak256(seed_salt || prompt)={derived_chat_seed} != {receipt_chat_seed}"
            )
    else:
        derived_chat_seed = receipt_chat_seed

    computed_reply_hash = keccak256_hex(expected_reply)
    if computed_reply_hash != expected_reply_hash:
        raise VerificationError(
            f"Divergência de reply_hash: calculado={computed_reply_hash} != recibo={expected_reply_hash}"
        )

    computed_receipt_hash = compute_action_gate_receipt_hash(
        proposal_hash=proposal_hash,
        model_id=derived_model_id,
        nonce=nonce,
        chat_seed=derived_chat_seed,
        reply_hash=computed_reply_hash,
        gate_version=gate_version,
        policy_id=policy_id,
        signature_scheme=signature_scheme,
    )
    if computed_receipt_hash != expected_receipt_hash:
        raise VerificationError(
            f"Divergência de receipt_hash: calculado={computed_receipt_hash} != recibo={expected_receipt_hash}"
        )

    rpc_client = _build_rpc_client(rpc_url=rpc_url, transport=transport)
    resolved_model = _normalize_address(model_address_override or str(receipt["model_address"]))
    registry_addr = model_registry_override or receipt.get("model_registry_address")
    try:
        if registry_addr is not None:
            raw_model = rpc_client.eth_call(
                _normalize_address(str(registry_addr)),
                encode_resolve(derived_model_id),
                block="latest",
            )
            onchain_resolved = decode_resolve(raw_model)
            if onchain_resolved != resolved_model:
                raise VerificationError(
                    f"Divergência no ModelRegistry: resolve(model_id)={onchain_resolved} "
                    f"!= model_address={resolved_model}"
                )
        raw_answer = rpc_client.eth_call(
            resolved_model,
            encode_replay(prompt, derived_chat_seed),
            block="latest",
        )
        answer = decode_answer(raw_answer)
    except (JsonRpcError, ValueError) as exc:
        raise VerificationError(str(exc)) from exc

    if answer.read != prompt:
        raise VerificationError("Divergência em replay().read em relação ao prompt original")
    if bytes_to_hex(answer.seed) != derived_chat_seed:
        raise VerificationError(
            f"Divergência em replay().seed: {bytes_to_hex(answer.seed)} != {derived_chat_seed}"
        )
    if answer.reply != expected_reply:
        raise VerificationError("Divergência em replay().reply em relação à resposta do recibo")
    if keccak256_hex(answer.reply) != computed_reply_hash:
        raise VerificationError("keccak256(replay().reply) diverge de replyHash")

    return {
        "valid": True,
        "ok": True,
        "mode": "stage0",
        "model_address": resolved_model,
        "model_id": derived_model_id,
        "chat_seed": derived_chat_seed,
        "reply_hash": computed_reply_hash,
        "receipt_hash": computed_receipt_hash,
    }


@dataclass(frozen=True)
class VerifiedAnchoredReceipt:
    """Recibo decodificado de um log `WormGraphReceiptAnchor.ReceiptAnchored` (6 campos)."""

    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    sequence: int
    mmr_root: str
    block_number: int | None = None
    tx_hash: str | None = None


@dataclass(frozen=True)
class ReplayVerificationResult:
    """Resultado da chamada `IChatModel.replay(prompt, seed)`."""

    ok: bool
    read: bytes
    reply: bytes
    seed: str
    reply_hash: str
    error: str | None = None


def fetch_and_verify_receipts(
    *,
    rpc_url: str | None = None,
    anchor_address: str | None = None,
    from_block: int | str = 0,
    to_block: int | str = "latest",
    transport: Callable[[str, list[Any]], Any] | None = None,
) -> tuple[bool, list[VerifiedAnchoredReceipt], list[str]]:
    """Busca logs `WormGraphReceiptAnchor` via `agievm_verifier` e valida toda a cadeia."""
    rpc_client = _build_rpc_client(rpc_url=rpc_url, transport=transport)
    filter_params: dict[str, Any] = {
        "fromBlock": hex(from_block) if isinstance(from_block, int) else from_block,
        "toBlock": hex(to_block) if isinstance(to_block, int) else to_block,
        "topics": [RECEIPT_ANCHORED_TOPIC0],
    }
    if anchor_address:
        filter_params["address"] = anchor_address

    raw_logs = rpc_client.eth_get_logs(filter_params)
    events = [decode_wormgraph_receipt_log(item) for item in raw_logs]
    events.sort(key=lambda item: (item.sequence, item.block_number or 0))
    ok, errors = verify_wormgraph_receipt_chain(events)
    receipts = [
        VerifiedAnchoredReceipt(
            receipt_hash=bytes_to_hex(ev.receipt_hash),
            parent_hash=bytes_to_hex(ev.parent_hash),
            model_id=bytes_to_hex(ev.model_id),
            chat_seed=bytes_to_hex(ev.chat_seed),
            sequence=ev.sequence,
            mmr_root=bytes_to_hex(ev.mmr_root),
            block_number=ev.block_number,
            tx_hash=ev.tx_hash,
        )
        for ev in events
    ]
    return ok, receipts, errors


def verify_receipt_replay(
    *,
    receipt: VerifiedAnchoredReceipt,
    model_address: str,
    prompt: bytes,
    expected_reply_hash: str | None = None,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
) -> ReplayVerificationResult:
    """Confirma o recibo ancorado chamando `IChatModel.replay(prompt, receipt.chat_seed)`."""
    rpc_client = _build_rpc_client(rpc_url=rpc_url, transport=transport)
    raw_ret = rpc_client.eth_call(
        model_address,
        encode_replay(prompt, receipt.chat_seed),
        block="latest",
    )
    answer = decode_answer(raw_ret)
    returned_seed = bytes_to_hex(answer.seed)
    reply_hash = keccak256_hex(answer.reply)

    if returned_seed.lower() != receipt.chat_seed.lower():
        return ReplayVerificationResult(
            ok=False,
            read=answer.read,
            reply=answer.reply,
            seed=returned_seed,
            reply_hash=reply_hash,
            error=f"seed divergente em replay(): esperado {receipt.chat_seed}, obtido {returned_seed}",
        )
    if answer.read != prompt:
        return ReplayVerificationResult(
            ok=False,
            read=answer.read,
            reply=answer.reply,
            seed=returned_seed,
            reply_hash=reply_hash,
            error="prompt retornado em Answer.read diverge do prompt original",
        )
    if expected_reply_hash is not None:
        norm_expected = _normalize_hex32(expected_reply_hash)
        if reply_hash.lower() != norm_expected.lower():
            return ReplayVerificationResult(
                ok=False,
                read=answer.read,
                reply=answer.reply,
                seed=returned_seed,
                reply_hash=reply_hash,
                error=f"replyHash divergente: esperado {norm_expected}, obtido {reply_hash}",
            )

    return ReplayVerificationResult(
        ok=True,
        read=answer.read,
        reply=answer.reply,
        seed=returned_seed,
        reply_hash=reply_hash,
    )


@dataclass(frozen=True)
class ActionReceiptV2AnchoredLog:
    """Visão serializada em hex do evento canônico `ActionReceiptV2Anchored` (22 parâmetros)."""

    receipt_hash: str
    proposal_hash: str
    model_id: str
    nonce: int
    chat_seed: str
    reply_hash: str
    gate_version: str
    policy_id: str
    signature_scheme: str
    capability_flags: int
    action_type: int
    dapp_name: str
    skill_id: str
    skill_hash: str
    proof_scheme_id: str
    proof_digest: str
    constitutional_root: str
    quorum_digest: str
    gate_address: str
    gas_used: int = 0
    plan_id: str = ZERO_BYTES32_HEX
    step_index: int = 0
    parent_receipt_hash: str = ZERO_BYTES32_HEX


def decode_action_receipt_v2_log(log: Mapping[str, Any]) -> ActionReceiptV2AnchoredLog:
    """Delega a decodificação de `ActionReceiptV2Anchored` para `agievm_verifier.abi`."""
    try:
        ev = decode_action_receipt_v2_anchored_log(dict(log))
    except (AbiError, ValueError, TypeError, KeyError) as exc:
        raise VerificationError(str(exc)) from exc
    return ActionReceiptV2AnchoredLog(
        receipt_hash=bytes_to_hex(ev.receipt_hash),
        proposal_hash=bytes_to_hex(ev.proposal_hash),
        model_id=bytes_to_hex(ev.model_id),
        nonce=ev.nonce,
        chat_seed=bytes_to_hex(ev.chat_seed),
        reply_hash=bytes_to_hex(ev.reply_hash),
        gate_version=bytes_to_hex(ev.gate_version),
        policy_id=bytes_to_hex(ev.policy_id),
        signature_scheme=bytes_to_hex(ev.signature_scheme),
        capability_flags=ev.capability_flags,
        action_type=ev.action_type,
        dapp_name=ev.dapp_name,
        skill_id=bytes_to_hex(ev.skill_id),
        skill_hash=bytes_to_hex(ev.skill_hash),
        proof_scheme_id=bytes_to_hex(ev.proof_scheme_id),
        proof_digest=bytes_to_hex(ev.proof_digest),
        constitutional_root=bytes_to_hex(ev.constitutional_root),
        quorum_digest=bytes_to_hex(ev.quorum_digest),
        gate_address=ev.emitter,
        gas_used=ev.gas_used,
        plan_id=bytes_to_hex(ev.plan_id),
        step_index=ev.step_index,
        parent_receipt_hash=bytes_to_hex(ev.parent_receipt_hash),
    )


def verify_stage3_tx_receipt(
    *,
    tx_hash: str,
    prompt: bytes,
    nonce: int | None = None,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    gate_address: str | None = None,
    model_registry: str | None = None,
    model_address: str | None = None,
    skill_id: str | None = None,
    skill_hash: str | None = None,
    expected_constitutional_root: str | None = None,
    require_seam_s6: bool = False,
    reason_code: str | None = None,
    block: str | None = None,
    allow_legacy: bool = False,
) -> dict[str, Any]:
    """Verifica recibo Stage 3 / V2 delegando para `agievm_verifier.client.verify_tx_receipt_auto`."""
    rpc_client = _build_rpc_client(rpc_url=rpc_url, transport=transport)
    allow_skill_bound_fallback = allow_legacy or (skill_id is not None and skill_hash is not None)
    try:
        auto_res: AutoReceiptVerificationResult = verify_tx_receipt_auto(
            rpc_client,
            mode="stage3",
            tx_hash=tx_hash,
            prompt=prompt,
            gate_address=gate_address,
            model_registry_address=model_registry,
            model_address=model_address,
            nonce=nonce,
            skill_id=skill_id,
            skill_hash=skill_hash,
            expected_constitutional_root=expected_constitutional_root,
            require_seam_s6=require_seam_s6,
            reason_code=reason_code,
            block=block,
            allow_legacy_stage3=allow_skill_bound_fallback,
        )
    except (ReceiptVerificationError, JsonRpcError, ValueError) as exc:
        raise VerificationError(str(exc)) from exc

    assert auto_res.stage3 is not None
    res = auto_res.stage3
    if not allow_legacy and isinstance(res.event, _LegacyActionReceiptAnchoredEvent):
        raise VerificationError(
            "Evento legado ActionReceiptAnchored rejeitado fail-closed; utilize ActionReceiptV2Anchored"
        )
    payload: dict[str, Any] = {
        "valid": True,
        "ok": True,
        "mode": "stage3",
        "variant": _STAGE3_VARIANT_LABELS.get(res.variant, res.variant),
        "tx_hash": res.tx_hash,
        "block": block or "latest",
        "gate_address": res.gate_address,
        "model_address": res.model_address,
        "model_id": bytes_to_hex(res.event.model_id),
        "chat_seed": bytes_to_hex(res.event.chat_seed),
        "reply_hash": bytes_to_hex(res.computed_reply_hash),
        "receipt_hash": bytes_to_hex(res.event.receipt_hash),
        "proposal_hash": bytes_to_hex(res.event.proposal_hash),
        "gate_version": bytes_to_hex(res.event.gate_version),
        "policy_id": bytes_to_hex(res.event.policy_id),
        "signature_scheme": bytes_to_hex(res.event.signature_scheme),
        "replay_reply_hex": bytes_to_hex(res.replay_answer.reply),
        "receipt_hash_rederived": res.computed_receipt_hash is not None,
    }
    if isinstance(res.event, ActionReceiptV2AnchoredEvent):
        payload.update(
            {
                "nonce": res.event.nonce,
                "capability_flags": res.event.capability_flags,
                "action_type": res.event.action_type,
                "dapp_name": res.event.dapp_name,
                "skill_id": bytes_to_hex(res.event.skill_id),
                "skill_hash": bytes_to_hex(res.event.skill_hash),
                "proof_scheme_id": bytes_to_hex(res.event.proof_scheme_id),
                "proof_digest": bytes_to_hex(res.event.proof_digest),
                "constitutional_root": bytes_to_hex(res.event.constitutional_root),
                "quorum_digest": bytes_to_hex(res.event.quorum_digest),
            }
        )
    elif isinstance(res.event, _LegacyActionReceiptAnchoredEvent):
        payload.update(
            {
                "action_type": res.event.action_type,
                "dapp_name": res.event.dapp_name,
                "skill_hash": bytes_to_hex(res.event.skill_hash),
            }
        )
    elif skill_id is not None and skill_hash is not None:
        payload.update(
            {
                "skill_id": _normalize_hex32(skill_id),
                "skill_hash": _normalize_hex32(skill_hash),
            }
        )
    return payload


def _load_prompt_from_args(args: argparse.Namespace, receipt_data: Mapping[str, Any]) -> bytes:
    if args.prompt_hex is not None:
        return hex_to_bytes(args.prompt_hex)
    if args.prompt is not None:
        return args.prompt.encode("utf-8")
    if receipt_data.get("prompt_hex") is not None:
        return hex_to_bytes(str(receipt_data["prompt_hex"]))
    if receipt_data.get("prompt") is not None:
        raw = str(receipt_data["prompt"])
        return hex_to_bytes(raw) if raw.startswith(("0x", "0X")) else raw.encode("utf-8")
    raise VerificationError("Prompt obrigatório via --prompt, --prompt-hex ou arquivo --receipt")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador externo unificado AGIEVM (Seam S3, delegado a tools/agievm_verifier). "
            "Suporta modos stage0, stage1, stage3 (ActionReceiptV2Anchored) e offline-mmr."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("stage0", "stage1", "stage3", "offline-mmr"),
        default="stage1",
        help="Modo de verificação: stage0, stage1, stage3 ou offline-mmr.",
    )
    parser.add_argument("--rpc-url", default=None, help="Endpoint JSON-RPC EVM HTTP(S).")
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Arquivo JSON de recibo (stage0/stage3) ou bundle (offline-mmr).",
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="Arquivo JSON do bundle de recibo + prova AKG-MMR-v2 (offline-mmr).",
    )
    parser.add_argument("--tx-hash", default=None, help="Hash da transação (stage0/stage3).")
    parser.add_argument("--gate-address", default=None, help="Endereço do contrato ActionGate.")
    parser.add_argument(
        "--anchor-address", default=None, help="Endereço do contrato WormGraphReceiptAnchor."
    )
    parser.add_argument(
        "--model-registry", default=None, help="Endereço do contrato ModelRegistry."
    )
    parser.add_argument("--model-address", default=None, help="Endereço do contrato IChatModel.")
    parser.add_argument("--prompt", default=None, help="Prompt UTF-8 original.")
    parser.add_argument("--prompt-hex", default=None, help="Prompt original em hexadecimal.")
    parser.add_argument(
        "--expected-reply-hash", default=None, help="Hash keccak256 esperado de Answer.reply."
    )
    parser.add_argument("--nonce", type=int, default=None, help="Nonce para rederivar receiptHash.")
    parser.add_argument("--skill-id", default=None, help="bytes32 skillId (stage3).")
    parser.add_argument("--skill-hash", default=None, help="bytes32 skillHash (stage3).")
    parser.add_argument(
        "--expected-constitutional-root",
        default=None,
        help="Raiz constitucional bytes32 esperada no Seam S6 (stage3 V2).",
    )
    parser.add_argument(
        "--require-seam-s6",
        action="store_true",
        help="Exige âncoras constitutionalRoot e quorumDigest não-nulas (fail-closed).",
    )
    parser.add_argument(
        "--no-legacy",
        action="store_true",
        help="Rejeita eventos Stage 3 legados, aceitando apenas ActionReceiptV2Anchored.",
    )
    parser.add_argument(
        "--sequence", type=int, default=None, help="Sequência específica para replay() (stage1)."
    )
    parser.add_argument("--block", default=None, help="Bloco alvo para eth_call.")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emite saída estruturada em JSON.",
    )
    return parser


def _emit_error(message: str, *, json_output: bool) -> int:
    if json_output:
        print(json.dumps({"valid": False, "ok": False, "error": message}, ensure_ascii=False))
    else:
        print(f"FALHA: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.mode == "offline-mmr":
            bundle_path = args.bundle or args.receipt
            if bundle_path is None:
                return _emit_error(
                    "Informe --bundle ou --receipt para o modo offline-mmr",
                    json_output=args.json_output,
                )
            bundle = loads_strict_json_object(
                bundle_path.read_text(encoding="utf-8"),
                context=f"bundle {bundle_path.name}",
            )
            ok, errors = verify_anchored_receipt_bundle(bundle)
            if not ok:
                if args.json_output:
                    print(
                        json.dumps(
                            {"valid": False, "ok": False, "mode": "offline-mmr", "errors": errors},
                            ensure_ascii=False,
                        )
                    )
                else:
                    print(f"FAILED: {'; '.join(errors)}", file=sys.stderr)
                return 1
            if args.json_output:
                print(
                    json.dumps(
                        {"valid": True, "ok": True, "mode": "offline-mmr"},
                        ensure_ascii=False,
                    )
                )
            else:
                print("VERIFIED")
            return 0

        if not args.rpc_url:
            return _emit_error(
                f"O argumento --rpc-url é obrigatório para --mode {args.mode}",
                json_output=args.json_output,
            )

        if args.mode == "stage0":
            receipt_data: dict[str, Any] = {}
            if args.receipt is not None:
                receipt_data = loads_strict_json_object(
                    args.receipt.read_text(encoding="utf-8"),
                    context=f"recibo {args.receipt.name}",
                )
            tx_hash = args.tx_hash or receipt_data.get("tx_hash")
            if tx_hash:
                prompt_bytes = _load_prompt_from_args(args, receipt_data)
                nonce = args.nonce if args.nonce is not None else receipt_data.get("nonce")
                summary = verify_stage0_tx_receipt(
                    rpc_url=args.rpc_url,
                    tx_hash=str(tx_hash),
                    prompt=prompt_bytes,
                    gate_address=args.gate_address or receipt_data.get("gate_address"),
                    model_registry=args.model_registry
                    or receipt_data.get("model_registry")
                    or receipt_data.get("model_registry_address"),
                    model_address=args.model_address or receipt_data.get("model_address"),
                    nonce=int(nonce) if nonce is not None else None,
                    block=args.block or receipt_data.get("block"),
                )
            elif args.receipt is not None:
                summary = verify_stage0_json_receipt(
                    receipt_data,
                    rpc_url=args.rpc_url,
                    model_address_override=args.model_address,
                    model_registry_override=args.model_registry,
                )
            else:
                return _emit_error(
                    "Informe --tx-hash ou --receipt para --mode stage0",
                    json_output=args.json_output,
                )
            if args.json_output:
                print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
            else:
                print(
                    "OK: recibo Stage 0 verificado "
                    f"(model_id={summary['model_id']}, chat_seed={summary['chat_seed']}, "
                    f"receipt_hash={summary['receipt_hash']})."
                )
            return 0

        if args.mode == "stage3":
            receipt_data = {}
            if args.receipt is not None:
                receipt_data = loads_strict_json_object(
                    args.receipt.read_text(encoding="utf-8"),
                    context=f"recibo {args.receipt.name}",
                )
            tx_hash = args.tx_hash or receipt_data.get("tx_hash")
            if not tx_hash:
                return _emit_error(
                    "Informe --tx-hash ou forneça 'tx_hash' em --receipt para --mode stage3",
                    json_output=args.json_output,
                )
            nonce_val = args.nonce if args.nonce is not None else receipt_data.get("nonce")
            prompt_bytes = _load_prompt_from_args(args, receipt_data)
            summary = verify_stage3_tx_receipt(
                rpc_url=args.rpc_url,
                tx_hash=str(tx_hash),
                prompt=prompt_bytes,
                nonce=int(nonce_val) if nonce_val is not None else None,
                gate_address=args.gate_address or receipt_data.get("gate_address"),
                model_registry=args.model_registry
                or receipt_data.get("model_registry")
                or receipt_data.get("model_registry_address"),
                model_address=args.model_address or receipt_data.get("model_address"),
                skill_id=args.skill_id or receipt_data.get("skill_id"),
                skill_hash=args.skill_hash or receipt_data.get("skill_hash"),
                expected_constitutional_root=(
                    args.expected_constitutional_root
                    or receipt_data.get("expected_constitutional_root")
                    or receipt_data.get("constitutional_root")
                ),
                require_seam_s6=bool(
                    args.require_seam_s6 or receipt_data.get("require_seam_s6", False)
                ),
                reason_code=receipt_data.get("reason_code"),
                block=args.block or receipt_data.get("block"),
                allow_legacy=False,
            )
            if args.json_output:
                print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
            else:
                print(
                    f"OK: recibo Stage 3 ({summary['variant']}) verificado "
                    f"(receipt_hash={summary['receipt_hash']})."
                )
            return 0

        # Modo padrão: stage1 (WormGraphReceiptAnchor)
        if not args.anchor_address:
            return _emit_error(
                "O argumento --anchor-address é obrigatório para --mode stage1",
                json_output=args.json_output,
            )
        ok, receipts, errors = fetch_and_verify_receipts(
            rpc_url=args.rpc_url,
            anchor_address=args.anchor_address,
        )
        if not ok:
            print(json.dumps({"valid": False, "ok": False, "errors": errors}, indent=2))
            return 1

        replay_summary = None
        if args.model_address and (args.prompt_hex or args.prompt):
            target = (
                next((item for item in receipts if item.sequence == args.sequence), None)
                if args.sequence is not None
                else receipts[-1]
            )
            if target is None:
                return _emit_error(f"sequência {args.sequence} não encontrada", json_output=True)
            prompt_bytes = (
                hex_to_bytes(args.prompt_hex)
                if args.prompt_hex
                else str(args.prompt).encode("utf-8")
            )
            replay_res = verify_receipt_replay(
                receipt=target,
                model_address=args.model_address,
                prompt=prompt_bytes,
                expected_reply_hash=args.expected_reply_hash,
                rpc_url=args.rpc_url,
            )
            if not replay_res.ok:
                print(
                    json.dumps(
                        {"valid": False, "ok": False, "errors": [replay_res.error]}, indent=2
                    )
                )
                return 1
            replay_summary = {
                "sequence": target.sequence,
                "seed": replay_res.seed,
                "reply_hash": replay_res.reply_hash,
            }

        print(
            json.dumps(
                {
                    "valid": True,
                    "ok": True,
                    "mode": "stage1",
                    "receipt_count": len(receipts),
                    "latest_sequence": receipts[-1].sequence,
                    "latest_receipt_hash": receipts[-1].receipt_hash,
                    "latest_mmr_root": receipts[-1].mmr_root,
                    "replay": replay_summary,
                },
                indent=2,
            )
        )
        return 0
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        json.JSONDecodeError,
        VerificationError,
    ) as exc:
        return _emit_error(str(exc), json_output=args.json_output)


__all__ = [
    "ACTION_RECEIPT_V2_ANCHORED_SIGNATURE",
    "ACTION_RECEIPT_V2_ANCHORED_TOPIC0",
    "MODEL_REGISTRY_SELECTOR",
    "RECEIPT_ANCHORED_EVENT_SIGNATURE",
    "RECEIPT_ANCHORED_TOPIC0",
    "REPLAY_SELECTOR",
    "RESOLVE_SELECTOR",
    "STAGE0_RECEIPT_ANCHORED_SIGNATURE",
    "STAGE0_RECEIPT_ANCHORED_TOPIC0",
    "ZERO_ADDRESS",
    "ZERO_BYTES32_HEX",
    "ActionReceiptV2AnchoredLog",
    "ReplayVerificationResult",
    "VerificationError",
    "VerifiedAnchoredReceipt",
    "bag_mmr_peaks",
    "blake3_hash",
    "build_arg_parser",
    "compute_action_gate_receipt_hash",
    "compute_mmr_root",
    "compute_stage3_skill_receipt_hash",
    "compute_stage3_typed_receipt_hash",
    "compute_stage3_v2_receipt_hash",
    "decode_action_receipt_v2_log",
    "fetch_and_verify_receipts",
    "hash_mmr_leaf",
    "hash_mmr_node",
    "keccak256",
    "keccak256_hex",
    "main",
    "verify_action_gate_receipt",
    "verify_anchored_receipt_bundle",
    "verify_mmr_inclusion_proof",
    "verify_receipt_replay",
    "verify_stage0_json_receipt",
    "verify_stage0_tx_receipt",
    "verify_stage3_tx_receipt",
]

if __name__ == "__main__":
    raise SystemExit(main())
