"""Testes unitários e de integração do relayer off-chain `scripts/anchor_relayer.py`."""

from __future__ import annotations

import base64
import json
import sys
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

import anchor_relayer as ar  # noqa: E402


def _make_sample_evm_log(
    *,
    receipt_hash: str,
    parent_hash: str,
    model_id: str,
    chat_seed: str,
    sequence: int,
    mmr_root: str,
    block_number: int = 42,
    tx_hash: str = "0x" + "ab" * 32,
) -> dict[str, Any]:
    chat_seed_bytes = bytes.fromhex(chat_seed[2:])
    seq_bytes = sequence.to_bytes(32, "big")
    mmr_bytes = bytes.fromhex(mmr_root[2:])
    return {
        "address": "0x00000000000000000000000000000000000000aa",
        "topics": [
            ar.RECEIPT_ANCHORED_TOPIC0,
            receipt_hash,
            parent_hash,
            model_id,
        ],
        "data": "0x" + (chat_seed_bytes + seq_bytes + mmr_bytes).hex(),
        "blockNumber": hex(block_number),
        "transactionHash": tx_hash,
    }


def test_is_low_s_rejects_high_s_before_cryptographic_verification() -> None:
    priv = (7).to_bytes(32, "big")
    receipt_hash = "0x" + "11" * 32
    source_chain = "arbitrum-one"
    timestamp = 1_765_000_000

    pubkey_hex, low_s_sig = ar.sign_receipt_secp256k1_low_s(
        priv, source_chain, receipt_hash, timestamp
    )
    high_s_sig = ar.to_high_s_signature(low_s_sig)

    assert ar.is_low_s(low_s_sig) is True
    assert ar.is_low_s(high_s_sig) is False

    digest = ar.compute_canonical_receipt_digest(source_chain, receipt_hash, timestamp)
    assert ar.verify_secp256k1_low_s(digest, low_s_sig, pubkey_hex) is True

    with pytest.raises(ar.RelayerRejectionError) as exc_info:
        ar.verify_secp256k1_low_s(digest, high_s_sig, pubkey_hex)
    assert exc_info.value.reason_code == ar.REJECTED_HIGH_S_SIGNATURE


def test_evm_watcher_polls_and_decodes_action_gate_receipt_logs() -> None:
    receipt_hash = "0x" + "22" * 32
    parent_hash = "0x" + "00" * 32
    model_id = "0x" + "33" * 32
    chat_seed = "0x" + "44" * 32
    mmr_root = receipt_hash
    sample_log = _make_sample_evm_log(
        receipt_hash=receipt_hash,
        parent_hash=parent_hash,
        model_id=model_id,
        chat_seed=chat_seed,
        sequence=1,
        mmr_root=mmr_root,
        block_number=100,
    )

    def mock_rpc(_url: str, method: str, _params: list[Any], _timeout: float) -> Any:
        if method == "eth_blockNumber":
            return hex(100)
        if method == "eth_getLogs":
            return [sample_log]
        if method == "eth_getBlockByNumber":
            return {"timestamp": hex(1_765_000_123)}
        raise AssertionError(f"método inesperado: {method}")

    watcher = ar.EvmActionGateWatcher(
        rpc_url="http://127.0.0.1:8545",
        anchor_address="0x00000000000000000000000000000000000000aa",
        source_chain="arbitrum-one",
        rpc_caller=mock_rpc,
    )
    events = watcher.poll_events(from_block=99)
    assert len(events) == 1
    ev = events[0]
    assert ev.receipt_hash == receipt_hash
    assert ev.parent_hash == parent_hash
    assert ev.sequence == 1
    assert ev.mmr_root == mmr_root
    assert ev.timestamp == 1_765_000_123
    assert ev.block_number == 100


def test_end_to_end_direct_relay_confirms_receipt_hash_sequence_and_mmr_root() -> None:
    priv = (13).to_bytes(32, "big")
    source_chain = "arbitrum-one"
    receipt_hash = "0x" + "aa" * 32
    mmr_root = receipt_hash
    timestamp = 1_765_200_000
    emitter_hex, low_s_sig = ar.sign_receipt_secp256k1_low_s(
        priv, source_chain, receipt_hash, timestamp
    )

    anchored_store: dict[str, dict[str, Any]] = {}
    submitted_payloads: list[dict[str, Any]] = []

    def mock_submitter(msg: dict[str, Any]) -> str:
        submitted_payloads.append(msg)
        inner = msg["anchor_receipt"]
        sig_bytes = base64.b64decode(inner["signature"])
        assert ar.is_low_s(sig_bytes)
        anchored_store[inner["receipt_hash"]] = {
            "source_chain": inner["source_chain"],
            "receipt_hash": inner["receipt_hash"],
            "parent_hash": "0x" + "00" * 32,
            "sequence": 1,
            "mmr_root": mmr_root,
            "emitter_address": inner["emitter_address"],
            "timestamp": inner["timestamp"],
            "anchored_at": timestamp + 2,
            "signature": inner["signature"],
        }
        return "JUNO_TX_HASH_0001"

    def mock_lcd_get(url: str, _timeout: float) -> dict[str, Any]:
        encoded_query = urllib.parse.unquote(url.rsplit("/smart/", 1)[1])
        query = json.loads(base64.b64decode(encoded_query).decode("utf-8"))
        if "get_receipt" in query:
            rh = query["get_receipt"]["receipt_hash"]
            return {"data": {"receipt": anchored_store.get(rh)}}
        if "get_anchor_state" in query:
            return {
                "data": {
                    "sequence": len(anchored_store),
                    "latest_receipt_hash": receipt_hash,
                    "mmr_root": mmr_root,
                    "max_peak_height": 0,
                }
            }
        raise AssertionError(f"consulta inesperada: {query}")

    watcher = ar.EvmActionGateWatcher(
        rpc_url="http://127.0.0.1:8545",
        anchor_address="0x00000000000000000000000000000000000000aa",
        source_chain=source_chain,
    )
    juno_client = ar.JunoReceiptAnchorClient(
        lcd_url="https://lcd.uni.junonetwork.io",
        rpc_url="https://rpc.uni.junonetwork.io:443",
        contract_address="juno1contract0000000000000000000000000000000",
        chain_id="uni-7",
        http_get=mock_lcd_get,
        tx_submitter=mock_submitter,
    )
    relayer = ar.AnchorRelayer(watcher=watcher, juno_client=juno_client)

    event = ar.EvmAnchoredReceiptEvent(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        parent_hash="0x" + "00" * 32,
        model_id="0x" + "12" * 32,
        chat_seed="0x" + "34" * 32,
        sequence=1,
        mmr_root=mmr_root,
        timestamp=timestamp,
        block_number=500,
        tx_hash="0x" + "56" * 32,
        emitter_address=emitter_hex,
        signature=low_s_sig,
    )

    result = relayer.relay_event(event)
    assert result.verified is True
    assert result.reason_code is None
    assert result.receipt_hash == receipt_hash
    assert result.sequence == 1
    assert result.mmr_root == mmr_root
    assert result.tx_hash == "JUNO_TX_HASH_0001"
    assert len(submitted_payloads) == 1
    assert relayer.rejection_log == []


@pytest.mark.parametrize(
    ("raw_error", "expected_code", "should_queue_pending"),
    [
        (
            "REJECTED_UNAUTHORIZED_RELAYER: sender not allowed",
            ar.REJECTED_UNAUTHORIZED_RELAYER,
            False,
        ),
        (
            "REJECTED_RATE_LIMIT_EXCEEDED: quota reached",
            ar.REJECTED_RATE_LIMIT_EXCEEDED,
            False,
        ),
        (
            "x/feepay wallet limit 100 reached for account",
            ar.REJECTED_SPONSOR_EXHAUSTED,
            True,
        ),
        (
            "REJECTED_DUPLICATE_RECEIPT: already anchored",
            ar.REJECTED_DUPLICATE_RECEIPT,
            False,
        ),
    ],
)
def test_relayer_logs_canonical_rejection_reason_codes_and_preserves_pending_on_sponsor_exhausted(
    raw_error: str,
    expected_code: str,
    should_queue_pending: bool,
) -> None:
    priv = (21).to_bytes(32, "big")
    source_chain = "arbitrum-one"
    receipt_hash = "0x" + "cc" * 32
    timestamp = 1_765_300_000
    emitter_hex, low_s_sig = ar.sign_receipt_secp256k1_low_s(
        priv, source_chain, receipt_hash, timestamp
    )

    def failing_submitter(_msg: dict[str, Any]) -> str:
        raise RuntimeError(raw_error)

    watcher = ar.EvmActionGateWatcher(
        rpc_url="http://127.0.0.1:8545",
        anchor_address="0x00000000000000000000000000000000000000aa",
        source_chain=source_chain,
    )
    juno_client = ar.JunoReceiptAnchorClient(
        lcd_url="https://lcd.uni.junonetwork.io",
        rpc_url="https://rpc.uni.junonetwork.io:443",
        contract_address="juno1contract0000000000000000000000000000000",
        tx_submitter=failing_submitter,
    )
    relayer = ar.AnchorRelayer(watcher=watcher, juno_client=juno_client)

    event = ar.EvmAnchoredReceiptEvent(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        parent_hash="0x" + "00" * 32,
        model_id="0x" + "12" * 32,
        chat_seed="0x" + "34" * 32,
        sequence=1,
        mmr_root=receipt_hash,
        timestamp=timestamp,
        block_number=501,
        tx_hash="0x" + "78" * 32,
        emitter_address=emitter_hex,
        signature=low_s_sig,
    )

    result = relayer.relay_event(event)
    assert result.verified is False
    assert result.reason_code == expected_code
    assert len(relayer.rejection_log) == 1
    assert relayer.rejection_log[0]["reason_code"] == expected_code
    assert (len(relayer.pending_receipts) == 1) is should_queue_pending


def test_relayer_rejects_high_s_locally_without_submitting_to_juno() -> None:
    priv = (31).to_bytes(32, "big")
    source_chain = "arbitrum-one"
    receipt_hash = "0x" + "dd" * 32
    timestamp = 1_765_400_000
    emitter_hex, low_s_sig = ar.sign_receipt_secp256k1_low_s(
        priv, source_chain, receipt_hash, timestamp
    )
    high_s_sig = ar.to_high_s_signature(low_s_sig)

    submit_called = False

    def spy_submitter(_msg: dict[str, Any]) -> str:
        nonlocal submit_called
        submit_called = True
        return "SHOULD_NOT_BE_CALLED"

    watcher = ar.EvmActionGateWatcher(
        rpc_url="http://127.0.0.1:8545",
        anchor_address="0x00000000000000000000000000000000000000aa",
        source_chain=source_chain,
    )
    juno_client = ar.JunoReceiptAnchorClient(
        lcd_url="https://lcd.uni.junonetwork.io",
        rpc_url="https://rpc.uni.junonetwork.io:443",
        contract_address="juno1contract0000000000000000000000000000000",
        tx_submitter=spy_submitter,
    )
    relayer = ar.AnchorRelayer(watcher=watcher, juno_client=juno_client)

    event = ar.EvmAnchoredReceiptEvent(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        parent_hash="0x" + "00" * 32,
        model_id="0x" + "12" * 32,
        chat_seed="0x" + "34" * 32,
        sequence=1,
        mmr_root=receipt_hash,
        timestamp=timestamp,
        block_number=502,
        tx_hash="0x" + "90" * 32,
        emitter_address=emitter_hex,
        signature=high_s_sig,
    )

    result = relayer.relay_event(event)
    assert result.verified is False
    assert result.reason_code == ar.REJECTED_HIGH_S_SIGNATURE
    assert submit_called is False
    assert relayer.rejection_log[0]["reason_code"] == ar.REJECTED_HIGH_S_SIGNATURE


def test_validate_axelar_trust_declaration_enforces_50_validators_qv_two_thirds() -> None:
    valid_manifest = {
        "target_network": {"feepay_wallet_limit": 100},
        "axelar_gmp_profile": {
            "validator_set_size": 50,
            "voting_mechanism": "quadratic_voting",
            "threshold": {"numerator": 2, "denominator": 3},
        },
    }
    ar.validate_axelar_trust_declaration(valid_manifest)

    invalid_manifest = {
        "target_network": {"feepay_wallet_limit": 100},
        "axelar_gmp_profile": {
            "validator_set_size": 40,
            "voting_mechanism": "quadratic_voting",
            "threshold": {"numerator": 2, "denominator": 3},
        },
    }
    with pytest.raises(ValueError, match="validator_set_size"):
        ar.validate_axelar_trust_declaration(invalid_manifest)
