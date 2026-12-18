"""Testes dos transportes unificados (direto e Axelar GMP) e rejeições fail-closed."""

from __future__ import annotations

import base64
import json
import subprocess
from collections.abc import Mapping
from typing import Any
from unittest.mock import MagicMock

import pytest
from arkhe_juno_relayer import (
    DEFAULT_FEEPAY_WALLET_LIMIT,
    DEFAULT_FEEPAY_ZERO_FEE,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RPC_UNAVAILABLE,
    REJECTED_SPONSOR_EXHAUSTED,
    ZERO_BYTES32_HEX,
    AnchorRelayer,
    AnchorRelayerConfig,
    DirectAnchorRelayer,
    EvmAnchoredReceiptEvent,
    EvmReceiptEvent,
    JunoAnchorRelayer,
    JunoRelayerConfig,
    RelayerTelemetry,
    compute_mmr_root,
    is_low_s,
    sign_receipt_low_s,
    to_high_s,
)

CANONICAL_MANIFEST_V1: dict[str, Any] = {
    "schema_version": "1.0.0",
    "contract": "contracts/cosmwasm/receipt-anchor",
    "target_network": {
        "testnet_chain_id": "uni-7",
        "mainnet_chain_id": "juno-1",
        "feepay_wallet_limit": 100,
    },
    "transport_mode": "direct_relayer_with_staged_axelar_gmp",
    "axelar_gmp_profile": {
        "status": "inactive_until_governance_activation",
        "validator_set_size": 50,
        "voting_mechanism": "quadratic_voting",
        "threshold": {"numerator": 2, "denominator": 3},
    },
}


class InMemoryJunoTransport:
    """Simulador de transporte suportando `AnchorReceipt` direto e `ExecuteAxelarGmp`."""

    def __init__(self, *, axelar_configured: bool = True) -> None:
        self.axelar_configured = axelar_configured
        self.anchored_hashes: list[str] = []
        self.receipts: dict[str, dict[str, Any]] = {}
        self.sequence: int = 0
        self.mmr_root: str = ZERO_BYTES32_HEX
        self.last_mode: str = ""
        self.last_fee: str = ""

    def _anchor(self, receipt_hash: str, sig_bytes: bytes) -> None:
        if not is_low_s(sig_bytes):
            raise RuntimeError("REJECTED_HIGH_S_SIGNATURE")
        if receipt_hash in self.receipts:
            raise RuntimeError(f"{REJECTED_DUPLICATE_RECEIPT}: {receipt_hash}")
        self.sequence += 1
        self.anchored_hashes.append(receipt_hash)
        self.mmr_root = compute_mmr_root(self.anchored_hashes)
        self.receipts[receipt_hash] = {
            "receipt_hash": receipt_hash,
            "sequence": self.sequence,
            "mmr_root": self.mmr_root,
        }

    def submit_anchor_receipt(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        _ = (contract_address, sender_address)
        self.last_mode = "direct"
        self.last_fee = fee
        body = execute_msg["anchor_receipt"]
        self._anchor(body["receipt_hash"], base64.b64decode(body["signature"]))
        return {"tx_hash": f"DIRECT_TX_{self.sequence}"}

    def submit_axelar_gmp(
        self,
        *,
        contract_address: str,
        sender_address: str,
        execute_msg: Mapping[str, Any],
        fee: str,
    ) -> Mapping[str, Any]:
        _ = (contract_address, sender_address)
        self.last_mode = "axelar_gmp"
        self.last_fee = fee
        if not self.axelar_configured:
            raise RuntimeError(f"{REJECTED_AXELAR_NOT_CONFIGURED}: ponte inativa")
        gmp = execute_msg["execute_axelar_gmp"]
        payload = json.loads(base64.b64decode(gmp["payload"]).decode("utf-8"))
        self._anchor(payload["receipt_hash"], base64.b64decode(payload["signature"]))
        return {"tx_hash": f"GMP_TX_{self.sequence}"}

    def query_anchor_state(self, *, contract_address: str) -> Mapping[str, Any]:
        _ = contract_address
        return {"sequence": self.sequence, "mmr_root": self.mmr_root}

    def query_receipt(self, *, contract_address: str, receipt_hash: str) -> Mapping[str, Any]:
        _ = contract_address
        return {"receipt": self.receipts.get(receipt_hash)}


def _sample_event(seq: int = 1) -> EvmReceiptEvent:
    r_hash = f"0x{seq:064x}"
    return EvmReceiptEvent(
        source_chain="arbitrum",
        source_address="0x1234567890abcdef1234567890abcdef12345678",
        receipt_hash=r_hash,
        parent_hash=ZERO_BYTES32_HEX,
        model_id=ZERO_BYTES32_HEX,
        chat_seed=ZERO_BYTES32_HEX,
        evm_sequence=seq,
        evm_mmr_root=r_hash,
        block_number=seq,
        tx_hash=r_hash,
        timestamp=1_765_000_000 + seq,
    )


def test_unified_relayer_supports_direct_and_staged_axelar_gmp_modes() -> None:
    transport = InMemoryJunoTransport(axelar_configured=True)
    for mode, expected_tx_prefix in (("direct", "DIRECT_TX_"), ("axelar_gmp", "GMP_TX_")):
        telemetry = RelayerTelemetry()
        relayer = AnchorRelayer(
            config=AnchorRelayerConfig(
                juno_contract_address="juno1contract",
                relayer_address="juno1relayer",
                trust_declaration=CANONICAL_MANIFEST_V1,
                feepay_wallet_limit=DEFAULT_FEEPAY_WALLET_LIMIT,
                transport_mode=mode,  # type: ignore[arg-type]
            ),
            transport=transport,
            telemetry=telemetry,
        )
        event = _sample_event(seq=1 if mode == "direct" else 2)
        pub_hex, low_sig = sign_receipt_low_s(
            7, event.source_chain, event.receipt_hash, event.timestamp
        )
        res = relayer.relay_event(
            event=event,
            emitter_pubkey_hex=pub_hex,
            signature=to_high_s(low_sig),
        )
        assert res.status == "ANCHORED"
        assert res.fee_paid == DEFAULT_FEEPAY_ZERO_FEE
        assert transport.last_mode == mode
        assert transport.last_fee == "0ujuno"
        assert res.juno_tx_hash is not None and res.juno_tx_hash.startswith(expected_tx_prefix)
        assert telemetry.normalized_low_s_total == 1


def test_axelar_not_configured_and_duplicate_receipt_are_terminal_rejections() -> None:
    transport = InMemoryJunoTransport(axelar_configured=False)
    relayer = AnchorRelayer(
        config=AnchorRelayerConfig(
            juno_contract_address="juno1contract",
            relayer_address="juno1relayer",
            trust_declaration=CANONICAL_MANIFEST_V1,
            transport_mode="axelar_gmp",
        ),
        transport=transport,
    )
    event = _sample_event(seq=10)
    pub_hex, low_sig = sign_receipt_low_s(
        7, event.source_chain, event.receipt_hash, event.timestamp
    )
    res = relayer.relay_event(event=event, emitter_pubkey_hex=pub_hex, signature=low_sig)
    assert res.status == "REJECTED"
    assert res.reason_code == REJECTED_AXELAR_NOT_CONFIGURED


@pytest.mark.parametrize(
    "terminal_code",
    [
        REJECTED_DUPLICATE_RECEIPT,
        REJECTED_AXELAR_NOT_CONFIGURED,
        REJECTED_SPONSOR_EXHAUSTED,
    ],
)
def test_junod_relayer_does_not_retry_terminal_rejections(terminal_code: str) -> None:
    cfg = JunoRelayerConfig(
        contract_address="juno1contract",
        from_key="arkhe-relayer",
        max_retries=3,
        retry_backoff_seconds=0.1,
    )
    msg = (
        "x/feepay: sponsor exhausted"
        if terminal_code == REJECTED_SPONSOR_EXHAUSTED
        else f"execute wasm failed: {terminal_code}"
    )
    runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=1,
            stdout="",
            stderr=msg,
        )
    )
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)
    sig_b64 = base64.b64encode(b"\x22" * 64).decode("ascii")
    ok = relayer.anchor_receipt(
        source_chain="arbitrum",
        receipt_hash="0x" + "11" * 32,
        timestamp=1_765_000_000,
        emitter_address="02" + "aa" * 32,
        signature=sig_b64,
    )
    assert ok is False
    assert runner.call_count == 1
    sleep_mock.assert_not_called()


def test_malformed_sig_and_rpc_error_and_direct_wallet_limit() -> None:
    # 1. Com auto_normalize_low_s=False, assinaturas malformadas retornam REJECTED_INVALID_SIGNATURE,
    #    enquanto high-s legítima retorna REJECTED_HIGH_S_SIGNATURE.
    transport = InMemoryJunoTransport(axelar_configured=True)
    telemetry = RelayerTelemetry()
    relayer = AnchorRelayer(
        config=AnchorRelayerConfig(
            juno_contract_address="juno1contract",
            relayer_address="juno1relayer",
            trust_declaration=CANONICAL_MANIFEST_V1,
            auto_normalize_low_s=False,
            transport_mode="direct",
        ),
        transport=transport,
        telemetry=telemetry,
    )
    event = _sample_event(seq=20)
    pub_hex, low_sig = sign_receipt_low_s(
        7, event.source_chain, event.receipt_hash, event.timestamp
    )

    malformed_cases = (
        b"",
        b"\x01" * 10,
        b"\x00" * 64,
        (1).to_bytes(32, "big") + (0).to_bytes(32, "big"),
    )
    for idx, bad_sig in enumerate(malformed_cases):
        res_bad = relayer.relay_event(
            event=_sample_event(seq=21 + idx),
            emitter_pubkey_hex=pub_hex,
            signature=bad_sig,
        )
        assert res_bad.status == "REJECTED"
        assert res_bad.reason_code == REJECTED_INVALID_SIGNATURE

    res_high_s = relayer.relay_event(
        event=event,
        emitter_pubkey_hex=pub_hex,
        signature=to_high_s(low_sig),
    )
    assert res_high_s.status == "REJECTED"
    assert res_high_s.reason_code == REJECTED_HIGH_S_SIGNATURE

    # 2. Exceções transitórias de transporte/RPC devem mapear para REJECTED_RPC_UNAVAILABLE.
    failing_transport = MagicMock()
    failing_transport.submit_anchor_receipt.side_effect = ConnectionError(
        "503 Service Unavailable: upstream RPC timeout"
    )
    rpc_relayer = AnchorRelayer(
        config=AnchorRelayerConfig(
            juno_contract_address="juno1contract",
            relayer_address="juno1relayer",
            trust_declaration=CANONICAL_MANIFEST_V1,
            transport_mode="direct",
        ),
        transport=failing_transport,
    )
    res_rpc = rpc_relayer.relay_event(event=event, emitter_pubkey_hex=pub_hex, signature=low_sig)
    assert res_rpc.status == "REJECTED"
    assert res_rpc.reason_code == REJECTED_RPC_UNAVAILABLE

    # 3. DirectAnchorRelayer deve impor feepay_wallet_limit em modo fail-closed.
    juno_client = MagicMock()
    ev1_hash = f"0x{30:064x}"
    ev2_hash = f"0x{31:064x}"
    pub_ev1, sig_ev1 = sign_receipt_low_s(9, "arbitrum", ev1_hash, 1_765_000_030)
    pub_ev2, sig_ev2 = sign_receipt_low_s(9, "arbitrum", ev2_hash, 1_765_000_031)
    ev1 = EvmAnchoredReceiptEvent(
        source_chain="arbitrum",
        receipt_hash=ev1_hash,
        parent_hash=ZERO_BYTES32_HEX,
        model_id=ZERO_BYTES32_HEX,
        chat_seed=ZERO_BYTES32_HEX,
        sequence=1,
        mmr_root=ev1_hash,
        block_number=30,
        tx_hash=ev1_hash,
        emitter_address=pub_ev1,
        timestamp=1_765_000_030,
        signature=sig_ev1,
    )
    ev2 = EvmAnchoredReceiptEvent(
        source_chain="arbitrum",
        receipt_hash=ev2_hash,
        parent_hash=ev1_hash,
        model_id=ZERO_BYTES32_HEX,
        chat_seed=ZERO_BYTES32_HEX,
        sequence=2,
        mmr_root=ev2_hash,
        block_number=31,
        tx_hash=ev2_hash,
        emitter_address=pub_ev2,
        timestamp=1_765_000_031,
        signature=sig_ev2,
    )
    juno_client.submit_anchor_receipt.return_value = "TX_DIRECT_1"
    juno_client.query_receipt.return_value = {
        "receipt_hash": ev1_hash,
        "sequence": 1,
        "mmr_root": ev1_hash,
    }
    juno_client.query_anchor_state.return_value = {"sequence": 1, "mmr_root": ev1_hash}

    direct_relayer = DirectAnchorRelayer(
        watcher=MagicMock(),
        juno_client=juno_client,
        feepay_wallet_limit=1,
    )
    first_res = direct_relayer.relay_event(ev1)
    assert first_res.verified is True
    assert direct_relayer.feepay_tx_count == 1

    second_res = direct_relayer.relay_event(ev2)
    assert second_res.verified is False
    assert second_res.reason_code == REJECTED_SPONSOR_EXHAUSTED
    assert juno_client.submit_anchor_receipt.call_count == 1
    assert direct_relayer.pending_receipts == [ev2]
    assert direct_relayer.rejection_log[-1]["reason_code"] == REJECTED_SPONSOR_EXHAUSTED
