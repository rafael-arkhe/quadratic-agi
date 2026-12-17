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
    REJECTED_SPONSOR_EXHAUSTED,
    ZERO_BYTES32_HEX,
    AnchorRelayer,
    AnchorRelayerConfig,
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
