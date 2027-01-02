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
    DEFAULT_TIMEOUT_SECONDS,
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
    DirectRelayerConfig,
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
    # 1. AnchorRelayer com auto_normalize_low_s=False distingue assinatura malformada vs high-s.
    transport = InMemoryJunoTransport(axelar_configured=True)
    telemetry = RelayerTelemetry()
    strict_relayer = AnchorRelayer(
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

    malformed_signatures = [
        b"",
        b"\x01" * 10,
        b"\x00" * 64,
        (0).to_bytes(32, "big") + (1).to_bytes(32, "big"),
        (1).to_bytes(32, "big") + (0).to_bytes(32, "big"),
    ]
    for bad_sig in malformed_signatures:
        res_bad = strict_relayer.relay_event(
            event=event,
            emitter_pubkey_hex=pub_hex,
            signature=bad_sig,
        )
        assert res_bad.status == "REJECTED"
        assert res_bad.reason_code == REJECTED_INVALID_SIGNATURE

    res_high_s = strict_relayer.relay_event(
        event=event,
        emitter_pubkey_hex=pub_hex,
        signature=to_high_s(low_sig),
    )
    assert res_high_s.status == "REJECTED"
    assert res_high_s.reason_code == REJECTED_HIGH_S_SIGNATURE

    # 2. Exceções de transporte/RPC não reconhecidas devem reportar REJECTED_RPC_UNAVAILABLE.
    class FailingRpcTransport(InMemoryJunoTransport):
        def submit_anchor_receipt(
            self,
            *,
            contract_address: str,
            sender_address: str,
            execute_msg: Mapping[str, Any],
            fee: str,
        ) -> Mapping[str, Any]:
            _ = (contract_address, sender_address, execute_msg, fee)
            raise ConnectionError("503 service unavailable: upstream rpc timeout")

    rpc_telemetry = RelayerTelemetry()
    rpc_relayer = AnchorRelayer(
        config=AnchorRelayerConfig(
            juno_contract_address="juno1contract",
            relayer_address="juno1relayer",
            trust_declaration=CANONICAL_MANIFEST_V1,
            transport_mode="direct",
        ),
        transport=FailingRpcTransport(),
        telemetry=rpc_telemetry,
    )
    res_rpc = rpc_relayer.relay_event(
        event=event,
        emitter_pubkey_hex=pub_hex,
        signature=low_sig,
    )
    assert res_rpc.status == "REJECTED"
    assert res_rpc.reason_code == REJECTED_RPC_UNAVAILABLE
    assert rpc_telemetry.rejection_counts[REJECTED_RPC_UNAVAILABLE] == 1

    # 3. DirectAnchorRelayer impõe DirectRelayerConfig.feepay_wallet_limit em modo fail-closed.
    class StubDirectJunoClient:
        def __init__(self) -> None:
            self.submitted: list[str] = []
            self.records: dict[str, dict[str, Any]] = {}
            self.sequence: int = 0

        def submit_anchor_receipt(
            self,
            *,
            source_chain: str,
            receipt_hash: str,
            timestamp: int,
            emitter_address: str,
            signature: bytes,
        ) -> str:
            _ = (source_chain, timestamp, emitter_address, signature)
            self.sequence += 1
            self.submitted.append(receipt_hash)
            self.records[receipt_hash] = {
                "receipt_hash": receipt_hash,
                "sequence": self.sequence,
                "mmr_root": receipt_hash,
            }
            return f"DIRECT_CLIENT_TX_{self.sequence}"

        def query_receipt(self, receipt_hash: str) -> dict[str, Any] | None:
            return self.records.get(receipt_hash)

        def query_anchor_state(self) -> dict[str, Any]:
            return {"sequence": self.sequence}

    stub_client = StubDirectJunoClient()
    direct_cfg = DirectRelayerConfig(
        evm_rpc_url="http://127.0.0.1:8545",
        evm_anchor_address="0x1234567890abcdef1234567890abcdef12345678",
        source_chain="arbitrum",
        juno_lcd_url="http://127.0.0.1:1317",
        juno_rpc_url="http://127.0.0.1:26657",
        juno_contract_address="juno1contract",
        feepay_wallet_limit=1,
    )
    direct_relayer = DirectAnchorRelayer(
        watcher=MagicMock(),
        juno_client=stub_client,  # type: ignore[arg-type]
        config=direct_cfg,
    )

    h1 = "0x" + "11" * 32
    ts1 = 1_765_000_101
    pub1, sig1 = sign_receipt_low_s(7, "arbitrum", h1, ts1)
    ev1 = EvmAnchoredReceiptEvent(
        source_chain="arbitrum",
        receipt_hash=h1,
        parent_hash=ZERO_BYTES32_HEX,
        model_id=ZERO_BYTES32_HEX,
        chat_seed=ZERO_BYTES32_HEX,
        sequence=1,
        mmr_root=h1,
        block_number=101,
        tx_hash=h1,
        emitter_address=pub1,
        timestamp=ts1,
        signature=sig1,
    )
    res1 = direct_relayer.relay_event(ev1)
    assert res1.verified is True
    assert res1.reason_code is None
    assert direct_relayer.feepay_tx_count == 1

    h2 = "0x" + "22" * 32
    ts2 = 1_765_000_102
    pub2, sig2 = sign_receipt_low_s(7, "arbitrum", h2, ts2)
    ev2 = EvmAnchoredReceiptEvent(
        source_chain="arbitrum",
        receipt_hash=h2,
        parent_hash=h1,
        model_id=ZERO_BYTES32_HEX,
        chat_seed=ZERO_BYTES32_HEX,
        sequence=2,
        mmr_root=h2,
        block_number=102,
        tx_hash=h2,
        emitter_address=pub2,
        timestamp=ts2,
        signature=sig2,
    )
    res2 = direct_relayer.relay_event(ev2)
    assert res2.verified is False
    assert res2.reason_code == REJECTED_SPONSOR_EXHAUSTED
    assert len(stub_client.submitted) == 1
    assert direct_relayer.pending_receipts == [ev2]
    assert direct_relayer.rejection_log[-1]["reason_code"] == REJECTED_SPONSOR_EXHAUSTED

    # Também valida imposição direta de feepay_wallet_limit sem DirectRelayerConfig.
    direct_relayer_override = DirectAnchorRelayer(
        watcher=MagicMock(),
        juno_client=StubDirectJunoClient(),  # type: ignore[arg-type]
        feepay_wallet_limit=1,
    )
    assert direct_relayer_override.relay_event(ev1).verified is True
    override_res2 = direct_relayer_override.relay_event(ev2)
    assert override_res2.verified is False
    assert override_res2.reason_code == REJECTED_SPONSOR_EXHAUSTED
    assert direct_relayer_override.pending_receipts == [ev2]


def test_juno_relayer_failover_rotates_fallback_nodes_and_enforces_10s_default_timeout() -> None:
    """Valida SLA `juno` (10.0s), rotação multi-endpoint em `fallback_nodes` e fail-closed em `REJECTED_*`."""
    assert DEFAULT_TIMEOUT_SECONDS == 10.0

    default_cfg = JunoRelayerConfig(
        contract_address="juno1contract",
        from_key="arkhe-relayer",
    )
    assert default_cfg.timeout_seconds == 10.0
    assert default_cfg.fallback_nodes == ()

    with pytest.raises(ValueError, match="fallback_nodes"):
        JunoRelayerConfig(
            contract_address="juno1contract",
            from_key="arkhe-relayer",
            fallback_nodes="https://rpc-invalid.junonetwork.io:443",  # type: ignore[arg-type]
        )

    primary_node = "https://rpc-primary.uni.junonetwork.io:443"
    fallback_1 = "https://rpc-fallback-1.uni.junonetwork.io:443"
    fallback_2 = "https://rpc-fallback-2.uni.junonetwork.io:443"

    cfg = JunoRelayerConfig(
        contract_address="juno1contract",
        from_key="arkhe-relayer",
        node=primary_node,
        fallback_nodes=(f" {fallback_1} ", primary_node, fallback_1, fallback_2, "  "),
        max_retries=3,
        retry_backoff_seconds=0.25,
    )
    assert cfg.timeout_seconds == 10.0
    assert cfg.fallback_nodes == (fallback_1, fallback_2)
    assert cfg.endpoints == (primary_node, fallback_1, fallback_2)

    observed_nodes: list[str] = []
    observed_timeouts: list[float] = []
    sleeps: list[float] = []

    def failover_runner(
        cmd: list[str] | tuple[str, ...], timeout_seconds: float
    ) -> subprocess.CompletedProcess[str]:
        node_value = cmd[cmd.index("--node") + 1]
        observed_nodes.append(node_value)
        observed_timeouts.append(timeout_seconds)
        if node_value == primary_node:
            raise TimeoutError("503 upstream rpc timeout on primary")
        if node_value == fallback_1:
            return subprocess.CompletedProcess(
                args=list(cmd),
                returncode=1,
                stdout="",
                stderr="EOF: temporary rpc disconnect on fallback-1",
            )
        return subprocess.CompletedProcess(
            args=list(cmd),
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "JUNO_FAILOVER_TX_OK"}),
            stderr="",
        )

    relayer = JunoAnchorRelayer(cfg, runner=failover_runner, sleep_fn=sleeps.append)
    sig_b64 = base64.b64encode(b"\x22" * 64).decode("ascii")
    ok = relayer.anchor_receipt(
        source_chain="arbitrum",
        receipt_hash="0x" + "aa" * 32,
        timestamp=1_765_000_200,
        emitter_address="02" + "bb" * 32,
        signature=sig_b64,
    )
    assert ok is True
    assert relayer.last_tx_hash == "JUNO_FAILOVER_TX_OK"
    assert relayer.last_node_used == fallback_2
    assert observed_nodes == [primary_node, fallback_1, fallback_2]
    assert observed_timeouts == [10.0, 10.0, 10.0]
    assert sleeps == [0.25, 0.5]

    # Chamada subsequente permanece no endpoint saudável recém-promovido (`fallback_2`).
    observed_nodes.clear()
    sleeps.clear()
    ok_sticky = relayer.anchor_receipt(
        source_chain="arbitrum",
        receipt_hash="0x" + "cc" * 32,
        timestamp=1_765_000_201,
        emitter_address="02" + "bb" * 32,
        signature=sig_b64,
    )
    assert ok_sticky is True
    assert observed_nodes == [fallback_2]
    assert sleeps == []

    # Rejeição determinística `REJECTED_*` nunca dispara retry nem rotação para `fallback_nodes`.
    for rejected_code in (REJECTED_INVALID_SIGNATURE, "REJECTED_INDETERMINATE"):
        rejected_nodes: list[str] = []
        rejected_sleeps: list[float] = []

        def rejected_runner(
            cmd: list[str] | tuple[str, ...],
            timeout_seconds: float,
            *,
            code: str = rejected_code,
            nodes: list[str] = rejected_nodes,
        ) -> subprocess.CompletedProcess[str]:
            _ = timeout_seconds
            nodes.append(cmd[cmd.index("--node") + 1])
            return subprocess.CompletedProcess(
                args=list(cmd),
                returncode=1,
                stdout="",
                stderr=f"execute wasm failed: {code}",
            )

        relayer_fail_closed = JunoAnchorRelayer(
            cfg, runner=rejected_runner, sleep_fn=rejected_sleeps.append
        )
        ok_rejected = relayer_fail_closed.anchor_receipt(
            source_chain="arbitrum",
            receipt_hash="0x" + "dd" * 32,
            timestamp=1_765_000_202,
            emitter_address="02" + "bb" * 32,
            signature=sig_b64,
        )
        assert ok_rejected is False
        assert relayer_fail_closed.last_rejection_code == rejected_code
        assert rejected_nodes == [primary_node]
        assert rejected_sleeps == []

    # Guardrail 1 — Endurecimento fail-closed do transporte HTTP (`JunoReceiptAnchorClient`):
    # rejeição de `file://`, metadata/link-local `169.254.169.254`, HTTP 302 e resposta > 2 MiB.
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from arkhe_juno_relayer.transport import MAX_RPC_RESPONSE_BYTES, JunoReceiptAnchorClient

    assert MAX_RPC_RESPONSE_BYTES == 2 * 1024 * 1024

    for blocked_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://user:secret@127.0.0.1:1317",
        "http://lcd.uni.junonetwork.io",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            JunoReceiptAnchorClient._default_http_get(blocked_url, 2.0)

    redirect_target_hits: list[str] = []

    class _HardeningHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()
                return
            if self.path.startswith("/target"):
                redirect_target_hits.append(self.path)
                payload = b'{"data":{"ok":true}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path.startswith("/oversized"):
                oversized = b'{"data":"' + (b"a" * MAX_RPC_RESPONSE_BYTES) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized)))
                self.end_headers()
                self.wfile.write(oversized)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    server = HTTPServer(("127.0.0.1", 0), _HardeningHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}"
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            JunoReceiptAnchorClient._default_http_get(f"{base_url}/redirect", 5.0)
        assert redirect_target_hits == []

        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            JunoReceiptAnchorClient._default_http_get(f"{base_url}/oversized", 5.0)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_validate_rpc_url_public_contract_fail_closed() -> None:
    """Valida a interface pública `validate_rpc_url` contra SSRF, credenciais e HTTP inseguro."""
    import os
    import sys
    import urllib.request
    from unittest.mock import patch

    import httpx
    from arkhe_juno_relayer import validate_rpc_url
    from arkhe_juno_relayer.juno_skill_mcp import HttpEvmRpcTransport, HttpMcpTransport
    from arkhe_juno_relayer.transport import (
        _BLOCKED_METADATA_IPS,
        _NO_REDIRECT_OPENER,
    )
    from arkhe_juno_relayer.transport import validate_rpc_url as transport_validate_rpc_url
    from arkhe_juno_relayer.uni7_client import UrllibUni7HttpTransport
    from arkhe_juno_relayer.watcher import (
        ActionGateEventWatcher,
        EvmActionGateWatcher,
        _evm_json_rpc,
        _evm_json_rpc_batch,
    )

    assert validate_rpc_url is transport_validate_rpc_url
    assert validate_rpc_url("  https://rpc.uni.junonetwork.io:443  ") == (
        "https://rpc.uni.junonetwork.io:443"
    )
    assert validate_rpc_url("http://127.0.0.1:8545") == "http://127.0.0.1:8545"
    assert validate_rpc_url("http://localhost:1317") == "http://localhost:1317"

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_rpc_url("http://127.0.0.1:8545", allow_loopback_http=False)

    assert _BLOCKED_METADATA_IPS

    for blocked_url in (
        "",
        "   ",
        "ftp://rpc.uni.junonetwork.io",
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://[FD00:EC2:0:0:0:0:0:254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.azure.internal/",
        "http://0.0.0.0:8545",
        "https://user:secret@rpc.uni.junonetwork.io",
        "http://rpc.uni.junonetwork.io",
        "https://rpc.uni.junonetwork.io\\evil",
        "https://rpc.uni.junonetwork.io\r\nX-Injected: 1",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_rpc_url(blocked_url)

    # Opener urllib deve ignorar proxies de ambiente (HTTP_PROXY/HTTPS_PROXY).
    assert not any(
        isinstance(handler, urllib.request.ProxyHandler) for handler in _NO_REDIRECT_OPENER.handlers
    )
    proxy_env = dict(os.environ)
    proxy_env["HTTP_PROXY"] = "http://127.0.0.1:9999"
    proxy_env["HTTPS_PROXY"] = "http://127.0.0.1:9999"
    proxy_check = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import urllib.request; "
                "from arkhe_juno_relayer.transport import _NO_REDIRECT_OPENER; "
                "assert not any("
                "isinstance(h, urllib.request.ProxyHandler) "
                "for h in _NO_REDIRECT_OPENER.handlers)"
            ),
        ],
        env=proxy_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proxy_check.returncode == 0, proxy_check.stderr

    # Todos os clientes httpx.Client gerenciados internamente devem usar trust_env=False.
    with HttpMcpTransport("https://rpc.uni.junonetwork.io:443") as mcp_transport:
        assert mcp_transport._client._trust_env is False
    with HttpEvmRpcTransport("https://rpc.uni.junonetwork.io:443") as evm_transport:
        assert evm_transport._client._trust_env is False
    with UrllibUni7HttpTransport() as uni7_transport:
        assert uni7_transport._client._trust_env is False
    with ActionGateEventWatcher(
        rpc_url="https://rpc.uni.junonetwork.io:443",
        source_chain="arbitrum-sepolia",
        anchor_contract_address="0x" + "11" * 20,
    ) as action_watcher:
        assert action_watcher._http_client is not None
        assert action_watcher._http_client._trust_env is False
    with EvmActionGateWatcher(
        rpc_url="https://rpc.uni.junonetwork.io:443",
        anchor_address="0x" + "11" * 20,
        source_chain="arbitrum-sepolia",
    ) as evm_watcher:
        assert evm_watcher._http_client is not None
        assert evm_watcher._http_client._trust_env is False

    # Clientes httpx.Client transitórios em _evm_json_rpc e _evm_json_rpc_batch também exigem trust_env=False.
    transient_trust_env_flags: list[bool] = []
    real_client_cls = httpx.Client

    def _recording_client(*args: object, **kwargs: object) -> httpx.Client:
        client = real_client_cls(
            *args,  # type: ignore[arg-type]
            transport=httpx.MockTransport(
                lambda request: httpx.Response(
                    200,
                    json=(
                        [{"jsonrpc": "2.0", "id": 1, "result": "0x1"}]
                        if request.content.startswith(b"[")
                        else {"jsonrpc": "2.0", "id": 1, "result": "0x1"}
                    ),
                )
            ),
            **kwargs,  # type: ignore[arg-type]
        )
        transient_trust_env_flags.append(client._trust_env)
        return client

    with patch("arkhe_juno_relayer.watcher.httpx.Client", side_effect=_recording_client):
        assert _evm_json_rpc("https://rpc.uni.junonetwork.io:443", "eth_blockNumber", []) == "0x1"
        assert _evm_json_rpc_batch(
            "https://rpc.uni.junonetwork.io:443",
            [("eth_blockNumber", [])],
        ) == ["0x1"]

    assert transient_trust_env_flags == [False, False]


def test_no_duplicate_http_url_validators_in_package() -> None:
    """Guarda AST: impede validadores paralelos de URL HTTP/RPC fora de `transport.py`."""
    import ast
    from pathlib import Path

    package_dir = Path(__file__).resolve().parents[1] / "src" / "arkhe_juno_relayer"
    py_files = sorted(package_dir.glob("*.py"))
    assert any(path.name == "transport.py" for path in py_files)

    transport_tree = ast.parse(
        (package_dir / "transport.py").read_text(encoding="utf-8"),
        filename=str(package_dir / "transport.py"),
    )
    transport_defs = {
        node.name
        for node in ast.walk(transport_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert "validate_rpc_url" in transport_defs

    violations: list[str] = []
    for path in py_files:
        if path.name == "transport.py":
            continue
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))

        parse_module_aliases: set[str] = set()
        urllib_module_aliases: set[str] = set()
        direct_parse_aliases: dict[str, str] = {}

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                lowered = node.name.lower()
                if "validate" in lowered and "url" in lowered:
                    violations.append(
                        f"{path.name}:{node.lineno} (definição local proibida: {node.name})"
                    )
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "urllib.parse":
                        parse_module_aliases.add(alias.asname or "urllib.parse")
                        if alias.asname is None:
                            urllib_module_aliases.add("urllib")
                    elif alias.name == "urllib":
                        urllib_module_aliases.add(alias.asname or "urllib")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "urllib.parse":
                    for alias in node.names:
                        if alias.name in {"urlparse", "urlsplit"}:
                            local_name = alias.asname or alias.name
                            direct_parse_aliases[local_name] = alias.name
                            violations.append(
                                f"{path.name}:{node.lineno} "
                                f"(from urllib.parse import {alias.name} proibido fora de transport.py)"
                            )
                elif node.module == "urllib":
                    for alias in node.names:
                        if alias.name == "parse":
                            parse_module_aliases.add(alias.asname or "parse")

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in direct_parse_aliases:
                violations.append(
                    f"{path.name}:{node.lineno} "
                    f"(chamada direta {direct_parse_aliases[func.id]}() proibida fora de transport.py)"
                )
            elif isinstance(func, ast.Attribute) and func.attr in {"urlparse", "urlsplit"}:
                if isinstance(func.value, ast.Name) and func.value.id in parse_module_aliases:
                    violations.append(
                        f"{path.name}:{node.lineno} "
                        f"(chamada {func.value.id}.{func.attr}() proibida fora de transport.py)"
                    )
                elif (
                    isinstance(func.value, ast.Attribute)
                    and func.value.attr == "parse"
                    and isinstance(func.value.value, ast.Name)
                    and func.value.value.id in urllib_module_aliases
                ):
                    violations.append(
                        f"{path.name}:{node.lineno} "
                        f"(chamada {func.value.value.id}.parse.{func.attr}() proibida fora de transport.py)"
                    )

    assert violations == [], (
        "Módulos fora de transport.py não podem definir validadores locais de URL HTTP/RPC "
        f"nem chamar urlparse/urlsplit diretamente; delegue para transport.validate_rpc_url. "
        f"Violações: {violations}"
    )


def test_validate_rpc_url_blocks_ipv6_imds_private_dns_rebinding_and_env_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: bloqueia AWS IPv6 IMDS, RFC1918/CGNAT/ULA, DNS rebinding e proxies de ambiente."""
    import ast
    import os
    import socket
    import sys
    import threading
    import urllib.request
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from pathlib import Path

    from arkhe_juno_relayer import build_hardened_httpx_client, validate_rpc_url
    from arkhe_juno_relayer.juno_skill_mcp import HttpEvmRpcTransport, HttpMcpTransport
    from arkhe_juno_relayer.transport import (
        _NO_REDIRECT_OPENER,
        JunoReceiptAnchorClient,
    )
    from arkhe_juno_relayer.uni7_client import UrllibUni7HttpTransport
    from arkhe_juno_relayer.watcher import (
        ActionGateEventWatcher,
        EvmActionGateWatcher,
        _evm_json_rpc,
        _evm_json_rpc_batch,
    )

    # (a) Rejeição fail-closed por padrão de AWS IPv6 IMDS, RFC1918, CGNAT, ULA e reservado.
    for blocked_url in (
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://10.0.0.1/rpc",
        "https://100.64.0.1/rpc",
        "https://192.168.1.1/rpc",
        "https://172.16.0.1/rpc",
        "https://[::ffff:10.0.0.1]/rpc",
        "https://[::ffff:100.64.0.1]/rpc",
        "https://[fc00::1]/rpc",
        "https://240.0.0.1/rpc",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_rpc_url(blocked_url)

    # allow_private_ips=True libera RFC1918/CGNAT em HTTPS, mas mantém IMDS bloqueado.
    assert (
        validate_rpc_url("https://10.0.0.1/rpc", allow_private_ips=True) == "https://10.0.0.1/rpc"
    )
    assert (
        validate_rpc_url("https://100.64.0.1/rpc", allow_private_ips=True)
        == "https://100.64.0.1/rpc"
    )
    for always_blocked_imds in (
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
    ):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            validate_rpc_url(always_blocked_imds, allow_private_ips=True)

    # (b) Rejeição de DNS rebinding quando `resolve_dns=True` resolve para IMDS/privado/loopback.
    dns_responses: dict[str, list[tuple[Any, ...]]] = {
        "rebind-imds-v4.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        ],
        "rebind-imds-v6.example": [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", 443, 0, 0))
        ],
        "rebind-private.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))],
        "rebind-loopback.example": [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
        ],
        "localhost": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8545))],
        "public-rpc.example": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    }

    def _fake_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        del port, args, kwargs
        if host not in dns_responses:
            raise socket.gaierror(f"host desconhecido: {host}")
        return dns_responses[host]

    with monkeypatch.context() as dns_mp:
        dns_mp.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

        for rebind_host in (
            "rebind-imds-v4.example",
            "rebind-imds-v6.example",
            "rebind-private.example",
            "rebind-loopback.example",
            "unresolvable.example",
        ):
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                validate_rpc_url(f"https://{rebind_host}/rpc", resolve_dns=True)

        # localhost resolvendo para 127.0.0.1 continua permitido.
        assert (
            validate_rpc_url("http://localhost:8545", resolve_dns=True) == "http://localhost:8545"
        )
        assert (
            validate_rpc_url("https://public-rpc.example/rpc", resolve_dns=True)
            == "https://public-rpc.example/rpc"
        )

    # (c) Verificação de fábrica `build_hardened_httpx_client`, `ProxyHandler({})` e bypass de
    #     `HTTP_PROXY`/`HTTPS_PROXY` em consumidores reais com servidor proxy armadilha.
    with build_hardened_httpx_client(timeout=2.0) as hardened_client:
        assert hardened_client.follow_redirects is False
        assert hardened_client._trust_env is False

    proxy_handlers = [
        handler
        for handler in _NO_REDIRECT_OPENER.handlers
        if isinstance(handler, urllib.request.ProxyHandler)
    ]
    assert all(handler.proxies == {} for handler in proxy_handlers)

    # Garante que `_NO_REDIRECT_OPENER` ignora `HTTP_PROXY`/`HTTPS_PROXY` mesmo presentes no startup.
    proxy_env = dict(os.environ)
    proxy_env["HTTP_PROXY"] = "http://127.0.0.1:1"
    proxy_env["HTTPS_PROXY"] = "http://127.0.0.1:1"
    proxy_env["NO_PROXY"] = ""
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import urllib.request; "
                "from arkhe_juno_relayer.transport import _NO_REDIRECT_OPENER; "
                "hs = [h for h in _NO_REDIRECT_OPENER.handlers if isinstance(h, urllib.request.ProxyHandler)]; "
                "assert all(h.proxies == {} for h in hs), hs"
            ),
        ],
        env=proxy_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe.returncode == 0, f"_NO_REDIRECT_OPENER herdou proxy de ambiente: {probe.stderr}"

    proxy_hits: list[str] = []

    class _TrapProxyHandler(BaseHTTPRequestHandler):
        def _trap(self) -> None:
            proxy_hits.append(f"{self.command} {self.path}")
            self.send_response(599)
            self.end_headers()

        do_GET = _trap
        do_POST = _trap
        do_CONNECT = _trap

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    class _LoopbackJsonHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = b'{"data":{"ok":true}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:
            content_length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(content_length) if content_length > 0 else b"{}"
            parsed = json.loads(raw_body.decode("utf-8"))
            if isinstance(parsed, list):
                resp_obj: Any = [
                    {"jsonrpc": "2.0", "id": item["id"], "result": "0x1"} for item in parsed
                ]
            elif parsed.get("method") == "tools/call":
                resp_obj = {"jsonrpc": "2.0", "id": parsed["id"], "result": {"ok": True}}
            else:
                resp_obj = {"jsonrpc": "2.0", "id": parsed.get("id", 1), "result": "0x1"}
            payload = json.dumps(resp_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    proxy_server = HTTPServer(("127.0.0.1", 0), _TrapProxyHandler)
    target_server = HTTPServer(("127.0.0.1", 0), _LoopbackJsonHandler)
    proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
    target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
    proxy_thread.start()
    target_thread.start()
    try:
        trap_proxy_url = f"http://127.0.0.1:{proxy_server.server_port}"
        base_url = f"http://127.0.0.1:{target_server.server_port}"
        for env_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY"):
            monkeypatch.setenv(env_key, trap_proxy_url)
        for no_proxy_key in ("NO_PROXY", "no_proxy"):
            monkeypatch.setenv(no_proxy_key, "")

        assert JunoReceiptAnchorClient._default_http_get(f"{base_url}/status", 2.0) == {
            "data": {"ok": True}
        }

        with UrllibUni7HttpTransport(timeout_secs=2.0) as uni7_transport:
            assert uni7_transport._client._trust_env is False
            assert uni7_transport.get_json(f"{base_url}/node_info", 2.0) == {"data": {"ok": True}}

        with HttpMcpTransport(f"{base_url}/mcp", timeout_secs=2.0) as mcp_transport:
            assert mcp_transport._client._trust_env is False
            assert mcp_transport.call_tool("juno_query_skill_registry", {}) == {"ok": True}

        with HttpEvmRpcTransport(f"{base_url}/rpc", timeout_secs=2.0) as evm_transport:
            assert evm_transport._client._trust_env is False
            assert evm_transport.eth_call("0x" + "11" * 20, "0x1234") == "0x1"

        assert _evm_json_rpc(f"{base_url}/rpc", "eth_blockNumber", [], timeout_secs=2.0) == "0x1"
        assert _evm_json_rpc_batch(
            f"{base_url}/rpc", [("eth_blockNumber", [])], timeout_secs=2.0
        ) == ["0x1"]

        with ActionGateEventWatcher(
            rpc_url=f"{base_url}/rpc",
            source_chain="arbitrum",
            anchor_contract_address="0x" + "11" * 20,
        ) as ag_watcher:
            assert ag_watcher._http_client is not None
            assert ag_watcher._http_client._trust_env is False

        with EvmActionGateWatcher(
            rpc_url=f"{base_url}/rpc",
            anchor_address="0x" + "11" * 20,
            source_chain="arbitrum",
            timeout_secs=2.0,
        ) as evm_watcher:
            assert evm_watcher._http_client is not None
            assert evm_watcher._http_client._trust_env is False
            assert evm_watcher.get_latest_block() == 1

        assert proxy_hits == [], f"Proxy de ambiente foi acionado indevidamente: {proxy_hits}"
    finally:
        proxy_server.shutdown()
        proxy_server.server_close()
        target_server.shutdown()
        target_server.server_close()
        proxy_thread.join(timeout=2.0)
        target_thread.join(timeout=2.0)

    # (d) Guarda AST: nenhuma construção direta de `httpx.Client(...)` fora de `transport.py`.
    package_dir = Path(__file__).resolve().parents[1] / "src" / "arkhe_juno_relayer"
    direct_client_calls: list[str] = []
    for path in sorted(package_dir.glob("*.py")):
        if path.name == "transport.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "Client"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "httpx"
            ):
                direct_client_calls.append(f"{path.name}:{node.lineno}")
    assert direct_client_calls == [], (
        "Use `transport.build_hardened_httpx_client(...)` em vez de `httpx.Client(...)`: "
        f"{direct_client_calls}"
    )
