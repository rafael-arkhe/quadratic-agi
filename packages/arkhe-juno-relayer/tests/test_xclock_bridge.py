"""Testes unitários e de consumidor para a ponte off-chain `xclock_bridge.py` (`x/clock` v2 -> `SafetyPlane`)."""

from __future__ import annotations

import base64
import json
import urllib.parse
from pathlib import Path
from typing import Any

import pytest
from arkhe_juno_relayer.cli import run_cli
from arkhe_juno_relayer.crypto import keccak256
from arkhe_juno_relayer.errors import (
    EXIT_CODE_ANCHOR,
    EXIT_CODE_OK,
    EXIT_CODE_USAGE,
    REJECTED_INDETERMINATE,
)
from arkhe_juno_relayer.xclock_bridge import (
    RECORD_HEARTBEAT_SIGNATURE,
    SafetyPlaneHeartbeatAbi,
    XClockHeartbeatBridge,
    XClockHeartbeatBridgeConfig,
    decode_non_zero_bytes32,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SAFETY_PLANE_ABI_PATH = (
    REPO_ROOT / "packages" / "agievm-client" / "src" / "agievm_client" / "abi" / "SafetyPlane.json"
)
XCLOCK_CONTRACT = "juno1xclocksupervisor000000000000000000000000"
SAFETY_PLANE_ADDR = "0x1111111111111111111111111111111111111111"
VALID_HASH_1 = "ab" * 32
VALID_HASH_2 = "cd" * 32


def _decode_lcd_smart_query(url: str) -> tuple[str, str, dict[str, Any]]:
    parsed = urllib.parse.urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    marker = "/cosmwasm/wasm/v1/contract/"
    after = parsed.path.split(marker, 1)[1]
    contract_addr, encoded_query = after.split("/smart/", 1)
    decoded_bytes = base64.b64decode(urllib.parse.unquote(encoded_query))
    return base_url, contract_addr, json.loads(decoded_bytes.decode("utf-8"))


class _RecordingHeartbeatSink:
    """Sink determinístico que registra todas as chamadas a `record_heartbeat`."""

    def __init__(self, tx_hash: str = "0x" + "ee" * 32) -> None:
        self.tx_hash = tx_hash
        self.calls: list[dict[str, Any]] = []

    def record_heartbeat(
        self,
        *,
        safety_plane_address: str,
        juno_height: int,
        juno_timestamp: int,
        proof_hash: str,
        calldata: str,
    ) -> str:
        self.calls.append(
            {
                "safety_plane_address": safety_plane_address,
                "juno_height": juno_height,
                "juno_timestamp": juno_timestamp,
                "proof_hash": proof_hash,
                "calldata": calldata,
            }
        )
        return self.tx_hash


def _make_capability_response(*, sudo_unjail_supported: bool = True) -> dict[str, Any]:
    return {
        "data": {
            "sudo_unjail_supported": sudo_unjail_supported,
            "contract_name": "crates.io:xclock-heartbeat-supervisor",
            "contract_version": "0.1.0",
            "admin": "juno1admin",
            "max_endblocker_gas": 100000,
            "unjail_count": 0,
            "last_unjail_height": 0,
            "last_unjail_time": 0,
        }
    }


def _make_envelope_response(
    *,
    decision_code: str = "HEALTHY",
    status: Any = "healthy",
    now_secs: int = 1765000106,
    last_block_height: int = 42001,
    last_block_time: int = 1765000100,
    last_hash: str = VALID_HASH_1,
    unjail_recovery_pending: bool = False,
    jailed_since: int | None = None,
    hold_active: bool = False,
) -> dict[str, Any]:
    return {
        "data": {
            "status": status,
            "decision_code": decision_code,
            "evaluated_at_secs": now_secs,
            "envelope": {"max_heartbeat_ttl_secs": 30, "max_ood_drift_secs": 15},
            "tick_count": 13,
            "last_block_height": last_block_height,
            "last_block_time": last_block_time,
            "last_hash": last_hash,
            "unjail_count": 0,
            "last_unjail_height": 0,
            "last_unjail_time": 0,
            "jailed_since": jailed_since,
            "unjail_recovery_pending": unjail_recovery_pending,
            "last_ood_drift_secs": 0,
            "partition_guard": {"hold_active": hold_active},
        }
    }


def test_heartbeat_bridge_blocks_relay_when_indeterminate_or_unjail_unsupported() -> None:
    """Guardrail obrigatório: bloqueia fail-closed com 0 chamadas EVM e valida ABI real em `HEALTHY`."""
    abi = SafetyPlaneHeartbeatAbi.from_file(SAFETY_PLANE_ABI_PATH)
    config = XClockHeartbeatBridgeConfig(
        xclock_contract=XCLOCK_CONTRACT,
        safety_plane_address=SAFETY_PLANE_ADDR,
        lcd_url="https://lcd-primary.uni7.example",
        safety_plane_abi_path=SAFETY_PLANE_ABI_PATH,
    )

    # 1. `sudo_unjail_supported=False`: aborta na pré-checagem sem consultar envelope nem chamar EVM.
    sink_no_unjail = _RecordingHeartbeatSink()
    seen_no_unjail: list[str] = []

    def http_no_unjail(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        _, _, query = _decode_lcd_smart_query(url)
        seen_no_unjail.extend(query.keys())
        if "jail_recovery_capability" in query:
            return _make_capability_response(sudo_unjail_supported=False)
        raise AssertionError("EvaluateLivenessEnvelope não deve ser consultado sem Sudo(unjail).")

    bridge_no_unjail = XClockHeartbeatBridge(
        config,
        sink=sink_no_unjail,
        abi=abi,
        http_get=http_no_unjail,
        now_secs_fn=lambda: 1765000106,
    )
    res_no_unjail = bridge_no_unjail.relay_once()
    assert res_no_unjail.decision_code == REJECTED_INDETERMINATE
    assert res_no_unjail.relayed is False
    assert res_no_unjail.ok is False
    assert len(sink_no_unjail.calls) == 0
    assert seen_no_unjail == ["jail_recovery_capability"]

    # 2. `unjail_recovery_pending=True`: aborta fail-closed com 0 chamadas a `recordHeartbeat`.
    sink_pending = _RecordingHeartbeatSink()

    def http_pending(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        _, _, query = _decode_lcd_smart_query(url)
        if "jail_recovery_capability" in query:
            return _make_capability_response(sudo_unjail_supported=True)
        if "evaluate_liveness_envelope" in query:
            return _make_envelope_response(
                decision_code="HEALTHY",
                unjail_recovery_pending=True,
                now_secs=query["evaluate_liveness_envelope"]["now_secs"],
            )
        raise AssertionError(f"Consulta inesperada: {query}")

    bridge_pending = XClockHeartbeatBridge(
        config,
        sink=sink_pending,
        abi=abi,
        http_get=http_pending,
        now_secs_fn=lambda: 1765000106,
    )
    res_pending = bridge_pending.relay_once()
    assert res_pending.decision_code == REJECTED_INDETERMINATE
    assert res_pending.relayed is False
    assert len(sink_pending.calls) == 0

    # 3. `decision_code="REJECTED_INDETERMINATE"`: aborta fail-closed com 0 chamadas a `recordHeartbeat`.
    sink_indeterminate = _RecordingHeartbeatSink()

    def http_indeterminate(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        _, _, query = _decode_lcd_smart_query(url)
        if "jail_recovery_capability" in query:
            return _make_capability_response(sudo_unjail_supported=True)
        if "evaluate_liveness_envelope" in query:
            return _make_envelope_response(
                decision_code="REJECTED_INDETERMINATE",
                status={"rejected_indeterminate": {"reason": "heartbeat_ttl_exceeded"}},
                now_secs=query["evaluate_liveness_envelope"]["now_secs"],
            )
        raise AssertionError(f"Consulta inesperada: {query}")

    bridge_indeterminate = XClockHeartbeatBridge(
        config,
        sink=sink_indeterminate,
        abi=abi,
        http_get=http_indeterminate,
        now_secs_fn=lambda: 1765000200,
    )
    res_indeterminate = bridge_indeterminate.relay_once()
    assert res_indeterminate.decision_code == REJECTED_INDETERMINATE
    assert res_indeterminate.relayed is False
    assert len(sink_indeterminate.calls) == 0

    # 4. Caminho `HEALTHY`: submete 1 chamada com codificação ABI real contra `SafetyPlane.json`.
    sink_healthy = _RecordingHeartbeatSink(tx_hash="0x" + "aa" * 32)

    def http_healthy(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        _, _, query = _decode_lcd_smart_query(url)
        if "jail_recovery_capability" in query:
            return _make_capability_response(sudo_unjail_supported=True)
        if "evaluate_liveness_envelope" in query:
            return _make_envelope_response(
                decision_code="HEALTHY",
                last_block_height=42001,
                last_block_time=1765000100,
                last_hash=VALID_HASH_1,
                now_secs=query["evaluate_liveness_envelope"]["now_secs"],
            )
        raise AssertionError(f"Consulta inesperada: {query}")

    bridge_healthy = XClockHeartbeatBridge(
        config,
        sink=sink_healthy,
        abi=abi,
        http_get=http_healthy,
        now_secs_fn=lambda: 1765000106,
    )
    res_healthy = bridge_healthy.relay_once()
    assert res_healthy.ok is True
    assert res_healthy.decision_code == "HEALTHY"
    assert res_healthy.relayed is True
    assert res_healthy.tx_hash == "0x" + "aa" * 32
    assert len(sink_healthy.calls) == 1

    expected_selector = keccak256(RECORD_HEARTBEAT_SIGNATURE.encode("utf-8"))[:4]
    expected_calldata = (
        "0x"
        + (
            expected_selector
            + (42001).to_bytes(32, "big")
            + (1765000100).to_bytes(32, "big")
            + bytes.fromhex(VALID_HASH_1)
        ).hex()
    )
    assert abi.record_heartbeat_selector == "0x" + expected_selector.hex()
    assert res_healthy.calldata == expected_calldata
    assert sink_healthy.calls[0] == {
        "safety_plane_address": SAFETY_PLANE_ADDR,
        "juno_height": 42001,
        "juno_timestamp": 1765000100,
        "proof_hash": f"0x{VALID_HASH_1}",
        "calldata": expected_calldata,
    }


def test_heartbeat_bridge_enforces_strict_monotonicity_and_valid_bytes32_hash() -> None:
    """Valida monotonicidade estrita (`SafetyPlane.sol:913,916`) e rejeição de `last_hash` inválido."""
    abi = SafetyPlaneHeartbeatAbi.from_file(SAFETY_PLANE_ABI_PATH)
    sink = _RecordingHeartbeatSink()
    state: dict[str, Any] = {
        "height": 100,
        "timestamp": 1765000500,
        "last_hash": VALID_HASH_1,
    }

    def http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        _, _, query = _decode_lcd_smart_query(url)
        if "jail_recovery_capability" in query:
            return _make_capability_response(sudo_unjail_supported=True)
        if "evaluate_liveness_envelope" in query:
            return _make_envelope_response(
                last_block_height=state["height"],
                last_block_time=state["timestamp"],
                last_hash=state["last_hash"],
                now_secs=query["evaluate_liveness_envelope"]["now_secs"],
            )
        raise AssertionError(f"Consulta inesperada: {query}")

    bridge = XClockHeartbeatBridge(
        XClockHeartbeatBridgeConfig(
            xclock_contract=XCLOCK_CONTRACT,
            safety_plane_address=SAFETY_PLANE_ADDR,
            safety_plane_abi_path=SAFETY_PLANE_ABI_PATH,
        ),
        sink=sink,
        abi=abi,
        http_get=http_get,
        now_secs_fn=lambda: 1765000505,
    )

    # Primeiro batimento válido é aceito.
    first = bridge.relay_once()
    assert first.ok is True
    assert len(sink.calls) == 1

    # Mesma altura (100 <= 100) deve ser rejeitada fail-closed.
    same_height = bridge.relay_once()
    assert same_height.decision_code == REJECTED_INDETERMINATE
    assert same_height.relayed is False
    assert len(sink.calls) == 1

    # Altura maior mas timestamp regressivo (1765000499 < 1765000500) deve ser rejeitado.
    state["height"] = 101
    state["timestamp"] = 1765000499
    regressed_ts = bridge.relay_once()
    assert regressed_ts.decision_code == REJECTED_INDETERMINATE
    assert regressed_ts.relayed is False
    assert len(sink.calls) == 1

    # `last_hash` inválido (zeros ou não-hex) deve ser rejeitado fail-closed sem chamar EVM.
    for bad_hash in ("", "00" * 32, "0x" + "00" * 32, "not-a-valid-hex", "ab" * 16):
        state["height"] = 102
        state["timestamp"] = 1765000500
        state["last_hash"] = bad_hash
        bad_res = bridge.relay_once()
        assert bad_res.decision_code == REJECTED_INDETERMINATE
        assert bad_res.relayed is False
        assert len(sink.calls) == 1

    # Altura estritamente maior e timestamp igual (>=) com hash válido é aceito.
    state["height"] = 102
    state["timestamp"] = 1765000500
    state["last_hash"] = VALID_HASH_2
    second = bridge.relay_once()
    assert second.ok is True
    assert len(sink.calls) == 2
    assert decode_non_zero_bytes32(VALID_HASH_2) == f"0x{VALID_HASH_2}"


def test_heartbeat_bridge_lcd_failover_and_cli_subcommand(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida failover `fallback_nodes` e o subcomando `arkhe-anchor-relayer heartbeat --once --json`."""
    primary = "https://lcd-primary.uni7.example"
    secondary = "https://lcd-fallback.uni7.example"
    seen_endpoints: list[str] = []

    def failover_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        base_url, _, query = _decode_lcd_smart_query(url)
        seen_endpoints.append(base_url)
        if base_url == primary:
            raise TimeoutError("LCD primário expirou")
        if "jail_recovery_capability" in query:
            return _make_capability_response(sudo_unjail_supported=True)
        if "evaluate_liveness_envelope" in query:
            return _make_envelope_response(
                last_block_height=50001,
                last_block_time=1765001000,
                last_hash=VALID_HASH_1,
                now_secs=query["evaluate_liveness_envelope"]["now_secs"],
            )
        raise AssertionError(f"Consulta inesperada: {query}")

    sink_ok = _RecordingHeartbeatSink(tx_hash="0x" + "99" * 32)
    rc_ok = run_cli(
        [
            "heartbeat",
            "--once",
            "--json",
            "--xclock-contract",
            XCLOCK_CONTRACT,
            "--safety-plane",
            SAFETY_PLANE_ADDR,
            "--lcd-url",
            primary,
            "--fallback-node",
            secondary,
            "--safety-plane-abi",
            str(SAFETY_PLANE_ABI_PATH),
        ],
        http_get=failover_http_get,
        heartbeat_sink=sink_ok,
    )
    out_ok = json.loads(capsys.readouterr().out)
    assert rc_ok == EXIT_CODE_OK == 0
    assert out_ok["ok"] is True
    assert out_ok["command"] == "heartbeat"
    assert out_ok["result"]["decision_code"] == "HEALTHY"
    assert out_ok["result"]["relayed"] is True
    assert out_ok["result"]["endpoint_used"] == secondary
    assert out_ok["result"]["tx_hash"] == "0x" + "99" * 32
    assert len(sink_ok.calls) == 1
    assert primary in seen_endpoints and secondary in seen_endpoints

    # Quando todos os endpoints LCD falham por timeout -> código de saída != 0, JSON fail-closed, 0 chamadas EVM.
    def all_timeout_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = (url, timeout_secs)
        raise TimeoutError("timeout LCD")

    sink_fail = _RecordingHeartbeatSink()
    rc_fail = run_cli(
        [
            "heartbeat",
            "--once",
            "--json",
            "--xclock-contract",
            XCLOCK_CONTRACT,
            "--safety-plane",
            SAFETY_PLANE_ADDR,
            "--lcd-url",
            primary,
            "--fallback-node",
            secondary,
            "--safety-plane-abi",
            str(SAFETY_PLANE_ABI_PATH),
        ],
        http_get=all_timeout_http_get,
        heartbeat_sink=sink_fail,
    )
    out_fail = json.loads(capsys.readouterr().out)
    assert rc_fail == EXIT_CODE_ANCHOR != 0
    assert out_fail["ok"] is False
    assert out_fail["command"] == "heartbeat"
    assert out_fail["error"]["code"] == REJECTED_INDETERMINATE
    assert len(sink_fail.calls) == 0

    # Argumentos obrigatórios ausentes -> EXIT_CODE_USAGE (2).
    rc_usage = run_cli(["heartbeat", "--once", "--json"], heartbeat_sink=sink_fail)
    out_usage = json.loads(capsys.readouterr().out)
    assert rc_usage == EXIT_CODE_USAGE == 2
    assert out_usage["ok"] is False
    assert out_usage["error"]["code"] == "CLI_USAGE_ERROR"
