"""Testes unitários (pytest) para o relayer fail-closed Arkhe–Juno (`x/feepay`, v1.3)."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import httpx
import pytest
from arkhe_juno_relayer.watcher import EvmActionGateWatcher, _evm_json_rpc

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from agievm.anchor_relayer import (  # noqa: E402
    DEFAULT_CHAIN_ID,
    FEEPAY_ZERO_FEE,
    RECEIPT_ANCHORED_TOPIC0,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_SPONSOR_EXHAUSTED,
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_UNKNOWN_EMITTER,
    SECP256K1_N,
    SECP256K1_N_DIV_2,
    AnchorReceiptPayload,
    JunoAnchorRelayer,
    JunoRelayerConfig,
    anchor_receipt,
    build_anchor_receipt_msg,
    build_junod_execute_cmd,
    classify_fail_closed_rejection,
    compute_anchor_receipt_digest,
    is_low_s,
    is_sponsor_exhausted,
    main,
    normalize_low_s,
    validate_trust_declaration,
)

SAMPLE_EMITTER_ADDRESS = "02" + "11" * 32
SAMPLE_SIGNATURE = base64.b64encode(b"\x22" * 64).decode("ascii")


def _make_sig_bytes(r: int, s: int) -> bytes:
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _make_config(*, max_retries: int = 3, normalize_signature: bool = True) -> JunoRelayerConfig:
    return JunoRelayerConfig(
        contract_address="juno1receiptanchorcontract0000000000000000000000000",
        from_key="arkhe-relayer",
        chain_id="uni-7",
        node="https://rpc.uni.junonetwork.io:443",
        max_retries=max_retries,
        retry_backoff_seconds=0.1,
        timeout_seconds=10.0,
        normalize_signature=normalize_signature,
    )


def _completed(
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(
        args=["junod"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


def test_build_anchor_receipt_msg_and_command_use_v12_schema_and_zero_ujuno_feepay() -> None:
    cfg = _make_config()
    msg = build_anchor_receipt_msg(
        source_chain="arkhe-mainnet",
        receipt_hash="0xabc123def456",
        timestamp=1735689600,
        emitter_address=SAMPLE_EMITTER_ADDRESS,
        signature=SAMPLE_SIGNATURE,
    )
    assert msg == {
        "anchor_receipt": {
            "source_chain": "arkhe-mainnet",
            "receipt_hash": "0xabc123def456",
            "timestamp": 1735689600,
            "emitter_address": SAMPLE_EMITTER_ADDRESS,
            "signature": SAMPLE_SIGNATURE,
        }
    }

    cmd = build_junod_execute_cmd(cfg, msg)
    assert cmd[:5] == [
        "junod",
        "tx",
        "wasm",
        "execute",
        cfg.contract_address,
    ]
    assert json.loads(cmd[5]) == msg
    fees_idx = cmd.index("--fees")
    assert cmd[fees_idx + 1] == FEEPAY_ZERO_FEE == "0ujuno"

    expected_digest = hashlib.sha256(b"arkhe-mainnet:0xabc123def456:1735689600").digest()
    assert (
        compute_anchor_receipt_digest(
            source_chain="arkhe-mainnet",
            receipt_hash="0xabc123def456",
            timestamp=1735689600,
        )
        == expected_digest
    )


def test_anchor_receipt_success_returns_true_with_v12_payload_and_zero_ujuno_fee() -> None:
    cfg = _make_config()
    runner = MagicMock(
        return_value=_completed(
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "ABCDEF1234567890", "raw_log": ""}),
        )
    )
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    ok = relayer.anchor_receipt(
        source_chain="arkhe-l1",
        receipt_hash="sha256:deadbeef",
        timestamp=1760000000,
        emitter_address=SAMPLE_EMITTER_ADDRESS,
        signature=SAMPLE_SIGNATURE,
    )

    assert ok is True
    assert runner.call_count == 1
    sleep_mock.assert_not_called()

    invoked_cmd, invoked_timeout = runner.call_args.args
    assert invoked_timeout == cfg.timeout_seconds
    fees_idx = invoked_cmd.index("--fees")
    assert invoked_cmd[fees_idx + 1] == "0ujuno"
    assert json.loads(invoked_cmd[5]) == {
        "anchor_receipt": {
            "source_chain": "arkhe-l1",
            "receipt_hash": "sha256:deadbeef",
            "timestamp": 1760000000,
            "emitter_address": SAMPLE_EMITTER_ADDRESS,
            "signature": SAMPLE_SIGNATURE,
        }
    }


def test_transient_rpc_error_retries_and_succeeds() -> None:
    cfg = _make_config(max_retries=3)
    runner = MagicMock(
        side_effect=[
            _completed(returncode=1, stderr="Post https://rpc.uni.junonetwork.io:443: EOF"),
            subprocess.TimeoutExpired(cmd=["junod"], timeout=10.0),
            _completed(
                returncode=0,
                stdout=json.dumps({"code": 0, "txhash": "RETRY_SUCCESS_HASH"}),
            ),
        ]
    )
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    ok = relayer.anchor_receipt(
        source_chain="arkhe-l1",
        receipt_hash="sha256:retry01",
        timestamp=1760000001,
        emitter_address=SAMPLE_EMITTER_ADDRESS,
        signature=SAMPLE_SIGNATURE,
    )

    assert ok is True
    assert runner.call_count == 3
    assert sleep_mock.call_count == 2


def test_transient_errors_exhausting_retries_return_false_cleanly() -> None:
    cfg = _make_config(max_retries=2)
    runner = MagicMock(
        side_effect=[
            _completed(returncode=1, stderr="503 Service Unavailable"),
            ConnectionError("temporary RPC reset"),
            _completed(
                returncode=0,
                stdout=json.dumps({"code": 32, "raw_log": "account sequence mismatch"}),
            ),
        ]
    )
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    ok = relayer.anchor_receipt(
        source_chain="arkhe-l1",
        receipt_hash="sha256:exhausted01",
        timestamp=1760000002,
        emitter_address=SAMPLE_EMITTER_ADDRESS,
        signature=SAMPLE_SIGNATURE,
    )

    assert ok is False
    assert runner.call_count == 3  # 1 tentativa inicial + 2 retries
    assert sleep_mock.call_count == 2


@pytest.mark.parametrize(
    ("missing_case", "emitter_address", "signature"),
    [
        ("missing_emitter_address", None, SAMPLE_SIGNATURE),
        ("empty_emitter_address", "", SAMPLE_SIGNATURE),
        ("whitespace_emitter_address", "   ", SAMPLE_SIGNATURE),
        ("missing_signature", SAMPLE_EMITTER_ADDRESS, None),
        ("empty_signature", SAMPLE_EMITTER_ADDRESS, ""),
        ("whitespace_signature", SAMPLE_EMITTER_ADDRESS, "  \t "),
        ("both_missing", None, None),
    ],
)
def test_missing_or_empty_emitter_or_signature_fails_closed_before_broadcast(
    caplog: pytest.LogCaptureFixture,
    missing_case: str,
    emitter_address: str | None,
    signature: str | None,
) -> None:
    _ = missing_case
    cfg = _make_config(max_retries=3)
    runner = MagicMock()
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    with caplog.at_level(logging.ERROR):
        ok = relayer.anchor_receipt(
            source_chain="arkhe-l1",
            receipt_hash="sha256:missing-fields",
            timestamp=1760000010,
            emitter_address=emitter_address,
            signature=signature,
        )

    assert ok is False
    assert runner.call_count == 0
    sleep_mock.assert_not_called()
    assert any(record.levelno >= logging.ERROR for record in caplog.records)


@pytest.mark.parametrize(
    ("error_case", "expected_code", "side_effect"),
    [
        (
            "stderr_sponsor_exhausted_mixed_case",
            REJECTED_SPONSOR_EXHAUSTED,
            [_completed(returncode=1, stderr="RPC error: Sponsor Exhausted for contract")],
        ),
        (
            "json_raw_log_sponsor_exhausted",
            REJECTED_SPONSOR_EXHAUSTED,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message; x/feepay: SPONSOR EXHAUSTED",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_sponsor_exhausted",
            REJECTED_SPONSOR_EXHAUSTED,
            [RuntimeError("broadcast failed: sponsor exhausted")],
        ),
        (
            "stderr_out_of_gas_mixed_case",
            REJECTED_SPONSOR_EXHAUSTED,
            [_completed(returncode=1, stderr="Error: Out Of Gas in location: WriteFlat")],
        ),
        (
            "json_raw_log_out_of_gas",
            REJECTED_SPONSOR_EXHAUSTED,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 11,
                            "raw_log": "out of gas in location: ReadPerByte; gasWanted: 200000",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_out_of_gas",
            REJECTED_SPONSOR_EXHAUSTED,
            [RuntimeError("tx rejected: OUT OF GAS")],
        ),
        (
            "stderr_unknown_emitter",
            REJECTED_UNKNOWN_EMITTER,
            [
                _completed(
                    returncode=1,
                    stderr="Error: execute wasm contract failed: REJECTED_UNKNOWN_EMITTER",
                )
            ],
        ),
        (
            "json_raw_log_unknown_emitter",
            REJECTED_UNKNOWN_EMITTER,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message: REJECTED_UNKNOWN_EMITTER",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_unknown_emitter",
            REJECTED_UNKNOWN_EMITTER,
            [RuntimeError("contract rejected: REJECTED_UNKNOWN_EMITTER")],
        ),
        (
            "stderr_invalid_signature",
            REJECTED_INVALID_SIGNATURE,
            [
                _completed(
                    returncode=1,
                    stderr="Error: execute wasm contract failed: REJECTED_INVALID_SIGNATURE",
                )
            ],
        ),
        (
            "json_raw_log_invalid_signature",
            REJECTED_INVALID_SIGNATURE,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message: REJECTED_INVALID_SIGNATURE",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_invalid_signature",
            REJECTED_INVALID_SIGNATURE,
            [RuntimeError("contract rejected: REJECTED_INVALID_SIGNATURE")],
        ),
        (
            "stderr_unauthorized_relayer",
            REJECTED_UNAUTHORIZED_RELAYER,
            [
                _completed(
                    returncode=1,
                    stderr="Error: execute wasm contract failed: REJECTED_UNAUTHORIZED_RELAYER",
                )
            ],
        ),
        (
            "json_raw_log_unauthorized_relayer",
            REJECTED_UNAUTHORIZED_RELAYER,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message: REJECTED_UNAUTHORIZED_RELAYER",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_unauthorized_relayer",
            REJECTED_UNAUTHORIZED_RELAYER,
            [RuntimeError("contract rejected: REJECTED_UNAUTHORIZED_RELAYER")],
        ),
        (
            "stderr_high_s_signature",
            REJECTED_HIGH_S_SIGNATURE,
            [
                _completed(
                    returncode=1,
                    stderr="Error: execute wasm contract failed: REJECTED_HIGH_S_SIGNATURE",
                )
            ],
        ),
        (
            "json_raw_log_high_s_signature",
            REJECTED_HIGH_S_SIGNATURE,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message: REJECTED_HIGH_S_SIGNATURE",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_high_s_signature",
            REJECTED_HIGH_S_SIGNATURE,
            [RuntimeError("contract rejected: REJECTED_HIGH_S_SIGNATURE")],
        ),
        (
            "stderr_rate_limit_exceeded",
            REJECTED_RATE_LIMIT_EXCEEDED,
            [
                _completed(
                    returncode=1,
                    stderr="Error: execute wasm contract failed: REJECTED_RATE_LIMIT_EXCEEDED",
                )
            ],
        ),
        (
            "json_raw_log_rate_limit_exceeded",
            REJECTED_RATE_LIMIT_EXCEEDED,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message: REJECTED_RATE_LIMIT_EXCEEDED",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_rate_limit_exceeded",
            REJECTED_RATE_LIMIT_EXCEEDED,
            [RuntimeError("contract rejected: REJECTED_RATE_LIMIT_EXCEEDED")],
        ),
        (
            "stderr_duplicate_receipt",
            REJECTED_DUPLICATE_RECEIPT,
            [
                _completed(
                    returncode=1,
                    stderr="Error: execute wasm contract failed: REJECTED_DUPLICATE_RECEIPT",
                )
            ],
        ),
        (
            "json_raw_log_duplicate_receipt",
            REJECTED_DUPLICATE_RECEIPT,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message: REJECTED_DUPLICATE_RECEIPT",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_duplicate_receipt",
            REJECTED_DUPLICATE_RECEIPT,
            [RuntimeError("contract rejected: REJECTED_DUPLICATE_RECEIPT")],
        ),
        (
            "stderr_axelar_not_configured",
            REJECTED_AXELAR_NOT_CONFIGURED,
            [
                _completed(
                    returncode=1,
                    stderr="Error: execute wasm contract failed: REJECTED_AXELAR_NOT_CONFIGURED",
                )
            ],
        ),
        (
            "json_raw_log_axelar_not_configured",
            REJECTED_AXELAR_NOT_CONFIGURED,
            [
                _completed(
                    returncode=0,
                    stdout=json.dumps(
                        {
                            "code": 5,
                            "raw_log": "failed to execute message: REJECTED_AXELAR_NOT_CONFIGURED",
                        }
                    ),
                )
            ],
        ),
        (
            "exception_axelar_not_configured",
            REJECTED_AXELAR_NOT_CONFIGURED,
            [RuntimeError("contract rejected: REJECTED_AXELAR_NOT_CONFIGURED")],
        ),
    ],
)
def test_fail_closed_rejections_return_false_immediately_without_retrying(
    caplog: pytest.LogCaptureFixture,
    error_case: str,
    expected_code: str,
    side_effect: list[object],
) -> None:
    _ = error_case
    cfg = _make_config(max_retries=3)
    runner = MagicMock(side_effect=side_effect)
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    with caplog.at_level(logging.ERROR):
        ok = relayer.anchor_receipt(
            source_chain="arkhe-l1",
            receipt_hash="sha256:failclosed",
            timestamp=1760000011,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=SAMPLE_SIGNATURE,
        )

    assert ok is False
    assert runner.call_count == 1
    sleep_mock.assert_not_called()
    assert any(
        record.levelno >= logging.ERROR and expected_code in record.getMessage()
        for record in caplog.records
    )


def test_default_subprocess_runner_and_cli_main_integration() -> None:
    mock_proc = _completed(
        returncode=0,
        stdout=json.dumps({"code": 0, "txhash": "CLI_TX_HASH"}),
    )
    with patch("agievm.anchor_relayer.subprocess.run", return_value=mock_proc) as run_mock:
        exit_code = main(
            [
                "--contract",
                "juno1contract",
                "--from-key",
                "relayer",
                "--source-chain",
                "arkhe",
                "--receipt-hash",
                "0x1234",
                "--timestamp",
                "1760000100",
                "--emitter-address",
                SAMPLE_EMITTER_ADDRESS,
                "--signature",
                SAMPLE_SIGNATURE,
                "--retry-backoff-seconds",
                "0",
            ]
        )

    assert exit_code == 0
    assert run_mock.call_count == 1
    cmd = run_mock.call_args.args[0]
    assert "--fees" in cmd
    assert cmd[cmd.index("--fees") + 1] == "0ujuno"
    assert json.loads(cmd[5]) == {
        "anchor_receipt": {
            "source_chain": "arkhe",
            "receipt_hash": "0x1234",
            "timestamp": 1760000100,
            "emitter_address": SAMPLE_EMITTER_ADDRESS,
            "signature": SAMPLE_SIGNATURE,
        }
    }


def test_cli_main_fails_closed_when_signature_is_empty() -> None:
    with patch("agievm.anchor_relayer.subprocess.run") as run_mock:
        exit_code = main(
            [
                "--contract",
                "juno1contract",
                "--from-key",
                "relayer",
                "--source-chain",
                "arkhe",
                "--receipt-hash",
                "0x1234",
                "--timestamp",
                "1760000100",
                "--emitter-address",
                SAMPLE_EMITTER_ADDRESS,
                "--signature",
                "",
                "--retry-backoff-seconds",
                "0",
            ]
        )

    assert exit_code == 4
    run_mock.assert_not_called()


def test_high_level_anchor_receipt_helper_and_validation() -> None:
    runner = MagicMock(return_value=_completed(returncode=0, stdout='{"code": 0}'))
    assert (
        anchor_receipt(
            contract_address="juno1contract",
            from_key="relayer",
            source_chain="arkhe",
            receipt_hash="0xfeedface",
            timestamp=1760000200,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=SAMPLE_SIGNATURE,
            runner=runner,
            sleep_fn=lambda _: None,
        )
        is True
    )
    assert runner.call_count == 1

    assert is_sponsor_exhausted("Sponsor Exhausted") is True
    assert is_sponsor_exhausted("OUT OF GAS") is True
    assert is_sponsor_exhausted("connection timed out") is False
    assert classify_fail_closed_rejection("REJECTED_UNKNOWN_EMITTER") == REJECTED_UNKNOWN_EMITTER
    assert (
        classify_fail_closed_rejection("REJECTED_INVALID_SIGNATURE") == REJECTED_INVALID_SIGNATURE
    )
    assert (
        classify_fail_closed_rejection("REJECTED_UNAUTHORIZED_RELAYER")
        == REJECTED_UNAUTHORIZED_RELAYER
    )
    assert classify_fail_closed_rejection("REJECTED_HIGH_S_SIGNATURE") == REJECTED_HIGH_S_SIGNATURE
    assert (
        classify_fail_closed_rejection("REJECTED_RATE_LIMIT_EXCEEDED")
        == REJECTED_RATE_LIMIT_EXCEEDED
    )
    assert (
        classify_fail_closed_rejection("x/feepay: sponsor exhausted") == REJECTED_SPONSOR_EXHAUSTED
    )
    assert classify_fail_closed_rejection("connection timed out") is None

    with pytest.raises(ValueError):
        AnchorReceiptPayload(
            source_chain="",
            receipt_hash="0x1",
            timestamp=1,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=SAMPLE_SIGNATURE,
        )
    with pytest.raises(ValueError):
        AnchorReceiptPayload(
            source_chain="arkhe",
            receipt_hash="   ",
            timestamp=1,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=SAMPLE_SIGNATURE,
        )
    with pytest.raises(ValueError):
        AnchorReceiptPayload(
            source_chain="arkhe",
            receipt_hash="0x1",
            timestamp=-1,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=SAMPLE_SIGNATURE,
        )
    with pytest.raises(ValueError):
        AnchorReceiptPayload(
            source_chain="arkhe",
            receipt_hash="0x1",
            timestamp=True,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=SAMPLE_SIGNATURE,
        )
    with pytest.raises(ValueError):
        AnchorReceiptPayload(
            source_chain="arkhe",
            receipt_hash="0x1",
            timestamp=1,
            emitter_address="",
            signature=SAMPLE_SIGNATURE,
        )
    with pytest.raises(ValueError):
        AnchorReceiptPayload(
            source_chain="arkhe",
            receipt_hash="0x1",
            timestamp=1,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature="  ",
        )
    with pytest.raises(ValueError):
        JunoRelayerConfig(contract_address="juno1c", from_key="k", max_retries=-1)


def test_is_low_s_and_normalize_low_s_helpers() -> None:
    assert SECP256K1_N == 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    assert SECP256K1_N_DIV_2 == 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
    assert SECP256K1_N_DIV_2 == SECP256K1_N // 2

    r_val = 0x123456789ABCDEF0
    low_boundary = _make_sig_bytes(r_val, SECP256K1_N_DIV_2)
    low_one = _make_sig_bytes(r_val, 1)
    high_boundary = _make_sig_bytes(r_val, SECP256K1_N_DIV_2 + 1)
    high_max = _make_sig_bytes(r_val, SECP256K1_N - 1)
    zero_s = _make_sig_bytes(r_val, 0)
    overflow_s = _make_sig_bytes(r_val, SECP256K1_N)

    assert is_low_s(low_boundary) is True
    assert is_low_s(low_one) is True
    assert is_low_s(high_boundary) is False
    assert is_low_s(high_max) is False
    assert is_low_s(zero_s) is False
    assert is_low_s(overflow_s) is False
    assert is_low_s(_make_sig_bytes(0, 1)) is False
    assert is_low_s(_make_sig_bytes(SECP256K1_N, 1)) is False
    assert is_low_s(b"\x11" * 63) is False
    assert is_low_s(b"\x11" * 65) is False

    assert normalize_low_s(low_boundary) == low_boundary
    assert normalize_low_s(low_boundary, normalize=False) == low_boundary

    normalized_boundary = normalize_low_s(high_boundary)
    assert normalized_boundary[:32] == high_boundary[:32]
    assert int.from_bytes(normalized_boundary[32:], "big") == SECP256K1_N_DIV_2
    assert is_low_s(normalized_boundary) is True

    normalized_max = normalize_low_s(high_max)
    assert normalized_max == low_one
    assert is_low_s(normalized_max) is True

    with pytest.raises(ValueError, match=REJECTED_HIGH_S_SIGNATURE):
        normalize_low_s(high_boundary, normalize=False)

    zero_r = _make_sig_bytes(0, 1)
    overflow_r = _make_sig_bytes(SECP256K1_N, 1)
    for bad_sig in (
        b"",
        b"\x11" * 32,
        b"\x11" * 63,
        b"\x11" * 65,
        zero_s,
        overflow_s,
        zero_r,
        overflow_r,
    ):
        with pytest.raises(ValueError):
            normalize_low_s(bad_sig)


def test_high_s_signature_is_normalized_to_low_s_before_broadcast(
    caplog: pytest.LogCaptureFixture,
) -> None:
    r_val = int.from_bytes(b"\xab" * 32, "big")
    high_s = SECP256K1_N_DIV_2 + 42
    expected_low_s = SECP256K1_N - high_s
    high_sig_b64 = base64.b64encode(_make_sig_bytes(r_val, high_s)).decode("ascii")
    expected_low_sig_b64 = base64.b64encode(_make_sig_bytes(r_val, expected_low_s)).decode("ascii")

    cfg = _make_config()
    runner = MagicMock(
        return_value=_completed(
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "LOW_S_NORMALIZED_TX"}),
        )
    )
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    with caplog.at_level(logging.INFO):
        ok = relayer.anchor_receipt(
            source_chain="arkhe-l1",
            receipt_hash="sha256:high-s-normalize",
            timestamp=1760000300,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=high_sig_b64,
        )

    assert ok is True
    assert runner.call_count == 1
    sleep_mock.assert_not_called()

    invoked_cmd = runner.call_args.args[0]
    sent_msg = json.loads(invoked_cmd[5])
    sent_sig_b64 = sent_msg["anchor_receipt"]["signature"]
    assert sent_sig_b64 == expected_low_sig_b64
    assert is_low_s(base64.b64decode(sent_sig_b64, validate=True)) is True


def test_high_s_signature_fails_closed_before_rpc_when_normalization_disabled(
    caplog: pytest.LogCaptureFixture,
) -> None:
    r_val = int.from_bytes(b"\xcd" * 32, "big")
    high_sig_b64 = base64.b64encode(_make_sig_bytes(r_val, SECP256K1_N_DIV_2 + 1)).decode("ascii")

    cfg = _make_config(normalize_signature=False)
    runner = MagicMock()
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    with caplog.at_level(logging.ERROR):
        ok = relayer.anchor_receipt(
            source_chain="arkhe-l1",
            receipt_hash="sha256:high-s-strict",
            timestamp=1760000301,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=high_sig_b64,
        )

    assert ok is False
    assert runner.call_count == 0
    sleep_mock.assert_not_called()
    assert any(
        record.levelno >= logging.ERROR and REJECTED_HIGH_S_SIGNATURE in record.getMessage()
        for record in caplog.records
    )


@pytest.mark.parametrize(
    ("bad_case", "bad_signature"),
    [
        ("invalid_base64", "not-valid-base64!!!"),
        ("short_32_bytes", base64.b64encode(b"\x22" * 32).decode("ascii")),
        ("short_63_bytes", base64.b64encode(b"\x22" * 63).decode("ascii")),
        ("long_65_bytes", base64.b64encode(b"\x22" * 65).decode("ascii")),
        ("zero_s", base64.b64encode(_make_sig_bytes(1, 0)).decode("ascii")),
        (
            "s_ge_n",
            base64.b64encode(_make_sig_bytes(1, SECP256K1_N)).decode("ascii"),
        ),
        ("zero_r", base64.b64encode(_make_sig_bytes(0, 1)).decode("ascii")),
        (
            "r_ge_n",
            base64.b64encode(_make_sig_bytes(SECP256K1_N, 1)).decode("ascii"),
        ),
    ],
)
def test_malformed_signature_fails_closed_before_rpc(
    caplog: pytest.LogCaptureFixture,
    bad_case: str,
    bad_signature: str,
) -> None:
    _ = bad_case
    cfg = _make_config(max_retries=3)
    runner = MagicMock()
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=runner, sleep_fn=sleep_mock)

    with caplog.at_level(logging.ERROR):
        ok = relayer.anchor_receipt(
            source_chain="arkhe-l1",
            receipt_hash="sha256:malformed-sig",
            timestamp=1760000302,
            emitter_address=SAMPLE_EMITTER_ADDRESS,
            signature=bad_signature,
        )

    assert ok is False
    assert runner.call_count == 0
    sleep_mock.assert_not_called()
    assert any(record.levelno >= logging.ERROR for record in caplog.records)


def test_cli_main_strict_low_s_rejects_high_s_before_subprocess() -> None:
    r_val = int.from_bytes(b"\xef" * 32, "big")
    high_sig_b64 = base64.b64encode(_make_sig_bytes(r_val, SECP256K1_N_DIV_2 + 5)).decode("ascii")

    with patch("agievm.anchor_relayer.subprocess.run") as run_mock:
        exit_code = main(
            [
                "--contract",
                "juno1contract",
                "--from-key",
                "relayer",
                "--source-chain",
                "arkhe",
                "--receipt-hash",
                "0x1234",
                "--timestamp",
                "1760000303",
                "--emitter-address",
                SAMPLE_EMITTER_ADDRESS,
                "--signature",
                high_sig_b64,
                "--strict-low-s",
                "--retry-backoff-seconds",
                "0",
            ]
        )

    assert exit_code == 5
    run_mock.assert_not_called()


def test_canonical_defaults_topic0_and_script_shims_delegate_consistently() -> None:
    import anchor_relayer as root_script_shim  # noqa: E402

    expected_topic0 = "0x9abe0d28dfaef3bc523ecadacf2e1259334157d7b30a9d68e486d56e6e2c5b82"
    assert DEFAULT_CHAIN_ID == "uni-7"
    assert JunoRelayerConfig(contract_address="juno1c", from_key="k").chain_id == "uni-7"
    assert RECEIPT_ANCHORED_TOPIC0 == expected_topic0
    assert root_script_shim.RECEIPT_ANCHORED_TOPIC0 == expected_topic0
    assert root_script_shim.DEFAULT_CHAIN_ID == "uni-7"
    assert (
        classify_fail_closed_rejection("REJECTED_DUPLICATE_RECEIPT") == REJECTED_DUPLICATE_RECEIPT
    )
    assert (
        classify_fail_closed_rejection("REJECTED_AXELAR_NOT_CONFIGURED")
        == REJECTED_AXELAR_NOT_CONFIGURED
    )

    canonical_manifest = {
        "schema_version": "1.0.0",
        "contract": "contracts/cosmwasm/receipt-anchor",
        "target_network": {
            "testnet_chain_id": "uni-7",
            "mainnet_chain_id": "juno-1",
            "feepay_wallet_limit": 100,
        },
        "axelar_gmp_profile": {
            "status": "inactive_until_governance_activation",
            "validator_set_size": 50,
            "voting_mechanism": "quadratic_voting",
            "threshold": {"numerator": 2, "denominator": 3},
        },
    }
    assert validate_trust_declaration(canonical_manifest).valid is True
    assert root_script_shim.validate_trust_declaration(canonical_manifest).valid is True


def test_watcher_deduplicates_blocks_and_batches_rpc() -> None:
    """Garante deduplicação de blocos e loteamento JSON-RPC 2.0 (com fallback) em `EvmActionGateWatcher`."""

    def _make_log(seq: int, block_hex: str) -> dict[str, Any]:
        chat_seed = b"\x01" * 32
        seq_bytes = seq.to_bytes(32, "big")
        mmr_root = b"\x02" * 32
        return {
            "address": "0x1111111111111111111111111111111111111111",
            "topics": [
                RECEIPT_ANCHORED_TOPIC0,
                f"0x{seq:064x}",
                "0x" + ("00" * 32),
                "0x" + ("aa" * 32),
            ],
            "data": "0x" + (chat_seed + seq_bytes + mmr_root).hex(),
            "blockNumber": block_hex,
            "transactionHash": f"0x{seq + 100:064x}",
        }

    # 5 logs compartilhando apenas 2 blocos únicos (0x10 e 0x11).
    sample_logs = [
        _make_log(1, "0x10"),
        _make_log(2, "0x10"),
        _make_log(3, "0x11"),
        _make_log(4, "0x10"),
        _make_log(5, "0x11"),
    ]
    block_timestamps = {
        "0x10": "0x67000010",
        "0x11": "0x67000020",
    }

    lock = threading.Lock()
    reject_batches = [False]
    http_post_count = [0]
    batch_post_sizes: list[int] = []
    block_rpc_calls: list[str] = []
    accepted_connections = [0]

    class _KeepAliveEvmServer(ThreadingHTTPServer):
        def get_request(self) -> tuple[Any, Any]:
            conn, addr = super().get_request()
            with lock:
                accepted_connections[0] += 1
            return conn, addr

    class _RpcHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _handle_single(self, req: dict[str, Any]) -> dict[str, Any]:
            method = req["method"]
            if method == "eth_getLogs":
                return {"jsonrpc": "2.0", "id": req["id"], "result": sample_logs}
            if method == "eth_getBlockByNumber":
                block_hex = str(req["params"][0]).lower()
                with lock:
                    block_rpc_calls.append(block_hex)
                return {
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {"number": block_hex, "timestamp": block_timestamps[block_hex]},
                }
            raise AssertionError(f"método JSON-RPC inesperado: {method}")

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            parsed = json.loads(self.rfile.read(length).decode("utf-8"))
            with lock:
                http_post_count[0] += 1
            if isinstance(parsed, list):
                if reject_batches[0]:
                    err = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32600, "message": "batch disabled"},
                        }
                    ).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return
                with lock:
                    batch_post_sizes.append(len(parsed))
                response_obj: Any = [self._handle_single(item) for item in parsed]
            else:
                response_obj = self._handle_single(parsed)
            body = json.dumps(response_obj).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server = _KeepAliveEvmServer(("127.0.0.1", 0), _RpcHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with EvmActionGateWatcher(
            rpc_url=f"http://127.0.0.1:{port}",
            anchor_address="0x1111111111111111111111111111111111111111",
            source_chain="arbitrum",
            timeout_secs=5.0,
        ) as watcher:
            events = watcher.poll_events(from_block=16, to_block=17)
            assert len(events) == 5
            assert [ev.timestamp for ev in events] == [
                0x67000010,
                0x67000010,
                0x67000020,
                0x67000010,
                0x67000020,
            ]
            # 5 logs em 2 blocos únicos -> exatamente 2 chamadas eth_getBlockByNumber em 1 POST em lote.
            assert block_rpc_calls == ["0x10", "0x11"]
            assert batch_post_sizes == [2]
            assert http_post_count[0] == 2
            assert accepted_connections[0] == 1

            # Fallback quando o nó rejeita lotes JSON-RPC: ainda deduplica em exatamente 2 chamadas.
            reject_batches[0] = True
            block_rpc_calls.clear()
            events_fallback = watcher.poll_events(from_block=16, to_block=17)
            assert len(events_fallback) == 5
            assert len(block_rpc_calls) == 2
            assert set(block_rpc_calls) == {"0x10", "0x11"}
            assert [ev.timestamp for ev in events_fallback] == [
                0x67000010,
                0x67000010,
                0x67000020,
                0x67000010,
                0x67000020,
            ]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_watcher_deduplicates_blocks_with_bounded_workers() -> None:
    """Garante deduplicação de `eth_getBlockByNumber`, paralelismo limitado por `max_workers` e preservação de ordem."""
    anchor_address = "0x" + ("11" * 20)
    block_sequence = ["0x10", "0x10", "0x11", "0x11", "0x12", "0x10"]
    block_timestamps = {
        "0x10": 1_700_000_010,
        "0x11": 1_700_000_020,
        "0x12": 1_700_000_030,
    }

    def _make_log(seq: int, block_hex: str) -> dict[str, Any]:
        chat_seed = (seq).to_bytes(32, "big")
        evm_seq = (seq).to_bytes(32, "big")
        mmr_root = (seq + 100).to_bytes(32, "big")
        return {
            "address": anchor_address,
            "topics": [
                RECEIPT_ANCHORED_TOPIC0,
                "0x" + f"{seq:064x}",
                "0x" + f"{seq + 1:064x}",
                "0x" + f"{seq + 2:064x}",
            ],
            "data": "0x" + (chat_seed + evm_seq + mmr_root).hex(),
            "blockNumber": block_hex,
            "transactionHash": "0x" + f"{seq + 1000:064x}",
        }

    raw_logs = [_make_log(idx + 1, blk) for idx, blk in enumerate(block_sequence)]

    lock = threading.Lock()
    barrier = threading.Barrier(2, timeout=2.0)
    entered_barrier = 0
    in_flight = 0
    max_in_flight = 0
    block_calls: list[str] = []

    def _fake_rpc(rpc_url: str, method: str, params: list[Any], timeout_secs: float) -> Any:
        nonlocal entered_barrier, in_flight, max_in_flight
        _ = (rpc_url, timeout_secs)
        if method == "eth_getLogs":
            return raw_logs
        if method == "eth_getBlockByNumber":
            block_hex = str(params[0])
            with lock:
                block_calls.append(block_hex)
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
                should_wait = entered_barrier < 2
                if should_wait:
                    entered_barrier += 1
            try:
                if should_wait:
                    barrier.wait()
                else:
                    time.sleep(0.01)
                return {"timestamp": hex(block_timestamps[block_hex])}
            finally:
                with lock:
                    in_flight -= 1
        raise AssertionError(f"Método RPC inesperado: {method}")

    with EvmActionGateWatcher(
        "https://rpc.example.invalid",
        anchor_address,
        "arkhe-l1",
        rpc_caller=_fake_rpc,
        max_workers=2,
    ) as watcher:
        events = watcher.poll_events(from_block=0x10, to_block=0x12)

    assert len(block_calls) == 3
    assert set(block_calls) == {"0x10", "0x11", "0x12"}
    assert max_in_flight == 2
    assert len(events) == 6
    assert [event.sequence for event in events] == [1, 2, 3, 4, 5, 6]
    assert [event.timestamp for event in events] == [
        block_timestamps[blk] for blk in block_sequence
    ]

    # Valida mapeamento de httpx.HTTPError para RuntimeError em _evm_json_rpc / watcher.
    def _failing_http(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection reset", request=request)

    with httpx.Client(transport=httpx.MockTransport(_failing_http)) as mock_http:
        with pytest.raises(RuntimeError, match="erro HTTP JSON-RPC EVM"):
            _evm_json_rpc(
                "https://rpc.example.invalid",
                "eth_blockNumber",
                [],
                client=mock_http,
            )


def test_cli_heartbeat_shim_uses_isolated_eth_private_key_env(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Garante que o shim `scripts/agievm/anchor_relayer.py:main` passe `runner=None` em `heartbeat`.

    Valida ponta a ponta que `CastSafetyPlaneHeartbeatSink._run_cast` executa
    `subprocess.run(..., env=child_env)` com injeção isolada de `ETH_PRIVATE_KEY`
    quando `ARKHE_EVM_PRIVATE_KEY` está definida e remoção de `ETH_PRIVATE_KEY`
    quando `--evm-account` é utilizado.
    """
    import urllib.parse

    secret_pk = "0x" + "5a" * 32
    stale_eth_pk = "0x" + "99" * 32
    expected_tx_hash = "0x" + "7f" * 32
    xclock_contract = "juno1xclocksupervisor000000000000000000000000"
    safety_plane_addr = "0x1111111111111111111111111111111111111111"
    safety_plane_abi_path = (
        ROOT / "packages" / "agievm-client" / "src" / "agievm_client" / "abi" / "SafetyPlane.json"
    )
    valid_hash = "ab" * 32

    class _LcdHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            marker = "/smart/"
            encoded_query = self.path.split(marker, 1)[1]
            query = json.loads(
                base64.b64decode(urllib.parse.unquote(encoded_query)).decode("utf-8")
            )
            if "jail_recovery_capability" in query:
                payload: dict[str, Any] = {
                    "data": {
                        "sudo_unjail_supported": True,
                        "contract_name": "crates.io:xclock-heartbeat-supervisor",
                        "contract_version": "0.1.0",
                        "admin": "juno1admin",
                        "max_endblocker_gas": 100000,
                        "unjail_count": 0,
                        "last_unjail_height": 0,
                        "last_unjail_time": 0,
                    }
                }
            elif "evaluate_liveness_envelope" in query:
                now_secs = query["evaluate_liveness_envelope"]["now_secs"]
                payload = {
                    "data": {
                        "status": "healthy",
                        "decision_code": "HEALTHY",
                        "evaluated_at_secs": now_secs,
                        "envelope": {"max_heartbeat_ttl_secs": 30, "max_ood_drift_secs": 15},
                        "tick_count": 13,
                        "last_block_height": 61001,
                        "last_block_time": 1765002000,
                        "last_hash": valid_hash,
                        "unjail_count": 0,
                        "last_unjail_height": 0,
                        "last_unjail_time": 0,
                        "jailed_since": None,
                        "unjail_recovery_pending": False,
                        "last_ood_drift_secs": 0,
                        "partition_guard": {"hold_active": False},
                    }
                }
            else:
                raise AssertionError(f"Consulta LCD inesperada: {query}")

            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _LcdHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        lcd_url = f"http://127.0.0.1:{port}"
        monkeypatch.setenv("ARKHE_EVM_RPC_URL", "http://127.0.0.1:8545")
        monkeypatch.setenv("ARKHE_EVM_PRIVATE_KEY", secret_pk)
        monkeypatch.setenv("ETH_PRIVATE_KEY", stale_eth_pk)
        monkeypatch.delenv("ARKHE_EVM_ACCOUNT", raising=False)

        cast_proc = subprocess.CompletedProcess(
            args=["cast", "send"],
            returncode=0,
            stdout=json.dumps({"status": "0x1", "transactionHash": expected_tx_hash}),
            stderr="",
        )

        with (
            patch(
                "arkhe_juno_relayer.xclock_bridge.subprocess.run",
                return_value=cast_proc,
            ) as xclock_run_mock,
            patch("agievm.anchor_relayer._default_runner") as legacy_runner_mock,
        ):
            exit_code = main(
                [
                    "heartbeat",
                    "--once",
                    "--json",
                    "--xclock-contract",
                    xclock_contract,
                    "--safety-plane",
                    safety_plane_addr,
                    "--lcd-url",
                    lcd_url,
                    "--safety-plane-abi",
                    str(safety_plane_abi_path),
                ]
            )

        out = json.loads(capsys.readouterr().out)
        assert exit_code == 0
        assert out["ok"] is True
        assert out["command"] == "heartbeat"
        assert out["result"]["relayed"] is True
        assert out["result"]["tx_hash"] == expected_tx_hash
        legacy_runner_mock.assert_not_called()
        assert xclock_run_mock.call_count == 1

        invoked_cmd = xclock_run_mock.call_args.args[0]
        invoked_env = xclock_run_mock.call_args.kwargs["env"]
        assert invoked_env["ETH_PRIVATE_KEY"] == secret_pk
        assert "--private-key" not in invoked_cmd
        assert all(secret_pk not in token for token in invoked_cmd)

        # Modo `--evm-account` (também validando `--json` antes de `heartbeat`):
        # `ETH_PRIVATE_KEY` pré-existente no ambiente deve ser removida de `child_env`.
        monkeypatch.delenv("ARKHE_EVM_PRIVATE_KEY", raising=False)
        monkeypatch.setenv("ETH_PRIVATE_KEY", stale_eth_pk)

        with (
            patch(
                "arkhe_juno_relayer.xclock_bridge.subprocess.run",
                return_value=cast_proc,
            ) as xclock_run_acct_mock,
            patch("agievm.anchor_relayer._default_runner") as legacy_runner_acct_mock,
        ):
            exit_code_acct = main(
                [
                    "--json",
                    "heartbeat",
                    "--once",
                    "--xclock-contract",
                    xclock_contract,
                    "--safety-plane",
                    safety_plane_addr,
                    "--lcd-url",
                    lcd_url,
                    "--safety-plane-abi",
                    str(safety_plane_abi_path),
                    "--evm-account",
                    "arkhe-relayer-keystore",
                ]
            )

        out_acct = json.loads(capsys.readouterr().out)
        assert exit_code_acct == 0
        assert out_acct["ok"] is True
        assert out_acct["result"]["relayed"] is True
        legacy_runner_acct_mock.assert_not_called()
        assert xclock_run_acct_mock.call_count == 1

        acct_cmd = xclock_run_acct_mock.call_args.args[0]
        acct_env = xclock_run_acct_mock.call_args.kwargs["env"]
        assert "ETH_PRIVATE_KEY" not in acct_env
        assert "--account" in acct_cmd
        assert "arkhe-relayer-keystore" in acct_cmd
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_cli_heartbeat_shim_propagates_and_scrubs_eth_private_key(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida que `run_cli(['heartbeat', ...], runner=_default_runner)` propaga e limpa `ETH_PRIVATE_KEY`."""
    from agievm.anchor_relayer import _default_runner, run_cli

    expected_pk = "0x" + "5c" * 32
    residual_pk = "0x" + "8d" * 32
    expected_tx_hash = "0x" + "7e" * 32
    evm_rpc = "http://127.0.0.1:8545"
    xclock_contract = "juno1xclocksupervisor000000000000000000000000000000"
    safety_plane_addr = "0x" + "22" * 20
    safety_plane_abi = (
        ROOT / "packages" / "agievm-client" / "src" / "agievm_client" / "abi" / "SafetyPlane.json"
    )
    valid_hash = "ab" * 32

    class _XClockLcdHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            from urllib.parse import unquote

            encoded_query = unquote(self.path.rsplit("/smart/", 1)[-1].split("?", 1)[0])
            query = json.loads(base64.b64decode(encoded_query).decode("utf-8"))
            if "jail_recovery_capability" in query:
                payload: dict[str, Any] = {
                    "data": {
                        "sudo_unjail_supported": True,
                        "contract_name": "arkhe-xclock-heartbeat-supervisor",
                        "contract_version": "0.2.0",
                        "admin": "juno1admin",
                        "max_endblocker_gas": 500000,
                        "unjail_count": 0,
                        "last_unjail_height": 0,
                        "last_unjail_time": 0,
                    }
                }
            elif "evaluate_liveness_envelope" in query:
                now_secs = int(query["evaluate_liveness_envelope"]["now_secs"])
                payload = {
                    "data": {
                        "status": "healthy",
                        "decision_code": "HEALTHY",
                        "evaluated_at_secs": now_secs,
                        "tick_count": 42,
                        "last_block_height": 81001,
                        "last_block_time": max(1, now_secs - 5),
                        "last_hash": valid_hash,
                        "unjail_count": 0,
                        "last_unjail_height": 0,
                        "last_unjail_time": 0,
                        "jailed_since": None,
                        "unjail_recovery_pending": False,
                        "last_ood_drift_secs": 0,
                        "partition_guard": {"hold_active": False},
                        "envelope": {"max_heartbeat_ttl_secs": 60, "max_ood_drift_secs": 30},
                    }
                }
            else:
                self.send_response(404)
                self.end_headers()
                return

            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _XClockLcdHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    base_argv = [
        "heartbeat",
        "--once",
        "--json",
        "--xclock-contract",
        xclock_contract,
        "--safety-plane",
        safety_plane_addr,
        "--lcd-url",
        f"http://127.0.0.1:{port}",
        "--safety-plane-abi",
        str(safety_plane_abi),
    ]
    cast_ok_proc = subprocess.CompletedProcess(
        args=["cast", "send"],
        returncode=0,
        stdout=json.dumps({"status": "0x1", "transactionHash": expected_tx_hash}),
        stderr="",
    )

    try:
        # 1. Modo chave privada: `ARKHE_EVM_PRIVATE_KEY` -> `kwargs["env"]["ETH_PRIVATE_KEY"]`.
        monkeypatch.setenv("ARKHE_EVM_RPC_URL", evm_rpc)
        monkeypatch.setenv("ARKHE_EVM_PRIVATE_KEY", expected_pk)
        monkeypatch.delenv("ARKHE_EVM_ACCOUNT", raising=False)
        monkeypatch.delenv("ETH_PRIVATE_KEY", raising=False)

        with patch("agievm.anchor_relayer.subprocess.run", return_value=cast_ok_proc) as run_mock:
            rc_pk = run_cli(base_argv, runner=_default_runner)

        captured_pk = capsys.readouterr()
        out_pk = json.loads(captured_pk.out)
        assert rc_pk == 0
        assert out_pk["ok"] is True
        assert out_pk["result"]["tx_hash"] == expected_tx_hash
        assert expected_pk not in captured_pk.out
        assert expected_pk not in captured_pk.err
        assert run_mock.call_count == 1
        pk_cmd = run_mock.call_args.args[0]
        pk_kwargs = run_mock.call_args.kwargs
        assert pk_kwargs["env"]["ETH_PRIVATE_KEY"] == expected_pk
        assert "--private-key" not in pk_cmd
        assert all(expected_pk not in token for token in pk_cmd)

        # 2. Modo `--evm-account`: remove `ETH_PRIVATE_KEY` residual de `kwargs["env"]`.
        monkeypatch.delenv("ARKHE_EVM_PRIVATE_KEY", raising=False)
        monkeypatch.setenv("ETH_PRIVATE_KEY", residual_pk)

        with patch("agievm.anchor_relayer.subprocess.run", return_value=cast_ok_proc) as run_mock:
            rc_acct = run_cli(
                [*base_argv, "--evm-account", "arkhe-relayer-keystore"],
                runner=_default_runner,
            )

        captured_acct = capsys.readouterr()
        out_acct = json.loads(captured_acct.out)
        assert rc_acct == 0
        assert out_acct["ok"] is True
        assert out_acct["result"]["tx_hash"] == expected_tx_hash
        assert residual_pk not in captured_acct.out
        assert residual_pk not in captured_acct.err
        assert run_mock.call_count == 1
        acct_cmd = run_mock.call_args.args[0]
        acct_kwargs = run_mock.call_args.kwargs
        assert "ETH_PRIVATE_KEY" not in acct_kwargs["env"]
        assert "--account" in acct_cmd
        assert "arkhe-relayer-keystore" in acct_cmd
        assert all(residual_pk not in token for token in acct_cmd)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
