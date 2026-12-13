"""Testes unitários (pytest) para o relayer fail-closed Arkhe–Juno (`x/feepay`)."""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from agievm.anchor_relayer import (
    FEEPAY_ZERO_FEE,
    REJECTED_SPONSOR_EXHAUSTED,
    AnchorReceiptPayload,
    JunoAnchorRelayer,
    JunoRelayerConfig,
    anchor_receipt,
    build_anchor_receipt_msg,
    build_junod_execute_cmd,
    is_sponsor_exhausted,
    main,
)


def _make_config(*, max_retries: int = 3) -> JunoRelayerConfig:
    return JunoRelayerConfig(
        contract_address="juno1receiptanchorcontract0000000000000000000000000",
        from_key="arkhe-relayer",
        chain_id="uni-6",
        node="https://rpc.uni.junonetwork.io:443",
        max_retries=max_retries,
        retry_backoff_seconds=0.1,
        timeout_seconds=10.0,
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


def test_build_anchor_receipt_msg_and_command_use_zero_ujuno_feepay() -> None:
    cfg = _make_config()
    msg = build_anchor_receipt_msg(
        source_chain="arkhe-mainnet",
        receipt_hash="0xabc123def456",
        timestamp=1735689600,
    )
    assert msg == {
        "anchor_receipt": {
            "source_chain": "arkhe-mainnet",
            "receipt_hash": "0xabc123def456",
            "timestamp": 1735689600,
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


def test_anchor_receipt_success_returns_true_with_zero_ujuno_fee() -> None:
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
        }
    }


def test_transient_rpc_error_retries_and_succeeds() -> None:
    cfg = _make_config(max_retries=3)
    runner = MagicMock(
        side_effect=[
            _completed(
                returncode=1, stderr="Post https://rpc.uni.junonetwork.io:443: EOF"
            ),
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
    )

    assert ok is False
    assert runner.call_count == 3  # 1 tentativa inicial + 2 retries
    assert sleep_mock.call_count == 2


@pytest.mark.parametrize(
    ("error_case", "side_effect"),
    [
        (
            "stderr_sponsor_exhausted_mixed_case",
            [
                _completed(
                    returncode=1, stderr="RPC error: Sponsor Exhausted for contract"
                )
            ],
        ),
        (
            "json_raw_log_sponsor_exhausted",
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
            [RuntimeError("broadcast failed: sponsor exhausted")],
        ),
        (
            "stderr_out_of_gas_mixed_case",
            [
                _completed(
                    returncode=1, stderr="Error: Out Of Gas in location: WriteFlat"
                )
            ],
        ),
        (
            "json_raw_log_out_of_gas",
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
            [RuntimeError("tx rejected: OUT OF GAS")],
        ),
    ],
)
def test_sponsor_exhausted_and_out_of_gas_fail_closed_without_retrying(
    caplog: pytest.LogCaptureFixture,
    error_case: str,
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
            timestamp=1760000003,
        )

    assert ok is False
    assert runner.call_count == 1
    sleep_mock.assert_not_called()
    assert any(
        record.levelno >= logging.ERROR
        and REJECTED_SPONSOR_EXHAUSTED in record.getMessage()
        for record in caplog.records
    )


def test_default_subprocess_runner_and_cli_main_integration() -> None:
    mock_proc = _completed(
        returncode=0,
        stdout=json.dumps({"code": 0, "txhash": "CLI_TX_HASH"}),
    )
    with patch(
        "agievm.anchor_relayer.subprocess.run", return_value=mock_proc
    ) as run_mock:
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
                "--retry-backoff-seconds",
                "0",
            ]
        )

    assert exit_code == 0
    assert run_mock.call_count == 1
    cmd = run_mock.call_args.args[0]
    assert "--fees" in cmd
    assert cmd[cmd.index("--fees") + 1] == "0ujuno"


def test_high_level_anchor_receipt_helper_and_validation() -> None:
    runner = MagicMock(return_value=_completed(returncode=0, stdout='{"code": 0}'))
    assert (
        anchor_receipt(
            contract_address="juno1contract",
            from_key="relayer",
            source_chain="arkhe",
            receipt_hash="0xfeedface",
            timestamp=1760000200,
            runner=runner,
            sleep_fn=lambda _: None,
        )
        is True
    )
    assert runner.call_count == 1

    assert is_sponsor_exhausted("Sponsor Exhausted") is True
    assert is_sponsor_exhausted("OUT OF GAS") is True
    assert is_sponsor_exhausted("connection timed out") is False

    with pytest.raises(ValueError):
        AnchorReceiptPayload(source_chain="", receipt_hash="0x1", timestamp=1)
    with pytest.raises(ValueError):
        AnchorReceiptPayload(source_chain="arkhe", receipt_hash="   ", timestamp=1)
    with pytest.raises(ValueError):
        AnchorReceiptPayload(source_chain="arkhe", receipt_hash="0x1", timestamp=-1)
    with pytest.raises(ValueError):
        AnchorReceiptPayload(source_chain="arkhe", receipt_hash="0x1", timestamp=True)
    with pytest.raises(ValueError):
        JunoRelayerConfig(contract_address="juno1c", from_key="k", max_retries=-1)
