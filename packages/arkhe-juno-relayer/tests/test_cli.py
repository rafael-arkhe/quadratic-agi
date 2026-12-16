"""Testes da CLI `arkhe-anchor-relayer`."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

from arkhe_juno_relayer.cli import main, run_cli


def test_cli_validates_canonical_axelar_manifest(tmp_path: Path, capsys: object) -> None:
    manifest_path = tmp_path / "axelar-trust-declaration.v1.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "target_network": {
                    "testnet_chain_id": "uni-7",
                    "mainnet_chain_id": "juno-1",
                    "feepay_wallet_limit": 100,
                },
                "axelar_gmp_profile": {
                    "validator_set_size": 50,
                    "voting_mechanism": "quadratic_voting",
                    "threshold": {"numerator": 2, "denominator": 3},
                },
            }
        ),
        encoding="utf-8",
    )
    rc = main(["--validate-axelar-manifest", str(manifest_path)])
    assert rc == 0
    _ = capsys


def test_cli_direct_submission_defaults_to_uni7_and_zero_ujuno() -> None:
    sig_b64 = base64.b64encode(b"\x22" * 64).decode("ascii")
    runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "TX_UNI7_OK"}),
            stderr="",
        )
    )
    rc = run_cli(
        [
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--source-chain",
            "arbitrum",
            "--receipt-hash",
            "0x" + "11" * 32,
            "--timestamp",
            "1765000000",
            "--emitter-address",
            "02" + "aa" * 32,
            "--signature",
            sig_b64,
            "--retry-backoff-seconds",
            "0",
        ],
        runner=runner,
    )
    assert rc == 0
    assert runner.call_count == 1
    cmd = runner.call_args.args[0]
    assert cmd[cmd.index("--chain-id") + 1] == "uni-7"
    assert cmd[cmd.index("--fees") + 1] == "0ujuno"
