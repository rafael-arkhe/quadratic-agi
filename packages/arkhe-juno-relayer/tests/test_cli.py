"""Testes da CLI `arkhe-anchor-relayer`."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from arkhe_juno_relayer.cli import main, run_cli
from arkhe_juno_relayer.crypto import SECP256K1_N_DIV_2
from arkhe_juno_relayer.errors import (
    EXIT_CODE_ANCHOR,
    EXIT_CODE_OK,
    EXIT_CODE_TRANSPORT,
    EXIT_CODE_USAGE,
    EXIT_CODE_VALIDATION,
    EXIT_CODES,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_INPUT,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_RPC_UNAVAILABLE,
)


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


def test_cli_relay_json_output_and_exit_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sig_b64 = base64.b64encode(b"\x22" * 64).decode("ascii")
    receipt_hash = "0x" + "11" * 32
    emitter_hex = "02" + "aa" * 32

    # 1. `relay --json` em sucesso: stdout exclusivamente JSON válido, logs operacionais em stderr.
    ok_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "TX_UNI7_JSON_OK"}),
            stderr="",
        )
    )
    rc_ok = run_cli(
        [
            "relay",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--source-chain",
            "arbitrum",
            "--receipt-hash",
            receipt_hash,
            "--timestamp",
            "1765000000",
            "--emitter-address",
            emitter_hex,
            "--signature",
            sig_b64,
            "--retry-backoff-seconds",
            "0",
        ],
        runner=ok_runner,
    )
    captured_ok = capsys.readouterr()
    assert rc_ok == EXIT_CODE_OK == EXIT_CODES["ok"] == 0
    payload_ok = json.loads(captured_ok.out)
    assert payload_ok["ok"] is True
    assert payload_ok["command"] == "relay"
    assert "error" not in payload_ok
    assert payload_ok["result"]["status"] == "ANCHORED"
    assert payload_ok["result"]["tx_hash"] == "TX_UNI7_JSON_OK"
    assert payload_ok["result"]["chain_id"] == "uni-7"
    assert "INFO arkhe.juno_relayer:" in captured_ok.err
    assert "INFO arkhe.juno_relayer:" not in captured_ok.out

    # 2. `relay --json` com argumentos obrigatórios ausentes -> EXIT_CODE_USAGE (2).
    rc_usage = run_cli(["relay", "--json", "--contract", "juno1contract"], runner=ok_runner)
    captured_usage = capsys.readouterr()
    assert rc_usage == EXIT_CODE_USAGE == EXIT_CODES["usage"] == 2
    payload_usage = json.loads(captured_usage.out)
    assert payload_usage["ok"] is False
    assert payload_usage["command"] == "relay"
    assert payload_usage["error"]["code"] == "CLI_USAGE_ERROR"

    # 3. `relay --json` com falha de validação (assinatura vazia) -> EXIT_CODE_VALIDATION (4).
    rc_val = run_cli(
        [
            "relay",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--source-chain",
            "arbitrum",
            "--receipt-hash",
            receipt_hash,
            "--timestamp",
            "1765000000",
            "--emitter-address",
            emitter_hex,
            "--signature",
            "",
            "--retry-backoff-seconds",
            "0",
        ],
        runner=ok_runner,
    )
    captured_val = capsys.readouterr()
    assert rc_val == EXIT_CODE_VALIDATION == EXIT_CODES["validation"] == 4
    payload_val = json.loads(captured_val.out)
    assert payload_val["ok"] is False
    assert payload_val["command"] == "relay"
    assert payload_val["error"]["code"] == REJECTED_INVALID_INPUT
    assert "ERROR arkhe.juno_relayer:" in captured_val.err

    # 4. `relay --json` com assinatura high-S sob `--strict-low-s` -> EXIT_CODE_ANCHOR (5).
    high_s_sig = base64.b64encode(
        (1).to_bytes(32, "big") + (SECP256K1_N_DIV_2 + 7).to_bytes(32, "big")
    ).decode("ascii")
    rc_high_s = run_cli(
        [
            "relay",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--source-chain",
            "arbitrum",
            "--receipt-hash",
            receipt_hash,
            "--timestamp",
            "1765000000",
            "--emitter-address",
            emitter_hex,
            "--signature",
            high_s_sig,
            "--strict-low-s",
            "--retry-backoff-seconds",
            "0",
        ],
        runner=ok_runner,
    )
    captured_high_s = capsys.readouterr()
    assert rc_high_s == EXIT_CODE_ANCHOR == EXIT_CODES["anchor"] == 5
    payload_high_s = json.loads(captured_high_s.out)
    assert payload_high_s["ok"] is False
    assert payload_high_s["error"]["code"] == REJECTED_HIGH_S_SIGNATURE

    # 5. `relay --json` com rejeição contratual (REJECTED_DUPLICATE_RECEIPT) -> EXIT_CODE_ANCHOR (5).
    dup_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=1,
            stdout="",
            stderr=f"execute wasm failed: {REJECTED_DUPLICATE_RECEIPT}",
        )
    )
    rc_dup = run_cli(
        [
            "relay",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--source-chain",
            "arbitrum",
            "--receipt-hash",
            receipt_hash,
            "--timestamp",
            "1765000000",
            "--emitter-address",
            emitter_hex,
            "--signature",
            sig_b64,
            "--retry-backoff-seconds",
            "0",
        ],
        runner=dup_runner,
    )
    captured_dup = capsys.readouterr()
    assert rc_dup == EXIT_CODE_ANCHOR == 5
    payload_dup = json.loads(captured_dup.out)
    assert payload_dup["ok"] is False
    assert payload_dup["error"]["code"] == REJECTED_DUPLICATE_RECEIPT
    assert dup_runner.call_count == 1

    # 6. `status --json` (e alias `health --json`) consulta estado da âncora e recibo.
    def fake_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        encoded_query = urllib.parse.unquote(url.rsplit("/smart/", 1)[1])
        decoded = json.loads(base64.b64decode(encoded_query).decode("utf-8"))
        if "get_anchor_state" in decoded:
            return {"data": {"sequence": 7, "mmr_root": "0x" + "ab" * 32}}
        if "get_receipt" in decoded:
            return {"data": {"receipt": {"receipt_hash": receipt_hash, "sequence": 7}}}
        raise AssertionError(f"Consulta inesperada: {decoded}")

    rc_status = run_cli(
        [
            "status",
            "--json",
            "--contract",
            "juno1contract",
            "--receipt-hash",
            receipt_hash,
        ],
        http_get=fake_http_get,
    )
    captured_status = capsys.readouterr()
    assert rc_status == EXIT_CODE_OK == 0
    payload_status = json.loads(captured_status.out)
    assert payload_status["ok"] is True
    assert payload_status["command"] == "status"
    assert payload_status["result"]["anchor_state"]["sequence"] == 7
    assert payload_status["result"]["receipt"]["receipt_hash"] == receipt_hash
    assert "INFO arkhe.juno_relayer:" in captured_status.err
    assert "INFO arkhe.juno_relayer:" not in captured_status.out

    # 7. Execução do entrypoint real via subprocesso (`python -m arkhe_juno_relayer.cli`).
    bad_manifest = tmp_path / "invalid-manifest.json"
    bad_manifest.write_text(
        json.dumps(
            {
                "schema_version": "1.0.0",
                "target_network": {
                    "testnet_chain_id": "uni-7",
                    "mainnet_chain_id": "juno-1",
                    "feepay_wallet_limit": 50,
                },
                "axelar_gmp_profile": {
                    "validator_set_size": 49,
                    "voting_mechanism": "quadratic_voting",
                    "threshold": {"numerator": 2, "denominator": 3},
                },
            }
        ),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "arkhe_juno_relayer.cli",
            "verify",
            "--json",
            "--manifest",
            str(bad_manifest),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_CODE_VALIDATION == 4
    sub_payload = json.loads(proc.stdout)
    assert sub_payload["ok"] is False
    assert sub_payload["command"] == "verify"
    assert sub_payload["error"]["code"] == REJECTED_INVALID_TRUST_DECLARATION


def test_cli_transport_error_returns_structured_json_and_nonzero_exit(
    capsys: pytest.CaptureFixture[str],
) -> None:
    sig_b64 = base64.b64encode(b"\x22" * 64).decode("ascii")
    receipt_hash = "0x" + "22" * 32
    emitter_hex = "02" + "bb" * 32

    # 1. Erro de transporte/RPC no `relay --json` retorna EXIT_CODE_TRANSPORT (3).
    failing_runner = MagicMock(
        side_effect=ConnectionError("503 service unavailable: upstream rpc timeout")
    )
    rc_relay = run_cli(
        [
            "relay",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--source-chain",
            "arbitrum",
            "--receipt-hash",
            receipt_hash,
            "--timestamp",
            "1765000001",
            "--emitter-address",
            emitter_hex,
            "--signature",
            sig_b64,
            "--max-retries",
            "1",
            "--retry-backoff-seconds",
            "0",
        ],
        runner=failing_runner,
    )
    captured_relay = capsys.readouterr()
    assert rc_relay == EXIT_CODE_TRANSPORT == EXIT_CODES["transport"] == 3
    assert rc_relay != EXIT_CODE_VALIDATION
    assert rc_relay != EXIT_CODE_ANCHOR
    assert rc_relay != EXIT_CODE_USAGE
    payload_relay = json.loads(captured_relay.out)
    assert payload_relay["ok"] is False
    assert payload_relay["command"] == "relay"
    assert "result" not in payload_relay
    assert payload_relay["error"]["code"] == REJECTED_RPC_UNAVAILABLE
    assert "503 service unavailable" in payload_relay["error"]["message"]
    assert "WARNING arkhe.juno_relayer:" in captured_relay.err
    assert "WARNING arkhe.juno_relayer:" not in captured_relay.out
    assert failing_runner.call_count == 2

    # 2. Erro de transporte/LCD no `status --json` também retorna EXIT_CODE_TRANSPORT (3).
    def failing_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = (url, timeout_secs)
        raise ConnectionError("juno lcd connection refused")

    rc_status = run_cli(
        [
            "status",
            "--json",
            "--contract",
            "juno1contract",
        ],
        http_get=failing_http_get,
    )
    captured_status = capsys.readouterr()
    assert rc_status == EXIT_CODE_TRANSPORT == 3
    payload_status = json.loads(captured_status.out)
    assert payload_status["ok"] is False
    assert payload_status["command"] == "status"
    assert payload_status["error"]["code"] == REJECTED_RPC_UNAVAILABLE
    assert "connection refused" in payload_status["error"]["message"]
    assert "ERROR arkhe.juno_relayer:" in captured_status.err
    assert "ERROR arkhe.juno_relayer:" not in captured_status.out
