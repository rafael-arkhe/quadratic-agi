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
    REJECTED_DUPLICATE_PREREG_COMMITMENT,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_INPUT,
    REJECTED_INVALID_PREREG_COMMITMENT,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_MISSING_PREREG_COMMITMENT,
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


def test_operator_messages_are_ptbr_with_stable_error_codes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida que mensagens humanas da CLI e MCP estão em pt-BR preservando `error.code`."""
    import hashlib
    import re

    from arkhe_juno_relayer.juno_skill_mcp import (
        AbiLoadError,
        HttpEvmRpcTransport,
        HttpMcpTransport,
        JunoSkillMcpClient,
        JunoSkillMcpError,
        compute_skill_hash,
        compute_skill_id,
        load_pinned_skill_registry_abi,
        normalize_bytes32,
    )
    from arkhe_juno_relayer.messages_ptbr import (
        CLI_USAGE_ERROR,
        MCP_REASON_UNPINNED_SKILL,
        OPERATOR_MESSAGES_PTBR,
    )

    pt_pt_patterns = (
        "fich" + "eiros?",
        "descod" + "ificad[oa]s?",
        "descod" + "ificar",
        "sec" + "ç(?:ão|ões)",
        "fac" + "tos?",
        "ec" + "rãs?",
        "artef" + "actos?",
        "utiliz" + "adores?",
        "por " + "omissão",
        "incorr" + "ect[oa]s?",
        "regi" + "stos?",
        "contr" + "olos?",
    )
    forbidden_pt_pt = re.compile(r"\b(" + "|".join(pt_pt_patterns) + r")\b", re.IGNORECASE)
    forbidden_english = re.compile(
        r"(unrecognized arguments|invalid int value|invalid float value|invalid choice|"
        r"expected one argument|the following arguments are required|"
        r"no such file or directory|expecting value|expecting property name|"
        r"\bnot found\b|\bunknown tool\b|\bunsupported method\b|\bmissing required\b|"
        r"\bmust be\b|\bcannot be empty\b|\bfailed to\b|\binvalid json\b)",
        re.IGNORECASE,
    )

    def _assert_ptbr(message: str, *, context: str) -> None:
        assert message.strip(), f"Mensagem vazia em {context}"
        pt_pt_match = forbidden_pt_pt.search(message)
        assert pt_pt_match is None, (
            f"Termo pt-PT proibido {pt_pt_match.group(0)!r} em {context}: {message!r}"
        )
        en_match = forbidden_english.search(message)
        assert en_match is None, (
            f"Trecho em inglês proibido {en_match.group(0)!r} em {context}: {message!r}"
        )

    # Catálogo completo sem pt-PT ou diagnósticos em inglês.
    for key, template in OPERATOR_MESSAGES_PTBR.items():
        _assert_ptbr(template, context=f"OPERATOR_MESSAGES_PTBR[{key!r}]")

    # 1. Subcomando `verify`: sucesso + erros de uso, arquivo ausente, JSON inválido e manifesto inválido.
    valid_manifest = tmp_path / "valid-manifest.json"
    valid_manifest.write_text(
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
    assert run_cli(["verify", "--manifest", str(valid_manifest)]) == EXIT_CODE_OK
    _assert_ptbr(capsys.readouterr().out, context="verify ok stdout")

    assert run_cli(["verify", "--json"]) == EXIT_CODE_USAGE
    verify_missing = json.loads(capsys.readouterr().out)
    assert verify_missing["error"]["code"] == CLI_USAGE_ERROR
    _assert_ptbr(verify_missing["error"]["message"], context="verify missing manifest")

    missing_file = tmp_path / "nao-existe.json"
    assert run_cli(["verify", "--json", "--manifest", str(missing_file)]) == EXIT_CODE_VALIDATION
    verify_not_found = json.loads(capsys.readouterr().out)
    assert verify_not_found["error"]["code"] == REJECTED_INVALID_INPUT
    _assert_ptbr(verify_not_found["error"]["message"], context="verify missing file")

    broken_json = tmp_path / "broken.json"
    broken_json.write_text("{invalido", encoding="utf-8")
    assert run_cli(["verify", "--json", "--manifest", str(broken_json)]) == EXIT_CODE_VALIDATION
    verify_bad_json = json.loads(capsys.readouterr().out)
    assert verify_bad_json["error"]["code"] == REJECTED_INVALID_INPUT
    _assert_ptbr(verify_bad_json["error"]["message"], context="verify bad json")

    invalid_manifest = tmp_path / "invalid-trust.json"
    invalid_manifest.write_text(
        json.dumps({"axelar_gmp_profile": {"validator_set_size": 10}}),
        encoding="utf-8",
    )
    assert (
        run_cli(["verify", "--json", "--manifest", str(invalid_manifest)]) == EXIT_CODE_VALIDATION
    )
    verify_bad_trust = json.loads(capsys.readouterr().out)
    assert verify_bad_trust["error"]["code"] == REJECTED_INVALID_TRUST_DECLARATION
    _assert_ptbr(verify_bad_trust["error"]["message"], context="verify invalid trust")

    # 2. Subcomando `status`: sucesso + erros de uso/argparse/validação.
    def fake_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = (url, timeout_secs)
        return {"data": {"sequence": 1, "mmr_root": "0x" + "aa" * 32}}

    assert (
        run_cli(["status", "--contract", "juno1contract"], http_get=fake_http_get) == EXIT_CODE_OK
    )
    _assert_ptbr(capsys.readouterr().out, context="status ok stdout")

    assert run_cli(["status", "--json"]) == EXIT_CODE_USAGE
    status_missing = json.loads(capsys.readouterr().out)
    assert status_missing["error"]["code"] == CLI_USAGE_ERROR
    _assert_ptbr(status_missing["error"]["message"], context="status missing contract")

    assert (
        run_cli(["status", "--json", "--contract", "juno1contract", "--timeout-seconds", "0"])
        == EXIT_CODE_VALIDATION
    )
    status_bad_timeout = json.loads(capsys.readouterr().out)
    assert status_bad_timeout["error"]["code"] == REJECTED_INVALID_INPUT
    _assert_ptbr(status_bad_timeout["error"]["message"], context="status invalid timeout")

    assert (
        run_cli(["status", "--json", "--contract", "juno1contract", "--timeout-seconds", "abc"])
        == EXIT_CODE_USAGE
    )
    status_argparse_float = json.loads(capsys.readouterr().out)
    assert status_argparse_float["error"]["code"] == CLI_USAGE_ERROR
    _assert_ptbr(status_argparse_float["error"]["message"], context="status argparse float")

    assert run_cli(["status", "--json", "--flag-invalida"]) == EXIT_CODE_USAGE
    status_unknown_flag = json.loads(capsys.readouterr().out)
    assert status_unknown_flag["error"]["code"] == CLI_USAGE_ERROR
    _assert_ptbr(status_unknown_flag["error"]["message"], context="status unknown flag")

    # 3. Subcomando `relay`: sucesso + erros de uso/argparse/validação/assinatura.
    sig_b64 = base64.b64encode(b"\x22" * 64).decode("ascii")
    ok_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "TX_PTBR_OK"}),
            stderr="",
        )
    )
    assert (
        run_cli(
            [
                "relay",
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
            runner=ok_runner,
        )
        == EXIT_CODE_OK
    )
    _assert_ptbr(capsys.readouterr().out, context="relay ok stdout")

    assert run_cli(["--json"]) == EXIT_CODE_USAGE
    cli_no_sub = json.loads(capsys.readouterr().out)
    assert cli_no_sub["error"]["code"] == CLI_USAGE_ERROR
    _assert_ptbr(cli_no_sub["error"]["message"], context="cli missing subcommand")

    assert run_cli(["relay", "--json", "--timestamp", "nao-inteiro"]) == EXIT_CODE_USAGE
    relay_bad_int = json.loads(capsys.readouterr().out)
    assert relay_bad_int["error"]["code"] == CLI_USAGE_ERROR
    _assert_ptbr(relay_bad_int["error"]["message"], context="relay argparse int")

    assert run_cli(["relay", "--json", "--contract", "juno1contract"]) == EXIT_CODE_USAGE
    relay_missing = json.loads(capsys.readouterr().out)
    assert relay_missing["error"]["code"] == CLI_USAGE_ERROR
    _assert_ptbr(relay_missing["error"]["message"], context="relay missing args")

    # 4. Validações e erros da camada MCP (`juno_skill_mcp.py`).
    mcp_calls: list[tuple[str, Any]] = [
        ("mcp normalize_bytes32", lambda: normalize_bytes32("0x1234")),
        ("mcp compute_skill_id", lambda: compute_skill_id("   ")),
        ("mcp compute_skill_hash", lambda: compute_skill_hash("")),
        ("mcp missing abi", lambda: load_pinned_skill_registry_abi(tmp_path / "missing-abi.json")),
        ("mcp bad json abi", lambda: load_pinned_skill_registry_abi(broken_json)),
        ("mcp invalid endpoint", lambda: HttpMcpTransport("ftp://invalid")),
        (
            "mcp metadata endpoint",
            lambda: HttpMcpTransport("http://169.254.169.254/latest/meta-data/"),
        ),
        (
            "mcp userinfo endpoint",
            lambda: HttpMcpTransport("http://user:pass@127.0.0.1:8545"),
        ),
        (
            "mcp non-loopback http endpoint",
            lambda: HttpMcpTransport("http://mcp.example.invalid/rpc"),
        ),
        ("mcp invalid rpc", lambda: HttpEvmRpcTransport("ftp://invalid")),
        (
            "mcp metadata rpc",
            lambda: HttpEvmRpcTransport("http://169.254.169.254/latest/meta-data/"),
        ),
        (
            "mcp userinfo rpc",
            lambda: HttpEvmRpcTransport("http://user:pass@127.0.0.1:8545"),
        ),
        (
            "mcp non-loopback http rpc",
            lambda: HttpEvmRpcTransport("http://rpc.example.invalid"),
        ),
    ]
    for label, fn in mcp_calls:
        with pytest.raises((JunoSkillMcpError, AbiLoadError)) as exc_info:
            fn()
        _assert_ptbr(str(exc_info.value), context=label)

    abi_entries = [
        {
            "type": "function",
            "name": "verifySkill",
            "inputs": [{"type": "bytes32"}, {"type": "bytes32"}],
            "outputs": [{"type": "bool"}, {"type": "bytes32"}],
        }
    ]
    abi_sha = hashlib.sha256(
        json.dumps(abi_entries, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    abi_payload = {
        "schema_version": "agievm-abi-v1",
        "contract": "AegisPolicyRegistry",
        "abi": abi_entries,
        "abi_sha256": abi_sha,
    }

    class _DummyMcpTransport:
        def call_tool(self, tool_name: str, arguments: Any) -> dict[str, Any]:
            _ = (tool_name, arguments)
            return {"chain_id": "juno-1", "code_id": 5145, "skills": []}

    class _DummyEvmTransport:
        def eth_call(self, to: str, data: str) -> str:
            _ = (to, data)
            return "0x"

    with pytest.raises(JunoSkillMcpError) as bad_chain_exc:
        JunoSkillMcpClient(
            mcp_transport=_DummyMcpTransport(),
            evm_transport=_DummyEvmTransport(),
            registry_address="0x" + "ab" * 20,
            abi=abi_payload,
            chain_id="uni-7",
        )
    _assert_ptbr(str(bad_chain_exc.value), context="mcp unsupported chain")

    client = JunoSkillMcpClient(
        mcp_transport=_DummyMcpTransport(),
        evm_transport=_DummyEvmTransport(),
        registry_address="0x" + "ab" * 20,
        abi=abi_payload,
    )
    for req_label, request in (
        ("mcp unknown tool", {"id": 1, "method": "tools/call", "params": {"name": "foo"}}),
        ("mcp unsupported method", {"id": 2, "method": "tools/unknown", "params": {}}),
        (
            "mcp missing verify args",
            {"id": 3, "method": "tools/call", "params": {"name": "verify_skill_pin"}},
        ),
        ("mcp invalid params", {"id": 4, "method": "tools/list", "params": ["invalido"]}),
    ):
        with pytest.raises(JunoSkillMcpError) as req_exc:
            client.handle_mcp_request(request)
        _assert_ptbr(str(req_exc.value), context=req_label)

    # Código técnico de veredicto MCP permanece estável.
    verdict = client.verify_skill_pin("0x" + "11" * 32, "0x" + "22" * 32)
    assert verdict.allowed is False
    assert verdict.reason_code == MCP_REASON_UNPINNED_SKILL


def test_cli_status_xclock_returns_rejected_indeterminate_on_jailed_supervisor(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida que `status --xclock-contract` retorna `REJECTED_INDETERMINATE` para supervisor em jail."""
    xclock_contract = "juno1xclocksupervisor"
    anchor_contract = "juno1anchorcontract"
    jailed_hash = "ab" * 32
    healthy_hash = "cd" * 32

    def _decode_lcd_call(url: str) -> tuple[str, dict[str, Any]]:
        prefix = "/cosmwasm/wasm/v1/contract/"
        contract_and_query = url.split(prefix, 1)[1]
        contract_addr, encoded_query = contract_and_query.split("/smart/", 1)
        decoded = json.loads(base64.b64decode(urllib.parse.unquote(encoded_query)).decode("utf-8"))
        return contract_addr, decoded

    # 1. Supervisor em jail -> emite payload pronto com `decision_code == REJECTED_INDETERMINATE`.
    seen_queries: list[tuple[str, dict[str, Any]]] = []

    def jailed_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        contract_addr, decoded = _decode_lcd_call(url)
        seen_queries.append((contract_addr, decoded))
        if "evaluate_liveness_envelope" in decoded:
            now_secs = decoded["evaluate_liveness_envelope"]["now_secs"]
            assert isinstance(now_secs, int) and now_secs > 0
            return {
                "data": {
                    "status": {
                        "rejected_indeterminate": {
                            "reason": "contract_jailed: contrato em estado de jail desde 1765000100s"
                        }
                    },
                    "decision_code": "REJECTED_INDETERMINATE",
                    "evaluated_at_secs": now_secs,
                    "envelope": {"max_heartbeat_ttl_secs": 30, "max_ood_drift_secs": 15},
                    "tick_count": 12,
                    "last_block_height": 42000,
                    "last_block_time": 1765000070,
                    "last_hash": jailed_hash,
                    "unjail_count": 0,
                    "last_unjail_height": 0,
                    "last_unjail_time": 0,
                    "jailed_since": 1765000100,
                    "unjail_recovery_pending": False,
                    "last_ood_drift_secs": 40,
                    "partition_guard": {
                        "max_block_gap": 100,
                        "max_time_gap_secs": 600,
                        "hold_active": False,
                        "last_settled_hash": jailed_hash,
                    },
                }
            }
        if "jail_recovery_capability" in decoded:
            return {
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
        raise AssertionError(f"Consulta inesperada: {decoded}")

    rc_jailed = run_cli(
        ["status", "--json", "--xclock-contract", xclock_contract],
        http_get=jailed_http_get,
    )
    captured_jailed = capsys.readouterr()
    assert rc_jailed == EXIT_CODE_OK == 0
    payload_jailed = json.loads(captured_jailed.out)
    assert payload_jailed["ok"] is True
    assert payload_jailed["command"] == "status"
    result_jailed = payload_jailed["result"]
    assert result_jailed["xclock_contract"] == xclock_contract
    assert result_jailed["juno_height"] == 42000
    assert result_jailed["juno_timestamp"] == 1765000070
    assert result_jailed["proof_hash"] == f"0x{jailed_hash}"
    assert result_jailed["decision_code"] == "REJECTED_INDETERMINATE"
    assert result_jailed["xclock"]["liveness_envelope"]["jailed_since"] == 1765000100
    assert result_jailed["xclock"]["jail_recovery_capability"]["sudo_unjail_supported"] is True
    assert result_jailed["xclock"]["heartbeat_payload"] == {
        "juno_height": 42000,
        "juno_timestamp": 1765000070,
        "proof_hash": f"0x{jailed_hash}",
        "decision_code": "REJECTED_INDETERMINATE",
    }
    assert [addr for addr, _ in seen_queries] == [xclock_contract, xclock_contract]
    assert "evaluate_liveness_envelope" in seen_queries[0][1]
    assert "jail_recovery_capability" in seen_queries[1][1]
    assert "INFO arkhe.juno_relayer:" in captured_jailed.err
    assert "INFO arkhe.juno_relayer:" not in captured_jailed.out

    # 2. Fail-closed: mesmo se resposta reportar `HEALTHY` com `jailed_since` preenchido, força `REJECTED_INDETERMINATE`.
    def spoofed_healthy_while_jailed_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        _, decoded = _decode_lcd_call(url)
        if "evaluate_liveness_envelope" in decoded:
            return {
                "data": {
                    "status": "healthy",
                    "decision_code": "HEALTHY",
                    "evaluated_at_secs": decoded["evaluate_liveness_envelope"]["now_secs"],
                    "tick_count": 12,
                    "last_block_height": 42000,
                    "last_block_time": 1765000070,
                    "last_hash": jailed_hash,
                    "jailed_since": 1765000100,
                    "unjail_recovery_pending": False,
                }
            }
        if "jail_recovery_capability" in decoded:
            return {
                "data": {
                    "sudo_unjail_supported": True,
                    "contract_name": "crates.io:xclock-heartbeat-supervisor",
                    "contract_version": "0.1.0",
                    "admin": "juno1admin",
                    "max_endblocker_gas": 100000,
                }
            }
        raise AssertionError(f"Consulta inesperada: {decoded}")

    rc_spoofed = run_cli(
        ["status", "--json", "--xclock-contract", xclock_contract],
        http_get=spoofed_healthy_while_jailed_http_get,
    )
    payload_spoofed = json.loads(capsys.readouterr().out)
    assert rc_spoofed == EXIT_CODE_OK
    assert payload_spoofed["result"]["decision_code"] == "REJECTED_INDETERMINATE"

    # 3. Fail-closed: `sudo_unjail_supported=False` também força `REJECTED_INDETERMINATE`.
    def unsupported_unjail_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        _, decoded = _decode_lcd_call(url)
        if "evaluate_liveness_envelope" in decoded:
            return {
                "data": {
                    "status": "healthy",
                    "decision_code": "HEALTHY",
                    "evaluated_at_secs": decoded["evaluate_liveness_envelope"]["now_secs"],
                    "tick_count": 13,
                    "last_block_height": 42001,
                    "last_block_time": 1765000106,
                    "last_hash": healthy_hash,
                    "jailed_since": None,
                    "unjail_recovery_pending": False,
                }
            }
        if "jail_recovery_capability" in decoded:
            return {
                "data": {
                    "sudo_unjail_supported": False,
                    "contract_name": "crates.io:xclock-heartbeat-supervisor",
                    "contract_version": "0.1.0",
                    "admin": "juno1admin",
                    "max_endblocker_gas": 100000,
                }
            }
        raise AssertionError(f"Consulta inesperada: {decoded}")

    rc_no_unjail = run_cli(
        ["status", "--json", "--xclock-contract", xclock_contract],
        http_get=unsupported_unjail_http_get,
    )
    payload_no_unjail = json.loads(capsys.readouterr().out)
    assert rc_no_unjail == EXIT_CODE_OK
    assert payload_no_unjail["result"]["decision_code"] == "REJECTED_INDETERMINATE"

    # 4. Supervisor saudável combinado com `--contract` retorna `HEALTHY` e `anchor_state`.
    def healthy_combined_http_get(url: str, timeout_secs: float) -> dict[str, Any]:
        _ = timeout_secs
        contract_addr, decoded = _decode_lcd_call(url)
        if contract_addr == anchor_contract and "get_anchor_state" in decoded:
            return {"data": {"sequence": 9, "mmr_root": "0x" + "ef" * 32}}
        if contract_addr == xclock_contract and "evaluate_liveness_envelope" in decoded:
            return {
                "data": {
                    "status": "healthy",
                    "decision_code": "HEALTHY",
                    "evaluated_at_secs": decoded["evaluate_liveness_envelope"]["now_secs"],
                    "tick_count": 13,
                    "last_block_height": 42001,
                    "last_block_time": 1765000106,
                    "last_hash": healthy_hash,
                    "jailed_since": None,
                    "unjail_recovery_pending": False,
                }
            }
        if contract_addr == xclock_contract and "jail_recovery_capability" in decoded:
            return {
                "data": {
                    "sudo_unjail_supported": True,
                    "contract_name": "crates.io:xclock-heartbeat-supervisor",
                    "contract_version": "0.1.0",
                    "admin": "juno1admin",
                    "max_endblocker_gas": 100000,
                }
            }
        raise AssertionError(f"Consulta inesperada ({contract_addr}): {decoded}")

    rc_healthy = run_cli(
        [
            "status",
            "--json",
            "--contract",
            anchor_contract,
            "--xclock-contract",
            xclock_contract,
        ],
        http_get=healthy_combined_http_get,
    )
    payload_healthy = json.loads(capsys.readouterr().out)
    assert rc_healthy == EXIT_CODE_OK
    assert payload_healthy["ok"] is True
    assert payload_healthy["result"]["anchor_state"]["sequence"] == 9
    assert payload_healthy["result"]["juno_height"] == 42001
    assert payload_healthy["result"]["juno_timestamp"] == 1765000106
    assert payload_healthy["result"]["proof_hash"] == f"0x{healthy_hash}"
    assert payload_healthy["result"]["decision_code"] == "HEALTHY"


def test_cli_commit_prereg_and_relay_with_functional_evidence_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida `commit-prereg` e `relay --functional-evidence` com rejeição fail-closed."""
    prereg_id = "acal-prereg-2026-cli-001"
    protocol_hash = "0x" + ("ab" * 32)
    evidence_digest = "0x" + ("cd" * 32)
    receipt_hash = "0x" + ("11" * 32)
    emitter_hex = "02" + ("aa" * 32)
    sig_b64 = base64.b64encode(b"\x22" * 64).decode("ascii")

    # 1. `commit-prereg --json` em sucesso: envia ExecuteMsg::CommitPrereg via x/feepay.
    prereg_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "TX_CLI_PREREG_OK"}),
            stderr="",
        )
    )
    rc_prereg = run_cli(
        [
            "commit-prereg",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--prereg-id",
            prereg_id,
            "--protocol-hash",
            protocol_hash,
            "--seed-count",
            "5",
            "--retry-backoff-seconds",
            "0",
        ],
        runner=prereg_runner,
    )
    captured_prereg = capsys.readouterr()
    assert rc_prereg == EXIT_CODE_OK == 0
    payload_prereg = json.loads(captured_prereg.out)
    assert payload_prereg["ok"] is True
    assert payload_prereg["command"] == "commit-prereg"
    assert payload_prereg["result"] == {
        "status": "COMMITTED",
        "contract": "juno1contract",
        "prereg_id": prereg_id,
        "protocol_hash": protocol_hash,
        "seed_count": 5,
        "chain_id": "uni-7",
        "tx_hash": "TX_CLI_PREREG_OK",
    }
    assert prereg_runner.call_count == 1
    prereg_cmd = prereg_runner.call_args.args[0]
    assert prereg_cmd[prereg_cmd.index("--fees") + 1] == "0ujuno"
    assert json.loads(prereg_cmd[5]) == {
        "commit_prereg": {
            "prereg_id": prereg_id,
            "protocol_hash": protocol_hash,
            "seed_count": 5,
        }
    }

    # 2. `commit-prereg --json` com argumentos obrigatórios ausentes -> EXIT_CODE_USAGE (2).
    rc_prereg_usage = run_cli(
        ["commit-prereg", "--json", "--contract", "juno1contract", "--prereg-id", prereg_id],
        runner=prereg_runner,
    )
    payload_prereg_usage = json.loads(capsys.readouterr().out)
    assert rc_prereg_usage == EXIT_CODE_USAGE == 2
    assert payload_prereg_usage["ok"] is False
    assert payload_prereg_usage["command"] == "commit-prereg"
    assert payload_prereg_usage["error"]["code"] == "CLI_USAGE_ERROR"

    # 3. `commit-prereg --json` fail-closed local com seed_count=0 -> EXIT_CODE_VALIDATION (4), sem broadcast.
    never_called_runner = MagicMock()
    rc_prereg_bad_seed = run_cli(
        [
            "commit-prereg",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--prereg-id",
            prereg_id,
            "--protocol-hash",
            protocol_hash,
            "--seed-count",
            "0",
            "--retry-backoff-seconds",
            "0",
        ],
        runner=never_called_runner,
    )
    payload_bad_seed = json.loads(capsys.readouterr().out)
    assert rc_prereg_bad_seed == EXIT_CODE_VALIDATION == 4
    assert payload_bad_seed["ok"] is False
    assert payload_bad_seed["command"] == "commit-prereg"
    assert payload_bad_seed["error"]["code"] == REJECTED_INVALID_PREREG_COMMITMENT
    never_called_runner.assert_not_called()

    # 4. `commit-prereg --json` com rejeição contratual duplicada -> EXIT_CODE_ANCHOR (5), sem retry.
    dup_prereg_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=1,
            stdout="",
            stderr=f"execute wasm failed: {REJECTED_DUPLICATE_PREREG_COMMITMENT}: já registrado",
        )
    )
    rc_prereg_dup = run_cli(
        [
            "commit-prereg",
            "--json",
            "--contract",
            "juno1contract",
            "--from-key",
            "arkhe-relayer",
            "--prereg-id",
            prereg_id,
            "--protocol-hash",
            protocol_hash,
            "--seed-count",
            "5",
            "--max-retries",
            "3",
            "--retry-backoff-seconds",
            "0",
        ],
        runner=dup_prereg_runner,
    )
    payload_dup_prereg = json.loads(capsys.readouterr().out)
    assert rc_prereg_dup == EXIT_CODE_ANCHOR == 5
    assert payload_dup_prereg["ok"] is False
    assert payload_dup_prereg["error"]["code"] == REJECTED_DUPLICATE_PREREG_COMMITMENT
    assert dup_prereg_runner.call_count == 1

    # 5. `relay --json --functional-evidence <arquivo.json>` com FunctionalEvidencePayload válido -> sucesso.
    valid_evidence = {
        "evidence_digest": evidence_digest,
        "provenance": "hardware_attested",
        "tau_label": "CONFIRMADO",
        "prereg_id": prereg_id,
    }
    evidence_file = tmp_path / "functional-evidence.json"
    evidence_file.write_text(json.dumps(valid_evidence), encoding="utf-8")

    relay_ok_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "TX_CLI_EVIDENCE_FILE_OK"}),
            stderr="",
        )
    )
    base_relay_args = [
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
        "1765000200",
        "--emitter-address",
        emitter_hex,
        "--signature",
        sig_b64,
        "--retry-backoff-seconds",
        "0",
    ]
    rc_relay_file = run_cli(
        [*base_relay_args, "--functional-evidence", str(evidence_file)],
        runner=relay_ok_runner,
    )
    payload_relay_file = json.loads(capsys.readouterr().out)
    assert rc_relay_file == EXIT_CODE_OK == 0
    assert payload_relay_file["ok"] is True
    assert payload_relay_file["command"] == "relay"
    assert payload_relay_file["result"]["tx_hash"] == "TX_CLI_EVIDENCE_FILE_OK"
    assert payload_relay_file["result"]["functional_evidence"] == valid_evidence
    sent_relay_msg = json.loads(relay_ok_runner.call_args.args[0][5])
    assert sent_relay_msg["anchor_receipt"]["functional_evidence"] == valid_evidence

    # 6. `relay --json --functional-evidence <string JSON>` válido -> sucesso.
    inline_evidence = {
        "evidence_digest": evidence_digest,
        "provenance": "in_memory_simulation",
        "tau_label": "DERIVADO",
        "prereg_id": prereg_id,
    }
    rc_relay_inline = run_cli(
        [*base_relay_args, "--functional-evidence", json.dumps(inline_evidence)],
        runner=relay_ok_runner,
    )
    payload_relay_inline = json.loads(capsys.readouterr().out)
    assert rc_relay_inline == EXIT_CODE_OK == 0
    assert payload_relay_inline["ok"] is True
    assert payload_relay_inline["result"]["functional_evidence"] == inline_evidence
    sent_inline_msg = json.loads(relay_ok_runner.call_args.args[0][5])
    assert sent_inline_msg["anchor_receipt"]["functional_evidence"] == inline_evidence

    # 7. Fail-closed: `tau_label` inválido, violação de disciplina τ e `prereg_id` ausente/vazio rejeitam antes do envio.
    invalid_evidence_cases = [
        (
            "tau_label inválido",
            json.dumps(
                {
                    "evidence_digest": evidence_digest,
                    "provenance": "hardware_attested",
                    "tau_label": "SENCIENTE",
                    "prereg_id": prereg_id,
                }
            ),
        ),
        (
            "violação de disciplina τ (CONFIRMADO em simulação)",
            json.dumps(
                {
                    "evidence_digest": evidence_digest,
                    "provenance": "in_memory_simulation",
                    "tau_label": "CONFIRMADO",
                    "prereg_id": prereg_id,
                }
            ),
        ),
        (
            "prereg_id ausente",
            json.dumps(
                {
                    "evidence_digest": evidence_digest,
                    "provenance": "hardware_attested",
                    "tau_label": "CONFIRMADO",
                }
            ),
        ),
        (
            "prereg_id vazio",
            json.dumps(
                {
                    "evidence_digest": evidence_digest,
                    "provenance": "hardware_attested",
                    "tau_label": "CONFIRMADO",
                    "prereg_id": "   ",
                }
            ),
        ),
        (
            "arquivo inexistente",
            str(tmp_path / "evidencia-inexistente.json"),
        ),
        (
            "JSON malformado",
            "{invalido",
        ),
    ]
    for label, raw_evidence in invalid_evidence_cases:
        blocked_runner = MagicMock()
        rc_invalid = run_cli(
            [*base_relay_args, "--functional-evidence", raw_evidence],
            runner=blocked_runner,
        )
        payload_invalid = json.loads(capsys.readouterr().out)
        assert rc_invalid == EXIT_CODE_VALIDATION == 4, f"Falha no caso: {label}"
        assert payload_invalid["ok"] is False, f"Falha no caso: {label}"
        assert payload_invalid["command"] == "relay", f"Falha no caso: {label}"
        assert payload_invalid["error"]["code"] == REJECTED_INVALID_INPUT, f"Falha no caso: {label}"
        blocked_runner.assert_not_called()

    # 8. Rejeição on-chain `REJECTED_MISSING_PREREG_COMMITMENT` -> EXIT_CODE_ANCHOR (5), sem retry.
    missing_prereg_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=1,
            stdout="",
            stderr=f"execute wasm failed: {REJECTED_MISSING_PREREG_COMMITMENT}: ausente",
        )
    )
    rc_missing_prereg = run_cli(
        [
            *base_relay_args,
            "--max-retries",
            "3",
            "--functional-evidence",
            json.dumps(valid_evidence),
        ],
        runner=missing_prereg_runner,
    )
    payload_missing_prereg = json.loads(capsys.readouterr().out)
    assert rc_missing_prereg == EXIT_CODE_ANCHOR == 5
    assert payload_missing_prereg["ok"] is False
    assert payload_missing_prereg["error"]["code"] == REJECTED_MISSING_PREREG_COMMITMENT
    assert missing_prereg_runner.call_count == 1


def test_cli_purge_ledger_removes_expired_terminal_and_emits_receipt(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Subcomando `purge-ledger` expurga apenas `CONFIRMED` expirados, emite recibo SHA-256 e falha fechado em entradas inválidas."""
    import hashlib
    import sqlite3
    import time

    from arkhe_juno_relayer.ledger import AnchorEffectState, SqliteEffectLedger

    db_path = tmp_path / "relayer_cli_purge.sqlite3"
    now_epoch = time.time()
    expired_ts = now_epoch - 7_200.0
    fresh_ts = now_epoch - 30.0

    with SqliteEffectLedger(db_path) as ledger:
        for key, receipt_hash in (
            ("idem-cli-confirmed-old", "0x" + "11" * 32),
            ("idem-cli-confirmed-fresh", "0x" + "22" * 32),
            ("idem-cli-prepared-old", "0x" + "33" * 32),
            ("idem-cli-recon-old", "0x" + "44" * 32),
        ):
            _, created = ledger.reserve(
                idempotency_key=key,
                receipt_hash=receipt_hash,
                source_chain="arbitrum",
                chain_id="uni-7",
                contract_addr="juno1contract",
            )
            assert created is True

        ledger.mark_broadcasted("idem-cli-confirmed-old", tx_hash="TX_OLD")
        ledger.mark_confirmed(
            "idem-cli-confirmed-old",
            tx_hash="TX_OLD",
            juno_sequence=1,
            juno_mmr_root="0x" + "aa" * 32,
        )
        ledger.mark_broadcasted("idem-cli-confirmed-fresh", tx_hash="TX_FRESH")
        ledger.mark_confirmed(
            "idem-cli-confirmed-fresh",
            tx_hash="TX_FRESH",
            juno_sequence=2,
            juno_mmr_root="0x" + "bb" * 32,
        )
        ledger.mark_reconciliation_required(
            "idem-cli-recon-old",
            reason_code=REJECTED_RPC_UNAVAILABLE,
            details="timeout_pendente",
        )

    with sqlite3.connect(db_path) as raw_conn:
        for old_key in ("idem-cli-confirmed-old", "idem-cli-prepared-old", "idem-cli-recon-old"):
            raw_conn.execute(
                "UPDATE anchor_effects SET created_at = ?, updated_at = ? WHERE idempotency_key = ?",
                (expired_ts, expired_ts, old_key),
            )
        raw_conn.execute(
            "UPDATE anchor_effects SET created_at = ?, updated_at = ? WHERE idempotency_key = ?",
            (fresh_ts, fresh_ts, "idem-cli-confirmed-fresh"),
        )
        raw_conn.commit()

    # 1. Execução `--json`: expurga apenas `CONFIRMED` expirado e emite recibo com SHA-256 verificável.
    rc_json = run_cli(
        [
            "purge-ledger",
            "--json",
            "--ledger-path",
            str(db_path),
            "--max-age-seconds",
            "3600",
        ]
    )
    captured_json = capsys.readouterr()
    assert rc_json == EXIT_CODE_OK == 0
    payload = json.loads(captured_json.out)
    assert payload["ok"] is True
    assert payload["command"] == "purge-ledger"
    result = payload["result"]
    assert result["purged_count"] == 1
    assert result["preserved_non_terminal"] == 2
    assert isinstance(result["cutoff_epoch"], float)
    assert len(result["receipt_digest"]) == 64

    canonical_body = {
        "ledger_path": result["ledger_path"],
        "purged_count": result["purged_count"],
        "preserved_non_terminal": result["preserved_non_terminal"],
        "cutoff_epoch": result["cutoff_epoch"],
        "executed_at_epoch": result["executed_at_epoch"],
        "max_age_seconds": result["max_age_seconds"],
    }
    expected_digest = hashlib.sha256(
        json.dumps(
            canonical_body,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    assert result["receipt_digest"] == expected_digest

    with SqliteEffectLedger(db_path) as ledger:
        assert ledger.get("idem-cli-confirmed-old") is None
        fresh_rec = ledger.get("idem-cli-confirmed-fresh")
        assert fresh_rec is not None and fresh_rec.state == AnchorEffectState.CONFIRMED
        prep_rec = ledger.get("idem-cli-prepared-old")
        assert prep_rec is not None and prep_rec.state == AnchorEffectState.PREPARED
        recon_rec = ledger.get("idem-cli-recon-old")
        assert (
            recon_rec is not None and recon_rec.state == AnchorEffectState.RECONCILIATION_REQUIRED
        )

    # 2. Execução em modo texto: saída legível contendo contagem e `receipt_digest`.
    rc_text = run_cli(
        [
            "purge-ledger",
            "--ledger-path",
            str(db_path),
            "--max-age-seconds",
            "3600",
        ]
    )
    captured_text = capsys.readouterr()
    assert rc_text == EXIT_CODE_OK == 0
    assert "purged_count=0" in captured_text.out
    assert "receipt_digest=" in captured_text.out

    # 3. Fail-closed: argumentos ausentes -> EXIT_CODE_USAGE (2).
    rc_missing = run_cli(["purge-ledger", "--json", "--ledger-path", str(db_path)])
    payload_missing = json.loads(capsys.readouterr().out)
    assert rc_missing == EXIT_CODE_USAGE == 2
    assert payload_missing["ok"] is False
    assert payload_missing["error"]["code"] == "CLI_USAGE_ERROR"

    # 4. Fail-closed: `--max-age-seconds <= 0` -> EXIT_CODE_VALIDATION (4).
    rc_bad_ttl = run_cli(
        [
            "purge-ledger",
            "--json",
            "--ledger-path",
            str(db_path),
            "--max-age-seconds",
            "0",
        ]
    )
    payload_bad_ttl = json.loads(capsys.readouterr().out)
    assert rc_bad_ttl == EXIT_CODE_VALIDATION == 4
    assert payload_bad_ttl["ok"] is False
    assert payload_bad_ttl["error"]["code"] == REJECTED_INVALID_INPUT

    # 5. Fail-closed: caminho de ledger inexistente -> EXIT_CODE_VALIDATION (4) sem criar arquivo.
    missing_db = tmp_path / "does_not_exist.sqlite3"
    rc_missing_db = run_cli(
        [
            "purge-ledger",
            "--json",
            "--ledger-path",
            str(missing_db),
            "--max-age-seconds",
            "60",
        ]
    )
    payload_missing_db = json.loads(capsys.readouterr().out)
    assert rc_missing_db == EXIT_CODE_VALIDATION == 4
    assert payload_missing_db["ok"] is False
    assert payload_missing_db["error"]["code"] == REJECTED_INVALID_INPUT
    assert not missing_db.exists()


def test_httpx_transports_enforce_ssrf_no_redirect_and_response_size_limits() -> None:
    """Garante que os clientes `httpx` do relayer rejeitam SSRF, HTTP 302 e respostas > 2 MiB."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    import httpx
    from arkhe_juno_relayer.juno_skill_mcp import (
        HttpEvmRpcTransport,
        HttpMcpTransport,
        JunoSkillMcpError,
    )
    from arkhe_juno_relayer.transport import MAX_RPC_RESPONSE_BYTES
    from arkhe_juno_relayer.uni7_client import (
        Uni7ClientConfig,
        Uni7QueryError,
        Uni7ScopeError,
        UrllibUni7HttpTransport,
    )
    from arkhe_juno_relayer.watcher import (
        ActionGateEventWatcher,
        EvmActionGateWatcher,
        _evm_json_rpc,
        _evm_json_rpc_batch,
    )

    assert MAX_RPC_RESPONSE_BYTES == 2 * 1024 * 1024

    blocked_urls = (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "http://user:pass@127.0.0.1:8545",
        "https://user:secret@rpc.uni.junonetwork.io",
        "http://rpc.example.invalid/jsonrpc",
    )

    with UrllibUni7HttpTransport(timeout_secs=2.0) as uni7_transport:
        assert uni7_transport._client.follow_redirects is False
        for blocked_url in blocked_urls:
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                HttpMcpTransport(blocked_url)
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                HttpEvmRpcTransport(blocked_url)
            with pytest.raises(Uni7ScopeError, match="FAIL_CLOSED"):
                Uni7ClientConfig(
                    agent_registry_address="juno1agentregistry",
                    task_ledger_escrow_address="juno1taskescrow",
                    rest_endpoint=blocked_url,
                )
            with pytest.raises(Uni7QueryError, match="FAIL_CLOSED"):
                uni7_transport.get_json(blocked_url, timeout_secs=2.0)
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                _evm_json_rpc(blocked_url, "eth_blockNumber", [], timeout_secs=2.0)
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                _evm_json_rpc_batch(blocked_url, [("eth_blockNumber", [])], timeout_secs=2.0)
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                ActionGateEventWatcher(
                    rpc_url=blocked_url,
                    source_chain="arbitrum",
                    anchor_contract_address="0x" + ("11" * 20),
                )
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                EvmActionGateWatcher(
                    rpc_url=blocked_url,
                    anchor_address="0x" + ("11" * 20),
                    source_chain="arbitrum",
                )

    with ActionGateEventWatcher(
        rpc_url="https://rpc.example.invalid",
        source_chain="arbitrum",
        anchor_contract_address="0x" + "11" * 20,
    ) as action_watcher:
        assert action_watcher._http_client is not None
        assert action_watcher._http_client.follow_redirects is False

    with EvmActionGateWatcher(
        rpc_url="https://rpc.example.invalid",
        anchor_address="0x" + "11" * 20,
        source_chain="arbitrum",
    ) as evm_watcher:
        assert evm_watcher._http_client is not None
        assert evm_watcher._http_client.follow_redirects is False

    redirect_target_hits: list[str] = []

    class _HttpxHardeningHandler(BaseHTTPRequestHandler):
        def _handle(self) -> None:
            content_len = int(self.headers.get("Content-Length", "0") or "0")
            if content_len > 0:
                _ = self.rfile.read(content_len)
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()
                return
            if self.path.startswith("/target"):
                redirect_target_hits.append(self.path)
                payload = b'{"jsonrpc":"2.0","id":1,"result":"0x1","data":{"ok":true}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if self.path.startswith("/oversized"):
                oversized = (
                    b'{"jsonrpc":"2.0","id":1,"result":"' + (b"a" * MAX_RPC_RESPONSE_BYTES) + b'"}'
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized)))
                self.end_headers()
                self.wfile.write(oversized)
                return
            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            self._handle()

        def do_POST(self) -> None:
            self._handle()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            del format, args

    server = HTTPServer(("127.0.0.1", 0), _HttpxHardeningHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://127.0.0.1:{server.server_port}"
        redirect_url = f"{base_url}/redirect"
        oversized_url = f"{base_url}/oversized"

        # 1. HttpMcpTransport: rejeita HTTP 302 e resposta > 2 MiB.
        with HttpMcpTransport(redirect_url, timeout_secs=5.0) as mcp_redir:
            assert mcp_redir._client.follow_redirects is False
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                mcp_redir.call_tool("juno_query_skill_registry", {})
        with HttpMcpTransport(oversized_url, timeout_secs=5.0) as mcp_over:
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                mcp_over.call_tool("juno_query_skill_registry", {})

        # 2. HttpEvmRpcTransport (`eth_call` e `eth_call_batch`): rejeita HTTP 302 e > 2 MiB.
        with HttpEvmRpcTransport(redirect_url, timeout_secs=5.0) as rpc_redir:
            assert rpc_redir._client.follow_redirects is False
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                rpc_redir.eth_call("0x" + "11" * 20, "0x1234")
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                rpc_redir.eth_call_batch([("0x" + "11" * 20, "0x1234")])
        with HttpEvmRpcTransport(oversized_url, timeout_secs=5.0) as rpc_over:
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                rpc_over.eth_call("0x" + "11" * 20, "0x1234")
            with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                rpc_over.eth_call_batch([("0x" + "11" * 20, "0x1234")])

        # 3. UrllibUni7HttpTransport: rejeita HTTP 302 e > 2 MiB.
        with UrllibUni7HttpTransport(timeout_secs=5.0) as uni7_http:
            with pytest.raises(Uni7QueryError, match="FAIL_CLOSED"):
                uni7_http.get_json(redirect_url, timeout_secs=5.0)
            with pytest.raises(Uni7QueryError, match="FAIL_CLOSED"):
                uni7_http.get_json(oversized_url, timeout_secs=5.0)

        # 4. watcher._evm_json_rpc e _evm_json_rpc_batch: rejeita HTTP 302 e > 2 MiB.
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            _evm_json_rpc(redirect_url, "eth_blockNumber", [], timeout_secs=5.0)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            _evm_json_rpc(oversized_url, "eth_blockNumber", [], timeout_secs=5.0)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            _evm_json_rpc_batch(redirect_url, [("eth_blockNumber", [])], timeout_secs=5.0)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            _evm_json_rpc_batch(oversized_url, [("eth_blockNumber", [])], timeout_secs=5.0)

        # 5. Mesmo com httpx.Client injetado com follow_redirects=True, os 3 módulos bloqueiam 302.
        with httpx.Client(follow_redirects=True, timeout=5.0) as permissive_client:
            with HttpMcpTransport(redirect_url, client=permissive_client) as mcp_inj:
                with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                    mcp_inj.call_tool("juno_query_skill_registry", {})
            with HttpEvmRpcTransport(redirect_url, client=permissive_client) as evm_inj:
                with pytest.raises(JunoSkillMcpError, match="FAIL_CLOSED"):
                    evm_inj.eth_call("0x" + ("11" * 20), "0x1234")
            with UrllibUni7HttpTransport(client=permissive_client) as uni7_inj:
                with pytest.raises(Uni7QueryError, match="FAIL_CLOSED"):
                    uni7_inj.get_json(redirect_url, timeout_secs=5.0)
            with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
                _evm_json_rpc(
                    redirect_url, "eth_blockNumber", [], timeout_secs=5.0, client=permissive_client
                )
            with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
                _evm_json_rpc_batch(
                    redirect_url,
                    [("eth_blockNumber", [])],
                    timeout_secs=5.0,
                    client=permissive_client,
                )

        assert redirect_target_hits == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
