"""Ponto de entrada CLI canônico (`arkhe-anchor-relayer`) para ancoragem Arkhe -> Juno."""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import sys
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import (
    EXIT_CODE_OK,
    EXIT_CODE_USAGE,
    REJECTED_INDETERMINATE,
    REJECTED_INVALID_INPUT,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_RPC_UNAVAILABLE,
    RelayerRejectionError,
    resolve_exit_code,
)
from .juno_skill_mcp import canonical_jcs_bytes, strict_json_loads
from .ledger import RelayerLedgerPurgeReceipt, SqliteEffectLedger
from .messages_ptbr import (
    CLI_USAGE_ERROR,
    OPERATOR_MESSAGES_PTBR,
    REJECTED_UNKNOWN_ERROR,
    format_operator_message,
    localize_cli_usage_error,
)
from .relayer import JunoAnchorRelayer
from .transport import (
    DEFAULT_BROADCAST_MODE,
    DEFAULT_CHAIN_ID,
    DEFAULT_GAS,
    DEFAULT_JUNOD_BIN,
    DEFAULT_MAX_RETRIES,
    DEFAULT_NODE,
    DEFAULT_RETRY_BACKOFF_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    CommandRunner,
    EnvCommandRunner,
    FunctionalEvidencePayload,
    JunoReceiptAnchorClient,
    JunoRelayerConfig,
    build_xclock_heartbeat_payload,
)
from .trust import validate_axelar_trust_declaration
from .xclock_bridge import (
    DEFAULT_CAST_BIN,
    DEFAULT_EVM_PRIVATE_KEY_ENV,
    DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
    CastSafetyPlaneHeartbeatSink,
    EvmHeartbeatSinkConfig,
    SafetyPlaneHeartbeatAbi,
    SafetyPlaneHeartbeatSink,
    XClockHeartbeatBridge,
    XClockHeartbeatBridgeConfig,
)

DEFAULT_LCD_URL = "https://lcd.uni.junonetwork.io"
SUBCOMMANDS: frozenset[str] = frozenset(
    {"relay", "commit-prereg", "status", "health", "verify", "heartbeat", "purge-ledger"}
)
HttpGetFn = Callable[[str, float], dict[str, Any]]


class _CliUsageError(Exception):
    """Erro interno de uso/argumentos da CLI capturado para formatação consistente."""


class _CliArgumentParser(argparse.ArgumentParser):
    """Parser que levanta `_CliUsageError` em vez de encerrar o processo diretamente."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CliUsageError(message)


def build_purge_ledger_receipt_payload(
    *,
    ledger_path: str | Path,
    receipt: RelayerLedgerPurgeReceipt,
) -> dict[str, Any]:
    """Monta o payload determinístico do recibo de expurgo com `receipt_digest` SHA-256."""
    body: dict[str, Any] = {
        "ledger_path": unicodedata.normalize("NFC", str(ledger_path)),
        "purged_count": receipt.purged_effects,
        "preserved_non_terminal": receipt.preserved_non_terminal,
        "cutoff_epoch": receipt.cutoff_epoch,
        "executed_at_epoch": receipt.executed_at_epoch,
        "max_age_seconds": receipt.max_age_seconds,
    }
    canonical = canonical_jcs_bytes(body)
    receipt_digest = hashlib.sha256(canonical).hexdigest()
    return {
        **body,
        "receipt_digest": receipt_digest,
    }


def build_json_envelope(
    *,
    command: str,
    ok: bool,
    result: Mapping[str, Any] | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
) -> dict[str, Any]:
    """Constrói o envelope JSON canônico da CLI.

    Esquema:
    `{"ok": bool, "command": str, "result"?: ..., "error"?: {"code": str, "message": str}}`
    """
    envelope: dict[str, Any] = {"ok": ok, "command": command}
    if ok:
        envelope["result"] = dict(result) if result is not None else {}
    else:
        envelope["error"] = {
            "code": error_code or REJECTED_UNKNOWN_ERROR,
            "message": error_message or "",
        }
    return envelope


def format_cli_output(
    *,
    command: str,
    ok: bool,
    as_json: bool,
    result: Mapping[str, Any] | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    text_message: str | None = None,
) -> str:
    """Formata a saída da CLI no modo único (`json` ou `text`)."""
    if as_json:
        envelope = build_json_envelope(
            command=command,
            ok=ok,
            result=result,
            error_code=error_code,
            error_message=error_message,
        )
        return json.dumps(envelope, ensure_ascii=False, allow_nan=False)
    if ok:
        return text_message or format_operator_message("cli.ok.default", command=command)
    return format_operator_message(
        "cli.error.line",
        error_code=error_code or REJECTED_UNKNOWN_ERROR,
        error_message=error_message or "",
    )


def _emit_cli_output(
    *,
    command: str,
    ok: bool,
    as_json: bool,
    result: Mapping[str, Any] | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    text_message: str | None = None,
) -> None:
    rendered = format_cli_output(
        command=command,
        ok=ok,
        as_json=as_json,
        result=result,
        error_code=error_code,
        error_message=error_message,
        text_message=text_message,
    )
    stream = sys.stdout if (as_json or ok) else sys.stderr
    print(rendered, file=stream)


def _normalize_argv(raw_argv: Sequence[str]) -> tuple[list[str], str, bool]:
    """Normaliza argumentos legados sem subcomando de forma explícita.

    Retorna `(argv_normalizado, nome_comando_detectado, json_solicitado)`.
    """
    tokens = list(raw_argv)
    as_json = "--json" in tokens
    if not tokens:
        return [], "cli", as_json

    # Se `--json` foi passado antes do subcomando, move para depois para o subparser aceitar.
    first_non_json = next((tok for tok in tokens if tok != "--json"), None)
    if first_non_json is None:
        return tokens, "cli", True

    if first_non_json in ("-h", "--help"):
        return tokens, "cli", as_json

    if first_non_json in SUBCOMMANDS:
        canonical = "status" if first_non_json == "health" else first_non_json
        if tokens[0] == "--json":
            reordered = [tok for tok in tokens if tok != "--json"]
            reordered.append("--json")
            return reordered, canonical, True
        return tokens, canonical, as_json

    if "--validate-axelar-manifest" in tokens:
        return ["verify", *tokens], "verify", as_json

    return ["relay", *tokens], "relay", as_json


def _add_json_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        default=False,
        help=format_operator_message("cli.help.json"),
    )


def _add_relayer_transport_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--contract",
        default=os.environ.get("ARKHE_JUNO_CONTRACT"),
        help=format_operator_message("cli.help.contract"),
    )
    parser.add_argument(
        "--from-key",
        default=os.environ.get("ARKHE_JUNO_FROM_KEY"),
        help=format_operator_message("cli.help.from_key"),
    )
    parser.add_argument(
        "--chain-id",
        default=os.environ.get("ARKHE_JUNO_CHAIN_ID", DEFAULT_CHAIN_ID),
        help=format_operator_message("cli.help.chain_id", default=DEFAULT_CHAIN_ID),
    )
    parser.add_argument(
        "--node",
        default=os.environ.get("ARKHE_JUNO_NODE", DEFAULT_NODE),
        help=format_operator_message("cli.help.node", default=DEFAULT_NODE),
    )
    parser.add_argument(
        "--junod-bin",
        default=os.environ.get("ARKHE_JUNOD_BIN", DEFAULT_JUNOD_BIN),
        help=format_operator_message("cli.help.junod_bin", default=DEFAULT_JUNOD_BIN),
    )
    parser.add_argument(
        "--gas",
        default=DEFAULT_GAS,
        help=format_operator_message("cli.help.gas", default=DEFAULT_GAS),
    )
    parser.add_argument(
        "--broadcast-mode",
        default=DEFAULT_BROADCAST_MODE,
        help=format_operator_message("cli.help.broadcast_mode", default=DEFAULT_BROADCAST_MODE),
    )
    parser.add_argument(
        "--keyring-backend",
        default=os.environ.get("ARKHE_JUNO_KEYRING_BACKEND"),
        help=format_operator_message("cli.help.keyring_backend"),
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=format_operator_message("cli.help.max_retries", default=DEFAULT_MAX_RETRIES),
    )
    parser.add_argument(
        "--retry-backoff-seconds",
        type=float,
        default=DEFAULT_RETRY_BACKOFF_SECONDS,
        help=format_operator_message(
            "cli.help.retry_backoff_seconds", default=DEFAULT_RETRY_BACKOFF_SECONDS
        ),
    )
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=format_operator_message("cli.help.timeout_seconds", default=DEFAULT_TIMEOUT_SECONDS),
    )


def _build_arg_parser() -> _CliArgumentParser:
    parser = _CliArgumentParser(
        prog="arkhe-anchor-relayer",
        description=format_operator_message("cli.help.description"),
    )
    _add_json_option(parser)
    subparsers = parser.add_subparsers(
        dest="command", metavar="{relay,commit-prereg,status,verify,heartbeat,purge-ledger}"
    )

    # Subcomando `relay`
    relay_parser = subparsers.add_parser(
        "relay",
        help=format_operator_message("cli.help.relay"),
    )
    _add_json_option(relay_parser)
    _add_relayer_transport_options(relay_parser)
    relay_parser.add_argument(
        "--source-chain",
        default=os.environ.get("ARKHE_SOURCE_CHAIN"),
        help=format_operator_message("cli.help.source_chain"),
    )
    relay_parser.add_argument(
        "--receipt-hash",
        default=None,
        help=format_operator_message("cli.help.receipt_hash"),
    )
    relay_parser.add_argument(
        "--timestamp",
        type=int,
        default=None,
        help=format_operator_message("cli.help.timestamp"),
    )
    relay_parser.add_argument(
        "--emitter-address",
        default=os.environ.get("ARKHE_EMITTER_ADDRESS"),
        help=format_operator_message("cli.help.emitter_address"),
    )
    relay_parser.add_argument(
        "--signature",
        default=None,
        help=format_operator_message("cli.help.signature"),
    )
    relay_parser.add_argument(
        "--functional-evidence",
        default=None,
        help=format_operator_message("cli.help.functional_evidence"),
    )
    relay_parser.add_argument(
        "--strict-low-s",
        action="store_true",
        default=False,
        help=format_operator_message("cli.help.strict_low_s"),
    )

    # Subcomando `commit-prereg`
    commit_prereg_parser = subparsers.add_parser(
        "commit-prereg",
        help=format_operator_message("cli.help.commit_prereg"),
    )
    _add_json_option(commit_prereg_parser)
    _add_relayer_transport_options(commit_prereg_parser)
    commit_prereg_parser.add_argument(
        "--prereg-id",
        default=None,
        help=format_operator_message("cli.help.prereg_id"),
    )
    commit_prereg_parser.add_argument(
        "--protocol-hash",
        default=None,
        help=format_operator_message("cli.help.protocol_hash"),
    )
    commit_prereg_parser.add_argument(
        "--seed-count",
        type=int,
        default=None,
        help=format_operator_message("cli.help.seed_count"),
    )

    # Subcomando `status` (alias `health`)
    status_parser = subparsers.add_parser(
        "status",
        aliases=["health"],
        help=format_operator_message("cli.help.status"),
    )
    _add_json_option(status_parser)
    status_parser.add_argument(
        "--contract",
        default=os.environ.get("ARKHE_JUNO_CONTRACT"),
        help=format_operator_message("cli.help.contract"),
    )
    status_parser.add_argument(
        "--xclock-contract",
        default=os.environ.get("ARKHE_XCLOCK_CONTRACT"),
        help=(
            "Endereço do contrato CosmWasm xclock-heartbeat-supervisor na Juno para "
            "consulta somente leitura de vivacidade (env: ARKHE_XCLOCK_CONTRACT)."
        ),
    )
    status_parser.add_argument(
        "--lcd-url",
        default=os.environ.get("ARKHE_JUNO_LCD_URL", DEFAULT_LCD_URL),
        help=format_operator_message("cli.help.lcd_url", default=DEFAULT_LCD_URL),
    )
    status_parser.add_argument(
        "--node",
        default=os.environ.get("ARKHE_JUNO_NODE", DEFAULT_NODE),
        help=format_operator_message("cli.help.node", default=DEFAULT_NODE),
    )
    status_parser.add_argument(
        "--chain-id",
        default=os.environ.get("ARKHE_JUNO_CHAIN_ID", DEFAULT_CHAIN_ID),
        help=format_operator_message("cli.help.chain_id", default=DEFAULT_CHAIN_ID),
    )
    status_parser.add_argument(
        "--receipt-hash",
        default=None,
        help=format_operator_message("cli.help.status_receipt_hash"),
    )
    status_parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=format_operator_message(
            "cli.help.status_timeout_seconds", default=DEFAULT_TIMEOUT_SECONDS
        ),
    )

    # Subcomando `verify`
    verify_parser = subparsers.add_parser(
        "verify",
        help=format_operator_message("cli.help.verify"),
    )
    _add_json_option(verify_parser)
    verify_parser.add_argument(
        "--manifest",
        "--validate-axelar-manifest",
        dest="manifest",
        type=Path,
        default=None,
        help=format_operator_message("cli.help.manifest"),
    )

    # Subcomando `heartbeat`
    heartbeat_parser = subparsers.add_parser(
        "heartbeat",
        help=format_operator_message("cli.help.heartbeat"),
    )
    _add_json_option(heartbeat_parser)
    heartbeat_parser.add_argument(
        "--xclock-contract",
        default=os.environ.get("ARKHE_XCLOCK_CONTRACT"),
        help=format_operator_message("cli.help.heartbeat_xclock_contract"),
    )
    heartbeat_parser.add_argument(
        "--safety-plane",
        default=os.environ.get("ARKHE_SAFETY_PLANE_ADDRESS"),
        help=format_operator_message("cli.help.heartbeat_safety_plane"),
    )
    heartbeat_parser.add_argument(
        "--lcd-url",
        default=os.environ.get("ARKHE_JUNO_LCD_URL", DEFAULT_LCD_URL),
        help=format_operator_message("cli.help.lcd_url", default=DEFAULT_LCD_URL),
    )
    heartbeat_parser.add_argument(
        "--fallback-node",
        dest="fallback_nodes",
        action="append",
        default=[],
        help=format_operator_message("cli.help.heartbeat_fallback_node"),
    )
    heartbeat_parser.add_argument(
        "--safety-plane-abi",
        type=Path,
        default=None,
        help=format_operator_message("cli.help.heartbeat_safety_plane_abi"),
    )
    heartbeat_parser.add_argument(
        "--once",
        action="store_true",
        default=False,
        help=format_operator_message("cli.help.heartbeat_once"),
    )
    heartbeat_parser.add_argument(
        "--interval-seconds",
        type=float,
        default=DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
        help=format_operator_message(
            "cli.help.heartbeat_interval_seconds",
            default=DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
        ),
    )
    heartbeat_parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=format_operator_message(
            "cli.help.status_timeout_seconds", default=DEFAULT_TIMEOUT_SECONDS
        ),
    )
    heartbeat_parser.add_argument(
        "--last-relayed-height",
        type=int,
        default=0,
        help=format_operator_message("cli.help.heartbeat_last_relayed_height"),
    )
    heartbeat_parser.add_argument(
        "--last-relayed-timestamp",
        type=int,
        default=0,
        help=format_operator_message("cli.help.heartbeat_last_relayed_timestamp"),
    )
    heartbeat_parser.add_argument(
        "--evm-rpc-url",
        default=os.environ.get("ARKHE_EVM_RPC_URL"),
        help=format_operator_message("cli.help.heartbeat_evm_rpc_url"),
    )
    heartbeat_parser.add_argument(
        "--evm-fallback-rpc",
        dest="evm_fallback_rpcs",
        action="append",
        default=[],
        help=format_operator_message("cli.help.heartbeat_evm_fallback_rpc"),
    )
    heartbeat_parser.add_argument(
        "--evm-private-key-env",
        default=os.environ.get("ARKHE_EVM_PRIVATE_KEY_ENV", DEFAULT_EVM_PRIVATE_KEY_ENV),
        help=format_operator_message(
            "cli.help.heartbeat_evm_private_key_env",
            default=DEFAULT_EVM_PRIVATE_KEY_ENV,
        ),
    )
    heartbeat_parser.add_argument(
        "--evm-account",
        default=os.environ.get("ARKHE_EVM_ACCOUNT"),
        help=format_operator_message("cli.help.heartbeat_evm_account"),
    )
    heartbeat_parser.add_argument(
        "--cast-bin",
        default=os.environ.get("ARKHE_CAST_BIN", DEFAULT_CAST_BIN),
        help=format_operator_message("cli.help.heartbeat_cast_bin", default=DEFAULT_CAST_BIN),
    )
    heartbeat_parser.add_argument(
        "--evm-timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=format_operator_message(
            "cli.help.heartbeat_evm_timeout_seconds", default=DEFAULT_TIMEOUT_SECONDS
        ),
    )

    # Subcomando `purge-ledger`
    purge_ledger_parser = subparsers.add_parser(
        "purge-ledger",
        help=format_operator_message("cli.help.purge_ledger"),
    )
    _add_json_option(purge_ledger_parser)
    purge_ledger_parser.add_argument(
        "--ledger-path",
        default=os.environ.get("ARKHE_JUNO_LEDGER_PATH"),
        help=format_operator_message("cli.help.ledger_path"),
    )
    purge_ledger_parser.add_argument(
        "--max-age-seconds",
        type=float,
        default=None,
        help=format_operator_message("cli.help.max_age_seconds"),
    )

    return parser


class _StderrHandler(logging.StreamHandler[Any]):
    """Handler de log vinculado dinamicamente ao `sys.stderr` ativo (nunca polui `stdout`)."""

    def emit(self, record: logging.LogRecord) -> None:
        self.stream = sys.stderr
        super().emit(record)


def _configure_cli_logger() -> logging.Logger:
    """Garante que logs operacionais do relayer sejam emitidos exclusivamente em `stderr`."""
    logger = logging.getLogger("arkhe.juno_relayer")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not any(isinstance(h, _StderrHandler) for h in logger.handlers):
        handler = _StderrHandler()
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
        logger.addHandler(handler)
    return logger


def _handle_verify(args: argparse.Namespace, *, as_json: bool) -> int:
    if args.manifest is None:
        _emit_cli_output(
            command="verify",
            ok=False,
            as_json=as_json,
            error_code=CLI_USAGE_ERROR,
            error_message=format_operator_message("cli.verify.missing_manifest"),
        )
        return EXIT_CODE_USAGE

    try:
        raw_text = args.manifest.read_text(encoding="utf-8")
        manifest = strict_json_loads(raw_text)
        validate_axelar_trust_declaration(manifest)
    except FileNotFoundError as exc:
        _emit_cli_output(
            command="verify",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=format_operator_message(
                "cli.verify.manifest_not_found", path=args.manifest
            ),
        )
        return resolve_exit_code(exc)
    except json.JSONDecodeError as exc:
        _emit_cli_output(
            command="verify",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=format_operator_message(
                "cli.verify.manifest_invalid_json",
                lineno=exc.lineno,
                colno=exc.colno,
            ),
        )
        return resolve_exit_code(exc)
    except Exception as exc:
        _emit_cli_output(
            command="verify",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_TRUST_DECLARATION,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)

    _emit_cli_output(
        command="verify",
        ok=True,
        as_json=as_json,
        result={"manifest": str(args.manifest), "valid": True},
        text_message=format_operator_message("cli.verify.ok", manifest=args.manifest),
    )
    return EXIT_CODE_OK


def _handle_status(
    args: argparse.Namespace,
    *,
    as_json: bool,
    runner: CommandRunner | None,
    http_get: HttpGetFn | None,
    logger: logging.Logger,
) -> int:
    contract_address = args.contract.strip() if isinstance(args.contract, str) else ""
    xclock_contract = args.xclock_contract.strip() if isinstance(args.xclock_contract, str) else ""
    if not contract_address and not xclock_contract:
        _emit_cli_output(
            command="status",
            ok=False,
            as_json=as_json,
            error_code=CLI_USAGE_ERROR,
            error_message=format_operator_message("cli.status.missing_contract"),
        )
        return EXIT_CODE_USAGE
    if args.timeout_seconds <= 0:
        _emit_cli_output(
            command="status",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=format_operator_message("cli.status.invalid_timeout"),
        )
        return resolve_exit_code(REJECTED_INVALID_INPUT)

    if contract_address:
        logger.info(
            OPERATOR_MESSAGES_PTBR["cli.status.querying_log"],
            contract_address,
            args.lcd_url,
            args.chain_id,
        )
    if xclock_contract:
        logger.info(
            "Consultando supervisor x/clock v2 (%s) em %s (chain_id=%s).",
            xclock_contract,
            args.lcd_url,
            args.chain_id,
        )

    client = JunoReceiptAnchorClient(
        lcd_url=args.lcd_url,
        rpc_url=args.node,
        contract_address=contract_address or xclock_contract,
        chain_id=args.chain_id,
        timeout_secs=args.timeout_seconds,
        http_get=http_get,
        runner=runner,
    )
    anchor_state: dict[str, Any] | None = None
    heartbeat_payload: dict[str, Any] | None = None
    try:
        result_data: dict[str, Any] = {"chain_id": args.chain_id}
        if contract_address:
            anchor_state = client.query_anchor_state()
            result_data["contract"] = contract_address
            result_data["anchor_state"] = anchor_state
            if args.receipt_hash:
                result_data["receipt"] = client.query_receipt(args.receipt_hash)
        if xclock_contract:
            envelope = client.query_liveness_envelope(contract_address=xclock_contract)
            capability = client.query_jail_recovery_capability(contract_address=xclock_contract)
            heartbeat_payload = build_xclock_heartbeat_payload(envelope, capability)
            result_data["xclock_contract"] = xclock_contract
            result_data["juno_height"] = heartbeat_payload["juno_height"]
            result_data["juno_timestamp"] = heartbeat_payload["juno_timestamp"]
            result_data["proof_hash"] = heartbeat_payload["proof_hash"]
            result_data["decision_code"] = heartbeat_payload["decision_code"]
            result_data["xclock"] = {
                "contract": xclock_contract,
                "liveness_envelope": envelope.to_dict(),
                "jail_recovery_capability": capability.to_dict(),
                "heartbeat_payload": heartbeat_payload,
            }
    except RelayerRejectionError as exc:
        logger.error(
            OPERATOR_MESSAGES_PTBR["cli.status.query_failed_log"],
            exc.reason_code,
            exc.detail,
        )
        _emit_cli_output(
            command="status",
            ok=False,
            as_json=as_json,
            error_code=exc.reason_code,
            error_message=exc.detail,
        )
        return resolve_exit_code(exc)
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.status.invalid_response_log"], exc)
        _emit_cli_output(
            command="status",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)
    except Exception as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.status.transport_error_log"], exc)
        _emit_cli_output(
            command="status",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_RPC_UNAVAILABLE,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)

    if heartbeat_payload is not None and anchor_state is None:
        text_message = (
            f"OK: status x/clock ({xclock_contract}): "
            f"decision_code={heartbeat_payload['decision_code']} "
            f"juno_height={heartbeat_payload['juno_height']} "
            f"juno_timestamp={heartbeat_payload['juno_timestamp']} "
            f"proof_hash={heartbeat_payload['proof_hash']}"
        )
    elif heartbeat_payload is not None:
        text_message = (
            f"{format_operator_message('cli.status.ok', contract=contract_address, anchor_state=anchor_state)} "
            f"| x/clock ({xclock_contract}): decision_code={heartbeat_payload['decision_code']}"
        )
    else:
        text_message = format_operator_message(
            "cli.status.ok", contract=contract_address, anchor_state=anchor_state
        )

    _emit_cli_output(
        command="status",
        ok=True,
        as_json=as_json,
        result=result_data,
        text_message=text_message,
    )
    return EXIT_CODE_OK


def _parse_functional_evidence_arg(raw_value: str) -> FunctionalEvidencePayload:
    """Lê e valida `--functional-evidence` (caminho JSON ou string JSON) em modo fail-closed."""
    stripped = raw_value.strip()
    if not stripped:
        raise ValueError(format_operator_message("cli.relay.functional_evidence_empty"))

    parsed: Any
    if stripped.startswith("{"):
        try:
            parsed = strict_json_loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(
                format_operator_message(
                    "cli.relay.functional_evidence_invalid_json",
                    lineno=exc.lineno,
                    colno=exc.colno,
                )
            ) from exc
    else:
        candidate_path = Path(stripped)
        if candidate_path.is_file():
            raw_text = candidate_path.read_text(encoding="utf-8")
            try:
                parsed = strict_json_loads(raw_text)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    format_operator_message(
                        "cli.relay.functional_evidence_invalid_json",
                        lineno=exc.lineno,
                        colno=exc.colno,
                    )
                ) from exc
        else:
            try:
                parsed = strict_json_loads(stripped)
            except json.JSONDecodeError as exc:
                raise FileNotFoundError(
                    format_operator_message(
                        "cli.relay.functional_evidence_not_found", path=stripped
                    )
                ) from exc

    if not isinstance(parsed, Mapping):
        raise ValueError(format_operator_message("cli.relay.functional_evidence_not_object"))

    allowed_keys = {"evidence_digest", "provenance", "tau_label", "prereg_id"}
    extra_keys = sorted(set(parsed.keys()) - allowed_keys)
    if extra_keys:
        raise ValueError(
            format_operator_message(
                "cli.relay.functional_evidence_extra_keys",
                keys=", ".join(str(key) for key in extra_keys),
            )
        )
    missing_keys = [key for key in sorted(allowed_keys) if key not in parsed]
    if missing_keys:
        raise ValueError(
            format_operator_message(
                "cli.relay.functional_evidence_missing_keys",
                keys=", ".join(missing_keys),
            )
        )

    return FunctionalEvidencePayload(
        evidence_digest=parsed["evidence_digest"],
        provenance=parsed["provenance"],
        tau_label=parsed["tau_label"],
        prereg_id=parsed["prereg_id"],
    )


def _handle_commit_prereg(
    args: argparse.Namespace,
    *,
    as_json: bool,
    runner: CommandRunner | None,
    logger: logging.Logger,
) -> int:
    missing = [
        flag
        for flag, value in (
            ("--contract", args.contract),
            ("--from-key", args.from_key),
            ("--prereg-id", args.prereg_id),
            ("--protocol-hash", args.protocol_hash),
            ("--seed-count", args.seed_count),
        )
        if value is None or (isinstance(value, str) and not value.strip())
    ]
    if missing:
        _emit_cli_output(
            command="commit-prereg",
            ok=False,
            as_json=as_json,
            error_code=CLI_USAGE_ERROR,
            error_message=format_operator_message(
                "cli.commit_prereg.missing_args", flags=", ".join(missing)
            ),
        )
        return EXIT_CODE_USAGE

    try:
        config = JunoRelayerConfig(
            contract_address=args.contract,
            from_key=args.from_key,
            chain_id=args.chain_id,
            node=args.node,
            junod_bin=args.junod_bin,
            gas=args.gas,
            broadcast_mode=args.broadcast_mode,
            keyring_backend=args.keyring_backend,
            max_retries=args.max_retries,
            retry_backoff_seconds=args.retry_backoff_seconds,
            timeout_seconds=args.timeout_seconds,
        )
    except ValueError as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.commit_prereg.invalid_config_log"], exc)
        _emit_cli_output(
            command="commit-prereg",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)

    relayer = JunoAnchorRelayer(config, runner=runner, logger=logger)
    try:
        ok = relayer.commit_prereg(
            prereg_id=args.prereg_id,
            protocol_hash=args.protocol_hash,
            seed_count=args.seed_count,
        )
    except Exception as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.commit_prereg.exception_log"], args.prereg_id, exc)
        code = (
            exc.reason_code
            if isinstance(exc, RelayerRejectionError)
            else REJECTED_INVALID_INPUT
            if isinstance(exc, (ValueError, TypeError))
            else REJECTED_RPC_UNAVAILABLE
        )
        _emit_cli_output(
            command="commit-prereg",
            ok=False,
            as_json=as_json,
            error_code=code,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)

    if ok:
        prereg_id_clean = args.prereg_id.strip()
        result_payload: dict[str, Any] = {
            "status": "COMMITTED",
            "contract": args.contract,
            "prereg_id": prereg_id_clean,
            "protocol_hash": args.protocol_hash.strip(),
            "seed_count": args.seed_count,
            "chain_id": args.chain_id,
        }
        if relayer.last_tx_hash:
            result_payload["tx_hash"] = relayer.last_tx_hash
        _emit_cli_output(
            command="commit-prereg",
            ok=True,
            as_json=as_json,
            result=result_payload,
            text_message=format_operator_message(
                "cli.commit_prereg.ok", prereg_id=prereg_id_clean, chain_id=args.chain_id
            ),
        )
        return EXIT_CODE_OK

    reason_code = relayer.last_rejection_code or REJECTED_RPC_UNAVAILABLE
    error_detail = relayer.last_error_detail or format_operator_message("cli.commit_prereg.failed")
    _emit_cli_output(
        command="commit-prereg",
        ok=False,
        as_json=as_json,
        error_code=reason_code,
        error_message=error_detail,
    )
    return resolve_exit_code(reason_code)


def _handle_relay(
    args: argparse.Namespace,
    *,
    as_json: bool,
    runner: CommandRunner | None,
    logger: logging.Logger,
) -> int:
    missing = [
        flag
        for flag, value in (
            ("--contract", args.contract),
            ("--from-key", args.from_key),
            ("--source-chain", args.source_chain),
            ("--receipt-hash", args.receipt_hash),
            ("--timestamp", args.timestamp),
        )
        if value is None or (isinstance(value, str) and not value.strip())
    ]
    if missing:
        _emit_cli_output(
            command="relay",
            ok=False,
            as_json=as_json,
            error_code=CLI_USAGE_ERROR,
            error_message=format_operator_message(
                "cli.relay.missing_args", flags=", ".join(missing)
            ),
        )
        return EXIT_CODE_USAGE

    try:
        config = JunoRelayerConfig(
            contract_address=args.contract,
            from_key=args.from_key,
            chain_id=args.chain_id,
            node=args.node,
            junod_bin=args.junod_bin,
            gas=args.gas,
            broadcast_mode=args.broadcast_mode,
            keyring_backend=args.keyring_backend,
            max_retries=args.max_retries,
            retry_backoff_seconds=args.retry_backoff_seconds,
            timeout_seconds=args.timeout_seconds,
            normalize_signature=not args.strict_low_s,
        )
    except ValueError as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.relay.invalid_config_log"], exc)
        _emit_cli_output(
            command="relay",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)

    functional_evidence: FunctionalEvidencePayload | None = None
    if args.functional_evidence is not None:
        try:
            functional_evidence = _parse_functional_evidence_arg(args.functional_evidence)
        except (FileNotFoundError, ValueError, TypeError, json.JSONDecodeError) as exc:
            logger.error(OPERATOR_MESSAGES_PTBR["cli.relay.functional_evidence_invalid_log"], exc)
            _emit_cli_output(
                command="relay",
                ok=False,
                as_json=as_json,
                error_code=REJECTED_INVALID_INPUT,
                error_message=str(exc),
            )
            return resolve_exit_code(exc)

    relayer = JunoAnchorRelayer(config, runner=runner, logger=logger)
    try:
        ok = relayer.anchor_receipt(
            source_chain=args.source_chain,
            receipt_hash=args.receipt_hash,
            timestamp=args.timestamp,
            emitter_address=args.emitter_address,
            signature=args.signature,
            functional_evidence=functional_evidence,
        )
    except Exception as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.relay.exception_log"], args.receipt_hash, exc)
        code = (
            exc.reason_code
            if isinstance(exc, RelayerRejectionError)
            else REJECTED_INVALID_INPUT
            if isinstance(exc, (ValueError, TypeError))
            else REJECTED_RPC_UNAVAILABLE
        )
        _emit_cli_output(
            command="relay",
            ok=False,
            as_json=as_json,
            error_code=code,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)

    if ok:
        result_payload: dict[str, Any] = {
            "status": "ANCHORED",
            "contract": args.contract,
            "source_chain": args.source_chain,
            "receipt_hash": args.receipt_hash,
            "timestamp": args.timestamp,
            "chain_id": args.chain_id,
        }
        if functional_evidence is not None:
            result_payload["functional_evidence"] = functional_evidence.to_dict()
        if relayer.last_tx_hash:
            result_payload["tx_hash"] = relayer.last_tx_hash
        _emit_cli_output(
            command="relay",
            ok=True,
            as_json=as_json,
            result=result_payload,
            text_message=format_operator_message(
                "cli.relay.ok", receipt_hash=args.receipt_hash, chain_id=args.chain_id
            ),
        )
        return EXIT_CODE_OK

    reason_code = relayer.last_rejection_code or REJECTED_RPC_UNAVAILABLE
    error_detail = relayer.last_error_detail or format_operator_message("cli.relay.anchor_failed")
    _emit_cli_output(
        command="relay",
        ok=False,
        as_json=as_json,
        error_code=reason_code,
        error_message=error_detail,
    )
    return resolve_exit_code(reason_code)


def _handle_heartbeat(
    args: argparse.Namespace,
    *,
    as_json: bool,
    runner: CommandRunner | EnvCommandRunner | None,
    http_get: HttpGetFn | None,
    heartbeat_sink: SafetyPlaneHeartbeatSink | None,
    safety_plane_abi: SafetyPlaneHeartbeatAbi | None,
    logger: logging.Logger,
) -> int:
    missing = [
        flag
        for flag, value in (
            ("--xclock-contract", args.xclock_contract),
            ("--safety-plane", args.safety_plane),
        )
        if value is None or (isinstance(value, str) and not value.strip())
    ]
    if missing:
        _emit_cli_output(
            command="heartbeat",
            ok=False,
            as_json=as_json,
            error_code=CLI_USAGE_ERROR,
            error_message=format_operator_message(
                "cli.heartbeat.missing_args", flags=", ".join(missing)
            ),
        )
        return EXIT_CODE_USAGE

    resolved_sink: SafetyPlaneHeartbeatSink
    if heartbeat_sink is not None:
        resolved_sink = heartbeat_sink
    else:
        evm_rpc_url = args.evm_rpc_url.strip() if isinstance(args.evm_rpc_url, str) else ""
        if not evm_rpc_url:
            _emit_cli_output(
                command="heartbeat",
                ok=False,
                as_json=as_json,
                error_code=REJECTED_INVALID_INPUT,
                error_message=format_operator_message("cli.heartbeat.missing_evm_rpc"),
            )
            return resolve_exit_code(REJECTED_INVALID_INPUT)
        try:
            evm_sink_config = EvmHeartbeatSinkConfig(
                rpc_url=evm_rpc_url,
                fallback_rpc_urls=tuple(args.evm_fallback_rpcs or ()),
                cast_bin=args.cast_bin,
                private_key_env=args.evm_private_key_env,
                account=args.evm_account,
                timeout_seconds=args.evm_timeout_seconds,
            )
            resolved_sink = CastSafetyPlaneHeartbeatSink(
                evm_sink_config,
                runner=runner,
                logger=logger,
            )
        except (RelayerRejectionError, ValueError, TypeError) as exc:
            error_code = (
                exc.reason_code
                if isinstance(exc, RelayerRejectionError)
                else REJECTED_INVALID_INPUT
            )
            logger.error(OPERATOR_MESSAGES_PTBR["cli.heartbeat.invalid_config_log"], exc)
            _emit_cli_output(
                command="heartbeat",
                ok=False,
                as_json=as_json,
                error_code=error_code,
                error_message=str(exc),
            )
            return resolve_exit_code(error_code)

    try:
        config = XClockHeartbeatBridgeConfig(
            xclock_contract=args.xclock_contract,
            safety_plane_address=args.safety_plane,
            lcd_url=args.lcd_url,
            fallback_nodes=tuple(args.fallback_nodes or ()),
            timeout_secs=args.timeout_seconds,
            safety_plane_abi_path=args.safety_plane_abi,
            initial_relayed_height=args.last_relayed_height,
            initial_relayed_timestamp=args.last_relayed_timestamp,
        )
        bridge = XClockHeartbeatBridge(
            config,
            sink=resolved_sink,
            abi=safety_plane_abi,
            http_get=http_get,
            logger=logger,
        )
    except (ValueError, TypeError, FileNotFoundError, json.JSONDecodeError) as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.heartbeat.invalid_config_log"], exc)
        _emit_cli_output(
            command="heartbeat",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=str(exc),
        )
        return resolve_exit_code(exc)

    logger.info(
        OPERATOR_MESSAGES_PTBR["cli.heartbeat.querying_log"],
        config.xclock_contract,
        config.safety_plane_address,
        config.lcd_url,
    )

    try:
        result = bridge.run_loop(
            once=bool(args.once),
            interval_seconds=args.interval_seconds,
        )
    except Exception as exc:
        code = exc.reason_code if isinstance(exc, RelayerRejectionError) else REJECTED_INDETERMINATE
        logger.error(
            OPERATOR_MESSAGES_PTBR["cli.heartbeat.rejected_log"],
            code,
            exc,
        )
        _emit_cli_output(
            command="heartbeat",
            ok=False,
            as_json=as_json,
            error_code=code,
            error_message=str(exc),
        )
        return resolve_exit_code(code)

    if result.ok:
        _emit_cli_output(
            command="heartbeat",
            ok=True,
            as_json=as_json,
            result=result.to_dict(),
            text_message=format_operator_message(
                "cli.heartbeat.ok",
                juno_height=result.juno_height,
                juno_timestamp=result.juno_timestamp,
                tx_hash=result.tx_hash or "",
            ),
        )
        return EXIT_CODE_OK

    reason_text = result.reason or "Vivacidade x/clock v2 indeterminada."
    logger.error(
        OPERATOR_MESSAGES_PTBR["cli.heartbeat.rejected_log"],
        result.decision_code,
        reason_text,
    )
    _emit_cli_output(
        command="heartbeat",
        ok=False,
        as_json=as_json,
        error_code=result.decision_code,
        error_message=reason_text,
    )
    return resolve_exit_code(result.decision_code)


def _handle_purge_ledger(
    args: argparse.Namespace,
    *,
    as_json: bool,
    logger: logging.Logger,
) -> int:
    """Executa expurgo transacional de efeitos `CONFIRMED` expirados no ledger SQLite."""
    missing = [
        flag
        for flag, value in (
            ("--ledger-path", args.ledger_path),
            ("--max-age-seconds", args.max_age_seconds),
        )
        if value is None or (isinstance(value, str) and not value.strip())
    ]
    if missing:
        _emit_cli_output(
            command="purge-ledger",
            ok=False,
            as_json=as_json,
            error_code=CLI_USAGE_ERROR,
            error_message=format_operator_message(
                "cli.purge_ledger.missing_args", flags=", ".join(missing)
            ),
        )
        return EXIT_CODE_USAGE

    raw_path = str(args.ledger_path).strip()
    ledger_path = Path(raw_path)
    if raw_path == ":memory:" or not ledger_path.is_file():
        _emit_cli_output(
            command="purge-ledger",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=format_operator_message(
                "cli.purge_ledger.invalid_ledger_path", path=raw_path
            ),
        )
        return resolve_exit_code(REJECTED_INVALID_INPUT)

    max_age_seconds = args.max_age_seconds
    if (
        isinstance(max_age_seconds, bool)
        or not isinstance(max_age_seconds, (int, float))
        or not math.isfinite(max_age_seconds)
        or max_age_seconds <= 0.0
    ):
        _emit_cli_output(
            command="purge-ledger",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=format_operator_message("cli.purge_ledger.invalid_max_age"),
        )
        return resolve_exit_code(REJECTED_INVALID_INPUT)

    try:
        with SqliteEffectLedger(ledger_path) as ledger:
            receipt = ledger.purge_expired_terminal(max_age_seconds=float(max_age_seconds))
    except Exception as exc:
        logger.error(OPERATOR_MESSAGES_PTBR["cli.purge_ledger.failed_log"], raw_path, exc)
        _emit_cli_output(
            command="purge-ledger",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message=str(exc),
        )
        return resolve_exit_code(REJECTED_INVALID_INPUT)

    result_payload = build_purge_ledger_receipt_payload(
        ledger_path=ledger_path,
        receipt=receipt,
    )
    _emit_cli_output(
        command="purge-ledger",
        ok=True,
        as_json=as_json,
        result=result_payload,
        text_message=format_operator_message("cli.purge_ledger.ok", **result_payload),
    )
    return EXIT_CODE_OK


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    runner: CommandRunner | EnvCommandRunner | None = None,
    http_get: HttpGetFn | None = None,
    heartbeat_sink: SafetyPlaneHeartbeatSink | None = None,
    safety_plane_abi: SafetyPlaneHeartbeatAbi | None = None,
) -> int:
    """Executa a CLI unificada `arkhe-anchor-relayer`."""
    logger = _configure_cli_logger()
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    normalized_argv, detected_command, as_json = _normalize_argv(raw_argv)
    parser = _build_arg_parser()

    if not normalized_argv:
        if as_json:
            _emit_cli_output(
                command="cli",
                ok=False,
                as_json=True,
                error_code=CLI_USAGE_ERROR,
                error_message=format_operator_message("cli.usage.missing_subcommand"),
            )
        else:
            parser.print_help(sys.stderr)
        return EXIT_CODE_USAGE

    try:
        args = parser.parse_args(normalized_argv)
    except _CliUsageError as exc:
        _emit_cli_output(
            command=detected_command,
            ok=False,
            as_json=as_json,
            error_code=CLI_USAGE_ERROR,
            error_message=localize_cli_usage_error(str(exc)),
        )
        return EXIT_CODE_USAGE
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else EXIT_CODE_OK

    as_json = bool(getattr(args, "as_json", as_json))
    command = "status" if args.command in ("status", "health") else str(args.command or "cli")

    if command == "verify":
        return _handle_verify(args, as_json=as_json)
    if command == "status":
        return _handle_status(
            args,
            as_json=as_json,
            runner=runner,
            http_get=http_get,
            logger=logger,
        )
    if command == "relay":
        return _handle_relay(
            args,
            as_json=as_json,
            runner=runner,
            logger=logger,
        )
    if command == "commit-prereg":
        return _handle_commit_prereg(
            args,
            as_json=as_json,
            runner=runner,
            logger=logger,
        )
    if command == "heartbeat":
        return _handle_heartbeat(
            args,
            as_json=as_json,
            runner=runner,
            http_get=http_get,
            heartbeat_sink=heartbeat_sink,
            safety_plane_abi=safety_plane_abi,
            logger=logger,
        )
    if command == "purge-ledger":
        return _handle_purge_ledger(
            args,
            as_json=as_json,
            logger=logger,
        )

    if as_json:
        _emit_cli_output(
            command="cli",
            ok=False,
            as_json=True,
            error_code=CLI_USAGE_ERROR,
            error_message=format_operator_message("cli.usage.missing_subcommand"),
        )
    else:
        parser.print_help(sys.stderr)
    return EXIT_CODE_USAGE


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada console script `arkhe-anchor-relayer`."""
    return run_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
