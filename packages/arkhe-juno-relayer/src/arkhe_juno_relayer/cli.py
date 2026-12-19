"""Ponto de entrada CLI canônico (`arkhe-anchor-relayer`) para ancoragem Arkhe -> Juno."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .errors import (
    EXIT_CODE_OK,
    EXIT_CODE_USAGE,
    EXIT_CODES,
    REJECTED_INVALID_INPUT,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_RPC_UNAVAILABLE,
    resolve_exit_code,
)
from .relayer import anchor_receipt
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
    JunoReceiptAnchorClient,
)
from .trust import validate_axelar_trust_declaration

DEFAULT_LCD_URL = "https://lcd.uni.junonetwork.io"
SUBCOMMANDS: frozenset[str] = frozenset({"relay", "status", "health", "verify"})
HttpGetFn = Callable[[str, float], dict[str, Any]]


class _CliUsageError(Exception):
    """Erro interno de uso/argumentos da CLI capturado para formatação consistente."""


class _CliArgumentParser(argparse.ArgumentParser):
    """Parser que levanta `_CliUsageError` em vez de encerrar o processo diretamente."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise _CliUsageError(message)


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
            "code": error_code or "REJECTED_UNKNOWN_ERROR",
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
        return json.dumps(envelope, ensure_ascii=False)
    if ok:
        return text_message or f"OK ({command})"
    return f"ERRO [{error_code or 'REJECTED_UNKNOWN_ERROR'}]: {error_message or ''}"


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
        help="Emite exclusivamente envelope JSON válido em stdout (logs vão para stderr).",
    )


def _build_arg_parser() -> _CliArgumentParser:
    parser = _CliArgumentParser(
        prog="arkhe-anchor-relayer",
        description=(
            "Relayer off-chain canônico de recibos EVM ActionGate para Juno ReceiptAnchor "
            "(x/feepay wallet_limit=100, --fees 0ujuno, padrão uni-7)."
        ),
    )
    _add_json_option(parser)
    subparsers = parser.add_subparsers(dest="command", metavar="{relay,status,verify}")

    # Subcomando `relay`
    relay_parser = subparsers.add_parser(
        "relay",
        help="Submete um recibo assinado ao contrato ReceiptAnchor na Juno via x/feepay.",
    )
    _add_json_option(relay_parser)
    relay_parser.add_argument(
        "--contract",
        default=os.environ.get("ARKHE_JUNO_CONTRACT"),
        help="Endereço do contrato ReceiptAnchor na Juno (env: ARKHE_JUNO_CONTRACT).",
    )
    relay_parser.add_argument(
        "--from-key",
        default=os.environ.get("ARKHE_JUNO_FROM_KEY"),
        help="Nome ou endereço da chave signatária no keyring (env: ARKHE_JUNO_FROM_KEY).",
    )
    relay_parser.add_argument(
        "--source-chain",
        default=os.environ.get("ARKHE_SOURCE_CHAIN"),
        help="Identificador da cadeia de origem do recibo (env: ARKHE_SOURCE_CHAIN).",
    )
    relay_parser.add_argument(
        "--receipt-hash",
        default=None,
        help="Hash criptográfico do recibo a ancorar.",
    )
    relay_parser.add_argument(
        "--timestamp",
        type=int,
        default=None,
        help="Timestamp Unix (inteiro) do recibo.",
    )
    relay_parser.add_argument(
        "--emitter-address",
        default=os.environ.get("ARKHE_EMITTER_ADDRESS"),
        help="Chave pública secp256k1 em hexadecimal do ActionGate emissor.",
    )
    relay_parser.add_argument(
        "--signature",
        default=None,
        help=(
            "Assinatura compacta ECDSA_SECP256K1 de 64 bytes (r || s, low-s) em "
            "base64 sobre sha256(f'{source_chain}:{receipt_hash}:{timestamp}')."
        ),
    )
    relay_parser.add_argument(
        "--chain-id",
        default=os.environ.get("ARKHE_JUNO_CHAIN_ID", DEFAULT_CHAIN_ID),
        help=f"Chain ID da Juno (padrão: {DEFAULT_CHAIN_ID}).",
    )
    relay_parser.add_argument(
        "--node",
        default=os.environ.get("ARKHE_JUNO_NODE", DEFAULT_NODE),
        help=f"Endpoint RPC da Juno (padrão: {DEFAULT_NODE}).",
    )
    relay_parser.add_argument(
        "--junod-bin",
        default=os.environ.get("ARKHE_JUNOD_BIN", DEFAULT_JUNOD_BIN),
        help=f"Binário CLI junod (padrão: {DEFAULT_JUNOD_BIN}).",
    )
    relay_parser.add_argument(
        "--gas",
        default=DEFAULT_GAS,
        help=f"Configuração de gas (padrão: {DEFAULT_GAS}).",
    )
    relay_parser.add_argument(
        "--broadcast-mode",
        default=DEFAULT_BROADCAST_MODE,
        help=f"Modo de broadcast da transação (padrão: {DEFAULT_BROADCAST_MODE}).",
    )
    relay_parser.add_argument(
        "--keyring-backend",
        default=os.environ.get("ARKHE_JUNO_KEYRING_BACKEND"),
        help="Backend de keyring opcional do junod.",
    )
    relay_parser.add_argument(
        "--max-retries",
        type=int,
        default=DEFAULT_MAX_RETRIES,
        help=f"Número máximo de retries para erros transitórios (padrão: {DEFAULT_MAX_RETRIES}).",
    )
    relay_parser.add_argument(
        "--retry-backoff-seconds",
        type=float,
        default=DEFAULT_RETRY_BACKOFF_SECONDS,
        help=f"Atraso base em segundos entre retries (padrão: {DEFAULT_RETRY_BACKOFF_SECONDS}).",
    )
    relay_parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Timeout por tentativa em segundos (padrão: {DEFAULT_TIMEOUT_SECONDS}).",
    )
    relay_parser.add_argument(
        "--strict-low-s",
        action="store_true",
        default=False,
        help=(
            "Rejeita assinaturas high-S antes do broadcast em vez de normalizá-las "
            "automaticamente para low-S."
        ),
    )

    # Subcomando `status` (alias `health`)
    status_parser = subparsers.add_parser(
        "status",
        aliases=["health"],
        help="Consulta o estado atual do contrato ReceiptAnchor (e opcionalmente um recibo).",
    )
    _add_json_option(status_parser)
    status_parser.add_argument(
        "--contract",
        default=os.environ.get("ARKHE_JUNO_CONTRACT"),
        help="Endereço do contrato ReceiptAnchor na Juno (env: ARKHE_JUNO_CONTRACT).",
    )
    status_parser.add_argument(
        "--lcd-url",
        default=os.environ.get("ARKHE_JUNO_LCD_URL", DEFAULT_LCD_URL),
        help=f"Endpoint LCD REST da Juno (padrão: {DEFAULT_LCD_URL}).",
    )
    status_parser.add_argument(
        "--node",
        default=os.environ.get("ARKHE_JUNO_NODE", DEFAULT_NODE),
        help=f"Endpoint RPC da Juno (padrão: {DEFAULT_NODE}).",
    )
    status_parser.add_argument(
        "--chain-id",
        default=os.environ.get("ARKHE_JUNO_CHAIN_ID", DEFAULT_CHAIN_ID),
        help=f"Chain ID da Juno (padrão: {DEFAULT_CHAIN_ID}).",
    )
    status_parser.add_argument(
        "--receipt-hash",
        default=None,
        help="Hash de recibo opcional para consultar via QueryMsg::GetReceipt.",
    )
    status_parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"Timeout da consulta em segundos (padrão: {DEFAULT_TIMEOUT_SECONDS}).",
    )

    # Subcomando `verify`
    verify_parser = subparsers.add_parser(
        "verify",
        help="Valida o manifesto JSON da declaração de confiança Axelar GMP.",
    )
    _add_json_option(verify_parser)
    verify_parser.add_argument(
        "--manifest",
        "--validate-axelar-manifest",
        dest="manifest",
        type=Path,
        default=None,
        help="Caminho do manifesto JSON da declaração de confiança Axelar (50 validadores, QV, 2/3).",
    )

    return parser


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    runner: CommandRunner | None = None,
    http_get: HttpGetFn | None = None,
) -> int:
    """Executa a CLI unificada `arkhe-anchor-relayer`."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    normalized_argv, detected_command, as_json = _normalize_argv(raw_argv)
    parser = _build_arg_parser()

    if not normalized_argv:
        if as_json:
            _emit_cli_output(
                command="cli",
                ok=False,
                as_json=True,
                error_code="CLI_USAGE_ERROR",
                error_message="Subcomando obrigatório: utilize relay, status ou verify.",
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
            error_code="CLI_USAGE_ERROR",
            error_message=str(exc),
        )
        return EXIT_CODE_USAGE
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_CODE_OK
        return code

    as_json = bool(getattr(args, "as_json", as_json))
    command = "status" if args.command in ("status", "health") else str(args.command or "cli")

    if command == "verify":
        if args.manifest is None:
            _emit_cli_output(
                command="verify",
                ok=False,
                as_json=as_json,
                error_code="CLI_USAGE_ERROR",
                error_message="--manifest é obrigatório para o subcomando verify.",
            )
            return EXIT_CODE_USAGE
        try:
            manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
            validate_axelar_trust_declaration(manifest)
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
            text_message=(
                f"OK: manifesto Axelar validado ({args.manifest}): "
                "50 validadores, votação quadrática, limiar 2/3, x/feepay wallet_limit=100."
            ),
        )
        return EXIT_CODE_OK

    if command == "status":
        if not args.contract:
            _emit_cli_output(
                command="status",
                ok=False,
                as_json=as_json,
                error_code="CLI_USAGE_ERROR",
                error_message="--contract é obrigatório para o subcomando status.",
            )
            return EXIT_CODE_USAGE
        client = JunoReceiptAnchorClient(
            lcd_url=args.lcd_url,
            rpc_url=args.node,
            contract_address=args.contract,
            chain_id=args.chain_id,
            timeout_secs=args.timeout_seconds,
            http_get=http_get,
            runner=runner,
        )
        try:
            anchor_state = client.query_anchor_state()
            result_data: dict[str, Any] = {
                "contract": args.contract,
                "chain_id": args.chain_id,
                "anchor_state": anchor_state,
            }
            if args.receipt_hash:
                result_data["receipt"] = client.query_receipt(args.receipt_hash)
        except Exception as exc:
            _emit_cli_output(
                command="status",
                ok=False,
                as_json=as_json,
                error_code=REJECTED_RPC_UNAVAILABLE,
                error_message=str(exc),
            )
            return resolve_exit_code(exc)
        _emit_cli_output(
            command="status",
            ok=True,
            as_json=as_json,
            result=result_data,
            text_message=f"OK: status ReceiptAnchor ({args.contract}): {anchor_state}",
        )
        return EXIT_CODE_OK

    if command == "relay":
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
                error_code="CLI_USAGE_ERROR",
                error_message=f"Argumentos obrigatórios ausentes para relay: {', '.join(missing)}.",
            )
            return EXIT_CODE_USAGE
        ok = anchor_receipt(
            contract_address=args.contract,
            from_key=args.from_key,
            source_chain=args.source_chain,
            receipt_hash=args.receipt_hash,
            timestamp=args.timestamp,
            emitter_address=args.emitter_address,
            signature=args.signature,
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
            runner=runner,
        )
        if ok:
            _emit_cli_output(
                command="relay",
                ok=True,
                as_json=as_json,
                result={
                    "status": "ANCHORED",
                    "contract": args.contract,
                    "source_chain": args.source_chain,
                    "receipt_hash": args.receipt_hash,
                    "timestamp": args.timestamp,
                    "chain_id": args.chain_id,
                },
                text_message=f"OK: recibo {args.receipt_hash} ancorado na Juno ({args.chain_id}).",
            )
            return EXIT_CODE_OK
        _emit_cli_output(
            command="relay",
            ok=False,
            as_json=as_json,
            error_code=REJECTED_INVALID_INPUT,
            error_message="Falha ao ancorar recibo na Juno.",
        )
        return EXIT_CODES["error"]

    return EXIT_CODE_USAGE


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada console script `arkhe-anchor-relayer`."""
    return run_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
