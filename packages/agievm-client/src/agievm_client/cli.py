"""Interface CLI do SDK `agievm-client` (`decode-reason` e `evaluate-safety`)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from typing import Any, NoReturn

from web3 import Web3

from agievm_client.client import ActionGateClient, SafetyPlaneClient
from agievm_client.constants import decode_reason_code
from agievm_client.errors import AgievmClientError, AgievmRpcError, ClientErrorCode

EXIT_OK: int = 0
EXIT_CLI_USAGE: int = 2
EXIT_RPC_ERROR: int = 4


class _CliUsageError(AgievmClientError):
    """Erro de uso da CLI `agievm-client` com código de saída 2."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_code=ClientErrorCode.CLI_USAGE_ERROR, detail=message)


class _JsonArgumentParser(argparse.ArgumentParser):
    """Parser que propaga falhas de argumentos como erro JSON estruturado."""

    def error(self, message: str) -> NoReturn:
        raise _CliUsageError(message)


def _parse_bytes32(value: str, *, field_name: str) -> bytes:
    cleaned = value.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise _CliUsageError(f"{field_name} deve ser hexadecimal válido: {value!r}") from exc
    if len(raw) != 32:
        raise _CliUsageError(f"{field_name} deve ter 32 bytes (obtido {len(raw)})")
    return raw


def _extract_command(argv: Sequence[str] | None) -> str | None:
    tokens = list(sys.argv[1:] if argv is None else argv)
    for token in tokens:
        if not token.startswith("-"):
            return token
    return None


def _build_parser() -> _JsonArgumentParser:
    parser = _JsonArgumentParser(
        prog="agievm-client",
        description="Utilitário CLI S1 do SDK agievm-client (decode-reason e evaluate-safety).",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    decode_parser = subparsers.add_parser(
        "decode-reason",
        help="Decodifica um hash bytes32 de ReasonCodes para nome legível",
    )
    decode_parser.add_argument(
        "reason_code",
        help="Hash bytes32 em hexadecimal (com ou sem prefixo 0x)",
    )

    eval_parser = subparsers.add_parser(
        "evaluate-safety",
        help="Consulta SafetyPlane.evaluateAction via RPC em modo fail-closed",
    )
    eval_parser.add_argument("--rpc-url", required=True, help="URL HTTP/HTTPS do endpoint JSON-RPC")
    eval_parser.add_argument(
        "--safety-plane",
        default=None,
        help="Endereço do contrato SafetyPlane (alternativo a --gate-address)",
    )
    eval_parser.add_argument(
        "--gate-address",
        default=None,
        help="Endereço do contrato ActionGate para resolver safetyPlane() automaticamente",
    )
    eval_parser.add_argument("--proposal-hash", required=True, help="proposalHash bytes32 (hex)")
    eval_parser.add_argument("--model-id", required=True, help="modelId bytes32 (hex)")
    eval_parser.add_argument("--signer-key", required=True, help="signerKey bytes32 (hex)")
    eval_parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Timeout HTTP em segundos (padrão: 15.0)",
    )
    eval_parser.add_argument(
        "--raise-on-rpc-error",
        action="store_true",
        help="Levanta AgievmRpcError internamente e falha com JSON de erro em stderr",
    )
    return parser


def _cmd_decode_reason(args: argparse.Namespace) -> dict[str, Any]:
    try:
        raw = _parse_bytes32(args.reason_code, field_name="reason_code")
        name = decode_reason_code(raw)
    except ValueError as exc:
        raise _CliUsageError(str(exc)) from exc
    return {
        "reason_code": "0x" + raw.hex(),
        "reason_name": name,
        "known": not name.startswith("UNKNOWN("),
    }


def _cmd_evaluate_safety(args: argparse.Namespace) -> tuple[int, dict[str, Any], bool]:
    if not args.safety_plane and not args.gate_address:
        raise _CliUsageError("Informe --safety-plane ou --gate-address")

    proposal_hash = _parse_bytes32(args.proposal_hash, field_name="--proposal-hash")
    model_id = _parse_bytes32(args.model_id, field_name="--model-id")
    signer_key = _parse_bytes32(args.signer_key, field_name="--signer-key")

    w3 = Web3(Web3.HTTPProvider(args.rpc_url, request_kwargs={"timeout": args.timeout}))
    if args.safety_plane:
        plane = SafetyPlaneClient(w3, args.safety_plane)
        evaluation = plane.evaluate_action(
            proposal_hash=proposal_hash,
            model_id=model_id,
            signer_key=signer_key,
            raise_on_rpc_error=bool(args.raise_on_rpc_error),
        )
    else:
        gate = ActionGateClient(w3, args.gate_address)
        evaluation = gate.evaluate_safety_action(
            proposal_hash=proposal_hash,
            model_id=model_id,
            signer_key=signer_key,
            raise_on_rpc_error=bool(args.raise_on_rpc_error),
        )

    payload: dict[str, Any] = {
        "allowed": evaluation.allowed,
        "reason_code": "0x" + evaluation.reason_code.hex(),
        "reason_name": evaluation.reason_name,
        "error_code": evaluation.error_code,
        "error_detail": evaluation.error_detail,
    }
    if evaluation.error_code is not None:
        payload["error"] = evaluation.error_detail or evaluation.error_code
        return EXIT_RPC_ERROR, payload, True
    return EXIT_OK, payload, False


def _emit_error(command: str | None, *, error_code: str, error: str, exit_code: int) -> int:
    print(
        json.dumps(
            {
                "ok": False,
                "command": command,
                "error_code": error_code,
                "error": error,
            },
            ensure_ascii=False,
        ),
        file=sys.stderr,
    )
    return exit_code


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do comando de console `agievm-client`."""
    parser = _build_parser()
    command = _extract_command(argv)
    try:
        args = parser.parse_args(argv)
        command = args.command
        if args.command == "decode-reason":
            payload = _cmd_decode_reason(args)
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return EXIT_OK
        if args.command == "evaluate-safety":
            exit_code, payload, is_err = _cmd_evaluate_safety(args)
            stream = sys.stderr if is_err else sys.stdout
            print(
                json.dumps(payload, indent=2 if not is_err else None, ensure_ascii=False),
                file=stream,
            )
            return exit_code
        raise _CliUsageError(f"Subcomando desconhecido: {args.command}")
    except _CliUsageError as exc:
        return _emit_error(
            command, error_code=exc.error_code, error=str(exc), exit_code=EXIT_CLI_USAGE
        )
    except AgievmRpcError as exc:
        return _emit_error(
            command, error_code=exc.error_code, error=str(exc), exit_code=EXIT_RPC_ERROR
        )
    except AgievmClientError as exc:
        return _emit_error(
            command, error_code=exc.error_code, error=str(exc), exit_code=EXIT_RPC_ERROR
        )


if __name__ == "__main__":
    raise SystemExit(main())
