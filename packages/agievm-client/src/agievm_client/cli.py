"""CLI unificada `agievm` / `agievm-client` (`verify`, `evaluate`, `evaluate-safety`, `decode-reason`, `usf-p7`)."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, NoReturn

from agievm_client.client import ActionGateClient, RpcResiliencePolicy, SafetyPlaneClient
from agievm_client.constants import (
    GATE_ADDRESS_ENV_VAR,
    SAFETY_PLANE_ENV_VAR,
    _decode_strict_hex,
    decode_reason_code,
    resolve_env_option,
    resolve_rpc_url,
)
from agievm_client.errors import (
    AgievmClientError,
    AgievmContractError,
    AgievmRpcError,
    ErrorCodes,
    ExitCodes,
    format_error_envelope,
)

EXIT_OK: int = ExitCodes.OK
EXIT_CLI_USAGE: int = ExitCodes.USAGE_ERROR
EXIT_RPC_ERROR: int = ExitCodes.RPC_ERROR


class _CliUsageError(AgievmClientError):
    """Erro interno de validação de argumentos CLI."""

    def __init__(self, message: str, *, command: str = "agievm") -> None:
        super().__init__(
            message,
            error_code=ErrorCodes.CLI_USAGE_ERROR,
            exit_code=ExitCodes.USAGE_ERROR,
        )
        self.command = command


class _JsonArgumentParser(argparse.ArgumentParser):
    """Parser `argparse` que emite erros estruturados no envelope JSON."""

    def __init__(self, *args: Any, command_name: str = "agievm", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._command_name = command_name

    def error(self, message: str) -> NoReturn:
        raise _CliUsageError(message, command=self._command_name)


def _emit_json_error(
    *,
    command: str,
    error_code: str,
    error: str,
    exit_code: int,
    verified: bool | None = None,
    **extra: Any,
) -> int:
    envelope = format_error_envelope(
        command=command,
        error_code=error_code,
        error=error,
        verified=verified,
        **extra,
    )
    print(json.dumps(envelope, ensure_ascii=False), file=sys.stderr)
    return exit_code


def _parse_bytes32(value: str, *, field_name: str, command: str) -> bytes:
    cleaned = value.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    try:
        raw = _decode_strict_hex(cleaned, field_name=field_name)
    except ValueError as exc:
        raise _CliUsageError(
            f"{field_name} deve ser um hexadecimal válido de 32 bytes: {value!r}",
            command=command,
        ) from exc
    if len(raw) != 32:
        raise _CliUsageError(
            f"{field_name} deve ter exatamente 32 bytes (recebido {len(raw)} bytes)",
            command=command,
        )
    return raw


def _run_verify(verify_argv: list[str]) -> int:
    try:
        from agievm_verifier.cli import main as verifier_main
    except ImportError:
        return _emit_json_error(
            command="verify",
            error_code=ErrorCodes.VERIFIER_EXTRA_NOT_INSTALLED,
            error=(
                "Extra opcional 'agievm-verifier' não está instalado. "
                "Instale com: pip install 'agievm-client[verify]'"
            ),
            exit_code=ExitCodes.USAGE_ERROR,
            verified=False,
        )
    return int(verifier_main(verify_argv))


def _run_usf_p7(usf_argv: list[str]) -> int:
    try:
        from agi_core.usf_p7_studio import (
            UsfBundleIntegrityError,
            UsfFreezeGateViolationError,
            UsfP7ContractError,
        )
        from agi_core.usf_p7_studio import main as usf_p7_main
    except ImportError:
        return _emit_json_error(
            command="usf-p7",
            error_code=ErrorCodes.CLI_USAGE_ERROR,
            error=(
                "Núcleo 'agi_core.usf_p7_studio' não está instalado neste ambiente. "
                "Instale o pacote workspace 'agi-core' para executar `agievm usf-p7`."
            ),
            exit_code=ExitCodes.USAGE_ERROR,
            verified=False,
        )
    try:
        return int(usf_p7_main(usf_argv))
    except (UsfBundleIntegrityError, UsfFreezeGateViolationError) as exc:
        extra: dict[str, Any] = {"rule_id": exc.rule_id}
        if exc.worm_receipt is not None:
            extra["worm_receipt_id"] = exc.worm_receipt.receipt_id
            extra["worm_digest"] = exc.worm_receipt.worm_digest
        return _emit_json_error(
            command="usf-p7",
            error_code=exc.code.value,
            error=str(exc),
            exit_code=ExitCodes.VERIFICATION_ERROR,
            verified=False,
            **extra,
        )
    except UsfP7ContractError as exc:
        return _emit_json_error(
            command="usf-p7",
            error_code=exc.code.value,
            error=str(exc),
            exit_code=ExitCodes.VERIFICATION_ERROR,
            verified=False,
            rule_id=exc.rule_id,
        )


def _build_eval_parser(
    *,
    prog: str,
    command_name: str,
    include_raise_flag: bool = False,
) -> _JsonArgumentParser:
    parser = _JsonArgumentParser(
        prog=prog,
        command_name=command_name,
        description="Avalia uma ação contra `SafetyPlane.evaluateAction` (diretamente ou via `ActionGate`).",
    )
    parser.add_argument(
        "--rpc-url",
        default=None,
        help="URL HTTP/HTTPS do endpoint JSON-RPC (fallback: AGIEVM_RPC_URL, depois ETH_RPC_URL)",
    )
    parser.add_argument(
        "--safety-plane",
        default=None,
        help="Endereço do contrato SafetyPlane (fallback: AGIEVM_SAFETY_PLANE)",
    )
    parser.add_argument(
        "--gate-address",
        default=None,
        help=(
            "Endereço do contrato ActionGate (resolve safetyPlane() on-chain; "
            "fallback: AGIEVM_GATE_ADDRESS)"
        ),
    )
    parser.add_argument(
        "--proposal-hash",
        required=True,
        help="Hash bytes32 da proposta em hexadecimal",
    )
    parser.add_argument(
        "--model-id",
        required=True,
        help="Identificador bytes32 do modelo em hexadecimal",
    )
    parser.add_argument(
        "--signer-key",
        required=True,
        help="Chave bytes32 do assinante em hexadecimal",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=RpcResiliencePolicy.timeout_seconds,
        help="Timeout HTTP em segundos (padrão: 5.0)",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=3,
        help="Número máximo de retentativas em falhas transitórias RPC (padrão: 3)",
    )
    parser.add_argument(
        "--backoff-seconds",
        type=float,
        default=1.0,
        help="Backoff exponencial inicial em segundos entre retentativas (padrão: 1.0)",
    )
    parser.add_argument(
        "--fallback-rpc-url",
        action="append",
        default=None,
        help="URL HTTP/HTTPS de failover RPC (pode ser informada múltiplas vezes)",
    )
    if include_raise_flag:
        parser.add_argument(
            "--raise-on-rpc-error",
            action="store_true",
            help="Levanta AgievmRpcError internamente e falha com JSON de erro em stderr",
        )
    return parser


def _resolve_eval_connection(
    args: argparse.Namespace, *, command: str
) -> tuple[str, str | None, str | None]:
    rpc_url = resolve_rpc_url(args.rpc_url)
    if not rpc_url:
        raise _CliUsageError(
            "Informe --rpc-url ou defina AGIEVM_RPC_URL / ETH_RPC_URL",
            command=command,
        )

    explicit_safety_plane = resolve_env_option(args.safety_plane, ())
    explicit_gate_address = resolve_env_option(args.gate_address, ())
    if explicit_safety_plane or explicit_gate_address:
        safety_plane = explicit_safety_plane
        gate_address = explicit_gate_address
    else:
        safety_plane = resolve_env_option(None, (SAFETY_PLANE_ENV_VAR,))
        gate_address = resolve_env_option(None, (GATE_ADDRESS_ENV_VAR,))

    if not safety_plane and not gate_address:
        raise _CliUsageError(
            "Informe --safety-plane ou --gate-address "
            "(ou defina AGIEVM_SAFETY_PLANE / AGIEVM_GATE_ADDRESS)",
            command=command,
        )
    return rpc_url, safety_plane, gate_address


def _build_rpc_policy(args: argparse.Namespace, *, command: str) -> RpcResiliencePolicy:
    try:
        return RpcResiliencePolicy(
            timeout_seconds=args.timeout,
            max_retries=args.max_retries,
            backoff_seconds=args.backoff_seconds,
            fallback_rpc_urls=tuple(args.fallback_rpc_url or ()),
        )
    except ValueError as exc:
        raise _CliUsageError(f"Política RPC inválida: {exc}", command=command) from exc


def _run_evaluate(eval_argv: list[str]) -> int:
    parser = _build_eval_parser(prog="agievm evaluate", command_name="evaluate")
    args = parser.parse_args(eval_argv)
    rpc_url, safety_plane, gate_address = _resolve_eval_connection(args, command="evaluate")
    rpc_policy = _build_rpc_policy(args, command="evaluate")

    proposal_hash = _parse_bytes32(
        args.proposal_hash, field_name="--proposal-hash", command="evaluate"
    )
    model_id = _parse_bytes32(args.model_id, field_name="--model-id", command="evaluate")
    signer_key = _parse_bytes32(args.signer_key, field_name="--signer-key", command="evaluate")

    w3 = rpc_policy.build_web3(rpc_url)

    try:
        if safety_plane:
            plane = SafetyPlaneClient(w3, safety_plane, rpc_policy=rpc_policy)
            evaluation = plane.evaluate_action(
                proposal_hash=proposal_hash,
                model_id=model_id,
                signer_key=signer_key,
                raise_on_rpc_error=True,
            )
        else:
            if gate_address is None:
                raise _CliUsageError(
                    "Endereço --gate-address obrigatório quando --safety-plane não é informado",
                    command="evaluate",
                )
            gate = ActionGateClient(w3, gate_address, rpc_policy=rpc_policy)
            evaluation = gate.evaluate_safety_action(
                proposal_hash=proposal_hash,
                model_id=model_id,
                signer_key=signer_key,
                raise_on_rpc_error=True,
            )
    except ValueError as exc:
        raise _CliUsageError(f"Endereço de contrato inválido: {exc}", command="evaluate") from exc
    except (AgievmRpcError, AgievmContractError) as exc:
        return _emit_json_error(
            command="evaluate",
            error_code=exc.error_code,
            error=str(exc),
            exit_code=exc.exit_code,
        )

    reason_hex = "0x" + evaluation.reason_code.hex()
    reason_name = evaluation.reason_name or decode_reason_code(evaluation.reason_code)
    if not evaluation.allowed:
        return _emit_json_error(
            command="evaluate",
            error_code=ErrorCodes.VERIFICATION_MISMATCH,
            error=f"Ação rejeitada pelo SafetyPlane: {reason_name}",
            exit_code=ExitCodes.VERIFICATION_ERROR,
            allowed=False,
            reason_code=reason_hex,
            reason_name=reason_name,
        )

    print(
        json.dumps(
            {
                "ok": True,
                "command": "evaluate",
                "allowed": True,
                "reason_code": reason_hex,
                "reason_name": reason_name,
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return ExitCodes.OK


def _run_evaluate_safety(eval_argv: list[str]) -> int:
    parser = _build_eval_parser(
        prog="agievm-client evaluate-safety",
        command_name="evaluate-safety",
        include_raise_flag=True,
    )
    args = parser.parse_args(eval_argv)
    rpc_url, safety_plane, gate_address = _resolve_eval_connection(args, command="evaluate-safety")
    rpc_policy = _build_rpc_policy(args, command="evaluate-safety")

    proposal_hash = _parse_bytes32(
        args.proposal_hash, field_name="--proposal-hash", command="evaluate-safety"
    )
    model_id = _parse_bytes32(args.model_id, field_name="--model-id", command="evaluate-safety")
    signer_key = _parse_bytes32(
        args.signer_key, field_name="--signer-key", command="evaluate-safety"
    )

    w3 = rpc_policy.build_web3(rpc_url)
    try:
        if safety_plane:
            plane = SafetyPlaneClient(w3, safety_plane, rpc_policy=rpc_policy)
            evaluation = plane.evaluate_action(
                proposal_hash=proposal_hash,
                model_id=model_id,
                signer_key=signer_key,
                raise_on_rpc_error=bool(args.raise_on_rpc_error),
            )
        else:
            if gate_address is None:
                raise _CliUsageError(
                    "Endereço --gate-address obrigatório quando --safety-plane não é informado",
                    command="evaluate-safety",
                )
            gate = ActionGateClient(w3, gate_address, rpc_policy=rpc_policy)
            evaluation = gate.evaluate_safety_action(
                proposal_hash=proposal_hash,
                model_id=model_id,
                signer_key=signer_key,
                raise_on_rpc_error=bool(args.raise_on_rpc_error),
            )
    except ValueError as exc:
        raise _CliUsageError(
            f"Endereço de contrato inválido: {exc}", command="evaluate-safety"
        ) from exc
    except (AgievmRpcError, AgievmContractError, AgievmClientError) as exc:
        return _emit_json_error(
            command="evaluate-safety",
            error_code=exc.error_code,
            error=str(exc),
            exit_code=ExitCodes.RPC_ERROR,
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
        print(json.dumps(payload, ensure_ascii=False), file=sys.stderr)
        return ExitCodes.RPC_ERROR
    print(json.dumps(payload, indent=2, ensure_ascii=False))
    return ExitCodes.OK


def _run_decode_reason(decode_argv: list[str]) -> int:
    parser = _JsonArgumentParser(
        prog="agievm decode-reason",
        command_name="decode-reason",
        description="Decodifica um código `bytes32` de `ReasonCodes` para seu nome legível.",
    )
    parser.add_argument(
        "reason_code",
        help="Código bytes32 em hexadecimal (com ou sem prefixo 0x)",
    )
    args = parser.parse_args(decode_argv)
    try:
        raw = _parse_bytes32(args.reason_code, field_name="reason_code", command="decode-reason")
        reason_name = decode_reason_code(raw)
    except ValueError as exc:
        raise _CliUsageError(str(exc), command="decode-reason") from exc

    print(
        json.dumps(
            {
                "ok": True,
                "command": "decode-reason",
                "reason_code": "0x" + raw.hex(),
                "reason_name": reason_name,
                "known": not reason_name.startswith("UNKNOWN"),
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return ExitCodes.OK


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser principal da CLI unificada `agievm` / `agievm-client`."""
    parser = _JsonArgumentParser(
        prog="agievm",
        command_name="agievm",
        description=(
            "CLI unificada AGIEVM para verificação S3 de recibos (`verify`), "
            "avaliação de segurança (`evaluate` / `evaluate-safety`), "
            "decodificação de códigos (`decode-reason`) e núcleo USF P7 (`usf-p7`)."
        ),
    )
    subparsers = parser.add_subparsers(
        dest="command", metavar="{verify,evaluate,evaluate-safety,decode-reason,usf-p7}"
    )
    subparsers.add_parser(
        "verify",
        add_help=False,
        help="Verifica recibos AGIEVM (delega para agievm-verifier)",
    )
    subparsers.add_parser(
        "evaluate",
        add_help=False,
        help="Avalia uma ação via SafetyPlane.evaluateAction",
    )
    subparsers.add_parser(
        "evaluate-safety",
        add_help=False,
        help="Consulta SafetyPlane.evaluateAction via RPC em modo fail-closed",
    )
    subparsers.add_parser(
        "decode-reason",
        add_help=False,
        help="Decodifica um bytes32 de ReasonCodes para nome simbólico",
    )
    subparsers.add_parser(
        "usf-p7",
        add_help=False,
        help=(
            "Executa comandos normativos fail-closed do núcleo USF P7 "
            "(snapshot, bundle, verify-bundle, ac-matrix-telemetry, validate-dag, "
            "xcf-status, views, agi-snapshot, agi-standalone-snapshot, agi-dispatch, "
            "agi-containment, agi-inspect, agi-promote, agi-p2p-validate, agi-depin-job)"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada principal dos comandos `agievm` e `agievm-client`."""
    args_list = list(sys.argv[1:] if argv is None else argv)

    if args_list and args_list[0] in {
        "verify",
        "evaluate",
        "evaluate-safety",
        "decode-reason",
        "usf-p7",
    }:
        subcommand, rest = args_list[0], args_list[1:]
        try:
            if subcommand == "verify":
                return _run_verify(rest)
            if subcommand == "evaluate":
                return _run_evaluate(rest)
            if subcommand == "evaluate-safety":
                return _run_evaluate_safety(rest)
            if subcommand == "usf-p7":
                return _run_usf_p7(rest)
            return _run_decode_reason(rest)
        except _CliUsageError as exc:
            return _emit_json_error(
                command=exc.command,
                error_code=exc.error_code,
                error=str(exc),
                exit_code=exc.exit_code,
                verified=False if exc.command == "verify" else None,
            )

    parser = build_parser()
    try:
        parsed = parser.parse_args(args_list)
        if not parsed.command:
            raise _CliUsageError(
                "Subcomando obrigatório: informe um de {verify, evaluate, evaluate-safety, decode-reason, usf-p7}",
                command="agievm",
            )
    except _CliUsageError as exc:
        return _emit_json_error(
            command=exc.command,
            error_code=exc.error_code,
            error=str(exc),
            exit_code=exc.exit_code,
        )
    return ExitCodes.OK


if __name__ == "__main__":
    raise SystemExit(main())
