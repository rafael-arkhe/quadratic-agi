"""Taxonomia compartilhada de erros, códigos de saída e exceções tipadas do `agievm-client`."""

from __future__ import annotations

from enum import StrEnum
from typing import Any


class ExitCodes:
    """Códigos de saída determinísticos da CLI `agievm` (alinhados a `agievm_verifier.cli`)."""

    OK: int = 0
    USAGE_ERROR: int = 2
    VERIFICATION_ERROR: int = 3
    RPC_ERROR: int = 4


class ClientErrorCode(StrEnum):
    """Códigos de erro estáveis emitidos pelo SDK e CLI `agievm-client`."""

    CLI_USAGE_ERROR = "CLI_USAGE_ERROR"
    INVALID_RECEIPT_JSON = "INVALID_RECEIPT_JSON"
    VERIFICATION_MISMATCH = "VERIFICATION_MISMATCH"
    RPC_TRANSPORT_ERROR = "RPC_TRANSPORT_ERROR"
    RPC_PROTOCOL_ERROR = "RPC_PROTOCOL_ERROR"
    VERIFIER_EXTRA_NOT_INSTALLED = "VERIFIER_EXTRA_NOT_INSTALLED"
    CONTRACT_ERROR = "CONTRACT_ERROR"


class ErrorCodes:
    """Códigos de erro legíveis por máquina compartilhados entre `agievm-client` e `agievm-verifier`."""

    CLI_USAGE_ERROR: str = ClientErrorCode.CLI_USAGE_ERROR.value
    INVALID_RECEIPT_JSON: str = ClientErrorCode.INVALID_RECEIPT_JSON.value
    VERIFICATION_MISMATCH: str = ClientErrorCode.VERIFICATION_MISMATCH.value
    RPC_TRANSPORT_ERROR: str = ClientErrorCode.RPC_TRANSPORT_ERROR.value
    RPC_PROTOCOL_ERROR: str = ClientErrorCode.RPC_PROTOCOL_ERROR.value
    VERIFIER_EXTRA_NOT_INSTALLED: str = ClientErrorCode.VERIFIER_EXTRA_NOT_INSTALLED.value
    CONTRACT_ERROR: str = ClientErrorCode.CONTRACT_ERROR.value


EXIT_OK: int = ExitCodes.OK
EXIT_USAGE_ERROR: int = ExitCodes.USAGE_ERROR
EXIT_VERIFICATION_ERROR: int = ExitCodes.VERIFICATION_ERROR
EXIT_RPC_ERROR: int = ExitCodes.RPC_ERROR

ERROR_CLI_USAGE: str = ErrorCodes.CLI_USAGE_ERROR
ERROR_INVALID_RECEIPT_JSON: str = ErrorCodes.INVALID_RECEIPT_JSON
ERROR_VERIFICATION_MISMATCH: str = ErrorCodes.VERIFICATION_MISMATCH
ERROR_RPC_TRANSPORT: str = ErrorCodes.RPC_TRANSPORT_ERROR
ERROR_RPC_PROTOCOL: str = ErrorCodes.RPC_PROTOCOL_ERROR
ERROR_VERIFIER_EXTRA_NOT_INSTALLED: str = ErrorCodes.VERIFIER_EXTRA_NOT_INSTALLED
ERROR_CONTRACT_CALL: str = ErrorCodes.CONTRACT_ERROR


def format_error_envelope(
    *,
    command: str | None,
    error_code: str,
    error: str,
    verified: bool | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Monta o envelope JSON padronizado de erro para stderr em todos os subcomandos CLI."""
    envelope: dict[str, Any] = {
        "ok": False,
        "command": command,
        "error_code": error_code,
        "error": error,
    }
    if verified is not None:
        envelope["verified"] = verified
    envelope.update(extra)
    return envelope


class AgievmClientError(RuntimeError):
    """Exceção base tipada do SDK Python `agievm-client`."""

    def __init__(
        self,
        message: str,
        *,
        error_code: ClientErrorCode | str = ClientErrorCode.CONTRACT_ERROR,
        exit_code: int = ExitCodes.USAGE_ERROR,
        detail: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code: str = (
            error_code.value if isinstance(error_code, ClientErrorCode) else str(error_code)
        )
        self.exit_code: int = int(exit_code)
        self.detail: str | None = detail if detail is not None else message
        self.cause: BaseException | None = cause

    def to_error_envelope(
        self,
        command: str | None,
        *,
        verified: bool | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        """Serializa esta exceção no envelope JSON canônico da CLI."""
        return format_error_envelope(
            command=command,
            error_code=self.error_code,
            error=str(self),
            verified=verified,
            **extra,
        )


class AgievmRpcError(AgievmClientError):
    """Erro de transporte ou protocolo JSON-RPC ao consultar contratos AGIEVM."""

    def __init__(
        self,
        message: str,
        *,
        error_code: ClientErrorCode | str = ClientErrorCode.RPC_TRANSPORT_ERROR,
        exit_code: int = ExitCodes.RPC_ERROR,
        rpc_code: int | None = None,
        method: str | None = None,
        detail: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            exit_code=exit_code,
            detail=detail,
            cause=cause,
        )
        self.rpc_code: int | None = rpc_code
        self.method: str | None = method


class AgievmContractError(AgievmClientError):
    """Erro de contrato, reversão ABI ou código de decisão on-chain AGIEVM."""

    def __init__(
        self,
        message: str,
        *,
        error_code: ClientErrorCode | str = ClientErrorCode.CONTRACT_ERROR,
        exit_code: int = ExitCodes.VERIFICATION_ERROR,
        reason_code: bytes | None = None,
        reason_name: str | None = None,
        detail: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(
            message,
            error_code=error_code,
            exit_code=exit_code,
            detail=detail,
            cause=cause,
        )
        self.reason_code: bytes | None = reason_code
        self.reason_name: str | None = reason_name


def classify_rpc_error(exc: BaseException) -> tuple[str, str]:
    """Classifica uma exceção de chamada Web3/RPC em `(error_code, error_detail)`."""
    exc_type = type(exc).__name__
    detail = str(exc) or exc_type
    lowered = f"{exc_type} {detail}".lower()
    if any(
        token in lowered
        for token in (
            "contractlogicerror",
            "badfunctioncalloutput",
            "abi",
            "revert",
            "execution reverted",
            "json-rpc",
            "rpcerror",
            "web3rpcerror",
        )
    ):
        return ClientErrorCode.RPC_PROTOCOL_ERROR.value, detail
    return ClientErrorCode.RPC_TRANSPORT_ERROR.value, detail


def classify_rpc_exception(
    exc: Exception,
    *,
    method: str | None = None,
) -> AgievmRpcError | AgievmContractError:
    """Classifica exceções `web3.py` ou de rede em `AgievmRpcError` ou `AgievmContractError`."""
    if isinstance(exc, (AgievmRpcError, AgievmContractError)):
        return exc

    cls_name = type(exc).__name__
    detail = str(exc) or cls_name

    if cls_name in {"ContractLogicError", "ContractCustomError", "ContractPanicError"}:
        return AgievmContractError(
            f"Reversão ou erro lógico de contrato: {detail}",
            error_code=ErrorCodes.CONTRACT_ERROR,
            detail=detail,
            cause=exc,
        )

    if cls_name in {"Web3RPCError", "BadFunctionCallOutput"}:
        rpc_code: int | None = None
        rpc_response = getattr(exc, "rpc_response", None)
        if isinstance(rpc_response, dict):
            err_obj = rpc_response.get("error")
            if isinstance(err_obj, dict) and isinstance(err_obj.get("code"), int):
                rpc_code = err_obj["code"]
        return AgievmRpcError(
            f"Erro de protocolo JSON-RPC: {detail}",
            error_code=ErrorCodes.RPC_PROTOCOL_ERROR,
            rpc_code=rpc_code,
            method=method,
            detail=detail,
            cause=exc,
        )

    return AgievmRpcError(
        f"Falha de transporte RPC: {detail}",
        error_code=ErrorCodes.RPC_TRANSPORT_ERROR,
        method=method,
        detail=detail,
        cause=exc,
    )
