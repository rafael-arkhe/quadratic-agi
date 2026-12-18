"""Exceções tipadas e códigos de erro do SDK `agievm-client`."""

from __future__ import annotations

from enum import StrEnum


class ClientErrorCode(StrEnum):
    """Códigos de erro estáveis emitidos pelo SDK e CLI `agievm-client`."""

    CLI_USAGE_ERROR = "CLI_USAGE_ERROR"
    RPC_TRANSPORT_ERROR = "RPC_TRANSPORT_ERROR"
    RPC_PROTOCOL_ERROR = "RPC_PROTOCOL_ERROR"
    CONTRACT_ERROR = "CONTRACT_ERROR"


class AgievmClientError(RuntimeError):
    """Erro base tipado do SDK `agievm-client`."""

    def __init__(
        self,
        message: str,
        *,
        error_code: ClientErrorCode | str = ClientErrorCode.CONTRACT_ERROR,
        detail: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.error_code: str = (
            error_code.value if isinstance(error_code, ClientErrorCode) else str(error_code)
        )
        self.detail: str | None = detail if detail is not None else message
        self.cause: BaseException | None = cause


class AgievmRpcError(AgievmClientError):
    """Erro de transporte ou protocolo RPC ao consultar contratos AGIEVM."""

    def __init__(
        self,
        message: str,
        *,
        error_code: ClientErrorCode | str = ClientErrorCode.RPC_TRANSPORT_ERROR,
        method: str | None = None,
        detail: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, detail=detail, cause=cause)
        self.method: str | None = method


class AgievmContractError(AgievmClientError):
    """Erro de contrato, reversão ABI ou código de decisão on-chain AGIEVM."""

    def __init__(
        self,
        message: str,
        *,
        error_code: ClientErrorCode | str = ClientErrorCode.CONTRACT_ERROR,
        reason_code: bytes | None = None,
        reason_name: str | None = None,
        detail: str | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message, error_code=error_code, detail=detail, cause=cause)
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
