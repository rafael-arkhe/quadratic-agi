"""Interface CLI canônica do verificador S3 `agievm-verify` (zero-`web3`, zero-`arkhe`)."""

from __future__ import annotations

from enum import StrEnum

EXIT_OK: int = 0
EXIT_CLI_USAGE: int = 2
EXIT_VERIFICATION_FAILED: int = 3
EXIT_RPC_ERROR: int = 4


class VerifierErrorCode(StrEnum):
    """Códigos de erro determinísticos para automação de CI em `agievm-verify`."""

    CLI_USAGE_ERROR = "CLI_USAGE_ERROR"
    INVALID_RECEIPT_JSON = "INVALID_RECEIPT_JSON"
    VERIFICATION_MISMATCH = "VERIFICATION_MISMATCH"
    RECEIPT_NOT_FOUND = "RECEIPT_NOT_FOUND"
    TX_REVERTED = "TX_REVERTED"
    MMR_PROOF_INVALID = "MMR_PROOF_INVALID"
    RPC_TRANSPORT_ERROR = "RPC_TRANSPORT_ERROR"
    RPC_PROTOCOL_ERROR = "RPC_PROTOCOL_ERROR"


class VerificationError(RuntimeError):
    """Erro classificado levantado quando a verificação S3 de um recibo AGIEVM falha."""

    def __init__(
        self,
        message: str,
        *,
        error_code: VerifierErrorCode | str = VerifierErrorCode.VERIFICATION_MISMATCH,
        exit_code: int = EXIT_VERIFICATION_FAILED,
    ) -> None:
        super().__init__(message)
        self.error_code: str = (
            error_code.value if isinstance(error_code, VerifierErrorCode) else str(error_code)
        )
        self.exit_code: int = int(exit_code)


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do comando de console `agievm-verify`."""
    raise NotImplementedError("Implementação CLI pendente no próximo commit")
