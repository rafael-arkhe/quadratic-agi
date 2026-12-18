"""Interface CLI do SDK `agievm-client` (`decode-reason` e `evaluate-safety`)."""

from __future__ import annotations

EXIT_OK: int = 0
EXIT_CLI_USAGE: int = 2
EXIT_RPC_ERROR: int = 4


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada do comando de console `agievm-client`."""
    raise NotImplementedError("Implementação CLI pendente no próximo commit")
