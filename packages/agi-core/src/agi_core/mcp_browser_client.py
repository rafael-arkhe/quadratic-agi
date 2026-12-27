"""Cliente IPC `stdio` para o sidecar MCP sandboxed de operações DOM (`browser.*`).

Define o contrato público do cliente `McpBrowserSidecarClient` e os auxiliares
fail-closed de validação de binário e construção do ambiente isolado do processo
filho (`ALLOWED_SIDECAR_HOST_ENV_KEYS`, `MAX_MCP_RPC_LINE_BYTES`,
`validate_sidecar_binary_path` e `build_sidecar_env`).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any

from agi_core.langgraph_contract import BrowserSandboxConfig

ALLOWED_SIDECAR_HOST_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TZ",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "SYSTEMROOT",
        "COMSPEC",
    }
)
MAX_MCP_RPC_LINE_BYTES: int = 1_048_576


def validate_sidecar_binary_path(raw_path: str) -> str:
    """Valida caminho do binário `ARKHE_MCP_BIN` de forma fail-closed."""
    raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")


def build_sidecar_env(
    config: BrowserSandboxConfig,
    *,
    host_env: Mapping[str, str] | None = None,
    traceparent: str | None = None,
    tracestate: str | None = None,
) -> dict[str, str]:
    """Constrói o dicionário de ambiente mínimo permitido para o sidecar MCP."""
    raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")


class McpBrowserSidecarClient:
    """Cliente MCP stdio que executa o servidor de navegador em processo separado."""

    def __init__(
        self,
        config: BrowserSandboxConfig,
        *,
        server_command: Sequence[str] | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> None:
        raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")

    @property
    def config(self) -> BrowserSandboxConfig:
        """Política de sandbox ativa no processo sidecar MCP."""
        raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")

    @property
    def pid(self) -> int:
        """PID do processo sidecar isolado."""
        raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")

    def list_tools(self) -> tuple[str, ...]:
        """Lista os nomes das ferramentas registradas no processo sidecar MCP."""
        raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Valida schema estrito e invoca `tools/call` no processo sidecar MCP."""
        raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")

    def as_tool_executor(self) -> Callable[[str, Mapping[str, Any]], Mapping[str, Any]]:
        """Retorna função `tool_executor` plugável diretamente em `LangGraphRunner`."""
        raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")

    def close(self, *, force: bool = False) -> None:
        """Encerra o processo sidecar MCP e libera descritores."""
        raise NotImplementedError("Contrato de interface — implementação no commit seguinte.")

    def __enter__(self) -> McpBrowserSidecarClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


assert isinstance(McpBrowserSidecarClient, type)

__all__ = [
    "ALLOWED_SIDECAR_HOST_ENV_KEYS",
    "MAX_MCP_RPC_LINE_BYTES",
    "McpBrowserSidecarClient",
    "build_sidecar_env",
    "validate_sidecar_binary_path",
]
