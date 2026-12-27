"""Adaptadores concretos de transporte HTTP JSON-RPC 2.0 para MCP e EVM (`juno_skill_mcp`).

Define os transportes HTTP com pool de conexões `httpx.Client`, validação anti-SSRF via
`transport.validate_rpc_url`, bloqueio de redirecionamentos (`follow_redirects=False`),
limites de tamanho de resposta e disciplina F0.1 (sem `json.loads`/`json.dumps` crus).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import httpx

EVM_RPC_BATCH_CHUNK_SIZE = 25


class HttpMcpTransport:
    """Transporte MCP HTTP JSON-RPC 2.0 (`tools/call`) com pool de conexões `httpx.Client`."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        timeout_secs: float = 10.0,
        max_connections: int = 16,
        max_keepalive_connections: int = 8,
        client: httpx.Client | None = None,
    ) -> None:
        raise NotImplementedError

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo transporte."""
        raise NotImplementedError

    def __enter__(self) -> HttpMcpTransport:
        raise NotImplementedError

    def __exit__(self, *_exc: object) -> None:
        raise NotImplementedError

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        """Invoca uma ferramenta MCP via HTTP JSON-RPC 2.0 e retorna o resultado estruturado."""
        raise NotImplementedError


class HttpEvmRpcTransport:
    """Transporte JSON-RPC 2.0 HTTP com pool de conexões `httpx.Client` para leituras `eth_call`."""

    def __init__(
        self,
        rpc_url: str,
        *,
        timeout_secs: float = 10.0,
        max_connections: int = 16,
        max_keepalive_connections: int = 8,
        client: httpx.Client | None = None,
    ) -> None:
        raise NotImplementedError

    def _next_req_id(self) -> int:
        raise NotImplementedError

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo transporte."""
        raise NotImplementedError

    def __enter__(self) -> HttpEvmRpcTransport:
        raise NotImplementedError

    def __exit__(self, *_exc: object) -> None:
        raise NotImplementedError

    def eth_call(self, to: str, data: str) -> str:
        """Executa leitura `eth_call` via HTTP JSON-RPC 2.0 e retorna a saída em hexadecimal."""
        raise NotImplementedError

    def eth_call_batch(self, calls: Sequence[tuple[str, str]]) -> list[str]:
        """Executa chamadas `eth_call` em lotes JSON-RPC 2.0 (blocos de 25 chamadas)."""
        raise NotImplementedError


__all__ = [
    "EVM_RPC_BATCH_CHUNK_SIZE",
    "HttpEvmRpcTransport",
    "HttpMcpTransport",
]
