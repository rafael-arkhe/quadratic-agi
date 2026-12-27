"""Adaptadores concretos de transporte HTTP JSON-RPC 2.0 para MCP e EVM (`juno_skill_mcp`).

Define os transportes HTTP com pool de conexões `httpx.Client`, validação anti-SSRF via
`transport.validate_rpc_url`, bloqueio de redirecionamentos (`follow_redirects=False`),
limites de tamanho de resposta e disciplina F0.1 (sem `json.loads`/`json.dumps` crus).
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

import httpx

from .messages_ptbr import format_operator_message
from .transport import (
    MAX_RPC_RESPONSE_BYTES,
    read_bounded_httpx_response,
    validate_rpc_url,
)

if TYPE_CHECKING:
    from .juno_skill_mcp import JunoSkillMcpError

EVM_RPC_BATCH_CHUNK_SIZE = 25


def _mcp_error(message: str) -> JunoSkillMcpError:
    from .juno_skill_mcp import JunoSkillMcpError

    return JunoSkillMcpError(message)


def _strict_json_loads(raw: str | bytes) -> Any:
    from .juno_skill_mcp import strict_json_loads

    return strict_json_loads(raw)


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
        try:
            validated_url = validate_rpc_url(endpoint_url)
        except ValueError as exc:
            raise _mcp_error(
                f"{format_operator_message('mcp.transport.invalid_mcp_endpoint', endpoint_url=endpoint_url)} ({exc})"
            ) from exc
        if isinstance(timeout_secs, bool) or timeout_secs <= 0:
            raise _mcp_error(format_operator_message("mcp.transport.invalid_timeout"))
        self.endpoint_url = validated_url
        self.timeout_secs = timeout_secs
        self._req_id = 0
        self._req_id_lock = threading.Lock()
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                headers={"Content-Type": "application/json"},
                limits=httpx.Limits(
                    max_connections=max_connections,
                    max_keepalive_connections=max_keepalive_connections,
                ),
                timeout=timeout_secs,
                follow_redirects=False,
            )
            self._owns_client = True

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo transporte."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> HttpMcpTransport:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        """Invoca uma ferramenta MCP via HTTP JSON-RPC 2.0 e retorna o resultado estruturado."""
        with self._req_id_lock:
            self._req_id += 1
            req_id = self._req_id
        envelope = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": dict(arguments)},
        }
        body = json.dumps(envelope, sort_keys=True, allow_nan=False).encode("utf-8")
        try:
            with self._client.stream(
                "POST",
                self.endpoint_url,
                content=body,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_secs,
                follow_redirects=False,
            ) as resp:
                raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES).decode("utf-8")
        except (httpx.HTTPError, OSError, RuntimeError, UnicodeDecodeError) as exc:
            raise _mcp_error(
                format_operator_message(
                    "mcp.transport.mcp_call_failed",
                    endpoint_url=self.endpoint_url,
                    detail=exc,
                )
            ) from exc

        try:
            parsed = _strict_json_loads(raw)
        except json.JSONDecodeError as exc:
            raise _mcp_error(
                format_operator_message(
                    "mcp.transport.mcp_invalid_json",
                    lineno=exc.lineno,
                    colno=exc.colno,
                )
            ) from exc

        if not isinstance(parsed, Mapping):
            raise _mcp_error(format_operator_message("mcp.transport.mcp_expected_object"))
        if "error" in parsed and parsed["error"] is not None:
            raise _mcp_error(
                format_operator_message("mcp.transport.mcp_server_error", error=parsed["error"])
            )
        result = parsed.get("result")
        if not isinstance(result, Mapping):
            raise _mcp_error(format_operator_message("mcp.transport.mcp_missing_result"))
        return result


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
        try:
            validated_url = validate_rpc_url(rpc_url)
        except ValueError as exc:
            raise _mcp_error(
                f"{format_operator_message('mcp.transport.invalid_rpc_url', rpc_url=rpc_url)} ({exc})"
            ) from exc
        if isinstance(timeout_secs, bool) or timeout_secs <= 0:
            raise _mcp_error(format_operator_message("mcp.transport.invalid_timeout"))
        self.rpc_url = validated_url
        self.timeout_secs = timeout_secs
        self._req_id = 0
        self._req_id_lock = threading.Lock()
        if client is not None:
            self._client = client
            self._owns_client = False
        else:
            self._client = httpx.Client(
                headers={"Content-Type": "application/json"},
                limits=httpx.Limits(
                    max_connections=max_connections,
                    max_keepalive_connections=max_keepalive_connections,
                ),
                timeout=timeout_secs,
                follow_redirects=False,
            )
            self._owns_client = True

    def _next_req_id(self) -> int:
        with self._req_id_lock:
            self._req_id += 1
            return self._req_id

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo transporte."""
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> HttpEvmRpcTransport:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def eth_call(self, to: str, data: str) -> str:
        """Executa leitura `eth_call` via HTTP JSON-RPC 2.0 e retorna a saída em hexadecimal."""
        envelope = {
            "jsonrpc": "2.0",
            "id": self._next_req_id(),
            "method": "eth_call",
            "params": [{"to": to, "data": data}, "latest"],
        }
        body = json.dumps(envelope, sort_keys=True, allow_nan=False).encode("utf-8")
        try:
            with self._client.stream(
                "POST",
                self.rpc_url,
                content=body,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_secs,
                follow_redirects=False,
            ) as resp:
                raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES).decode("utf-8")
        except (httpx.HTTPError, OSError, RuntimeError, UnicodeDecodeError) as exc:
            raise _mcp_error(
                format_operator_message(
                    "mcp.transport.eth_call_failed", rpc_url=self.rpc_url, detail=exc
                )
            ) from exc

        try:
            parsed = _strict_json_loads(raw)
        except json.JSONDecodeError as exc:
            raise _mcp_error(
                format_operator_message(
                    "mcp.transport.rpc_invalid_json",
                    lineno=exc.lineno,
                    colno=exc.colno,
                )
            ) from exc

        if not isinstance(parsed, Mapping):
            raise _mcp_error(format_operator_message("mcp.transport.rpc_expected_object"))
        if "error" in parsed and parsed["error"] is not None:
            raise _mcp_error(
                format_operator_message("mcp.transport.eth_call_error", error=parsed["error"])
            )
        result = parsed.get("result")
        if not isinstance(result, str):
            raise _mcp_error(format_operator_message("mcp.transport.eth_call_invalid_result"))
        return result

    def eth_call_batch(self, calls: Sequence[tuple[str, str]]) -> list[str]:
        """Executa chamadas `eth_call` em lotes JSON-RPC 2.0 (blocos de 25 chamadas)."""
        if not calls:
            return []

        results: list[str] = []
        for start in range(0, len(calls), EVM_RPC_BATCH_CHUNK_SIZE):
            chunk = calls[start : start + EVM_RPC_BATCH_CHUNK_SIZE]
            envelopes: list[dict[str, Any]] = []
            req_ids: list[int] = []
            for to, data in chunk:
                req_id = self._next_req_id()
                req_ids.append(req_id)
                envelopes.append(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "eth_call",
                        "params": [{"to": to, "data": data}, "latest"],
                    }
                )
            body = json.dumps(envelopes, sort_keys=True, allow_nan=False).encode("utf-8")
            try:
                with self._client.stream(
                    "POST",
                    self.rpc_url,
                    content=body,
                    headers={"Content-Type": "application/json"},
                    timeout=self.timeout_secs,
                    follow_redirects=False,
                ) as resp:
                    raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES).decode("utf-8")
            except (httpx.HTTPError, OSError, RuntimeError, UnicodeDecodeError) as exc:
                raise _mcp_error(
                    format_operator_message(
                        "mcp.transport.eth_call_batch_failed",
                        rpc_url=self.rpc_url,
                        detail=exc,
                    )
                ) from exc

            try:
                parsed = _strict_json_loads(raw)
            except json.JSONDecodeError as exc:
                raise _mcp_error(
                    format_operator_message(
                        "mcp.transport.rpc_batch_invalid_json",
                        lineno=exc.lineno,
                        colno=exc.colno,
                    )
                ) from exc

            if not isinstance(parsed, list) or len(parsed) != len(chunk):
                raise _mcp_error(format_operator_message("mcp.transport.rpc_batch_expected_array"))

            by_id: dict[int, Mapping[str, Any]] = {}
            for item in parsed:
                if not isinstance(item, Mapping):
                    raise _mcp_error(
                        format_operator_message("mcp.transport.rpc_batch_invalid_item")
                    )
                item_id = item.get("id")
                if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id in by_id:
                    raise _mcp_error(format_operator_message("mcp.transport.rpc_batch_invalid_id"))
                by_id[item_id] = item

            for req_id in req_ids:
                item = by_id.get(req_id)
                if item is None:
                    raise _mcp_error(
                        format_operator_message("mcp.transport.rpc_batch_missing_id", req_id=req_id)
                    )
                if "error" in item and item["error"] is not None:
                    raise _mcp_error(
                        format_operator_message(
                            "mcp.transport.eth_call_batch_error", error=item["error"]
                        )
                    )
                res = item.get("result")
                if not isinstance(res, str):
                    raise _mcp_error(
                        format_operator_message("mcp.transport.eth_call_batch_invalid_result")
                    )
                results.append(res)
        return results


__all__ = [
    "EVM_RPC_BATCH_CHUNK_SIZE",
    "HttpEvmRpcTransport",
    "HttpMcpTransport",
]
