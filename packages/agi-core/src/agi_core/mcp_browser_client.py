"""Cliente MCP stdio (`McpBrowserSidecarClient`) para o sidecar DOM sandboxed (`browser.*`).

Inicializa o servidor MCP em processo filho isolado (`python -s -m agi_core.mcp_browser_sidecar`
ou binário nativo validado via `ARKHE_MCP_BIN`), aplica ambiente mínimo sem segredos do host,
impõe limites estritos de linha/timeout/ID JSON-RPC 2.0 e serialização/desserialização
estritamente fail-closed conforme a disciplina F0.1 (`canonical_json_dumps` / `strict_json_loads`).
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from agi_core.langgraph_contract import (
    BrowserSandboxConfig,
    LangGraphContractError,
)
from agi_core.runtime_client import _resolve_w3c_trace_headers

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
    if not isinstance(raw_path, str) or not raw_path or not raw_path.strip():
        raise LangGraphContractError(
            "FAIL_CLOSED: ARKHE_MCP_BIN deve ser um caminho absoluto não vazio."
        )
    if "\x00" in raw_path or raw_path != raw_path.strip():
        raise LangGraphContractError(
            "FAIL_CLOSED: ARKHE_MCP_BIN contém caracteres inválidos ou espaços nas extremidades."
        )
    path = Path(raw_path)
    if not path.is_absolute():
        raise LangGraphContractError(
            f"FAIL_CLOSED: ARKHE_MCP_BIN deve ser caminho absoluto, recebido {raw_path!r}."
        )
    try:
        st = path.stat()
    except OSError as exc:
        raise LangGraphContractError(
            f"FAIL_CLOSED: ARKHE_MCP_BIN inexistente ou inacessível ({raw_path!r}): {exc}"
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise LangGraphContractError(
            f"FAIL_CLOSED: ARKHE_MCP_BIN deve apontar para arquivo regular, recebido {raw_path!r}."
        )
    if not os.access(path, os.X_OK):
        raise LangGraphContractError(
            f"FAIL_CLOSED: ARKHE_MCP_BIN não possui permissão de execução ({raw_path!r})."
        )
    return str(path.resolve())


def build_sidecar_env(
    config: BrowserSandboxConfig,
    *,
    host_env: Mapping[str, str] | None = None,
    traceparent: str | None = None,
    tracestate: str | None = None,
) -> dict[str, str]:
    """Constrói o dicionário de ambiente mínimo permitido para o sidecar MCP."""
    if not isinstance(config, BrowserSandboxConfig):
        raise LangGraphContractError(
            "FAIL_CLOSED: config deve ser instância de BrowserSandboxConfig."
        )
    source_env = os.environ if host_env is None else host_env
    env: dict[str, str] = {
        key: str(source_env[key])
        for key in ALLOWED_SIDECAR_HOST_ENV_KEYS
        if key in source_env and source_env[key] != ""
    }
    env.setdefault("PATH", "/usr/bin:/bin")
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])

    env["ARKHE_MCP_BROWSER_ALLOWED_DOMAINS"] = ",".join(config.allowed_domains)
    env["ARKHE_MCP_BROWSER_MAX_SESSIONS"] = str(config.max_concurrent_sessions)
    env["ARKHE_MCP_BROWSER_TTL_MS"] = str(config.session_ttl_ms)
    env["ARKHE_MCP_BROWSER_MAX_BYTES"] = str(config.max_response_bytes)
    env["ARKHE_MCP_BROWSER_TIMEOUT_MS"] = str(config.request_timeout_ms)

    trace_headers = _resolve_w3c_trace_headers(
        traceparent=traceparent,
        tracestate=tracestate,
    )
    if "traceparent" in trace_headers:
        env["ARKHE_MCP_BROWSER_TRACEPARENT"] = trace_headers["traceparent"]
        if "tracestate" in trace_headers:
            env["ARKHE_MCP_BROWSER_TRACESTATE"] = trace_headers["tracestate"]
    return env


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
        raise NotImplementedError("Implementação IPC pendente no commit de implementação.")

    @property
    def config(self) -> BrowserSandboxConfig:
        """Política de sandbox ativa no processo sidecar MCP."""
        raise NotImplementedError("Implementação IPC pendente no commit de implementação.")

    @property
    def pid(self) -> int:
        """PID do processo sidecar isolado."""
        raise NotImplementedError("Implementação IPC pendente no commit de implementação.")

    def list_tools(self) -> tuple[str, ...]:
        """Lista os nomes das ferramentas registradas no processo sidecar MCP."""
        raise NotImplementedError("Implementação IPC pendente no commit de implementação.")

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Valida schema estrito e invoca `tools/call` no processo sidecar MCP."""
        raise NotImplementedError("Implementação IPC pendente no commit de implementação.")

    def as_tool_executor(self) -> Callable[[str, Mapping[str, Any]], Mapping[str, Any]]:
        """Retorna função `tool_executor` plugável diretamente em `LangGraphRunner`."""
        return self.call_tool

    def close(self, *, force: bool = False) -> None:
        """Encerra o processo sidecar MCP e libera descritores."""
        raise NotImplementedError("Implementação IPC pendente no commit de implementação.")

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
