"""Cliente MCP stdio (`McpBrowserSidecarClient`) para o sidecar DOM sandboxed (`browser.*`).

Inicializa o servidor MCP em processo filho isolado (`python -s -m agi_core.mcp_browser_sidecar`
ou binário nativo validado via `ARKHE_MCP_BIN`), aplica ambiente mínimo sem segredos do host,
impõe limites estritos de linha/timeout/ID JSON-RPC 2.0 e serialização/desserialização
estritamente fail-closed conforme a disciplina F0.1 (`canonical_json_dumps` / `strict_json_loads`).
"""

from __future__ import annotations

import os
import select
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from agi_core.langgraph_contract import (
    BrowserSandboxConfig,
    LangGraphContractError,
    canonical_json_dumps,
    strict_json_loads,
    validate_browser_tool_arguments,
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
        if not isinstance(config, BrowserSandboxConfig):
            raise LangGraphContractError(
                "FAIL_CLOSED: config deve ser instância de BrowserSandboxConfig."
            )
        self._config = config
        self._req_id = 0
        self._closed = False
        self._stdout_buf = bytearray()

        env = build_sidecar_env(
            config,
            traceparent=traceparent,
            tracestate=tracestate,
        )

        if server_command is not None:
            cmd = list(server_command)
        elif "ARKHE_MCP_BIN" in os.environ and os.environ["ARKHE_MCP_BIN"] != "":
            cmd = [validate_sidecar_binary_path(os.environ["ARKHE_MCP_BIN"])]
        else:
            cmd = [sys.executable, "-s", "-m", "agi_core.mcp_browser_sidecar"]

        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            env=env,
            start_new_session=True,
        )
        try:
            self._handshake()
        except Exception:
            self.close(force=True)
            raise

    @property
    def config(self) -> BrowserSandboxConfig:
        """Política de sandbox ativa no processo sidecar MCP."""
        return self._config

    @property
    def pid(self) -> int:
        """PID do processo sidecar isolado."""
        return self._proc.pid

    def _send(self, payload: Mapping[str, Any]) -> None:
        if self._closed or self._proc.stdin is None:
            raise LangGraphContractError("FAIL_CLOSED: processo sidecar MCP encerrado.")
        try:
            wire = (canonical_json_dumps(payload) + "\n").encode("utf-8")
        except (LangGraphContractError, TypeError, ValueError) as exc:
            raise LangGraphContractError(
                f"FAIL_CLOSED: payload JSON-RPC inválido para o sidecar MCP: {exc}"
            ) from exc
        try:
            self._proc.stdin.write(wire)
            self._proc.stdin.flush()
        except OSError as exc:
            self.close(force=True)
            raise LangGraphContractError(
                f"FAIL_CLOSED: falha ao escrever no stdin do sidecar MCP: {exc}"
            ) from exc

    def _read_stderr_snippet(self) -> str:
        if self._proc.stderr is None:
            return ""
        try:
            stderr_fd = self._proc.stderr.fileno()
            ready, _, _ = select.select([stderr_fd], [], [], 0.05)
            if not ready:
                return ""
            chunk = os.read(stderr_fd, 4096)
            return chunk.decode("utf-8", errors="replace").strip()
        except (OSError, ValueError):
            return ""

    def _read_rpc_line(self) -> str:
        if self._proc.stdout is None:
            self.close(force=True)
            raise LangGraphContractError("FAIL_CLOSED: stdout do sidecar MCP indisponível.")
        stdout_fd = self._proc.stdout.fileno()
        timeout_secs = self._config.request_timeout_ms / 1000.0
        deadline = time.monotonic() + timeout_secs

        while True:
            nl_idx = self._stdout_buf.find(b"\n")
            if nl_idx != -1:
                line_bytes = bytes(self._stdout_buf[: nl_idx + 1])
                del self._stdout_buf[: nl_idx + 1]
                if len(line_bytes) > MAX_MCP_RPC_LINE_BYTES:
                    self.close(force=True)
                    raise LangGraphContractError(
                        "FAIL_CLOSED: resposta JSON-RPC do sidecar MCP excedeu o teto de "
                        f"{MAX_MCP_RPC_LINE_BYTES} bytes."
                    )
                try:
                    return line_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    self.close(force=True)
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: resposta do sidecar MCP com UTF-8 inválido: {exc}"
                    ) from exc

            if len(self._stdout_buf) > MAX_MCP_RPC_LINE_BYTES:
                self.close(force=True)
                raise LangGraphContractError(
                    "FAIL_CLOSED: resposta JSON-RPC do sidecar MCP excedeu o teto de "
                    f"{MAX_MCP_RPC_LINE_BYTES} bytes."
                )

            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                self.close(force=True)
                raise LangGraphContractError(
                    "FAIL_CLOSED: timeout ao aguardar resposta do sidecar MCP "
                    f"({self._config.request_timeout_ms}ms)."
                )

            ready, _, _ = select.select([stdout_fd], [], [], remaining)
            if not ready:
                self.close(force=True)
                raise LangGraphContractError(
                    "FAIL_CLOSED: timeout ao aguardar resposta do sidecar MCP "
                    f"({self._config.request_timeout_ms}ms)."
                )

            read_limit = min(4096, MAX_MCP_RPC_LINE_BYTES - len(self._stdout_buf) + 1)
            chunk = os.read(stdout_fd, read_limit)
            if not chunk:
                stderr_out = self._read_stderr_snippet()
                self.close(force=True)
                raise LangGraphContractError(
                    f"FAIL_CLOSED: processo sidecar MCP encerrou inesperadamente: {stderr_out}"
                )
            self._stdout_buf.extend(chunk)

    def _rpc(self, method: str, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        req: dict[str, Any] = {"jsonrpc": "2.0", "id": self._req_id, "method": method}
        if params is not None:
            req["params"] = dict(params)
        self._send(req)
        line = self._read_rpc_line()
        try:
            resp = strict_json_loads(line)
        except LangGraphContractError as exc:
            self.close(force=True)
            raise LangGraphContractError(
                f"FAIL_CLOSED: resposta JSON inválida do sidecar MCP: {exc}"
            ) from exc
        if not isinstance(resp, Mapping):
            self.close(force=True)
            raise LangGraphContractError(
                "FAIL_CLOSED: resposta JSON-RPC do sidecar MCP deve ser um objeto JSON."
            )
        if resp.get("jsonrpc") != "2.0":
            self.close(force=True)
            raise LangGraphContractError(
                f"FAIL_CLOSED: versão jsonrpc inválida do sidecar MCP: {resp.get('jsonrpc')!r}."
            )
        resp_id = resp.get("id")
        if type(resp_id) is not int or resp_id != self._req_id:
            self.close(force=True)
            raise LangGraphContractError(
                f"FAIL_CLOSED: id JSON-RPC divergente do sidecar MCP "
                f"(esperado {self._req_id}, recebido {resp_id!r})."
            )
        if "error" in resp:
            raise LangGraphContractError(f"FAIL_CLOSED: erro JSON-RPC MCP: {resp['error']}")
        result = resp.get("result")
        if not isinstance(result, Mapping):
            self.close(force=True)
            raise LangGraphContractError(
                "FAIL_CLOSED: resposta JSON-RPC do sidecar MCP sem objeto 'result' válido."
            )
        return dict(result)

    def _handshake(self) -> None:
        self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "agi-core-langgraph-runner", "version": "0.1.0"},
            },
        )
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def list_tools(self) -> tuple[str, ...]:
        """Lista os nomes das ferramentas registradas no processo sidecar MCP."""
        result = self._rpc("tools/list")
        tools = result.get("tools", [])
        return tuple(str(item["name"]) for item in tools if isinstance(item, Mapping))

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Valida schema estrito e invoca `tools/call` no processo sidecar MCP."""
        validated_args = validate_browser_tool_arguments(tool_name, arguments)
        result = self._rpc(
            "tools/call",
            {"name": tool_name, "arguments": validated_args},
        )
        structured = result.get("structuredContent")
        if not isinstance(structured, Mapping):
            raise LangGraphContractError(
                f"FAIL_CLOSED: resposta MCP inválida sem structuredContent para {tool_name!r}."
            )
        if bool(result.get("isError")) or not bool(structured.get("ok")):
            err_code = structured.get("error", "browser_sandbox_error")
            err_msg = structured.get("message", "execução bloqueada pelo sidecar MCP")
            raise LangGraphContractError(f"FAIL_CLOSED: [{err_code}] {err_msg}")
        return dict(structured)

    def as_tool_executor(self) -> Callable[[str, Mapping[str, Any]], Mapping[str, Any]]:
        """Retorna função `tool_executor` plugável diretamente em `LangGraphRunner`."""
        return self.call_tool

    def _kill_process(self) -> None:
        if self._proc.poll() is not None:
            return
        if os.name == "posix":
            try:
                os.killpg(self._proc.pid, signal.SIGKILL)
                return
            except OSError:
                pass
        try:
            self._proc.kill()
        except OSError:
            pass

    def close(self, *, force: bool = False) -> None:
        """Encerra o processo sidecar MCP e libera descritores."""
        if self._closed:
            return
        self._closed = True
        try:
            if self._proc.stdin is not None:
                self._proc.stdin.close()
        except OSError:
            pass
        if force:
            self._kill_process()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
        else:
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._kill_process()
                self._proc.wait(timeout=3)
        for stream in (self._proc.stdout, self._proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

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
