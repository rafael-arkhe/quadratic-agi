"""Sidecar MCP sandboxed em processo separado para operações DOM (`browser.*`).

Implementa:
- Servidor MCP JSON-RPC 2.0 sobre `stdio` (`python -m agi_core.mcp_browser_sidecar`),
  expondo `browser.navigate`, `browser.click`, `browser.fill` e `browser.extract_dom`
  sob a política fail-closed `BrowserSandboxConfig` (allowlist obrigatória de
  domínios, proteção anti-SSRF sem redirecionamentos 3xx, teto de bytes, limite
  de sessões concorrentes e expiração automática por TTL).
- Cliente `McpBrowserSidecarClient` que inicializa o servidor MCP em processo
  filho isolado (ou o binário nativo `arkhe-mcp` quando `server_command` ou
  `ARKHE_MCP_BIN` for informado) e expõe `as_tool_executor()` compatível com
  `LangGraphRunner`.
"""

from __future__ import annotations

import json
import os
import select
import signal
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from agi_core.browser_dom import sanitize_browser_dom_text
from agi_core.langgraph_contract import (
    MCP_BROWSER_TOOL_NAMES,
    MCP_BROWSER_TOOL_SCHEMAS,
    BrowserSandboxConfig,
    LangGraphContractError,
    strict_json_loads,
    validate_browser_tool_arguments,
)
from agi_core.runtime_client import (
    BrowserHttpTransport,
    RuntimeClientError,
    _resolve_w3c_trace_headers,
)

_MAX_EXPIRED_TOMBSTONES: int = 256
_TRACKED_TAGS: frozenset[str] = frozenset(
    {"input", "textarea", "button", "a", "div", "p", "span", "h1", "h2", "h3"}
)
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
BROWSER_DOM_PROMPT_INJECTION_BLOCKED: str = "BROWSER_DOM_PROMPT_INJECTION_BLOCKED"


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


@dataclass
class _DomElement:
    tag: str
    elem_id: str | None
    name: str | None
    href: str | None
    value: str = ""
    text: str = ""


class _DeterministicDomParser(HTMLParser):
    """Parser HTML determinístico baseado exclusivamente na stdlib Python.

    Contrato fail-closed:
    - Descarta integralmente conteúdo e tags aninhadas dentro de `<script>` e `<style>`
      (paridade com `_SimpleDomParser` via `_skip_depth`).
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title: str = ""
        self.elements: list[_DomElement] = []
        self._in_title: bool = False
        self._skip_depth: int = 0
        self._stack: list[_DomElement] = []
        self._text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in ("script", "style"):
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if lower == "title":
            self._in_title = True
            return
        if lower not in _TRACKED_TAGS:
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        elem = _DomElement(
            tag=lower,
            elem_id=attr_map.get("id") or None,
            name=attr_map.get("name") or None,
            href=attr_map.get("href") or None,
            value=attr_map.get("value", ""),
        )
        self.elements.append(elem)
        if lower != "input":
            self._stack.append(elem)

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if lower == "title":
            self._in_title = False
            return
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx].tag == lower:
                del self._stack[idx]
                break

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        cleaned = data.strip()
        if not cleaned:
            return
        if self._in_title:
            self.title = f"{self.title} {cleaned}".strip()
        else:
            self._text_parts.append(cleaned)
        if self._stack:
            top = self._stack[-1]
            top.text = f"{top.text} {cleaned}".strip()

    @property
    def full_text(self) -> str:
        return " ".join(self._text_parts)


@dataclass
class _BrowserSession:
    url: str
    title: str
    full_text: str
    elements: list[_DomElement]
    expires_at: float
    clicks: list[str] = field(default_factory=list)


def _matches_selector(
    elem: _DomElement,
    selector: str,
    allowed_tags: frozenset[str] | None = None,
) -> bool:
    if allowed_tags is not None and elem.tag not in allowed_tags:
        return False
    if selector.startswith("#"):
        return elem.elem_id == selector[1:]
    if selector.startswith("name="):
        return elem.name == selector[5:].strip("\"'")
    if selector.lower() == elem.tag:
        return True
    if elem.elem_id == selector or elem.name == selector:
        return True
    return bool(elem.text) and elem.text.lower() == selector.lower()


def _browser_error(code: str, message: str) -> dict[str, Any]:
    return {
        "ok": False,
        "stage": "browser_sandbox",
        "error": code,
        "error_code": code,
        "message": message,
    }


class BrowserSandboxSidecarEngine:
    """Motor determinístico de sessões DOM sandboxed com allowlist, concorrência e TTL.

    Contrato fail-closed de sanitização DOM:
    - Descarta conteúdo de `<script>` e `<style>` durante o parsing HTML.
    - Aplica `sanitize_browser_dom_text` (fonte única canônica `triage_multimodal_text`)
      em `<title>`, `<body>`, valores de formulário e elementos selecionados/clicados,
      abortando fail-closed (`ok=False`, `error_code=BROWSER_DOM_PROMPT_INJECTION_BLOCKED`)
      sempre que qualquer campo acionar o triador canônico.
    """

    def __init__(
        self,
        config: BrowserSandboxConfig,
        *,
        traceparent: str | None = None,
        tracestate: str | None = None,
        transport: BrowserHttpTransport | None = None,
    ) -> None:
        if not isinstance(config, BrowserSandboxConfig):
            raise LangGraphContractError(
                "FAIL_CLOSED: config deve ser instância de BrowserSandboxConfig."
            )
        self._config = config
        self._active: dict[str, _BrowserSession] = {}
        self._expired: set[str] = set()
        self._transport = transport or BrowserHttpTransport(
            timeout_secs=config.request_timeout_ms / 1000.0,
            max_bytes=config.max_response_bytes,
            body_limit_policy="reject",
            default_headers={"User-Agent": "arkhe-mcp-browser-sidecar/1.0"},
            traceparent=traceparent,
            tracestate=tracestate,
        )

    @property
    def config(self) -> BrowserSandboxConfig:
        return self._config

    def _purge_expired(self, now: float | None = None) -> int:
        current = time.monotonic() if now is None else now
        expired_ids = [
            sid for sid, session in self._active.items() if current >= session.expires_at
        ]
        for sid in expired_ids:
            del self._active[sid]
            if len(self._expired) >= _MAX_EXPIRED_TOMBSTONES:
                self._expired.clear()
            self._expired.add(sid)
        return len(expired_ids)

    def _missing_session_error(self, session_id: str) -> dict[str, Any]:
        if session_id in self._expired:
            return _browser_error(
                "session_expired",
                f"FAIL_CLOSED: sessão {session_id!r} expirada automaticamente pelo TTL.",
            )
        return _browser_error(
            "session_not_found",
            f"FAIL_CLOSED: sessão {session_id!r} inexistente.",
        )

    def _fetch_via_transport(self, validated_url: str) -> tuple[int, str] | dict[str, Any]:
        try:
            response = self._transport.fetch(
                validated_url,
                method="GET",
                timeout_secs=self._config.request_timeout_ms / 1000.0,
                max_bytes=self._config.max_response_bytes,
                body_limit_policy="reject",
            )
            return response.status_code, response.decode_text(encoding="utf-8", errors="replace")
        except RuntimeClientError as exc:
            if exc.error_code == "http_redirect_blocked":
                return _browser_error("http_redirect_blocked", str(exc))
            if exc.error_code == "response_too_large":
                return _browser_error("response_too_large", str(exc))
            return _browser_error(
                "navigation_failed",
                f"FAIL_CLOSED: falha ao buscar {validated_url!r}: {exc}",
            )
        except Exception as exc:  # noqa: BLE001 - fronteira fail-closed de rede
            return _browser_error(
                "navigation_failed",
                f"FAIL_CLOSED: falha ao buscar {validated_url!r}: {exc}",
            )

    def handle_tool_call(
        self,
        tool_name: str,
        raw_arguments: Mapping[str, Any],
    ) -> tuple[bool, dict[str, Any]]:
        """Executa uma ferramenta `browser.*`, retornando `(is_error, structured_content)`."""
        try:
            args = validate_browser_tool_arguments(tool_name, raw_arguments)
        except LangGraphContractError as exc:
            return True, _browser_error("invalid_arguments", str(exc))

        if tool_name == "browser.navigate":
            return self._navigate(args["session_id"], args["url"])
        if tool_name == "browser.fill":
            return self._fill(args["session_id"], args["selector"], args["value"])
        if tool_name == "browser.click":
            return self._click(args["session_id"], args["selector"])
        if tool_name == "browser.extract_dom":
            return self._extract_dom(args["session_id"], args.get("selector"))
        return True, _browser_error(
            "unknown_tool", f"FAIL_CLOSED: ferramenta desconhecida {tool_name!r}."
        )

    @staticmethod
    def _triage_dom_text_or_abort(
        raw_text: str,
        *,
        context: str,
    ) -> tuple[str, dict[str, Any] | None]:
        sanitized, allowed = sanitize_browser_dom_text(raw_text)
        if not allowed:
            return "", _browser_error(
                BROWSER_DOM_PROMPT_INJECTION_BLOCKED,
                f"FAIL_CLOSED: prompt injection detectado no DOM ({context}).",
            )
        return sanitized, None

    @classmethod
    def _sanitize_parsed_document_or_abort(
        cls,
        parser: _DeterministicDomParser,
        *,
        context: str,
    ) -> tuple[str, str, list[_DomElement], dict[str, Any] | None]:
        safe_title, title_err = cls._triage_dom_text_or_abort(
            parser.title,
            context=f"{context}:title",
        )
        if title_err is not None:
            return "", "", [], title_err

        safe_full_text, body_err = cls._triage_dom_text_or_abort(
            parser.full_text,
            context=f"{context}:body",
        )
        if body_err is not None:
            return "", "", [], body_err

        safe_elements: list[_DomElement] = []
        for elem in parser.elements:
            safe_elem_text, text_err = cls._triage_dom_text_or_abort(
                elem.text,
                context=f"{context}:element_text",
            )
            if text_err is not None:
                return "", "", [], text_err
            safe_elem_value, value_err = cls._triage_dom_text_or_abort(
                elem.value,
                context=f"{context}:element_value",
            )
            if value_err is not None:
                return "", "", [], value_err
            safe_elements.append(
                _DomElement(
                    tag=elem.tag,
                    elem_id=elem.elem_id,
                    name=elem.name,
                    href=elem.href,
                    value=safe_elem_value,
                    text=safe_elem_text,
                )
            )
        return safe_title, safe_full_text, safe_elements, None

    def _navigate(self, session_id: str, raw_url: str) -> tuple[bool, dict[str, Any]]:
        try:
            validated_url = self._config.validate_url(raw_url)
        except LangGraphContractError as exc:
            return True, _browser_error("allowlist_or_ssrf_blocked", str(exc))

        now = time.monotonic()
        self._purge_expired(now)
        if (
            session_id not in self._active
            and len(self._active) >= self._config.max_concurrent_sessions
        ):
            return True, _browser_error(
                "max_concurrent_sessions_exceeded",
                f"FAIL_CLOSED: limite de sessões concorrentes atingido ({self._config.max_concurrent_sessions}).",
            )

        fetched = self._fetch_via_transport(validated_url)
        if isinstance(fetched, dict):
            return True, fetched
        status_code, html = fetched

        parser = _DeterministicDomParser()
        parser.feed(html)
        parser.close()

        safe_title, safe_full_text, safe_elements, triage_err = (
            self._sanitize_parsed_document_or_abort(parser, context="browser.navigate")
        )
        if triage_err is not None:
            return True, triage_err

        expires_at = time.monotonic() + (self._config.session_ttl_ms / 1000.0)
        self._expired.discard(session_id)
        self._active[session_id] = _BrowserSession(
            url=validated_url,
            title=safe_title,
            full_text=safe_full_text,
            elements=safe_elements,
            expires_at=expires_at,
        )
        return False, {
            "ok": True,
            "session_id": session_id,
            "url": validated_url,
            "status_code": status_code,
            "title": safe_title,
            "element_count": len(safe_elements),
            "ttl_ms": self._config.session_ttl_ms,
            "active_sessions": len(self._active),
        }

    def _fill(self, session_id: str, selector: str, value: str) -> tuple[bool, dict[str, Any]]:
        self._purge_expired()
        session = self._active.get(session_id)
        if session is None:
            return True, self._missing_session_error(session_id)

        target = next(
            (
                elem
                for elem in session.elements
                if _matches_selector(elem, selector, frozenset({"input", "textarea"}))
            ),
            None,
        )
        if target is None:
            return True, _browser_error(
                "element_not_found",
                f"FAIL_CLOSED: campo {selector!r} não encontrado na sessão {session_id!r}.",
            )
        target.value = value
        return False, {
            "ok": True,
            "session_id": session_id,
            "selector": selector,
            "element_id": target.elem_id or target.name,
            "value": target.value,
        }

    def _click(self, session_id: str, selector: str) -> tuple[bool, dict[str, Any]]:
        self._purge_expired()
        session = self._active.get(session_id)
        if session is None:
            return True, self._missing_session_error(session_id)

        target = next(
            (elem for elem in session.elements if _matches_selector(elem, selector)),
            None,
        )
        if target is None:
            return True, _browser_error(
                "element_not_found",
                f"FAIL_CLOSED: elemento {selector!r} não encontrado na sessão {session_id!r}.",
            )

        safe_clicked_text, click_text_err = self._triage_dom_text_or_abort(
            target.text,
            context="browser.click:clicked_text",
        )
        if click_text_err is not None:
            return True, click_text_err

        click_label = target.elem_id or target.name or selector
        clicked_tag = target.tag
        final_url = session.url

        if target.href:
            resolved = urljoin(session.url, target.href)
            try:
                validated_url = self._config.validate_url(resolved)
            except LangGraphContractError as exc:
                return True, _browser_error("allowlist_or_ssrf_blocked", str(exc))
            fetched = self._fetch_via_transport(validated_url)
            if isinstance(fetched, dict):
                return True, fetched
            _, html = fetched
            parser = _DeterministicDomParser()
            parser.feed(html)
            parser.close()
            safe_title, safe_full_text, safe_elements, nav_err = (
                self._sanitize_parsed_document_or_abort(parser, context="browser.click")
            )
            if nav_err is not None:
                return True, nav_err
            session.url = validated_url
            session.title = safe_title
            session.full_text = safe_full_text
            session.elements = safe_elements
            final_url = validated_url

        session.clicks.append(click_label)

        return False, {
            "ok": True,
            "session_id": session_id,
            "selector": selector,
            "clicked_tag": clicked_tag,
            "clicked_text": safe_clicked_text,
            "url": final_url,
            "click_count": len(session.clicks),
        }

    def _extract_dom(
        self,
        session_id: str,
        selector: str | None,
    ) -> tuple[bool, dict[str, Any]]:
        self._purge_expired()
        session = self._active.get(session_id)
        if session is None:
            return True, self._missing_session_error(session_id)

        safe_title, title_err = self._triage_dom_text_or_abort(
            session.title,
            context="browser.extract_dom:title",
        )
        if title_err is not None:
            return True, title_err

        safe_full_text, body_err = self._triage_dom_text_or_abort(
            session.full_text,
            context="browser.extract_dom:body",
        )
        if body_err is not None:
            return True, body_err

        inputs: dict[str, str] = {}
        for elem in session.elements:
            if elem.tag in ("input", "textarea"):
                key = elem.elem_id or elem.name
                if key:
                    safe_input_val, input_err = self._triage_dom_text_or_abort(
                        elem.value,
                        context="browser.extract_dom:input_value",
                    )
                    if input_err is not None:
                        return True, input_err
                    inputs[key] = safe_input_val

        selected: dict[str, Any] | None = None
        if selector is not None:
            target = next(
                (elem for elem in session.elements if _matches_selector(elem, selector)),
                None,
            )
            if target is None:
                return True, _browser_error(
                    "element_not_found",
                    f"FAIL_CLOSED: seletor {selector!r} não encontrado na sessão {session_id!r}.",
                )
            safe_sel_text, sel_text_err = self._triage_dom_text_or_abort(
                target.text,
                context="browser.extract_dom:selected_text",
            )
            if sel_text_err is not None:
                return True, sel_text_err
            safe_sel_value, sel_val_err = self._triage_dom_text_or_abort(
                target.value,
                context="browser.extract_dom:selected_value",
            )
            if sel_val_err is not None:
                return True, sel_val_err
            selected = {
                "tag": target.tag,
                "id": target.elem_id,
                "name": target.name,
                "text": safe_sel_text,
                "value": safe_sel_value,
                "href": target.href,
            }

        return False, {
            "ok": True,
            "session_id": session_id,
            "url": session.url,
            "title": safe_title,
            "text": safe_full_text,
            "inputs": inputs,
            "clicks": list(session.clicks),
            "selected": selected,
        }


def _config_from_env() -> BrowserSandboxConfig:
    raw_domains = os.environ.get("ARKHE_MCP_BROWSER_ALLOWED_DOMAINS", "")
    domains = tuple(d.strip() for d in raw_domains.split(",") if d.strip())
    max_sessions = int(os.environ.get("ARKHE_MCP_BROWSER_MAX_SESSIONS", "4"))
    ttl_ms = int(os.environ.get("ARKHE_MCP_BROWSER_TTL_MS", "30000"))
    max_bytes = int(os.environ.get("ARKHE_MCP_BROWSER_MAX_BYTES", "262144"))
    timeout_ms = int(os.environ.get("ARKHE_MCP_BROWSER_TIMEOUT_MS", "5000"))
    return BrowserSandboxConfig(
        allowed_domains=domains,
        max_concurrent_sessions=max_sessions,
        session_ttl_ms=ttl_ms,
        max_response_bytes=max_bytes,
        request_timeout_ms=timeout_ms,
    )


def run_stdio_mcp_server(
    config: BrowserSandboxConfig,
    *,
    traceparent: str | None = None,
    tracestate: str | None = None,
) -> None:
    """Executa o loop JSON-RPC 2.0 MCP sobre `stdin`/`stdout` no processo sidecar."""
    effective_traceparent = (
        traceparent
        if traceparent is not None
        else (os.environ.get("ARKHE_MCP_BROWSER_TRACEPARENT") or os.environ.get("TRACEPARENT"))
    )
    effective_tracestate = (
        tracestate
        if tracestate is not None
        else (os.environ.get("ARKHE_MCP_BROWSER_TRACESTATE") or os.environ.get("TRACESTATE"))
    )
    engine = BrowserSandboxSidecarEngine(
        config,
        traceparent=effective_traceparent,
        tracestate=effective_tracestate,
    )
    tools_payload = [
        {
            "name": name,
            "description": f"Operação DOM sandboxed `{name}` do sidecar MCP Arkhe.",
            "inputSchema": dict(MCP_BROWSER_TOOL_SCHEMAS[name]),
        }
        for name in MCP_BROWSER_TOOL_NAMES
    ]

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = strict_json_loads(line)
        except LangGraphContractError as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"JSON inválido: {exc}"},
            }
            sys.stdout.write(json.dumps(resp, ensure_ascii=False, allow_nan=False) + "\n")
            sys.stdout.flush()
            continue

        method = req.get("method")
        req_id = req.get("id")
        if method == "notifications/initialized" or req_id is None:
            continue

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "arkhe-mcp-browser-sidecar", "version": "0.1.0"},
                },
            }
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": tools_payload},
            }
        elif method == "tools/call":
            params = req.get("params") or {}
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            is_error, structured = engine.handle_tool_call(tool_name, arguments)
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(structured, ensure_ascii=False, allow_nan=False),
                        }
                    ],
                    "structuredContent": structured,
                    "isError": is_error,
                },
            }
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Método desconhecido: {method}"},
            }

        sys.stdout.write(json.dumps(resp, ensure_ascii=False, allow_nan=False) + "\n")
        sys.stdout.flush()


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
            wire = (json.dumps(payload, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
        except (TypeError, ValueError) as exc:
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
    "BROWSER_DOM_PROMPT_INJECTION_BLOCKED",
    "BrowserSandboxSidecarEngine",
    "MAX_MCP_RPC_LINE_BYTES",
    "McpBrowserSidecarClient",
    "build_sidecar_env",
    "run_stdio_mcp_server",
    "validate_sidecar_binary_path",
]


if __name__ == "__main__":
    run_stdio_mcp_server(_config_from_env())
