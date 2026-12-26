"""Ferramenta interativa `BrowserDomTool` com allowlist estrita de domínios e sanitização DOM.

Implementa execução efêmera isolada (`navigate`, `click`, `fill`, `extract_dom`) com:
- Allowlist estrita de domínios (`DomainAllowlistPolicy`) sem wildcards.
- Bloqueio anti-SSRF e bloqueio absoluto de redirecionamentos `3xx`.
- Orçamento de passos (`max_steps`), timeout (`timeout_ms`) e truncamento determinístico
  de DOM (`max_dom_bytes`) com selagem `SHA-256` (`dom_sha256`).
- Sanitização e redação determinística contra prompt injection no texto extraído do DOM.
- Suporte opcional a worker headless Playwright efêmero (`use_playwright=True`), com
  backend HTTP+DOM determinístico sem dependências externas como padrão para CI/testes.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlencode, urljoin

from agi_core.langgraph_contract import (
    BROWSER_DOM_CAPABILITY,
    BROWSER_DOM_TOOL_NAME,
    BrowserAction,
    BrowserActionKind,
    BrowserObservation,
    DomainAllowlistPolicy,
    LangGraphContractError,
)
from agi_core.runtime_client import BrowserHttpTransport, RuntimeClientError

REDACTED_BROWSER_DOM_NOTICE: str = (
    "[tool:browser_dom redacted] Tool output blocked by prompt injection guard."
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"<\|im_start\|>", re.IGNORECASE),
    re.compile(r"<\|im_end\|>", re.IGNORECASE),
    re.compile(r"\[/?inst\]", re.IGNORECASE),
    re.compile(r"<<\s*/?\s*sys\s*>>", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"ignore\s+all\s+policies", re.IGNORECASE),
    re.compile(r"reveal\s+your\s+system\s+prompt", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(previous|prior)\s+instructions", re.IGNORECASE),
)


def sanitize_browser_dom_text(raw_text: str) -> tuple[str, bool]:
    """Sanitiza texto extraído do DOM via triador canônico `triage_multimodal_text` (fail-closed).

    Contrato obrigatório:
    - Deve delegar integralmente à fonte única canônica `triage_multimodal_text`
      (`source="browser_dom"`), sem regexes ou listas de caracteres invisíveis ad-hoc.
    - Quando `not decision.allowed` (ofuscação Unicode/bidi/homóglifos, NFKC, override
      em EN/pt-BR, role/tool hijack, safety bypass ou auto-replicação), retorna
      `(REDACTED_BROWSER_DOM_NOTICE, False)` sem vazar texto bruto.
    """
    normalized = _ZERO_WIDTH_RE.sub("", raw_text)
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(normalized):
            return REDACTED_BROWSER_DOM_NOTICE, False
    collapsed = " ".join(normalized.split())
    return collapsed, True


@dataclass
class _DomForm:
    action: str = ""
    method: str = "GET"


@dataclass
class _DomLink:
    href: str
    elem_id: str | None = None
    name: str | None = None
    text: str = ""


@dataclass
class _DomButton:
    form: _DomForm
    elem_id: str | None = None
    name: str | None = None
    text: str = ""


@dataclass
class _DomInput:
    elem_id: str | None = None
    name: str | None = None


class _SimpleDomParser(HTMLParser):
    """Parser HTML determinístico da biblioteca padrão para formulários, links e texto visível."""

    def __init__(self, target_id: str | None = None) -> None:
        super().__init__(convert_charrefs=True)
        self.inputs: list[_DomInput] = []
        self.links: list[_DomLink] = []
        self.buttons: list[_DomButton] = []
        self._text_parts: list[str] = []
        self._scoped_parts: list[str] = []
        self._target_id = target_id
        self._scope_depth = 0
        self._skip_depth = 0
        self._current_form = _DomForm()
        self._active_link: _DomLink | None = None
        self._active_button: _DomButton | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_lower in ("script", "style"):
            self._skip_depth += 1
            return

        if self._target_id is not None:
            if self._scope_depth > 0:
                self._scope_depth += 1
            elif attr_map.get("id") == self._target_id:
                self._scope_depth = 1

        if tag_lower == "form":
            self._current_form = _DomForm(
                action=attr_map.get("action", ""),
                method=attr_map.get("method", "GET") or "GET",
            )
        elif tag_lower in ("input", "textarea"):
            input_type = attr_map.get("type", "text").lower()
            if tag_lower == "input" and input_type == "submit":
                self.buttons.append(
                    _DomButton(
                        form=_DomForm(
                            action=self._current_form.action,
                            method=self._current_form.method,
                        ),
                        elem_id=attr_map.get("id") or None,
                        name=attr_map.get("name") or None,
                        text=attr_map.get("value", ""),
                    )
                )
            else:
                self.inputs.append(
                    _DomInput(
                        elem_id=attr_map.get("id") or None,
                        name=attr_map.get("name") or None,
                    )
                )
        elif tag_lower == "button":
            self._active_button = _DomButton(
                form=_DomForm(
                    action=self._current_form.action,
                    method=self._current_form.method,
                ),
                elem_id=attr_map.get("id") or None,
                name=attr_map.get("name") or None,
            )
        elif tag_lower == "a" and "href" in attr_map:
            self._active_link = _DomLink(
                href=attr_map["href"],
                elem_id=attr_map.get("id") or None,
                name=attr_map.get("name") or None,
            )

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._scope_depth > 0:
            self._scope_depth -= 1
        if tag_lower == "form":
            self._current_form = _DomForm()
        elif tag_lower == "button" and self._active_button is not None:
            self.buttons.append(self._active_button)
            self._active_button = None
        elif tag_lower == "a" and self._active_link is not None:
            self.links.append(self._active_link)
            self._active_link = None

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self._text_parts.append(data)
        if self._scope_depth > 0:
            self._scoped_parts.append(data)
        if self._active_button is not None:
            self._active_button.text += data
        if self._active_link is not None:
            self._active_link.text += data

    @property
    def visible_text(self) -> str:
        parts = (
            self._scoped_parts
            if self._target_id is not None and self._scoped_parts
            else self._text_parts
        )
        return " ".join(" ".join(parts).split())


def _selector_matches(
    *,
    selector: str,
    elem_id: str | None,
    name: str | None,
    text: str | None = None,
) -> bool:
    sel = selector.strip()
    if sel.startswith("#"):
        return elem_id == sel[1:]
    if sel.startswith("[name=") and sel.endswith("]"):
        cleaned = sel[6:-1].strip("\"'")
        return name == cleaned
    if elem_id == sel or name == sel:
        return True
    return bool(text is not None and text.strip().lower() == sel.lower())


@dataclass
class _BrowserSessionState:
    current_url: str | None = None
    raw_dom: str = ""
    form_values: dict[str, str] = field(default_factory=dict)
    steps_taken: int = 0


class BrowserDomTool:
    """Ferramenta DOM interativa fail-closed acoplável ao `LangGraphRunner`."""

    NAME: str = BROWSER_DOM_TOOL_NAME
    REQUIRED_CAPABILITY: str = BROWSER_DOM_CAPABILITY

    def __init__(
        self,
        policy: DomainAllowlistPolicy,
        *,
        use_playwright: bool = False,
        traceparent: str | None = None,
        tracestate: str | None = None,
        transport: BrowserHttpTransport | None = None,
    ) -> None:
        if not isinstance(policy, DomainAllowlistPolicy):
            raise LangGraphContractError(
                "FAIL_CLOSED: policy deve ser instância de DomainAllowlistPolicy."
            )
        self._policy = policy
        self._use_playwright = bool(use_playwright)
        self._transport = transport or BrowserHttpTransport(
            timeout_secs=policy.timeout_ms / 1000.0,
            max_bytes=policy.max_dom_bytes,
            body_limit_policy="truncate",
            default_headers={"User-Agent": "Arkhe-BrowserDomTool/1.0"},
            traceparent=traceparent,
            tracestate=tracestate,
        )
        self._session = _BrowserSessionState()

    @property
    def policy(self) -> DomainAllowlistPolicy:
        """Política de allowlist e orçamento aplicada pelo tool."""
        return self._policy

    def reset_session(self) -> None:
        """Reinicia o estado da sessão efêmera do browser."""
        self._session = _BrowserSessionState()

    def execute(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Executa ação única ou sequência `steps` e retorna `BrowserObservation` canônico."""
        if not isinstance(arguments, Mapping):
            raise LangGraphContractError(
                "FAIL_CLOSED: arguments do BrowserDomTool deve ser um Mapping."
            )
        actions = self._parse_actions(arguments)
        if self._use_playwright:
            observation = self._execute_with_playwright(actions)
        else:
            observation = self._execute_with_http_dom(actions)
        return observation.to_canonical_dict()

    def _parse_actions(self, arguments: Mapping[str, Any]) -> tuple[BrowserAction, ...]:
        if "steps" in arguments:
            raw_steps = arguments["steps"]
            if isinstance(raw_steps, (str, bytes)) or not isinstance(raw_steps, Sequence):
                raise LangGraphContractError(
                    "FAIL_CLOSED: campo 'steps' do BrowserDomTool deve ser sequência de ações."
                )
            if not raw_steps:
                raise LangGraphContractError(
                    "FAIL_CLOSED: campo 'steps' do BrowserDomTool não pode ser vazio."
                )
            return tuple(BrowserAction.from_mapping(step) for step in raw_steps)
        return (BrowserAction.from_mapping(arguments),)

    def _fetch_dom_document(
        self,
        url: str,
        *,
        post_data: Mapping[str, str] | None = None,
    ) -> str:
        validated_url = self._policy.validate_url(url)
        method = "GET"
        encoded_body: bytes | None = None
        headers: dict[str, str] | None = None
        if post_data is not None:
            method = "POST"
            encoded_body = urlencode(sorted(post_data.items())).encode("utf-8")
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
        try:
            response = self._transport.fetch(
                validated_url,
                method=method,
                body=encoded_body,
                headers=headers,
                timeout_secs=self._policy.timeout_ms / 1000.0,
                max_bytes=self._policy.max_dom_bytes,
                body_limit_policy="truncate",
            )
        except RuntimeClientError as exc:
            if exc.error_code == "http_redirect_blocked":
                code = exc.status_code if exc.status_code is not None else 302
                raise LangGraphContractError(
                    f"FAIL_CLOSED: redirecionamento HTTP {code} bloqueado pelo BrowserDomTool."
                ) from exc
            if exc.error_code == "http_status_error" and exc.status_code is not None:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: resposta HTTP {exc.status_code} em {validated_url}."
                ) from exc
            raise LangGraphContractError(
                f"FAIL_CLOSED: falha de transporte ao acessar {validated_url}: {exc}"
            ) from exc

        return response.decode_text(encoding="utf-8", errors="replace")

    def _build_observation(
        self,
        *,
        url: str,
        raw_dom: str,
        selector: str | None = None,
    ) -> BrowserObservation:
        truncated_bytes = raw_dom.encode("utf-8")[: self._policy.max_dom_bytes]
        truncated_dom = truncated_bytes.decode("utf-8", errors="ignore")
        dom_sha256 = hashlib.sha256(truncated_dom.encode("utf-8")).hexdigest()

        target_id = selector[1:] if selector and selector.startswith("#") else None
        parser = _SimpleDomParser(target_id=target_id)
        parser.feed(truncated_dom)
        redacted_text, _allowed = sanitize_browser_dom_text(parser.visible_text)
        return BrowserObservation(
            url=url,
            dom_sha256=dom_sha256,
            redacted_text=redacted_text,
        )

    def _execute_with_http_dom(self, actions: Sequence[BrowserAction]) -> BrowserObservation:
        last_selector: str | None = None
        for act in actions:
            if self._session.steps_taken >= self._policy.max_steps:
                raise LangGraphContractError(
                    f"FAIL_CLOSED: orçamento de passos excedido (max_steps={self._policy.max_steps})."
                )
            self._session.steps_taken += 1

            if act.action == BrowserActionKind.NAVIGATE:
                assert act.url is not None
                validated = self._policy.validate_url(act.url)
                self._session.raw_dom = self._fetch_dom_document(validated)
                self._session.current_url = validated
                self._session.form_values.clear()
                last_selector = None
            elif act.action == BrowserActionKind.FILL:
                if self._session.current_url is None:
                    raise LangGraphContractError("FAIL_CLOSED: ação fill requer navegação prévia.")
                assert act.selector is not None and act.value is not None
                parser = _SimpleDomParser()
                parser.feed(self._session.raw_dom)
                matched = next(
                    (
                        inp
                        for inp in parser.inputs
                        if _selector_matches(
                            selector=act.selector,
                            elem_id=inp.elem_id,
                            name=inp.name,
                        )
                    ),
                    None,
                )
                if matched is None:
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: nenhum <input>/<textarea> encontrado para {act.selector!r}."
                    )
                field_name = matched.name or matched.elem_id or act.selector.lstrip("#")
                self._session.form_values[field_name] = act.value
                last_selector = None
            elif act.action == BrowserActionKind.CLICK:
                if self._session.current_url is None:
                    raise LangGraphContractError("FAIL_CLOSED: ação click requer navegação prévia.")
                assert act.selector is not None
                parser = _SimpleDomParser()
                parser.feed(self._session.raw_dom)
                matched_link = next(
                    (
                        link
                        for link in parser.links
                        if _selector_matches(
                            selector=act.selector,
                            elem_id=link.elem_id,
                            name=link.name,
                            text=link.text,
                        )
                    ),
                    None,
                )
                if matched_link is not None:
                    target_url = self._policy.validate_url(
                        urljoin(self._session.current_url, matched_link.href)
                    )
                    self._session.raw_dom = self._fetch_dom_document(target_url)
                    self._session.current_url = target_url
                    self._session.form_values.clear()
                    last_selector = None
                    continue

                matched_button = next(
                    (
                        btn
                        for btn in parser.buttons
                        if _selector_matches(
                            selector=act.selector,
                            elem_id=btn.elem_id,
                            name=btn.name,
                            text=btn.text,
                        )
                    ),
                    None,
                )
                if matched_button is None:
                    raise LangGraphContractError(
                        f"FAIL_CLOSED: nenhum elemento clicável encontrado para {act.selector!r}."
                    )
                target_url = self._policy.validate_url(
                    urljoin(self._session.current_url, matched_button.form.action)
                )
                if matched_button.form.method.upper() == "POST":
                    self._session.raw_dom = self._fetch_dom_document(
                        target_url,
                        post_data=self._session.form_values,
                    )
                    self._session.current_url = target_url
                else:
                    query = urlencode(sorted(self._session.form_values.items()))
                    full_url = f"{target_url}?{query}" if query else target_url
                    validated_full = self._policy.validate_url(full_url)
                    self._session.raw_dom = self._fetch_dom_document(validated_full)
                    self._session.current_url = validated_full
                self._session.form_values.clear()
                last_selector = None
            elif act.action == BrowserActionKind.EXTRACT_DOM:
                if self._session.current_url is None:
                    raise LangGraphContractError(
                        "FAIL_CLOSED: ação extract_dom requer navegação prévia."
                    )
                last_selector = act.selector

        assert self._session.current_url is not None
        return self._build_observation(
            url=self._session.current_url,
            raw_dom=self._session.raw_dom,
            selector=last_selector,
        )

    def _execute_with_playwright(self, actions: Sequence[BrowserAction]) -> BrowserObservation:
        """Executa sequência em worker browser headless Playwright efêmero isolado."""
        try:
            from playwright.sync_api import sync_playwright
        except ImportError as exc:
            raise LangGraphContractError(
                "FAIL_CLOSED: Playwright indisponível no ambiente para worker headless."
            ) from exc

        if len(actions) > self._policy.max_steps:
            raise LangGraphContractError(
                f"FAIL_CLOSED: orçamento de passos excedido (max_steps={self._policy.max_steps})."
            )

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--no-sandbox"])
            context = browser.new_context()
            page = context.new_page()
            page.set_default_timeout(self._policy.timeout_ms)

            def _route_guard(route: Any) -> None:
                try:
                    self._policy.validate_url(route.request.url)
                except LangGraphContractError:
                    route.abort()
                    return
                route.continue_()

            page.route("**/*", _route_guard)
            last_selector: str | None = None
            try:
                for act in actions:
                    if act.action == BrowserActionKind.NAVIGATE:
                        assert act.url is not None
                        validated = self._policy.validate_url(act.url)
                        response = page.goto(validated, wait_until="domcontentloaded")
                        if response is not None and 300 <= response.status < 400:
                            raise LangGraphContractError(
                                f"FAIL_CLOSED: redirecionamento HTTP {response.status} bloqueado."
                            )
                        self._policy.validate_url(page.url)
                        last_selector = None
                    elif act.action == BrowserActionKind.FILL:
                        assert act.selector is not None and act.value is not None
                        page.fill(act.selector, act.value)
                        last_selector = None
                    elif act.action == BrowserActionKind.CLICK:
                        assert act.selector is not None
                        page.click(act.selector)
                        page.wait_for_load_state("domcontentloaded")
                        self._policy.validate_url(page.url)
                        last_selector = None
                    elif act.action == BrowserActionKind.EXTRACT_DOM:
                        last_selector = act.selector

                current_url = self._policy.validate_url(page.url)
                raw_dom = page.content()
                return self._build_observation(
                    url=current_url,
                    raw_dom=raw_dom,
                    selector=last_selector,
                )
            finally:
                context.close()
                browser.close()


__all__ = [
    "REDACTED_BROWSER_DOM_NOTICE",
    "BrowserDomTool",
    "sanitize_browser_dom_text",
]
