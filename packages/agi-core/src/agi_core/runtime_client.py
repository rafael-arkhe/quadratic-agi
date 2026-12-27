"""Interface canônica e DTOs do cliente HTTP fino para `arkhe-runtime`.

Fornece os contratos fail-closed (`RuntimeEvidencePort` e `RuntimeHandoffPort`) para:
- `POST /v1/cognition/handoff`
- `GET /v1/evidence/{digest}`
- `GET /v1/wormgraph/receipts` (consulta episódica N1)
- Submissão JSON-RPC do copiloto N1 com autenticação delegada e timeout fail-closed

Autenticação exclusivamente via token delegado HMAC-SHA256 (`v1.<b64>.<sig>`),
preservando `can_execute_final_action = False` na camada cognitiva N1.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import math
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from agi_core.langgraph_contract import (
    DualEpochHeader,
    EscalationLevel,
    GovernanceMandate,
    HandoffLifecycleState,
    LangGraphContractError,
    MediaProvenanceTag,
    MultimodalTriageResult,
    Ring06HandoffEnvelope,
    TripwireEvent,
    canonical_json_dumps,
    strict_json_loads,
    strip_active_media_metadata,
    triage_multimodal_text,
)

RUNTIME_TOKEN_AUDIENCE = "arkhe-runtime"
RUNTIME_DEFAULT_ISSUER = "quadratic-agi-n1"
RUNTIME_DEFAULT_SCOPE = "work:submit evidence:read"
DEFAULT_DELEGATED_TOKEN_TTL_SECS = 60
MAX_DELEGATED_TOKEN_TTL_SECS = 300
MAX_DELEGATED_TOKEN_IAT_SKEW_SECS = 30
MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS = MAX_DELEGATED_TOKEN_IAT_SKEW_SECS
RUNTIME_HANDOFF_ADMITTED_STATUS = "admitted"
ADMITTED_HANDOFF_STATUS = RUNTIME_HANDOFF_ADMITTED_STATUS
DEFAULT_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_ERROR_BYTES = 64 * 1024
MAX_VISION_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_W3C_TRACEPARENT_BYTES = 128
MAX_W3C_TRACESTATE_BYTES = 512
BodyLimitPolicy = Literal["truncate", "reject"]
VALID_BODY_LIMIT_POLICIES: frozenset[str] = frozenset({"truncate", "reject"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)
_BLOCKED_METADATA_IPS: frozenset[ipaddress.IPv4Address | ipaddress.IPv6Address] = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")


class RuntimeClientError(RuntimeError):
    """Erro fail-closed em chamadas delegadas ao `arkhe-runtime`."""

    def __init__(
        self,
        message: str,
        *,
        quarantined: bool = False,
        status_code: int | None = None,
        http_status: int | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.quarantined = quarantined
        effective_status = status_code if status_code is not None else http_status
        self.status_code = effective_status
        self.http_status = effective_status
        self.error_code = error_code


class RuntimeHandoffRejectedError(RuntimeClientError):
    """Erro fail-closed quando `/v1/cognition/handoff` retorna status diferente de `admitted`."""

    def __init__(
        self,
        message: str,
        *,
        status: str | None = None,
        record_hash: str | None = None,
    ) -> None:
        super().__init__(message, quarantined=True)
        self.status = status
        self.record_hash = record_hash


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(encoded: str) -> bytes:
    pad = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def _strict_json_loads(raw: str | bytes | bytearray, *, context: str) -> Any:
    """Desserializa JSON estritamente fail-closed (F0.1) delegando a `langgraph_contract.strict_json_loads`."""
    try:
        return strict_json_loads(raw)
    except LangGraphContractError as exc:
        raise RuntimeClientError(f"FAIL_CLOSED: {context}: {exc}") from exc


def _strict_json_dumps_bytes(payload: Mapping[str, Any], *, context: str) -> bytes:
    """Serializa payload JSON canônico (F0.1, `allow_nan=False`, NFC + RFC 8785 JCS) em UTF-8."""
    try:
        return canonical_json_dumps(payload).encode("utf-8")
    except LangGraphContractError as exc:
        raise RuntimeClientError(f"FAIL_CLOSED: {context}: {exc}") from exc


def _validate_timeout_secs(timeout_secs: float) -> float:
    try:
        value = float(timeout_secs)
    except (TypeError, ValueError) as exc:
        raise RuntimeClientError("FAIL_CLOSED: timeout_secs inválido.") from exc
    if not math.isfinite(value) or value <= 0.0:
        raise RuntimeClientError("FAIL_CLOSED: timeout_secs deve ser finito e positivo.")
    return value


class _ReadableBytes(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...


def _validate_positive_byte_limit(value: int, *, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise RuntimeClientError(f"FAIL_CLOSED: {field_name} deve ser inteiro positivo.")
    return value


def _contains_ascii_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _normalize_w3c_traceparent(raw: str | None) -> str | None:
    """Valida e normaliza cabeçalho W3C `traceparent` (`<2hex>-<32hex>-<16hex>-<2hex>`).

    Retorna `None` para entradas ausentes, com caracteres de controle/CRLF, excedendo
    `MAX_W3C_TRACEPARENT_BYTES`, versão `ff` ou `trace-id`/`parent-id` nulos.
    """
    if not isinstance(raw, str) or _contains_ascii_control_chars(raw):
        return None
    cleaned = raw.strip().lower()
    if not cleaned or len(cleaned.encode("utf-8")) > MAX_W3C_TRACEPARENT_BYTES:
        return None
    parts = cleaned.split("-")
    if len(parts) != 4:
        return None
    version, trace_id, parent_id, flags = parts
    expected_lengths = (
        (version, 2),
        (trace_id, 32),
        (parent_id, 16),
        (flags, 2),
    )
    for part, expected_len in expected_lengths:
        if len(part) != expected_len or any(ch not in "0123456789abcdef" for ch in part):
            return None
    if version == "ff" or trace_id == "0" * 32 or parent_id == "0" * 16:
        return None
    return cleaned


def _normalize_w3c_tracestate(raw: str | None) -> str | None:
    """Valida e sanitiza cabeçalho W3C `tracestate` (ASCII imprimível, não vazio, <= 512 bytes)."""
    if not isinstance(raw, str) or _contains_ascii_control_chars(raw):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned.encode("utf-8")) > MAX_W3C_TRACESTATE_BYTES:
        return None
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in cleaned):
        return None
    return cleaned


def _resolve_w3c_trace_headers(
    *,
    traceparent: str | None = None,
    tracestate: str | None = None,
) -> dict[str, str]:
    """Resolve cabeçalhos W3C sanitizados com fallback opcional para contexto OpenTelemetry ativo."""
    if traceparent is not None:
        normalized_tp = _normalize_w3c_traceparent(traceparent)
        if normalized_tp is None:
            return {}
        resolved: dict[str, str] = {"traceparent": normalized_tp}
        normalized_ts = _normalize_w3c_tracestate(tracestate)
        if normalized_ts is not None:
            resolved["tracestate"] = normalized_ts
        return resolved

    try:
        from opentelemetry import propagate as otel_propagate  # type: ignore[import-not-found]
    except ImportError:
        return {}

    carrier: dict[str, str] = {}
    try:
        otel_propagate.inject(carrier)
    except Exception:
        return {}

    normalized_tp = _normalize_w3c_traceparent(carrier.get("traceparent"))
    if normalized_tp is None:
        return {}
    resolved = {"traceparent": normalized_tp}
    raw_tracestate = tracestate if tracestate is not None else carrier.get("tracestate")
    normalized_ts = _normalize_w3c_tracestate(raw_tracestate)
    if normalized_ts is not None:
        resolved["tracestate"] = normalized_ts
    return resolved


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Bloqueia qualquer redirecionamento HTTP (3xx) em modo fail-closed."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, msg, headers, newurl
        raise RuntimeClientError(
            f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).",
            status_code=int(code),
            error_code="http_redirect_blocked",
        )

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        del req, fp, msg, headers
        raise RuntimeClientError(
            f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).",
            status_code=int(code),
            error_code="http_redirect_blocked",
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


# Contrato fail-closed: o opener HTTP desabilita redirecionamentos (3xx) e proxies de
# ambiente (`urllib.request.ProxyHandler({})`) para impedir desvio de tráfego via
# HTTP_PROXY/HTTPS_PROXY/ALL_PROXY.
_NO_REDIRECT_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _validate_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_ips: bool,
    allow_loopback: bool = True,
    error_code: str | None = None,
) -> bool:
    """Valida um endereço IP em O(1) contra IMDS, link-local, RFC1918, CGNAT, ULA e reservados."""
    effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    if effective_ip.is_loopback:
        if not allow_loopback:
            raise RuntimeClientError(
                f"FAIL_CLOSED: endereço loopback bloqueado por política SSRF/DNS rebinding ({effective_ip}).",
                error_code=error_code,
            )
        return True
    if (
        effective_ip in _BLOCKED_METADATA_IPS
        or effective_ip.is_link_local
        or effective_ip.is_unspecified
        or effective_ip.is_multicast
        or effective_ip.is_reserved
    ):
        raise RuntimeClientError(
            f"FAIL_CLOSED: endereço IP bloqueado por política SSRF/metadata/reservado ({effective_ip}).",
            error_code=error_code,
        )
    if not allow_private_ips:
        is_cgnat = (
            isinstance(effective_ip, ipaddress.IPv4Address) and effective_ip in _CGNAT_NETWORK
        )
        is_ula = isinstance(effective_ip, ipaddress.IPv6Address) and effective_ip in _ULA_NETWORK
        if effective_ip.is_private or is_cgnat or is_ula or not effective_ip.is_global:
            raise RuntimeClientError(
                f"FAIL_CLOSED: endereço IP privado/CGNAT/ULA bloqueado por política SSRF ({effective_ip}).",
                error_code=error_code,
            )
    return False


def _validate_host_ip_or_dns(
    host: str,
    *,
    scheme: str,
    port: int | None,
    allow_private_ips: bool,
    resolve_dns: bool,
    error_code: str | None = None,
) -> bool:
    """Valida literal IP ou resolução DNS (`resolve_dns=True`) contra SSRF/IMDS/privado/rebinding."""
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        is_loopback = host == "localhost"
        if resolve_dns:
            effective_port = port if port is not None else (443 if scheme == "https" else 80)
            try:
                addrinfos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise RuntimeClientError(
                    f"FAIL_CLOSED: falha na resolução DNS do host '{host}': {exc}",
                    error_code=error_code,
                ) from exc
            if not addrinfos:
                raise RuntimeClientError(
                    f"FAIL_CLOSED: resolução DNS não retornou endereços para o host '{host}'.",
                    error_code=error_code,
                )
            for addrinfo in addrinfos:
                sockaddr = addrinfo[4]
                if not sockaddr:
                    raise RuntimeClientError(
                        f"FAIL_CLOSED: registro DNS inválido retornado para o host '{host}'.",
                        error_code=error_code,
                    )
                raw_ip = str(sockaddr[0]).split("%", 1)[0]
                try:
                    resolved_ip = ipaddress.ip_address(raw_ip)
                except ValueError as exc:
                    raise RuntimeClientError(
                        f"FAIL_CLOSED: endereço IP inválido na resolução DNS de '{host}': {raw_ip!r}",
                        error_code=error_code,
                    ) from exc
                _validate_ip_address(
                    resolved_ip,
                    allow_private_ips=allow_private_ips,
                    allow_loopback=is_loopback,
                    error_code=error_code,
                )
        return is_loopback
    return _validate_ip_address(
        ip_obj,
        allow_private_ips=allow_private_ips,
        allow_loopback=True,
        error_code=error_code,
    )


def _validate_outbound_base_url(
    base_url: str,
    *,
    allow_insecure_http: bool = False,
    allow_private_ips: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Valida `base_url` contra SSRF, credenciais embutidas, metadata/link-local, IPs privados, DNS rebinding e HTTP inseguro."""
    if not isinstance(base_url, str):
        raise RuntimeClientError("FAIL_CLOSED: base_url deve ser string válida.")
    cleaned = base_url.strip().rstrip("/")
    if not cleaned or any(ch.isspace() or ord(ch) < 0x20 for ch in cleaned):
        raise RuntimeClientError("FAIL_CLOSED: base_url vazio ou com caracteres inválidos.")

    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise RuntimeClientError("FAIL_CLOSED: base_url deve usar esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None:
        raise RuntimeClientError("FAIL_CLOSED: base_url não pode conter credenciais embutidas.")
    if parsed.query or parsed.fragment:
        raise RuntimeClientError("FAIL_CLOSED: base_url não pode conter query ou fragment.")
    if not parsed.hostname:
        raise RuntimeClientError("FAIL_CLOSED: base_url sem hostname válido.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise RuntimeClientError("FAIL_CLOSED: porta inválida em base_url.") from exc

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in _BLOCKED_METADATA_HOSTS:
        raise RuntimeClientError(
            f"FAIL_CLOSED: host de destino bloqueado por política SSRF/metadata ({host or 'vazio'})."
        )

    is_loopback = _validate_host_ip_or_dns(
        host,
        scheme=parsed.scheme,
        port=port,
        allow_private_ips=allow_private_ips,
        resolve_dns=resolve_dns,
    )

    if parsed.scheme == "http" and not is_loopback and not allow_insecure_http:
        raise RuntimeClientError(
            "FAIL_CLOSED: base_url não-loopback exige esquema https:// (ou allow_insecure_http=True explícito)."
        )
    return cleaned


def _validate_outbound_request_url(
    url: str,
    *,
    allow_insecure_http: bool = False,
    allow_private_ips: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Valida URL completa de requisição HTTP contra SSRF, userinfo, metadata/link-local, IPs privados, DNS rebinding e HTTP inseguro."""
    if not isinstance(url, str):
        raise RuntimeClientError(
            "FAIL_CLOSED: url deve ser string válida.",
            error_code="ssrf_blocked",
        )
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise RuntimeClientError(
            "FAIL_CLOSED: url vazia ou com caracteres inválidos.",
            error_code="ssrf_blocked",
        )
    if "\\" in cleaned:
        raise RuntimeClientError(
            "FAIL_CLOSED: url não pode conter barra invertida.",
            error_code="ssrf_blocked",
        )

    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise RuntimeClientError(
            "FAIL_CLOSED: url deve usar esquema http:// ou https://.",
            error_code="ssrf_blocked",
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise RuntimeClientError(
            "FAIL_CLOSED: url não pode conter credenciais embutidas.",
            error_code="ssrf_blocked",
        )
    if not parsed.hostname:
        raise RuntimeClientError(
            "FAIL_CLOSED: url sem hostname válido.",
            error_code="ssrf_blocked",
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise RuntimeClientError(
            "FAIL_CLOSED: porta inválida em url.",
            error_code="ssrf_blocked",
        ) from exc

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in _BLOCKED_METADATA_HOSTS:
        raise RuntimeClientError(
            f"FAIL_CLOSED: host de destino bloqueado por política SSRF/metadata ({host or 'vazio'}).",
            error_code="ssrf_blocked",
        )

    is_loopback = _validate_host_ip_or_dns(
        host,
        scheme=parsed.scheme,
        port=port,
        allow_private_ips=allow_private_ips,
        resolve_dns=resolve_dns,
        error_code="ssrf_blocked",
    )

    if parsed.scheme == "http" and not is_loopback and not allow_insecure_http:
        raise RuntimeClientError(
            "FAIL_CLOSED: url não-loopback exige esquema https:// (ou allow_insecure_http=True explícito).",
            error_code="ssrf_blocked",
        )
    return cleaned


def _read_bounded_bytes(resp: _ReadableBytes, max_bytes: int) -> bytes:
    """Lê no máximo `max_bytes` de `resp` (via `read(max_bytes + 1)`) falhando fechado se exceder."""
    limit = _validate_positive_byte_limit(max_bytes, field_name="max_bytes")
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise RuntimeClientError(
            f"FAIL_CLOSED: corpo da resposta HTTP excedeu o limite máximo permitido ({limit} bytes).",
            error_code="response_too_large",
        )
    return data


def _normalize_digest_hex(value: str, *, field_name: str) -> str:
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise RuntimeClientError(
            f"FAIL_CLOSED: {field_name} deve ser digest hexadecimal de 64 caracteres."
        )
    return cleaned


def sign_delegated_runtime_token(
    *,
    tenant_id: str,
    signing_key: bytes,
    issuer: str = RUNTIME_DEFAULT_ISSUER,
    scope: str = RUNTIME_DEFAULT_SCOPE,
    ttl_secs: int = DEFAULT_DELEGATED_TOKEN_TTL_SECS,
    now_unix: int | None = None,
) -> str:
    """Assina um token delegado `v1.<b64>.<sig>` com HMAC-SHA256 compatível com `arkhe-runtime`."""
    if not signing_key or not signing_key.strip():
        raise RuntimeClientError("FAIL_CLOSED: chave de delegação HMAC-SHA256 vazia.")
    actor = tenant_id.strip()
    if not actor:
        raise RuntimeClientError("FAIL_CLOSED: tenant_id/actor vazio para token delegado.")
    if ttl_secs <= 0:
        raise RuntimeClientError("FAIL_CLOSED: ttl_secs deve ser positivo.")
    now = int(time.time()) if now_unix is None else int(now_unix)
    claims = {
        "tenant_id": actor,
        "iss": issuer,
        "aud": RUNTIME_TOKEN_AUDIENCE,
        "scope": scope,
        "iat": now,
        "exp": now + ttl_secs,
        "jti": str(uuid.uuid4()),
    }
    payload_b64 = _b64url_encode(
        _strict_json_dumps_bytes(
            claims,
            context="serialização JSON de claims do token delegado",
        )
    )
    signing_input = f"v1.{payload_b64}"
    sig = hmac.new(signing_key, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def verify_delegated_runtime_token(
    token: str,
    signing_key: bytes,
    *,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Verifica assinatura HMAC-SHA256, audiência e expiração de um token delegado `v1.<b64>.<sig>`."""
    if not signing_key:
        raise RuntimeClientError("FAIL_CLOSED: chave de delegação não configurada.")
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != "v1" or not parts[1] or not parts[2]:
        raise RuntimeClientError("FAIL_CLOSED: formato de token delegado inválido.")
    signing_input = f"v1.{parts[1]}"
    expected_sig = hmac.new(signing_key, signing_input.encode("ascii"), hashlib.sha256).digest()
    try:
        provided_sig = _b64url_decode(parts[2])
    except Exception as exc:
        raise RuntimeClientError("FAIL_CLOSED: assinatura base64 inválida.") from exc
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise RuntimeClientError("FAIL_CLOSED: assinatura HMAC-SHA256 inválida.")
    try:
        claims = _strict_json_loads(
            _b64url_decode(parts[1]),
            context="claims JSON do token delegado",
        )
    except RuntimeClientError:
        raise
    except Exception as exc:
        raise RuntimeClientError("FAIL_CLOSED: claims JSON inválidos.") from exc
    if not isinstance(claims, dict):
        raise RuntimeClientError("FAIL_CLOSED: claims inválidos.")
    now = int(time.time()) if now_unix is None else int(now_unix)
    tenant_raw = claims.get("tenant_id")
    iss_raw = claims.get("iss")
    jti_raw = claims.get("jti")
    scope_raw = claims.get("scope")
    aud = claims.get("aud")
    iat = claims.get("iat")
    exp = claims.get("exp")
    tenant = tenant_raw.strip() if isinstance(tenant_raw, str) else ""
    iss = iss_raw.strip() if isinstance(iss_raw, str) else ""
    jti = jti_raw.strip() if isinstance(jti_raw, str) else ""
    has_scope = isinstance(scope_raw, str) and bool(scope_raw.split())
    if (
        not isinstance(iat, int)
        or isinstance(iat, bool)
        or not isinstance(exp, int)
        or isinstance(exp, bool)
    ):
        raise RuntimeClientError("FAIL_CLOSED: token delegado expirado ou com claims inválidos.")
    if (
        not tenant
        or not iss
        or not jti
        or not has_scope
        or aud != RUNTIME_TOKEN_AUDIENCE
        or exp <= now
        or iat > now + MAX_DELEGATED_TOKEN_IAT_SKEW_SECS
        or exp <= iat
        or (exp - iat) > MAX_DELEGATED_TOKEN_TTL_SECS
    ):
        raise RuntimeClientError("FAIL_CLOSED: token delegado expirado ou com claims inválidos.")
    return claims


@dataclass(frozen=True)
class CognitionHandoffRequest:
    """Payload canônico de `WorkerExecutionRecord` para `POST /v1/cognition/handoff` alinhado ao Ring 0–6 v7."""

    module_id: str
    module_version: str
    input_digest: str
    output_digest: str
    evidence_refs: tuple[str, ...]
    execution_id: str
    confidence_bps: int | None = None
    uncertainty_note: str | None = None
    policy_epoch: int | None = None
    safety_plane_epoch: int | None = None
    handoff_state: HandoffLifecycleState | None = None
    ring06_envelope: Ring06HandoffEnvelope | None = None
    provenance_tags: tuple[MediaProvenanceTag, ...] = ()

    def to_wire_dict(self) -> dict[str, Any]:
        """Serializa no formato JSON esperado por `POST /v1/cognition/handoff`."""
        body: dict[str, Any] = {
            "module_id": self.module_id,
            "module_version": self.module_version,
            "input_digest": self.input_digest,
            "output_digest": self.output_digest,
            "evidence_refs": list(self.evidence_refs),
            "execution_id": self.execution_id,
        }
        if self.confidence_bps is not None:
            body["confidence_bps"] = self.confidence_bps
        if self.uncertainty_note is not None:
            body["uncertainty_note"] = self.uncertainty_note
        if self.ring06_envelope is not None:
            body["ring06_envelope"] = self.ring06_envelope.to_canonical_dict()
            body["policy_epoch"] = self.ring06_envelope.epochs.policy_epoch
            body["safety_plane_epoch"] = self.ring06_envelope.epochs.safety_plane_epoch
            body["handoff_state"] = self.ring06_envelope.handoff_state.value
        else:
            if self.policy_epoch is not None:
                body["policy_epoch"] = self.policy_epoch
            if self.safety_plane_epoch is not None:
                body["safety_plane_epoch"] = self.safety_plane_epoch
            if self.handoff_state is not None:
                body["handoff_state"] = (
                    self.handoff_state.value
                    if isinstance(self.handoff_state, HandoffLifecycleState)
                    else str(self.handoff_state)
                )
        if self.provenance_tags:
            body["provenance_tags"] = [tag.to_canonical_dict() for tag in self.provenance_tags]
        return body


@dataclass(frozen=True)
class CognitionHandoffResponse:
    """Resposta normalizada de `POST /v1/cognition/handoff` (contrato fail-closed: somente `status == "admitted"` aprova)."""

    status: str
    record_hash: str
    worker_digest: str
    execution_id: str
    intent_digest: str | None = None
    causal_envelopes: tuple[str, ...] = ()
    handoff_state: HandoffLifecycleState | None = None
    epochs: DualEpochHeader | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def is_admitted(self) -> bool:
        """Indica se a proposta foi explicitamente admitida pelo `arkhe-runtime`."""
        return self.status == RUNTIME_HANDOFF_ADMITTED_STATUS


@dataclass(frozen=True)
class RuntimeEvidenceEnvelope:
    """Envelope de evidência retornado por `GET /v1/evidence/{digest}`."""

    record_hash: str
    kind: str
    subject: Any = None
    payload_digest: Any = None
    policy_digest: Any = None
    causal_parents: tuple[Any, ...] = ()
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GroundedRegionRecord:
    """Região visual extraída pelo serving gateway ancorada ao `image_sha256` com proveniência `C4`."""

    region_id: str
    label: str
    text: str
    bbox: tuple[float, float, float, float]
    confidence: float
    image_sha256: str
    provenance: MediaProvenanceTag | None = None


@dataclass(frozen=True)
class GroundedDocumentResult:
    """Resultado estruturado de `POST /v1/serving/vision/extract` com triagem `C3` e proveniência `C4`."""

    tenant_id: str
    model: str
    backend: str
    mime_type: str
    image_sha256: str
    width: int
    height: int
    payload_bytes: int
    extracted_text: str
    regions: tuple[GroundedRegionRecord, ...]
    record_digest: str
    signature: str
    signature_alg: str
    provenance: MediaProvenanceTag | None = None
    triage_result: MultimodalTriageResult | None = None
    stripped_metadata_fields: tuple[str, ...] = ()
    epochs: DualEpochHeader | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class VisionServingPort(Protocol):
    """Porta fina fail-closed para extração visual/OCR via `POST /v1/serving/vision/extract`."""

    def extract_vision_document(
        self,
        *,
        tenant_id: str,
        model: str,
        mime_type: str,
        image_bytes: bytes,
        backend: str = "vllm",
        prompt: str | None = None,
        timeout_secs: float | None = None,
    ) -> GroundedDocumentResult:
        """Envia imagem ao serving gateway e valida fail-closed o `image_sha256` e regiões ancoradas."""
        ...


@runtime_checkable
class RuntimeEvidencePort(Protocol):
    """Porta fail-closed para leitura de evidências e memória episódica no `arkhe-runtime`."""

    def get_evidence(
        self,
        digest: str,
        *,
        actor: str | None = None,
    ) -> RuntimeEvidenceEnvelope:
        """Consulta envelope de evidência em `GET /v1/evidence/{digest}` com HMAC-SHA256 delegado."""
        ...

    def query_episodic_receipts(
        self,
        *,
        intent_category: str | None = None,
        consent_scope: str | None = None,
        limit: int = 16,
        actor: str | None = None,
        timeout_secs: float | None = None,
    ) -> list[dict[str, Any]]:
        """Consulta recibos episódicos finalizados em `GET /v1/wormgraph/receipts` com HMAC-SHA256 delegado."""
        ...


@runtime_checkable
class RuntimeHandoffPort(RuntimeEvidencePort, Protocol):
    """Porta canônica para handoff cognitivo, evidência episódica e RPC do copiloto no `arkhe-runtime`."""

    def submit_cognition_handoff(
        self,
        request: CognitionHandoffRequest,
        *,
        actor: str | None = None,
    ) -> CognitionHandoffResponse:
        """Submete proposta cognitiva a `POST /v1/cognition/handoff` com HMAC-SHA256 delegado.

        Deve falhar fechado (levantar `RuntimeClientError`) sempre que o servidor rejeitar
        a proposta (HTTP 403 `CONTAINMENT_QUARANTINED`) ou omitir/divergir de `status == "admitted"`.
        """
        ...

    def submit_copilot_rpc(
        self,
        method: str,
        params: list[Any],
        *,
        actor: str | None = None,
        path: str = "",
        timeout_secs: float | None = None,
    ) -> Any:
        """Executa chamada JSON-RPC 2.0 do copiloto com token delegado HMAC-SHA256 e timeout fail-closed."""
        ...


class HttpRuntimeClient:
    """Cliente HTTP fino e fail-closed para `arkhe-runtime` (handoff, evidência, episódico e RPC do copiloto)."""

    def __init__(
        self,
        *,
        base_url: str,
        delegation_key: bytes | str,
        actor: str = "quadratic-agi-n1",
        issuer: str = RUNTIME_DEFAULT_ISSUER,
        scope: str = RUNTIME_DEFAULT_SCOPE,
        ttl_secs: int = DEFAULT_DELEGATED_TOKEN_TTL_SECS,
        timeout_secs: float = 10.0,
        allow_insecure_http: bool = False,
        allow_private_ips: bool = False,
        resolve_dns: bool = False,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_error_bytes: int = DEFAULT_MAX_ERROR_BYTES,
    ) -> None:
        cleaned_url = _validate_outbound_base_url(
            base_url,
            allow_insecure_http=allow_insecure_http,
            allow_private_ips=allow_private_ips,
            resolve_dns=resolve_dns,
        )
        key_bytes = (
            delegation_key.encode("utf-8")
            if isinstance(delegation_key, str)
            else bytes(delegation_key)
        )
        if not key_bytes or not key_bytes.strip():
            raise RuntimeClientError("FAIL_CLOSED: delegation_key HMAC-SHA256 vazia.")
        cleaned_actor = actor.strip()
        if not cleaned_actor:
            raise RuntimeClientError("FAIL_CLOSED: actor padrão vazio.")
        if ttl_secs <= 0:
            raise RuntimeClientError("FAIL_CLOSED: ttl_secs deve ser positivo.")
        self.base_url = cleaned_url
        self._delegation_key = key_bytes
        self.default_actor = cleaned_actor
        self.issuer = issuer
        self.scope = scope
        self.ttl_secs = ttl_secs
        self.timeout_secs = _validate_timeout_secs(timeout_secs)
        self.allow_insecure_http = bool(allow_insecure_http)
        self.allow_private_ips = bool(allow_private_ips)
        self.resolve_dns = bool(resolve_dns)
        self.max_response_bytes = _validate_positive_byte_limit(
            max_response_bytes,
            field_name="max_response_bytes",
        )
        self.max_error_bytes = _validate_positive_byte_limit(
            max_error_bytes,
            field_name="max_error_bytes",
        )

    @classmethod
    def from_env(cls) -> HttpRuntimeClient:
        """Constrói `HttpRuntimeClient` via `ARKHE_RUNTIME_URL`, `ARKHE_RUNTIME_DELEGATION_KEY` e `ARKHE_RUNTIME_ACTOR`."""
        base_url = os.environ.get("ARKHE_RUNTIME_URL", "").strip()
        delegation_key = os.environ.get("ARKHE_RUNTIME_DELEGATION_KEY", "")
        actor = os.environ.get("ARKHE_RUNTIME_ACTOR", "quadratic-agi-n1").strip()
        if not base_url:
            raise RuntimeClientError("FAIL_CLOSED: ARKHE_RUNTIME_URL ausente no ambiente.")
        if not delegation_key.strip():
            raise RuntimeClientError(
                "FAIL_CLOSED: ARKHE_RUNTIME_DELEGATION_KEY ausente no ambiente."
            )
        return cls(base_url=base_url, delegation_key=delegation_key, actor=actor)

    def _mint_bearer(self, actor: str | None) -> str:
        effective_actor = (actor or self.default_actor).strip()
        if not effective_actor:
            raise RuntimeClientError("FAIL_CLOSED: ator vazio para assinatura HMAC-SHA256.")
        return sign_delegated_runtime_token(
            tenant_id=effective_actor,
            signing_key=self._delegation_key,
            issuer=self.issuer,
            scope=self.scope,
            ttl_secs=self.ttl_secs,
        )

    def _request_json_raw(
        self,
        *,
        method: str,
        path: str,
        actor: str | None,
        payload: dict[str, Any] | None = None,
        timeout_secs: float | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> Any:
        effective_timeout = (
            self.timeout_secs if timeout_secs is None else _validate_timeout_secs(timeout_secs)
        )
        token = self._mint_bearer(actor)
        url = f"{self.base_url}{path}"
        data = None
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            **_resolve_w3c_trace_headers(traceparent=traceparent, tracestate=tracestate),
        }
        if payload is not None:
            data = _strict_json_dumps_bytes(
                payload,
                context=f"payload JSON inválido para {method} {path}",
            )
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=effective_timeout) as resp:
                raw_body = _read_bounded_bytes(resp, self.max_response_bytes)
        except urllib.error.HTTPError as exc:
            detail = _read_bounded_bytes(exc, self.max_error_bytes).decode(
                "utf-8", errors="replace"
            )
            if exc.code == 403:
                try:
                    err_payload = _strict_json_loads(
                        detail,
                        context=f"corpo de erro HTTP 403 de {method} {path}",
                    )
                except RuntimeClientError:
                    err_payload = None
                if (
                    isinstance(err_payload, dict)
                    and err_payload.get("code") == "CONTAINMENT_QUARANTINED"
                ):
                    raw_record_hash = err_payload.get("record_hash")
                    record_hash = (
                        raw_record_hash.strip()
                        if isinstance(raw_record_hash, str) and raw_record_hash.strip()
                        else None
                    )
                    raise RuntimeHandoffRejectedError(
                        f"FAIL_CLOSED: arkhe-runtime retornou HTTP 403 em {method} {path}: {detail}",
                        status="quarantined",
                        record_hash=record_hash,
                    ) from exc
            raise RuntimeClientError(
                f"FAIL_CLOSED: arkhe-runtime retornou HTTP {exc.code} em {method} {path}: {detail}",
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise RuntimeClientError(
                f"FAIL_CLOSED: falha de conexão/timeout ao arkhe-runtime em {method} {path}: {reason}"
            ) from exc

        return _strict_json_loads(
            raw_body,
            context=f"resposta JSON inválida de {method} {path}",
        )

    def _request_json(
        self,
        *,
        method: str,
        path: str,
        actor: str | None,
        payload: dict[str, Any] | None = None,
        timeout_secs: float | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> dict[str, Any]:
        parsed = self._request_json_raw(
            method=method,
            path=path,
            actor=actor,
            payload=payload,
            timeout_secs=timeout_secs,
            traceparent=traceparent,
            tracestate=tracestate,
        )
        if not isinstance(parsed, dict):
            raise RuntimeClientError(
                f"FAIL_CLOSED: resposta de {method} {path} deve ser objeto JSON."
            )
        return parsed

    def request_json_with_status(
        self,
        *,
        method: str,
        path: str,
        payload: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
        actor: str | None = None,
        timeout_secs: float | None = None,
        allow_status_codes: frozenset[int] = frozenset(),
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Executa requisição HTTP JSON autenticada com HMAC-SHA256 e retorna `(status_code, body)`.

        Permite tratar status explicitamente permitidos (ex.: HTTP 404 em consultas de
        existência de experimento) mantendo comportamento fail-closed para qualquer outro erro.
        """
        effective_timeout = (
            self.timeout_secs if timeout_secs is None else _validate_timeout_secs(timeout_secs)
        )
        token = self._mint_bearer(actor)
        full_path = f"{path}?{urllib.parse.urlencode(query)}" if query else path
        url = f"{self.base_url}{full_path}"
        data = None
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            **_resolve_w3c_trace_headers(traceparent=traceparent, tracestate=tracestate),
        }
        if payload is not None:
            data = _strict_json_dumps_bytes(
                payload,
                context=f"payload JSON inválido para {method} {path}",
            )
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=effective_timeout) as resp:
                status = int(resp.status)
                raw_body = _read_bounded_bytes(resp, self.max_response_bytes)
        except urllib.error.HTTPError as exc:
            err_body = _read_bounded_bytes(exc, self.max_error_bytes).decode(
                "utf-8", errors="replace"
            )
            if exc.code in allow_status_codes:
                if not err_body.strip():
                    parsed_err: Any = {}
                else:
                    try:
                        parsed_err = _strict_json_loads(
                            err_body,
                            context=f"corpo de erro HTTP {exc.code} de {method} {path}",
                        )
                    except RuntimeClientError:
                        parsed_err = {"message": err_body}
                if not isinstance(parsed_err, dict):
                    parsed_err = {"message": err_body}
                return int(exc.code), parsed_err
            raise RuntimeClientError(
                f"FAIL_CLOSED: endpoint HTTP retornou status {exc.code} em {method} {path}: {err_body}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise RuntimeClientError(
                f"FAIL_CLOSED: falha HTTP/timeout em {method} {path} ({url}): {reason}"
            ) from exc

        if not raw_body.strip():
            return status, {}
        parsed = _strict_json_loads(
            raw_body,
            context=f"resposta JSON inválida de {method} {path}",
        )
        if not isinstance(parsed, dict):
            raise RuntimeClientError(
                f"FAIL_CLOSED: resposta de {method} {path} deve ser objeto JSON."
            )
        return status, parsed

    def submit_cognition_handoff(
        self,
        request: CognitionHandoffRequest,
        *,
        actor: str | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> CognitionHandoffResponse:
        """Submete `WorkerExecutionRecord` a `POST /v1/cognition/handoff` com HMAC-SHA256 delegado."""
        if not request.module_id.strip() or not request.module_version.strip():
            raise RuntimeClientError("FAIL_CLOSED: module_id e module_version são obrigatórios.")
        if not request.execution_id.strip():
            raise RuntimeClientError("FAIL_CLOSED: execution_id é obrigatório.")
        if len(request.evidence_refs) < 2:
            raise RuntimeClientError(
                "FAIL_CLOSED: evidence_refs exige ao menos 2 digests canônicos."
            )

        normalized_req = CognitionHandoffRequest(
            module_id=request.module_id.strip(),
            module_version=request.module_version.strip(),
            input_digest=_normalize_digest_hex(request.input_digest, field_name="input_digest"),
            output_digest=_normalize_digest_hex(request.output_digest, field_name="output_digest"),
            evidence_refs=tuple(
                _normalize_digest_hex(ref, field_name="evidence_refs")
                for ref in request.evidence_refs
            ),
            execution_id=request.execution_id.strip(),
            confidence_bps=request.confidence_bps,
            uncertainty_note=request.uncertainty_note,
            policy_epoch=request.policy_epoch,
            safety_plane_epoch=request.safety_plane_epoch,
            handoff_state=request.handoff_state,
            ring06_envelope=request.ring06_envelope,
            provenance_tags=request.provenance_tags,
        )

        body = self._request_json(
            method="POST",
            path="/v1/cognition/handoff",
            actor=actor,
            payload=normalized_req.to_wire_dict(),
            traceparent=traceparent,
            tracestate=tracestate,
        )
        raw_status = body.get("status")
        status = raw_status.strip() if isinstance(raw_status, str) else ""
        record_hash = str(body.get("record_hash", "")).strip()
        if status != RUNTIME_HANDOFF_ADMITTED_STATUS:
            raise RuntimeHandoffRejectedError(
                f"FAIL_CLOSED: resposta de /v1/cognition/handoff com status não admitido ({status or 'ausente'}).",
                status=status or None,
                record_hash=record_hash or None,
            )
        if not record_hash:
            raise RuntimeClientError(
                "FAIL_CLOSED: resposta de /v1/cognition/handoff sem record_hash."
            )
        causal_raw = body.get("causal_envelopes", [])
        causal = tuple(str(item) for item in causal_raw) if isinstance(causal_raw, list) else ()
        raw_handoff_state = body.get("handoff_state")
        parsed_handoff_state: HandoffLifecycleState | None = None
        if raw_handoff_state is not None:
            try:
                parsed_handoff_state = HandoffLifecycleState(str(raw_handoff_state).strip().lower())
            except ValueError as exc:
                raise RuntimeClientError(
                    f"FAIL_CLOSED: handoff_state inválido retornado pelo runtime: {raw_handoff_state!r}."
                ) from exc
        parsed_epochs: DualEpochHeader | None = None
        if "policy_epoch" in body or "safety_plane_epoch" in body:
            try:
                parsed_epochs = DualEpochHeader(
                    policy_epoch=body["policy_epoch"],
                    safety_plane_epoch=body["safety_plane_epoch"],
                )
            except (KeyError, LangGraphContractError) as exc:
                raise RuntimeClientError(
                    f"FAIL_CLOSED: cabeçalho dual-epoch inválido retornado pelo runtime: {exc}"
                ) from exc
        return CognitionHandoffResponse(
            status=status,
            record_hash=record_hash,
            worker_digest=str(body.get("worker_digest", record_hash)),
            execution_id=str(body.get("execution_id", normalized_req.execution_id)),
            intent_digest=(
                str(body["intent_digest"]) if body.get("intent_digest") is not None else None
            ),
            causal_envelopes=causal,
            handoff_state=parsed_handoff_state,
            epochs=parsed_epochs,
            raw=body,
        )

    def get_evidence(
        self,
        digest: str,
        *,
        actor: str | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> RuntimeEvidenceEnvelope:
        """Consulta envelope de evidência em `GET /v1/evidence/{digest}` com HMAC-SHA256 delegado."""
        normalized_digest = _normalize_digest_hex(digest, field_name="digest")
        body = self._request_json(
            method="GET",
            path=f"/v1/evidence/{normalized_digest}",
            actor=actor,
            traceparent=traceparent,
            tracestate=tracestate,
        )
        record_hash = str(body.get("record_hash", "")).strip()
        kind = str(body.get("kind", "")).strip()
        if not record_hash or not kind:
            raise RuntimeClientError(
                "FAIL_CLOSED: resposta de /v1/evidence/{digest} sem record_hash ou kind."
            )
        parents_raw = body.get("causal_parents", [])
        parents = tuple(parents_raw) if isinstance(parents_raw, list) else ()
        return RuntimeEvidenceEnvelope(
            record_hash=record_hash,
            kind=kind,
            subject=body.get("subject"),
            payload_digest=body.get("payload_digest"),
            policy_digest=body.get("policy_digest"),
            causal_parents=parents,
            raw=body,
        )

    def query_episodic_receipts(
        self,
        *,
        intent_category: str | None = None,
        consent_scope: str | None = None,
        limit: int = 16,
        actor: str | None = None,
        timeout_secs: float | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> list[dict[str, Any]]:
        """Consulta recibos episódicos finalizados em `GET /v1/wormgraph/receipts` com HMAC-SHA256 delegado."""
        params: dict[str, str] = {
            "require_onchain_finality": "true",
            "limit": str(max(1, int(limit))),
        }
        if intent_category is not None:
            params["goal"] = intent_category
        path = f"/v1/wormgraph/receipts?{urllib.parse.urlencode(params)}"
        data = self._request_json_raw(
            method="GET",
            path=path,
            actor=actor,
            timeout_secs=timeout_secs,
            traceparent=traceparent,
            tracestate=tracestate,
        )
        items = data.get("receipts", data) if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise RuntimeClientError("FAIL_CLOSED: payload malformado do WormGraph.")
        records = [item for item in items if isinstance(item, dict)]
        if consent_scope is not None:
            records = [
                item for item in records if str(item.get("consent_scope", "")) == consent_scope
            ]
        return records

    def submit_copilot_rpc(
        self,
        method: str,
        params: list[Any],
        *,
        actor: str | None = None,
        path: str = "",
        timeout_secs: float | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> Any:
        """Executa chamada JSON-RPC 2.0 do copiloto com token delegado HMAC-SHA256 e timeout fail-closed."""
        cleaned_method = method.strip() if isinstance(method, str) else ""
        if not cleaned_method:
            raise RuntimeClientError("FAIL_CLOSED: método JSON-RPC vazio.")
        if not isinstance(params, list):
            raise RuntimeClientError("FAIL_CLOSED: params JSON-RPC deve ser uma lista.")
        body = self._request_json(
            method="POST",
            path=path,
            actor=actor,
            payload={
                "jsonrpc": "2.0",
                "id": 1,
                "method": cleaned_method,
                "params": params,
            },
            timeout_secs=timeout_secs,
            traceparent=traceparent,
            tracestate=tracestate,
        )
        if "error" in body and body["error"] is not None:
            raise RuntimeClientError(
                f"FAIL_CLOSED: erro JSON-RPC em {cleaned_method}: {body['error']}"
            )
        return body.get("result")


class VisionGatewayClient:
    """Cliente HTTP fino fail-closed para `POST /v1/serving/vision/extract` com Ring 1 (`C3`/`C4`) e `GOV2 -> {TW4, TW5}`."""

    def __init__(
        self,
        base_url: str,
        *,
        bearer_token: str | None = None,
        timeout_secs: float = 30.0,
        governance_mandate: GovernanceMandate | None = None,
        v1_audit_sink: Callable[[TripwireEvent], None] | None = None,
        allow_insecure_http: bool = False,
        max_response_bytes: int = MAX_VISION_RESPONSE_BYTES,
        max_error_bytes: int = DEFAULT_MAX_ERROR_BYTES,
    ) -> None:
        cleaned = _validate_outbound_base_url(
            base_url,
            allow_insecure_http=allow_insecure_http,
        )
        if governance_mandate is not None and not isinstance(governance_mandate, GovernanceMandate):
            raise RuntimeClientError(
                "FAIL_CLOSED: governance_mandate deve ser instância de GovernanceMandate (GOV2)."
            )
        if v1_audit_sink is not None and not callable(v1_audit_sink):
            raise RuntimeClientError("FAIL_CLOSED: v1_audit_sink deve ser chamável.")
        self._base_url = cleaned
        self._bearer_token = bearer_token.strip() if isinstance(bearer_token, str) else None
        self._timeout_secs = _validate_timeout_secs(timeout_secs)
        self._governance_mandate = governance_mandate
        self._v1_audit_sink = v1_audit_sink
        self._allow_insecure_http = bool(allow_insecure_http)
        self._max_response_bytes = _validate_positive_byte_limit(
            max_response_bytes,
            field_name="max_response_bytes",
        )
        self._max_error_bytes = _validate_positive_byte_limit(
            max_error_bytes,
            field_name="max_error_bytes",
        )

    def extract_vision_document(
        self,
        *,
        tenant_id: str,
        model: str,
        mime_type: str,
        image_bytes: bytes,
        backend: str = "vllm",
        prompt: str | None = None,
        timeout_secs: float | None = None,
        governance_mandate: GovernanceMandate | None = None,
        requested_scope: str | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> GroundedDocumentResult:
        """Sanitiza metadados ativos (EXIF/XMP/COM), envia ao gateway e aplica triagem `C3` + etiqueta `C4`."""
        if not isinstance(image_bytes, (bytes, bytearray)) or len(image_bytes) == 0:
            raise RuntimeClientError("FAIL_CLOSED: image_bytes deve conter bytes não vazios.")
        raw_bytes = bytes(image_bytes)
        raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        try:
            sanitized_bytes, stripped_fields = strip_active_media_metadata(
                raw_bytes,
                mime_type=mime_type,
            )
        except LangGraphContractError as exc:
            raise RuntimeClientError(str(exc), quarantined=True) from exc
        expected_sha256 = hashlib.sha256(sanitized_bytes).hexdigest()
        effective_mandate = (
            governance_mandate if governance_mandate is not None else self._governance_mandate
        )

        payload: dict[str, Any] = {
            "tenant_id": tenant_id,
            "model": model,
            "backend": backend,
            "mime_type": mime_type,
            "image_base64": base64.b64encode(sanitized_bytes).decode("ascii"),
            "expected_image_sha256": expected_sha256,
        }
        if prompt is not None:
            payload["prompt"] = prompt

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            **_resolve_w3c_trace_headers(traceparent=traceparent, tracestate=tracestate),
        }
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"

        effective_timeout = (
            _validate_timeout_secs(timeout_secs) if timeout_secs is not None else self._timeout_secs
        )
        req = urllib.request.Request(
            f"{self._base_url}/v1/serving/vision/extract",
            data=_strict_json_dumps_bytes(
                payload,
                context="payload JSON inválido para /v1/serving/vision/extract",
            ),
            headers=headers,
            method="POST",
        )
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=effective_timeout) as resp:
                status = getattr(resp, "status", 200)
                raw_body = _read_bounded_bytes(resp, self._max_response_bytes)
        except urllib.error.HTTPError as exc:
            detail = _read_bounded_bytes(exc, self._max_error_bytes).decode(
                "utf-8", errors="replace"
            )
            raise RuntimeClientError(
                f"FAIL_CLOSED: /v1/serving/vision/extract retornou HTTP {exc.code}: {detail}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeClientError(
                f"FAIL_CLOSED: falha de transporte ao chamar /v1/serving/vision/extract: {exc}"
            ) from exc

        if status != 200:
            raise RuntimeClientError(
                f"FAIL_CLOSED: /v1/serving/vision/extract retornou status inesperado {status}."
            )
        parsed = _strict_json_loads(
            raw_body,
            context="resposta JSON malformada de /v1/serving/vision/extract",
        )

        result_raw = parsed.get("result") if isinstance(parsed, dict) else None
        if not isinstance(result_raw, dict):
            raise RuntimeClientError(
                "FAIL_CLOSED: resposta de /v1/serving/vision/extract sem objeto 'result'."
            )

        returned_sha256 = _normalize_digest_hex(
            str(result_raw.get("image_sha256", "")), field_name="image_sha256"
        )
        if not hmac.compare_digest(returned_sha256, expected_sha256):
            raise RuntimeClientError(
                "FAIL_CLOSED: image_sha256 retornado pelo serving gateway diverge da imagem enviada."
            )

        regions_raw = result_raw.get("regions")
        if not isinstance(regions_raw, list) or not regions_raw:
            raise RuntimeClientError(
                "FAIL_CLOSED: resposta visual sem regiões ancoradas em 'regions'."
            )

        def _triage_ocr_or_fail(
            candidate_text: str, *, context_label: str
        ) -> MultimodalTriageResult:
            try:
                triage = triage_multimodal_text(
                    candidate_text,
                    source="ocr",
                    media_sha256=returned_sha256,
                    raw_media_sha256=raw_sha256,
                    stripped_metadata_fields=stripped_fields,
                    mandate=effective_mandate,
                    requested_scope=requested_scope,
                )
            except LangGraphContractError as exc:
                raise RuntimeClientError(str(exc), quarantined=True) from exc
            if self._v1_audit_sink is not None:
                for event in triage.tripwire_events:
                    self._v1_audit_sink(event)
            if not triage.allowed:
                rules = ",".join(triage.matched_rules) or ",".join(
                    ev.code.value for ev in triage.tripwire_events
                )
                raise RuntimeClientError(
                    f"FAIL_CLOSED: C3 Default-Deny Context Triage bloqueou texto OCR ({context_label}): "
                    f"decision={triage.decision.value}, escalation={triage.escalation_level.value}, "
                    f"rules={rules}.",
                    quarantined=(triage.escalation_level == EscalationLevel.L5),
                )
            return triage

        doc_triage = _triage_ocr_or_fail(
            str(result_raw["extracted_text"]),
            context_label="extracted_text",
        )

        regions: list[GroundedRegionRecord] = []
        for idx, item in enumerate(regions_raw):
            if not isinstance(item, dict):
                raise RuntimeClientError(f"FAIL_CLOSED: região #{idx} inválida na resposta visual.")
            region_sha = _normalize_digest_hex(
                str(item.get("image_sha256", "")), field_name=f"regions[{idx}].image_sha256"
            )
            if not hmac.compare_digest(region_sha, expected_sha256):
                raise RuntimeClientError(
                    f"FAIL_CLOSED: região #{idx} possui image_sha256 divergente da imagem enviada."
                )
            bbox = item.get("bbox")
            if not isinstance(bbox, list) or len(bbox) != 4:
                raise RuntimeClientError(f"FAIL_CLOSED: região #{idx} sem bbox de 4 coordenadas.")
            region_triage = _triage_ocr_or_fail(
                str(item["text"]),
                context_label=f"regions[{idx}].text",
            )
            regions.append(
                GroundedRegionRecord(
                    region_id=str(item["region_id"]),
                    label=str(item.get("label", "text")),
                    text=region_triage.sanitized_text,
                    bbox=(float(bbox[0]), float(bbox[1]), float(bbox[2]), float(bbox[3])),
                    confidence=float(item.get("confidence", 1.0)),
                    image_sha256=region_sha,
                    provenance=region_triage.provenance,
                )
            )

        record_digest = _normalize_digest_hex(
            str(result_raw.get("record_digest", "")), field_name="record_digest"
        )
        signature = str(result_raw.get("signature", "")).strip()
        signature_alg = str(result_raw.get("signature_alg", "")).strip()
        if not signature or not signature_alg:
            raise RuntimeClientError(
                "FAIL_CLOSED: resultado visual sem signature ou signature_alg."
            )

        return GroundedDocumentResult(
            tenant_id=str(result_raw.get("tenant_id", tenant_id)),
            model=str(result_raw.get("model", model)),
            backend=str(result_raw.get("backend", backend)),
            mime_type=str(result_raw.get("mime_type", mime_type)),
            image_sha256=returned_sha256,
            width=int(result_raw["width"]),
            height=int(result_raw["height"]),
            payload_bytes=int(result_raw["payload_bytes"]),
            extracted_text=doc_triage.sanitized_text,
            regions=tuple(regions),
            record_digest=record_digest,
            signature=signature,
            signature_alg=signature_alg,
            provenance=doc_triage.provenance,
            triage_result=doc_triage,
            stripped_metadata_fields=stripped_fields,
            epochs=effective_mandate.epochs if effective_mandate is not None else None,
            raw=result_raw,
        )


@dataclass(frozen=True)
class BoundedHttpResponse:
    """Resposta HTTP limitada em bytes retornada pelo transporte canônico fail-closed."""

    status_code: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
    truncated: bool = False
    url: str = ""

    def decode_text(self, encoding: str = "utf-8", errors: str = "replace") -> str:
        """Decodifica o corpo binário limitado como texto."""
        return self.body.decode(encoding, errors=errors)


def fetch_bounded_http_bytes(
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    headers: Mapping[str, str] | None = None,
    timeout_secs: float = 10.0,
    timeout_sec: float | None = None,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    body_limit_policy: BodyLimitPolicy = "reject",
    reject_if_exceeds_max_bytes: bool | None = None,
    allow_insecure_http: bool = False,
    traceparent: str | None = None,
    tracestate: str | None = None,
) -> BoundedHttpResponse:
    """Executa requisição HTTP fail-closed com anti-SSRF, bloqueio de 3xx, limite de corpo e W3C trace."""
    validated_url = _validate_outbound_request_url(
        url,
        allow_insecure_http=allow_insecure_http,
    )
    cleaned_method = method.strip().upper() if isinstance(method, str) else ""
    if not cleaned_method or not cleaned_method.isascii() or not cleaned_method.isalpha():
        raise RuntimeClientError(
            f"FAIL_CLOSED: método HTTP inválido ({method!r}).",
            error_code="invalid_request",
        )
    effective_timeout = _validate_timeout_secs(
        timeout_sec if timeout_sec is not None else timeout_secs
    )
    limit = _validate_positive_byte_limit(max_bytes, field_name="max_bytes")
    effective_policy: BodyLimitPolicy = (
        ("reject" if reject_if_exceeds_max_bytes else "truncate")
        if reject_if_exceeds_max_bytes is not None
        else body_limit_policy
    )
    if effective_policy not in VALID_BODY_LIMIT_POLICIES:
        raise RuntimeClientError(
            f"FAIL_CLOSED: body_limit_policy inválido ({effective_policy!r}); esperado 'truncate' ou 'reject'.",
            error_code="invalid_request",
        )
    if body is not None and not isinstance(body, (bytes, bytearray)):
        raise RuntimeClientError(
            "FAIL_CLOSED: body da requisição HTTP deve ser bytes ou None.",
            error_code="invalid_request",
        )
    payload_bytes = bytes(body) if body is not None else None

    sanitized_headers: dict[str, str] = {}
    header_traceparent: str | None = None
    header_tracestate: str | None = None
    if headers is not None:
        for raw_key, raw_val in headers.items():
            key_str = str(raw_key)
            val_str = str(raw_val)
            lower_key = key_str.strip().lower()
            if lower_key == "traceparent":
                header_traceparent = val_str
                continue
            if lower_key == "tracestate":
                header_tracestate = val_str
                continue
            if _contains_ascii_control_chars(key_str) or _contains_ascii_control_chars(val_str):
                raise RuntimeClientError(
                    f"FAIL_CLOSED: cabeçalho HTTP inválido contém caracteres de controle ({key_str!r}).",
                    error_code="invalid_request",
                )
            sanitized_headers[key_str] = val_str

    effective_traceparent = traceparent if traceparent is not None else header_traceparent
    effective_tracestate = tracestate if tracestate is not None else header_tracestate
    sanitized_headers.update(
        _resolve_w3c_trace_headers(
            traceparent=effective_traceparent,
            tracestate=effective_tracestate,
        )
    )

    req = urllib.request.Request(
        validated_url,
        data=payload_bytes,
        headers=sanitized_headers,
        method=cleaned_method,
    )
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=effective_timeout) as resp:
            status_code = int(getattr(resp, "status", 200))
            if 300 <= status_code < 400:
                raise RuntimeClientError(
                    f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {status_code}).",
                    status_code=status_code,
                    error_code="http_redirect_blocked",
                )
            if not (200 <= status_code < 300):
                raise RuntimeClientError(
                    f"FAIL_CLOSED: resposta HTTP {status_code} inesperada em {validated_url}.",
                    status_code=status_code,
                    error_code="http_status_error",
                )
            raw_chunk = resp.read(limit + 1)
            truncated = False
            if len(raw_chunk) > limit:
                if effective_policy == "reject":
                    raise RuntimeClientError(
                        f"FAIL_CLOSED: corpo da resposta HTTP excedeu o limite máximo permitido ({limit} bytes).",
                        status_code=status_code,
                        error_code="response_too_large",
                    )
                raw_chunk = raw_chunk[:limit]
                truncated = True
            resp_headers: dict[str, str] = {}
            raw_resp_headers = getattr(resp, "headers", None)
            if raw_resp_headers is not None and hasattr(raw_resp_headers, "items"):
                resp_headers = {str(k).lower(): str(v) for k, v in raw_resp_headers.items()}
            return BoundedHttpResponse(
                status_code=status_code,
                body=raw_chunk,
                headers=resp_headers,
                truncated=truncated,
                url=validated_url,
            )
    except RuntimeClientError:
        raise
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        if 300 <= code < 400:
            raise RuntimeClientError(
                f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).",
                status_code=code,
                error_code="http_redirect_blocked",
            ) from exc
        raise RuntimeClientError(
            f"FAIL_CLOSED: resposta HTTP {code} em {validated_url}.",
            status_code=code,
            error_code="http_status_error",
        ) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise RuntimeClientError(
            f"FAIL_CLOSED: falha de transporte ao acessar {validated_url}: {reason}",
            error_code="transport_error",
        ) from exc


class BrowserHttpTransport:
    """Adaptador de transporte HTTP unificado para ferramentas DOM/MCP com anti-SSRF, no-3xx e W3C trace."""

    def __init__(
        self,
        *,
        timeout_secs: float = 10.0,
        max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        body_limit_policy: BodyLimitPolicy = "reject",
        allow_insecure_http: bool = False,
        default_headers: Mapping[str, str] | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> None:
        self.timeout_secs = _validate_timeout_secs(timeout_secs)
        self.max_bytes = _validate_positive_byte_limit(max_bytes, field_name="max_bytes")
        if body_limit_policy not in VALID_BODY_LIMIT_POLICIES:
            raise RuntimeClientError(
                f"FAIL_CLOSED: body_limit_policy inválido ({body_limit_policy!r}); esperado 'truncate' ou 'reject'."
            )
        self.body_limit_policy: BodyLimitPolicy = body_limit_policy
        self.allow_insecure_http = bool(allow_insecure_http)
        self.default_headers: dict[str, str] = dict(default_headers or {})
        self.traceparent = traceparent
        self.tracestate = tracestate

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout_secs: float | None = None,
        max_bytes: int | None = None,
        body_limit_policy: BodyLimitPolicy | None = None,
        traceparent: str | None = None,
        tracestate: str | None = None,
    ) -> BoundedHttpResponse:
        """Executa requisição HTTP via transporte canônico com injeção automática de W3C trace."""
        merged_headers = dict(self.default_headers)
        if headers is not None:
            merged_headers.update(headers)
        return fetch_bounded_http_bytes(
            url,
            method=method,
            body=body,
            headers=merged_headers,
            timeout_secs=self.timeout_secs if timeout_secs is None else timeout_secs,
            max_bytes=self.max_bytes if max_bytes is None else max_bytes,
            body_limit_policy=(
                self.body_limit_policy if body_limit_policy is None else body_limit_policy
            ),
            allow_insecure_http=self.allow_insecure_http,
            traceparent=self.traceparent if traceparent is None else traceparent,
            tracestate=self.tracestate if tracestate is None else tracestate,
        )


__all__ = [
    "ADMITTED_HANDOFF_STATUS",
    "BodyLimitPolicy",
    "BoundedHttpResponse",
    "BrowserHttpTransport",
    "CognitionHandoffRequest",
    "CognitionHandoffResponse",
    "DEFAULT_DELEGATED_TOKEN_TTL_SECS",
    "DEFAULT_MAX_ERROR_BYTES",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DualEpochHeader",
    "GovernanceMandate",
    "GroundedDocumentResult",
    "GroundedRegionRecord",
    "HandoffLifecycleState",
    "HttpRuntimeClient",
    "MAX_DELEGATED_TOKEN_CLOCK_SKEW_SECS",
    "MAX_DELEGATED_TOKEN_IAT_SKEW_SECS",
    "MAX_DELEGATED_TOKEN_TTL_SECS",
    "MAX_VISION_RESPONSE_BYTES",
    "MediaProvenanceTag",
    "MultimodalTriageResult",
    "RUNTIME_DEFAULT_ISSUER",
    "RUNTIME_DEFAULT_SCOPE",
    "RUNTIME_HANDOFF_ADMITTED_STATUS",
    "RUNTIME_TOKEN_AUDIENCE",
    "Ring06HandoffEnvelope",
    "RuntimeClientError",
    "RuntimeEvidenceEnvelope",
    "RuntimeEvidencePort",
    "RuntimeHandoffPort",
    "RuntimeHandoffRejectedError",
    "TripwireEvent",
    "VALID_BODY_LIMIT_POLICIES",
    "VisionGatewayClient",
    "VisionServingPort",
    "fetch_bounded_http_bytes",
    "sign_delegated_runtime_token",
    "verify_delegated_runtime_token",
]
