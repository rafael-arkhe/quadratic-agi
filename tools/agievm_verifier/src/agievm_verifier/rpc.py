"""Cliente JSON-RPC 2.0 minimalista usando apenas `urllib.request` da biblioteca padrão."""

from __future__ import annotations

import ipaddress
import itertools
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from .abi import bytes_to_hex, hex_to_bytes
from .agi_n1_receipt_canon import loads_strict_json_object

# Variáveis de ambiente suportadas como fallback de RPC (paridade com Foundry `cast`).
RPC_URL_ENV_VARS: tuple[str, ...] = ("AGIEVM_RPC_URL", "ETH_RPC_URL")

MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024
JSONRPC_VERSION: str = "2.0"
JSONRPC_ENVELOPE_VERSION_KEY: str = "jsonrpc"
JSONRPC_ENVELOPE_ID_KEY: str = "id"
JSONRPC_ENVELOPE_RESULT_KEY: str = "result"
JSONRPC_ENVELOPE_ERROR_KEY: str = "error"
JSONRPC_ENVELOPE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        JSONRPC_ENVELOPE_VERSION_KEY,
        JSONRPC_ENVELOPE_ID_KEY,
        JSONRPC_ENVELOPE_RESULT_KEY,
        JSONRPC_ENVELOPE_ERROR_KEY,
    }
)
JSONRPC_ALLOWED_RESPONSE_KEYS: frozenset[str] = JSONRPC_ENVELOPE_ALLOWED_KEYS
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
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
_RESERVED_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv6Network("fc00::/7"),
)


def _validate_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private_ips: bool = False,
    allow_loopback: bool = True,
) -> bool:
    """Valida um endereço IP em O(1) contra IMDS IPv4/IPv6, link-local, RFC1918, CGNAT, ULA e reservados."""
    effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        ip_obj.ipv4_mapped
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
        else ip_obj
    )
    if effective_ip.is_loopback:
        if not allow_loopback:
            raise ValueError(
                f"FAIL_CLOSED: endereço loopback bloqueado por política SSRF/DNS rebinding ({effective_ip})."
            )
        return True
    if (
        effective_ip in _BLOCKED_METADATA_IPS
        or effective_ip.is_link_local
        or effective_ip.is_unspecified
        or effective_ip.is_multicast
        or effective_ip.is_reserved
    ):
        raise ValueError(
            f"FAIL_CLOSED: endereço IP bloqueado por política SSRF/metadata/reservado ({effective_ip})."
        )
    if not allow_private_ips:
        in_blocked_network = any(
            effective_ip in network
            for network in _RESERVED_BLOCKED_NETWORKS
            if effective_ip.version == network.version
        )
        if effective_ip.is_private or in_blocked_network or not effective_ip.is_global:
            raise ValueError(
                f"FAIL_CLOSED: endereço IP privado/CGNAT/ULA bloqueado por política SSRF ({effective_ip})."
            )
    return False


def validate_outbound_url(
    url: str,
    *,
    allow_loopback: bool = False,
    allow_private_ips: bool = False,
    resolve_dns: bool = True,
    allow_insecure_http: bool = False,
    allow_query_or_fragment: bool = True,
) -> str:
    """Valida URL HTTP(S) de saída em modo fail-closed contra SSRF, IMDS IPv4/IPv6, faixas privadas e DNS rebinding."""
    if not isinstance(url, str):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC deve ser string válida.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC contém caracteres de controle inválidos.")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC vazia ou com espaços inválidos.")
    if "\\" in cleaned:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não pode conter barra invertida.")

    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC deve usar esquema http:// ou https://.")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não pode conter credenciais embutidas.")
    if not allow_query_or_fragment and (parsed.query or parsed.fragment):
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não pode conter query ou fragment.")
    if not parsed.hostname:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC sem hostname válido.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("FAIL_CLOSED: porta inválida na URL JSON-RPC.") from exc

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(
            f"FAIL_CLOSED: host de destino bloqueado por política SSRF/metadata ({host or 'vazio'})."
        )

    is_loopback = False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        is_loopback = host == "localhost"
        if is_loopback and not allow_loopback:
            raise ValueError(
                "FAIL_CLOSED: host loopback bloqueado por política SSRF (exige allow_loopback=True)."
            )
        if resolve_dns:
            effective_port = port if port is not None else (443 if parsed.scheme == "https" else 80)
            try:
                addrinfos = socket.getaddrinfo(host, effective_port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError(
                    f"FAIL_CLOSED: falha na resolução DNS do host '{host}': {exc}"
                ) from exc
            if not addrinfos:
                raise ValueError(
                    f"FAIL_CLOSED: resolução DNS não retornou endereços para o host '{host}'."
                )
            for addrinfo in addrinfos:
                sockaddr = addrinfo[4]
                if not sockaddr:
                    raise ValueError(
                        f"FAIL_CLOSED: registro DNS inválido retornado para o host '{host}'."
                    )
                raw_ip = str(sockaddr[0]).split("%", 1)[0]
                try:
                    resolved_ip = ipaddress.ip_address(raw_ip)
                except ValueError as exc:
                    raise ValueError(
                        f"FAIL_CLOSED: endereço IP inválido na resolução DNS de '{host}': {raw_ip!r}"
                    ) from exc
                _validate_ip_address(
                    resolved_ip,
                    allow_private_ips=allow_private_ips,
                    allow_loopback=is_loopback,
                )
    else:
        is_loopback = _validate_ip_address(
            ip_obj,
            allow_private_ips=allow_private_ips,
            allow_loopback=allow_loopback,
        )

    if parsed.scheme == "http" and not is_loopback and not allow_insecure_http:
        raise ValueError("FAIL_CLOSED: URL JSON-RPC não-loopback exige esquema https://.")
    return cleaned


def validate_rpc_url(
    url: str,
    *,
    allow_loopback_http: bool = True,
    allow_private_ips: bool = False,
    resolve_dns: bool = False,
) -> str:
    """Valida a URL JSON-RPC delegando ao contrato canônico `validate_outbound_url` (fail-closed)."""
    validated = validate_outbound_url(
        url,
        allow_loopback=True,
        allow_private_ips=allow_private_ips,
        resolve_dns=resolve_dns,
        allow_insecure_http=False,
    )
    if not allow_loopback_http and urllib.parse.urlsplit(validated).scheme == "http":
        raise ValueError("FAIL_CLOSED: HTTP em loopback desabilitado (exige https://).")
    return validated


_validate_rpc_url = validate_rpc_url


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
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> Any:
        del req, fp, msg, headers
        raise RuntimeError(f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {code}).")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def build_no_proxy_no_redirect_opener() -> urllib.request.OpenerDirector:
    """Constrói `OpenerDirector` fail-closed sem proxy de ambiente (`ProxyHandler({})`) e sem redirecionamento 3xx."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )


_NO_REDIRECT_OPENER = build_no_proxy_no_redirect_opener()


def _read_bounded(stream: Any, max_bytes: int = MAX_RPC_RESPONSE_BYTES) -> bytes:
    """Lê no máximo `max_bytes` bytes de `stream`, falhando fechado se o limite for excedido."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("FAIL_CLOSED: max_bytes deve ser um inteiro positivo.")
    buf = bytearray()
    remaining = max_bytes + 1
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RuntimeError(
                f"FAIL_CLOSED: resposta JSON-RPC excedeu o limite máximo permitido ({max_bytes} bytes)."
            )
        remaining = (max_bytes + 1) - len(buf)
    return bytes(buf)


def resolve_rpc_url(
    explicit_rpc_url: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Resolve a URL JSON-RPC na ordem `--rpc-url` > `AGIEVM_RPC_URL` > `ETH_RPC_URL`."""
    if explicit_rpc_url is not None:
        cleaned = explicit_rpc_url.strip()
        if cleaned:
            return cleaned
    env = os.environ if environ is None else environ
    for var_name in RPC_URL_ENV_VARS:
        raw = env.get(var_name)
        if raw is not None:
            cleaned = raw.strip()
            if cleaned:
                return cleaned
    return None


def is_timeout_exception(exc: BaseException | None) -> bool:
    """Identifica se uma exceção (ou sua cadeia de causa) representa timeout de RPC."""
    visited: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in visited:
        visited.add(id(cur))
        if isinstance(cur, TimeoutError):
            return True
        if isinstance(cur, urllib.error.HTTPError) and cur.code in {408, 504}:
            return True
        if isinstance(cur, urllib.error.URLError):
            reason = cur.reason
            if isinstance(reason, BaseException) and is_timeout_exception(reason):
                return True
            if isinstance(reason, str) and "timed out" in reason.lower():
                return True
        cur = cur.__cause__ or cur.__context__
    return False


class JsonRpcError(RuntimeError):
    """Erro retornado por um endpoint JSON-RPC Ethereum ou falha de transporte."""

    def __init__(
        self,
        message: str,
        code: int | None = None,
        data: Any = None,
        *,
        is_transport: bool = False,
        is_timeout: bool = False,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.data = data
        self.is_transport = is_transport
        self.is_timeout = is_timeout


class JsonRpcClient:
    """Cliente síncrono JSON-RPC 2.0 sobre HTTP/HTTPS sem dependências externas."""

    def __init__(
        self,
        rpc_url: str,
        timeout: float = 15.0,
        *,
        allow_loopback_http: bool = True,
        allow_private_ips: bool = False,
        resolve_dns: bool = False,
    ) -> None:
        self.allow_loopback_http = allow_loopback_http
        self.allow_private_ips = allow_private_ips
        self.resolve_dns = resolve_dns
        self.rpc_url = validate_rpc_url(
            rpc_url,
            allow_loopback_http=allow_loopback_http,
            allow_private_ips=allow_private_ips,
            resolve_dns=resolve_dns,
        )
        self.timeout = timeout
        self._id_counter = itertools.count(1)

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        """Executa uma chamada JSON-RPC 2.0 e retorna o campo `result`."""
        validated_url = validate_rpc_url(
            self.rpc_url,
            allow_loopback_http=self.allow_loopback_http,
            allow_private_ips=self.allow_private_ips,
            resolve_dns=True,
        )
        req_id = next(self._id_counter)
        payload = {
            JSONRPC_ENVELOPE_VERSION_KEY: JSONRPC_VERSION,
            JSONRPC_ENVELOPE_ID_KEY: req_id,
            "method": method,
            "params": params if params is not None else [],
        }
        try:
            body = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise JsonRpcError(
                f"FAIL_CLOSED: payload JSON-RPC inválido ou não finito para {method}: {exc}"
            ) from exc
        request = urllib.request.Request(
            validated_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with _NO_REDIRECT_OPENER.open(request, timeout=self.timeout) as response:
                status = getattr(response, "status", None)
                if status is not None and 300 <= int(status) < 400:
                    raise JsonRpcError(
                        f"FAIL_CLOSED: redirecionamento HTTP bloqueado (HTTP {int(status)}) ao chamar {method}",
                        code=int(status),
                        is_transport=True,
                    )
                raw_response = _read_bounded(response, MAX_RPC_RESPONSE_BYTES)
        except JsonRpcError:
            raise
        except urllib.error.HTTPError as exc:
            try:
                detail = _read_bounded(exc, MAX_RPC_RESPONSE_BYTES).decode(
                    "utf-8", errors="replace"
                )
            except RuntimeError as bound_exc:
                raise JsonRpcError(
                    f"HTTP {exc.code} ao chamar {method}: {bound_exc}",
                    code=exc.code,
                    is_transport=True,
                    is_timeout=exc.code in {408, 504},
                ) from bound_exc
            raise JsonRpcError(
                f"HTTP {exc.code} ao chamar {method}: {detail}",
                code=exc.code,
                is_transport=True,
                is_timeout=exc.code in {408, 504},
            ) from exc
        except RuntimeError as exc:
            raise JsonRpcError(
                f"Falha de política de transporte ao chamar {method}: {exc}",
                is_transport=True,
            ) from exc
        except urllib.error.URLError as exc:
            raise JsonRpcError(
                f"Falha de rede ao chamar {method}: {exc.reason}",
                is_transport=True,
                is_timeout=is_timeout_exception(exc),
            ) from exc
        except TimeoutError as exc:
            raise JsonRpcError(
                f"Timeout de transporte ao chamar {method}: {exc}",
                is_transport=True,
                is_timeout=True,
            ) from exc
        except OSError as exc:
            raise JsonRpcError(
                f"Falha de transporte ao chamar {method}: {exc}",
                is_transport=True,
                is_timeout=is_timeout_exception(exc),
            ) from exc

        try:
            parsed = loads_strict_json_object(
                raw_response.decode("utf-8"),
                context=f"resposta JSON-RPC para {method}",
            )
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise JsonRpcError(
                f"FAIL_CLOSED: resposta JSON-RPC inválida para {method}: {exc}"
            ) from exc

        unknown_keys = sorted(set(parsed.keys()) - JSONRPC_ENVELOPE_ALLOWED_KEYS)
        if unknown_keys:
            raise JsonRpcError(
                f"FAIL_CLOSED: envelope JSON-RPC com chaves desconhecidas para {method}: "
                f"{unknown_keys}"
            )

        version = parsed.get(JSONRPC_ENVELOPE_VERSION_KEY)
        if version != JSONRPC_VERSION:
            raise JsonRpcError(
                f"FAIL_CLOSED: versão de envelope JSON-RPC inválida para {method}: "
                f"esperado {JSONRPC_VERSION!r}, obtido {version!r}"
            )

        if JSONRPC_ENVELOPE_ID_KEY not in parsed:
            raise JsonRpcError(
                f"FAIL_CLOSED: envelope JSON-RPC sem campo {JSONRPC_ENVELOPE_ID_KEY!r} "
                f"para {method}"
            )
        resp_id = parsed[JSONRPC_ENVELOPE_ID_KEY]
        if isinstance(resp_id, bool) or resp_id != req_id:
            raise JsonRpcError(
                f"FAIL_CLOSED: correlação de id JSON-RPC divergente para {method}: "
                f"esperado {req_id!r}, obtido {resp_id!r}"
            )

        if JSONRPC_ENVELOPE_ERROR_KEY in parsed and parsed[JSONRPC_ENVELOPE_ERROR_KEY] is not None:
            err = parsed[JSONRPC_ENVELOPE_ERROR_KEY]
            if isinstance(err, dict):
                raise JsonRpcError(
                    str(err.get("message", "Erro JSON-RPC desconhecido")),
                    code=err.get("code"),
                    data=err.get("data"),
                )
            raise JsonRpcError(str(err))

        if JSONRPC_ENVELOPE_RESULT_KEY not in parsed:
            raise JsonRpcError(
                f"FAIL_CLOSED: resposta JSON-RPC sem campo {JSONRPC_ENVELOPE_RESULT_KEY!r} "
                f"para {method}"
            )
        return parsed[JSONRPC_ENVELOPE_RESULT_KEY]

    def eth_call(self, to: str, data: bytes | str, block: str = "latest") -> bytes:
        """Executa `eth_call` e retorna os bytes decodificados da resposta."""
        calldata_hex = bytes_to_hex(data) if isinstance(data, (bytes, bytearray)) else data
        result = self.call("eth_call", [{"to": to, "data": calldata_hex}, block])
        if not isinstance(result, str):
            raise JsonRpcError(f"Retorno inválido de eth_call: {result!r}")
        return hex_to_bytes(result)

    def eth_get_transaction_receipt(self, tx_hash: str) -> dict[str, Any] | None:
        """Consulta o recibo de transação via `eth_getTransactionReceipt`."""
        result = self.call("eth_getTransactionReceipt", [tx_hash])
        if result is None:
            return None
        if not isinstance(result, dict):
            raise JsonRpcError(f"Retorno inválido de eth_getTransactionReceipt: {result!r}")
        return result

    def eth_chain_id(self) -> int:
        """Retorna o `chainId` inteiro do endpoint RPC."""
        result = self.call("eth_chainId", [])
        if not isinstance(result, str):
            raise JsonRpcError(f"Retorno inválido de eth_chainId: {result!r}")
        return int(result, 16)

    def eth_get_logs(self, filter_params: dict[str, Any]) -> list[dict[str, Any]]:
        """Consulta logs de eventos via `eth_getLogs`."""
        result = self.call("eth_getLogs", [filter_params])
        if not isinstance(result, list):
            raise JsonRpcError(f"Retorno inválido de eth_getLogs: {result!r}")
        return [entry for entry in result if isinstance(entry, dict)]
