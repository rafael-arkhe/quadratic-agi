"""Cliente JSON-RPC 2.0 minimalista usando apenas `urllib.request` da biblioteca padrão."""

from __future__ import annotations

import ipaddress
import itertools
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from .abi import bytes_to_hex, hex_to_bytes

# Variáveis de ambiente suportadas como fallback de RPC (paridade com Foundry `cast`).
RPC_URL_ENV_VARS: tuple[str, ...] = ("AGIEVM_RPC_URL", "ETH_RPC_URL")
MAX_RPC_RESPONSE_BYTES = 2 * 1024 * 1024
_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)


def _validate_rpc_url(url: str, *, allow_loopback_http: bool = True) -> str:
    """Valida URL JSON-RPC contra SSRF, credenciais embutidas, link-local e HTTP não-loopback."""
    if not isinstance(url, str):
        raise ValueError("rpc_url deve ser uma string não vazia")
    cleaned = url.strip()
    if not cleaned or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("rpc_url vazia ou com caracteres inválidos")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("rpc_url deve usar esquema http:// ou https://")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("rpc_url não pode conter credenciais embutidas")
    if not parsed.hostname:
        raise ValueError("rpc_url sem hostname válido")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("Porta inválida em rpc_url") from exc

    host = parsed.hostname.strip().lower().rstrip(".")
    if not host or host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(
            f"Host de destino bloqueado por política SSRF/metadata ({host or 'vazio'})"
        )

    is_loopback = False
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        is_loopback = host == "localhost"
    else:
        effective_ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
            ip_obj.ipv4_mapped
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None
            else ip_obj
        )
        if effective_ip.is_link_local or effective_ip.is_unspecified or effective_ip.is_multicast:
            raise ValueError(f"Endereço IP bloqueado por política SSRF/link-local ({effective_ip})")
        is_loopback = effective_ip.is_loopback

    if scheme == "http" and not (allow_loopback_http and is_loopback):
        raise ValueError("rpc_url não-loopback exige esquema https://")
    return cleaned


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
        raise JsonRpcError(
            f"Redirecionamento HTTP bloqueado (HTTP {code})",
            code=code,
            is_transport=True,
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
        raise JsonRpcError(
            f"Redirecionamento HTTP bloqueado (HTTP {code})",
            code=code,
            is_transport=True,
        )

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def _read_bounded(stream: Any, max_bytes: int = MAX_RPC_RESPONSE_BYTES) -> bytes:
    """Lê no máximo `max_bytes` de `stream`, rejeitando em modo fail-closed se exceder."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes deve ser um inteiro positivo")
    remaining = max_bytes + 1
    chunks: list[bytes] = []
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise JsonRpcError(
            f"Resposta JSON-RPC excedeu o limite máximo permitido ({max_bytes} bytes)",
            is_transport=True,
        )
    return data


class JsonRpcClient:
    """Cliente síncrono JSON-RPC 2.0 sobre HTTP/HTTPS sem dependências externas."""

    def __init__(self, rpc_url: str, timeout: float = 15.0) -> None:
        self.rpc_url = _validate_rpc_url(rpc_url)
        self.timeout = timeout
        self._id_counter = itertools.count(1)

    def call(self, method: str, params: list[Any] | None = None) -> Any:
        """Executa uma chamada JSON-RPC 2.0 e retorna o campo `result`."""
        req_id = next(self._id_counter)
        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params if params is not None else [],
        }
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            self.rpc_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            method="POST",
        )
        try:
            with _NO_REDIRECT_OPENER.open(request, timeout=self.timeout) as response:
                status = int(getattr(response, "status", 200))
                if 300 <= status < 400:
                    raise JsonRpcError(
                        f"Redirecionamento HTTP bloqueado (HTTP {status})",
                        code=status,
                        is_transport=True,
                    )
                raw_response = _read_bounded(response, MAX_RPC_RESPONSE_BYTES)
        except JsonRpcError:
            raise
        except urllib.error.HTTPError as exc:
            try:
                error_bytes = _read_bounded(exc, MAX_RPC_RESPONSE_BYTES)
            except JsonRpcError:
                detail = f"<corpo de erro excedeu {MAX_RPC_RESPONSE_BYTES} bytes>"
            else:
                detail = error_bytes.decode("utf-8", errors="replace")
            raise JsonRpcError(
                f"HTTP {exc.code} ao chamar {method}: {detail}",
                code=exc.code,
                is_transport=True,
                is_timeout=exc.code in {408, 504},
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
            parsed = json.loads(raw_response.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise JsonRpcError(f"Resposta JSON-RPC inválida para {method}: {exc}") from exc

        if not isinstance(parsed, dict):
            raise JsonRpcError(f"Envelope JSON-RPC inesperado para {method}")

        if "error" in parsed and parsed["error"] is not None:
            err = parsed["error"]
            if isinstance(err, dict):
                raise JsonRpcError(
                    str(err.get("message", "Erro JSON-RPC desconhecido")),
                    code=err.get("code"),
                    data=err.get("data"),
                )
            raise JsonRpcError(str(err))

        if "result" not in parsed:
            raise JsonRpcError(f"Resposta JSON-RPC sem campo 'result' para {method}")
        return parsed["result"]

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
