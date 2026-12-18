"""Pool interno thread-safe de conexões HTTP/HTTPS keep-alive baseado apenas na stdlib Python."""

from __future__ import annotations

import http.client
import ssl
import threading
from collections.abc import Mapping
from urllib.parse import urlparse

_STALE_CONNECTION_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    ConnectionResetError,
    BrokenPipeError,
)


class HttpPoolError(OSError):
    """Erro de transporte HTTP no pool keep-alive da stdlib."""


class HttpPoolStatusError(HttpPoolError):
    """Erro HTTP retornado por resposta com código de status fora de 2xx."""

    def __init__(self, status: int, reason: str, url: str, body: bytes = b"") -> None:
        self.status = status
        self.reason = reason
        self.url = url
        self.body = body
        super().__init__(f"HTTP {status} {reason} para '{url}'")


class StdlibHttpConnectionPool:
    """Pool thread-safe de conexões `http.client` com reuso keep-alive por origem."""

    def __init__(self, *, max_idle_per_host: int = 8) -> None:
        if max_idle_per_host <= 0:
            raise ValueError("max_idle_per_host deve ser positivo.")
        self._max_idle_per_host = max_idle_per_host
        self._lock = threading.Lock()
        self._idle: dict[tuple[str, str, int], list[http.client.HTTPConnection]] = {}
        self._ssl_context = ssl.create_default_context()

    def _parse_url(self, url: str) -> tuple[tuple[str, str, int], str]:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"URL HTTP/HTTPS inválida: {url!r}")
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        return (scheme, parsed.hostname, port), target

    def _new_connection(
        self, key: tuple[str, str, int], timeout_secs: float
    ) -> http.client.HTTPConnection:
        scheme, host, port = key
        if scheme == "https":
            return http.client.HTTPSConnection(
                host,
                port,
                timeout=timeout_secs,
                context=self._ssl_context,
            )
        return http.client.HTTPConnection(host, port, timeout=timeout_secs)

    def _acquire(
        self, key: tuple[str, str, int], timeout_secs: float
    ) -> tuple[http.client.HTTPConnection, bool]:
        with self._lock:
            bucket = self._idle.get(key)
            while bucket:
                conn = bucket.pop()
                if conn.sock is not None:
                    conn.timeout = timeout_secs
                    conn.sock.settimeout(timeout_secs)
                    return conn, True
                try:
                    conn.close()
                except Exception:
                    pass
        return self._new_connection(key, timeout_secs), False

    def _release(self, key: tuple[str, str, int], conn: http.client.HTTPConnection) -> None:
        if conn.sock is None:
            try:
                conn.close()
            except Exception:
                pass
            return
        with self._lock:
            bucket = self._idle.setdefault(key, [])
            if len(bucket) < self._max_idle_per_host:
                bucket.append(conn)
                return
        try:
            conn.close()
        except Exception:
            pass

    def _discard(self, conn: http.client.HTTPConnection) -> None:
        try:
            conn.close()
        except Exception:
            pass

    def request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
        timeout_secs: float = 10.0,
        retry_on_stale: bool = True,
    ) -> bytes:
        """Executa requisição HTTP reutilizando conexões keep-alive com 1 reconexão em socket obsoleto."""
        key, target = self._parse_url(url)
        req_headers = {"Connection": "keep-alive"}
        if headers:
            req_headers.update(headers)

        attempt = 0
        while True:
            conn, reused = self._acquire(key, timeout_secs)
            try:
                conn.request(method, target, body=body, headers=req_headers)
                resp = conn.getresponse()
                data = resp.read()
            except _STALE_CONNECTION_ERRORS as exc:
                self._discard(conn)
                if reused and retry_on_stale and attempt == 0:
                    attempt += 1
                    continue
                raise HttpPoolError(f"Falha de conexão HTTP em '{url}': {exc}") from exc
            except (http.client.HTTPException, OSError, TimeoutError) as exc:
                self._discard(conn)
                raise HttpPoolError(f"Falha de transporte HTTP em '{url}': {exc}") from exc

            if resp.status < 200 or resp.status >= 300:
                self._discard(conn)
                raise HttpPoolStatusError(resp.status, resp.reason, url, data)

            conn_header = (resp.getheader("Connection") or "").lower()
            if resp.will_close or "close" in conn_header:
                self._discard(conn)
            else:
                self._release(key, conn)
            return data

    def close(self) -> None:
        """Fecha todas as conexões ociosas mantidas no pool."""
        with self._lock:
            buckets = list(self._idle.values())
            self._idle.clear()
        for bucket in buckets:
            for conn in bucket:
                self._discard(conn)


_SHARED_HTTP_POOL = StdlibHttpConnectionPool()


def get_shared_http_pool() -> StdlibHttpConnectionPool:
    """Retorna o pool HTTP keep-alive compartilhado para chamadas de nível de módulo."""
    return _SHARED_HTTP_POOL
