"""Cliente JSON-RPC 2.0 minimalista usando apenas `urllib.request` da biblioteca padrão."""

from __future__ import annotations

import itertools
import json
import os
import urllib.error
import urllib.request
from collections.abc import Mapping
from typing import Any

from .abi import bytes_to_hex, hex_to_bytes

# Variáveis de ambiente suportadas como fallback de RPC (paridade com Foundry `cast`).
RPC_URL_ENV_VARS: tuple[str, ...] = ("AGIEVM_RPC_URL", "ETH_RPC_URL")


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

    def __init__(self, rpc_url: str, timeout: float = 15.0) -> None:
        if not rpc_url or not isinstance(rpc_url, str):
            raise ValueError("rpc_url deve ser uma string não vazia")
        self.rpc_url = rpc_url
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
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw_response = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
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
