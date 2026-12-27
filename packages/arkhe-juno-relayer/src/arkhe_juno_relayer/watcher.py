"""Observador de eventos EVM `ReceiptAnchored` (`ActionGate` / `WormGraphReceiptAnchor`)."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

import httpx

from .crypto import RECEIPT_ANCHORED_TOPIC0
from .juno_skill_mcp import strict_json_loads
from .transport import (
    MAX_RPC_RESPONSE_BYTES,
    read_bounded_httpx_response,
    validate_rpc_url,
)


@dataclass(frozen=True)
class EvmReceiptEvent:
    """Evento `ReceiptAnchored` decodificado de um log EVM do `ActionGate`."""

    source_chain: str
    source_address: str
    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    evm_sequence: int
    evm_mmr_root: str
    block_number: int
    tx_hash: str
    timestamp: int


@dataclass(frozen=True)
class EvmAnchoredReceiptEvent:
    """Evento `ReceiptAnchored` enriquecido com `emitter_address` e `signature` para relayer direto."""

    source_chain: str
    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    sequence: int
    mmr_root: str
    timestamp: int
    block_number: int
    tx_hash: str
    emitter_address: str = ""
    signature: bytes = b""


class _JsonRpcBatchRejectedError(RuntimeError):
    """Sinaliza que o nó EVM rejeitou o lote JSON-RPC 2.0 e exige fallback individual."""


def _evm_json_rpc(
    rpc_url: str,
    method: str,
    params: list[Any],
    timeout_secs: float = 15.0,
    *,
    client: httpx.Client | None = None,
) -> Any:
    validated_url = validate_rpc_url(rpc_url)
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    try:
        if client is not None:
            with client.stream(
                "POST",
                validated_url,
                content=payload,
                headers={"Content-Type": "application/json"},
                timeout=timeout_secs,
                follow_redirects=False,
            ) as resp:
                raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES)
        else:
            with httpx.Client(
                timeout=timeout_secs, follow_redirects=False, trust_env=False
            ) as transient_client:
                with transient_client.stream(
                    "POST",
                    validated_url,
                    content=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=timeout_secs,
                    follow_redirects=False,
                ) as resp:
                    raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES)
        body = strict_json_loads(raw)
    except (httpx.HTTPError, OSError, ValueError) as exc:
        raise RuntimeError(f"erro HTTP JSON-RPC EVM em {method}: {exc}") from exc
    if not isinstance(body, Mapping):
        raise RuntimeError(f"resposta JSON-RPC EVM inválida em {method}: objeto JSON esperado")
    if body.get("error") is not None:
        raise RuntimeError(f"erro JSON-RPC EVM em {method}: {body['error']}")
    return body.get("result")


def _evm_json_rpc_batch(
    rpc_url: str,
    calls: Sequence[tuple[str, list[Any]]],
    timeout_secs: float = 15.0,
    *,
    client: httpx.Client | None = None,
) -> list[Any]:
    """Executa múltiplas chamadas JSON-RPC 2.0 em um único POST em lote."""
    validated_url = validate_rpc_url(rpc_url)
    if not calls:
        return []
    batch_payload = [
        {"jsonrpc": "2.0", "id": idx, "method": method, "params": params}
        for idx, (method, params) in enumerate(calls, start=1)
    ]
    payload = json.dumps(batch_payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    try:
        if client is not None:
            with client.stream(
                "POST",
                validated_url,
                content=payload,
                headers={"Content-Type": "application/json"},
                timeout=timeout_secs,
                follow_redirects=False,
            ) as resp:
                raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES)
        else:
            with httpx.Client(
                timeout=timeout_secs, follow_redirects=False, trust_env=False
            ) as transient_client:
                with transient_client.stream(
                    "POST",
                    validated_url,
                    content=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=timeout_secs,
                    follow_redirects=False,
                ) as resp:
                    raw = read_bounded_httpx_response(resp, MAX_RPC_RESPONSE_BYTES)
        raw_text = raw.decode("utf-8")
    except httpx.HTTPStatusError as exc:
        raise _JsonRpcBatchRejectedError(
            f"lote JSON-RPC rejeitado com HTTP {exc.response.status_code}"
        ) from exc
    except (httpx.HTTPError, OSError, UnicodeDecodeError) as exc:
        raise RuntimeError(f"erro HTTP JSON-RPC EVM em lote: {exc}") from exc

    try:
        body = strict_json_loads(raw_text)
    except json.JSONDecodeError as exc:
        raise _JsonRpcBatchRejectedError(f"resposta de lote JSON-RPC inválida: {exc}") from exc

    if not isinstance(body, list) or len(body) != len(calls):
        raise _JsonRpcBatchRejectedError("nó EVM não retornou array JSON-RPC de lote compatível")

    by_id: dict[int, Mapping[str, Any]] = {}
    for item in body:
        if not isinstance(item, Mapping):
            raise _JsonRpcBatchRejectedError("item inválido na resposta de lote JSON-RPC")
        item_id = item.get("id")
        if isinstance(item_id, bool) or not isinstance(item_id, int) or item_id in by_id:
            raise _JsonRpcBatchRejectedError("identificador inválido ou duplicado no lote JSON-RPC")
        by_id[item_id] = item

    results: list[Any] = []
    for idx, (method, _params) in enumerate(calls, start=1):
        item = by_id.get(idx)
        if item is None:
            raise _JsonRpcBatchRejectedError(f"resposta ausente para id {idx} no lote JSON-RPC")
        if item.get("error") is not None:
            raise RuntimeError(f"erro JSON-RPC EVM em {method}: {item['error']}")
        results.append(item.get("result"))
    return results


def _parse_block_timestamp(block: Any) -> int:
    ts_raw = (block or {}).get("timestamp", "0x0") if isinstance(block, Mapping) else "0x0"
    ts_str = str(ts_raw)
    return int(ts_str, 16) if ts_str.startswith(("0x", "0X")) else int(ts_str)


def decode_receipt_anchored_log(
    log: Mapping[str, Any],
    *,
    source_chain: str,
    timestamp: int,
) -> EvmReceiptEvent:
    """Decodifica um log bruto `ReceiptAnchored` retornado por `eth_getLogs`."""
    topics = log.get("topics") or []
    if len(topics) < 4:
        raise ValueError("log ReceiptAnchored inválido: esperado ao menos 4 tópicos")
    if str(topics[0]).lower() != RECEIPT_ANCHORED_TOPIC0.lower():
        raise ValueError(f"topic0 incompatível: obtido {topics[0]}")

    raw_data = str(log.get("data", "0x"))
    data_hex = raw_data[2:] if raw_data.startswith(("0x", "0X")) else raw_data
    data_bytes = bytes.fromhex(data_hex)
    if len(data_bytes) != 96:
        raise ValueError(
            f"dados do log ReceiptAnchored devem ter 96 bytes; obtidos {len(data_bytes)}"
        )

    chat_seed = "0x" + data_bytes[0:32].hex()
    evm_sequence = int.from_bytes(data_bytes[32:64], "big")
    evm_mmr_root = "0x" + data_bytes[64:96].hex()

    block_raw = log.get("blockNumber", "0x0")
    block_number = int(block_raw, 16) if isinstance(block_raw, str) else int(block_raw)

    return EvmReceiptEvent(
        source_chain=source_chain.strip().lower(),
        source_address=str(log.get("address", "")).strip().lower(),
        receipt_hash=str(topics[1]).lower(),
        parent_hash=str(topics[2]).lower(),
        model_id=str(topics[3]).lower(),
        chat_seed=chat_seed,
        evm_sequence=evm_sequence,
        evm_mmr_root=evm_mmr_root,
        block_number=block_number,
        tx_hash=str(log.get("transactionHash", "")).lower(),
        timestamp=int(timestamp),
    )


def decode_evm_anchored_receipt_log(
    log: Mapping[str, Any],
    *,
    source_chain: str,
    timestamp: int,
    emitter_address: str = "",
    signature: bytes = b"",
) -> EvmAnchoredReceiptEvent:
    """Decodifica um log EVM `ReceiptAnchored` no formato `EvmAnchoredReceiptEvent`."""
    event = decode_receipt_anchored_log(log, source_chain=source_chain, timestamp=timestamp)
    return EvmAnchoredReceiptEvent(
        source_chain=event.source_chain,
        receipt_hash=event.receipt_hash,
        parent_hash=event.parent_hash,
        model_id=event.model_id,
        chat_seed=event.chat_seed,
        sequence=event.evm_sequence,
        mmr_root=event.evm_mmr_root,
        timestamp=event.timestamp,
        block_number=event.block_number,
        tx_hash=event.tx_hash,
        emitter_address=emitter_address,
        signature=signature,
    )


class ActionGateEventWatcher:
    """Observador incremental de eventos `ReceiptAnchored` via JSON-RPC EVM."""

    def __init__(
        self,
        *,
        rpc_url: str,
        source_chain: str,
        anchor_contract_address: str,
        rpc_call: Callable[[str, list[Any]], Any] | None = None,
        start_block: int = 0,
    ) -> None:
        self.rpc_url = validate_rpc_url(rpc_url)
        self.source_chain = source_chain.strip().lower()
        self.anchor_contract_address = anchor_contract_address.strip().lower()
        self._http_client: httpx.Client | None = (
            httpx.Client(
                headers={"Content-Type": "application/json"},
                limits=httpx.Limits(max_connections=16, max_keepalive_connections=8),
                timeout=15.0,
                follow_redirects=False,
                trust_env=False,
            )
            if rpc_call is None
            else None
        )
        self._rpc_call = rpc_call or self._default_json_rpc
        self.last_processed_block = start_block
        self._seen_receipt_hashes: set[str] = set()

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo observador."""
        if self._http_client is not None:
            self._http_client.close()

    def __enter__(self) -> ActionGateEventWatcher:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _default_json_rpc(self, method: str, params: list[Any]) -> Any:
        return _evm_json_rpc(
            self.rpc_url,
            method,
            params,
            timeout_secs=15.0,
            client=self._http_client,
        )

    def poll_new_events(
        self, *, to_block: int | str = "latest", default_timestamp: int | None = None
    ) -> list[EvmReceiptEvent]:
        """Consulta `eth_getLogs` e retorna novos eventos `ReceiptAnchored` ainda não vistos."""
        from_hex = hex(self.last_processed_block)
        to_param = hex(to_block) if isinstance(to_block, int) else to_block
        logs = self._rpc_call(
            "eth_getLogs",
            [
                {
                    "address": self.anchor_contract_address,
                    "topics": [RECEIPT_ANCHORED_TOPIC0],
                    "fromBlock": from_hex,
                    "toBlock": to_param,
                }
            ],
        )
        events: list[EvmReceiptEvent] = []
        ts = int(time.time()) if default_timestamp is None else int(default_timestamp)
        for log in logs or []:
            event = decode_receipt_anchored_log(
                log,
                source_chain=self.source_chain,
                timestamp=int(log.get("timestamp", ts)),
            )
            if event.receipt_hash in self._seen_receipt_hashes:
                continue
            self._seen_receipt_hashes.add(event.receipt_hash)
            if event.block_number >= self.last_processed_block:
                self.last_processed_block = event.block_number + 1
            events.append(event)
        return events


class EvmActionGateWatcher:
    """Observador JSON-RPC por intervalo de blocos de eventos `ReceiptAnchored`."""

    def __init__(
        self,
        rpc_url: str,
        anchor_address: str,
        source_chain: str,
        *,
        timeout_secs: float = 15.0,
        rpc_caller: Callable[[str, str, list[Any], float], Any] | None = None,
        max_workers: int = 8,
        http_client: httpx.Client | None = None,
    ) -> None:
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers <= 0:
            raise ValueError(f"max_workers deve ser um inteiro positivo: {max_workers!r}")
        self.rpc_url = validate_rpc_url(rpc_url)
        self.anchor_address = anchor_address
        self.source_chain = source_chain
        self.timeout_secs = timeout_secs
        self.max_workers = max_workers
        if rpc_caller is not None:
            self._http_client: httpx.Client | None = None
            self._owns_http_client = False
            self._rpc_caller = rpc_caller
        else:
            if http_client is not None:
                self._http_client = http_client
                self._owns_http_client = False
            else:
                self._http_client = httpx.Client(
                    headers={"Content-Type": "application/json"},
                    limits=httpx.Limits(
                        max_connections=max(16, max_workers * 2),
                        max_keepalive_connections=max(8, max_workers),
                    ),
                    timeout=timeout_secs,
                    follow_redirects=False,
                    trust_env=False,
                )
                self._owns_http_client = True
            self._rpc_caller = self._pooled_json_rpc

    def close(self) -> None:
        """Fecha o `httpx.Client` interno quando gerenciado pelo observador."""
        if self._owns_http_client and self._http_client is not None:
            self._http_client.close()

    def __enter__(self) -> EvmActionGateWatcher:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def _pooled_json_rpc(
        self, rpc_url: str, method: str, params: list[Any], timeout_secs: float
    ) -> Any:
        return _evm_json_rpc(
            rpc_url,
            method,
            params,
            timeout_secs=timeout_secs,
            client=self._http_client,
        )

    def get_latest_block(self) -> int:
        raw = self._rpc_caller(self.rpc_url, "eth_blockNumber", [], self.timeout_secs)
        return int(str(raw), 16)

    def poll_events(
        self, from_block: int, to_block: int | None = None
    ) -> list[EvmAnchoredReceiptEvent]:
        """Consulta logs `ReceiptAnchored` no intervalo `[from_block, to_block]`."""
        end_block = to_block if to_block is not None else self.get_latest_block()
        if end_block < from_block:
            return []

        logs = self._rpc_caller(
            self.rpc_url,
            "eth_getLogs",
            [
                {
                    "address": self.anchor_address,
                    "fromBlock": hex(from_block),
                    "toBlock": hex(end_block),
                    "topics": [RECEIPT_ANCHORED_TOPIC0],
                }
            ],
            self.timeout_secs,
        )
        raw_logs = list(logs or [])
        if not raw_logs:
            return []

        block_hexes = [str(log.get("blockNumber", hex(from_block))).lower() for log in raw_logs]
        unique_block_hexes = list(dict.fromkeys(block_hexes))

        def _fetch_block(block_hex: str) -> Any:
            return self._rpc_caller(
                self.rpc_url,
                "eth_getBlockByNumber",
                [block_hex, False],
                self.timeout_secs,
            )

        blocks_by_hex: dict[str, Any] = {}
        batch_resolved = False
        if self._http_client is not None and len(unique_block_hexes) > 1:
            batch_calls = [
                ("eth_getBlockByNumber", [block_hex, False]) for block_hex in unique_block_hexes
            ]
            try:
                batch_blocks = _evm_json_rpc_batch(
                    self.rpc_url,
                    batch_calls,
                    self.timeout_secs,
                    client=self._http_client,
                )
                for block_hex, block in zip(unique_block_hexes, batch_blocks, strict=True):
                    blocks_by_hex[block_hex] = block
                batch_resolved = True
            except _JsonRpcBatchRejectedError:
                batch_resolved = False

        if not batch_resolved:
            if len(unique_block_hexes) == 1:
                only_hex = unique_block_hexes[0]
                blocks_by_hex[only_hex] = _fetch_block(only_hex)
            else:
                worker_count = min(self.max_workers, len(unique_block_hexes))
                with ThreadPoolExecutor(max_workers=worker_count) as executor:
                    for block_hex, block in zip(
                        unique_block_hexes,
                        executor.map(_fetch_block, unique_block_hexes),
                        strict=True,
                    ):
                        blocks_by_hex[block_hex] = block

        block_timestamps: dict[str, int] = {
            block_hex: _parse_block_timestamp(blocks_by_hex.get(block_hex))
            for block_hex in unique_block_hexes
        }

        events: list[EvmAnchoredReceiptEvent] = []
        for log, block_hex in zip(raw_logs, block_hexes, strict=True):
            events.append(
                decode_evm_anchored_receipt_log(
                    log,
                    source_chain=self.source_chain,
                    timestamp=block_timestamps[block_hex],
                )
            )
        return events
