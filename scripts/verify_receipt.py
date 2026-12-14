#!/usr/bin/env python3
"""Verificador externo independente de recibos `ReceiptAnchored` e `IChatModel.replay()` (Seam S3).

Este módulo não importa nenhum pacote `arkhe` ou `arkhe_runtime` e utiliza apenas
a biblioteca padrão do Python para:
1. Buscar logs `ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)` via JSON-RPC.
2. Validar sequência monotônica, encadeamento `parentHash` e raiz MMR determinística.
3. Confirmar determinismo da execução via `eth_call` para `IChatModel.replay(bytes,bytes32)`.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

ZERO_BYTES32_HEX = "0x" + ("00" * 32)
RECEIPT_ANCHORED_EVENT_SIGNATURE = (
    "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)"
)
REPLAY_FUNCTION_SIGNATURE = "replay(bytes,bytes32)"

_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _KECCAK_ROT[x][y]
                )
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                )
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) apenas com Python padrão."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : (lane + 1) * 8], "little")
        _keccak_f1600(state)

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


def keccak256_hex(data: bytes) -> str:
    return "0x" + keccak256(data).hex()


RECEIPT_ANCHORED_TOPIC0 = keccak256_hex(
    RECEIPT_ANCHORED_EVENT_SIGNATURE.encode("utf-8")
)
REPLAY_SELECTOR = keccak256(REPLAY_FUNCTION_SIGNATURE.encode("utf-8"))[:4]


@dataclass(frozen=True)
class VerifiedAnchoredReceipt:
    """Recibo decodificado de um log `ReceiptAnchored`."""

    receipt_hash: str
    parent_hash: str
    model_id: str
    chat_seed: str
    sequence: int
    mmr_root: str
    block_number: int | None = None
    tx_hash: str | None = None


@dataclass(frozen=True)
class ReplayVerificationResult:
    """Resultado da chamada `IChatModel.replay(prompt, seed)`."""

    ok: bool
    read: bytes
    reply: bytes
    seed: str
    reply_hash: str
    error: str | None = None


def _normalize_hex32(value: str) -> str:
    raw = value.lower()
    raw = raw.removeprefix("0x")
    if len(raw) != 64:
        raise ValueError(f"bytes32 inválido (esperados 64 hex chars): {value!r}")
    bytes.fromhex(raw)
    return "0x" + raw


def _parse_int_hex(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith("0x") else int(value)
    raise ValueError(f"inteiro hexadecimal inválido: {value!r}")


def compute_mmr_root(receipt_hashes_hex: Sequence[str]) -> str:
    """Recomputa a raiz MMR determinística correspondente a `WormGraphReceiptAnchor`."""
    peaks: dict[int, bytes] = {}
    max_height = 0
    for leaf_index, receipt_hex in enumerate(receipt_hashes_hex):
        node = bytes.fromhex(_normalize_hex32(receipt_hex)[2:])
        height = 0
        idx = leaf_index
        while (idx & 1) == 1:
            left_peak = peaks.pop(height)
            node = keccak256(left_peak + node)
            idx >>= 1
            height += 1
        peaks[height] = node
        max_height = max(max_height, height)

    root = b""
    for h in range(max_height, -1, -1):
        peak = peaks.get(h)
        if peak is not None:
            root = peak if not root else keccak256(root + peak)
    return "0x" + (root.hex() if root else ("00" * 32))


def decode_receipt_log(log: Mapping[str, Any]) -> VerifiedAnchoredReceipt:
    """Decodifica um log JSON-RPC `ReceiptAnchored`."""
    topics = log.get("topics")
    if (
        not isinstance(topics, Sequence)
        or isinstance(topics, (str, bytes))
        or len(topics) != 4
    ):
        raise ValueError("log ReceiptAnchored requer exatamente 4 topics")

    topic0 = _normalize_hex32(str(topics[0]))
    if topic0 != RECEIPT_ANCHORED_TOPIC0:
        raise ValueError(
            f"topic0 inválido: obtido {topic0}, esperado {RECEIPT_ANCHORED_TOPIC0}"
        )

    receipt_hash = _normalize_hex32(str(topics[1]))
    parent_hash = _normalize_hex32(str(topics[2]))
    model_id = _normalize_hex32(str(topics[3]))

    data_hex = str(log.get("data", ""))
    data_hex = data_hex.removeprefix("0x")
    if len(data_hex) != 192:
        raise ValueError(
            f"campo data inválido: esperados 192 hex chars, obtido {len(data_hex)}"
        )

    raw = bytes.fromhex(data_hex)
    return VerifiedAnchoredReceipt(
        receipt_hash=receipt_hash,
        parent_hash=parent_hash,
        model_id=model_id,
        chat_seed="0x" + raw[0:32].hex(),
        sequence=int.from_bytes(raw[32:64], "big"),
        mmr_root="0x" + raw[64:96].hex(),
        block_number=_parse_int_hex(log.get("blockNumber")),
        tx_hash=str(log["transactionHash"]).lower()
        if log.get("transactionHash")
        else None,
    )


def verify_receipt_chain(
    receipts: Sequence[VerifiedAnchoredReceipt],
) -> tuple[bool, list[str]]:
    """Valida sequência monotônica, `parentHash` encadeado e `mmrRoot`."""
    errors: list[str] = []
    if not receipts:
        return False, ["nenhum recibo ReceiptAnchored encontrado"]

    leaves: list[str] = []
    expected_parent = ZERO_BYTES32_HEX
    for idx, receipt in enumerate(receipts):
        expected_seq = idx + 1
        if receipt.sequence != expected_seq:
            errors.append(
                f"sequência inválida na posição {idx}: esperado {expected_seq}, obtido {receipt.sequence}"
            )
        if receipt.parent_hash != expected_parent:
            errors.append(
                f"parentHash inválido na sequência {receipt.sequence}: "
                f"esperado {expected_parent}, obtido {receipt.parent_hash}"
            )
        leaves.append(receipt.receipt_hash)
        expected_mmr = compute_mmr_root(leaves)
        if receipt.mmr_root != expected_mmr:
            errors.append(
                f"mmrRoot inválido na sequência {receipt.sequence}: "
                f"esperado {expected_mmr}, obtido {receipt.mmr_root}"
            )
        expected_parent = receipt.receipt_hash

    return len(errors) == 0, errors


def encode_replay_calldata(prompt: bytes, seed_hex: str) -> str:
    """Codifica calldata ABI para `IChatModel.replay(bytes,bytes32)`."""
    seed_bytes = bytes.fromhex(_normalize_hex32(seed_hex)[2:])
    pad_len = (32 - (len(prompt) % 32)) % 32
    prompt_encoded = len(prompt).to_bytes(32, "big") + prompt + (b"\x00" * pad_len)
    head = (64).to_bytes(32, "big") + seed_bytes
    return "0x" + (REPLAY_SELECTOR + head + prompt_encoded).hex()


def decode_answer_abi(raw_hex: str) -> tuple[bytes, bytes, str]:
    """Decodifica o retorno ABI de `IChatModel.Answer{bytes read, bytes reply, bytes32 seed}`."""
    raw = bytes.fromhex(raw_hex.removeprefix("0x"))
    if len(raw) < 32 * 4:
        raise ValueError(f"retorno ABI de Answer truncado ({len(raw)} bytes)")
    tuple_offset = int.from_bytes(raw[0:32], "big")
    base = raw[tuple_offset:]
    read_offset = int.from_bytes(base[0:32], "big")
    reply_offset = int.from_bytes(base[32:64], "big")
    seed = "0x" + base[64:96].hex()

    read_len = int.from_bytes(base[read_offset : read_offset + 32], "big")
    read_bytes = base[read_offset + 32 : read_offset + 32 + read_len]

    reply_len = int.from_bytes(base[reply_offset : reply_offset + 32], "big")
    reply_bytes = base[reply_offset + 32 : reply_offset + 32 + reply_len]
    return read_bytes, reply_bytes, seed


def json_rpc_call(
    rpc_url: str, method: str, params: list[Any], timeout_secs: float = 10.0
) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def fetch_and_verify_receipts(
    *,
    rpc_url: str | None = None,
    anchor_address: str | None = None,
    from_block: int | str = 0,
    to_block: int | str = "latest",
    transport: Callable[[str, list[Any]], Any] | None = None,
) -> tuple[bool, list[VerifiedAnchoredReceipt], list[str]]:
    """Busca logs `ReceiptAnchored` via JSON-RPC e valida toda a cadeia."""
    filter_params: dict[str, Any] = {
        "fromBlock": hex(from_block) if isinstance(from_block, int) else from_block,
        "toBlock": hex(to_block) if isinstance(to_block, int) else to_block,
        "topics": [RECEIPT_ANCHORED_TOPIC0],
    }
    if anchor_address:
        filter_params["address"] = anchor_address

    if transport is not None:
        raw_logs = transport("eth_getLogs", [filter_params]) or []
    elif rpc_url:
        raw_logs = json_rpc_call(rpc_url, "eth_getLogs", [filter_params]) or []
    else:
        raise ValueError("rpc_url ou transport deve ser informado")

    receipts = [decode_receipt_log(item) for item in raw_logs]
    receipts.sort(key=lambda item: (item.sequence, item.block_number or 0))
    ok, errors = verify_receipt_chain(receipts)
    return ok, receipts, errors


def verify_receipt_replay(
    *,
    receipt: VerifiedAnchoredReceipt,
    model_address: str,
    prompt: bytes,
    expected_reply_hash: str | None = None,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
) -> ReplayVerificationResult:
    """Confirma o recibo ancorado chamando `IChatModel.replay(prompt, receipt.chat_seed)`."""
    calldata = encode_replay_calldata(prompt, receipt.chat_seed)
    call_params = [{"to": model_address, "data": calldata}, "latest"]
    if transport is not None:
        raw_ret = transport("eth_call", call_params)
    elif rpc_url:
        raw_ret = json_rpc_call(rpc_url, "eth_call", call_params)
    else:
        raise ValueError("rpc_url ou transport deve ser informado")

    read_bytes, reply_bytes, returned_seed = decode_answer_abi(str(raw_ret))
    reply_hash = keccak256_hex(reply_bytes)

    if returned_seed.lower() != receipt.chat_seed.lower():
        return ReplayVerificationResult(
            ok=False,
            read=read_bytes,
            reply=reply_bytes,
            seed=returned_seed,
            reply_hash=reply_hash,
            error=f"seed divergente em replay(): esperado {receipt.chat_seed}, obtido {returned_seed}",
        )
    if read_bytes != prompt:
        return ReplayVerificationResult(
            ok=False,
            read=read_bytes,
            reply=reply_bytes,
            seed=returned_seed,
            reply_hash=reply_hash,
            error="prompt retornado em Answer.read diverge do prompt original",
        )
    if expected_reply_hash is not None:
        norm_expected = _normalize_hex32(expected_reply_hash)
        if reply_hash.lower() != norm_expected.lower():
            return ReplayVerificationResult(
                ok=False,
                read=read_bytes,
                reply=reply_bytes,
                seed=returned_seed,
                reply_hash=reply_hash,
                error=f"replyHash divergente: esperado {norm_expected}, obtido {reply_hash}",
            )

    return ReplayVerificationResult(
        ok=True,
        read=read_bytes,
        reply=reply_bytes,
        seed=returned_seed,
        reply_hash=reply_hash,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verifica cadeia de logs ReceiptAnchored e replay() de IChatModel via JSON-RPC."
    )
    parser.add_argument(
        "--rpc-url",
        required=True,
        help="Endpoint JSON-RPC EVM (ex.: http://127.0.0.1:8545)",
    )
    parser.add_argument(
        "--anchor-address",
        required=True,
        help="Endereço do contrato WormGraphReceiptAnchor",
    )
    parser.add_argument(
        "--model-address",
        help="Endereço do contrato IChatModel para verificação replay()",
    )
    parser.add_argument(
        "--prompt-hex",
        help="Prompt em hexadecimal para verificação replay() do último recibo",
    )
    parser.add_argument(
        "--expected-reply-hash", help="Hash keccak256 esperado de Answer.reply"
    )
    parser.add_argument(
        "--sequence",
        type=int,
        help="Número de sequência específico para replay() (padrão: último)",
    )
    args = parser.parse_args(argv)

    ok, receipts, errors = fetch_and_verify_receipts(
        rpc_url=args.rpc_url,
        anchor_address=args.anchor_address,
    )
    if not ok:
        print(json.dumps({"ok": False, "errors": errors}, indent=2))
        return 1

    replay_summary = None
    if args.model_address and args.prompt_hex:
        target = (
            next((item for item in receipts if item.sequence == args.sequence), None)
            if args.sequence is not None
            else receipts[-1]
        )
        if target is None:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "errors": [f"sequência {args.sequence} não encontrada"],
                    }
                )
            )
            return 1
        prompt_bytes = bytes.fromhex(args.prompt_hex.removeprefix("0x"))
        replay_res = verify_receipt_replay(
            receipt=target,
            model_address=args.model_address,
            prompt=prompt_bytes,
            expected_reply_hash=args.expected_reply_hash,
            rpc_url=args.rpc_url,
        )
        if not replay_res.ok:
            print(json.dumps({"ok": False, "errors": [replay_res.error]}, indent=2))
            return 1
        replay_summary = {
            "sequence": target.sequence,
            "seed": replay_res.seed,
            "reply_hash": replay_res.reply_hash,
        }

    print(
        json.dumps(
            {
                "ok": True,
                "receipt_count": len(receipts),
                "latest_sequence": receipts[-1].sequence,
                "latest_receipt_hash": receipts[-1].receipt_hash,
                "latest_mmr_root": receipts[-1].mmr_root,
                "replay": replay_summary,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
