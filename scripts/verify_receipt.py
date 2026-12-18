#!/usr/bin/env python3
"""Verificador externo unificado e autônomo de recibos AGIEVM (Seam S3).

Este módulo utiliza exclusivamente a biblioteca padrão do Python (zero importações
`arkhe`, `arkhe_runtime` ou `web3`) e suporta quatro modos explícitos via `--mode`:

- `stage0`: Consulta `eth_getTransactionReceipt` (ou recibo JSON Stage 0), decodifica
  logs `ActionGate` `ReceiptAnchored` (8 campos), resolve `IChatModel` e chama
  `IChatModel.replay(bytes,bytes32)`.
- `stage1`: Consulta `eth_getLogs`, decodifica logs `WormGraphReceiptAnchor`
  `ReceiptAnchored` (6 campos), valida sequência monotônica, encadeamento `parentHash`,
  raiz MMR Keccak-256 e chama `IChatModel.replay(bytes,bytes32)`.
- `stage3`: Decodifica recibos Stage 3 de `ActionGate` (`executeAction` skill-bound de
  10 campos e `ActionReceiptV2Anchored` canônico de 18 parâmetros), rederiva
  `receiptHash`, resolve `IChatModel` e chama `IChatModel.replay(bytes,bytes32)`.
- `offline-mmr`: Verifica offline o `receiptHash` de 8 campos do `ActionGate` e provas
  de inclusão `AKG-MMR-v2` com BLAKE3 puro em Python.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ZERO_BYTES32_HEX = "0x" + ("00" * 32)
ZERO_ADDRESS = "0x" + ("00" * 20)

# Assinaturas canônicas de eventos e seletores (rafael-arkhe/arkhe-chain/contracts/agievm/src/)
STAGE0_RECEIPT_ANCHORED_SIGNATURE = (
    "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
RECEIPT_ANCHORED_EVENT_SIGNATURE = "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)"
ACTION_RECEIPT_V2_ANCHORED_SIGNATURE = (
    "ActionReceiptV2Anchored("
    "bytes32,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,bytes32,bytes32,"
    "uint256,uint8,string,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)
REPLAY_FUNCTION_SIGNATURE = "replay(bytes,bytes32)"
RESOLVE_FUNCTION_SIGNATURE = "resolve(bytes32)"
MODEL_REGISTRY_FUNCTION_SIGNATURE = "modelRegistry()"


class VerificationError(RuntimeError):
    """Erro levantado quando a verificação do recibo falha (fail-closed)."""


# ---------------------------------------------------------------------------
# Keccak-256 puro em Python (compatível com Solidity keccak256, padding 0x01)
# ---------------------------------------------------------------------------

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
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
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


STAGE0_RECEIPT_ANCHORED_TOPIC0 = keccak256_hex(STAGE0_RECEIPT_ANCHORED_SIGNATURE.encode("utf-8"))
RECEIPT_ANCHORED_TOPIC0 = keccak256_hex(RECEIPT_ANCHORED_EVENT_SIGNATURE.encode("utf-8"))
ACTION_RECEIPT_V2_ANCHORED_TOPIC0 = keccak256_hex(
    ACTION_RECEIPT_V2_ANCHORED_SIGNATURE.encode("utf-8")
)
REPLAY_SELECTOR = keccak256(REPLAY_FUNCTION_SIGNATURE.encode("utf-8"))[:4]
RESOLVE_SELECTOR = keccak256(RESOLVE_FUNCTION_SIGNATURE.encode("utf-8"))[:4]
MODEL_REGISTRY_SELECTOR = keccak256(MODEL_REGISTRY_FUNCTION_SIGNATURE.encode("utf-8"))[:4]


# ---------------------------------------------------------------------------
# BLAKE3 puro em Python (mensagens de até 1024 bytes — cobre todos os nós MMR)
# ---------------------------------------------------------------------------

_B3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_B3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_ROOT = 1 << 3
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _b3_g(s: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    s[a] = (s[a] + s[b] + mx) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & _MASK32
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _MASK32
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(
    cv: tuple[int, ...],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    s = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _B3_IV[0],
        _B3_IV[1],
        _B3_IV[2],
        _B3_IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    for _ in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1])
        _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5])
        _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9])
        _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13])
        _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in _B3_MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def blake3_hash(data: bytes) -> bytes:
    """Computa BLAKE3-256 para entradas de até 1024 bytes (sem dependências externas)."""
    if len(data) > 1024:
        raise ValueError("pure-Python blake3_hash supports inputs up to 1024 bytes")
    cv = _B3_IV
    if len(data) == 0:
        out = _b3_compress(cv, [0] * 16, 0, 0, _B3_CHUNK_START | _B3_CHUNK_END | _B3_ROOT)
        return struct.pack("<8I", *out[:8])
    blocks = [data[i : i + 64] for i in range(0, len(data), 64)]
    for idx, blk in enumerate(blocks):
        flags = 0
        if idx == 0:
            flags |= _B3_CHUNK_START
        if idx == len(blocks) - 1:
            flags |= _B3_CHUNK_END | _B3_ROOT
        padded = blk + b"\x00" * (64 - len(blk))
        words = list(struct.unpack("<16I", padded))
        out = _b3_compress(cv, words, 0, len(blk), flags)
        if idx == len(blocks) - 1:
            return struct.pack("<8I", *out[:8])
        cv = tuple(out[:8])
    raise AssertionError("unreachable")


# ---------------------------------------------------------------------------
# Utilitários hex, ABI e JSON-RPC
# ---------------------------------------------------------------------------


def _normalize_hex32(value: str) -> str:
    raw = value.strip().lower().removeprefix("0x")
    if len(raw) != 64:
        raise ValueError(f"bytes32 inválido (esperados 64 hex chars): {value!r}")
    bytes.fromhex(raw)
    return "0x" + raw


def _parse_bytes32(hex_str: str) -> bytes:
    return bytes.fromhex(_normalize_hex32(hex_str)[2:])


def _parse_hex_bytes(value: str | bytes, expected_len: int | None = None) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    elif isinstance(value, str):
        cleaned = value.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        if len(cleaned) % 2 != 0:
            cleaned = "0" + cleaned
        raw = bytes.fromhex(cleaned)
    else:
        raise TypeError(f"valor hexadecimal esperado, obtido {type(value).__name__}")
    if expected_len is not None and len(raw) != expected_len:
        raise ValueError(f"esperados {expected_len} bytes, obtido {len(raw)}")
    return raw


def _normalize_address(value: str) -> str:
    raw = value.strip().lower().removeprefix("0x")
    if len(raw) != 40:
        raise ValueError(f"endereço EVM inválido: {value!r}")
    bytes.fromhex(raw)
    return "0x" + raw


def _parse_int_hex(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        return int(value, 16) if value.startswith(("0x", "0X")) else int(value)
    raise ValueError(f"inteiro hexadecimal inválido: {value!r}")


def _encode_uint256(value: int) -> bytes:
    if value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 fora dos limites: {value}")
    return value.to_bytes(32, "big")


def encode_replay_calldata(prompt: bytes, seed_hex: str) -> str:
    """Codifica calldata ABI para `IChatModel.replay(bytes,bytes32)`."""
    seed_bytes = _parse_bytes32(seed_hex)
    pad_len = (32 - (len(prompt) % 32)) % 32
    prompt_encoded = len(prompt).to_bytes(32, "big") + prompt + (b"\x00" * pad_len)
    head = (64).to_bytes(32, "big") + seed_bytes
    return "0x" + (REPLAY_SELECTOR + head + prompt_encoded).hex()


def encode_resolve_calldata(model_id_hex: str) -> str:
    """Codifica calldata ABI para `ModelRegistry.resolve(bytes32)`."""
    return "0x" + (RESOLVE_SELECTOR + _parse_bytes32(model_id_hex)).hex()


def decode_address_abi(raw_hex: str) -> str:
    """Decodifica retorno ABI de `address` (32 bytes)."""
    raw = _parse_hex_bytes(raw_hex)
    if len(raw) < 32:
        raise ValueError(f"retorno ABI de address truncado ({len(raw)} bytes)")
    if raw[:12] != b"\x00" * 12:
        raise ValueError("endereço ABI inválido: bytes superiores não zerados")
    return "0x" + raw[12:32].hex()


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


def json_rpc_call(rpc_url: str, method: str, params: list[Any], timeout_secs: float = 15.0) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_secs) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise VerificationError(f"HTTP {exc.code} em {method}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise VerificationError(f"Falha de rede em {method}: {exc.reason}") from exc
    if "error" in body and body["error"] is not None:
        raise VerificationError(f"erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


def _rpc_call(
    *,
    method: str,
    params: list[Any],
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    timeout_secs: float = 15.0,
) -> Any:
    if transport is not None:
        return transport(method, params)
    if rpc_url:
        return json_rpc_call(rpc_url, method, params, timeout_secs=timeout_secs)
    raise ValueError("rpc_url ou transport deve ser informado")


def _resolve_model_address(
    *,
    model_id_hex: str,
    block: str,
    model_address: str | None = None,
    model_registry: str | None = None,
    gate_address: str | None = None,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
) -> str:
    registry_addr = _normalize_address(model_registry) if model_registry else None

    if model_address is not None:
        resolved = _normalize_address(model_address)
        if registry_addr is not None:
            raw_model = _rpc_call(
                method="eth_call",
                params=[
                    {"to": registry_addr, "data": encode_resolve_calldata(model_id_hex)},
                    block,
                ],
                rpc_url=rpc_url,
                transport=transport,
            )
            onchain_resolved = decode_address_abi(str(raw_model))
            if onchain_resolved != resolved:
                raise VerificationError(
                    f"Divergência no ModelRegistry: resolve(model_id)={onchain_resolved} "
                    f"!= model_address={resolved}"
                )
        return resolved

    if registry_addr is None:
        if not gate_address:
            raise VerificationError("Endereço do ActionGate ausente para resolver ModelRegistry")
        raw_registry = _rpc_call(
            method="eth_call",
            params=[
                {
                    "to": _normalize_address(gate_address),
                    "data": "0x" + MODEL_REGISTRY_SELECTOR.hex(),
                },
                block,
            ],
            rpc_url=rpc_url,
            transport=transport,
        )
        registry_addr = decode_address_abi(str(raw_registry))

    raw_model = _rpc_call(
        method="eth_call",
        params=[{"to": registry_addr, "data": encode_resolve_calldata(model_id_hex)}, block],
        rpc_url=rpc_url,
        transport=transport,
    )
    resolved = decode_address_abi(str(raw_model))
    if resolved == ZERO_ADDRESS:
        raise VerificationError(
            f"model_id {model_id_hex} resolveu para address(0) no ModelRegistry"
        )
    return resolved


# ---------------------------------------------------------------------------
# Fórmulas canônicas de receiptHash (`ActionGate.sol`: 8, 10 e 11 campos)
# ---------------------------------------------------------------------------


def compute_action_gate_receipt_hash(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
) -> str:
    """Recomputa `ActionGate.sol` receiptHash de 8 campos = keccak256(abi.encode(...))."""
    encoded = b"".join(
        [
            _parse_bytes32(proposal_hash),
            _parse_bytes32(model_id),
            _encode_uint256(int(nonce)),
            _parse_bytes32(chat_seed),
            _parse_bytes32(reply_hash),
            _parse_bytes32(gate_version),
            _parse_bytes32(policy_id),
            _parse_bytes32(signature_scheme),
        ]
    )
    return keccak256_hex(encoded)


def compute_stage3_skill_receipt_hash(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
    skill_id: str,
    skill_hash: str,
) -> str:
    """Recomputa `ActionGate.sol` receiptHash skill-bound de 10 campos (`L620-633`)."""
    encoded = b"".join(
        [
            _parse_bytes32(proposal_hash),
            _parse_bytes32(model_id),
            _encode_uint256(int(nonce)),
            _parse_bytes32(chat_seed),
            _parse_bytes32(reply_hash),
            _parse_bytes32(gate_version),
            _parse_bytes32(policy_id),
            _parse_bytes32(signature_scheme),
            _parse_bytes32(skill_id),
            _parse_bytes32(skill_hash),
        ]
    )
    return keccak256_hex(encoded)


def compute_stage3_v2_receipt_hash(
    *,
    proposal_hash: str,
    model_id: str,
    nonce: int,
    chat_seed: str,
    reply_hash: str,
    gate_version: str,
    policy_id: str,
    signature_scheme: str,
    capability_flags: int = 0,
    action_type: int = 0,
    dapp_name: str = "",
    skill_id: str = ZERO_BYTES32_HEX,
    skill_hash: str = ZERO_BYTES32_HEX,
    proof_scheme_id: str = ZERO_BYTES32_HEX,
    proof_digest: str = ZERO_BYTES32_HEX,
    constitutional_root: str = ZERO_BYTES32_HEX,
    quorum_digest: str = ZERO_BYTES32_HEX,
) -> str:
    """Recomputa `ActionGate._computeReceiptHashV2` (15 campos ou 17 campos com Seam S6)."""
    if action_type < 0 or action_type > 255:
        raise ValueError(f"action_type uint8 inválido: {action_type}")
    s6_root = _parse_bytes32(constitutional_root)
    s6_quorum = _parse_bytes32(quorum_digest)
    zero32 = b"\x00" * 32
    parts = [
        _parse_bytes32(proposal_hash),
        _parse_bytes32(model_id),
        _encode_uint256(int(nonce)),
        _parse_bytes32(chat_seed),
        _parse_bytes32(reply_hash),
        _parse_bytes32(gate_version),
        _parse_bytes32(policy_id),
        _parse_bytes32(signature_scheme),
        _encode_uint256(int(capability_flags)),
        _encode_uint256(int(action_type)),
        keccak256(dapp_name.encode("utf-8")),
        _parse_bytes32(skill_id),
        _parse_bytes32(skill_hash),
        _parse_bytes32(proof_scheme_id),
        _parse_bytes32(proof_digest),
    ]
    if s6_root != zero32 or s6_quorum != zero32:
        parts.extend([s6_root, s6_quorum])
    return keccak256_hex(b"".join(parts))


# ---------------------------------------------------------------------------
# Modo `stage0`: ActionGate 8-field ReceiptAnchored + JSON receipt + replay()
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ActionGateReceiptLog:
    """Evento `ActionGate.ReceiptAnchored` (8 campos)."""

    receipt_hash: str
    proposal_hash: str
    model_id: str
    chat_seed: str
    reply_hash: str
    gate_version: str
    policy_id: str
    signature_scheme: str
    gate_address: str | None = None


def decode_stage0_receipt_log(log: Mapping[str, Any]) -> ActionGateReceiptLog:
    """Decodifica um log `ActionGate.ReceiptAnchored` (8 campos)."""
    topics = log.get("topics")
    if not isinstance(topics, Sequence) or isinstance(topics, (str, bytes)) or len(topics) != 4:
        raise VerificationError("log ActionGate.ReceiptAnchored requer exatamente 4 topics")
    topic0 = _normalize_hex32(str(topics[0]))
    if topic0 != STAGE0_RECEIPT_ANCHORED_TOPIC0:
        raise VerificationError(
            f"topic0 inválido: obtido {topic0}, esperado {STAGE0_RECEIPT_ANCHORED_TOPIC0}"
        )
    raw = _parse_hex_bytes(str(log.get("data", "0x")), expected_len=160)
    gate_addr = str(log["address"]).lower() if log.get("address") else None
    return ActionGateReceiptLog(
        receipt_hash=_normalize_hex32(str(topics[1])),
        proposal_hash=_normalize_hex32(str(topics[2])),
        model_id=_normalize_hex32(str(topics[3])),
        chat_seed="0x" + raw[0:32].hex(),
        reply_hash="0x" + raw[32:64].hex(),
        gate_version="0x" + raw[64:96].hex(),
        policy_id="0x" + raw[96:128].hex(),
        signature_scheme="0x" + raw[128:160].hex(),
        gate_address=gate_addr,
    )


def _check_replay_against_rpc(
    *,
    model_address: str,
    prompt: bytes,
    chat_seed_hex: str,
    expected_reply_hash: str,
    expected_reply: bytes | None = None,
    block: str = "latest",
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
) -> tuple[bytes, str]:
    calldata = encode_replay_calldata(prompt, chat_seed_hex)
    raw_ret = _rpc_call(
        method="eth_call",
        params=[{"to": model_address, "data": calldata}, block],
        rpc_url=rpc_url,
        transport=transport,
    )
    read_bytes, reply_bytes, returned_seed = decode_answer_abi(str(raw_ret))
    if read_bytes != prompt:
        raise VerificationError("Divergência em replay().read em relação ao prompt original")
    if returned_seed.lower() != chat_seed_hex.lower():
        raise VerificationError(f"Divergência em replay().seed: {returned_seed} != {chat_seed_hex}")
    if expected_reply is not None and reply_bytes != expected_reply:
        raise VerificationError("Divergência em replay().reply em relação à resposta do recibo")
    computed_reply_hash = keccak256_hex(reply_bytes)
    if computed_reply_hash.lower() != _normalize_hex32(expected_reply_hash).lower():
        raise VerificationError(
            f"keccak256(replay().reply) ({computed_reply_hash}) diverge de replyHash ({expected_reply_hash})"
        )
    return reply_bytes, computed_reply_hash


def verify_stage0_tx_receipt(
    *,
    tx_hash: str,
    prompt: bytes,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    gate_address: str | None = None,
    model_registry: str | None = None,
    model_address: str | None = None,
    nonce: int | None = None,
    block: str | None = None,
) -> dict[str, Any]:
    """Verifica um recibo Stage 0 via `eth_getTransactionReceipt`, `ModelRegistry` e `replay()`."""
    tx_receipt = _rpc_call(
        method="eth_getTransactionReceipt",
        params=[tx_hash],
        rpc_url=rpc_url,
        transport=transport,
    )
    if not isinstance(tx_receipt, dict):
        raise VerificationError(f"Recibo de transação não encontrado para {tx_hash}")
    status = tx_receipt.get("status")
    if status is not None and _parse_int_hex(status) != 1:
        raise VerificationError(f"Transação falhou on-chain (status={status!r})")

    target_gate = _normalize_address(gate_address) if gate_address else None
    matched: ActionGateReceiptLog | None = None
    for log in tx_receipt.get("logs", []):
        if not isinstance(log, dict):
            continue
        emitter = str(log.get("address", "")).lower()
        if target_gate is not None and emitter != target_gate:
            continue
        topics = log.get("topics")
        if isinstance(topics, list) and len(topics) == 4:
            if _normalize_hex32(str(topics[0])) == STAGE0_RECEIPT_ANCHORED_TOPIC0:
                matched = decode_stage0_receipt_log(log)
                break
    if matched is None:
        raise VerificationError("Evento ActionGate.ReceiptAnchored não encontrado nos logs da tx")

    computed_receipt_hash: str | None = None
    if nonce is not None:
        computed_receipt_hash = compute_action_gate_receipt_hash(
            proposal_hash=matched.proposal_hash,
            model_id=matched.model_id,
            nonce=nonce,
            chat_seed=matched.chat_seed,
            reply_hash=matched.reply_hash,
            gate_version=matched.gate_version,
            policy_id=matched.policy_id,
            signature_scheme=matched.signature_scheme,
        )
        if computed_receipt_hash != matched.receipt_hash:
            raise VerificationError(
                f"receiptHash rederivado ({computed_receipt_hash}) diverge do ancorado ({matched.receipt_hash})"
            )

    call_block = block or str(tx_receipt.get("blockNumber") or "latest")
    resolved_gate = target_gate or matched.gate_address
    resolved_model = _resolve_model_address(
        model_id_hex=matched.model_id,
        block=call_block,
        model_address=model_address,
        model_registry=model_registry,
        gate_address=resolved_gate,
        rpc_url=rpc_url,
        transport=transport,
    )
    reply_bytes, reply_hash = _check_replay_against_rpc(
        model_address=resolved_model,
        prompt=prompt,
        chat_seed_hex=matched.chat_seed,
        expected_reply_hash=matched.reply_hash,
        block=call_block,
        rpc_url=rpc_url,
        transport=transport,
    )
    return {
        "valid": True,
        "ok": True,
        "mode": "stage0",
        "tx_hash": tx_hash,
        "block": call_block,
        "gate_address": resolved_gate,
        "model_address": resolved_model,
        "model_id": matched.model_id,
        "chat_seed": matched.chat_seed,
        "reply_hash": reply_hash,
        "receipt_hash": matched.receipt_hash,
        "proposal_hash": matched.proposal_hash,
        "gate_version": matched.gate_version,
        "policy_id": matched.policy_id,
        "signature_scheme": matched.signature_scheme,
        "replay_reply_hex": "0x" + reply_bytes.hex(),
        "receipt_hash_rederived": computed_receipt_hash is not None,
    }


def verify_stage0_json_receipt(
    receipt: Mapping[str, Any],
    *,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    model_address_override: str | None = None,
    model_registry_override: str | None = None,
) -> dict[str, Any]:
    """Valida recibo Stage 0 em JSON rederivando `model_id`, `chat_seed`, `receiptHash` e `replay()`."""
    prompt = _parse_hex_bytes(receipt["prompt"])
    expected_reply = _parse_hex_bytes(receipt["reply"])
    proposal_hash = _normalize_hex32(str(receipt["proposal_hash"]))
    receipt_model_id = _normalize_hex32(str(receipt["model_id"]))
    receipt_chat_seed = _normalize_hex32(str(receipt["chat_seed"]))
    expected_reply_hash = _normalize_hex32(str(receipt["reply_hash"]))
    expected_receipt_hash = _normalize_hex32(str(receipt["receipt_hash"]))
    gate_version = _normalize_hex32(str(receipt["gate_version"]))
    policy_id = _normalize_hex32(str(receipt["policy_id"]))
    signature_scheme = _normalize_hex32(str(receipt["signature_scheme"]))
    nonce = int(receipt["nonce"])

    model_name = receipt.get("model_name")
    if model_name is not None:
        if not isinstance(model_name, str) or not model_name:
            raise VerificationError("Campo 'model_name' deve ser string não vazia")
        derived_model_id = keccak256_hex(model_name.encode("utf-8"))
        if derived_model_id != receipt_model_id:
            raise VerificationError(
                f"Divergência de model_id: keccak256({model_name!r})={derived_model_id} != {receipt_model_id}"
            )
    else:
        derived_model_id = receipt_model_id

    seed_salt_raw = receipt.get("seed_salt")
    if seed_salt_raw is not None:
        seed_salt = _parse_bytes32(str(seed_salt_raw))
        derived_chat_seed = keccak256_hex(seed_salt + prompt)
        if derived_chat_seed != receipt_chat_seed:
            raise VerificationError(
                f"Divergência de chat_seed: keccak256(seed_salt || prompt)={derived_chat_seed} != {receipt_chat_seed}"
            )
    else:
        derived_chat_seed = receipt_chat_seed

    computed_reply_hash = keccak256_hex(expected_reply)
    if computed_reply_hash != expected_reply_hash:
        raise VerificationError(
            f"Divergência de reply_hash: calculado={computed_reply_hash} != recibo={expected_reply_hash}"
        )

    computed_receipt_hash = compute_action_gate_receipt_hash(
        proposal_hash=proposal_hash,
        model_id=derived_model_id,
        nonce=nonce,
        chat_seed=derived_chat_seed,
        reply_hash=computed_reply_hash,
        gate_version=gate_version,
        policy_id=policy_id,
        signature_scheme=signature_scheme,
    )
    if computed_receipt_hash != expected_receipt_hash:
        raise VerificationError(
            f"Divergência de receipt_hash: calculado={computed_receipt_hash} != recibo={expected_receipt_hash}"
        )

    resolved_model = _resolve_model_address(
        model_id_hex=derived_model_id,
        block="latest",
        model_address=model_address_override or str(receipt["model_address"]),
        model_registry=model_registry_override or receipt.get("model_registry_address"),
        rpc_url=rpc_url,
        transport=transport,
    )
    _check_replay_against_rpc(
        model_address=resolved_model,
        prompt=prompt,
        chat_seed_hex=derived_chat_seed,
        expected_reply_hash=computed_reply_hash,
        expected_reply=expected_reply,
        block="latest",
        rpc_url=rpc_url,
        transport=transport,
    )
    return {
        "valid": True,
        "ok": True,
        "mode": "stage0",
        "model_address": resolved_model,
        "model_id": derived_model_id,
        "chat_seed": derived_chat_seed,
        "reply_hash": computed_reply_hash,
        "receipt_hash": computed_receipt_hash,
    }


# ---------------------------------------------------------------------------
# Modo `stage1`: WormGraphReceiptAnchor 6-field ReceiptAnchored + Keccak MMR
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedAnchoredReceipt:
    """Recibo decodificado de um log `WormGraphReceiptAnchor.ReceiptAnchored` (6 campos)."""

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


def compute_mmr_root(receipt_hashes_hex: Sequence[str]) -> str:
    """Recomputa a raiz MMR Keccak-256 determinística de `WormGraphReceiptAnchor`."""
    peaks: dict[int, bytes] = {}
    max_height = 0
    for leaf_index, receipt_hex in enumerate(receipt_hashes_hex):
        node = _parse_bytes32(receipt_hex)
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
    """Decodifica um log JSON-RPC `WormGraphReceiptAnchor.ReceiptAnchored` (6 campos)."""
    topics = log.get("topics")
    if not isinstance(topics, Sequence) or isinstance(topics, (str, bytes)) or len(topics) != 4:
        raise ValueError("log ReceiptAnchored requer exatamente 4 topics")

    topic0 = _normalize_hex32(str(topics[0]))
    if topic0 != RECEIPT_ANCHORED_TOPIC0:
        raise ValueError(f"topic0 inválido: obtido {topic0}, esperado {RECEIPT_ANCHORED_TOPIC0}")

    receipt_hash = _normalize_hex32(str(topics[1]))
    parent_hash = _normalize_hex32(str(topics[2]))
    model_id = _normalize_hex32(str(topics[3]))

    data_hex = str(log.get("data", "")).removeprefix("0x")
    if len(data_hex) != 192:
        raise ValueError(f"campo data inválido: esperados 192 hex chars, obtido {len(data_hex)}")

    raw = bytes.fromhex(data_hex)
    return VerifiedAnchoredReceipt(
        receipt_hash=receipt_hash,
        parent_hash=parent_hash,
        model_id=model_id,
        chat_seed="0x" + raw[0:32].hex(),
        sequence=int.from_bytes(raw[32:64], "big"),
        mmr_root="0x" + raw[64:96].hex(),
        block_number=_parse_int_hex(log.get("blockNumber")),
        tx_hash=str(log["transactionHash"]).lower() if log.get("transactionHash") else None,
    )


def verify_receipt_chain(receipts: Sequence[VerifiedAnchoredReceipt]) -> tuple[bool, list[str]]:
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


def fetch_and_verify_receipts(
    *,
    rpc_url: str | None = None,
    anchor_address: str | None = None,
    from_block: int | str = 0,
    to_block: int | str = "latest",
    transport: Callable[[str, list[Any]], Any] | None = None,
) -> tuple[bool, list[VerifiedAnchoredReceipt], list[str]]:
    """Busca logs `WormGraphReceiptAnchor.ReceiptAnchored` via JSON-RPC e valida toda a cadeia."""
    filter_params: dict[str, Any] = {
        "fromBlock": hex(from_block) if isinstance(from_block, int) else from_block,
        "toBlock": hex(to_block) if isinstance(to_block, int) else to_block,
        "topics": [RECEIPT_ANCHORED_TOPIC0],
    }
    if anchor_address:
        filter_params["address"] = anchor_address

    raw_logs = (
        _rpc_call(
            method="eth_getLogs",
            params=[filter_params],
            rpc_url=rpc_url,
            transport=transport,
        )
        or []
    )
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
    raw_ret = _rpc_call(
        method="eth_call",
        params=[{"to": model_address, "data": calldata}, "latest"],
        rpc_url=rpc_url,
        transport=transport,
    )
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


# ---------------------------------------------------------------------------
# Modo `stage3`: ActionGate 10-field skill-bound e ActionReceiptV2Anchored (18 parâmetros)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ActionReceiptV2AnchoredLog:
    """Evento canônico `ActionGate.ActionReceiptV2Anchored` (18 parâmetros, 4 topics + 15 palavras ABI)."""

    receipt_hash: str
    proposal_hash: str
    model_id: str
    nonce: int
    chat_seed: str
    reply_hash: str
    gate_version: str
    policy_id: str
    signature_scheme: str
    capability_flags: int
    action_type: int
    dapp_name: str
    skill_id: str
    skill_hash: str
    proof_scheme_id: str
    proof_digest: str
    constitutional_root: str = ZERO_BYTES32_HEX
    quorum_digest: str = ZERO_BYTES32_HEX
    gate_address: str | None = None


def decode_action_receipt_v2_log(log: Mapping[str, Any]) -> ActionReceiptV2AnchoredLog:
    """Decodifica um log canônico `ActionGate.ActionReceiptV2Anchored` (4 topics + 15 palavras ABI)."""
    topics = log.get("topics")
    if not isinstance(topics, Sequence) or isinstance(topics, (str, bytes)) or len(topics) != 4:
        raise VerificationError("log ActionReceiptV2Anchored requer exatamente 4 topics")
    topic0 = _normalize_hex32(str(topics[0]))
    if topic0 != ACTION_RECEIPT_V2_ANCHORED_TOPIC0:
        raise VerificationError(
            f"topic0 inválido: obtido {topic0}, esperado {ACTION_RECEIPT_V2_ANCHORED_TOPIC0}"
        )
    raw = _parse_hex_bytes(str(log.get("data", "0x")))
    if len(raw) < 480:
        raise VerificationError(
            f"campo data de ActionReceiptV2Anchored truncado ({len(raw)} bytes, mínimo 480)"
        )
    nonce = int.from_bytes(raw[0:32], "big")
    chat_seed = "0x" + raw[32:64].hex()
    reply_hash = "0x" + raw[64:96].hex()
    gate_version = "0x" + raw[96:128].hex()
    policy_id = "0x" + raw[128:160].hex()
    signature_scheme = "0x" + raw[160:192].hex()
    capability_flags = int.from_bytes(raw[192:224], "big")
    action_type = int.from_bytes(raw[224:256], "big")
    if action_type >= 256:
        raise VerificationError(
            f"actionType uint8 fora dos limites em ActionReceiptV2Anchored: {action_type}"
        )
    dapp_offset = int.from_bytes(raw[256:288], "big")
    if dapp_offset != 480 or dapp_offset + 32 > len(raw):
        raise VerificationError(
            f"offset de dappName inválido em ActionReceiptV2Anchored: "
            f"esperado 480 dentro de {len(raw)} bytes, obtido {dapp_offset}"
        )
    skill_id = "0x" + raw[288:320].hex()
    skill_hash = "0x" + raw[320:352].hex()
    proof_scheme_id = "0x" + raw[352:384].hex()
    proof_digest = "0x" + raw[384:416].hex()
    constitutional_root = "0x" + raw[416:448].hex()
    quorum_digest = "0x" + raw[448:480].hex()

    dapp_len = int.from_bytes(raw[dapp_offset : dapp_offset + 32], "big")
    dapp_end = dapp_offset + 32 + dapp_len
    if dapp_end > len(raw):
        raise VerificationError("string dappName truncada em ActionReceiptV2Anchored")
    try:
        dapp_name = raw[dapp_offset + 32 : dapp_end].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VerificationError(
            f"string dappName com UTF-8 inválido em ActionReceiptV2Anchored: {exc}"
        ) from exc

    gate_addr = str(log["address"]).lower() if log.get("address") else None
    return ActionReceiptV2AnchoredLog(
        receipt_hash=_normalize_hex32(str(topics[1])),
        proposal_hash=_normalize_hex32(str(topics[2])),
        model_id=_normalize_hex32(str(topics[3])),
        nonce=nonce,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=gate_version,
        policy_id=policy_id,
        signature_scheme=signature_scheme,
        capability_flags=capability_flags,
        action_type=action_type,
        dapp_name=dapp_name,
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=proof_digest,
        constitutional_root=constitutional_root,
        quorum_digest=quorum_digest,
        gate_address=gate_addr,
    )


def verify_stage3_tx_receipt(
    *,
    tx_hash: str,
    prompt: bytes,
    nonce: int | None = None,
    rpc_url: str | None = None,
    transport: Callable[[str, list[Any]], Any] | None = None,
    gate_address: str | None = None,
    model_registry: str | None = None,
    model_address: str | None = None,
    skill_id: str | None = None,
    skill_hash: str | None = None,
    block: str | None = None,
) -> dict[str, Any]:
    """Verifica recibo Stage 3 (10-field skill-bound ou `ActionReceiptV2Anchored`) + `replay()`."""
    tx_receipt = _rpc_call(
        method="eth_getTransactionReceipt",
        params=[tx_hash],
        rpc_url=rpc_url,
        transport=transport,
    )
    if not isinstance(tx_receipt, dict):
        raise VerificationError(f"Recibo de transação não encontrado para {tx_hash}")
    status = tx_receipt.get("status")
    if status is not None and _parse_int_hex(status) != 1:
        raise VerificationError(f"Transação falhou on-chain (status={status!r})")

    target_gate = _normalize_address(gate_address) if gate_address else None
    v2_log: ActionReceiptV2AnchoredLog | None = None
    base_log: ActionGateReceiptLog | None = None

    for log in tx_receipt.get("logs", []):
        if not isinstance(log, dict):
            continue
        emitter = str(log.get("address", "")).lower()
        if target_gate is not None and emitter != target_gate:
            continue
        topics = log.get("topics")
        if not isinstance(topics, list) or len(topics) != 4:
            continue
        t0 = _normalize_hex32(str(topics[0]))
        if t0 == ACTION_RECEIPT_V2_ANCHORED_TOPIC0 and v2_log is None:
            v2_log = decode_action_receipt_v2_log(log)
        elif t0 == STAGE0_RECEIPT_ANCHORED_TOPIC0 and base_log is None:
            base_log = decode_stage0_receipt_log(log)

    call_block = block or str(tx_receipt.get("blockNumber") or "latest")

    if v2_log is not None:
        if nonce is not None and v2_log.nonce != nonce:
            raise VerificationError(
                f"Divergência em nonce de ActionReceiptV2Anchored: esperado={nonce}, "
                f"ancorado={v2_log.nonce}"
            )
        if skill_id is not None and _normalize_hex32(skill_id) != v2_log.skill_id:
            raise VerificationError(
                f"Divergência em skillId de ActionReceiptV2Anchored: "
                f"esperado={_normalize_hex32(skill_id)}, ancorado={v2_log.skill_id}"
            )
        if skill_hash is not None and _normalize_hex32(skill_hash) != v2_log.skill_hash:
            raise VerificationError(
                f"Divergência em skillHash de ActionReceiptV2Anchored: "
                f"esperado={_normalize_hex32(skill_hash)}, ancorado={v2_log.skill_hash}"
            )
        if (
            v2_log.constitutional_root != ZERO_BYTES32_HEX
            and v2_log.quorum_digest == ZERO_BYTES32_HEX
        ):
            raise VerificationError(
                "Recibo rejeitado fail-closed: constitutionalRoot ancorado sem quorumDigest"
            )
        recomputed = compute_stage3_v2_receipt_hash(
            proposal_hash=v2_log.proposal_hash,
            model_id=v2_log.model_id,
            nonce=v2_log.nonce,
            chat_seed=v2_log.chat_seed,
            reply_hash=v2_log.reply_hash,
            gate_version=v2_log.gate_version,
            policy_id=v2_log.policy_id,
            signature_scheme=v2_log.signature_scheme,
            capability_flags=v2_log.capability_flags,
            action_type=v2_log.action_type,
            dapp_name=v2_log.dapp_name,
            skill_id=v2_log.skill_id,
            skill_hash=v2_log.skill_hash,
            proof_scheme_id=v2_log.proof_scheme_id,
            proof_digest=v2_log.proof_digest,
            constitutional_root=v2_log.constitutional_root,
            quorum_digest=v2_log.quorum_digest,
        )
        if recomputed != v2_log.receipt_hash:
            raise VerificationError(
                f"receiptHash V2 divergente: calculado={recomputed}, ancorado={v2_log.receipt_hash}"
            )
        if base_log is not None and base_log.receipt_hash != v2_log.receipt_hash:
            raise VerificationError(
                "Divergência entre receiptHash de ActionReceiptV2Anchored e ReceiptAnchored"
            )
        resolved_gate = target_gate or v2_log.gate_address
        resolved_model = _resolve_model_address(
            model_id_hex=v2_log.model_id,
            block=call_block,
            model_address=model_address,
            model_registry=model_registry,
            gate_address=resolved_gate,
            rpc_url=rpc_url,
            transport=transport,
        )
        reply_bytes, reply_hash = _check_replay_against_rpc(
            model_address=resolved_model,
            prompt=prompt,
            chat_seed_hex=v2_log.chat_seed,
            expected_reply_hash=v2_log.reply_hash,
            block=call_block,
            rpc_url=rpc_url,
            transport=transport,
        )
        return {
            "valid": True,
            "ok": True,
            "mode": "stage3",
            "variant": "v2-anchored",
            "tx_hash": tx_hash,
            "block": call_block,
            "gate_address": resolved_gate,
            "model_address": resolved_model,
            "model_id": v2_log.model_id,
            "nonce": v2_log.nonce,
            "chat_seed": v2_log.chat_seed,
            "reply_hash": reply_hash,
            "receipt_hash": v2_log.receipt_hash,
            "capability_flags": v2_log.capability_flags,
            "action_type": v2_log.action_type,
            "dapp_name": v2_log.dapp_name,
            "skill_id": v2_log.skill_id,
            "skill_hash": v2_log.skill_hash,
            "proof_scheme_id": v2_log.proof_scheme_id,
            "proof_digest": v2_log.proof_digest,
            "constitutional_root": v2_log.constitutional_root,
            "quorum_digest": v2_log.quorum_digest,
            "replay_reply_hex": "0x" + reply_bytes.hex(),
        }

    if base_log is None:
        raise VerificationError(
            "Nenhum evento ActionReceiptV2Anchored ou ReceiptAnchored encontrado nos logs da tx"
        )
    if nonce is None:
        raise VerificationError("Modo stage3 skill-bound (10 campos) exige --nonce")
    if not skill_id or not skill_hash:
        raise VerificationError(
            "Modo stage3 skill-bound (10 campos) exige --skill-id e --skill-hash"
        )

    recomputed = compute_stage3_skill_receipt_hash(
        proposal_hash=base_log.proposal_hash,
        model_id=base_log.model_id,
        nonce=nonce,
        chat_seed=base_log.chat_seed,
        reply_hash=base_log.reply_hash,
        gate_version=base_log.gate_version,
        policy_id=base_log.policy_id,
        signature_scheme=base_log.signature_scheme,
        skill_id=skill_id,
        skill_hash=skill_hash,
    )
    if recomputed != base_log.receipt_hash:
        raise VerificationError(
            f"receiptHash skill-bound (10 campos) divergente: calculado={recomputed}, "
            f"ancorado={base_log.receipt_hash}"
        )
    resolved_gate = target_gate or base_log.gate_address
    resolved_model = _resolve_model_address(
        model_id_hex=base_log.model_id,
        block=call_block,
        model_address=model_address,
        model_registry=model_registry,
        gate_address=resolved_gate,
        rpc_url=rpc_url,
        transport=transport,
    )
    reply_bytes, reply_hash = _check_replay_against_rpc(
        model_address=resolved_model,
        prompt=prompt,
        chat_seed_hex=base_log.chat_seed,
        expected_reply_hash=base_log.reply_hash,
        block=call_block,
        rpc_url=rpc_url,
        transport=transport,
    )
    return {
        "valid": True,
        "ok": True,
        "mode": "stage3",
        "variant": "skill-bound-10-field",
        "tx_hash": tx_hash,
        "block": call_block,
        "gate_address": resolved_gate,
        "model_address": resolved_model,
        "model_id": base_log.model_id,
        "chat_seed": base_log.chat_seed,
        "reply_hash": reply_hash,
        "receipt_hash": base_log.receipt_hash,
        "skill_id": _normalize_hex32(skill_id),
        "skill_hash": _normalize_hex32(skill_hash),
        "replay_reply_hex": "0x" + reply_bytes.hex(),
    }


# ---------------------------------------------------------------------------
# Modo `offline-mmr`: ActionGate 8-field receiptHash + AKG-MMR-v2 BLAKE3
# ---------------------------------------------------------------------------


def verify_action_gate_receipt(receipt: Mapping[str, Any]) -> tuple[bool, str]:
    """Valida o digest canônico de 8 campos de um recibo emitido pelo `ActionGate.sol`."""
    try:
        expected = _normalize_hex32(str(receipt["receipt_hash"]))
        recomputed = compute_action_gate_receipt_hash(
            proposal_hash=str(receipt["proposal_hash"]),
            model_id=str(receipt["model_id"]),
            nonce=int(receipt["nonce"]),
            chat_seed=str(receipt["chat_seed"]),
            reply_hash=str(receipt["reply_hash"]),
            gate_version=str(receipt["gate_version"]),
            policy_id=str(receipt["policy_id"]),
            signature_scheme=str(receipt["signature_scheme"]),
        )
    except (KeyError, ValueError, TypeError) as exc:
        return False, f"invalid_receipt_fields:{exc}"
    if recomputed != expected:
        return False, f"receipt_hash_mismatch:expected={expected},got={recomputed}"
    return True, "ok"


def hash_mmr_leaf(leaf_digest: bytes) -> bytes:
    """Hash de folha AKG-MMR-v2: BLAKE3(0x00 || leaf_digest)."""
    return blake3_hash(b"\x00" + leaf_digest)


def hash_mmr_node(left: bytes, right: bytes) -> bytes:
    """Hash de nó interno AKG-MMR-v2: BLAKE3(0x01 || left || right)."""
    return blake3_hash(b"\x01" + left + right)


def bag_mmr_peaks(peaks: list[bytes]) -> bytes:
    """Bagging canônico da direita para a esquerda dos picos AKG-MMR-v2."""
    if not peaks:
        raise ValueError("peaks must not be empty")
    acc = peaks[-1]
    for peak in reversed(peaks[:-1]):
        acc = blake3_hash(b"\x02" + peak + acc)
    return acc


def verify_mmr_inclusion_proof(
    *,
    leaf_digest_hex: str,
    siblings: list[dict[str, Any]],
    peaks_hex: list[str],
    peak_index: int,
    expected_root_hex: str,
) -> tuple[bool, str]:
    """Verifica prova de inclusão AKG-MMR-v2 contra a raiz `ReceiptAnchored` on-chain."""
    try:
        current = hash_mmr_leaf(_parse_bytes32(leaf_digest_hex))
        for step in siblings:
            sib = _parse_bytes32(str(step["hash"]))
            side = str(step.get("side", "right")).lower()
            if side == "left":
                current = hash_mmr_node(sib, current)
            elif side == "right":
                current = hash_mmr_node(current, sib)
            else:
                return False, f"invalid_sibling_side:{side}"

        peaks = [_parse_bytes32(p) for p in peaks_hex]
        if peak_index < 0 or peak_index >= len(peaks):
            return False, f"peak_index_out_of_range:{peak_index}"
        if peaks[peak_index] != current:
            return False, "computed_peak_mismatch"

        computed_root = bag_mmr_peaks(peaks)
        expected_root = _parse_bytes32(expected_root_hex)
        if computed_root != expected_root:
            return (
                False,
                f"mmr_root_mismatch:expected=0x{expected_root.hex()},got=0x{computed_root.hex()}",
            )
        return True, "ok"
    except (KeyError, ValueError, TypeError) as exc:
        return False, f"invalid_mmr_proof:{exc}"


def verify_anchored_receipt_bundle(bundle: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Verifica recibo individual (8 campos) + prova de inclusão AKG-MMR-v2 contra a raiz on-chain."""
    errors: list[str] = []
    ok_receipt, msg_receipt = verify_action_gate_receipt(bundle["receipt"])
    if not ok_receipt:
        errors.append(msg_receipt)

    proof = bundle["mmr_proof"]
    onchain_root = str(bundle["onchain_root"])
    ok_mmr, msg_mmr = verify_mmr_inclusion_proof(
        leaf_digest_hex=str(proof["leaf_digest"]),
        siblings=list(proof.get("siblings", [])),
        peaks_hex=list(proof["peaks"]),
        peak_index=int(proof.get("peak_index", 0)),
        expected_root_hex=onchain_root,
    )
    if not ok_mmr:
        errors.append(msg_mmr)

    return len(errors) == 0, errors


# ---------------------------------------------------------------------------
# CLI unificada (`--mode stage0|stage1|stage3|offline-mmr`)
# ---------------------------------------------------------------------------


def _load_prompt_from_args(args: argparse.Namespace, receipt_data: Mapping[str, Any]) -> bytes:
    if args.prompt_hex is not None:
        return _parse_hex_bytes(args.prompt_hex)
    if args.prompt is not None:
        return args.prompt.encode("utf-8")
    if receipt_data.get("prompt_hex") is not None:
        return _parse_hex_bytes(str(receipt_data["prompt_hex"]))
    if receipt_data.get("prompt") is not None:
        raw = str(receipt_data["prompt"])
        return _parse_hex_bytes(raw) if raw.startswith(("0x", "0X")) else raw.encode("utf-8")
    raise VerificationError("Prompt obrigatório via --prompt, --prompt-hex ou arquivo --receipt")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador externo unificado AGIEVM (Seam S3, somente biblioteca padrão Python). "
            "Suporta modos stage0, stage1, stage3 e offline-mmr."
        )
    )
    parser.add_argument(
        "--mode",
        choices=("stage0", "stage1", "stage3", "offline-mmr"),
        default="stage1",
        help="Modo de verificação: stage0, stage1, stage3 ou offline-mmr.",
    )
    parser.add_argument("--rpc-url", default=None, help="Endpoint JSON-RPC EVM HTTP(S).")
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Arquivo JSON de recibo (stage0/stage3) ou bundle (offline-mmr).",
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="Arquivo JSON do bundle de recibo + prova AKG-MMR-v2 (offline-mmr).",
    )
    parser.add_argument("--tx-hash", default=None, help="Hash da transação (stage0/stage3).")
    parser.add_argument("--gate-address", default=None, help="Endereço do contrato ActionGate.")
    parser.add_argument(
        "--anchor-address", default=None, help="Endereço do contrato WormGraphReceiptAnchor."
    )
    parser.add_argument(
        "--model-registry", default=None, help="Endereço do contrato ModelRegistry."
    )
    parser.add_argument("--model-address", default=None, help="Endereço do contrato IChatModel.")
    parser.add_argument("--prompt", default=None, help="Prompt UTF-8 original.")
    parser.add_argument("--prompt-hex", default=None, help="Prompt original em hexadecimal.")
    parser.add_argument(
        "--expected-reply-hash", default=None, help="Hash keccak256 esperado de Answer.reply."
    )
    parser.add_argument("--nonce", type=int, default=None, help="Nonce para rederivar receiptHash.")
    parser.add_argument("--skill-id", default=None, help="bytes32 skillId (stage3 10 campos).")
    parser.add_argument("--skill-hash", default=None, help="bytes32 skillHash (stage3 10 campos).")
    parser.add_argument(
        "--sequence", type=int, default=None, help="Sequência específica para replay() (stage1)."
    )
    parser.add_argument("--block", default=None, help="Bloco alvo para eth_call.")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emite saída estruturada em JSON.",
    )
    return parser


def _emit_error(message: str, *, json_output: bool) -> int:
    if json_output:
        print(json.dumps({"valid": False, "ok": False, "error": message}, ensure_ascii=False))
    else:
        print(f"FALHA: {message}", file=sys.stderr)
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.mode == "offline-mmr":
            bundle_path = args.bundle or args.receipt
            if bundle_path is None:
                return _emit_error(
                    "Informe --bundle ou --receipt para o modo offline-mmr",
                    json_output=args.json_output,
                )
            bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
            ok, errors = verify_anchored_receipt_bundle(bundle)
            if not ok:
                if args.json_output:
                    print(
                        json.dumps(
                            {"valid": False, "ok": False, "mode": "offline-mmr", "errors": errors},
                            ensure_ascii=False,
                        )
                    )
                else:
                    print(f"FAILED: {'; '.join(errors)}", file=sys.stderr)
                return 1
            if args.json_output:
                print(
                    json.dumps(
                        {"valid": True, "ok": True, "mode": "offline-mmr"},
                        ensure_ascii=False,
                    )
                )
            else:
                print("VERIFIED")
            return 0

        if not args.rpc_url:
            return _emit_error(
                f"O argumento --rpc-url é obrigatório para --mode {args.mode}",
                json_output=args.json_output,
            )

        if args.mode == "stage0":
            receipt_data: dict[str, Any] = {}
            if args.receipt is not None:
                receipt_data = json.loads(args.receipt.read_text(encoding="utf-8"))
            tx_hash = args.tx_hash or receipt_data.get("tx_hash")
            if tx_hash:
                prompt_bytes = _load_prompt_from_args(args, receipt_data)
                nonce = args.nonce if args.nonce is not None else receipt_data.get("nonce")
                summary = verify_stage0_tx_receipt(
                    rpc_url=args.rpc_url,
                    tx_hash=str(tx_hash),
                    prompt=prompt_bytes,
                    gate_address=args.gate_address or receipt_data.get("gate_address"),
                    model_registry=args.model_registry
                    or receipt_data.get("model_registry")
                    or receipt_data.get("model_registry_address"),
                    model_address=args.model_address or receipt_data.get("model_address"),
                    nonce=int(nonce) if nonce is not None else None,
                    block=args.block or receipt_data.get("block"),
                )
            elif args.receipt is not None:
                summary = verify_stage0_json_receipt(
                    receipt_data,
                    rpc_url=args.rpc_url,
                    model_address_override=args.model_address,
                    model_registry_override=args.model_registry,
                )
            else:
                return _emit_error(
                    "Informe --tx-hash ou --receipt para --mode stage0",
                    json_output=args.json_output,
                )
            if args.json_output:
                print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
            else:
                print(
                    "OK: recibo Stage 0 verificado "
                    f"(model_id={summary['model_id']}, chat_seed={summary['chat_seed']}, "
                    f"receipt_hash={summary['receipt_hash']})."
                )
            return 0

        if args.mode == "stage3":
            receipt_data = {}
            if args.receipt is not None:
                receipt_data = json.loads(args.receipt.read_text(encoding="utf-8"))
            tx_hash = args.tx_hash or receipt_data.get("tx_hash")
            if not tx_hash:
                return _emit_error(
                    "Informe --tx-hash ou forneça 'tx_hash' em --receipt para --mode stage3",
                    json_output=args.json_output,
                )
            nonce_val = args.nonce if args.nonce is not None else receipt_data.get("nonce")
            prompt_bytes = _load_prompt_from_args(args, receipt_data)
            summary = verify_stage3_tx_receipt(
                rpc_url=args.rpc_url,
                tx_hash=str(tx_hash),
                prompt=prompt_bytes,
                nonce=int(nonce_val) if nonce_val is not None else None,
                gate_address=args.gate_address or receipt_data.get("gate_address"),
                model_registry=args.model_registry
                or receipt_data.get("model_registry")
                or receipt_data.get("model_registry_address"),
                model_address=args.model_address or receipt_data.get("model_address"),
                skill_id=args.skill_id or receipt_data.get("skill_id"),
                skill_hash=args.skill_hash or receipt_data.get("skill_hash"),
                block=args.block or receipt_data.get("block"),
            )
            if args.json_output:
                print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
            else:
                print(
                    f"OK: recibo Stage 3 ({summary['variant']}) verificado "
                    f"(receipt_hash={summary['receipt_hash']})."
                )
            return 0

        # Modo padrão: stage1 (WormGraphReceiptAnchor)
        if not args.anchor_address:
            return _emit_error(
                "O argumento --anchor-address é obrigatório para --mode stage1",
                json_output=args.json_output,
            )
        ok, receipts, errors = fetch_and_verify_receipts(
            rpc_url=args.rpc_url,
            anchor_address=args.anchor_address,
        )
        if not ok:
            print(json.dumps({"valid": False, "ok": False, "errors": errors}, indent=2))
            return 1

        replay_summary = None
        if args.model_address and (args.prompt_hex or args.prompt):
            target = (
                next((item for item in receipts if item.sequence == args.sequence), None)
                if args.sequence is not None
                else receipts[-1]
            )
            if target is None:
                return _emit_error(f"sequência {args.sequence} não encontrada", json_output=True)
            prompt_bytes = (
                _parse_hex_bytes(args.prompt_hex)
                if args.prompt_hex
                else str(args.prompt).encode("utf-8")
            )
            replay_res = verify_receipt_replay(
                receipt=target,
                model_address=args.model_address,
                prompt=prompt_bytes,
                expected_reply_hash=args.expected_reply_hash,
                rpc_url=args.rpc_url,
            )
            if not replay_res.ok:
                print(
                    json.dumps(
                        {"valid": False, "ok": False, "errors": [replay_res.error]}, indent=2
                    )
                )
                return 1
            replay_summary = {
                "sequence": target.sequence,
                "seed": replay_res.seed,
                "reply_hash": replay_res.reply_hash,
            }

        print(
            json.dumps(
                {
                    "valid": True,
                    "ok": True,
                    "mode": "stage1",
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
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        json.JSONDecodeError,
        VerificationError,
    ) as exc:
        return _emit_error(str(exc), json_output=args.json_output)


if __name__ == "__main__":
    raise SystemExit(main())
