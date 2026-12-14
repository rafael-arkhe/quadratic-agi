"""Verificador externo independente de recibos ActionGate e provas de inclusão AKG-MMR-v2.

Preserva estritamente o Seam S3: não importa nenhum pacote Python ou Rust do `arkhe`.
Utiliza exclusivamente a biblioteca padrão Python para recomputar `keccak256` (recibo
`ActionGate.sol`) e `BLAKE3` (inclusão e bagging de picos `AKG-MMR-v2`) contra a raiz
publicada no evento on-chain `ReceiptAnchored`.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Keccak-256 puro em Python (compatível com Solidity keccak256)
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


def _rol64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(state[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                )
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Computa Keccak-256 (padrão EVM/Solidity, padding 0x01)."""
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8 : (i + 1) * 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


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
# Verificação de recibo ActionGate.sol e prova de inclusão AKG-MMR-v2
# ---------------------------------------------------------------------------


def _parse_bytes32(hex_str: str) -> bytes:
    cleaned = hex_str.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError(f"expected 32-byte hex value, got {len(raw)} bytes")
    return raw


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
    """Recomputa exatamente `ActionGate.sol` receiptHash = keccak256(abi.encode(...))."""
    if nonce < 0:
        raise ValueError("nonce must be non-negative")
    encoded = b"".join(
        [
            _parse_bytes32(proposal_hash),
            _parse_bytes32(model_id),
            int(nonce).to_bytes(32, "big"),
            _parse_bytes32(chat_seed),
            _parse_bytes32(reply_hash),
            _parse_bytes32(gate_version),
            _parse_bytes32(policy_id),
            _parse_bytes32(signature_scheme),
        ]
    )
    return "0x" + keccak256(encoded).hex()


def verify_action_gate_receipt(receipt: dict[str, Any]) -> tuple[bool, str]:
    """Valida o digest canônico de um recibo emitido pelo `ActionGate.sol`."""
    try:
        expected = "0x" + _parse_bytes32(str(receipt["receipt_hash"])).hex()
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


def verify_anchored_receipt_bundle(bundle: dict[str, Any]) -> tuple[bool, list[str]]:
    """Verifica recibo individual + prova de inclusão MMR contra a raiz on-chain."""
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verificador externo independente de recibos ActionGate e provas AKG-MMR-v2."
    )
    parser.add_argument(
        "bundle", type=Path, help="Caminho para o arquivo JSON do bundle de recibo."
    )
    args = parser.parse_args(argv)
    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    ok, errors = verify_anchored_receipt_bundle(bundle)
    if ok:
        print("VERIFIED")
        return 0
    print(f"FAILED: {'; '.join(errors)}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
