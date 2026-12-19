"""Primitivas puras Python de MMR (AKG-MMR-v2 BLAKE3-256 e WormGraph Keccak-256).

Este módulo não importa `arkhe` nem `web3`, utilizando apenas a biblioteca padrão
do Python e `keccak256` de `agievm_verifier.abi`.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from typing import Any

from .abi import (
    WormGraphReceiptAnchoredEvent,
    bytes_to_hex,
    compute_receipt_hash,
    compute_skill_bound_receipt_hash,
    compute_typed_receipt_hash,
    hex_to_bytes,
    keccak256,
)
from .agi_n1_receipt_canon import (
    assert_tcb_isolated,
    validate_evidence_not_observational_telemetry,
)

ZERO_BYTES32: bytes = b"\x00" * 32
ZERO_BYTES32_HEX: str = "0x" + ("00" * 32)

# ---------------------------------------------------------------------------
# BLAKE3-256 em Python puro (entradas <= 1024 bytes, sem dependências externas)
# ---------------------------------------------------------------------------

_MASK32 = 0xFFFFFFFF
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


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _MASK32)) & _MASK32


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
        raise ValueError("blake3_hash em Python puro suporta entradas de até 1024 bytes")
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
    raise AssertionError("inalcançável")


# ---------------------------------------------------------------------------
# AKG-MMR-v2 (BLAKE3-256) para provas offline de inclusão
# ---------------------------------------------------------------------------


def hash_mmr_leaf(leaf_digest: bytes) -> bytes:
    """Hash de folha AKG-MMR-v2: `BLAKE3(0x00 || leaf_digest)`."""
    return blake3_hash(b"\x00" + leaf_digest)


def hash_mmr_node(left: bytes, right: bytes) -> bytes:
    """Hash de nó interno AKG-MMR-v2: `BLAKE3(0x01 || left || right)`."""
    return blake3_hash(b"\x01" + left + right)


def bag_mmr_peaks(peaks: Sequence[bytes]) -> bytes:
    """Bagging canônico da direita para a esquerda dos picos AKG-MMR-v2."""
    if not peaks:
        raise ValueError("peaks não pode ser vazio")
    acc = peaks[-1]
    for peak in reversed(peaks[:-1]):
        acc = blake3_hash(b"\x02" + peak + acc)
    return acc


def verify_action_gate_receipt(receipt: Mapping[str, Any]) -> tuple[bool, str]:
    """Valida o `receipt_hash` canônico de um recibo `ActionGate.sol` (8, 10 ou 11 campos)."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    evidence_ok, evidence_reason = validate_evidence_not_observational_telemetry(receipt)
    if not evidence_ok:
        return False, evidence_reason
    try:
        expected = hex_to_bytes(str(receipt["receipt_hash"]), expected_len=32)
        if expected == ZERO_BYTES32:
            return False, "invalid_receipt_fields:zero_receipt_hash"
        sig_scheme = hex_to_bytes(str(receipt["signature_scheme"]), expected_len=32)
        if sig_scheme == ZERO_BYTES32:
            return False, "invalid_receipt_fields:zero_signature_scheme"
        if "action_type" in receipt and "dapp_name" in receipt and "skill_hash" in receipt:
            recomputed = compute_typed_receipt_hash(
                proposal_hash=str(receipt["proposal_hash"]),
                model_id=str(receipt["model_id"]),
                nonce=int(receipt["nonce"]),
                chat_seed=str(receipt["chat_seed"]),
                reply_hash=str(receipt["reply_hash"]),
                gate_version=str(receipt["gate_version"]),
                policy_id=str(receipt["policy_id"]),
                signature_scheme=str(receipt["signature_scheme"]),
                action_type=int(receipt["action_type"]),
                dapp_name=str(receipt["dapp_name"]),
                skill_hash=str(receipt["skill_hash"]),
            )
        elif "skill_id" in receipt and "skill_hash" in receipt:
            recomputed = compute_skill_bound_receipt_hash(
                proposal_hash=str(receipt["proposal_hash"]),
                model_id=str(receipt["model_id"]),
                nonce=int(receipt["nonce"]),
                skill_id=str(receipt["skill_id"]),
                skill_hash=str(receipt["skill_hash"]),
                chat_seed=str(receipt["chat_seed"]),
                reply_hash=str(receipt["reply_hash"]),
                gate_version=str(receipt["gate_version"]),
                policy_id=str(receipt["policy_id"]),
                signature_scheme=str(receipt["signature_scheme"]),
            )
        else:
            recomputed = compute_receipt_hash(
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
        return (
            False,
            f"receipt_hash_mismatch:expected={bytes_to_hex(expected)},got={bytes_to_hex(recomputed)}",
        )
    return True, "ok"


def verify_mmr_inclusion_proof(
    *,
    leaf_digest_hex: str,
    siblings: Sequence[Mapping[str, Any]],
    peaks_hex: Sequence[str],
    peak_index: int,
    expected_root_hex: str,
) -> tuple[bool, str]:
    """Verifica prova de inclusão AKG-MMR-v2 contra a raiz `onchain_root`."""
    try:
        current = hash_mmr_leaf(hex_to_bytes(leaf_digest_hex, expected_len=32))
        for step in siblings:
            sib = hex_to_bytes(str(step["hash"]), expected_len=32)
            side = str(step.get("side", "right")).lower()
            if side == "left":
                current = hash_mmr_node(sib, current)
            elif side == "right":
                current = hash_mmr_node(current, sib)
            else:
                return False, f"invalid_sibling_side:{side}"

        peaks = [hex_to_bytes(p, expected_len=32) for p in peaks_hex]
        if peak_index < 0 or peak_index >= len(peaks):
            return False, f"peak_index_out_of_range:{peak_index}"
        if peaks[peak_index] != current:
            return False, "computed_peak_mismatch"

        computed_root = bag_mmr_peaks(peaks)
        expected_root = hex_to_bytes(expected_root_hex, expected_len=32)
        if computed_root != expected_root:
            return (
                False,
                f"mmr_root_mismatch:expected={bytes_to_hex(expected_root)},"
                f"got={bytes_to_hex(computed_root)}",
            )
        return True, "ok"
    except (KeyError, ValueError, TypeError) as exc:
        return False, f"invalid_mmr_proof:{exc}"


def verify_anchored_receipt_bundle(bundle: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Verifica recibo individual + prova de inclusão AKG-MMR-v2 contra `onchain_root`."""
    assert_tcb_isolated(allow_receipt_kernel=False)
    errors: list[str] = []
    bundle_ok, bundle_reason = validate_evidence_not_observational_telemetry(bundle)
    if not bundle_ok:
        errors.append(bundle_reason)
    if "receipt" not in bundle or not isinstance(bundle["receipt"], Mapping):
        errors.append("missing_receipt")
    else:
        ok_receipt, msg_receipt = verify_action_gate_receipt(bundle["receipt"])
        if not ok_receipt:
            errors.append(msg_receipt)

    if "mmr_proof" not in bundle or not isinstance(bundle["mmr_proof"], Mapping):
        errors.append("missing_mmr_proof")
    elif "onchain_root" not in bundle:
        errors.append("missing_onchain_root")
    else:
        proof = bundle["mmr_proof"]
        onchain_root = str(bundle["onchain_root"])
        try:
            if hex_to_bytes(onchain_root, expected_len=32) == ZERO_BYTES32:
                errors.append("invalid_mmr_proof:zero_onchain_root")
        except ValueError as exc:
            errors.append(f"invalid_mmr_proof:{exc}")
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
# WormGraphReceiptAnchor MMR (Keccak-256) para Stage 1
# ---------------------------------------------------------------------------


def compute_wormgraph_mmr_root(receipt_hashes: Sequence[bytes | str]) -> bytes:
    """Recomputa a raiz MMR Keccak-256 determinística de `WormGraphReceiptAnchor`."""
    peaks: dict[int, bytes] = {}
    max_height = 0
    for leaf_index, receipt in enumerate(receipt_hashes):
        node = hex_to_bytes(receipt, expected_len=32)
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
    return root if root else ZERO_BYTES32


def verify_wormgraph_receipt_chain(
    receipts: Sequence[WormGraphReceiptAnchoredEvent],
) -> tuple[bool, list[str]]:
    """Valida sequência monotônica, encadeamento `parentHash` e raiz `mmrRoot` Stage 1."""
    errors: list[str] = []
    if not receipts:
        return False, ["nenhum recibo ReceiptAnchored encontrado"]

    leaves: list[bytes] = []
    expected_parent = ZERO_BYTES32
    for idx, receipt in enumerate(receipts):
        expected_seq = idx + 1
        if receipt.sequence != expected_seq:
            errors.append(
                f"sequência inválida na posição {idx}: esperado {expected_seq}, "
                f"obtido {receipt.sequence}"
            )
        if receipt.parent_hash != expected_parent:
            errors.append(
                f"parentHash inválido na sequência {receipt.sequence}: "
                f"esperado {bytes_to_hex(expected_parent)}, "
                f"obtido {bytes_to_hex(receipt.parent_hash)}"
            )
        leaves.append(receipt.receipt_hash)
        expected_mmr = compute_wormgraph_mmr_root(leaves)
        if receipt.mmr_root != expected_mmr:
            errors.append(
                f"mmrRoot inválido na sequência {receipt.sequence}: "
                f"esperado {bytes_to_hex(expected_mmr)}, "
                f"obtido {bytes_to_hex(receipt.mmr_root)}"
            )
        expected_parent = receipt.receipt_hash

    return len(errors) == 0, errors
