"""Testes de Keccak-256, topic0, MMR e validação/normalização secp256k1 low-`s`."""

from __future__ import annotations

import pytest
from arkhe_juno_relayer import (
    RECEIPT_ANCHORED_SIGNATURE,
    RECEIPT_ANCHORED_TOPIC0,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    SECP256K1_HALF_N,
    SECP256K1_N,
    ZERO_BYTES32_HEX,
    RelayerRejectionError,
    canonical_receipt_digest,
    compute_mmr_root,
    is_low_s,
    keccak256_hex,
    normalize_low_s,
    sign_receipt_low_s,
    to_high_s,
    verify_secp256k1_low_s,
)


def _sig(r: int, s: int) -> bytes:
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def test_receipt_anchored_topic0_is_derived_from_wormgraph_event_signature() -> None:
    expected = keccak256_hex(b"ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)")
    assert (
        RECEIPT_ANCHORED_SIGNATURE
        == "ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint64,bytes32)"
    )
    assert RECEIPT_ANCHORED_TOPIC0 == expected
    # Garante regressão contra o topic0 hardcoded incorreto do antigo `scripts/anchor_relayer.py`.
    assert (
        RECEIPT_ANCHORED_TOPIC0
        != "0x36c77df4e43c92df6be409f9fb651e8d6155fd3db0b3632e10e305b6d835d24c"
    )


def test_keccak256_and_mmr_root_match_solidity_vectors() -> None:
    assert (
        keccak256_hex(b"") == "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert compute_mmr_root([]) == ZERO_BYTES32_HEX

    h1 = "0x" + ("11" * 32)
    h2 = "0x" + ("22" * 32)
    h3 = "0x" + ("33" * 32)
    assert compute_mmr_root([h1]) == h1
    p1 = keccak256_hex(bytes([0x11] * 32) + bytes([0x22] * 32))
    assert compute_mmr_root([h1, h2]) == p1
    expected_r3 = keccak256_hex(bytes.fromhex(p1[2:]) + bytes([0x33] * 32))
    assert compute_mmr_root([h1, h2, h3]) == expected_r3


def test_is_low_s_and_normalize_low_s_enforce_r_and_s_bounds() -> None:
    # Limites válidos de r e s.
    assert is_low_s(_sig(1, 1)) is True
    assert is_low_s(_sig(SECP256K1_N - 1, SECP256K1_HALF_N)) is True

    # r == 0 ou r >= N devem ser rejeitados tanto em is_low_s quanto em normalize_low_s.
    for bad_r_sig in (_sig(0, 1), _sig(SECP256K1_N, 1)):
        assert is_low_s(bad_r_sig) is False
        with pytest.raises(ValueError, match="Componente r"):
            normalize_low_s(bad_r_sig)

    # s == 0 ou s >= N devem ser rejeitados.
    for bad_s_sig in (_sig(1, 0), _sig(1, SECP256K1_N)):
        assert is_low_s(bad_s_sig) is False
        with pytest.raises(ValueError, match="Componente s"):
            normalize_low_s(bad_s_sig)

    # High-s: normalize=True normaliza; normalize=False falha fechado com REJECTED_HIGH_S_SIGNATURE.
    high_sig = _sig(42, SECP256K1_HALF_N + 1)
    assert is_low_s(high_sig) is False
    normalized, changed = normalize_low_s(high_sig, normalize=True)
    assert changed is True
    assert is_low_s(normalized) is True
    assert int.from_bytes(normalized[32:], "big") == SECP256K1_HALF_N

    with pytest.raises(ValueError, match=REJECTED_HIGH_S_SIGNATURE):
        normalize_low_s(high_sig, normalize=False)


def test_sign_and_verify_secp256k1_low_s_rejects_malleable_high_s() -> None:
    receipt_hash = "0x" + ("ab" * 32)
    pub_hex, low_sig = sign_receipt_low_s(7, "arbitrum", receipt_hash, 1_765_000_000)
    digest = canonical_receipt_digest("arbitrum", receipt_hash, 1_765_000_000)

    assert is_low_s(low_sig) is True
    assert verify_secp256k1_low_s(digest, low_sig, pub_hex) is True

    high_sig = to_high_s(low_sig)
    with pytest.raises(RelayerRejectionError) as exc_info:
        verify_secp256k1_low_s(digest, high_sig, pub_hex)
    assert exc_info.value.reason_code == REJECTED_HIGH_S_SIGNATURE

    wrong_digest = canonical_receipt_digest("arbitrum", receipt_hash, 1_765_000_001)
    with pytest.raises(RelayerRejectionError) as exc_info2:
        verify_secp256k1_low_s(wrong_digest, low_sig, pub_hex)
    assert exc_info2.value.reason_code == REJECTED_INVALID_SIGNATURE
