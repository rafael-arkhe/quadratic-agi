"""Testes dos bindings PyO3 de BLAKE3 e MMR (`AKG-MMR-v2` e `arkhe-mmr@1`)."""

from __future__ import annotations

import pytest
from arkhe_attestation import mmr


def test_blake3_known_vectors() -> None:
    assert (
        mmr.blake3_hex(b"") == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    )
    assert (
        mmr.blake3_hex(b"abc") == "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    )


def test_mmr_v2_root_inclusion_and_consistency() -> None:
    leaves = [f"{i + 1:064x}" for i in range(11)]
    root = mmr.mmr_v2_root(leaves)
    peaks = mmr.mmr_v2_peaks(leaves)
    assert len(peaks) == 3  # 11 = 8 + 2 + 1
    assert mmr.mmr_v2_bag_peaks(len(leaves), peaks) == root

    for idx in (0, 5, 10):
        proof = mmr.mmr_v2_inclusion_proof(leaves, idx)
        assert proof["profile"] == mmr.AKG_MMR_V2_PROFILE
        assert mmr.mmr_v2_verify_inclusion_proof(leaves[idx], proof, root)
        assert not mmr.mmr_v2_verify_inclusion_proof("ff" * 32, proof, root)
        assert not mmr.mmr_v2_verify_inclusion_proof(leaves[idx], proof, b"\x00" * 32)

    old_root = mmr.mmr_v2_root(leaves[:5])
    cproof = mmr.mmr_v2_consistency_proof(leaves, 5)
    assert cproof["profile"] == mmr.AKG_MMR_V2_PROFILE
    assert mmr.mmr_v2_verify_consistency_proof(old_root, root, cproof)
    assert not mmr.mmr_v2_verify_consistency_proof(b"\x00" * 32, root, cproof)


def test_mmr_v1_root_and_proof() -> None:
    leaves = [i.to_bytes(32, "big") for i in range(1, 8)]
    assert mmr.mmr_v1_size(7) == 11
    root, proof = mmr.mmr_v1_build_root_and_proof(leaves, 3)
    assert mmr.mmr_v1_verify_proof(leaves[3], len(leaves), proof, root)
    assert mmr.mmr_v1_verify_proof_at(leaves[3], len(leaves), 3, proof, root)
    assert not mmr.mmr_v1_verify_proof(b"tampered", len(leaves), proof, root)
    with pytest.raises(ValueError):
        mmr.mmr_v1_verify_proof_at(leaves[3], len(leaves), 2, proof, root)
