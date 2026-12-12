from dataclasses import replace

import pytest

from arkhe_attestation import (
    Attestation,
    evaluate,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)


def _sample_attestation() -> Attestation:
    base = Attestation(
        name="governance-verifier",
        item_count=4,
        falsifier_count=4,
        status="verified",
        artifact_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=10,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    return replace(base, record_hash=base.compute_digest())


def test_attestation_canonical_cbor_roundtrip_and_digest():
    att = _sample_attestation()
    cbor = att.to_canonical_cbor()
    decoded = Attestation.from_canonical_cbor(cbor)
    assert decoded == att
    assert len(att.compute_digest()) == 64
    assert att.compute_digest() == decoded.compute_digest()


def test_attestation_rejects_malformed_cbor():
    with pytest.raises(ValueError):
        Attestation.from_canonical_cbor(b"\xff\xfe\xfd")


def test_attestation_ed25519_sign_verify_and_trust_root():
    att = _sample_attestation()
    pk, sk = generate_ed25519_keypair()
    other_pk, _ = generate_ed25519_keypair()

    sig = att.sign_ed25519(sk)
    assert len(pk) == 32
    assert len(sig) == 64
    assert att.verify_ed25519(pk, sig, trusted_keys=[pk]) is True

    # Untrusted key rejected (fail-closed)
    assert att.verify_ed25519(pk, sig, trusted_keys=[]) is False
    assert att.verify_ed25519(pk, sig, trusted_keys=[other_pk]) is False

    # Tampered signature rejected
    bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    assert att.verify_ed25519(pk, bad_sig, trusted_keys=[pk]) is False


def test_attestation_mldsa65_sign_verify_and_forgery_rejection():
    att = _sample_attestation()
    pk, sk = generate_mldsa65_keypair()
    other_pk, _ = generate_mldsa65_keypair()

    assert len(pk) == 1952
    sig = att.sign_mldsa65(sk)
    assert len(sig) == 3309

    assert att.verify_mldsa65(pk, sig, trusted_keys=[pk]) is True
    ed_pk, ed_sk = generate_ed25519_keypair()
    hybrid_att = att.sign_hybrid(ed_sk, ed_pk, sk, pk)
    assert evaluate(
        hybrid_att,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=[pk],
    ).allowed is True
    assert evaluate(att).allowed is False

    # Untrusted key rejected
    assert att.verify_mldsa65(pk, sig, trusted_keys=[]) is False
    assert att.verify_mldsa65(pk, sig, trusted_keys=[other_pk]) is False

    # Forged signature constructed from public key + digest rejected
    digest_bytes = bytes.fromhex(att.compute_digest())
    forged_sig = digest_bytes + pk + bytes(3309 - len(digest_bytes) - len(pk))
    assert len(forged_sig) == 3309
    assert att.verify_mldsa65(pk, forged_sig, trusted_keys=[pk]) is False

    # Wrong signature length rejected
    assert att.verify_mldsa65(pk, sig[:-1], trusted_keys=[pk]) is False
