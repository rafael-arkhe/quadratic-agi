from dataclasses import replace

from arkhe_attestation import (
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
from quadratic_agi.train.attestation import (
    VerifierAttestation,
    evaluate_verifier,
)


def test_verifier_attestation_hybrid_signed_allowed():
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    base = VerifierAttestation.from_domain(
        name="quadratic_audit_v7",
        invariant_count=3,
        falsifier_count=3,
        status="verified",
        verifier_hash="a" * 64,
        tree_commit="b" * 40,
        mutants_executed=12,
        mutants_survived=0,
        mutants_equivalent=0,
    )
    signed = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    dec = evaluate_verifier(
        signed,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=[pq_pk],
    )
    assert dec.allowed is True
    assert dec.reason == "ok"


def test_verifier_attestation_rejects_missing_or_forged_signatures():
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    base = VerifierAttestation.from_domain(
        name="quadratic_audit_v7",
        invariant_count=3,
        falsifier_count=3,
        status="verified",
        verifier_hash="a" * 64,
        tree_commit="b" * 40,
        mutants_executed=12,
    )
    signed = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)

    # Without trusted keys -> rejected
    assert evaluate_verifier(signed).allowed is False

    # Missing ML-DSA-65 signature -> rejected
    no_pq = replace(signed, mldsa65_signature=None)
    assert (
        evaluate_verifier(
            no_pq,
            trusted_ed25519_keys=[ed_pk],
            trusted_mldsa65_keys=[pq_pk],
        ).allowed
        is False
    )

    # Tampered Ed25519 signature -> rejected
    bad_ed = bytes([signed.ed25519_signature[0] ^ 0xFF]) + signed.ed25519_signature[1:]
    assert (
        evaluate_verifier(
            replace(signed, ed25519_signature=bad_ed),
            trusted_ed25519_keys=[ed_pk],
            trusted_mldsa65_keys=[pq_pk],
        ).allowed
        is False
    )
