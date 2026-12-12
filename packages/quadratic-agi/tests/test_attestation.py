from arkhe_attestation import (
    GateDecision,
    SignedAttestation,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
from quadratic_agi.train.attestation import (
    VerifierAttestation,
    evaluate_verifier,
    sign_verifier_attestation,
)


def _sample_verifier_attestation() -> VerifierAttestation:
    return VerifierAttestation.from_domain(
        name="quadratic-verifier",
        invariant_count=3,
        falsifier_count=3,
        status="verified",
        verifier_hash="a" * 64,
        tree_commit="b" * 40,
        mutants_executed=12,
        mutants_survived=0,
        mutants_equivalent=0,
    )


def test_verifier_attestation_signed_mldsa65_and_ed25519():
    att = _sample_verifier_attestation()

    pq_pk, pq_sk = generate_mldsa65_keypair()
    pq_env = att.to_signed_mldsa65(pq_sk, pq_pk)
    assert isinstance(pq_env, SignedAttestation)
    assert evaluate_verifier(pq_env, trusted_keys=[pq_pk]) == GateDecision(True, "ok")

    ed_pk, ed_sk = generate_ed25519_keypair()
    ed_env = sign_verifier_attestation(att, ed_sk, ed_pk, algorithm="ed25519")
    assert evaluate_verifier(ed_env, trusted_keys=[ed_pk]) == GateDecision(True, "ok")


def test_verifier_attestation_fail_closed_unsigned_and_untrusted():
    att = _sample_verifier_attestation()
    assert evaluate_verifier(att).allowed is False

    pk, sk = generate_ed25519_keypair()
    other_pk, _ = generate_ed25519_keypair()
    env = att.to_signed_ed25519(sk, pk)

    assert evaluate_verifier(env).allowed is False
    assert evaluate_verifier(env, trusted_keys=[]).allowed is False
    assert evaluate_verifier(env, trusted_keys=[other_pk]).allowed is False
