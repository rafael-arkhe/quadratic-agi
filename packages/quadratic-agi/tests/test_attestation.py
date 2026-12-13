from dataclasses import replace

from arkhe_attestation import (
    GateDecision,
    SIG_ALG_MLDSA65,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
from quadratic_agi.train.attestation import (
    VerifierAttestation,
    attest_evaluation_summary,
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


def test_evaluate_verifier_accepts_valid_mldsa65_attestation():
    pk, sk = generate_mldsa65_keypair()
    base = VerifierAttestation.from_domain(
        name="quadratic-verifier",
        invariant_count=4,
        falsifier_count=4,
        status="verified",
        verifier_hash="a" * 64,
        tree_commit="b" * 40,
        mutants_executed=8,
        mutants_survived=0,
        mutants_equivalent=0,
    )
    signed = replace(
        base,
        record_hash=base.compute_record_hash(),
        signature_algorithm=SIG_ALG_MLDSA65,
        signer_public_key=pk,
        signature=base.sign_mldsa65(sk),
    )

    assert evaluate_verifier(signed, trusted_keys=[pk]) == GateDecision(True, "ok")


def test_evaluate_verifier_rejects_empty_or_untrusted_keys():
    pk, sk = generate_mldsa65_keypair()
    other_pk, _ = generate_mldsa65_keypair()
    base = VerifierAttestation.from_domain(
        name="quadratic-verifier",
        invariant_count=4,
        falsifier_count=4,
        status="verified",
        verifier_hash="a" * 64,
        tree_commit="b" * 40,
        mutants_executed=8,
        mutants_survived=0,
        mutants_equivalent=0,
    )
    signed = replace(
        base,
        record_hash=base.compute_record_hash(),
        signature_algorithm=SIG_ALG_MLDSA65,
        signer_public_key=pk,
        signature=base.sign_mldsa65(sk),
    )

    assert evaluate_verifier(signed).allowed is False
    assert evaluate_verifier(signed, trusted_keys=[]).allowed is False
    assert evaluate_verifier(signed, trusted_keys=[other_pk]).allowed is False


def test_attest_evaluation_summary_strict_accepts_full_pass_with_key_provider():
    from quadratic_agi.policy import StaticKeyProvider, VerificationPolicy
    from quadratic_agi.train.attestation import attest_evaluation_summary

    pk, sk = generate_mldsa65_keypair()
    provider = StaticKeyProvider(trusted_mldsa65_keys=[pk])
    signed, decision = attest_evaluation_summary(
        {"episodes": 4, "solved_episodes": 4, "verified": True},
        secret_key=sk,
        public_key=pk,
        key_provider=provider,
        policy=VerificationPolicy.strict(),
    )

    assert signed.status == "verified"
    assert signed.counterexamples_executed == 4
    assert signed.counterexamples_survived == 0
    assert decision == GateDecision(True, "ok")


def test_attest_evaluation_summary_strict_rejects_partial_failures_and_records_survived():
    from quadratic_agi.policy import StaticKeyProvider, VerificationPolicy
    from quadratic_agi.train.attestation import attest_evaluation_summary

    pk, sk = generate_mldsa65_keypair()
    provider = StaticKeyProvider(trusted_mldsa65_keys=[pk])
    signed, decision = attest_evaluation_summary(
        {"episodes": 5, "solved_episodes": 3, "verified": True},
        secret_key=sk,
        public_key=pk,
        key_provider=provider,
        policy=VerificationPolicy.strict(),
    )

    assert signed.status == "failed"
    assert signed.counterexamples_executed == 5
    assert signed.counterexamples_survived == 2
    assert decision.allowed is False


def test_attest_evaluation_summary_strict_rejects_non_positive_episodes():
    from quadratic_agi.policy import StaticKeyProvider
    from quadratic_agi.train.attestation import attest_evaluation_summary

    pk, sk = generate_mldsa65_keypair()
    provider = StaticKeyProvider(trusted_mldsa65_keys=[pk])

    for bad_episodes in (0, -2):
        signed, decision = attest_evaluation_summary(
            {"episodes": bad_episodes, "solved_episodes": 0, "verified": True},
            secret_key=sk,
            public_key=pk,
            key_provider=provider,
        )
        assert signed.status == "failed"
        assert decision.allowed is False


def test_attest_evaluation_summary_eliminates_self_trust_without_trusted_keys():
    from quadratic_agi.train.attestation import attest_evaluation_summary

    pk, sk = generate_mldsa65_keypair()
    signed, decision = attest_evaluation_summary(
        {"episodes": 3, "solved_episodes": 3, "verified": True},
        secret_key=sk,
        public_key=pk,
    )

    assert signed.status == "verified"
    assert decision.allowed is False

