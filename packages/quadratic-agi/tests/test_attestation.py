from dataclasses import replace

import pytest

from arkhe_attestation import (
    GateDecision,
    SIG_ALG_MLDSA65,
    generate_mldsa65_keypair,
)
from quadratic_agi.train.attestation import VerifierAttestation, evaluate_verifier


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

    assert evaluate_verifier(signed, trusted_keys=[]).allowed is False
    assert evaluate_verifier(signed, trusted_keys=[other_pk]).allowed is False

    with pytest.raises(TypeError):
        evaluate_verifier(signed)  # type: ignore[call-arg]
