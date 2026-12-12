from dataclasses import FrozenInstanceError, replace
import warnings

import pytest

from arkhe_attestation import (
    Attestation,
    GateDecision,
    SignedAttestation,
    evaluate,
    evaluate_signed,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)


def _base_attestation(**overrides) -> Attestation:
    base_fields = {
        "name": "test",
        "item_count": 1,
        "falsifier_count": 1,
        "status": "verified",
        "artifact_hash": "123",
        "tree_commit": "abc",
        "counterexamples_executed": 10,
        "counterexamples_survived": 0,
        "counterexamples_equivalent": 0,
        "record_hash": None,
    }
    base_fields.update(overrides)
    return Attestation(**base_fields)


def _signed_envelope(algorithm: str = "ed25519", **overrides):
    att = _base_attestation(**overrides)
    if algorithm == "mldsa65":
        pk, sk = generate_mldsa65_keypair()
        env = SignedAttestation.sign_mldsa65(att, sk, pk)
    else:
        pk, sk = generate_ed25519_keypair()
        env = SignedAttestation.sign_ed25519(att, sk, pk)
    return env, pk


def _envelope_with_invalid_att(att: Attestation) -> tuple[SignedAttestation, bytes]:
    pk, _ = generate_ed25519_keypair()
    env = SignedAttestation(
        attestation=att,
        digest_blake3="0" * 64,
        signature_algorithm="ed25519",
        signer_public_key=pk,
        signature=b"\x00" * 64,
    )
    return env, pk


def test_evaluate_signed_success_ed25519_and_mldsa65():
    ed_env, ed_pk = _signed_envelope("ed25519")
    assert evaluate_signed(ed_env, trusted_keys=[ed_pk]) == GateDecision(
        allowed=True, reason="ok"
    )
    assert evaluate(ed_env, trusted_keys=[ed_pk]) == GateDecision(
        allowed=True, reason="ok"
    )

    pq_env, pq_pk = _signed_envelope("mldsa65")
    assert evaluate_signed(pq_env, trusted_keys=[pq_pk]) == GateDecision(
        allowed=True, reason="ok"
    )
    assert evaluate(pq_env, trusted_keys=[pq_pk]) == GateDecision(
        allowed=True, reason="ok"
    )


def test_evaluate_signed_accepts_matching_blake3_record_hash():
    base = _base_attestation()
    att = replace(base, record_hash=base.compute_digest())
    pk, sk = generate_ed25519_keypair()
    env = SignedAttestation.sign_ed25519(att, sk, pk)
    assert evaluate_signed(env, trusted_keys=[pk]) == GateDecision(
        allowed=True, reason="ok"
    )


def test_evaluate_rejects_unsigned_attestation_even_with_valid_legacy_sha256():
    base = _base_attestation()
    with pytest.warns(DeprecationWarning):
        legacy_hash = base.compute_record_hash()
    att = replace(base, record_hash=legacy_hash)

    dec = evaluate(att)
    assert dec.allowed is False
    assert "assinatura criptográfica obrigatória" in dec.reason


def test_evaluate_signed_envelope_without_trusted_keys_fails_closed():
    env, _ = _signed_envelope("ed25519")
    dec = evaluate(env)
    assert dec.allowed is False
    assert "trusted_keys" in dec.reason

    dec_empty = evaluate_signed(env, trusted_keys=[])
    assert dec_empty.allowed is False
    assert "trusted_keys" in dec_empty.reason


def test_attestation_signed_envelope_and_decision_are_frozen():
    env, pk = _signed_envelope("ed25519")
    dec = evaluate_signed(env, trusted_keys=[pk])
    with pytest.raises(FrozenInstanceError):
        env.attestation.status = "falsified"
    with pytest.raises(FrozenInstanceError):
        env.digest_blake3 = "0" * 64
    with pytest.raises(FrozenInstanceError):
        dec.allowed = False


def test_signed_attestation_canonical_cbor_roundtrip():
    env, pk = _signed_envelope("mldsa65")
    cbor = env.to_canonical_cbor()
    decoded = SignedAttestation.from_canonical_cbor(cbor)
    assert decoded == env
    assert evaluate_signed(decoded, trusted_keys=[pk]) == GateDecision(
        allowed=True, reason="ok"
    )

    with pytest.raises(ValueError):
        SignedAttestation.from_canonical_cbor(b"\xff\xfe\xfd")


def test_evaluate_signed_rejects_zero_items():
    env, pk = _signed_envelope(item_count=0, falsifier_count=0)
    dec = evaluate_signed(env, trusted_keys=[pk])
    assert dec.allowed is False
    assert "item_count" in dec.reason


@pytest.mark.parametrize(
    "field_name",
    [
        "item_count",
        "falsifier_count",
        "counterexamples_executed",
        "counterexamples_survived",
        "counterexamples_equivalent",
    ],
)
def test_evaluate_signed_rejects_negative_counts(field_name):
    att = _base_attestation(**{field_name: -1})
    env, pk = _envelope_with_invalid_att(att)
    dec = evaluate_signed(env, trusted_keys=[pk])
    assert dec.allowed is False
    assert field_name in dec.reason


@pytest.mark.parametrize(
    "field_name,value",
    [
        ("item_count", True),
        ("falsifier_count", True),
        ("counterexamples_executed", True),
        ("counterexamples_survived", False),
        ("counterexamples_equivalent", False),
    ],
)
def test_evaluate_signed_rejects_boolean_counts(field_name, value):
    att = _base_attestation(**{field_name: value})
    env, pk = _envelope_with_invalid_att(att)
    dec = evaluate_signed(env, trusted_keys=[pk])
    assert dec.allowed is False
    assert field_name in dec.reason


def test_evaluate_signed_rejects_unexecuted_counterexamples():
    env, pk = _signed_envelope(counterexamples_executed=0)
    dec = evaluate_signed(env, trusted_keys=[pk])
    assert dec.allowed is False
    assert "contraexemplo" in dec.reason


def test_evaluate_signed_rejects_survived_exceeding_executed():
    env, pk = _signed_envelope(
        counterexamples_executed=2,
        counterexamples_survived=3,
        counterexamples_equivalent=3,
    )
    dec = evaluate_signed(env, trusted_keys=[pk])
    assert dec.allowed is False
    assert "survived" in dec.reason


@pytest.mark.parametrize("field_name", ["name", "artifact_hash", "tree_commit"])
def test_evaluate_signed_rejects_whitespace_strings(field_name):
    env, pk = _signed_envelope(**{field_name: "   \t\n  "})
    dec = evaluate_signed(env, trusted_keys=[pk])
    assert dec.allowed is False


def test_evaluate_signed_rejects_legacy_sha256_or_divergent_record_hash():
    base = _base_attestation()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        legacy_sha256 = base.compute_record_hash()

    att_with_legacy = replace(base, record_hash=legacy_sha256)
    pk, sk = generate_ed25519_keypair()
    env_legacy = SignedAttestation.sign_ed25519(att_with_legacy, sk, pk)
    dec = evaluate_signed(env_legacy, trusted_keys=[pk])
    assert dec.allowed is False
    assert "record_hash" in dec.reason

    att_with_wrong = replace(base, record_hash="0" * 64)
    env_wrong = SignedAttestation.sign_ed25519(att_with_wrong, sk, pk)
    dec2 = evaluate_signed(env_wrong, trusted_keys=[pk])
    assert dec2.allowed is False
    assert "record_hash" in dec2.reason

    att_with_blank = replace(base, record_hash="   ")
    env_blank = SignedAttestation.sign_ed25519(att_with_blank, sk, pk)
    dec3 = evaluate_signed(env_blank, trusted_keys=[pk])
    assert dec3.allowed is False
    assert "record_hash" in dec3.reason


def test_evaluate_signed_rejects_forgery_and_untrusted_key():
    env, pk = _signed_envelope("mldsa65")
    other_pk, _ = generate_mldsa65_keypair()

    # Untrusted key rejected
    dec_untrusted = evaluate_signed(env, trusted_keys=[other_pk])
    assert dec_untrusted.allowed is False

    # Tampered payload rejected (digest mismatch)
    tampered_att = replace(
        env.attestation,
        counterexamples_executed=env.attestation.counterexamples_executed + 1,
    )
    dec_payload = evaluate_signed(
        replace(env, attestation=tampered_att), trusted_keys=[pk]
    )
    assert dec_payload.allowed is False
    assert "digest_blake3" in dec_payload.reason

    # Tampered digest_blake3 rejected
    dec_digest = evaluate_signed(
        replace(env, digest_blake3="f" * 64), trusted_keys=[pk]
    )
    assert dec_digest.allowed is False
    assert "digest_blake3" in dec_digest.reason

    # Tampered signature rejected
    bad_sig = bytes([env.signature[0] ^ 0xFF]) + env.signature[1:]
    dec_sig = evaluate_signed(replace(env, signature=bad_sig), trusted_keys=[pk])
    assert dec_sig.allowed is False
    assert "assinatura" in dec_sig.reason
