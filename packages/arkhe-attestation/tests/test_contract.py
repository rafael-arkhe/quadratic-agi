from dataclasses import FrozenInstanceError, replace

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


def _valid_attestation(**overrides) -> Attestation:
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
    }
    record_hash_override = overrides.pop("record_hash", "__AUTO__")
    base_fields.update(overrides)
    att = Attestation(**base_fields)
    if record_hash_override == "__AUTO__":
        return replace(att, record_hash=att.compute_record_hash())
    return replace(att, record_hash=record_hash_override)


def test_evaluate_success():
    att = _valid_attestation()
    with pytest.warns(DeprecationWarning, match="evaluate_signed"):
        dec = evaluate(att)
    assert dec == GateDecision(allowed=True, reason="ok")


def test_attestation_and_decision_are_frozen():
    att = _valid_attestation()
    dec = evaluate(att)
    with pytest.raises(FrozenInstanceError):
        att.status = "falsified"
    with pytest.raises(FrozenInstanceError):
        dec.allowed = False


def test_evaluate_rejects_zero_items():
    att = _valid_attestation(item_count=0, falsifier_count=0)
    dec = evaluate(att)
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
def test_evaluate_rejects_negative_counts(field_name):
    att = _valid_attestation(**{field_name: -1})
    dec = evaluate(att)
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
def test_evaluate_rejects_boolean_counts(field_name, value):
    att = _valid_attestation(**{field_name: value})
    dec = evaluate(att)
    assert dec.allowed is False
    assert field_name in dec.reason


def test_evaluate_rejects_unexecuted_counterexamples():
    att = _valid_attestation(counterexamples_executed=0)
    dec = evaluate(att)
    assert dec.allowed is False
    assert "contraexemplo" in dec.reason


def test_evaluate_rejects_survived_exceeding_executed():
    att = _valid_attestation(
        counterexamples_executed=2,
        counterexamples_survived=3,
        counterexamples_equivalent=3,
    )
    dec = evaluate(att)
    assert dec.allowed is False
    assert "survived" in dec.reason


@pytest.mark.parametrize("field_name", ["name", "artifact_hash", "tree_commit"])
def test_evaluate_rejects_whitespace_strings(field_name):
    att = _valid_attestation(**{field_name: "   \t\n  "})
    dec = evaluate(att)
    assert dec.allowed is False


@pytest.mark.parametrize("record_hash", [None, "", "   "])
def test_evaluate_rejects_missing_record_hash(record_hash):
    att = _valid_attestation(record_hash=record_hash)
    dec = evaluate(att)
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_evaluate_rejects_tampered_record_hash():
    att = _valid_attestation()
    tampered_hash = replace(att, record_hash="0" * 64)
    dec = evaluate(tampered_hash)
    assert dec.allowed is False
    assert "record_hash" in dec.reason

    tampered_field = replace(att, counterexamples_executed=att.counterexamples_executed + 1)
    dec2 = evaluate(tampered_field)
    assert dec2.allowed is False
    assert "record_hash" in dec2.reason


@pytest.mark.parametrize(
    "algorithm,keygen",
    [
        ("ed25519", generate_ed25519_keypair),
        ("mldsa65", generate_mldsa65_keypair),
    ],
)
def test_evaluate_signed_allows_valid_envelope_and_roundtrips(algorithm, keygen):
    att = _valid_attestation()
    pk, sk = keygen()
    envelope = SignedAttestation.sign(att, algorithm=algorithm, public_key=pk, secret_key=sk)

    with pytest.raises(FrozenInstanceError):
        envelope.algorithm = "other"  # type: ignore[misc]

    dec = evaluate_signed(envelope, trusted_keys=[pk])
    assert dec == GateDecision(allowed=True, reason="ok")

    restored = SignedAttestation.from_dict(envelope.to_dict())
    assert restored == envelope
    assert evaluate_signed(restored, trusted_keys=[pk]) == GateDecision(allowed=True, reason="ok")


@pytest.mark.parametrize(
    "algorithm,keygen",
    [
        ("ed25519", generate_ed25519_keypair),
        ("mldsa65", generate_mldsa65_keypair),
    ],
)
def test_evaluate_signed_rejects_forged_sha256_and_tampered_payload(algorithm, keygen):
    att = _valid_attestation()
    pk, sk = keygen()
    envelope = SignedAttestation.sign(att, algorithm=algorithm, public_key=pk, secret_key=sk)

    # Atacante altera o payload e recalcula SHA-256 record_hash e digest BLAKE3 sem a chave privada
    forged_base = replace(att, counterexamples_executed=att.counterexamples_executed + 5)
    forged_att = replace(forged_base, record_hash=forged_base.compute_record_hash())
    forged_envelope = replace(
        envelope,
        attestation=forged_att,
        digest=forged_att.compute_digest(),
    )
    dec = evaluate_signed(forged_envelope, trusted_keys=[pk])
    assert dec.allowed is False
    assert "assinatura" in dec.reason


def test_evaluate_signed_rejects_tampered_digest():
    att = _valid_attestation()
    pk, sk = generate_ed25519_keypair()
    envelope = SignedAttestation.sign(att, algorithm="ed25519", public_key=pk, secret_key=sk)

    bad_digest = replace(envelope, digest="0" * 64)
    dec = evaluate_signed(bad_digest, trusted_keys=[pk])
    assert dec.allowed is False
    assert "digest" in dec.reason


def test_evaluate_signed_fails_closed_on_empty_trusted_keys_and_untrusted_signer():
    att = _valid_attestation()
    pk, sk = generate_ed25519_keypair()
    other_pk, _ = generate_ed25519_keypair()
    envelope = SignedAttestation.sign(att, algorithm="ed25519", public_key=pk, secret_key=sk)

    dec_empty = evaluate_signed(envelope, trusted_keys=[])
    assert dec_empty.allowed is False
    assert "trusted_keys" in dec_empty.reason

    dec_untrusted = evaluate_signed(envelope, trusted_keys=[other_pk])
    assert dec_untrusted.allowed is False
    assert "não confiável" in dec_untrusted.reason


def test_evaluate_signed_fails_closed_on_unsupported_algorithm_and_unsigned():
    att = _valid_attestation()
    pk, sk = generate_ed25519_keypair()
    envelope = SignedAttestation.sign(att, algorithm="ed25519", public_key=pk, secret_key=sk)

    bad_algo = replace(envelope, algorithm="rsa-pss")
    dec_algo = evaluate_signed(bad_algo, trusted_keys=[pk])
    assert dec_algo.allowed is False
    assert "algoritmo" in dec_algo.reason

    dec_unsigned = evaluate_signed(att, trusted_keys=[pk])  # type: ignore[arg-type]
    assert dec_unsigned.allowed is False
    assert "SignedAttestation" in dec_unsigned.reason
