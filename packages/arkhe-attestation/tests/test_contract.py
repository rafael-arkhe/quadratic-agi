from dataclasses import FrozenInstanceError, replace
import hashlib
import json

import pytest

from arkhe_attestation import (
    Attestation,
    GateDecision,
    evaluate,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)


_ED25519_PK, _ED25519_SK = generate_ed25519_keypair()


def _valid_attestation(sign: bool = True, **overrides) -> Attestation:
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
    if sign and all(
        isinstance(getattr(att, f), int) and not isinstance(getattr(att, f), bool) and getattr(att, f) >= 0
        for f in (
            "item_count",
            "falsifier_count",
            "counterexamples_executed",
            "counterexamples_survived",
            "counterexamples_equivalent",
        )
    ):
        att = att.with_ed25519_signature(_ED25519_SK, public_key=_ED25519_PK)
    if record_hash_override != "__AUTO__":
        att = replace(att, record_hash=record_hash_override)
    return att


def test_evaluate_success_ed25519():
    att = _valid_attestation()
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
    assert dec == GateDecision(allowed=True, reason="ok")


def test_evaluate_success_mldsa65():
    pk, sk = generate_mldsa65_keypair()
    base = _valid_attestation(sign=False)
    att = base.with_mldsa65_signature(pk, sk)
    dec = evaluate(att, trusted_keys=[pk])
    assert dec == GateDecision(allowed=True, reason="ok")


def test_attestation_and_decision_are_frozen():
    att = _valid_attestation()
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
    with pytest.raises(FrozenInstanceError):
        att.status = "falsified"
    with pytest.raises(FrozenInstanceError):
        dec.allowed = False


def test_evaluate_rejects_zero_items():
    att = _valid_attestation(item_count=0, falsifier_count=0)
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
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
    att = _valid_attestation(sign=False, **{field_name: -1})
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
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
    att = _valid_attestation(sign=False, **{field_name: value})
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
    assert dec.allowed is False
    assert field_name in dec.reason


def test_evaluate_rejects_unexecuted_counterexamples():
    att = _valid_attestation(counterexamples_executed=0)
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
    assert dec.allowed is False
    assert "contraexemplo" in dec.reason


def test_evaluate_rejects_survived_exceeding_executed():
    att = _valid_attestation(
        counterexamples_executed=2,
        counterexamples_survived=3,
        counterexamples_equivalent=3,
    )
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
    assert dec.allowed is False
    assert "survived" in dec.reason


@pytest.mark.parametrize("field_name", ["name", "artifact_hash", "tree_commit"])
def test_evaluate_rejects_whitespace_strings(field_name):
    att = _valid_attestation(**{field_name: "   \t\n  "})
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
    assert dec.allowed is False


@pytest.mark.parametrize("record_hash", [None, "", "   "])
def test_evaluate_rejects_missing_record_hash(record_hash):
    att = _valid_attestation(record_hash=record_hash)
    dec = evaluate(att, trusted_keys=[_ED25519_PK])
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_evaluate_rejects_tampered_record_hash():
    att = _valid_attestation()
    tampered_hash = replace(att, record_hash="0" * 64)
    dec = evaluate(tampered_hash, trusted_keys=[_ED25519_PK])
    assert dec.allowed is False
    assert "record_hash" in dec.reason

    tampered_field = replace(att, counterexamples_executed=att.counterexamples_executed + 1)
    dec2 = evaluate(tampered_field, trusted_keys=[_ED25519_PK])
    assert dec2.allowed is False
    assert "record_hash" in dec2.reason


def test_evaluate_rejects_forged_sha256_hash():
    base = _valid_attestation(sign=False)
    forged_payload = {
        "name": base.name,
        "item_count": base.item_count,
        "falsifier_count": base.falsifier_count,
        "status": base.status,
        "artifact_hash": base.artifact_hash,
        "tree_commit": base.tree_commit,
        "counterexamples_executed": base.counterexamples_executed,
        "counterexamples_survived": base.counterexamples_survived,
        "counterexamples_equivalent": base.counterexamples_equivalent,
    }
    sha256_hash = hashlib.sha256(
        json.dumps(forged_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    forged = replace(base, record_hash=sha256_hash)
    dec = evaluate(forged, trusted_keys=[_ED25519_PK])
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_evaluate_rejects_unsigned_empty_trusted_keys_and_untrusted_key():
    unsigned = replace(_valid_attestation(sign=False), record_hash=_valid_attestation(sign=False).compute_digest())
    assert evaluate(unsigned, trusted_keys=[_ED25519_PK]).allowed is False

    signed = _valid_attestation()
    assert evaluate(signed).allowed is False
    assert evaluate(signed, trusted_keys=[]).allowed is False

    other_pk, _ = generate_ed25519_keypair()
    assert evaluate(signed, trusted_keys=[other_pk]).allowed is False

    tampered_sig = replace(
        signed,
        signature=bytes([signed.signature[0] ^ 0xFF]) + signed.signature[1:],
    )
    assert evaluate(tampered_sig, trusted_keys=[_ED25519_PK]).allowed is False
