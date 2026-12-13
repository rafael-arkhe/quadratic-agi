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


def _generate_hybrid_keys():
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()
    return ed_pk, ed_sk, pq_pk, pq_sk


def _valid_attestation(**overrides):
    ed_pk, ed_sk, pq_pk, pq_sk = _generate_hybrid_keys()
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
    sign = overrides.pop("sign", True)
    base_fields.update(overrides)
    att = Attestation(**base_fields)
    if sign:
        try:
            att = att.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
        except (TypeError, ValueError, OverflowError):
            pass

    if record_hash_override != "__AUTO__":
        att = replace(att, record_hash=record_hash_override)

    return att, [ed_pk], [pq_pk]


def test_evaluate_success():
    att, trusted_ed, trusted_pq = _valid_attestation()
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec == GateDecision(allowed=True, reason="ok")


def test_evaluate_success_single_signatures():
    ed_pk, ed_sk = generate_ed25519_keypair()
    base, _, _ = _valid_attestation(sign=False)
    ed_att = base.with_ed25519_signature(ed_sk, public_key=ed_pk)
    assert evaluate(ed_att, trusted_keys=[ed_pk]) == GateDecision(
        allowed=True, reason="ok"
    )

    pq_pk, pq_sk = generate_mldsa65_keypair()
    pq_att = base.with_mldsa65_signature(pq_pk, pq_sk)
    dec = evaluate(pq_att, trusted_keys=[pq_pk])
    assert dec == GateDecision(allowed=True, reason="ok")


def test_attestation_and_decision_are_frozen():
    att, trusted_ed, trusted_pq = _valid_attestation()
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    with pytest.raises(FrozenInstanceError):
        att.status = "falsified"
    with pytest.raises(FrozenInstanceError):
        dec.allowed = False


def test_evaluate_rejects_zero_items():
    att, trusted_ed, trusted_pq = _valid_attestation(
        item_count=0, falsifier_count=0
    )
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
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
    att, trusted_ed, trusted_pq = _valid_attestation(
        sign=False, **{field_name: -1}
    )
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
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
    att, trusted_ed, trusted_pq = _valid_attestation(
        sign=False, **{field_name: value}
    )
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert field_name in dec.reason


def test_evaluate_rejects_unexecuted_counterexamples():
    att, trusted_ed, trusted_pq = _valid_attestation(
        counterexamples_executed=0
    )
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "contraexemplo" in dec.reason


def test_evaluate_rejects_survived_exceeding_executed():
    att, trusted_ed, trusted_pq = _valid_attestation(
        counterexamples_executed=2,
        counterexamples_survived=3,
        counterexamples_equivalent=3,
    )
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "survived" in dec.reason


@pytest.mark.parametrize("field_name", ["name", "artifact_hash", "tree_commit"])
def test_evaluate_rejects_whitespace_strings(field_name):
    att, trusted_ed, trusted_pq = _valid_attestation(**{field_name: "   \t\n  "})
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False


@pytest.mark.parametrize("record_hash", [None, "", "   "])
def test_evaluate_rejects_missing_record_hash(record_hash):
    att, trusted_ed, trusted_pq = _valid_attestation(record_hash=record_hash)
    dec = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_evaluate_rejects_tampered_record_hash_and_fields():
    att, trusted_ed, trusted_pq = _valid_attestation()
    tampered_hash = replace(att, record_hash="0" * 64)
    dec = evaluate(
        tampered_hash,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "record_hash" in dec.reason

    tampered_field = replace(
        att, counterexamples_executed=att.counterexamples_executed + 1
    )
    dec2 = evaluate(
        tampered_field,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec2.allowed is False
    assert "record_hash" in dec2.reason


def test_evaluate_rejects_missing_signatures_or_trusted_keys():
    att, trusted_ed, trusted_pq = _valid_attestation()

    # Empty trusted keys -> fail closed
    assert evaluate(att).allowed is False
    assert evaluate(att, trusted_ed25519_keys=trusted_ed).allowed is False
    assert evaluate(att, trusted_mldsa65_keys=trusted_pq).allowed is False

    # Missing Ed25519 signature
    no_ed = replace(att, ed25519_signature=None)
    dec_ed = evaluate(
        no_ed,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    # Missing ML-DSA-65 signature
    no_pq = replace(att, mldsa65_signature=None)
    dec_pq = evaluate(
        no_pq,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


def test_evaluate_rejects_forged_ed25519_or_mldsa65_signature():
    att, trusted_ed, trusted_pq = _valid_attestation()

    # Flip a byte in Ed25519 signature -> rejected even though ML-DSA-65 is valid
    bad_ed_sig = bytes([att.ed25519_signature[0] ^ 0xFF]) + att.ed25519_signature[1:]
    dec_ed = evaluate(
        replace(att, ed25519_signature=bad_ed_sig),
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    # Flip a byte in ML-DSA-65 signature -> rejected even though Ed25519 is valid
    bad_pq_sig = bytes([att.mldsa65_signature[0] ^ 0xFF]) + att.mldsa65_signature[1:]
    dec_pq = evaluate(
        replace(att, mldsa65_signature=bad_pq_sig),
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


def test_evaluate_rejects_untrusted_keys_and_swapped_key_lists():
    att, trusted_ed, trusted_pq = _valid_attestation()
    other_ed_pk, _ = generate_ed25519_keypair()
    other_pq_pk, _ = generate_mldsa65_keypair()

    # Untrusted Ed25519 key
    dec1 = evaluate(
        att,
        trusted_ed25519_keys=[other_ed_pk],
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec1.allowed is False
    assert "Ed25519" in dec1.reason

    # Untrusted ML-DSA-65 key
    dec2 = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=[other_pq_pk],
    )
    assert dec2.allowed is False
    assert "ML-DSA-65" in dec2.reason

    # Swapped classical and post-quantum trust lists
    dec3 = evaluate(
        att,
        trusted_ed25519_keys=trusted_pq,
        trusted_mldsa65_keys=trusted_ed,
    )
    assert dec3.allowed is False


def test_no_unkeyed_sha256_compute_record_hash():
    att, trusted_ed, trusted_pq = _valid_attestation()
    cbor_bytes, rfc0002_digest, sig_msg = att.canonicalize_rfc0002()
    assert len(cbor_bytes) > 0
    assert len(rfc0002_digest) == 64
    assert len(sig_msg) > 32
    assert att.record_hash == att.compute_digest()
    assert att.compute_record_hash() == att.compute_digest()

    forged_payload = {
        "name": att.name,
        "item_count": att.item_count,
        "falsifier_count": att.falsifier_count,
        "status": att.status,
        "artifact_hash": att.artifact_hash,
        "tree_commit": att.tree_commit,
        "counterexamples_executed": att.counterexamples_executed,
        "counterexamples_survived": att.counterexamples_survived,
        "counterexamples_equivalent": att.counterexamples_equivalent,
    }
    sha256_hash = hashlib.sha256(
        json.dumps(forged_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    forged = replace(att, record_hash=sha256_hash)
    dec = evaluate(
        forged,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec.allowed is False
    assert "record_hash" in dec.reason


def test_evaluate_rejects_unsigned_empty_trusted_keys_and_untrusted_key():
    ed_pk, ed_sk = generate_ed25519_keypair()
    base, _, _ = _valid_attestation(sign=False)
    unsigned = replace(base, record_hash=base.compute_digest())
    assert evaluate(unsigned, trusted_keys=[ed_pk]).allowed is False

    signed = base.with_ed25519_signature(ed_sk, public_key=ed_pk)
    assert evaluate(signed).allowed is False
    assert evaluate(signed, trusted_keys=[]).allowed is False

    other_pk, _ = generate_ed25519_keypair()
    assert evaluate(signed, trusted_keys=[other_pk]).allowed is False

    tampered_sig = replace(
        signed,
        signature=bytes([signed.signature[0] ^ 0xFF]) + signed.signature[1:],
    )
    assert evaluate(tampered_sig, trusted_keys=[ed_pk]).allowed is False


def test_to_dict_serializes_hybrid_signature_fields():
    unsigned, _, _ = _valid_attestation(sign=False)
    unsigned_dict = unsigned.to_dict()
    assert unsigned_dict["ed25519_public_key"] is None
    assert unsigned_dict["ed25519_signature"] is None
    assert unsigned_dict["mldsa65_public_key"] is None
    assert unsigned_dict["mldsa65_signature"] is None

    hybrid, _, _ = _valid_attestation()
    hybrid_dict = hybrid.to_dict()
    assert hybrid_dict["ed25519_public_key"] == hybrid.ed25519_public_key.hex()
    assert hybrid_dict["ed25519_signature"] == hybrid.ed25519_signature.hex()
    assert hybrid_dict["mldsa65_public_key"] == hybrid.mldsa65_public_key.hex()
    assert hybrid_dict["mldsa65_signature"] == hybrid.mldsa65_signature.hex()


@pytest.mark.parametrize(
    "invalid_keys",
    [
        None,
        b"\x01" * 32,
        "not-a-sequence-of-bytes",
        [b""],
        [123],
        ["abc"],
    ],
)
def test_evaluate_hybrid_rejects_invalid_trusted_keys_types(invalid_keys):
    att, trusted_ed, trusted_pq = _valid_attestation()

    dec_ed = evaluate(
        att,
        trusted_ed25519_keys=invalid_keys,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert isinstance(dec_ed, GateDecision)
    assert dec_ed.allowed is False
    assert "Ed25519" in dec_ed.reason

    dec_pq = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=invalid_keys,
    )
    assert isinstance(dec_pq, GateDecision)
    assert dec_pq.allowed is False
    assert "ML-DSA-65" in dec_pq.reason


@pytest.mark.parametrize(
    "exc_cls",
    [OverflowError, RuntimeError, TypeError, ValueError],
)
def test_evaluate_hybrid_catches_verification_exceptions(monkeypatch, exc_cls):
    att, trusted_ed, trusted_pq = _valid_attestation()

    def _raise_ed(*_args, **_kwargs):
        raise exc_cls("falha simulada ed25519")

    monkeypatch.setattr(Attestation, "verify_ed25519", _raise_ed)
    dec_ed = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_ed.allowed is False
    assert "erro na verificação de assinatura híbrida" in dec_ed.reason
    monkeypatch.undo()

    def _raise_pq(*_args, **_kwargs):
        raise exc_cls("falha simulada mldsa65")

    monkeypatch.setattr(Attestation, "verify_mldsa65", _raise_pq)
    dec_pq = evaluate(
        att,
        trusted_ed25519_keys=trusted_ed,
        trusted_mldsa65_keys=trusted_pq,
    )
    assert dec_pq.allowed is False
    assert "erro na verificação de assinatura híbrida" in dec_pq.reason
