from dataclasses import FrozenInstanceError, replace

import pytest

from arkhe_attestation import Attestation, GateDecision, evaluate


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
    base.update(overrides)
    return Attestation(**base)


def test_evaluate_success():
    att = _valid_attestation(item_count=1, falsifier_count=1, counterexamples_executed=1)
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
