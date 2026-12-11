import pytest
from arkhe_attestation import Attestation, GateDecision, evaluate


def _valid_attestation(**overrides) -> Attestation:
    base = dict(
        name="test",
        item_count=2,
        falsifier_count=2,
        status="verified",
        artifact_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=4,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    base.update(overrides)
    return Attestation(**base)


def test_evaluate_success():
    att = _valid_attestation(item_count=1, falsifier_count=1, counterexamples_executed=1)
    dec = evaluate(att)
    assert dec.allowed is True
    assert dec.reason == "ok"


@pytest.mark.parametrize(
    "overrides,expected_substr",
    [
        ({"item_count": 0}, "item_count"),
        ({"falsifier_count": 0}, "falsifier_count"),
        ({"counterexamples_executed": 0}, "contraexemplo executado"),
        ({"item_count": -1}, "negativos"),
        ({"falsifier_count": -2}, "negativos"),
        ({"counterexamples_executed": -1}, "negativos"),
        ({"counterexamples_survived": -1}, "negativos"),
        ({"counterexamples_equivalent": -1}, "negativos"),
        ({"counterexamples_executed": 2, "counterexamples_survived": 3}, "survived=3 > executed=2"),
        ({"counterexamples_survived": 1, "counterexamples_equivalent": 2}, "equivalent=2 > survived=1"),
        ({"counterexamples_survived": 1, "counterexamples_equivalent": 0}, "sobreviventes"),
        ({"artifact_hash": ""}, "hash do artefacto vazio"),
        ({"artifact_hash": "   \t\n  "}, "hash do artefacto vazio"),
        ({"tree_commit": ""}, "tree_commit vazio"),
        ({"tree_commit": "   "}, "tree_commit vazio"),
        ({"status": "partial"}, "estado não verificado"),
        ({"status": "conjecture"}, "estado não verificado"),
    ],
)
def test_evaluate_fail_closed_regressions(overrides, expected_substr):
    att = _valid_attestation(**overrides)
    dec = evaluate(att)
    assert isinstance(dec, GateDecision)
    assert dec.allowed is False
    assert expected_substr in dec.reason


def test_evaluate_vacuous_zero_attestation_rejected():
    att = Attestation(
        name="empty",
        item_count=0,
        falsifier_count=0,
        status="verified",
        artifact_hash=" ",
        tree_commit=" ",
        counterexamples_executed=0,
    )
    dec = evaluate(att)
    assert dec.allowed is False
