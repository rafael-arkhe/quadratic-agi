import cross_verification.quadratic as quadratic_mod
import pytest
from cross_verification.quadratic import register_quadratic_falsifiers
from q_agi.core.verifier import AssumptionVerifier


def test_cross_verification_k3():
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run("quadratic_agi_k3_counts")
    assert v.status("quadratic_agi_k3_counts") == "verified"


def test_cross_verification_k4_escapes():
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run("quadratic_agi_k4_escapes")
    assert v.status("quadratic_agi_k4_escapes") == "verified"


def test_cross_verification_bound():
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run("quadratic_agi_bound_zero")
    assert v.status("quadratic_agi_bound_zero") == "verified"


@pytest.mark.parametrize(
    "assumption",
    [
        "quadratic_agi_k3_counts",
        "quadratic_agi_k4_escapes",
        "quadratic_agi_bound_zero",
    ],
)
def test_falsifiers_falsified_when_audit_returns_none(monkeypatch, assumption):
    monkeypatch.setattr(quadratic_mod, "audit", lambda *args, **kwargs: None)
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run(assumption)
    assert v.status(assumption) == "falsified"


@pytest.mark.parametrize(
    "assumption",
    [
        "quadratic_agi_k3_counts",
        "quadratic_agi_k4_escapes",
        "quadratic_agi_bound_zero",
    ],
)
def test_falsifiers_falsified_when_audit_times_out(monkeypatch, assumption):
    def fake_audit(k, *args, **kwargs):
        return {
            "k": k,
            "total": 1107,
            "affine": 33,
            "degree2": 1074,
            "escapes_coset": 13256,
            "escapes_agl": 4512,
            "bound_violations": 0,
            "timed_out": True,
        }

    monkeypatch.setattr(quadratic_mod, "audit", fake_audit)
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run(assumption)
    assert v.status(assumption) == "falsified"


def test_bound_falsified_when_bound_violations_key_missing(monkeypatch):
    monkeypatch.setattr(
        quadratic_mod,
        "audit",
        lambda k, *args, **kwargs: {"k": k, "timed_out": False},
    )
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run("quadratic_agi_bound_zero")
    assert v.status("quadratic_agi_bound_zero") == "falsified"


def test_bound_falsified_when_bound_violations_positive(monkeypatch):
    monkeypatch.setattr(
        quadratic_mod,
        "audit",
        lambda k, *args, **kwargs: {
            "k": k,
            "timed_out": False,
            "bound_violations": 1,
        },
    )
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run("quadratic_agi_bound_zero")
    assert v.status("quadratic_agi_bound_zero") == "falsified"
