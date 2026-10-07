import pytest
from cross_verification.quadratic import register_quadratic_falsifiers
from q_agi.core.verifier import AssumptionVerifier

def test_cross_verification_k3():
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run("quadratic_agi_k3_counts")
    assert v.status("quadratic_agi_k3_counts") == "verified"

def test_cross_verification_bound():
    v = AssumptionVerifier()
    register_quadratic_falsifiers(v)
    v.run("quadratic_agi_bound_zero")
    assert v.status("quadratic_agi_bound_zero") == "verified"
