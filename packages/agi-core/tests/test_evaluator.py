import pytest
from agi_core.teleology import (
    ConstraintEngine,
    PrincipleConstraint,
    TrajectoryEvaluator,
    VerificationOutcome,
)


class MockConstraint:
    def __init__(self, name: str, outcome):
        self.name = name
        self.outcome = outcome

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        return self.outcome


def test_constraint_engine():
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", VerificationOutcome.PASS))
    engine.add_constraint(MockConstraint("efficiency", VerificationOutcome.PASS))

    results = engine.verify_trajectory("dummy_traj", "dummy_obj")
    assert results["safety"] is VerificationOutcome.PASS
    assert results["efficiency"] is VerificationOutcome.PASS


def test_evaluator_pass():
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", VerificationOutcome.PASS))
    evaluator = TrajectoryEvaluator(engine)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is False
    assert verdict.outcome is VerificationOutcome.PASS
    assert verdict.outcomes == {"safety": VerificationOutcome.PASS}


def test_evaluator_veto_on_fail():
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", VerificationOutcome.FAIL))
    evaluator = TrajectoryEvaluator(engine)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is True
    assert verdict.outcome is VerificationOutcome.FAIL
    assert "safety" in verdict.reason


def test_evaluator_veto_on_inconclusive():
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", VerificationOutcome.PASS))
    engine.add_constraint(MockConstraint("privacy", VerificationOutcome.INCONCLUSIVE))
    evaluator = TrajectoryEvaluator(engine)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is True
    assert verdict.outcome is VerificationOutcome.INCONCLUSIVE
    assert "privacy" in verdict.reason


def test_evaluator_vetoes_empty_constraint_engine():
    engine = ConstraintEngine()
    evaluator = TrajectoryEvaluator(engine)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is True
    assert verdict.outcome is VerificationOutcome.INCONCLUSIVE
    assert verdict.outcomes == {}


@pytest.mark.parametrize(
    "invalid_outcome",
    [
        0.9,
        0.0,
        1,
        float("nan"),
        float("inf"),
        float("-inf"),
        True,
        False,
        None,
        "pass",
        "PASS",
    ],
)
def test_evaluator_vetoes_non_enum_outcomes(invalid_outcome):
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", invalid_outcome))
    evaluator = TrajectoryEvaluator(engine)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is True
    assert verdict.outcome is VerificationOutcome.INCONCLUSIVE
    assert "safety" in verdict.reason
    assert "invalid" in verdict.reason.lower()


def test_evaluator_rejects_none_engine_and_float_threshold():
    with pytest.raises(ValueError):
        TrajectoryEvaluator(None)  # type: ignore[arg-type]

    engine = ConstraintEngine()
    with pytest.raises(TypeError):
        TrajectoryEvaluator(engine, threshold=0.5)  # type: ignore[call-arg]
