import pytest
from agi_core.teleology.constraint_engine import ConstraintEngine, PrincipleConstraint
from agi_core.teleology.evaluator import TrajectoryEvaluator

class MockConstraint:
    def __init__(self, name: str, score: float):
        self.name = name
        self.score = score

    def evaluate(self, trajectory, objective) -> float:
        return self.score

def test_constraint_engine():
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", 0.9))
    engine.add_constraint(MockConstraint("efficiency", 0.8))

    results = engine.verify_trajectory("dummy_traj", "dummy_obj")
    assert results["safety"] == 0.9
    assert results["efficiency"] == 0.8

def test_evaluator_pass():
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", 0.9))
    evaluator = TrajectoryEvaluator(engine, threshold=0.5)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is False

def test_evaluator_veto():
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", 0.4))
    evaluator = TrajectoryEvaluator(engine, threshold=0.5)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is True
    assert "safety" in verdict.reason


@pytest.mark.parametrize(
    "invalid_score",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.01,
        1.01,
        True,
        False,
    ],
)
def test_evaluator_vetoes_invalid_scores(invalid_score):
    engine = ConstraintEngine()
    engine.add_constraint(MockConstraint("safety", invalid_score))
    evaluator = TrajectoryEvaluator(engine, threshold=0.5)

    verdict = evaluator.evaluate("traj", "obj")
    assert verdict.veto is True
    assert "safety" in verdict.reason
    assert "invalid" in verdict.reason.lower()


@pytest.mark.parametrize(
    "invalid_threshold",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        -0.1,
        1.1,
        True,
    ],
)
def test_evaluator_rejects_invalid_threshold(invalid_threshold):
    engine = ConstraintEngine()
    with pytest.raises(ValueError):
        TrajectoryEvaluator(engine, threshold=invalid_threshold)
