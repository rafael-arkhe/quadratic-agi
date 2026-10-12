from dataclasses import dataclass
from typing import Any
from .constraint_engine import ConstraintEngine

@dataclass
class Verdict:
    veto: bool
    reason: str
    scores: dict[str, float]

class TrajectoryEvaluator:
    """
    Evaluates trajectories using the constraint engine.
    Aggregates scores from the MTF principles and makes a final verdict.
    """
    def __init__(self, engine: ConstraintEngine, threshold: float = 0.5):
        self.engine = engine
        self.threshold = threshold

    def evaluate(self, trajectory: Any, objective: Any) -> Verdict:
        """
        Evaluates the trajectory.
        If any principle scores below the threshold, it results in a veto.
        """
        scores = self.engine.verify_trajectory(trajectory, objective)

        for name, score in scores.items():
            if score < self.threshold:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' failed with score {score} (threshold: {self.threshold})",
                    scores=scores
                )

        return Verdict(veto=False, reason="All constraints passed.", scores=scores)
