from dataclasses import dataclass
import math
from typing import Any
from .constraint_engine import ConstraintEngine


def _is_valid_unit_score(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0.0 <= value <= 1.0
    )


@dataclass
class Verdict:
    veto: bool
    reason: str
    scores: dict[str, float]


class TrajectoryEvaluator:
    """
    Evaluates trajectories using the constraint engine.
    Aggregates scores from the MTF principles and makes a fail-closed verdict.
    """
    def __init__(self, engine: ConstraintEngine, threshold: float = 0.5):
        if not _is_valid_unit_score(threshold):
            raise ValueError(
                f"threshold must be a finite number in [0.0, 1.0], got {threshold!r}."
            )
        self.engine = engine
        self.threshold = float(threshold)

    def evaluate(self, trajectory: Any, objective: Any) -> Verdict:
        """
        Evaluates the trajectory.
        If any principle returns a non-finite or out-of-range score, or scores
        below the threshold, it results in a fail-closed veto.
        """
        scores = self.engine.verify_trajectory(trajectory, objective)

        for name, score in scores.items():
            if not _is_valid_unit_score(score):
                return Verdict(
                    veto=True,
                    reason=(
                        f"Constraint '{name}' returned invalid score {score!r} "
                        "(must be finite and in [0.0, 1.0])."
                    ),
                    scores=scores,
                )
            if score < self.threshold:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' failed with score {score} (threshold: {self.threshold})",
                    scores=scores,
                )

        return Verdict(veto=False, reason="All constraints passed.", scores=scores)
