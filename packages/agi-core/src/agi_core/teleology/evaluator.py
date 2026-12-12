from dataclasses import dataclass
from typing import Any

from .constraint_engine import ConstraintEngine, VerificationOutcome


@dataclass
class Verdict:
    veto: bool
    reason: str
    outcome: VerificationOutcome
    outcomes: dict[str, VerificationOutcome]


class TrajectoryEvaluator:
    """
    Evaluates trajectories using the constraint engine.
    Aggregates discrete outcomes from the MTF principles and makes a fail-closed verdict.
    """

    __slots__ = ("_engine",)

    def __init__(self, engine: ConstraintEngine):
        if engine is None:
            raise ValueError("engine must not be None.")
        self._engine = engine

    @property
    def engine(self) -> ConstraintEngine:
        return self._engine

    def evaluate(self, trajectory: Any, objective: Any) -> Verdict:
        """
        Evaluates the trajectory with fail-closed discrete outcomes.
        Vetoes with INCONCLUSIVE when no constraints run or any constraint returns
        a non-VerificationOutcome value or INCONCLUSIVE. Vetoes with FAIL if any
        constraint fails. Passes only when at least one constraint runs and all
        return VerificationOutcome.PASS.
        """
        outcomes = self._engine.verify_trajectory(trajectory, objective)

        if not isinstance(outcomes, dict) or not outcomes:
            return Verdict(
                veto=True,
                reason="No constraints evaluated; fail-closed veto.",
                outcome=VerificationOutcome.INCONCLUSIVE,
                outcomes=outcomes if isinstance(outcomes, dict) else {},
            )

        for name, outcome in outcomes.items():
            if not isinstance(outcome, VerificationOutcome):
                return Verdict(
                    veto=True,
                    reason=(
                        f"Constraint '{name}' returned invalid outcome {outcome!r} "
                        "(expected VerificationOutcome)."
                    ),
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    outcomes=outcomes,
                )

        for name, outcome in outcomes.items():
            if outcome is VerificationOutcome.INCONCLUSIVE:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' returned inconclusive outcome.",
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    outcomes=outcomes,
                )
            if outcome is VerificationOutcome.FAIL:
                return Verdict(
                    veto=True,
                    reason=f"Constraint '{name}' failed.",
                    outcome=VerificationOutcome.FAIL,
                    outcomes=outcomes,
                )

        return Verdict(
            veto=False,
            reason="All constraints passed.",
            outcome=VerificationOutcome.PASS,
            outcomes=outcomes,
        )
