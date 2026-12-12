from enum import Enum
from typing import Any, List, Optional, Protocol


class VerificationOutcome(Enum):
    """Discrete verification outcomes mandated by INV-ARKHE-02."""

    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class PrincipleConstraint(Protocol):
    """
    Protocol for a MTF principle formalized as a constraint.
    """
    name: str

    def evaluate(self, trajectory: Any, objective: Any) -> VerificationOutcome:
        """
        Evaluates the trajectory against the principle.
        Returns a discrete VerificationOutcome (PASS, FAIL, or INCONCLUSIVE).
        """
        ...


class ConstraintEngine:
    """
    Formalizes the Minimal Teleological Framework (MTF) principles
    as boundaries for admissible trajectories.
    """
    def __init__(self, constraints: Optional[List[PrincipleConstraint]] = None):
        self.constraints = list(constraints) if constraints is not None else []

    def add_constraint(self, constraint: PrincipleConstraint) -> None:
        self.constraints.append(constraint)

    def verify_trajectory(
        self, trajectory: Any, objective: Any
    ) -> dict[str, VerificationOutcome]:
        """
        Runs all constraints on the given trajectory.
        Returns a dictionary of constraint names to their discrete outcomes.
        """
        results: dict[str, VerificationOutcome] = {}
        for constraint in self.constraints:
            outcome = constraint.evaluate(trajectory, objective)
            results[constraint.name] = outcome
        return results
