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

    __slots__ = ("_constraints", "_constraint_names")

    def __init__(self, constraints: Optional[List[PrincipleConstraint]] = None):
        self._constraints: List[PrincipleConstraint] = []
        self._constraint_names: set[str] = set()
        if constraints is not None:
            for constraint in constraints:
                self.add_constraint(constraint)

    @property
    def constraints(self) -> tuple[PrincipleConstraint, ...]:
        return tuple(self._constraints)

    def add_constraint(self, constraint: PrincipleConstraint) -> None:
        name = getattr(constraint, "name", None)
        if not isinstance(name, str) or not name:
            raise ValueError("Constraint must have a non-empty string name.")
        if name in self._constraint_names:
            raise ValueError(f"Duplicate constraint name: '{name}'.")
        self._constraint_names.add(name)
        self._constraints.append(constraint)

    def verify_trajectory(
        self, trajectory: Any, objective: Any
    ) -> dict[str, VerificationOutcome]:
        """
        Runs all constraints on the given trajectory.
        Returns a dictionary of constraint names to their discrete outcomes.
        """
        results: dict[str, VerificationOutcome] = {}
        for constraint in self._constraints:
            name = constraint.name
            if name in results:
                raise ValueError(f"Duplicate constraint name: '{name}'.")
            outcome = constraint.evaluate(trajectory, objective)
            results[name] = outcome
        return results
