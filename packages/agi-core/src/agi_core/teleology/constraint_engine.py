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

    __slots__ = ("_constraints", "_constraint_names", "_sealed")

    def __init__(self, constraints: Optional[List[PrincipleConstraint]] = None):
        object.__setattr__(self, "_constraints", [])
        object.__setattr__(self, "_constraint_names", set())
        object.__setattr__(self, "_sealed", False)
        if constraints is not None:
            for constraint in constraints:
                self.add_constraint(constraint)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("ConstraintEngine attributes cannot be reassigned.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("ConstraintEngine attributes cannot be deleted.")

    @property
    def constraints(self) -> tuple[PrincipleConstraint, ...]:
        return tuple(self._constraints)

    @property
    def is_sealed(self) -> bool:
        return self._sealed

    def seal(self) -> None:
        """Seals the engine so no additional constraints can be registered."""
        object.__setattr__(self, "_sealed", True)

    def add_constraint(self, constraint: PrincipleConstraint) -> None:
        if self._sealed:
            raise RuntimeError("ConstraintEngine is sealed and cannot be modified.")
        name = getattr(constraint, "name", None)
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Constraint name must be a non-empty string.")
        if not callable(getattr(constraint, "evaluate", None)):
            raise TypeError(f"Constraint '{name}' must implement a callable evaluate() method.")
        if name in self._constraint_names:
            raise ValueError(f"Duplicate constraint name: '{name}'.")
        self._constraints.append(constraint)
        self._constraint_names.add(name)

    def verify_trajectory(
        self, trajectory: Any, objective: Any
    ) -> dict[str, VerificationOutcome]:
        """
        Runs all constraints on the given trajectory.
        Returns a dictionary of constraint names to their discrete outcomes.
        Raises ValueError if duplicate constraint names are encountered.
        """
        results: dict[str, VerificationOutcome] = {}
        for constraint in self._constraints:
            name = getattr(constraint, "name", None)
            if not isinstance(name, str) or not name.strip():
                raise ValueError("Constraint name must be a non-empty string.")
            if name in results:
                raise ValueError(f"Duplicate constraint name detected during evaluation: '{name}'.")
            outcome = constraint.evaluate(trajectory, objective)
            results[name] = outcome
        return results
