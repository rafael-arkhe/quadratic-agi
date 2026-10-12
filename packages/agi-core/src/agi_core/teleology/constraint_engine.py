from typing import List, Protocol, Any

class PrincipleConstraint(Protocol):
    """
    Protocol for a MTF principle formalized as a constraint.
    """
    name: str

    def evaluate(self, trajectory: Any, objective: Any) -> float:
        """
        Evaluates the trajectory against the principle.
        Returns a score (e.g., between 0.0 and 1.0), where higher is better.
        """
        ...

class ConstraintEngine:
    """
    Formalizes the Minimal Teleological Framework (MTF) principles
    as boundaries for admissible trajectories.
    """
    def __init__(self, constraints: List[PrincipleConstraint] = None):
        self.constraints = constraints or []

    def add_constraint(self, constraint: PrincipleConstraint) -> None:
        self.constraints.append(constraint)

    def verify_trajectory(self, trajectory: Any, objective: Any) -> dict[str, float]:
        """
        Runs all constraints on the given trajectory.
        Returns a dictionary of constraint names to their scores.
        """
        results = {}
        for constraint in self.constraints:
            score = constraint.evaluate(trajectory, objective)
            results[constraint.name] = score
        return results
