from dataclasses import dataclass
import math
from typing import Any


def _is_valid_non_negative_number(value: Any) -> bool:
    """Returns True only for finite, non-negative int/float values (excluding bool)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and value >= 0.0


@dataclass
class Plan:
    name: str
    operations: int  # e.g. estimated FLOPs or token count
    energy_cost: float = 0.0  # TWh or Wh
    expected_mfu: float = 0.0  # Model Flops Utilization (0.0 to 1.0)


class CostModel:
    """
    Cost Model that calculates energy (TWh) and MFU constraints
    for the scheduler. The scheduler rejects plans that violate
    the energy budget or fall below the MFU floor.
    """

    __slots__ = ("_energy_budget_twh", "_min_mfu", "_current_energy_usage_twh")

    def __init__(self, energy_budget_twh: float, min_mfu: float):
        if not _is_valid_non_negative_number(energy_budget_twh):
            raise ValueError(
                f"energy_budget_twh must be a finite, non-negative number, got {energy_budget_twh!r}."
            )
        if not _is_valid_non_negative_number(min_mfu):
            raise ValueError(
                f"min_mfu must be a finite, non-negative number, got {min_mfu!r}."
            )
        self._energy_budget_twh = float(energy_budget_twh)
        self._min_mfu = float(min_mfu)
        self._current_energy_usage_twh = 0.0

    @property
    def energy_budget_twh(self) -> float:
        return self._energy_budget_twh

    @property
    def min_mfu(self) -> float:
        return self._min_mfu

    @property
    def current_energy_usage_twh(self) -> float:
        return self._current_energy_usage_twh

    def evaluate_plan(self, plan: Plan) -> bool:
        """
        Evaluates a plan against the cost constraints.
        Returns True if the plan is acceptable, False otherwise.
        """
        if not isinstance(plan, Plan):
            return False

        if not _is_valid_non_negative_number(plan.energy_cost):
            return False

        if not _is_valid_non_negative_number(plan.expected_mfu):
            return False

        if plan.expected_mfu < self._min_mfu:
            return False

        projected_usage = self._current_energy_usage_twh + float(plan.energy_cost)
        if not math.isfinite(projected_usage) or projected_usage > self._energy_budget_twh:
            return False

        return True

    def commit_plan(self, plan: Plan) -> None:
        """
        Commits the plan, adding its cost to the current usage.
        Raises ValueError if the plan violates CostModel constraints.
        """
        if not self.evaluate_plan(plan):
            plan_name = getattr(plan, "name", repr(plan))
            raise ValueError(f"Plan {plan_name} rejected by CostModel constraints.")

        self._current_energy_usage_twh += float(plan.energy_cost)
