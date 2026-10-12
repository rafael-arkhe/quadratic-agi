from dataclasses import dataclass
from typing import Any, Dict

@dataclass
class Plan:
    name: str
    operations: int  # e.g. estimated FLOPs or token count
    energy_cost: float = 0.0  # TWh or Wh
    expected_mfu: float = 0.0 # Model Flops Utilization (0.0 to 1.0)


class CostModel:
    """
    Cost Model that calculates energy (TWh) and MFU constraints
    for the scheduler. The scheduler rejects plans that violate
    the energy budget or fall below the MFU floor.
    """
    def __init__(self, energy_budget_twh: float, min_mfu: float):
        self.energy_budget_twh = energy_budget_twh
        self.min_mfu = min_mfu

        # Current accumulated energy usage
        self.current_energy_usage_twh = 0.0

    def evaluate_plan(self, plan: Plan) -> bool:
        """
        Evaluates a plan against the cost constraints.
        Returns True if the plan is acceptable, False otherwise.
        """
        if plan.expected_mfu < self.min_mfu:
            return False

        if self.current_energy_usage_twh + plan.energy_cost > self.energy_budget_twh:
            return False

        return True

    def commit_plan(self, plan: Plan) -> None:
        """
        Commits the plan, adding its cost to the current usage.
        Raises ValueError if the plan exceeds the budget.
        """
        if not self.evaluate_plan(plan):
            raise ValueError(f"Plan {plan.name} rejected by CostModel constraints.")

        self.current_energy_usage_twh += plan.energy_cost
