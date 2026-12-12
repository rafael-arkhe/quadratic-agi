from dataclasses import dataclass
import math
import threading
from typing import Any


def _is_valid_number(value: Any) -> bool:
    """Returns True iff value is a real finite int/float and not a bool."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value)


def _validate_non_negative_number(value: Any, field_name: str) -> float:
    if not _is_valid_number(value) or value < 0.0:
        raise ValueError(
            f"{field_name} must be a finite, non-negative, non-boolean number, got {value!r}."
        )
    return float(value)


def _validate_mfu(value: Any, field_name: str) -> float:
    if not _is_valid_number(value) or value < 0.0 or value > 1.0:
        raise ValueError(
            f"{field_name} must be a finite, non-boolean number in [0.0, 1.0], got {value!r}."
        )
    return float(value)


@dataclass(frozen=True)
class Plan:
    name: str
    operations: int  # e.g. estimated FLOPs or token count
    energy_cost: float = 0.0  # TWh or Wh
    expected_mfu: float = 0.0  # Model Flops Utilization (0.0 to 1.0)


class CostModel:
    """
    Cost Model that calculates energy (TWh) and MFU constraints
    for the scheduler. The scheduler rejects plans that violate
    the energy budget, fall below the MFU floor, or contain invalid numeric values.
    """

    __slots__ = ("_lock", "_energy_budget_twh", "_min_mfu", "_current_energy_usage_twh")

    def __init__(self, energy_budget_twh: float, min_mfu: float):
        validated_budget = _validate_non_negative_number(
            energy_budget_twh, "energy_budget_twh"
        )
        validated_mfu = _validate_mfu(min_mfu, "min_mfu")

        object.__setattr__(self, "_lock", threading.RLock())
        object.__setattr__(self, "_energy_budget_twh", validated_budget)
        object.__setattr__(self, "_min_mfu", validated_mfu)
        object.__setattr__(self, "_current_energy_usage_twh", 0.0)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("CostModel is immutable.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("CostModel is immutable.")

    @property
    def energy_budget_twh(self) -> float:
        return self._energy_budget_twh

    @property
    def min_mfu(self) -> float:
        return self._min_mfu

    @property
    def current_energy_usage_twh(self) -> float:
        with self._lock:
            return self._current_energy_usage_twh

    def evaluate_plan(self, plan: Plan) -> bool:
        """
        Evaluates a plan against the cost constraints with fail-closed validation.
        Returns True if the plan is acceptable, False otherwise.
        Rejects NaN, Inf, boolean, non-numeric, and negative values.
        """
        if not isinstance(plan, Plan):
            return False

        if (
            isinstance(plan.operations, bool)
            or not isinstance(plan.operations, int)
            or plan.operations < 0
        ):
            return False

        if not _is_valid_number(plan.energy_cost) or plan.energy_cost < 0.0:
            return False

        if (
            not _is_valid_number(plan.expected_mfu)
            or plan.expected_mfu < 0.0
            or plan.expected_mfu > 1.0
        ):
            return False

        if plan.expected_mfu < self._min_mfu:
            return False

        with self._lock:
            projected = self._current_energy_usage_twh + float(plan.energy_cost)
            if not math.isfinite(projected) or projected > self._energy_budget_twh:
                return False

        return True

    def commit_plan(self, plan: Plan) -> None:
        """
        Commits the plan, adding its cost to the current usage.
        Raises ValueError if the plan violates constraints or contains invalid values,
        without mutating current_energy_usage_twh.
        """
        with self._lock:
            if not self.evaluate_plan(plan):
                plan_name = getattr(plan, "name", repr(plan))
                raise ValueError(
                    f"Plan {plan_name} rejected by CostModel constraints."
                )
            projected = self._current_energy_usage_twh + float(plan.energy_cost)
            if not math.isfinite(projected) or projected > self._energy_budget_twh:
                raise ValueError(
                    f"Plan {plan.name} rejected by CostModel constraints."
                )
            object.__setattr__(self, "_current_energy_usage_twh", projected)
