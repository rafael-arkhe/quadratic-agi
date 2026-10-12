import pytest
from agi_core.orchestration.cost_model import CostModel, Plan

def test_cost_model_evaluation():
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)

    # Valid plan
    plan1 = Plan(name="plan1", operations=1000, energy_cost=50.0, expected_mfu=0.2)
    assert model.evaluate_plan(plan1) is True

    # Invalid MFU
    plan2 = Plan(name="plan2", operations=1000, energy_cost=10.0, expected_mfu=0.05)
    assert model.evaluate_plan(plan2) is False

    # Invalid energy (exceeds total budget alone)
    plan3 = Plan(name="plan3", operations=1000, energy_cost=150.0, expected_mfu=0.2)
    assert model.evaluate_plan(plan3) is False

def test_cost_model_commit():
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)

    plan1 = Plan(name="plan1", operations=1000, energy_cost=60.0, expected_mfu=0.2)
    model.commit_plan(plan1)
    assert model.current_energy_usage_twh == 60.0

    # Second plan will exceed budget (60 + 50 = 110 > 100)
    plan2 = Plan(name="plan2", operations=1000, energy_cost=50.0, expected_mfu=0.2)
    with pytest.raises(ValueError):
        model.commit_plan(plan2)
