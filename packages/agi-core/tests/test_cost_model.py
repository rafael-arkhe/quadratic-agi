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


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf"), -1.0, -0.001, True, False, None, "10"],
)
def test_cost_model_rejects_invalid_init_parameters(bad_value):
    with pytest.raises(ValueError):
        CostModel(energy_budget_twh=bad_value, min_mfu=0.1)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        CostModel(energy_budget_twh=100.0, min_mfu=bad_value)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad_cost",
    [float("nan"), float("inf"), float("-inf"), -10.0, True, False, None, "5"],
)
def test_cost_model_rejects_invalid_plan_energy_cost_without_poisoning_usage(bad_cost):
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)
    model.commit_plan(Plan(name="base", operations=100, energy_cost=25.0, expected_mfu=0.2))

    bad_plan = Plan(
        name="bad_cost",
        operations=100,
        energy_cost=bad_cost,  # type: ignore[arg-type]
        expected_mfu=0.5,
    )
    assert model.evaluate_plan(bad_plan) is False
    with pytest.raises(ValueError):
        model.commit_plan(bad_plan)
    assert model.current_energy_usage_twh == 25.0


@pytest.mark.parametrize(
    "bad_mfu",
    [float("nan"), float("inf"), float("-inf"), -0.1, True, False, None, "0.5"],
)
def test_cost_model_rejects_invalid_plan_expected_mfu_without_poisoning_usage(bad_mfu):
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)
    model.commit_plan(Plan(name="base", operations=100, energy_cost=25.0, expected_mfu=0.2))

    bad_plan = Plan(
        name="bad_mfu",
        operations=100,
        energy_cost=10.0,
        expected_mfu=bad_mfu,  # type: ignore[arg-type]
    )
    assert model.evaluate_plan(bad_plan) is False
    with pytest.raises(ValueError):
        model.commit_plan(bad_plan)
    assert model.current_energy_usage_twh == 25.0


def test_cost_model_attributes_are_sealed():
    model = CostModel(energy_budget_twh=100.0, min_mfu=0.1)
    with pytest.raises(AttributeError):
        model.energy_budget_twh = 9999.0  # type: ignore[misc]
    with pytest.raises(AttributeError):
        model.min_mfu = 0.0  # type: ignore[misc]
    with pytest.raises(AttributeError):
        model.current_energy_usage_twh = 0.0  # type: ignore[misc]
