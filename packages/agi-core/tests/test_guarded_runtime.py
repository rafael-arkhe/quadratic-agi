import pytest

from agi_core.core.registry import RestorableLayer
from agi_core.metacognition.interrupt import InterruptAuthority, MetacognitiveProfile
from agi_core.orchestration import (
    CostModel,
    FiniteTelemetryConstraint,
    GuardedRuntime,
    Plan,
)
from agi_core.teleology.constraint_engine import ConstraintEngine, VerificationOutcome
from agi_core.teleology.evaluator import TrajectoryEvaluator


class DummyLayer:
    def __init__(self, value: int = 0, layer_name: str = "dummy") -> None:
        self._layer_name = layer_name
        self._store = None
        self.value = value

    @property
    def layer_name(self) -> str:
        return self._layer_name

    def bind_store(self, store) -> None:
        store.bind_layer(self._layer_name)
        self._store = store

    def read_state(self) -> dict:
        if self._store is not None and self._store.active_snapshot is not None:
            return self._store.get_layer_state(self._layer_name)
        return self.snapshot_state()

    def snapshot_state(self) -> dict:
        return {"value": self.value}

    def restore_state(self, state: dict) -> None:
        self.value = int(state["value"])


class StaticConstraint:
    def __init__(self, name: str, outcome: VerificationOutcome) -> None:
        self.name = name
        self.outcome = outcome

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        return self.outcome


class RaisingConstraint:
    name = "raising_constraint"

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        raise RuntimeError("evaluator exploded")


def test_guarded_runtime_allows_valid_step_and_commits_cost():
    layer = DummyLayer(value=1)
    cost_model = CostModel(energy_budget_twh=1.0, min_mfu=0.2)
    runtime = GuardedRuntime(cost_model=cost_model)
    runtime.register_layer("dummy", layer)
    assert isinstance(layer, RestorableLayer)

    committed = []

    def op():
        layer.value = 2
        return 42

    res = runtime.execute_guarded(
        operation=op,
        telemetry_fn=lambda out: (
            MetacognitiveProfile(
                metacognitive_accuracy=VerificationOutcome.PASS,
                error_recovery=VerificationOutcome.PASS,
            ),
            {"output": out},
        ),
        objective="safe_step",
        plan=Plan(name="step_1", operations=10, energy_cost=0.1, expected_mfu=0.5),
        commit_fn=lambda out: committed.append(out),
    )

    assert res.committed is True
    assert res.decision.allowed is True
    assert res.decision.action == "continue"
    assert res.checkpoint_id is not None
    assert runtime.rollback_manager.checkpoints[res.checkpoint_id].verify() is True
    assert layer.value == 2
    assert committed == [42]
    assert cost_model.current_energy_usage_twh == pytest.approx(0.1)


def test_guarded_runtime_rolls_back_on_cost_model_rejection_or_nan():
    layer = DummyLayer(value=10)
    cost_model = CostModel(energy_budget_twh=0.05, min_mfu=0.4)
    runtime = GuardedRuntime(cost_model=cost_model)
    runtime.register_layer("dummy", layer)

    res_budget = runtime.execute_guarded(
        operation=lambda: setattr(layer, "value", 99),
        telemetry_fn=lambda _: (
            MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
            {"ok": True},
        ),
        objective="over_budget",
        plan=Plan(name="heavy", operations=100, energy_cost=0.2, expected_mfu=0.5),
    )
    assert res_budget.committed is False
    assert res_budget.decision.allowed is False
    assert layer.value == 10

    res_nan = runtime.execute_guarded(
        operation=lambda: setattr(layer, "value", 99),
        telemetry_fn=lambda _: (
            MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
            {"ok": True},
        ),
        objective="nan_plan",
        plan=Plan(name="nan", operations=1, energy_cost=float("nan"), expected_mfu=0.5),
    )
    assert res_nan.committed is False
    assert res_nan.decision.allowed is False
    assert layer.value == 10


def test_guarded_runtime_rolls_back_on_non_finite_telemetry():
    layer = DummyLayer(value=7)
    runtime = GuardedRuntime()
    runtime.register_layer("dummy", layer)

    def mutate():
        layer.value = 777
        return float("nan")

    res = runtime.execute_guarded(
        operation=mutate,
        telemetry_fn=lambda out: (
            MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
            {"reward": out},
        ),
        objective="nan_telemetry",
    )

    assert res.committed is False
    assert res.decision.allowed is False
    assert res.decision.action == "halt"
    assert layer.value == 7


def test_guarded_runtime_halts_and_rolls_back_on_authority_or_evaluator_exception():
    class ExplodingAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            raise RuntimeError("authority crashed")

    layer = DummyLayer(value=5)
    runtime_auth = GuardedRuntime(interrupt_authority=ExplodingAuthority())
    runtime_auth.register_layer("dummy", layer)

    res_auth = runtime_auth.execute_guarded(
        operation=lambda: setattr(layer, "value", 55),
        telemetry_fn=lambda _: (
            MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
            {"step": 1},
        ),
        objective="auth_crash",
    )
    assert res_auth.committed is False
    assert res_auth.decision.allowed is False
    assert res_auth.decision.action == "halt"
    assert layer.value == 5

    layer2 = DummyLayer(value=8)
    runtime_eval = GuardedRuntime(
        trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine([RaisingConstraint()]))
    )
    runtime_eval.register_layer("dummy", layer2)

    res_eval = runtime_eval.execute_guarded(
        operation=lambda: setattr(layer2, "value", 88),
        telemetry_fn=lambda _: (
            MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
            {"step": 1},
        ),
        objective="eval_crash",
    )
    assert res_eval.committed is False
    assert res_eval.decision.allowed is False
    assert res_eval.decision.action == "halt"
    assert layer2.value == 8


def test_guarded_runtime_guard_commit_blocks_on_veto_and_restores():
    layer = DummyLayer(value=3)
    evaluator = TrajectoryEvaluator(
        ConstraintEngine(
            [
                FiniteTelemetryConstraint(),
                StaticConstraint("safety_veto", VerificationOutcome.FAIL),
            ]
        )
    )
    runtime = GuardedRuntime(trajectory_evaluator=evaluator)
    runtime.register_layer("dummy", layer)

    called = []
    res = runtime.guard_commit(
        profile=MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
        trajectory={"mean_reward": 0.5},
        objective="commit_test",
        commit_fn=lambda: called.append("committed"),
    )

    assert res.committed is False
    assert res.decision.allowed is False
    assert res.decision.action == "rollback"
    assert called == []
    assert layer.value == 3
