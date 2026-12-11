import pytest

from agi_core.metacognition.gate import GateDecision, MetacognitiveGate
from agi_core.metacognition.interrupt import InterruptAuthority, MetacognitiveProfile
from agi_core.metacognition.rollback import RollbackManager
from agi_core.teleology.constraint_engine import ConstraintEngine
from agi_core.teleology.evaluator import TrajectoryEvaluator


class StaticConstraint:
    def __init__(self, name: str, score: float):
        self.name = name
        self.score = score

    def evaluate(self, trajectory, objective) -> float:
        return self.score


class RaisingConstraint:
    def __init__(self, name: str, exc: Exception):
        self.name = name
        self.exc = exc

    def evaluate(self, trajectory, objective) -> float:
        raise self.exc


def test_gate_allows_valid_step():
    authority = InterruptAuthority(ma_threshold=0.6, er_floor=0.4)
    rollback_manager = RollbackManager()
    engine = ConstraintEngine([StaticConstraint("safety", 0.9)])
    evaluator = TrajectoryEvaluator(engine, threshold=0.5)

    gate = MetacognitiveGate(authority, rollback_manager, evaluator)
    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.7),
        trajectory={"step": 1},
        objective="safe-task",
    )

    assert isinstance(decision, GateDecision)
    assert decision.allowed is True
    assert decision.action == "continue"
    assert decision.interrupt_signal is not None
    assert decision.interrupt_signal.requires_interrupt is False
    assert decision.verdict is not None
    assert decision.verdict.veto is False
    assert decision.restored_checkpoint is None
    assert decision.error is None


def test_gate_rolls_back_and_invokes_restore_hooks_on_interrupt():
    live_state = {"memory": {"step": 2}, "planner": {"goal": "drifted"}}
    restored_calls = []

    def restore_memory(state):
        live_state["memory"] = state
        restored_calls.append("memory")

    def restore_planner(state):
        live_state["planner"] = state
        restored_calls.append("planner")

    rollback_manager = RollbackManager(
        restore_hooks={"memory": restore_memory, "planner": restore_planner}
    )
    rollback_manager.save_checkpoint(
        "cp_safe", {"memory": {"step": 1}, "planner": {"goal": "safe"}}
    )

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(ma_threshold=0.6, er_floor=0.4),
        rollback_manager=rollback_manager,
        trajectory_evaluator=TrajectoryEvaluator(
            ConstraintEngine([StaticConstraint("safety", 0.9)]), threshold=0.5
        ),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.2),
        trajectory={"step": 2},
        objective="safe-task",
    )

    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_safe"
    assert live_state == {"memory": {"step": 1}, "planner": {"goal": "safe"}}
    assert set(restored_calls) == {"memory", "planner"}


@pytest.mark.parametrize(
    "profile",
    [
        MetacognitiveProfile(metacognitive_accuracy=float("nan"), error_recovery=0.8),
        MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=float("inf")),
        MetacognitiveProfile(metacognitive_accuracy=-0.2, error_recovery=0.8),
        MetacognitiveProfile(metacognitive_accuracy=0.2, error_recovery=0.1),
    ],
)
def test_gate_halts_and_restores_checkpoint_on_corrupted_or_blind_profile(profile):
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)}
    )
    rollback_manager.save_checkpoint("cp_valid", {"core": {"status": "healthy"}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(ma_threshold=0.6, er_floor=0.4),
        rollback_manager=rollback_manager,
    )

    decision = gate.enforce(profile=profile)

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_valid"
    assert restored == {"status": "healthy"}


@pytest.mark.parametrize("score", [0.2, float("nan"), float("inf"), -0.5, 1.5])
def test_gate_rolls_back_and_invokes_restore_hooks_on_teleology_veto(score):
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"policy": lambda state: restored.update(state)}
    )
    rollback_manager.save_checkpoint("cp_policy", {"policy": {"version": 1}})

    engine = ConstraintEngine([StaticConstraint("non_harm", score)])
    evaluator = TrajectoryEvaluator(engine, threshold=0.5)
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(ma_threshold=0.6, er_floor=0.4),
        rollback_manager=rollback_manager,
        trajectory_evaluator=evaluator,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.8),
        trajectory={"step": 3},
        objective="goal",
    )

    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.verdict is not None
    assert decision.verdict.veto is True
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_policy"
    assert restored == {"version": 1}


def test_gate_halts_when_no_checkpoint_exists():
    rollback_manager = RollbackManager()
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(ma_threshold=0.6, er_floor=0.4),
        rollback_manager=rollback_manager,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.2),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None


def test_gate_halts_when_explicit_checkpoint_missing():
    rollback_manager = RollbackManager()
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(ma_threshold=0.6, er_floor=0.4),
        rollback_manager=rollback_manager,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.2),
        checkpoint_id="missing_cp",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None
    assert "missing_cp" in decision.error


def test_gate_halts_when_restore_callback_raises():
    def failing_hook(state):
        raise RuntimeError("hardware restore failure")

    rollback_manager = RollbackManager(restore_hooks={"core": failing_hook})
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(ma_threshold=0.6, er_floor=0.4),
        rollback_manager=rollback_manager,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.2),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None
    assert "hardware restore failure" in decision.error


def test_gate_halts_when_constraint_raises():
    restored = {}
    rollback_manager = RollbackManager(
        restore_hooks={"core": lambda state: restored.update(state)}
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})

    engine = ConstraintEngine(
        [RaisingConstraint("safety", RuntimeError("constraint crashed"))]
    )
    evaluator = TrajectoryEvaluator(engine, threshold=0.5)
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(ma_threshold=0.6, er_floor=0.4),
        rollback_manager=rollback_manager,
        trajectory_evaluator=evaluator,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.8),
        trajectory="traj",
        objective="obj",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.error is not None
    assert "constraint crashed" in decision.error
    assert restored == {"ok": True}


def test_gate_halts_when_interrupt_authority_raises():
    class FailingAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            raise RuntimeError("telemetry bus offline")

    rollback_manager = RollbackManager()
    gate = MetacognitiveGate(
        interrupt_authority=FailingAuthority(),
        rollback_manager=rollback_manager,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(metacognitive_accuracy=0.8, error_recovery=0.8),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.error is not None
    assert "telemetry bus offline" in decision.error
