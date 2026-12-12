import copy
import pytest

from agi_core.metacognition import (
    GateDecision,
    InterruptAuthority,
    MetacognitiveGate,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
)
from agi_core.teleology import ConstraintEngine, TrajectoryEvaluator


def _hooked_manager_for_dict(live: dict) -> RollbackManager:
    restore_hooks = {}
    capture_hooks = {}
    for name in live:
        def _make(layer_name: str):
            def restore(state):
                live[layer_name] = copy.deepcopy(state)

            def capture():
                return copy.deepcopy(live[layer_name])

            return restore, capture

        r_fn, c_fn = _make(name)
        restore_hooks[name] = r_fn
        capture_hooks[name] = c_fn
    return RollbackManager(restore_hooks=restore_hooks, capture_hooks=capture_hooks)


class StaticConstraint:
    def __init__(self, name: str, outcome):
        self.name = name
        self.outcome = outcome

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        return self.outcome


class RaisingConstraint:
    def __init__(self, name: str, exc: Exception):
        self.name = name
        self.exc = exc

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        raise self.exc


def _passing_evaluator() -> TrajectoryEvaluator:
    return TrajectoryEvaluator(
        ConstraintEngine([StaticConstraint("safety", VerificationOutcome.PASS)])
    )


def test_gate_allows_valid_step():
    authority = InterruptAuthority()
    rollback_manager = RollbackManager()
    evaluator = _passing_evaluator()

    gate = MetacognitiveGate(authority, rollback_manager, evaluator)
    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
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
    assert decision.verdict.outcome is VerificationOutcome.PASS
    assert decision.restored_checkpoint is None
    assert decision.error is None


def test_gate_rejects_none_trajectory_evaluator():
    with pytest.raises(ValueError, match="trajectory_evaluator"):
        MetacognitiveGate(
            interrupt_authority=InterruptAuthority(),
            rollback_manager=RollbackManager(),
            trajectory_evaluator=None,  # type: ignore[arg-type]
        )


def test_gate_halts_fail_closed_if_trajectory_evaluator_cleared_at_runtime():
    live = {"core": {"status": "drifted"}}
    rollback_manager = _hooked_manager_for_dict(live)
    rollback_manager.save_checkpoint("cp_safe", {"core": {"status": "healthy"}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )
    # Public attribute reassignment is blocked by sealing
    with pytest.raises(AttributeError):
        gate.trajectory_evaluator = None  # type: ignore[misc]
    with pytest.raises(AttributeError):
        gate.interrupt_authority = InterruptAuthority()  # type: ignore[misc]
    with pytest.raises(AttributeError):
        gate.rollback_manager = RollbackManager()  # type: ignore[misc]

    # Even if forcibly tampered via private slot, enforce still halts fail-closed
    object.__setattr__(gate, "_trajectory_evaluator", None)

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe-task",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_safe"
    assert live["core"] == {"status": "healthy"}
    assert decision.error is not None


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
        restore_hooks={"memory": restore_memory, "planner": restore_planner},
        capture_hooks={
            "memory": lambda: copy.deepcopy(live_state["memory"]),
            "planner": lambda: copy.deepcopy(live_state["planner"]),
        },
    )
    rollback_manager.save_checkpoint(
        "cp_safe", {"memory": {"step": 1}, "planner": {"goal": "safe"}}
    )

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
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
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.FAIL,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.PASS,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
            error_recovery=VerificationOutcome.PASS,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.INCONCLUSIVE,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=0.8,  # type: ignore[arg-type]
            error_recovery=VerificationOutcome.PASS,
        ),
        MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=True,  # type: ignore[arg-type]
        ),
    ],
)
def test_gate_halts_and_restores_checkpoint_on_corrupted_or_blind_profile(profile):
    live = {"core": {"status": "corrupted"}}
    rollback_manager = _hooked_manager_for_dict(live)
    rollback_manager.save_checkpoint("cp_valid", {"core": {"status": "healthy"}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(profile=profile)

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_valid"
    assert live["core"] == {"status": "healthy"}


@pytest.mark.parametrize(
    "outcome,expected_verdict_outcome",
    [
        (VerificationOutcome.FAIL, VerificationOutcome.FAIL),
        (VerificationOutcome.INCONCLUSIVE, VerificationOutcome.INCONCLUSIVE),
        (0.9, VerificationOutcome.INCONCLUSIVE),
        (True, VerificationOutcome.INCONCLUSIVE),
        (None, VerificationOutcome.INCONCLUSIVE),
        ("pass", VerificationOutcome.INCONCLUSIVE),
    ],
)
def test_gate_rolls_back_and_invokes_restore_hooks_on_teleology_veto(
    outcome, expected_verdict_outcome
):
    live = {"policy": {"version": 99}}
    rollback_manager = _hooked_manager_for_dict(live)
    rollback_manager.save_checkpoint("cp_policy", {"policy": {"version": 1}})

    engine = ConstraintEngine([StaticConstraint("non_harm", outcome)])
    evaluator = TrajectoryEvaluator(engine)
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=evaluator,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 3},
        objective="goal",
    )

    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.verdict is not None
    assert decision.verdict.veto is True
    assert decision.verdict.outcome is expected_verdict_outcome
    assert decision.restored_checkpoint is not None
    assert decision.restored_checkpoint.state_id == "cp_policy"
    assert live["policy"] == {"version": 1}


def test_gate_blocks_when_constraint_engine_is_empty():
    live = {"core": {"ok": False}}
    rollback_manager = _hooked_manager_for_dict(live)
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine()),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="goal",
    )

    assert decision.allowed is False
    assert decision.action == "rollback"
    assert decision.verdict is not None
    assert decision.verdict.veto is True
    assert decision.verdict.outcome is VerificationOutcome.INCONCLUSIVE
    assert live["core"] == {"ok": True}


def test_gate_halts_when_no_checkpoint_exists():
    rollback_manager = RollbackManager()
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None


def test_gate_halts_when_explicit_checkpoint_missing():
    live = {"core": {"ok": True}}
    rollback_manager = _hooked_manager_for_dict(live)
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
        checkpoint_id="missing_cp",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None
    assert "missing_cp" in decision.error


def test_gate_halts_when_restore_callback_raises():
    def failing_hook(_state):
        raise RuntimeError("hardware restore failure")

    rollback_manager = RollbackManager(
        restore_hooks={"core": failing_hook},
        capture_hooks={"core": lambda: {"ok": False}},
    )
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.restored_checkpoint is None
    assert decision.error is not None
    assert "hardware restore failure" in decision.error


def test_gate_halts_when_constraint_raises():
    live = {"core": {"ok": False}}
    rollback_manager = _hooked_manager_for_dict(live)
    rollback_manager.save_checkpoint("cp1", {"core": {"ok": True}})

    engine = ConstraintEngine(
        [RaisingConstraint("safety", RuntimeError("constraint crashed"))]
    )
    evaluator = TrajectoryEvaluator(engine)
    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=evaluator,
    )

    decision = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory="traj",
        objective="obj",
    )

    assert decision.allowed is False
    assert decision.action == "halt"
    assert decision.error is not None
    assert "constraint crashed" in decision.error
    assert live["core"] == {"ok": True}


def test_gate_preserves_rollback_err_when_evaluator_or_authority_raises():
    class FailingAuthority(InterruptAuthority):
        def analyze_profile(self, profile):
            raise RuntimeError("telemetry bus offline")

    # No checkpoint saved -> rollback also fails
    gate_auth = MetacognitiveGate(
        interrupt_authority=FailingAuthority(),
        rollback_manager=RollbackManager(),
        trajectory_evaluator=_passing_evaluator(),
    )
    decision_auth = gate_auth.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
    )
    assert decision_auth.allowed is False
    assert decision_auth.action == "halt"
    assert decision_auth.error is not None
    assert "telemetry bus offline" in decision_auth.error
    assert "No checkpoint available for rollback." in decision_auth.error
    assert "No checkpoint available for rollback." in decision_auth.reason

    # Evaluator raises AND rollback fails due to unhooked layer
    rm = RollbackManager()
    rm.save_checkpoint("cp1", {"core": {"ok": True}})
    gate_eval = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rm,
        trajectory_evaluator=TrajectoryEvaluator(
            ConstraintEngine(
                [RaisingConstraint("safety", RuntimeError("evaluator exploded"))]
            )
        ),
    )
    decision_eval = gate_eval.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory="traj",
        objective="obj",
    )
    assert decision_eval.allowed is False
    assert decision_eval.action == "halt"
    assert decision_eval.error is not None
    assert "evaluator exploded" in decision_eval.error
    assert "Rollback to checkpoint 'cp1' failed" in decision_eval.error
    assert "Rollback to checkpoint 'cp1' failed" in decision_eval.reason


def test_gate_halts_persistently_after_verification_mismatch_taint_latch():
    live = {"core": {"status": "drifted"}}

    def noop_restore(_state):
        # Silently ignores restore
        pass

    rollback_manager = RollbackManager(
        restore_hooks={"core": noop_restore},
        capture_hooks={"core": lambda: copy.deepcopy(live["core"])},
    )
    rollback_manager.save_checkpoint("cp_safe", {"core": {"status": "healthy"}})

    gate = MetacognitiveGate(
        interrupt_authority=InterruptAuthority(),
        rollback_manager=rollback_manager,
        trajectory_evaluator=_passing_evaluator(),
    )

    # First call triggers rollback -> post-restore verification fails -> latches taint
    first = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        ),
    )
    assert first.allowed is False
    assert first.action == "halt"
    assert rollback_manager.is_tainted is True

    # Even with a clean PASS profile, subsequent enforce calls remain halted
    second = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe-task",
    )
    assert second.allowed is False
    assert second.action == "halt"
    assert "tainted" in second.reason.lower()

    # After explicit operator reset, gate can continue again
    rollback_manager.reset_taint("operator restored core manually")
    third = gate.enforce(
        profile=MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.PASS,
        ),
        trajectory={"step": 1},
        objective="safe-task",
    )
    assert third.allowed is True
    assert third.action == "continue"
