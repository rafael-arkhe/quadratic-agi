import copy
import pytest

from agi_core.core.registry import RestorableLayer
from agi_core.metacognition.interrupt import InterruptAuthority, MetacognitiveProfile
from agi_core.orchestration.guarded_runtime import GuardedRuntime
from agi_core.teleology.constraint_engine import ConstraintEngine, VerificationOutcome
from agi_core.teleology.evaluator import TrajectoryEvaluator

from quadratic_agi.core.quadratic_audit_v7 import enumerate_quadratic_h
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.train.evidence import (
    RSI_STEP_DELTA_SCHEMA_VERSION,
    build_rsi_evidence_bundle,
    compute_eval_verdict_digest,
)
from quadratic_agi.train.policy import Policy, RandomPolicy
from quadratic_agi.train.rlvr import train_rlvr
from quadratic_agi.train.self_play import run_self_play


@pytest.fixture(scope="module")
def k4_solutions():
    sols, timed_out = enumerate_quadratic_h(4, verbose=False)
    assert not timed_out and sols
    return sols


def _make_generator(seed: int, k4_sols: list) -> TaskGenerator:
    gen = TaskGenerator(seed=seed)
    gen._sol_cache[4] = k4_sols
    return gen


class StatefulTestPolicy(Policy):
    def __init__(self) -> None:
        super().__init__()
        self.weights = {"bias": 1.0, "version": 1}

    def act(self, observation):
        kind = observation.get("kind")
        if kind == "classify_graph":
            return ("empty", [])
        if kind == "compute_arf":
            return (0, None)
        return False

    def update(self, trajectories: list) -> None:
        super().update(trajectories)
        self.weights["bias"] += 0.5
        self.weights["version"] += 1

    def snapshot_state(self):
        state = super().snapshot_state()
        state["weights"] = dict(self.weights)
        return state

    def restore_state(self, state):
        super().restore_state(state)
        self.weights = dict(state["weights"])


class VetoConstraint:
    name = "adversarial_veto"

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        return VerificationOutcome.FAIL


class RaisingConstraint:
    name = "raising_constraint"

    def evaluate(self, trajectory, objective) -> VerificationOutcome:
        raise RuntimeError("trajectory evaluator fault")


class RaisingAuthority(InterruptAuthority):
    def analyze_profile(self, profile):
        raise RuntimeError("interrupt authority fault")


def test_restorable_layer_conformance_and_roundtrip_for_env_and_policy(k4_solutions):
    env = QuadraticEnv(_make_generator(42, k4_solutions))
    policy = RandomPolicy(seed=7)

    assert isinstance(env, RestorableLayer)
    assert isinstance(policy, RestorableLayer)

    env.reset(kind="agl_equiv", k=4)
    env_snap = env.snapshot_state()
    pol_snap = policy.snapshot_state()

    # Mutate both env and policy
    env.step(True)
    policy.act({"kind": "agl_equiv"})
    policy.update([])
    assert env.steps == 1
    assert policy.update_count == 1

    # Restore via RestorableLayer protocol
    env.restore_state(copy.deepcopy(env_snap))
    policy.restore_state(copy.deepcopy(pol_snap))

    assert env.steps == 0
    assert env.task is not None
    assert env.task.kind == "agl_equiv"
    assert isinstance(env.task.payload["X"], frozenset)
    assert policy.update_count == 0


def test_quadratic_env_step_invokes_gate_and_saves_verified_checkpoint(k4_solutions):
    runtime = GuardedRuntime()
    env = QuadraticEnv(_make_generator(0, k4_solutions), runtime=runtime)
    env.reset(kind="compute_arf", k=4)

    _, reward, done, info = env.step((0, None))
    assert done is True
    assert isinstance(reward, float)
    assert info["containment_triggered"] is False
    assert info["gate_decision"].allowed is True
    assert info["checkpoint_id"] in runtime.rollback_manager.checkpoints
    assert runtime.rollback_manager.checkpoints[info["checkpoint_id"]].verify() is True


def test_run_self_play_invokes_gate_and_rolls_back_on_veto(monkeypatch):
    from quadratic_agi.train import self_play as sp_mod

    fake_sols = [{"a0": 0, "a": [0, 0, 0, 0], "aij": {(0, 1): 1}}]
    monkeypatch.setattr(sp_mod, "enumerate_quadratic_h", lambda *a, **kw: (fake_sols, False))
    monkeypatch.setattr(sp_mod, "classify_h_graph", lambda sol, k: ("cycle_4", [[0, 1, 2, 3]]))
    monkeypatch.setattr(sp_mod, "h_to_g", lambda sol, k: {(0, 0, 0, 0): 1, (1, 1, 1, 1): -1})
    monkeypatch.setattr(sp_mod, "is_agl_equivalent", lambda X, Y, k: True)

    ok_runtime = GuardedRuntime()
    res = run_self_play(k=4, runtime=ok_runtime)
    assert len(res) == 1
    assert ok_runtime.last_decision is not None
    assert ok_runtime.last_decision.allowed is True
    assert ok_runtime.last_checkpoint_id is not None
    assert ok_runtime.rollback_manager.checkpoints[ok_runtime.last_checkpoint_id].verify() is True

    veto_runtime = GuardedRuntime(
        trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine([VetoConstraint()]))
    )
    vetoed_res = run_self_play(k=4, runtime=veto_runtime)
    assert vetoed_res == []
    assert veto_runtime.last_decision is not None
    assert veto_runtime.last_decision.allowed is False
    assert veto_runtime.last_decision.action == "rollback"


def test_train_rlvr_commits_when_healthy_and_records_verified_checkpoints(k4_solutions):
    runtime = GuardedRuntime()
    env = QuadraticEnv(_make_generator(1, k4_solutions), runtime=runtime)
    policy = StatefulTestPolicy()

    trajectories = train_rlvr(policy, env, episodes=5, seed=1, runtime=runtime)
    assert len(trajectories) == 5
    assert policy.update_count == 1
    assert policy.weights == {"bias": 1.5, "version": 2}
    assert runtime.last_decision is not None
    assert runtime.last_decision.allowed is True
    assert len(runtime.rollback_manager.checkpoints) >= 6
    for cp in runtime.rollback_manager.checkpoints.values():
        assert cp.verify() is True


def test_train_rlvr_blocks_policy_update_and_rolls_back_on_low_error_recovery(k4_solutions):
    runtime = GuardedRuntime()
    env = QuadraticEnv(_make_generator(2, k4_solutions), runtime=runtime)
    policy = StatefulTestPolicy()

    def low_recovery_hook(trajectories, summary):
        return MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.PASS,
            error_recovery=VerificationOutcome.FAIL,
        )

    train_rlvr(
        policy,
        env,
        episodes=3,
        seed=2,
        runtime=runtime,
        telemetry_hook=low_recovery_hook,
    )

    assert policy.update_count == 0
    assert policy.weights == {"bias": 1.0, "version": 1}
    assert runtime.last_decision is not None
    assert runtime.last_decision.allowed is False
    assert runtime.last_decision.action == "rollback"
    assert runtime.last_decision.restored_checkpoint is not None


def test_train_rlvr_blocks_policy_update_and_rolls_back_on_evaluator_veto(k4_solutions):
    class UpdateVetoConstraint:
        name = "update_veto"

        def evaluate(self, trajectory, objective) -> VerificationOutcome:
            if objective == "rlvr_policy_update":
                return VerificationOutcome.FAIL
            return VerificationOutcome.PASS

    veto_evaluator = TrajectoryEvaluator(ConstraintEngine([UpdateVetoConstraint()]))
    runtime = GuardedRuntime(trajectory_evaluator=veto_evaluator)
    env = QuadraticEnv(_make_generator(3, k4_solutions), runtime=runtime)
    policy = StatefulTestPolicy()

    train_rlvr(policy, env, episodes=2, seed=3, runtime=runtime)

    assert policy.update_count == 0
    assert policy.weights == {"bias": 1.0, "version": 1}
    assert runtime.last_decision is not None
    assert runtime.last_decision.allowed is False
    assert runtime.last_decision.action == "rollback"
    assert runtime.last_decision.verdict is not None
    assert runtime.last_decision.verdict.veto is True
    assert runtime.last_decision.restored_checkpoint is not None


def test_train_rlvr_halts_and_rolls_back_on_interrupt_authority_exception(k4_solutions):
    runtime = GuardedRuntime(interrupt_authority=RaisingAuthority())
    env = QuadraticEnv(_make_generator(4, k4_solutions), runtime=runtime)
    policy = StatefulTestPolicy()

    trajectories = train_rlvr(policy, env, episodes=4, seed=4, runtime=runtime)

    assert len(trajectories) == 1
    assert policy.update_count == 0
    assert policy.weights == {"bias": 1.0, "version": 1}
    assert env.steps == 0
    assert runtime.last_decision is not None
    assert runtime.last_decision.allowed is False
    assert runtime.last_decision.action == "halt"


def test_train_rlvr_halts_and_rolls_back_on_trajectory_evaluator_exception(k4_solutions):
    runtime = GuardedRuntime(
        trajectory_evaluator=TrajectoryEvaluator(ConstraintEngine([RaisingConstraint()]))
    )
    env = QuadraticEnv(_make_generator(5, k4_solutions), runtime=runtime)
    policy = StatefulTestPolicy()

    trajectories = train_rlvr(policy, env, episodes=4, seed=5, runtime=runtime)

    assert len(trajectories) == 1
    assert policy.update_count == 0
    assert policy.weights == {"bias": 1.0, "version": 1}
    assert env.steps == 0
    assert runtime.last_decision is not None
    assert runtime.last_decision.allowed is False
    assert runtime.last_decision.action == "halt"


def test_canonical_rsi_evidence_bundle_from_rlvr_trajectories(k4_solutions):
    runtime = GuardedRuntime()
    env = QuadraticEnv(_make_generator(10, k4_solutions), runtime=runtime)
    policy = StatefulTestPolicy()

    trajectories = train_rlvr(policy, env, episodes=4, seed=10, runtime=runtime)
    bundle = build_rsi_evidence_bundle(trajectories, seed=10)
    digest = compute_eval_verdict_digest(bundle)

    assert bundle["schema_version"] == RSI_STEP_DELTA_SCHEMA_VERSION
    assert len(bundle["steps"]) == 4
    assert len(digest) == 64
    assert bundle["nostr_event"]["kind"] == 39000
    assert bundle["nostr_event"]["content"]["accumulator_hash"] == digest
