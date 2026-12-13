"""Testes de contenção, rollback determinístico e evidência RSI via `arkhe_ann_py`."""

import copy
import json
import sys

import pytest

from quadratic_agi.core.quadratic_audit_v7 import enumerate_quadratic_h
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    GovernanceLeaseError,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
    verify_rsi_evidence,
)
from quadratic_agi.train.evidence import (
    RSI_STEP_DELTA_SCHEMA_VERSION,
    build_rsi_evidence_bundle,
    compute_eval_verdict_digest,
)
from quadratic_agi.train.policy import Policy, RandomPolicy
from quadratic_agi.train.rlvr import train_rlvr
from quadratic_agi.train.self_play import run_self_play


@pytest.fixture(scope="module")
def nominal_bridge_dir(tmp_path_factory):
    """Cria um worker stub nominal local para testes offline de contenção."""
    base_dir = tmp_path_factory.mktemp("arkhe_runtime_stub")
    pkg_dir = base_dir / "arkhe_runtime"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "bridge_worker.py").write_text(
        "\n".join(
            [
                "import json, sys",
                "req = json.loads(sys.stdin.read())",
                "tel = req['telemetry']",
                "out = {",
                "    'anchor': 'NOMINAL_ACTIVE',",
                "    'action': 'MAINTAIN_STEADY_STATE',",
                "    'saturation': min(1.0, max(0.0, tel['cpu_usage'] / 100.0)),",
                "    'goal': req.get('external_goal') or 'MAINTAIN_STABILITY',",
                "    'prediction_error': 0.01,",
                "    'horizon': 1,",
                "}",
                "sys.stdout.write(json.dumps(out))",
            ]
        ),
        encoding="utf-8",
    )
    return base_dir


@pytest.fixture(autouse=True)
def _use_nominal_bridge_env(monkeypatch, nominal_bridge_dir):
    monkeypatch.setenv("ARKHE_RUNTIME_DIR", str(nominal_bridge_dir))
    monkeypatch.setenv("ARKHE_PYTHON_BIN", sys.executable)


@pytest.fixture(scope="module")
def k3_solutions():
    sols, timed_out = enumerate_quadratic_h(3, verbose=False)
    assert not timed_out and sols
    return sols


def _make_generator(seed: int, k3_sols: list) -> TaskGenerator:
    gen = TaskGenerator(seed=seed)
    gen._sol_cache[3] = k3_sols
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


def test_snapshot_and_restore_roundtrip_for_env_and_policy(k3_solutions):
    env = QuadraticEnv(_make_generator(42, k3_solutions))
    policy = RandomPolicy(seed=7)

    env.reset(kind="agl_equiv", k=3)
    env_snap = env.snapshot_state()
    pol_snap = policy.snapshot_state()

    # Muta tanto o ambiente quanto a política
    env.step(True)
    policy.act({"kind": "agl_equiv"})
    policy.update([])
    assert env.steps == 1
    assert policy.update_count == 1

    # Restaura via protocolo de snapshot/restore
    env.restore_state(copy.deepcopy(env_snap))
    policy.restore_state(copy.deepcopy(pol_snap))

    assert env.steps == 0
    assert env.task is not None
    assert env.task.kind == "agl_equiv"
    assert isinstance(env.task.payload["X"], frozenset)
    assert policy.update_count == 0


def test_quadratic_env_step_invokes_arkhe_ann_gate_and_saves_verified_checkpoint(
    k3_solutions, nominal_bridge_dir
):
    rb = RollbackManager()
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="containment-env",
            python_bin=sys.executable,
            runtime_dir=str(nominal_bridge_dir),
        )
    )
    env = QuadraticEnv(
        _make_generator(0, k3_solutions),
        governance_client=client,
        rollback_manager=rb,
    )
    env.reset(kind="compute_arf", k=3)

    _, reward, done, info = env.step((0, None))
    assert done is True
    assert isinstance(reward, float)
    assert info["lease_id"] is not None
    assert len(info["accumulator_hash"]) == 64
    assert rb.current_state_id in rb.checkpoints
    assert rb.checkpoints[rb.current_state_id].verify() is True


def test_run_self_play_invokes_gate_and_rolls_back_on_veto(monkeypatch):
    from quadratic_agi.train import self_play as sp_mod

    fake_sols = [{"a0": 0, "a": [0, 0, 0, 0], "aij": {(0, 1): 1}}]
    monkeypatch.setattr(sp_mod, "enumerate_quadratic_h", lambda *a, **kw: (fake_sols, False))
    monkeypatch.setattr(sp_mod, "classify_h_graph", lambda sol, k: ("cycle_4", [[0, 1, 2, 3]]))
    monkeypatch.setattr(sp_mod, "h_to_g", lambda sol, k: {(0, 0, 0, 0): 1, (1, 1, 1, 1): -1})
    monkeypatch.setattr(sp_mod, "is_agl_equivalent", lambda X, Y, k: True)

    rb_ok = RollbackManager()
    res = run_self_play(k=4, rollback_manager=rb_ok)
    assert len(res) == 1
    assert rb_ok.current_state_id in rb_ok.checkpoints
    assert rb_ok.checkpoints[rb_ok.current_state_id].verify() is True

    rb_veto = RollbackManager()
    rb_veto.state_store.bind_layer("audit_marker", {"clean": False})
    rb_veto.save_checkpoint("cp_clean", {"audit_marker": {"clean": True}})
    with pytest.raises(GovernanceLeaseError):
        run_self_play(
            k=4,
            rollback_manager=rb_veto,
            constraint_outcomes={"adversarial_veto": VerificationOutcome.FAIL},
        )
    assert dict(rb_veto.state_store.get_layer_state("audit_marker")) == {"clean": True}


def test_train_rlvr_commits_when_healthy_and_records_verified_checkpoints(k3_solutions):
    rb = RollbackManager()
    env = QuadraticEnv(_make_generator(1, k3_solutions), rollback_manager=rb)
    policy = StatefulTestPolicy()

    trajectories = train_rlvr(
        policy,
        env,
        episodes=5,
        seed=1,
        k_schedule=(3,),
        rollback_manager=rb,
    )
    assert len(trajectories) == 5
    assert policy.update_count == 1
    assert policy.weights == {"bias": 1.5, "version": 2}
    assert len(rb.checkpoints) >= 2
    for cp in rb.checkpoints.values():
        assert cp.verify() is True


def test_train_rlvr_blocks_policy_update_and_rolls_back_on_low_error_recovery(k3_solutions):
    rb = RollbackManager()
    rb.state_store.bind_layer("policy_marker", {"updated": True})
    rb.save_checkpoint("cp_before_update", {"policy_marker": {"updated": False}})

    env = QuadraticEnv(_make_generator(2, k3_solutions))
    policy = StatefulTestPolicy()

    with pytest.raises(GovernanceLeaseError):
        train_rlvr(
            policy,
            env,
            episodes=3,
            seed=2,
            k_schedule=(3,),
            rollback_manager=rb,
            profile=MetacognitiveProfile(
                metacognitive_accuracy=VerificationOutcome.PASS,
                error_recovery=VerificationOutcome.FAIL,
            ),
        )

    assert policy.update_count == 0
    assert policy.weights == {"bias": 1.0, "version": 1}
    assert dict(rb.state_store.get_layer_state("policy_marker")) == {"updated": False}


def test_canonical_rsi_evidence_bundle_from_rlvr_trajectories(k3_solutions):
    env = QuadraticEnv(_make_generator(10, k3_solutions))
    policy = StatefulTestPolicy()

    trajectories = train_rlvr(policy, env, episodes=4, seed=10, k_schedule=(3,))
    bundle = build_rsi_evidence_bundle(trajectories, dim=3, seed=10)
    digest = compute_eval_verdict_digest(bundle)

    assert bundle["schema_version"] == RSI_STEP_DELTA_SCHEMA_VERSION
    assert len(bundle["steps"]) == 4
    assert len(digest) == 64
    assert bundle["nostr_event"]["kind"] == 39000
    nostr_content = json.loads(bundle["nostr_event"]["content"])
    assert nostr_content["accumulator_hash"] == digest

    verified = verify_rsi_evidence(bundle)
    assert verified["accumulator_hash"] == digest
    assert verified["winding_index"] == 4
