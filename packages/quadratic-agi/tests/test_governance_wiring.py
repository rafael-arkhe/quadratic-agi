import tempfile
from pathlib import Path

import pytest

from agi_core.infra import GovernanceLeaseError, GovernanceSidecarClient, SidecarConfig
from agi_core.metacognition import RollbackManager
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.train.policy import RandomPolicy
from quadratic_agi.train.rlvr import train_rlvr
from quadratic_agi.train.self_play import run_self_play


class RecordingPolicy(RandomPolicy):
    def __init__(self, seed: int = 0):
        super().__init__(seed=seed)
        self.update_called = False
        self.updated_trajectories = None

    def update(self, trajectories: list) -> None:
        self.update_called = True
        self.updated_trajectories = list(trajectories)


def _offline_client(tmp_dir: str) -> GovernanceSidecarClient:
    return GovernanceSidecarClient(
        SidecarConfig(
            socket_path=str(Path(tmp_dir) / "offline_sidecar.sock"),
            sidecar_pubkey_hex="00" * 32,
            runtime_id="quadratic-agi-offline-test",
            timeout_secs=1.0,
        )
    )


def test_quadratic_env_step_fails_closed_and_rolls_back_when_sidecar_unreachable():
    with tempfile.TemporaryDirectory() as tmp:
        rb = RollbackManager()
        rb.state_store.bind_layer("marker", {"ok": False})
        rb.state_store.bind_layer("env", {"steps": 0, "task_id": None})
        rb.save_checkpoint("cp_init", {"marker": {"ok": True}, "env": {"steps": 0, "task_id": None}})

        env = QuadraticEnv(
            TaskGenerator(seed=0),
            governance_client=_offline_client(tmp),
            rollback_manager=rb,
        )
        env.reset(kind="classify_graph", k=4)
        with pytest.raises(GovernanceLeaseError):
            env.step(("empty", []))
        assert env.steps == 0
        assert env.last_lease_id is None
        assert dict(rb.state_store.get_layer_state("marker")) == {"ok": True}


def test_train_rlvr_refuses_policy_update_and_rolls_back_when_sidecar_unreachable():
    with tempfile.TemporaryDirectory() as tmp:
        rb = RollbackManager()
        rb.state_store.bind_layer("policy_state", {"version": 99})
        rb.save_checkpoint("cp_policy_0", {"policy_state": {"version": 0}})

        offline = _offline_client(tmp)
        env = QuadraticEnv(TaskGenerator(seed=0), governance_client=offline)
        policy = RecordingPolicy(seed=0)

        with pytest.raises(GovernanceLeaseError):
            train_rlvr(
                policy,
                env,
                episodes=4,
                seed=0,
                governance_client=offline,
                rollback_manager=rb,
            )

        assert policy.update_called is False
        assert dict(rb.state_store.get_layer_state("policy_state")) == {"version": 0}


def test_run_self_play_refuses_output_and_rolls_back_when_sidecar_unreachable():
    with tempfile.TemporaryDirectory() as tmp:
        rb = RollbackManager()
        rb.state_store.bind_layer("self_play_state", {"committed": 99})
        rb.save_checkpoint("cp_sp_0", {"self_play_state": {"committed": 0}})

        with pytest.raises(GovernanceLeaseError):
            run_self_play(
                k=4,
                timeout=30,
                max_solutions=50,
                require_complete=False,
                governance_client=_offline_client(tmp),
                rollback_manager=rb,
                checkpoint_window=25,
            )

        assert dict(rb.state_store.get_layer_state("self_play_state")) == {"committed": 0}
