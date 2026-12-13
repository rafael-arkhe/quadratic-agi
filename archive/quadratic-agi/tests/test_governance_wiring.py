"""Testes de fiação de governança via `arkhe_ann_py` e ponte IPC `bridge_worker`."""

import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    GovernanceError,
    GovernanceLeaseError,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
    verify_rsi_evidence,
)
from quadratic_agi.train.evidence import (
    RSI_STEP_DELTA_SCHEMA_VERSION,
    build_rsi_evidence_bundle,
)
from quadratic_agi.train.policy import RandomPolicy
from quadratic_agi.train.rlvr import rollout_episode, train_rlvr
from quadratic_agi.train.self_play import run_self_play


class RecordingPolicy(RandomPolicy):
    def __init__(self, seed: int = 0):
        super().__init__(seed=seed)
        self.update_called = False
        self.updated_trajectories = None

    def update(self, trajectories: list) -> None:
        self.update_called = True
        self.updated_trajectories = list(trajectories)


def _strict_offline_client(tmp_dir: str) -> CognitionBridgeClient:
    """Cliente configurado para falhar fechado quando o worker IPC não está disponível."""
    return CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="quadratic-agi-offline-test",
            runtime_dir=str(Path(tmp_dir) / "missing_arkhe_runtime"),
            wall_timeout_secs=1.0,
            allow_deterministic_fallback=False,
        )
    )


def _nominal_stub_client(tmp_dir: str, runtime_id: str) -> CognitionBridgeClient:
    """Cria um worker stub nominal local para testes offline da fiação de governança."""
    pkg_dir = Path(tmp_dir) / "arkhe_runtime"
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
    return CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id=runtime_id,
            python_bin=sys.executable,
            runtime_dir=tmp_dir,
            wall_timeout_secs=2.0,
            allow_deterministic_fallback=False,
        )
    )


def test_quadratic_env_step_fails_closed_and_rolls_back_when_bridge_unavailable():
    with tempfile.TemporaryDirectory() as tmp:
        rb = RollbackManager()
        rb.state_store.bind_layer("marker", {"ok": False})
        rb.state_store.bind_layer("env", {"steps": 0, "task_id": None})
        rb.save_checkpoint(
            "cp_init",
            {"marker": {"ok": True}, "env": {"steps": 0, "task_id": None}},
        )

        env = QuadraticEnv(
            TaskGenerator(seed=0),
            governance_client=_strict_offline_client(tmp),
            rollback_manager=rb,
        )
        env.reset(kind="classify_graph", k=3)
        with pytest.raises(GovernanceError):
            env.step(("empty", []))
        assert env.steps == 0
        assert env.last_lease_id is None
        assert dict(rb.state_store.get_layer_state("marker")) == {"ok": True}


def test_train_rlvr_refuses_policy_update_and_rolls_back_on_veto():
    with tempfile.TemporaryDirectory() as tmp:
        rb = RollbackManager()
        rb.state_store.bind_layer("policy_state", {"version": 99})
        rb.save_checkpoint("cp_policy_0", {"policy_state": {"version": 0}})

        client = _nominal_stub_client(tmp, "rlvr-veto-test")
        env = QuadraticEnv(TaskGenerator(seed=0), governance_client=client)
        policy = RecordingPolicy(seed=0)

        with pytest.raises(GovernanceLeaseError):
            train_rlvr(
                policy,
                env,
                episodes=4,
                seed=0,
                k_schedule=(3,),
                governance_client=client,
                rollback_manager=rb,
                profile=MetacognitiveProfile(
                    metacognitive_accuracy=VerificationOutcome.PASS,
                    error_recovery=VerificationOutcome.FAIL,
                ),
            )

        assert policy.update_called is False
        assert dict(rb.state_store.get_layer_state("policy_state")) == {"version": 0}


def test_run_self_play_refuses_output_and_rolls_back_on_constraint_veto():
    with tempfile.TemporaryDirectory() as tmp:
        rb = RollbackManager()
        rb.state_store.bind_layer("self_play_state", {"committed": 99})
        rb.save_checkpoint("cp_sp_0", {"self_play_state": {"committed": 0}})

        with pytest.raises(GovernanceLeaseError):
            run_self_play(
                k=3,
                timeout=15,
                max_solutions=20,
                require_complete=False,
                governance_client=_nominal_stub_client(tmp, "sp-veto-test"),
                rollback_manager=rb,
                checkpoint_window=10,
                constraint_outcomes={"teleology_integrity": VerificationOutcome.FAIL},
            )

        assert dict(rb.state_store.get_layer_state("self_play_state")) == {"committed": 0}


def test_rollout_episode_and_arkhe_ann_py_evidence_verification():
    with tempfile.TemporaryDirectory() as tmp:
        env = QuadraticEnv(
            TaskGenerator(seed=7),
            max_steps=4,
            governance_client=_nominal_stub_client(tmp, "rollout-evidence-test"),
        )
        policy = RandomPolicy(seed=7)

        rec = rollout_episode(policy, env, kind="classify_graph", k=3)
        assert rec["done"] is True
        assert rec["steps"] >= 1
        assert "observation" in rec and "final_observation" in rec

        bundle = build_rsi_evidence_bundle(
            [rec],
            dim=3,
            mode="test_rollout_episode",
            optimizer="random_policy",
        )
        assert bundle["schema_version"] == RSI_STEP_DELTA_SCHEMA_VERSION

        verified = verify_rsi_evidence(bundle)
        assert verified["accumulator_hash"] == bundle["final_accumulator_hash"]
        assert verified["winding_index"] == 1

        # Pacote adulterado deve ser rejeitado fail-closed por arkhe_ann_py
        tampered = json.loads(json.dumps(bundle))
        tampered["steps"][0]["payload"]["loss_e6"] += 500_000
        with pytest.raises(GovernanceLeaseError):
            verify_rsi_evidence(tampered)


def test_cognition_bridge_worker_isolated_stdin_stdout_ipc(monkeypatch):
    """Valida contrato JSON stdin/stdout e isolamento de ambiente do worker cognitivo."""
    monkeypatch.setenv("SECRET_HOST_API_KEY", "nao-deve-vazar-para-o-worker")

    with tempfile.TemporaryDirectory() as tmp:
        pkg_dir = Path(tmp) / "arkhe_runtime"
        pkg_dir.mkdir(parents=True)
        (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
        (pkg_dir / "bridge_worker.py").write_text(
            "\n".join(
                [
                    "import json, os, sys",
                    "req = json.loads(sys.stdin.read())",
                    "tel = req['telemetry']",
                    "out = {",
                    "    'anchor': 'NOMINAL_ACTIVE',",
                    "    'action': 'MAINTAIN_STEADY_STATE',",
                    "    'saturation': min(1.0, tel['cpu_usage'] / 100.0),",
                    "    'goal': req.get('external_goal') or 'MAINTAIN_STABILITY',",
                    "    'prediction_error': 0.01,",
                    "    'horizon': 2,",
                    "    'env_keys_seen': sorted(os.environ.keys()),",
                    "}",
                    "sys.stdout.write(json.dumps(out))",
                ]
            ),
            encoding="utf-8",
        )

        client = CognitionBridgeClient(
            CognitionBridgeConfig(
                runtime_id="ipc-isolation-test",
                python_bin=sys.executable,
                runtime_dir=tmp,
                allow_deterministic_fallback=False,
            )
        )
        decision = client.query_cognition(
            {
                "cpu_usage": 35.0,
                "network_latency": 15.0,
                "active_connections": 4.0,
                "memory_usage": 42.0,
            },
            external_goal="verify_isolation",
        )

        assert decision.fallback_used is False
        assert decision.anchor == "NOMINAL_ACTIVE"
        assert decision.action == "MAINTAIN_STEADY_STATE"
        assert decision.goal == "verify_isolation"
        assert "SECRET_HOST_API_KEY" not in decision.env_keys_seen
        assert "ARKHE_BRIDGE_CPU_LIMIT_SECS" in decision.env_keys_seen
