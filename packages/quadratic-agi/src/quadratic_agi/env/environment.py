from __future__ import annotations

import math
import os
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from agi_core.infra import (
    GovernanceLeaseError,
    GovernanceSidecarClient,
    SidecarConfig,
    blake3_hex,
    build_rsi_evidence_bundle,
    canonical_json_bytes,
)
from agi_core.metacognition.interrupt import MetacognitiveProfile
from agi_core.metacognition.rollback import RollbackManager
from agi_core.orchestration.cost_model import Plan
from agi_core.orchestration.guarded_runtime import GuardedRuntime
from agi_core.teleology.constraint_engine import VerificationOutcome

from .tasks import Task, TaskGenerator
from .verifiers import verify


def _default_profile() -> MetacognitiveProfile:
    return MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )


def _default_constraints() -> Dict[str, VerificationOutcome]:
    return {"teleology_integrity": VerificationOutcome.PASS}


def _serialize_rng_state(state: Tuple[Any, ...]) -> Dict[str, Any]:
    version, internal_state, gauss_next = state
    return {
        "version": int(version),
        "internal_state": [int(x) for x in internal_state],
        "gauss_next": None if gauss_next is None else float(gauss_next),
    }


def _deserialize_rng_state(data: Dict[str, Any]) -> Tuple[Any, ...]:
    return (
        int(data["version"]),
        tuple(int(x) for x in data["internal_state"]),
        None if data["gauss_next"] is None else float(data["gauss_next"]),
    )


def _serialize_sol(sol: Dict[str, Any]) -> Dict[str, Any]:
    aij_serialized: Dict[str, int] = {}
    for (i, j), val in sorted(sol["aij"].items()):
        aij_serialized[f"{i},{j}"] = int(val)
    return {
        "a0": int(sol["a0"]),
        "a": [int(x) for x in sol["a"]],
        "aij": aij_serialized,
    }


def _deserialize_sol(data: Dict[str, Any]) -> Dict[str, Any]:
    aij: Dict[Tuple[int, int], int] = {}
    for key, val in data["aij"].items():
        i_str, j_str = key.split(",", 1)
        aij[(int(i_str), int(j_str))] = int(val)
    return {
        "a0": int(data["a0"]),
        "a": [int(x) for x in data["a"]],
        "aij": aij,
    }


def _serialize_task(task: Optional[Task]) -> Optional[Dict[str, Any]]:
    if task is None:
        return None
    if task.kind in ("classify_graph", "compute_arf"):
        payload: Dict[str, Any] = {
            "k": int(task.payload["k"]),
            "sol": _serialize_sol(task.payload["sol"]),
        }
        if task.kind == "classify_graph" and task.solution is not None:
            solution: Any = [str(task.solution[0]), list(task.solution[1])]
        elif task.kind == "compute_arf" and task.solution is not None:
            solution = [
                int(task.solution[0]),
                None if task.solution[1] is None else int(task.solution[1]),
            ]
        else:
            solution = task.solution
    elif task.kind == "agl_equiv":
        payload = {
            "k": int(task.payload["k"]),
            "X": [
                list(x) if isinstance(x, (tuple, list)) else int(x)
                for x in sorted(task.payload["X"])
            ],
            "Y": [
                list(y) if isinstance(y, (tuple, list)) else int(y)
                for y in sorted(task.payload["Y"])
            ],
        }
        solution = None if task.solution is None else bool(task.solution)
    else:
        payload = dict(task.payload)
        solution = task.solution

    return {
        "id": task.id,
        "kind": task.kind,
        "prompt": task.prompt,
        "payload": payload,
        "solution": solution,
        "metadata": dict(task.metadata),
    }


def _deserialize_task(data: Optional[Dict[str, Any]]) -> Optional[Task]:
    if data is None:
        return None
    kind = data["kind"]
    raw_payload = data["payload"]
    raw_solution = data["solution"]

    if kind in ("classify_graph", "compute_arf"):
        payload: Dict[str, Any] = {
            "k": int(raw_payload["k"]),
            "sol": _deserialize_sol(raw_payload["sol"]),
        }
        if kind == "classify_graph" and raw_solution is not None:
            solution: Any = (str(raw_solution[0]), list(raw_solution[1]))
        elif kind == "compute_arf" and raw_solution is not None:
            solution = (
                int(raw_solution[0]),
                None if raw_solution[1] is None else int(raw_solution[1]),
            )
        else:
            solution = raw_solution
    elif kind == "agl_equiv":
        payload = {
            "k": int(raw_payload["k"]),
            "X": frozenset(
                tuple(int(v) for v in x) if isinstance(x, (list, tuple)) else int(x)
                for x in raw_payload["X"]
            ),
            "Y": frozenset(
                tuple(int(v) for v in y) if isinstance(y, (list, tuple)) else int(y)
                for y in raw_payload["Y"]
            ),
        }
        solution = None if raw_solution is None else bool(raw_solution)
    else:
        payload = dict(raw_payload)
        solution = raw_solution

    return Task(
        id=str(data["id"]),
        kind=str(kind),
        prompt=str(data["prompt"]),
        payload=payload,
        solution=solution,
        metadata=dict(data.get("metadata", {})),
    )


class QuadraticEnv:
    """
    Algebraic reasoning environment implementing `RestorableLayer`, routing
    every `step` through in-process `GuardedRuntime` / `MetacognitiveGate` and,
    when configured, through the out-of-process `GovernanceSidecarClient`.
    """

    def __init__(
        self,
        task_generator: TaskGenerator,
        max_steps: int = 10,
        runtime: Optional[GuardedRuntime] = None,
        telemetry_provider: Optional[
            Callable[[Task, Any, float, int], MetacognitiveProfile]
        ] = None,
        *,
        governance_client: Optional[GovernanceSidecarClient] = None,
        rollback_manager: Optional[RollbackManager] = None,
        profile: Optional[MetacognitiveProfile] = None,
        constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
    ):
        self.task_generator = task_generator
        self.max_steps = max_steps
        self.task: Optional[Task] = None
        self.steps = 0
        self.last_reward: Optional[float] = None
        self.error_count = 0
        self.recovery_count = 0
        self.telemetry_provider = telemetry_provider
        self._layer_name = "env"
        self._state_store: Any = None
        self._checkpoint_seq = 0

        if governance_client is not None:
            self.governance_client: Optional[GovernanceSidecarClient] = governance_client
        elif os.environ.get("ARKHE_GOVERNANCE_SOCKET"):
            self.governance_client = GovernanceSidecarClient(
                SidecarConfig.from_env(runtime_id="quadratic-agi-env")
            )
        else:
            self.governance_client = None

        self.runtime = (
            runtime
            if runtime is not None
            else GuardedRuntime(rollback_manager=rollback_manager)
        )
        self.rollback_manager = (
            rollback_manager
            if rollback_manager is not None
            else self.runtime.rollback_manager
        )
        if not self.rollback_manager.state_store.is_bound("env"):
            self.rollback_manager.state_store.bind_layer(
                "env", {"steps": 0, "task_id": None}
            )
        self.runtime.register_layer("env", self)

        self._profile = profile or _default_profile()
        self._constraint_outcomes = (
            dict(constraint_outcomes)
            if constraint_outcomes is not None
            else _default_constraints()
        )
        self.last_lease_id: Optional[str] = None

    @property
    def layer_name(self) -> str:
        return self._layer_name

    def bind_store(self, store: Any) -> None:
        if not store.is_bound(self._layer_name):
            store.bind_layer(self._layer_name)
        self._state_store = store

    def read_state(self) -> Any:
        if (
            self._state_store is not None
            and self._state_store.active_snapshot is not None
        ):
            return self._state_store.get_layer_state(self._layer_name)
        return self.snapshot_state()

    def snapshot_state(self) -> Dict[str, Any]:
        """Returns a deterministic, JSON-serializable snapshot of environment state."""
        last_reward = self.last_reward
        if last_reward is not None and not math.isfinite(last_reward):
            raise ValueError("Cannot snapshot non-finite last_reward.")
        return {
            "max_steps": int(self.max_steps),
            "steps": int(self.steps),
            "last_reward": last_reward,
            "error_count": int(self.error_count),
            "recovery_count": int(self.recovery_count),
            "task": _serialize_task(self.task),
            "rng_state": _serialize_rng_state(self.task_generator.rng.getstate()),
        }

    def restore_state(self, state: Any) -> None:
        """Restores environment state from a verified checkpoint (RestorableLayer)."""
        if not isinstance(state, dict):
            raise TypeError("QuadraticEnv.restore_state expects a dict snapshot.")
        if "max_steps" in state:
            self.max_steps = int(state["max_steps"])
        self.steps = int(state.get("steps", 0))
        if "last_reward" in state:
            self.last_reward = state.get("last_reward")
        if "error_count" in state:
            self.error_count = int(state.get("error_count", 0))
        if "recovery_count" in state:
            self.recovery_count = int(state.get("recovery_count", 0))
        if "task" in state:
            self.task = _deserialize_task(state.get("task"))
        rng_state = state.get("rng_state")
        if rng_state is not None:
            self.task_generator.rng.setstate(_deserialize_rng_state(rng_state))

    def _save_env_checkpoint(self) -> str:
        self._checkpoint_seq += 1
        cp_id = f"env_cp_{self._checkpoint_seq}"
        layers: Dict[str, Any] = {}
        if (
            self.rollback_manager.current_state_id
            and self.rollback_manager.current_state_id
            in self.rollback_manager.checkpoints
        ):
            prev = self.rollback_manager.checkpoints[
                self.rollback_manager.current_state_id
            ].layer_states
            for lname, lval in prev.items():
                layers[lname] = lval
        layers["env"] = {
            "steps": self.steps,
            "task_id": self.task.id if self.task is not None else None,
        }
        self.rollback_manager.save_checkpoint(cp_id, layers)
        return cp_id

    def _compute_step_profile(
        self, task: Task, action: Any, reward: float, step_num: int
    ) -> MetacognitiveProfile:
        if self.telemetry_provider is not None:
            return self.telemetry_provider(task, action, reward, step_num)

        if not isinstance(reward, (int, float)) or isinstance(reward, bool):
            return MetacognitiveProfile(
                metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
                error_recovery=VerificationOutcome.INCONCLUSIVE,
            )
        if not math.isfinite(float(reward)):
            return MetacognitiveProfile(
                metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
                error_recovery=VerificationOutcome.INCONCLUSIVE,
            )

        in_bounds = 0.0 <= float(reward) <= 1.0 and step_num <= self.max_steps
        ma = (
            VerificationOutcome.PASS
            if (in_bounds and task.solution is not None)
            else VerificationOutcome.FAIL
        )
        er = VerificationOutcome.PASS if in_bounds else VerificationOutcome.FAIL
        return MetacognitiveProfile(
            metacognitive_accuracy=ma,
            error_recovery=er,
        )

    def reset(self, kind: str = "classify_graph", k: int = 4) -> Dict[str, Any]:
        self.task = self.task_generator.generate(kind, k)
        self.steps = 0
        if self.governance_client is not None:
            self._save_env_checkpoint()
        return {"prompt": self.task.prompt, "kind": self.task.kind}

    def step(
        self,
        action: Any,
        *,
        runtime: Optional[GuardedRuntime] = None,
        profile: Optional[MetacognitiveProfile] = None,
        constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
    ) -> Tuple[Dict, float, bool, Dict]:
        if self.task is None:
            raise RuntimeError("Environment not reset")

        active_runtime = runtime if runtime is not None else self.runtime
        active_task = self.task
        pre_snapshot = self.snapshot_state()
        pre_sidecar_cp_id = (
            self.rollback_manager.current_state_id or self._save_env_checkpoint()
            if self.governance_client is not None
            else None
        )

        def _execute_step() -> Tuple[float, int]:
            self.steps += 1
            reward = verify(active_task, action)
            prev_reward = self.last_reward
            if (
                isinstance(reward, (int, float))
                and not isinstance(reward, bool)
                and math.isfinite(float(reward))
            ):
                if float(reward) == 0.0:
                    self.error_count += 1
                elif prev_reward == 0.0 and float(reward) > 0.0:
                    self.recovery_count += 1
            self.last_reward = (
                float(reward)
                if isinstance(reward, (int, float)) and not isinstance(reward, bool)
                else None
            )
            return reward, self.steps

        def _collect_telemetry(
            step_out: Tuple[float, int],
        ) -> Tuple[MetacognitiveProfile, Dict[str, Any]]:
            reward, step_num = step_out
            step_profile = (
                profile
                if profile is not None
                else self._compute_step_profile(active_task, action, reward, step_num)
            )
            trajectory = {
                "task_id": active_task.id,
                "kind": active_task.kind,
                "step": step_num,
                "max_steps": self.max_steps,
                "reward": reward,
                "error_count": self.error_count,
                "recovery_count": self.recovery_count,
            }
            return step_profile, trajectory

        guarded = active_runtime.execute_guarded(
            operation=_execute_step,
            telemetry_fn=_collect_telemetry,
            objective=f"quadratic_env:{active_task.kind}",
            plan=Plan(
                name=f"env_step:{active_task.kind}",
                operations=1,
                energy_cost=0.0,
                expected_mfu=0.0,
            ),
        )

        reward_val = 0.0
        if guarded.result is not None:
            raw_reward = guarded.result[0]
            if (
                isinstance(raw_reward, (int, float))
                and not isinstance(raw_reward, bool)
                and math.isfinite(float(raw_reward))
            ):
                reward_val = float(raw_reward)

        done = True
        info: Dict[str, Any] = {
            "task_id": active_task.id,
            "solution": active_task.solution,
            "checkpoint_id": guarded.checkpoint_id,
            "gate_decision": guarded.decision,
            "containment_triggered": not guarded.decision.allowed,
        }

        if self.governance_client is not None and guarded.decision.allowed:
            checkpoint_id = pre_sidecar_cp_id or self._save_env_checkpoint()
            checkpoint_digest = blake3_hex(
                canonical_json_bytes(
                    {
                        "checkpoint_id": checkpoint_id,
                        "reward_e6": int(round(reward_val * 1_000_000)),
                        "steps": self.steps,
                        "task_id": active_task.id,
                    }
                )
            )
            evidence_bundle = build_rsi_evidence_bundle(
                [
                    {
                        "effective_rank": 1.0,
                        "entropy": 0.5,
                        "grad_norm": 0.0,
                        "loss": max(0.0, 1.0 - float(reward_val)),
                        "purity": 1.0,
                        "visibility": 1.0,
                        "s_measure": 1.0,
                        "param_delta_hash": checkpoint_digest,
                    }
                ],
                dim=4,
                mode=f"quadratic_env:{active_task.kind}",
                optimizer="env_step",
                signing_key=self.governance_client.config.telemetry_signing_key_hex,
            )
            try:
                lease = self.governance_client.request_gate_lease(
                    checkpoint_digest=checkpoint_digest,
                    profile=profile or self._profile,
                    constraint_outcomes=(
                        constraint_outcomes
                        if constraint_outcomes is not None
                        else self._constraint_outcomes
                    ),
                    evidence_bundle=evidence_bundle,
                    rollback_manager=self.rollback_manager,
                    checkpoint_id=checkpoint_id,
                )
            except GovernanceLeaseError:
                self.restore_state(pre_snapshot)
                raise

            self.last_lease_id = lease.lease_id
            self._save_env_checkpoint()
            info["lease_id"] = lease.lease_id
            info["ledger_entry_hash"] = lease.ledger_entry_hash

        return {}, reward_val, done, info
