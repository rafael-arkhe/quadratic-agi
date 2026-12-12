from __future__ import annotations

import math
import random
from typing import Any, Callable, Dict, List, Optional

from agi_core.metacognition.interrupt import MetacognitiveProfile
from agi_core.orchestration.cost_model import Plan
from agi_core.orchestration.guarded_runtime import GuardedRuntime
from agi_core.teleology.constraint_engine import VerificationOutcome

from ..env.environment import QuadraticEnv
from .policy import Policy


def _compute_rlvr_profile(
    trajectories: List[Dict[str, Any]],
    *,
    containment_halts: int,
    non_finite_rewards: int,
) -> MetacognitiveProfile:
    if not trajectories:
        return MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
            error_recovery=VerificationOutcome.INCONCLUSIVE,
        )
    if non_finite_rewards > 0:
        return MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.INCONCLUSIVE,
            error_recovery=VerificationOutcome.INCONCLUSIVE,
        )
    if containment_halts > 0:
        return MetacognitiveProfile(
            metacognitive_accuracy=VerificationOutcome.FAIL,
            error_recovery=VerificationOutcome.FAIL,
        )
    return MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )


def train_rlvr(
    policy: Policy,
    env: QuadraticEnv,
    episodes: int = 1000,
    seed: int = 0,
    *,
    runtime: Optional[GuardedRuntime] = None,
    telemetry_hook: Optional[
        Callable[[List[Dict[str, Any]], Dict[str, Any]], MetacognitiveProfile]
    ] = None,
) -> List[Dict]:
    active_runtime = runtime if runtime is not None else env.runtime
    active_runtime.register_layer("env", env)
    active_runtime.register_layer("policy", policy)

    rng = random.Random(seed)
    kinds = ["classify_graph", "compute_arf", "agl_equiv"]
    trajectories: List[Dict[str, Any]] = []
    containment_halts = 0
    non_finite_rewards = 0
    recovery_transitions = 0
    prev_failed = False

    for ep in range(episodes):
        kind = rng.choice(kinds)
        obs = env.reset(kind=kind, k=4)
        action = policy.act(obs)
        _, reward, done, info = env.step(action, runtime=active_runtime)

        decision = info.get("gate_decision")
        if not isinstance(reward, (int, float)) or isinstance(reward, bool) or not math.isfinite(float(reward)):
            non_finite_rewards += 1
        else:
            if float(reward) == 0.0:
                prev_failed = True
            elif prev_failed and float(reward) > 0.0:
                recovery_transitions += 1
                prev_failed = False

        trajectories.append(
            {
                "episode": ep,
                "kind": kind,
                "observation": obs,
                "action": action,
                "reward": reward,
                "info": info,
            }
        )

        if decision is not None and not decision.allowed:
            containment_halts += 1
            if decision.action == "halt":
                return trajectories

    finite_rewards = [
        float(t["reward"])
        for t in trajectories
        if isinstance(t["reward"], (int, float))
        and not isinstance(t["reward"], bool)
        and math.isfinite(float(t["reward"]))
    ]
    mean_reward = (
        sum(finite_rewards) / len(finite_rewards) if finite_rewards else 0.0
    )

    trajectory_summary: Dict[str, Any] = {
        "episodes": len(trajectories),
        "seed": int(seed),
        "mean_reward": mean_reward,
        "containment_halts": containment_halts,
        "non_finite_rewards": non_finite_rewards,
        "recovery_transitions": recovery_transitions,
    }

    try:
        if telemetry_hook is not None:
            profile = telemetry_hook(trajectories, trajectory_summary)
        else:
            profile = _compute_rlvr_profile(
                trajectories,
                containment_halts=containment_halts,
                non_finite_rewards=non_finite_rewards,
            )
    except Exception as exc:
        cp_id = active_runtime.checkpoint()
        active_runtime._rollback_fail_closed(
            cp_id,
            f"Fail-closed halt: RLVR telemetry_hook raised an error: {exc}",
            error=str(exc),
            action="halt",
        )
        return trajectories

    active_runtime.guard_commit(
        profile=profile,
        trajectory=trajectory_summary,
        objective="rlvr_policy_update",
        commit_fn=lambda: policy.update(trajectories),
        plan=Plan(
            name="rlvr_policy_update",
            operations=max(1, len(trajectories)),
            energy_cost=0.0,
            expected_mfu=0.0,
        ),
    )
    return trajectories
