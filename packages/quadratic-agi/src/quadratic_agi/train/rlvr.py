from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union
import random

from ..env.environment import QuadraticEnv
from ..env.tasks import DEFAULT_TASK_KINDS
from .attestation import attest_evaluation_summary
from .policy import Policy

KSchedule = Union[Sequence[int], Callable[[int, int], int]]


def _resolve_k(k_schedule: KSchedule, episode: int, episodes: int) -> int:
    if callable(k_schedule):
        return int(k_schedule(episode, episodes))
    if not k_schedule:
        raise ValueError("k_schedule não pode ser vazio")
    if episodes <= 1:
        return int(k_schedule[-1])
    progress = max(0.0, min(0.999999, episode / float(episodes)))
    idx = int(progress * len(k_schedule))
    return int(k_schedule[idx])


def rollout_episode(
    policy: Policy,
    env: QuadraticEnv,
    *,
    kind: str,
    k: int,
    greedy: bool = False,
) -> Dict[str, Any]:
    obs = env.reset(kind=kind, k=k)
    initial_obs = obs
    done = False
    reward = 0.0
    info: Dict[str, Any] = {}
    steps_trace: List[Dict[str, Any]] = []

    while not done:
        if greedy:
            try:
                action = policy.act(obs, greedy=True)  # type: ignore[call-arg]
            except TypeError:
                action = policy.act(obs)
        else:
            action = policy.act(obs)
        next_obs, step_reward, done, info = env.step(action)
        steps_trace.append(
            {
                "step": next_obs.get("step", len(steps_trace) + 1),
                "observation": obs,
                "action": action,
                "reward": step_reward,
                "done": done,
            }
        )
        reward += step_reward
        obs = next_obs

    return {
        "kind": kind,
        "k": k,
        "observation": initial_obs,
        "final_observation": obs,
        "action": steps_trace[-1]["action"] if steps_trace else None,
        "trajectory": steps_trace,
        "steps": len(steps_trace),
        "reward": reward,
        "info": info,
    }


def evaluate_policy(
    policy: Policy,
    env: QuadraticEnv,
    *,
    episodes: int = 90,
    k_values: Sequence[int] = (2, 3, 4),
    kinds: Sequence[str] = DEFAULT_TASK_KINDS,
    seed: int = 1000,
    greedy: bool = True,
) -> Dict[str, Any]:
    rng = random.Random(seed)
    rewards: List[float] = []
    steps_list: List[int] = []
    per_kind: Dict[str, List[float]] = {knd: [] for knd in kinds}

    for _ in range(episodes):
        kind = rng.choice(list(kinds))
        k = int(rng.choice(list(k_values)))
        ep_rec = rollout_episode(policy, env, kind=kind, k=k, greedy=greedy)
        r = float(ep_rec["reward"])
        rewards.append(r)
        steps_list.append(int(ep_rec["steps"]))
        per_kind[kind].append(r)

    solved = sum(1 for r in rewards if r >= 1.0)
    mean_reward = sum(rewards) / len(rewards) if rewards else 0.0
    mean_steps = sum(steps_list) / len(steps_list) if steps_list else 0.0
    per_kind_mean = {
        knd: (sum(vals) / len(vals) if vals else 0.0)
        for knd, vals in per_kind.items()
    }
    return {
        "episodes": episodes,
        "solved_episodes": solved,
        "mean_reward": mean_reward,
        "mean_steps": mean_steps,
        "per_kind_mean_reward": per_kind_mean,
        "k_values": list(k_values),
        "seed": seed,
        "verified": mean_reward > 0.0,
    }


def train_rlvr(
    policy: Policy,
    env: QuadraticEnv,
    episodes: int = 300,
    seed: int = 0,
    *,
    batch_size: int = 16,
    k_schedule: KSchedule = (2, 3, 4),
    kinds: Sequence[str] = DEFAULT_TASK_KINDS,
    attestation_keypair: Optional[Tuple[bytes, bytes]] = None,
    trusted_keys: Optional[Sequence[bytes]] = None,
    checkpoint_name: str = "quadratic-rlvr-checkpoint",
    tree_commit: str = "0" * 40,
) -> List[Dict[str, Any]]:
    if batch_size < 1:
        raise ValueError("batch_size deve ser >= 1")

    rng = random.Random(seed)
    trajectories: List[Dict[str, Any]] = []
    batch: List[Dict[str, Any]] = []

    for ep in range(episodes):
        kind = rng.choice(list(kinds))
        k = _resolve_k(k_schedule, ep, episodes)
        ep_rec = rollout_episode(policy, env, kind=kind, k=k, greedy=False)
        ep_rec["episode"] = ep
        trajectories.append(ep_rec)
        batch.append(ep_rec)

        if len(batch) >= batch_size:
            policy.update(batch)
            batch = []

    if batch:
        policy.update(batch)

    if attestation_keypair is not None and trajectories:
        public_key, secret_key = attestation_keypair
        solved = sum(1 for t in trajectories if float(t["reward"]) >= 1.0)
        summary = {
            "episodes": len(trajectories),
            "solved_episodes": solved,
            "mean_reward": sum(float(t["reward"]) for t in trajectories)
            / len(trajectories),
            "seed": seed,
            "verified": solved > 0,
        }
        signed, decision = attest_evaluation_summary(
            summary,
            secret_key=secret_key,
            public_key=public_key,
            trusted_keys=trusted_keys,
            name=checkpoint_name,
            tree_commit=tree_commit,
        )
        trajectories[-1]["attestation"] = signed
        trajectories[-1]["attestation_decision"] = decision

    return trajectories
