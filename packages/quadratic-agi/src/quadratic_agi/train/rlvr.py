from dataclasses import dataclass
import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..env.environment import QuadraticEnv
from ..env.tasks import Task
from .policy import NeuralPolicy, Policy

DEFAULT_KINDS: Tuple[str, ...] = ("classify_graph", "compute_arf", "agl_equiv")


@dataclass
class GRPOConfig:
    group_size: int = 4
    clip_eps: float = 0.2
    kl_coef: float = 0.04
    update_epochs: int = 2
    max_grad_norm: float = 1.0
    dims: Tuple[int, ...] = (4,)
    kinds: Tuple[str, ...] = DEFAULT_KINDS


def compute_group_advantages(
    rewards: Sequence[float],
    eps: float = 1e-8,
) -> List[float]:
    """Calcula vantagens relativas ao grupo: A_i = (r_i - média) / (desvio + eps)."""
    if not rewards:
        return []
    mean_r = sum(rewards) / len(rewards)
    var_r = sum((r - mean_r) ** 2 for r in rewards) / len(rewards)
    std_r = math.sqrt(var_r)
    if std_r < eps:
        return [0.0 for _ in rewards]
    return [(r - mean_r) / (std_r + eps) for r in rewards]


def rollout_episode(
    policy: Policy,
    env: QuadraticEnv,
    task: Task,
    deterministic: bool = False,
) -> Dict[str, Any]:
    """Executa um episódio multipasso completo no QuadraticEnv para uma tarefa."""
    k = int(task.payload.get("k", 4))
    obs = env.reset(kind=task.kind, k=k, task=task)
    transitions: List[Dict[str, Any]] = []
    done = False
    reward = 0.0
    info: Dict[str, Any] = {}

    while not done:
        if isinstance(policy, NeuralPolicy):
            action, action_idx, log_prob, _ = policy.act_with_log_prob(
                obs, deterministic=deterministic
            )
        else:
            action = policy.act(obs)
            action_idx = None
            log_prob = None

        next_obs, step_reward, done, info = env.step(action)
        transition: Dict[str, Any] = {
            "observation": obs,
            "action": action,
            "reward": float(step_reward),
        }
        if action_idx is not None:
            transition["action_idx"] = action_idx
        if log_prob is not None:
            transition["log_prob"] = log_prob
        transitions.append(transition)

        reward = float(step_reward)
        obs = next_obs

    return {
        "task_id": task.id,
        "kind": task.kind,
        "k": k,
        "observation": transitions[0]["observation"] if transitions else obs,
        "final_observation": obs,
        "action": transitions[-1]["action"] if transitions else None,
        "transitions": transitions,
        "steps": len(transitions),
        "reward": reward,
        "done": done,
        "info": info,
    }


class GRPOTrainer:
    """Treinador Group Relative Policy Optimization (GRPO) com recompensas exatas de verificador."""

    def __init__(
        self,
        policy: Policy,
        config: Optional[GRPOConfig] = None,
    ):
        self.policy = policy
        self.config = config or GRPOConfig()
        self.ref_policy: Optional[NeuralPolicy] = (
            policy.clone_reference() if isinstance(policy, NeuralPolicy) else None
        )
        self.history: List[Dict[str, float]] = []

    def sync_reference(self) -> None:
        if isinstance(self.policy, NeuralPolicy):
            self.ref_policy = self.policy.clone_reference()

    def collect_group(
        self,
        env: QuadraticEnv,
        task: Task,
        group_id: int = 0,
    ) -> List[Dict[str, Any]]:
        group: List[Dict[str, Any]] = []
        for member_idx in range(max(1, self.config.group_size)):
            traj = rollout_episode(self.policy, env, task, deterministic=False)
            traj["group_id"] = group_id
            traj["member_idx"] = member_idx
            group.append(traj)

        advantages = compute_group_advantages([t["reward"] for t in group])
        for traj, adv in zip(group, advantages):
            traj["advantage"] = adv
        return group

    def update_from_trajectories(
        self,
        trajectories: List[Dict[str, Any]],
    ) -> Dict[str, float]:
        if isinstance(self.policy, NeuralPolicy):
            metrics = self.policy.update(
                trajectories,
                ref_policy=self.ref_policy,
                clip_eps=self.config.clip_eps,
                kl_coef=self.config.kl_coef,
                update_epochs=self.config.update_epochs,
                max_grad_norm=self.config.max_grad_norm,
            )
        else:
            self.policy.update(trajectories)
            rewards = [float(t.get("reward", 0.0)) for t in trajectories]
            metrics = {
                "loss": 0.0,
                "initial_loss": 0.0,
                "final_loss": 0.0,
                "grad_norm": 0.0,
                "kl": 0.0,
                "mean_reward": sum(rewards) / len(rewards) if rewards else 0.0,
                "steps_updated": float(len(trajectories)),
            }
        self.history.append(metrics)
        return metrics

    def train_step(
        self,
        env: QuadraticEnv,
        tasks: Sequence[Task],
    ) -> Tuple[List[Dict[str, Any]], Dict[str, float]]:
        batch_trajectories: List[Dict[str, Any]] = []
        for idx, task in enumerate(tasks):
            batch_trajectories.extend(self.collect_group(env, task, group_id=idx))
        metrics = self.update_from_trajectories(batch_trajectories)
        return batch_trajectories, metrics

    def evaluate(
        self,
        env: QuadraticEnv,
        tasks: Sequence[Task],
    ) -> Dict[str, Any]:
        by_kind: Dict[str, List[float]] = {}
        total_correct = 0
        for task in tasks:
            traj = rollout_episode(self.policy, env, task, deterministic=True)
            r = float(traj["reward"])
            by_kind.setdefault(task.kind, []).append(r)
            if r >= 1.0:
                total_correct += 1
        total = len(tasks)
        per_kind_acc = {
            kind: (sum(vals) / len(vals) if vals else 0.0)
            for kind, vals in by_kind.items()
        }
        return {
            "total": total,
            "passed": total_correct,
            "failed": total - total_correct,
            "accuracy": (total_correct / total) if total else 0.0,
            "per_kind_accuracy": per_kind_acc,
        }


def train_rlvr(
    policy: Policy,
    env: QuadraticEnv,
    episodes: int = 1000,
    seed: int = 0,
    group_size: int = 4,
    dims: Sequence[int] = (4,),
    kinds: Optional[Sequence[str]] = None,
    clip_eps: float = 0.2,
    kl_coef: float = 0.04,
    update_epochs: int = 2,
    fixed_tasks: Optional[Sequence[Task]] = None,
) -> List[Dict[str, Any]]:
    """Executa treinamento RLVR com GRPO multipasso e retorna as trajetórias coletadas."""
    rng = random.Random(seed)
    active_kinds = tuple(kinds) if kinds is not None else DEFAULT_KINDS
    active_dims = tuple(dims) if dims else (4,)
    config = GRPOConfig(
        group_size=max(1, group_size),
        clip_eps=clip_eps,
        kl_coef=kl_coef,
        update_epochs=update_epochs,
        dims=active_dims,
        kinds=active_kinds,
    )
    trainer = GRPOTrainer(policy=policy, config=config)

    if fixed_tasks is not None:
        tasks = list(fixed_tasks)
    else:
        num_groups = max(1, math.ceil(episodes / config.group_size))
        tasks = [
            env.task_generator.generate(
                kind=rng.choice(active_kinds),
                k=rng.choice(active_dims),
            )
            for _ in range(num_groups)
        ]

    trajectories, metrics = trainer.train_step(env, tasks)
    for idx, traj in enumerate(trajectories):
        traj["episode"] = idx
        traj["metrics"] = metrics
    return trajectories
