import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..env.environment import QuadraticEnv
from ..env.tasks import DEFAULT_TASK_KINDS, TaskGenerator
from .policy import Policy, TabularReinforcePolicy
from .rlvr import rollout_episode


class TaskProposer:
    """Proposer interativo que seleciona tarefas `(kind, k)` de alto valor pedagógico."""

    def __init__(
        self,
        kinds: Sequence[str] = DEFAULT_TASK_KINDS,
        k_values: Sequence[int] = (2, 3, 4),
        exploration_coef: float = 0.6,
        seed: int = 0,
    ):
        self.arms: List[Tuple[str, int]] = [
            (str(kind), int(k)) for kind in kinds for k in k_values
        ]
        if not self.arms:
            raise ValueError("TaskProposer requer pelo menos um par (kind, k)")
        self.exploration_coef = exploration_coef
        self.rng = random.Random(seed)
        self.counts: Dict[Tuple[str, int], int] = {arm: 0 for arm in self.arms}
        self.reward_sums: Dict[Tuple[str, int], float] = {arm: 0.0 for arm in self.arms}
        self.total_selections = 0

    def score_arm(self, arm: Tuple[str, int]) -> float:
        count = self.counts[arm]
        if count == 0:
            return float("inf")
        mean_r = self.reward_sums[arm] / count
        # Zona de desenvolvimento proximal: prioriza tarefas nem trivialmente
        # resolvidas (mean_r ~= 1) nem estagnadas, mantendo incentivo a erro não-zero.
        uncertainty = 4.0 * mean_r * (1.0 - mean_r)
        unsolved_pressure = 0.5 * (1.0 - mean_r)
        exploration = self.exploration_coef * math.sqrt(
            math.log(max(2, self.total_selections + 1)) / count
        )
        return uncertainty + unsolved_pressure + exploration

    def select(self) -> Tuple[str, int, float]:
        best_score = -1.0
        best_arms: List[Tuple[str, int]] = []
        for arm in self.arms:
            sc = self.score_arm(arm)
            if sc > best_score:
                best_score = sc
                best_arms = [arm]
            elif sc == best_score:
                best_arms.append(arm)
        chosen = self.rng.choice(best_arms)
        finite_score = 1.0 if math.isinf(best_score) else best_score
        return chosen[0], chosen[1], finite_score

    def update(self, kind: str, k: int, solver_reward: float) -> None:
        arm = (kind, int(k))
        self.total_selections += 1
        self.counts[arm] = self.counts.get(arm, 0) + 1
        self.reward_sums[arm] = self.reward_sums.get(arm, 0.0) + float(solver_reward)

    def stats(self) -> Dict[str, Dict[str, float]]:
        out: Dict[str, Dict[str, float]] = {}
        for kind, k in self.arms:
            arm = (kind, k)
            count = self.counts[arm]
            mean_r = (self.reward_sums[arm] / count) if count > 0 else 0.0
            out[f"{kind}:k={k}"] = {
                "count": float(count),
                "mean_reward": mean_r,
            }
        return out


def run_self_play(
    solver: Optional[Policy] = None,
    env: Optional[QuadraticEnv] = None,
    *,
    episodes: int = 120,
    k_values: Sequence[int] = (2, 3, 4),
    kinds: Sequence[str] = DEFAULT_TASK_KINDS,
    batch_size: int = 12,
    max_steps: int = 4,
    seed: int = 0,
    proposer: Optional[TaskProposer] = None,
) -> Dict[str, Any]:
    """Executa loop interativo proposer-solver no `QuadraticEnv` e retorna métricas."""
    if episodes < 1:
        raise ValueError("episodes deve ser >= 1")
    if batch_size < 1:
        raise ValueError("batch_size deve ser >= 1")

    active_env = (
        env
        if env is not None
        else QuadraticEnv(TaskGenerator(seed=seed), max_steps=max_steps)
    )
    active_solver = (
        solver if solver is not None else TabularReinforcePolicy(seed=seed)
    )
    active_proposer = (
        proposer
        if proposer is not None
        else TaskProposer(kinds=kinds, k_values=k_values, seed=seed)
    )

    trajectories: List[Dict[str, Any]] = []
    batch: List[Dict[str, Any]] = []

    for ep in range(episodes):
        kind, k, proposer_score = active_proposer.select()
        ep_rec = rollout_episode(
            active_solver, active_env, kind=kind, k=k, greedy=False
        )
        ep_rec["episode"] = ep
        ep_rec["proposer_score"] = proposer_score
        trajectories.append(ep_rec)
        batch.append(ep_rec)

        active_proposer.update(kind, k, float(ep_rec["reward"]))

        if len(batch) >= batch_size:
            active_solver.update(batch)
            batch = []

    if batch:
        active_solver.update(batch)

    rewards = [float(t["reward"]) for t in trajectories]
    steps = [int(t["steps"]) for t in trajectories]
    split = max(1, len(rewards) // 3)
    early_mean = sum(rewards[:split]) / split
    late_mean = sum(rewards[-split:]) / split

    return {
        "episodes": episodes,
        "mean_reward": sum(rewards) / len(rewards),
        "early_mean_reward": early_mean,
        "late_mean_reward": late_mean,
        "mean_steps": sum(steps) / len(steps),
        "proposer_stats": active_proposer.stats(),
        "trajectories": trajectories,
    }
