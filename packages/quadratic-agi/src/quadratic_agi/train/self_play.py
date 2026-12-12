import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..env.environment import QuadraticEnv
from ..env.tasks import Task, TaskGenerator
from .policy import Policy, RandomPolicy
from .rlvr import DEFAULT_KINDS, GRPOConfig, GRPOTrainer, rollout_episode


class EloTracker:
    """Rastreia ratings Elo para proponente e solucionador (global e por família)."""

    def __init__(self, initial_rating: float = 1200.0, k_factor: float = 32.0):
        self.initial_rating = initial_rating
        self.k_factor = k_factor
        self.solver_elo: float = initial_rating
        self.proposer_elo: float = initial_rating
        self.family_solver_elo: Dict[str, float] = {}
        self.family_proposer_elo: Dict[str, float] = {}

    @staticmethod
    def _expected(rating_a: float, rating_b: float) -> float:
        return 1.0 / (1.0 + math.pow(10.0, (rating_b - rating_a) / 400.0))

    def record_match(self, family: str, solver_pass_rate: float) -> Tuple[float, float]:
        score = max(0.0, min(1.0, float(solver_pass_rate)))
        exp_solver = self._expected(self.solver_elo, self.proposer_elo)
        delta = self.k_factor * (score - exp_solver)
        self.solver_elo += delta
        self.proposer_elo -= delta

        fam_s = self.family_solver_elo.get(family, self.initial_rating)
        fam_p = self.family_proposer_elo.get(family, self.initial_rating)
        exp_fam = self._expected(fam_s, fam_p)
        fam_delta = self.k_factor * (score - exp_fam)
        self.family_solver_elo[family] = fam_s + fam_delta
        self.family_proposer_elo[family] = fam_p - fam_delta

        return self.solver_elo, self.proposer_elo


class AdversarialProposer:
    """Proponente adversário que adapta pesos de famílias (kind, k) à fronteira do solucionador."""

    def __init__(
        self,
        task_generator: TaskGenerator,
        kinds: Sequence[str] = DEFAULT_KINDS,
        dims: Sequence[int] = (3, 4),
        seed: int = 0,
        target_pass_rate: float = 0.5,
        learning_rate: float = 0.5,
    ):
        self.task_generator = task_generator
        self.arms: List[Tuple[str, int]] = [(kind, int(k)) for kind in kinds for k in dims]
        if not self.arms:
            raise ValueError("AdversarialProposer requer pelo menos um par (kind, k).")
        self.rng = random.Random(seed)
        self.target_pass_rate = target_pass_rate
        self.learning_rate = learning_rate
        self.weights: Dict[Tuple[str, int], float] = {arm: 1.0 for arm in self.arms}
        self.arm_pass_rates: Dict[Tuple[str, int], List[float]] = {arm: [] for arm in self.arms}
        self.update_count = 0

    def select_arm(self) -> Tuple[str, int]:
        arm_list = list(self.weights.keys())
        weight_list = [max(1e-3, self.weights[a]) for a in arm_list]
        return self.rng.choices(arm_list, weights=weight_list, k=1)[0]

    def propose(self, count: int) -> Tuple[str, int, List[Task]]:
        kind, k = self.select_arm()
        tasks = [self.task_generator.generate(kind=kind, k=k) for _ in range(max(1, count))]
        return kind, k, tasks

    def update(self, kind: str, k: int, solver_pass_rate: float) -> float:
        """Atualiza peso do braço: recompensa tarefas desafiadoras próximas da fronteira."""
        arm = (kind, int(k))
        self.arm_pass_rates.setdefault(arm, []).append(float(solver_pass_rate))
        # Recompensa adversária: alta quando o solucionador não domina trivialmente,
        # com pico na fronteira de aprendizado (target_pass_rate) e pressão contra trivialidade.
        frontier_bonus = 1.0 - abs(solver_pass_rate - self.target_pass_rate)
        difficulty_pressure = 1.0 - solver_pass_rate
        proposer_reward = 0.5 * frontier_bonus + 0.5 * difficulty_pressure

        current_w = self.weights.get(arm, 1.0)
        new_w = current_w * math.exp(self.learning_rate * (proposer_reward - 0.5))
        self.weights[arm] = max(0.1, min(20.0, new_w))
        self.update_count += 1
        return proposer_reward

    def weights_snapshot(self) -> Dict[str, float]:
        return {f"{kind}:k={k}": round(w, 6) for (kind, k), w in self.weights.items()}


def run_self_play(
    solver: Optional[Policy] = None,
    env: Optional[QuadraticEnv] = None,
    rounds: int = 8,
    tasks_per_round: int = 4,
    group_size: int = 4,
    dims: Sequence[int] = (3, 4),
    kinds: Optional[Sequence[str]] = None,
    seed: int = 0,
    train_solver: bool = True,
    target_pass_rate: float = 0.5,
) -> Dict[str, Any]:
    """Executa autojogo adversário proponente-solucionador com pass-rate e Elo por família."""
    active_kinds = tuple(kinds) if kinds is not None else DEFAULT_KINDS
    active_dims = tuple(int(d) for d in dims) if dims else (4,)
    active_env = env if env is not None else QuadraticEnv(TaskGenerator(seed=seed), max_steps=4)
    active_solver = solver if solver is not None else RandomPolicy(seed=seed)

    proposer = AdversarialProposer(
        task_generator=active_env.task_generator,
        kinds=active_kinds,
        dims=active_dims,
        seed=seed,
        target_pass_rate=target_pass_rate,
    )
    elo = EloTracker()
    trainer = GRPOTrainer(
        policy=active_solver,
        config=GRPOConfig(
            group_size=max(1, group_size),
            dims=active_dims,
            kinds=active_kinds,
        ),
    )

    round_records: List[Dict[str, Any]] = []
    family_totals: Dict[str, List[float]] = {kind: [] for kind in active_kinds}

    for round_idx in range(max(1, rounds)):
        kind, k, tasks = proposer.propose(tasks_per_round)

        if train_solver:
            trajectories, train_metrics = trainer.train_step(active_env, tasks)
            pass_rate = (
                sum(1.0 for t in trajectories if float(t.get("reward", 0.0)) >= 1.0)
                / len(trajectories)
                if trajectories
                else 0.0
            )
        else:
            trajectories = [
                rollout_episode(active_solver, active_env, task, deterministic=True)
                for task in tasks
            ]
            pass_rate = (
                sum(1.0 for t in trajectories if float(t.get("reward", 0.0)) >= 1.0)
                / len(trajectories)
                if trajectories
                else 0.0
            )
            train_metrics = {"loss": 0.0, "grad_norm": 0.0, "kl": 0.0, "mean_reward": pass_rate}

        proposer_reward = proposer.update(kind, k, pass_rate)
        solver_elo, proposer_elo = elo.record_match(kind, pass_rate)
        family_totals.setdefault(kind, []).append(pass_rate)

        round_records.append(
            {
                "round": round_idx,
                "kind": kind,
                "k": k,
                "tasks": len(tasks),
                "rollouts": len(trajectories),
                "pass_rate": pass_rate,
                "proposer_reward": proposer_reward,
                "solver_elo": solver_elo,
                "proposer_elo": proposer_elo,
                "proposer_weights": proposer.weights_snapshot(),
                "train_metrics": train_metrics,
            }
        )

    family_pass_rates = {
        kind: (sum(vals) / len(vals) if vals else 0.0)
        for kind, vals in family_totals.items()
    }
    family_elos = {
        kind: {
            "solver": elo.family_solver_elo.get(kind, elo.initial_rating),
            "proposer": elo.family_proposer_elo.get(kind, elo.initial_rating),
        }
        for kind in active_kinds
    }

    return {
        "rounds": round_records,
        "final_solver_elo": elo.solver_elo,
        "final_proposer_elo": elo.proposer_elo,
        "family_pass_rates": family_pass_rates,
        "family_elos": family_elos,
        "proposer_weights": proposer.weights_snapshot(),
        "proposer_updates": proposer.update_count,
        "solver_updates": len(trainer.history),
    }
