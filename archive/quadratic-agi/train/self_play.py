"""Self-play adversário e enumeração verificada com governança via `arkhe_ann_py` e IPC `arkhe-chain`."""

from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from ..core.quadratic_audit_v7 import (
    classify_h_graph,
    enumerate_quadratic_h,
    h_to_g,
    is_agl_equivalent,
)
from ..env.environment import QuadraticEnv
from ..env.tasks import Task, TaskGenerator
from ..governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
    blake3_hex,
    canonical_json_bytes,
)
from .evidence import build_rsi_evidence_bundle
from .policy import Policy, TabularReinforcePolicy
from .rlvr import DEFAULT_KINDS, rollout_episode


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


class TaskProposer:
    """Proponente leve para self-play interativo (kind, k) com rastreamento de estatísticas."""

    def __init__(
        self,
        kinds: Sequence[str] = DEFAULT_KINDS,
        k_values: Sequence[int] = (2, 3, 4),
        seed: int = 0,
    ):
        self.arms: List[Tuple[str, int]] = [(kind, int(k)) for kind in kinds for k in k_values]
        if not self.arms:
            raise ValueError("TaskProposer requer pelo menos um par (kind, k).")
        self.rng = random.Random(seed)
        self.stats: Dict[str, Dict[str, float]] = {
            f"{kind}:k={k}": {"count": 0.0, "mean_reward": 0.5}
            for kind, k in self.arms
        }

    def select(self) -> Tuple[str, int, float]:
        # Garante cobertura mínima de todos os braços antes de explorar por dificuldade
        unseen = [arm for arm in self.arms if self.stats[f"{arm[0]}:k={arm[1]}"]["count"] < 1.0]
        if unseen:
            kind, k = unseen[0]
            return kind, k, 1.0
        weights = [
            max(0.1, 1.0 - abs(self.stats[f"{kind}:k={k}"]["mean_reward"] - 0.5))
            for kind, k in self.arms
        ]
        kind, k = self.rng.choices(self.arms, weights=weights, k=1)[0]
        return kind, k, 1.0 - self.stats[f"{kind}:k={k}"]["mean_reward"]

    def record(self, kind: str, k: int, reward: float) -> None:
        key = f"{kind}:k={k}"
        st = self.stats.setdefault(key, {"count": 0.0, "mean_reward": 0.5})
        n = st["count"] + 1.0
        st["mean_reward"] = ((st["mean_reward"] * st["count"]) + float(reward)) / n
        st["count"] = n


def _run_interactive_self_play(
    *,
    solver: Policy,
    env: QuadraticEnv,
    episodes: int,
    k_values: Sequence[int],
    kinds: Sequence[str],
    batch_size: int,
    seed: int,
    proposer: Optional[TaskProposer],
    governance_client: Optional[CognitionBridgeClient],
    rollback_manager: Optional[RollbackManager],
    profile: MetacognitiveProfile,
    constraint_outcomes: Mapping[str, VerificationOutcome],
) -> Dict[str, Any]:
    client = governance_client or getattr(env, "governance_client", None) or CognitionBridgeClient(
        CognitionBridgeConfig.from_env(runtime_id="quadratic-agi-self-play")
    )
    rb_manager = rollback_manager or RollbackManager()
    active_proposer = proposer or TaskProposer(kinds=kinds, k_values=k_values, seed=seed)

    trajectories: List[Dict[str, Any]] = []
    batch: List[Dict[str, Any]] = []
    steps_total = 0

    for ep in range(episodes):
        kind, k, proposer_score = active_proposer.select()
        rec = rollout_episode(solver, env, kind=kind, k=k, greedy=False)
        rec["episode"] = ep
        rec["proposer_score"] = proposer_score
        active_proposer.record(kind, k, float(rec["reward"]))
        trajectories.append(rec)
        batch.append(rec)
        steps_total += int(rec["steps"])

        if len(batch) >= max(1, batch_size):
            digest = blake3_hex(
                canonical_json_bytes({"episode": ep, "batch_len": len(batch), "seed": seed})
            )
            bundle = build_rsi_evidence_bundle(
                batch,
                dim=max(k_values) if k_values else 4,
                mode="quadratic_self_play_interactive",
                optimizer="self_play_batch",
                seed=seed,
            )
            client.verify_and_gate(
                checkpoint_digest=digest,
                profile=profile,
                constraint_outcomes=constraint_outcomes,
                evidence_bundle=bundle,
                rollback_manager=rb_manager,
                external_goal="self_play_batch",
            )
            solver.update(batch)
            batch.clear()

    if batch:
        solver.update(batch)
        batch.clear()

    mean_reward = (
        sum(float(t["reward"]) for t in trajectories) / len(trajectories) if trajectories else 0.0
    )
    return {
        "episodes": len(trajectories),
        "mean_reward": mean_reward,
        "mean_steps": steps_total / len(trajectories) if trajectories else 0.0,
        "trajectories": trajectories,
        "proposer_stats": dict(active_proposer.stats),
    }


def run_self_play(
    k: int = 4,
    timeout: int = 60,
    max_solutions: int = 1_000_000,
    require_complete: bool = True,
    *,
    solver: Optional[Policy] = None,
    env: Optional[QuadraticEnv] = None,
    episodes: Optional[int] = None,
    k_values: Sequence[int] = (2, 3, 4),
    kinds: Sequence[str] = DEFAULT_KINDS,
    batch_size: int = 16,
    seed: int = 0,
    proposer: Optional[TaskProposer] = None,
    governance_client: Optional[CognitionBridgeClient] = None,
    rollback_manager: Optional[RollbackManager] = None,
    checkpoint_window: int = 256,
    profile: Optional[MetacognitiveProfile] = None,
    constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
) -> Union[List[Dict[str, Any]], Dict[str, Any]]:
    """Executa self-play interativo (quando `solver`/`env`/`episodes` são fornecidos)
    ou enumeração verificada CP-SAT com portão RSI via `arkhe_ann_py` e ponte IPC `arkhe-chain`.
    """
    active_profile = profile or MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    active_constraints = (
        dict(constraint_outcomes)
        if constraint_outcomes is not None
        else {"self_play_integrity": VerificationOutcome.PASS}
    )

    if solver is not None or env is not None or episodes is not None:
        active_env = env or QuadraticEnv(TaskGenerator(seed=seed), max_steps=4)
        active_solver = solver or TabularReinforcePolicy(seed=seed)
        return _run_interactive_self_play(
            solver=active_solver,
            env=active_env,
            episodes=int(episodes if episodes is not None else 32),
            k_values=k_values,
            kinds=kinds,
            batch_size=batch_size,
            seed=seed,
            proposer=proposer,
            governance_client=governance_client,
            rollback_manager=rollback_manager,
            profile=active_profile,
            constraint_outcomes=active_constraints,
        )

    if checkpoint_window <= 0:
        raise ValueError("checkpoint_window deve ser > 0.")

    client = governance_client or CognitionBridgeClient(
        CognitionBridgeConfig.from_env(runtime_id="quadratic-agi-self-play")
    )
    rb_manager = rollback_manager or RollbackManager()

    sols, timed_out = enumerate_quadratic_h(
        k, timeout=timeout, max_solutions=max_solutions, verbose=False
    )
    if require_complete and (timed_out or len(sols) >= max_solutions):
        raise RuntimeError(
            f"Enumeração CP-SAT incompleta para k={k} (timed_out={timed_out}, count={len(sols)})."
        )

    results: List[Dict[str, Any]] = []
    staged: List[Dict[str, Any]] = []
    window_index = 0

    if not rb_manager.state_store.is_bound("self_play"):
        rb_manager.state_store.bind_layer("self_play", {"committed_count": 0, "k": k})

    def _merged_layers(committed_count: int) -> Dict[str, Any]:
        layers: Dict[str, Any] = {}
        if rb_manager.current_state_id and rb_manager.current_state_id in rb_manager.checkpoints:
            prev = rb_manager.checkpoints[rb_manager.current_state_id].layer_states
            for lname, lval in prev.items():
                layers[lname] = lval
        layers["self_play"] = {"committed_count": committed_count, "k": k}
        return layers

    base_cp_id = "self_play_cp_0"
    if base_cp_id not in rb_manager.checkpoints:
        rb_manager.save_checkpoint(base_cp_id, _merged_layers(0))
    last_cp_id = rb_manager.current_state_id or base_cp_id

    def _commit_window(window_sols_seen: int) -> None:
        nonlocal window_index, last_cp_id
        window_index += 1
        checkpoint_digest = blake3_hex(
            canonical_json_bytes(
                {
                    "committed_count": len(results),
                    "k": k,
                    "staged_count": len(staged),
                    "window_index": window_index,
                    "window_sols_seen": window_sols_seen,
                }
            )
        )
        evidence_bundle = build_rsi_evidence_bundle(
            [
                {
                    "effective_rank": float(min(k, max(1, len(staged)))),
                    "entropy": 0.5,
                    "grad_norm": 0.0,
                    "loss": 0.0,
                    "purity": 1.0,
                    "visibility": 1.0,
                    "weight_norm": 1.0,
                    "param_delta_hash": checkpoint_digest,
                }
            ],
            dim=k,
            mode="quadratic_self_play",
            optimizer="cp_sat_batch",
        )
        client.verify_and_gate(
            checkpoint_digest=checkpoint_digest,
            profile=active_profile,
            constraint_outcomes=active_constraints,
            evidence_bundle=evidence_bundle,
            rollback_manager=rb_manager,
            checkpoint_id=last_cp_id,
            external_goal="self_play_enumeration",
        )
        results.extend(staged)
        staged.clear()
        next_cp_id = f"self_play_cp_{window_index}"
        if next_cp_id not in rb_manager.checkpoints:
            rb_manager.save_checkpoint(next_cp_id, _merged_layers(len(results)))
            last_cp_id = next_cp_id

    window_seen = 0
    for sol in sols:
        window_seen += 1
        gtype, cycles = classify_h_graph(sol, k)
        if gtype == "cycle_4":
            g = h_to_g(sol, k)
            X = frozenset(x for x, v in g.items() if v == 1)
            Y = frozenset(x for x, v in g.items() if v == -1)
            try:
                eq = is_agl_equivalent(X, Y, k)
            except Exception:
                eq = None
            staged.append(
                {
                    "gtype": gtype,
                    "cycles": cycles,
                    "agl_equiv": eq,
                    "sol": sol,
                }
            )

        if window_seen >= checkpoint_window:
            _commit_window(window_seen)
            window_seen = 0

    if window_seen > 0 or window_index == 0:
        _commit_window(window_seen)

    return results
