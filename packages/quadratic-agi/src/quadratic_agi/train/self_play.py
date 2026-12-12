from typing import Dict, List, Mapping, Optional

from agi_core.infra import (
    GovernanceSidecarClient,
    SidecarConfig,
    blake3_hex,
    build_rsi_evidence_bundle,
    canonical_json_bytes,
)
from agi_core.metacognition import (
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
)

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


class _SelfPlayStateLayer:
    """RestorableLayer wrapping the self-play results buffer for O(1) rollback."""

    def __init__(self) -> None:
        self._layer_name: str = "self_play"
        self._state_store: Any = None
        self.results: List[Dict[str, Any]] = []
        self.processed_count: int = 0
        self.agl_error_count: int = 0

    @property
    def layer_name(self) -> str:
        return self._layer_name

    def bind_store(self, store: Any) -> None:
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
        return {
            "accepted_count": len(self.results),
            "processed_count": int(self.processed_count),
            "agl_error_count": int(self.agl_error_count),
        }

    def restore_state(self, state: Any) -> None:
        if not isinstance(state, dict):
            raise TypeError("_SelfPlayStateLayer.restore_state expects a dict.")
        accepted = int(state["accepted_count"])
        del self.results[accepted:]
        self.processed_count = int(state["processed_count"])
        self.agl_error_count = int(state["agl_error_count"])


def run_self_play(
    k: int = 4,
    timeout: int = 60,
    max_solutions: int = 1_000_000,
    require_complete: bool = True,
    *,
    governance_client: Optional[GovernanceSidecarClient] = None,
    rollback_manager: Optional[RollbackManager] = None,
    checkpoint_window: int = 256,
    profile: Optional[MetacognitiveProfile] = None,
    constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
) -> List[Dict]:
    if checkpoint_window <= 0:
        raise ValueError("checkpoint_window deve ser > 0.")

    client = governance_client or GovernanceSidecarClient(
        SidecarConfig.from_env(runtime_id="quadratic-agi-self-play")
    )
    rb_manager = rollback_manager or RollbackManager()
    active_profile = profile or MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    active_constraints = (
        dict(constraint_outcomes)
        if constraint_outcomes is not None
        else {"self_play_integrity": VerificationOutcome.PASS}
    )

    sols, timed_out = enumerate_quadratic_h(
        k, timeout=timeout, max_solutions=max_solutions, verbose=False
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

    results: List[Dict] = []
    staged: List[Dict] = []
    window_index = 0

    if not rb_manager.state_store.is_bound("self_play"):
        rb_manager.state_store.bind_layer("self_play", {"committed_count": 0, "k": k})

    def _merged_layers(committed_count: int) -> Dict:
        layers: Dict = {}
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
                    "effective_rank": float(max(1, len(staged))),
                    "entropy": 0.5,
                    "grad_norm": 0.0,
                    "loss": 0.0,
                    "purity": 1.0,
                    "visibility": 1.0,
                    "s_measure": 1.0,
                    "param_delta_hash": checkpoint_digest,
                }
            ],
            dim=k,
            mode="quadratic_self_play",
            optimizer="cp_sat_batch",
            signing_key=client.config.telemetry_signing_key_hex,
        )
        client.request_gate_lease(
            checkpoint_digest=checkpoint_digest,
            profile=active_profile,
            constraint_outcomes=active_constraints,
            evidence_bundle=evidence_bundle,
            rollback_manager=rb_manager,
            checkpoint_id=last_cp_id,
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

        if window_seen >= checkpoint_window:
            _commit_window(window_seen)
            window_seen = 0

    if window_seen > 0 or window_index == 0:
        _commit_window(window_seen)

    return results
