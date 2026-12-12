from abc import ABC, abstractmethod
import hashlib
import json
import math
import random
from typing import Any, Dict, List, Sequence, Tuple

CLASSIFY_GRAPH_CANDIDATES: Tuple[Tuple[str, Tuple[int, ...]], ...] = (
    ("empty", ()),
    ("edge", ()),
    ("edges_2", ()),
    ("edges_3", ()),
    ("cycle_3", (3,)),
    ("cycle_3_with_edges", (3,)),
    ("cycle_4", (4,)),
    ("multi_cycle_3", (3, 3, 4)),
    ("multi_cycle_7", (3, 3, 3, 3, 4, 4, 4)),
)

COMPUTE_ARF_CANDIDATES: Tuple[Tuple[int, Any], ...] = (
    (0, None),
    (2, None),
    (2, 0),
    (2, 1),
    (4, None),
    (4, 0),
    (4, 1),
)

AGL_EQUIV_CANDIDATES: Tuple[bool, ...] = (True, False)

PRIMARY_TOOL_BY_KIND: Dict[str, str] = {
    "classify_graph": "graph_stats",
    "compute_arf": "arf_features",
    "agl_equiv": "agl_features",
}


def candidate_answers_for_kind(kind: str) -> List[Any]:
    if kind == "classify_graph":
        return [(gtype, list(cycles)) for gtype, cycles in CLASSIFY_GRAPH_CANDIDATES]
    if kind == "compute_arf":
        return list(COMPUTE_ARF_CANDIDATES)
    if kind == "agl_equiv":
        return list(AGL_EQUIV_CANDIDATES)
    return [None]


def _normalize_action_key(action: Any) -> Any:
    if isinstance(action, dict):
        atype = action.get("type")
        if atype == "inspect":
            return ("inspect", str(action.get("tool", "summary")))
        if atype == "submit":
            ans = action.get("answer")
            if isinstance(ans, tuple) and len(ans) == 2 and isinstance(ans[1], list):
                return ("submit", (ans[0], tuple(ans[1])))
            return ("submit", ans)
    return ("raw", action)


def _softmax(logits: Sequence[float]) -> List[float]:
    max_val = max(logits)
    exps = [math.exp(v - max_val) for v in logits]
    total = sum(exps)
    return [e / total for e in exps]


class Policy(ABC):
    @abstractmethod
    def act(self, observation: Dict[str, Any]) -> Any:
        ...

    @abstractmethod
    def update(self, trajectories: List[Dict[str, Any]]) -> Dict[str, float]:
        ...


class RandomPolicy(Policy):
    def __init__(self, seed: int = 0, inspect_prob: float = 0.5):
        self.rng = random.Random(seed)
        self.inspect_prob = inspect_prob
        self.updates = 0

    def act(self, observation: Dict[str, Any]) -> Any:
        kind = str(observation.get("kind", ""))
        tool_feedback = observation.get("tool_feedback") or {}
        remaining_budget = int(observation.get("remaining_budget", 1))
        primary_tool = PRIMARY_TOOL_BY_KIND.get(kind, "summary")

        if (
            not tool_feedback
            and remaining_budget > 1
            and self.rng.random() < self.inspect_prob
        ):
            return {"type": "inspect", "tool": primary_tool}

        candidates = candidate_answers_for_kind(kind)
        return {"type": "submit", "answer": self.rng.choice(candidates)}

    def update(self, trajectories: List[Dict[str, Any]]) -> Dict[str, float]:
        self.updates += 1
        rewards = [float(t.get("reward", 0.0)) for t in trajectories]
        mean_reward = sum(rewards) / len(rewards) if rewards else 0.0
        return {
            "updates": float(self.updates),
            "mean_reward": mean_reward,
        }


class TabularReinforcePolicy(Policy):
    """Política tabular REINFORCE com baseline EMA por tipo de tarefa (stdlib pura)."""

    def __init__(
        self,
        learning_rate: float = 0.8,
        baseline_decay: float = 0.85,
        entropy_coef: float = 0.02,
        inspect_init_logit: float = 2.0,
        seed: int = 0,
        greedy: bool = False,
    ):
        self.learning_rate = learning_rate
        self.baseline_decay = baseline_decay
        self.entropy_coef = entropy_coef
        self.inspect_init_logit = inspect_init_logit
        self.rng = random.Random(seed)
        self.greedy = greedy
        self.logits: Dict[Tuple[Any, ...], List[float]] = {}
        self.baselines: Dict[str, float] = {}
        self.update_steps = 0

    def _extract_feedback(self, observation: Dict[str, Any]) -> Dict[str, Any]:
        tool_feedback = observation.get("tool_feedback") or {}
        kind = str(observation.get("kind", ""))
        primary_tool = PRIMARY_TOOL_BY_KIND.get(kind, "summary")
        if primary_tool in tool_feedback:
            return tool_feedback[primary_tool]
        if "summary" in tool_feedback:
            return tool_feedback["summary"]
        for val in tool_feedback.values():
            if isinstance(val, dict):
                return val
        return {}

    def _state_key(self, observation: Dict[str, Any]) -> Tuple[Any, ...]:
        kind = str(observation.get("kind", ""))
        k = observation.get("k")
        remaining_budget = int(observation.get("remaining_budget", 1))
        fb = self._extract_feedback(observation)

        if not fb:
            can_inspect = remaining_budget > 1
            return (kind, "initial", k, can_inspect)

        if kind == "classify_graph":
            return (
                kind,
                "inspected",
                fb.get("num_edges"),
                tuple(fb.get("degree_sequence", ())),
            )
        if kind == "compute_arf":
            return (
                kind,
                "inspected",
                fb.get("rank_f2"),
                fb.get("balance_sign"),
            )
        if kind == "agl_equiv":
            return (
                kind,
                "inspected",
                bool(fb.get("same_size")),
                bool(fb.get("same_span_size")),
                bool(fb.get("is_coset_pair")),
                bool(fb.get("has_xor_translation")),
                bool(fb.get("is_trivial_size")),
            )
        return (kind, "inspected", tuple(sorted(fb.items())))

    def _actions_for_observation(
        self, observation: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        kind = str(observation.get("kind", ""))
        fb = self._extract_feedback(observation)
        remaining_budget = int(observation.get("remaining_budget", 1))
        primary_tool = PRIMARY_TOOL_BY_KIND.get(kind, "summary")

        actions: List[Dict[str, Any]] = []
        if not fb and remaining_budget > 1:
            actions.append({"type": "inspect", "tool": primary_tool})

        for ans in candidate_answers_for_kind(kind):
            actions.append({"type": "submit", "answer": ans})
        return actions

    def _get_logits(
        self, state_key: Tuple[Any, ...], actions: Sequence[Dict[str, Any]]
    ) -> List[float]:
        if state_key not in self.logits:
            init = [
                self.inspect_init_logit if a.get("type") == "inspect" else 0.0
                for a in actions
            ]
            self.logits[state_key] = init
        return self.logits[state_key]

    def act(
        self, observation: Dict[str, Any], *, greedy: bool = False
    ) -> Dict[str, Any]:
        actions = self._actions_for_observation(observation)
        state_key = self._state_key(observation)
        logits = self._get_logits(state_key, actions)
        probs = _softmax(logits)

        if greedy or self.greedy:
            best_idx = max(range(len(probs)), key=lambda i: probs[i])
            return actions[best_idx]

        u = self.rng.random()
        cumulative = 0.0
        for idx, p in enumerate(probs):
            cumulative += p
            if u <= cumulative:
                return actions[idx]
        return actions[-1]

    def update(self, trajectories: List[Dict[str, Any]]) -> Dict[str, float]:
        if not trajectories:
            return {
                "updates": float(self.update_steps),
                "mean_reward": 0.0,
                "num_states": float(len(self.logits)),
            }

        grad_accum: Dict[Tuple[Any, ...], List[float]] = {}
        state_counts: Dict[Tuple[Any, ...], int] = {}
        rewards_by_kind: Dict[str, List[float]] = {}
        all_rewards: List[float] = []

        for traj in trajectories:
            reward = float(traj.get("reward", 0.0))
            kind = str(traj.get("kind", ""))
            all_rewards.append(reward)
            rewards_by_kind.setdefault(kind, []).append(reward)

            baseline = self.baselines.get(kind, 0.25)
            advantage = reward - baseline

            steps = traj.get("trajectory")
            if not steps:
                steps = [
                    {
                        "observation": traj["observation"],
                        "action": traj["action"],
                    }
                ]

            for step_rec in steps:
                obs = step_rec["observation"]
                action = step_rec["action"]
                actions = self._actions_for_observation(obs)
                state_key = self._state_key(obs)
                logits = self._get_logits(state_key, actions)
                probs = _softmax(logits)

                target_key = _normalize_action_key(action)
                chosen_idx = None
                for idx, cand in enumerate(actions):
                    if _normalize_action_key(cand) == target_key:
                        chosen_idx = idx
                        break
                if chosen_idx is None:
                    continue

                if state_key not in grad_accum:
                    grad_accum[state_key] = [0.0] * len(actions)
                    state_counts[state_key] = 0

                state_counts[state_key] += 1
                n_act = len(actions)
                uniform_p = 1.0 / n_act
                for idx, p in enumerate(probs):
                    indicator = 1.0 if idx == chosen_idx else 0.0
                    pg = advantage * (indicator - p)
                    entropy_reg = self.entropy_coef * (uniform_p - p)
                    grad_accum[state_key][idx] += pg + entropy_reg

        for state_key, grads in grad_accum.items():
            count = max(1, state_counts[state_key])
            logits = self.logits[state_key]
            for idx in range(len(logits)):
                updated = logits[idx] + self.learning_rate * (grads[idx] / count)
                logits[idx] = max(-12.0, min(12.0, updated))

        for kind, kind_rewards in rewards_by_kind.items():
            batch_mean = sum(kind_rewards) / len(kind_rewards)
            prev = self.baselines.get(kind, batch_mean)
            self.baselines[kind] = (
                self.baseline_decay * prev
                + (1.0 - self.baseline_decay) * batch_mean
            )

        self.update_steps += 1
        return {
            "updates": float(self.update_steps),
            "mean_reward": sum(all_rewards) / len(all_rewards),
            "num_states": float(len(self.logits)),
        }

    def parameter_checksum(self) -> str:
        serialized = [
            (repr(k), [round(v, 8) for v in vals])
            for k, vals in sorted(self.logits.items(), key=lambda kv: repr(kv[0]))
        ]
        payload = json.dumps(serialized, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()
