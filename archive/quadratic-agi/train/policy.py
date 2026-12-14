"""Políticas tabulares e aleatórias para o ambiente `QuadraticEnv`."""

import hashlib
import json
import math
import random
from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any

try:
    import torch  # noqa: F401

    HAS_TORCH = True
except ImportError:  # pragma: no cover - exercitado sem extra [train]
    torch = None  # type: ignore[assignment]
    HAS_TORCH = False


TASK_KINDS: tuple[str, ...] = ("classify_graph", "compute_arf", "agl_equiv")
INTERMEDIATE_TOOLS: tuple[str, ...] = (
    "inspect_polynomial",
    "compute_edges",
    "compute_binary_form",
    "eval_h_to_g",
)

PRIMARY_TOOL_BY_KIND: dict[str, str] = {
    "classify_graph": "graph_stats",
    "compute_arf": "arf_features",
    "agl_equiv": "agl_features",
}

CLASSIFY_CANDIDATES: tuple[tuple[str, list[int]], ...] = (
    ("empty", []),
    ("edge", []),
    ("edges_2", []),
    ("edges_3", []),
    ("edges_4", []),
    ("cycle_3", [3]),
    ("cycle_3_with_edges", [3]),
    ("cycle_4", [4]),
    ("cycle_4_with_edges", [4]),
    ("multi_cycle_2", [3, 3]),
)

ARF_CANDIDATES: tuple[tuple[int, int | None], ...] = (
    (0, None),
    (1, None),
    (2, 0),
    (2, 1),
    (2, None),
    (3, None),
    (4, 0),
    (4, 1),
    (4, None),
)

AGL_CANDIDATES: tuple[bool, ...] = (True, False)


def candidate_answers_for_kind(kind: str) -> Sequence[Any]:
    """Retorna o conjunto discreto de respostas candidatas para um tipo de tarefa."""
    if kind == "classify_graph":
        return CLASSIFY_CANDIDATES
    if kind == "compute_arf":
        return ARF_CANDIDATES
    if kind == "agl_equiv":
        return AGL_CANDIDATES
    return (None,)


def _build_action_catalog() -> list[dict[str, Any]]:
    catalog: list[dict[str, Any]] = []
    for tool in INTERMEDIATE_TOOLS:
        catalog.append({"kind": "tool", "tool": tool})
    catalog.append({"kind": "submit_tool_graph", "task_kind": "classify_graph"})
    for cand in CLASSIFY_CANDIDATES:
        catalog.append({"kind": "submit", "task_kind": "classify_graph", "answer": cand})
    catalog.append({"kind": "submit_tool_arf", "task_kind": "compute_arf"})
    for cand in ARF_CANDIDATES:
        catalog.append({"kind": "submit", "task_kind": "compute_arf", "answer": cand})
    for cand in AGL_CANDIDATES:
        catalog.append({"kind": "submit", "task_kind": "agl_equiv", "answer": cand})
    return catalog


ACTION_CATALOG: list[dict[str, Any]] = _build_action_catalog()
NUM_ACTIONS: int = len(ACTION_CATALOG)
DEFAULT_MAX_K: int = 8
FEATURE_DIM: int = 3 + 3 + 1 + DEFAULT_MAX_K + 8 + 4 + len(INTERMEDIATE_TOOLS) + 4


def encode_observation(
    observation: dict[str, Any],
    max_k: int = DEFAULT_MAX_K,
) -> list[float]:
    """Codifica observação estruturada (polinômio quadrático + histórico) em vetor fixo."""
    kind = str(observation.get("kind", ""))
    kind_vec = [1.0 if kind == tk else 0.0 for tk in TASK_KINDS]

    k = int(observation.get("k", 4))
    step = int(observation.get("step", 0))
    max_steps = max(1, int(observation.get("max_steps", 1)))
    remaining = int(observation.get("remaining_steps", max(0, max_steps - step)))
    meta_vec = [
        min(float(k) / float(max_k), 2.0),
        float(step) / float(max_steps),
        float(remaining) / float(max_steps),
    ]

    payload = observation.get("payload") or {}
    a0_val = 0.0
    a_vec = [0.0] * max_k
    poly_stats = [0.0] * 8
    agl_stats = [0.0] * 4

    if "sol" in payload:
        sol = payload["sol"]
        a0_val = float(sol.get("a0", 0)) / 4.0
        a_list = sol.get("a", [])
        for idx in range(min(max_k, len(a_list))):
            a_vec[idx] = float(a_list[idx]) / 4.0

        aij = sol.get("aij", {})
        nonzero = [int(v) for v in aij.values() if int(v) != 0]
        odd_edges = [int(v) for v in aij.values() if int(v) % 2 != 0]
        max_pairs = max(1, k * (k - 1) // 2)
        degrees = [0] * max(1, k)
        for pair, val in aij.items():
            if int(val) != 0 and isinstance(pair, (tuple, list)) and len(pair) == 2:
                i, j = int(pair[0]), int(pair[1])
                if 0 <= i < k:
                    degrees[i] += 1
                if 0 <= j < k:
                    degrees[j] += 1
        max_deg = max(degrees) if degrees else 0
        deg_ge_2 = sum(1 for d in degrees if d >= 2)
        mean_abs = (sum(abs(v) for v in nonzero) / len(nonzero)) / 4.0 if nonzero else 0.0
        mean_signed = (sum(nonzero) / len(nonzero)) / 4.0 if nonzero else 0.0
        poly_stats = [
            float(len(nonzero)) / float(max_pairs),
            float(len(odd_edges)) / float(max_pairs),
            mean_abs,
            mean_signed,
            float(max_deg) / float(max(1, k)),
            float(deg_ge_2) / float(max(1, k)),
            1.0 if len(nonzero) == 0 else 0.0,
            1.0 if len(nonzero) == 1 else 0.0,
        ]
    else:
        X = payload.get("X", [])
        Y = payload.get("Y", [])
        domain = float(max(1, 1 << min(k, 12)))
        sx = set(X)
        sy = set(Y)
        agl_stats = [
            float(len(sx)) / domain,
            float(len(sy)) / domain,
            1.0 if len(sx) == len(sy) else 0.0,
            float(len(sx ^ sy)) / domain,
        ]

    history = observation.get("history") or []
    called_tools = {str(h.get("tool", "")) for h in history}
    tool_flags = [1.0 if tool in called_tools else 0.0 for tool in INTERMEDIATE_TOOLS]

    hist_edge_count = 0.0
    hist_rank = 0.0
    hist_arf = 0.0
    hist_xor_or_coset = 0.0
    for item in history:
        out = item.get("output")
        if not isinstance(out, dict):
            continue
        if "edge_count" in out:
            hist_edge_count = min(float(out["edge_count"]) / 10.0, 2.0)
        if "rank" in out:
            hist_rank = float(out["rank"]) / float(max(1, max_k))
        if "arf" in out:
            arf = out["arf"]
            hist_arf = 0.0 if arf is None else (1.0 if arf == 1 else -1.0)
        if "has_xor_translation" in out:
            hist_xor_or_coset = 1.0 if out["has_xor_translation"] else -1.0
        elif "same_span_size" in out and hist_xor_or_coset == 0.0:
            hist_xor_or_coset = 0.5 if out["same_span_size"] else -0.5

    hist_summary = [hist_edge_count, hist_rank, hist_arf, hist_xor_or_coset]
    return (
        kind_vec + meta_vec + [a0_val] + a_vec + poly_stats + agl_stats + tool_flags + hist_summary
    )


def _serialize_rng_state(state: tuple) -> dict[str, Any]:
    version, internal_state, gauss_next = state
    return {
        "version": int(version),
        "internal_state": [int(x) for x in internal_state],
        "gauss_next": None if gauss_next is None else float(gauss_next),
    }


def _deserialize_rng_state(data: dict[str, Any]) -> tuple:
    return (
        int(data["version"]),
        tuple(int(x) for x in data["internal_state"]),
        None if data["gauss_next"] is None else float(data["gauss_next"]),
    )


def _softmax(logits: Sequence[float]) -> list[float]:
    if not logits:
        return []
    m = max(logits)
    exps = [math.exp(max(-60.0, min(60.0, x - m))) for x in logits]
    total = sum(exps) or 1.0
    return [e / total for e in exps]


class Policy(ABC):
    """Interface base de política compatível com snapshot e rollback determinístico."""

    def __init__(self) -> None:
        self.update_count: int = 0
        self._layer_name: str = "policy"
        self._state_store: Any = None

    @property
    def layer_name(self) -> str:
        return getattr(self, "_layer_name", "policy")

    def bind_store(self, store: Any) -> None:
        store.bind_layer(self.layer_name)
        self._state_store = store

    def read_state(self) -> Any:
        store = getattr(self, "_state_store", None)
        if store is not None and store.active_snapshot is not None:
            return store.get_layer_state(self.layer_name)
        return self.snapshot_state()

    @abstractmethod
    def act(self, observation: dict[str, Any]) -> Any: ...

    def update(self, trajectories: list) -> Any:
        self.update_count = getattr(self, "update_count", 0) + 1
        return {"update_count": float(self.update_count)}

    def snapshot_state(self) -> dict[str, Any]:
        """Retorna um snapshot determinístico serializável em JSON do estado da política."""
        return {
            "update_count": int(getattr(self, "update_count", 0)),
        }

    def restore_state(self, state: Any) -> None:
        """Restaura o estado da política a partir de um checkpoint verificado."""
        if not isinstance(state, dict):
            raise TypeError("Policy.restore_state espera um dicionário de snapshot.")
        self.update_count = int(state.get("update_count", 0))


class RandomPolicy(Policy):
    """Política aleatória de referência com inspeção opcional de ferramentas."""

    def __init__(self, seed: int = 0, inspect_prob: float = 0.0):
        super().__init__()
        self.rng = random.Random(seed)
        self.inspect_prob = float(inspect_prob)
        self.updates = 0

    def act(self, observation: dict[str, Any]) -> Any:
        kind = str(observation.get("kind", ""))
        tool_feedback = observation.get("tool_feedback") or {}
        remaining_budget = int(observation.get("remaining_budget", 1))
        primary_tool = PRIMARY_TOOL_BY_KIND.get(kind, "summary")

        if not tool_feedback and remaining_budget > 1 and self.rng.random() < self.inspect_prob:
            return {"type": "inspect", "tool": primary_tool}

        candidates = candidate_answers_for_kind(kind)
        return {"type": "submit", "answer": self.rng.choice(candidates)}

    def update(self, trajectories: list[dict[str, Any]]) -> dict[str, float]:
        super().update(trajectories)
        self.updates += 1
        rewards = [float(t.get("reward", 0.0)) for t in trajectories]
        mean_reward = sum(rewards) / len(rewards) if rewards else 0.0
        return {
            "updates": float(self.updates),
            "mean_reward": mean_reward,
        }

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["updates"] = self.updates
        state["rng_state"] = _serialize_rng_state(self.rng.getstate())
        return state

    def restore_state(self, state: Any) -> None:
        super().restore_state(state)
        self.updates = int(state.get("updates", 0))
        rng_state = state.get("rng_state")
        if rng_state is not None:
            self.rng.setstate(_deserialize_rng_state(rng_state))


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
        super().__init__()
        self.learning_rate = float(learning_rate)
        self.baseline_decay = float(baseline_decay)
        self.entropy_coef = float(entropy_coef)
        self.inspect_init_logit = float(inspect_init_logit)
        self.rng = random.Random(seed)
        self.greedy = bool(greedy)
        self.logits: dict[tuple[Any, ...], list[float]] = {}
        self.baselines: dict[str, float] = {}
        self.update_steps = 0

    def _extract_feedback(self, observation: dict[str, Any]) -> dict[str, Any]:
        tool_feedback = observation.get("tool_feedback") or {}
        kind = str(observation.get("kind", ""))
        primary_tool = PRIMARY_TOOL_BY_KIND.get(kind, "summary")
        if primary_tool in tool_feedback and isinstance(tool_feedback[primary_tool], dict):
            return tool_feedback[primary_tool]
        if "summary" in tool_feedback and isinstance(tool_feedback["summary"], dict):
            return tool_feedback["summary"]
        for val in tool_feedback.values():
            if isinstance(val, dict):
                return val
        return {}

    def _state_key(self, observation: dict[str, Any]) -> tuple[Any, ...]:
        kind = str(observation.get("kind", ""))
        k = int(observation.get("k", 4))
        remaining_budget = int(observation.get("remaining_budget", 1))
        fb = self._extract_feedback(observation)

        if not fb:
            return (kind, "initial", k, remaining_budget > 1)

        if kind == "classify_graph":
            return (
                kind,
                "feedback",
                str(fb.get("graph_class", "empty")),
                tuple(fb.get("cycles", [])),
            )
        if kind == "compute_arf":
            return (kind, "feedback", fb.get("rank", 0), fb.get("arf", None))
        if kind == "agl_equiv":
            return (
                kind,
                "feedback",
                bool(fb.get("has_xor_translation", False)),
                bool(fb.get("is_coset_pair", False)),
                bool(fb.get("same_span_size", False)),
            )
        return (kind, "feedback", k)

    def _available_actions(self, observation: dict[str, Any]) -> list[dict[str, Any]]:
        kind = str(observation.get("kind", ""))
        remaining_budget = int(observation.get("remaining_budget", 1))
        fb = self._extract_feedback(observation)
        actions: list[dict[str, Any]] = []

        if not fb and remaining_budget > 1:
            primary_tool = PRIMARY_TOOL_BY_KIND.get(kind, "summary")
            actions.append({"type": "inspect", "tool": primary_tool})

        if fb:
            if kind == "classify_graph" and "graph_class" in fb:
                actions.append(
                    {
                        "type": "submit",
                        "answer": (fb["graph_class"], list(fb.get("cycles", []))),
                    }
                )
            elif kind == "compute_arf" and "rank" in fb:
                actions.append(
                    {
                        "type": "submit",
                        "answer": (int(fb["rank"]), fb.get("arf", None)),
                    }
                )

        seen = set()
        deduped: list[dict[str, Any]] = []
        for a in actions:
            key = json.dumps(a, sort_keys=True, default=str)
            if key not in seen:
                seen.add(key)
                deduped.append(a)

        for cand in candidate_answers_for_kind(kind):
            act = {"type": "submit", "answer": cand}
            key = json.dumps(act, sort_keys=True, default=str)
            if key not in seen:
                seen.add(key)
                deduped.append(act)
        return deduped

    def _get_or_init_logits(
        self,
        state_key: tuple[Any, ...],
        actions: Sequence[dict[str, Any]],
    ) -> list[float]:
        vec = self.logits.get(state_key)
        if vec is None or len(vec) != len(actions):
            vec = [0.0] * len(actions)
            if actions and actions[0].get("type") == "inspect":
                vec[0] = self.inspect_init_logit
            self.logits[state_key] = vec
        return vec

    def act(self, observation: dict[str, Any], *, greedy: bool | None = None) -> dict[str, Any]:
        state_key = self._state_key(observation)
        actions = self._available_actions(observation)
        logits = self._get_or_init_logits(state_key, actions)
        probs = _softmax(logits)

        use_greedy = self.greedy if greedy is None else bool(greedy)
        if use_greedy:
            best_idx = max(range(len(actions)), key=lambda i: probs[i])
            return actions[best_idx]

        r = self.rng.random()
        acc = 0.0
        for idx, p in enumerate(probs):
            acc += p
            if r <= acc:
                return actions[idx]
        return actions[-1]

    def update(self, trajectories: list[dict[str, Any]]) -> dict[str, float]:
        super().update(trajectories)
        self.update_steps += 1
        if not trajectories:
            return {"update_steps": float(self.update_steps), "mean_reward": 0.0}

        rewards = [float(t.get("reward", 0.0)) for t in trajectories]
        for traj in trajectories:
            kind = str(traj.get("kind", "unknown"))
            reward = float(traj.get("reward", 0.0))
            baseline = self.baselines.get(kind, 0.5)
            advantage = reward - baseline
            self.baselines[kind] = (
                self.baseline_decay * baseline + (1.0 - self.baseline_decay) * reward
            )

            transitions = traj.get("transitions")
            if not transitions:
                obs = traj.get("observation")
                act = traj.get("action")
                if isinstance(obs, dict) and isinstance(act, dict):
                    transitions = [{"observation": obs, "action": act}]
                else:
                    transitions = []

            for tr in transitions:
                obs = tr.get("observation")
                act = tr.get("action")
                if not isinstance(obs, dict) or not isinstance(act, dict):
                    continue
                state_key = self._state_key(obs)
                actions = self._available_actions(obs)
                logits = self._get_or_init_logits(state_key, actions)
                probs = _softmax(logits)
                act_key = json.dumps(act, sort_keys=True, default=str)
                chosen_idx = None
                for i, candidate in enumerate(actions):
                    if json.dumps(candidate, sort_keys=True, default=str) == act_key:
                        chosen_idx = i
                        break
                if chosen_idx is None:
                    continue

                for i, p in enumerate(probs):
                    grad = (1.0 if i == chosen_idx else 0.0) - p
                    entropy_push = -self.entropy_coef * (math.log(max(p, 1e-8)) + 1.0) * p
                    logits[i] += self.learning_rate * advantage * grad + entropy_push

        return {
            "update_steps": float(self.update_steps),
            "mean_reward": sum(rewards) / len(rewards),
        }

    def parameter_checksum(self) -> str:
        """Retorna um digest SHA-256 determinístico dos parâmetros tabulares."""
        serialized = {
            "logits": {
                repr(k): [round(v, 8) for v in vals]
                for k, vals in sorted(self.logits.items(), key=lambda kv: repr(kv[0]))
            },
            "baselines": {k: round(v, 8) for k, v in sorted(self.baselines.items())},
            "update_steps": self.update_steps,
        }
        return hashlib.sha256(
            json.dumps(serialized, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    def snapshot_state(self) -> dict[str, Any]:
        state = super().snapshot_state()
        state["update_steps"] = self.update_steps
        state["baselines"] = dict(self.baselines)
        state["rng_state"] = _serialize_rng_state(self.rng.getstate())
        return state

    def restore_state(self, state: Any) -> None:
        super().restore_state(state)
        self.update_steps = int(state.get("update_steps", 0))
        self.baselines = dict(state.get("baselines", {}))
        rng_state = state.get("rng_state")
        if rng_state is not None:
            self.rng.setstate(_deserialize_rng_state(rng_state))
