from abc import ABC, abstractmethod
import copy
import hashlib
import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import torch
    import torch.nn as nn
    from torch.distributions import Categorical

    HAS_TORCH = True
except ImportError:  # pragma: no cover - exercitado sem extra [train]
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]
    Categorical = None  # type: ignore[assignment]
    HAS_TORCH = False


TASK_KINDS: Tuple[str, ...] = ("classify_graph", "compute_arf", "agl_equiv")
INTERMEDIATE_TOOLS: Tuple[str, ...] = (
    "inspect_polynomial",
    "compute_edges",
    "compute_binary_form",
    "eval_h_to_g",
)

CLASSIFY_CANDIDATES: Tuple[Tuple[str, List[int]], ...] = (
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

ARF_CANDIDATES: Tuple[Tuple[int, Optional[int]], ...] = (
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

AGL_CANDIDATES: Tuple[bool, ...] = (True, False)


def _build_action_catalog() -> List[Dict[str, Any]]:
    catalog: List[Dict[str, Any]] = []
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


ACTION_CATALOG: List[Dict[str, Any]] = _build_action_catalog()
NUM_ACTIONS: int = len(ACTION_CATALOG)
DEFAULT_MAX_K: int = 8
# Dimensão fixa: 3 (kind) + 3 (k, step, remaining) + 1 (a0) + max_k (a)
# + 8 (estatísticas de aij/grafo) + 4 (estatísticas AGL X/Y) + 4 (histórico de ferramentas)
# + 4 (saídas numéricas resumidas das ferramentas)
FEATURE_DIM: int = 3 + 3 + 1 + DEFAULT_MAX_K + 8 + 4 + len(INTERMEDIATE_TOOLS) + 4


def encode_observation(
    observation: Dict[str, Any],
    max_k: int = DEFAULT_MAX_K,
) -> List[float]:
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

    # Resumo numérico das saídas já obtidas no histórico de ferramentas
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
    return kind_vec + meta_vec + [a0_val] + a_vec + poly_stats + agl_stats + tool_flags + hist_summary


def _find_tool_output(observation: Dict[str, Any], tool_name: str) -> Optional[Dict[str, Any]]:
    for item in reversed(observation.get("history") or []):
        if item.get("tool") == tool_name and isinstance(item.get("output"), dict):
            return item["output"]
    return None


def valid_action_mask(observation: Dict[str, Any]) -> List[bool]:
    """Retorna máscara booleana das ações válidas para o estado atual."""
    kind = str(observation.get("kind", ""))
    remaining = int(observation.get("remaining_steps", 1))
    history = observation.get("history") or []
    called_tools = {str(h.get("tool", "")) for h in history}
    has_graph_out = _find_tool_output(observation, "compute_edges") is not None
    has_arf_out = _find_tool_output(observation, "compute_binary_form") is not None

    mask: List[bool] = []
    for spec in ACTION_CATALOG:
        spec_kind = spec["kind"]
        if spec_kind == "tool":
            # Não permite ferramenta intermediária no último passo nem repetição trivial
            allow_tool = remaining > 1 and spec["tool"] not in called_tools
            mask.append(allow_tool)
        elif spec_kind == "submit_tool_graph":
            mask.append(kind == "classify_graph" and has_graph_out)
        elif spec_kind == "submit_tool_arf":
            mask.append(kind == "compute_arf" and has_arf_out)
        else:
            mask.append(spec["task_kind"] == kind)

    if not any(mask):
        # Fallback seguro: habilita todas as submissões
        mask = [spec["kind"] == "submit" for spec in ACTION_CATALOG]
    return mask


def action_index_to_env_action(action_idx: int, observation: Dict[str, Any]) -> Dict[str, Any]:
    """Converte um índice discreto do catálogo em ação estruturada do QuadraticEnv."""
    spec = ACTION_CATALOG[action_idx]
    spec_kind = spec["kind"]
    if spec_kind == "tool":
        return {"tool": spec["tool"], "args": {}}
    if spec_kind == "submit_tool_graph":
        out = _find_tool_output(observation, "compute_edges") or {}
        gtype = out.get("graph_class", "empty")
        cycles = list(out.get("cycles", []))
        return {"tool": "submit", "answer": (gtype, cycles)}
    if spec_kind == "submit_tool_arf":
        out = _find_tool_output(observation, "compute_binary_form") or {}
        rank = int(out.get("rank", 0))
        arf = out.get("arf", None)
        return {"tool": "submit", "answer": (rank, arf)}
    return {"tool": "submit", "answer": spec["answer"]}


def _serialize_rng_state(state: tuple) -> Dict[str, Any]:
    version, internal_state, gauss_next = state
    return {
        "version": int(version),
        "internal_state": [int(x) for x in internal_state],
        "gauss_next": None if gauss_next is None else float(gauss_next),
    }


def _deserialize_rng_state(data: Dict[str, Any]) -> tuple:
    return (
        int(data["version"]),
        tuple(int(x) for x in data["internal_state"]),
        None if data["gauss_next"] is None else float(data["gauss_next"]),
    )


class Policy(ABC):
    """Base policy interface implementing RestorableLayer for L4 rollback."""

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
    def act(self, observation: Dict[str, Any]) -> Any:
        ...

    def update(self, trajectories: list) -> None:
        self.update_count = getattr(self, "update_count", 0) + 1

    def snapshot_state(self) -> Dict[str, Any]:
        """Returns a deterministic, JSON-serializable snapshot of policy state."""
        return {
            "update_count": int(getattr(self, "update_count", 0)),
        }

    def restore_state(self, state: Any) -> None:
        """Restores policy state from a verified checkpoint (RestorableLayer)."""
        if not isinstance(state, dict):
            raise TypeError("Policy.restore_state expects a dict snapshot.")
        self.update_count = int(state.get("update_count", 0))


class RandomPolicy(Policy):
    def __init__(self, seed: int = 0):
        super().__init__()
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
            return {"tool": "submit", "answer": ("empty", [])}
        if kind == "compute_arf":
            return {"tool": "submit", "answer": (0, None)}
        if kind == "agl_equiv":
            return self.rng.choice([True, False])
        return None

    def snapshot_state(self) -> Dict[str, Any]:
        state = super().snapshot_state()
        state["rng_state"] = _serialize_rng_state(self.rng.getstate())
        return state

    def restore_state(self, state: Any) -> None:
        super().restore_state(state)
        rng_state = state.get("rng_state")
        if rng_state is not None:
            self.rng.setstate(_deserialize_rng_state(rng_state))
