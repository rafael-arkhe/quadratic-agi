from typing import Any, Dict, List, Optional, Tuple

from ..core.quadratic_audit_v7 import (
    find_xor_translation,
    is_affine_subspace_or_coset,
    is_coset_pair,
    span_of_diffs,
)
from .tasks import Task, TaskGenerator
from .verifiers import verify


def _inspect_graph_stats(sol: Dict[str, Any], k: int) -> Dict[str, Any]:
    edges = sorted(
        {
            (min(i, j), max(i, j))
            for (i, j), v in sol["aij"].items()
            if v != 0 and i != j
        }
    )
    deg = [0] * k
    for i, j in edges:
        deg[i] += 1
        deg[j] += 1
    nonzero_degrees = tuple(sorted(d for d in deg if d > 0))
    odd_edges = sum(
        1 for (i, j), v in sol["aij"].items() if v % 2 != 0 and i != j
    )
    return {
        "k": k,
        "num_edges": len(edges),
        "degree_sequence": nonzero_degrees,
        "max_degree": max(deg) if deg else 0,
        "num_odd_edges": odd_edges,
    }


def _f2_matrix_rank(B: List[List[int]]) -> int:
    rows = [row[:] for row in B]
    n = len(rows)
    rank = 0
    for col in range(n):
        pivot = None
        for r in range(rank, n):
            if rows[r][col] == 1:
                pivot = r
                break
        if pivot is None:
            continue
        rows[rank], rows[pivot] = rows[pivot], rows[rank]
        for r in range(n):
            if r != rank and rows[r][col] == 1:
                rows[r] = [rows[r][c] ^ rows[rank][c] for c in range(n)]
        rank += 1
    return rank


def _inspect_arf_features(sol: Dict[str, Any], k: int) -> Dict[str, Any]:
    aij_bin = {
        (min(i, j), max(i, j)): 1
        for (i, j), v in sol["aij"].items()
        if v % 2 != 0 and i != j
    }
    if not aij_bin:
        return {
            "k": k,
            "num_odd_aij": 0,
            "rank_f2": 0,
            "balance_sign": 0,
        }

    B = [[0] * k for _ in range(k)]
    for (i, j) in aij_bin:
        B[i][j] = 1
        B[j][i] = 1
    rank = _f2_matrix_rank(B)

    n = 1 << k
    a_bin = [v % 2 for v in sol["a"]]
    zeros = 0
    for x in range(n):
        val = 0
        for i in range(k):
            if (x >> i) & 1:
                val ^= a_bin[i]
        for (i, j) in aij_bin:
            if ((x >> i) & 1) and ((x >> j) & 1):
                val ^= 1
        if val == 0:
            zeros += 1
    half = n // 2
    if zeros > half:
        balance_sign = 1
    elif zeros < half:
        balance_sign = -1
    else:
        balance_sign = 0

    return {
        "k": k,
        "num_odd_aij": len(aij_bin),
        "rank_f2": rank,
        "balance_sign": balance_sign,
    }


def _inspect_agl_features(
    X: frozenset, Y: frozenset, k: int
) -> Dict[str, Any]:
    span_x = span_of_diffs(X)
    span_y = span_of_diffs(Y)
    same_size = len(X) == len(Y)
    same_span_size = len(span_x) == len(span_y)
    coset = is_coset_pair(X, Y) if same_size else False
    xor_t = find_xor_translation(X, Y) if same_size else None
    full_size = 1 << k
    trivial = len(X) in (0, 1, full_size - 1, full_size) and same_size
    return {
        "k": k,
        "size_x": len(X),
        "size_y": len(Y),
        "same_size": same_size,
        "same_span_size": same_span_size,
        "is_affine_x": is_affine_subspace_or_coset(X),
        "is_affine_y": is_affine_subspace_or_coset(Y),
        "is_coset_pair": coset,
        "has_xor_translation": xor_t is not None,
        "is_trivial_size": trivial,
    }


class QuadraticEnv:
    def __init__(self, task_generator: TaskGenerator, max_steps: int = 10):
        if max_steps < 1:
            raise ValueError("max_steps deve ser >= 1")
        self.task_generator = task_generator
        self.max_steps = max_steps
        self.task: Optional[Task] = None
        self.steps = 0
        self._done = False
        self._tool_feedback: Dict[str, Dict[str, Any]] = {}
        self._history: List[Dict[str, Any]] = []

    def available_tools(self) -> List[str]:
        if self.task is None:
            return []
        if self.task.kind == "classify_graph":
            return ["graph_stats", "summary"]
        if self.task.kind == "compute_arf":
            return ["arf_features", "summary"]
        if self.task.kind == "agl_equiv":
            return ["agl_features", "summary"]
        return ["summary"]

    def _build_observation(self) -> Dict[str, Any]:
        assert self.task is not None
        return {
            "prompt": self.task.prompt,
            "kind": self.task.kind,
            "k": self.task.payload.get("k"),
            "step": self.steps,
            "max_steps": self.max_steps,
            "remaining_budget": max(0, self.max_steps - self.steps),
            "tool_feedback": dict(self._tool_feedback),
            "history": list(self._history),
            "available_tools": self.available_tools(),
            "done": self._done,
        }

    def _run_inspection_tool(self, tool_name: str) -> Dict[str, Any]:
        assert self.task is not None
        kind = self.task.kind
        payload = self.task.payload
        k = int(payload["k"])

        if tool_name == "summary":
            if kind == "classify_graph":
                return _inspect_graph_stats(payload["sol"], k)
            if kind == "compute_arf":
                return _inspect_arf_features(payload["sol"], k)
            if kind == "agl_equiv":
                return _inspect_agl_features(payload["X"], payload["Y"], k)

        if tool_name == "graph_stats" and "sol" in payload:
            return _inspect_graph_stats(payload["sol"], k)
        if tool_name == "arf_features" and "sol" in payload:
            return _inspect_arf_features(payload["sol"], k)
        if tool_name == "agl_features" and "X" in payload and "Y" in payload:
            return _inspect_agl_features(payload["X"], payload["Y"], k)

        return {"error": f"ferramenta indisponível para {kind}: {tool_name}"}

    def reset(
        self,
        kind: str = "classify_graph",
        k: int = 4,
        task: Optional[Task] = None,
    ) -> Dict[str, Any]:
        self.task = task if task is not None else self.task_generator.generate(kind, k)
        self.steps = 0
        self._done = False
        self._tool_feedback = {}
        self._history = []
        return self._build_observation()

    def step(self, action: Any) -> Tuple[Dict[str, Any], float, bool, Dict[str, Any]]:
        if self.task is None:
            raise RuntimeError("Environment not reset")
        if self._done:
            raise RuntimeError("Episode already finished; call reset()")

        self.steps += 1

        is_structured_inspect = (
            isinstance(action, dict) and action.get("type") == "inspect"
        )
        is_structured_submit = (
            isinstance(action, dict) and action.get("type") == "submit"
        )

        if is_structured_inspect:
            tool_name = str(action.get("tool", "summary"))
            feedback = self._run_inspection_tool(tool_name)
            self._tool_feedback[tool_name] = feedback
            self._history.append(
                {
                    "step": self.steps,
                    "type": "inspect",
                    "tool": tool_name,
                    "feedback": feedback,
                }
            )
            reward = 0.0
            self._done = self.steps >= self.max_steps
            done_reason = "max_steps" if self._done else "in_progress"
            obs = self._build_observation()
            info = {
                "task_id": self.task.id,
                "solution": self.task.solution,
                "action_type": "inspect",
                "tool": tool_name,
                "steps": self.steps,
                "remaining_budget": obs["remaining_budget"],
                "done_reason": done_reason,
            }
            return obs, reward, self._done, info

        answer = action.get("answer") if is_structured_submit else action
        reward = verify(self.task, answer)
        self._done = True
        self._history.append(
            {
                "step": self.steps,
                "type": "submit",
                "answer": answer,
                "reward": reward,
            }
        )
        obs = self._build_observation()
        info = {
            "task_id": self.task.id,
            "solution": self.task.solution,
            "action_type": "submit",
            "steps": self.steps,
            "remaining_budget": obs["remaining_budget"],
            "done_reason": "submit",
        }
        return obs, reward, self._done, info
