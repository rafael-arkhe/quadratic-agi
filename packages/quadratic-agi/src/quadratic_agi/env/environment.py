from typing import Any, Dict, List, Optional, Tuple

from ..core.quadratic_audit_v7 import (
    classify_h_graph,
    compute_arf_binary,
    find_xor_translation,
    h_to_g,
    is_affine_subspace_or_coset,
    is_coset_pair,
    span_of_diffs,
)
from .tasks import Task, TaskGenerator
from .verifiers import verify


class QuadraticEnv:
    """Ambiente simbólico multipasso com ferramentas algébricas e verificação exata."""

    AVAILABLE_TOOLS: Tuple[str, ...] = (
        "inspect_polynomial",
        "compute_edges",
        "compute_binary_form",
        "eval_h_to_g",
        "submit",
    )

    def __init__(self, task_generator: TaskGenerator, max_steps: int = 10):
        if max_steps < 1:
            raise ValueError(f"max_steps inválido: {max_steps}; esperado >= 1")
        self.task_generator = task_generator
        self.max_steps = max_steps
        self.task: Optional[Task] = None
        self.steps = 0
        self.done = False
        self.history: List[Dict[str, Any]] = []

    def _public_payload(self) -> Dict[str, Any]:
        assert self.task is not None
        payload = self.task.payload
        k = int(payload.get("k", 4))
        if "sol" in payload:
            sol = payload["sol"]
            return {
                "k": k,
                "sol": {
                    "a0": int(sol["a0"]),
                    "a": [int(v) for v in sol["a"]],
                    "aij": {tuple(pair): int(v) for pair, v in sol["aij"].items()},
                },
            }
        return {
            "k": k,
            "X": sorted(int(x) for x in payload.get("X", ())),
            "Y": sorted(int(y) for y in payload.get("Y", ())),
        }

    def _build_observation(self) -> Dict[str, Any]:
        assert self.task is not None
        public_payload = self._public_payload()
        return {
            "task_id": self.task.id,
            "prompt": self.task.prompt,
            "kind": self.task.kind,
            "k": public_payload["k"],
            "step": self.steps,
            "max_steps": self.max_steps,
            "remaining_steps": max(0, self.max_steps - self.steps),
            "payload": public_payload,
            "history": [dict(item) for item in self.history],
            "available_tools": list(self.AVAILABLE_TOOLS),
        }

    def _execute_tool(self, tool_name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        assert self.task is not None
        payload = self.task.payload
        k = int(payload.get("k", 4))

        if tool_name == "inspect_polynomial":
            if "sol" in payload:
                sol = payload["sol"]
                nonzero_aij = {
                    f"{i},{j}": int(v)
                    for (i, j), v in sorted(sol["aij"].items())
                    if v != 0
                }
                return {
                    "a0": int(sol["a0"]),
                    "a": [int(v) for v in sol["a"]],
                    "nonzero_aij": nonzero_aij,
                    "nonzero_count": len(nonzero_aij),
                    "k": k,
                }
            X = payload.get("X", frozenset())
            Y = payload.get("Y", frozenset())
            return {
                "size_X": len(X),
                "size_Y": len(Y),
                "same_size": len(X) == len(Y),
                "k": k,
            }

        if tool_name == "compute_edges":
            if "sol" in payload:
                sol = payload["sol"]
                edges = sorted(
                    (min(i, j), max(i, j))
                    for (i, j), v in sol["aij"].items()
                    if v != 0 and i != j
                )
                degrees = [0] * k
                for i, j in edges:
                    if i < k:
                        degrees[i] += 1
                    if j < k:
                        degrees[j] += 1
                gtype, cycles = classify_h_graph(sol, k)
                return {
                    "edges": edges,
                    "edge_count": len(edges),
                    "degrees": degrees,
                    "cycles": list(cycles),
                    "graph_class": gtype,
                }
            X = payload.get("X", frozenset())
            Y = payload.get("Y", frozenset())
            xor_t = find_xor_translation(X, Y)
            return {
                "same_size": len(X) == len(Y),
                "has_xor_translation": xor_t is not None,
                "xor_translation": xor_t,
                "is_coset_pair": bool(is_coset_pair(X, Y)),
            }

        if tool_name == "compute_binary_form":
            if "sol" in payload:
                sol = payload["sol"]
                odd_edges = sorted(
                    (min(i, j), max(i, j))
                    for (i, j), v in sol["aij"].items()
                    if v % 2 != 0 and i != j
                )
                rank, arf = compute_arf_binary(sol, k)
                return {
                    "odd_edges": odd_edges,
                    "odd_edge_count": len(odd_edges),
                    "rank": rank,
                    "arf": arf,
                }
            X = payload.get("X", frozenset())
            Y = payload.get("Y", frozenset())
            span_x = span_of_diffs(X)
            span_y = span_of_diffs(Y)
            return {
                "span_size_X": len(span_x),
                "span_size_Y": len(span_y),
                "same_span_size": len(span_x) == len(span_y),
            }

        if tool_name == "eval_h_to_g":
            if "sol" in payload:
                g = h_to_g(payload["sol"], k)
                pos = sum(1 for v in g.values() if v == 1)
                neg = sum(1 for v in g.values() if v == -1)
                zeros = sum(1 for v in g.values() if v == 0)
                return {
                    "support_pos": pos,
                    "support_neg": neg,
                    "zeros": zeros,
                    "domain_size": 1 << k,
                }
            X = payload.get("X", frozenset())
            Y = payload.get("Y", frozenset())
            return {
                "X_is_affine": bool(is_affine_subspace_or_coset(X)),
                "Y_is_affine": bool(is_affine_subspace_or_coset(Y)),
                "symmetric_diff_size": len(set(X) ^ set(Y)),
            }

        return {"error": f"ferramenta desconhecida: {tool_name}", "args": dict(args)}

    def reset(
        self,
        kind: str = "classify_graph",
        k: int = 4,
        task: Optional[Task] = None,
    ) -> Dict[str, Any]:
        self.task = task if task is not None else self.task_generator.generate(kind, k)
        self.steps = 0
        self.done = False
        self.history = []
        return self._build_observation()

    def step(self, action: Any) -> Tuple[Dict[str, Any], float, bool, Dict[str, Any]]:
        if self.task is None:
            raise RuntimeError("Ambiente não reiniciado; chame reset() primeiro.")
        if self.done:
            raise RuntimeError("Episódio já encerrado; chame reset() primeiro.")

        self.steps += 1

        # Ação estruturada de ferramenta {"tool": ..., ...} ou resposta direta (submit implícito)
        if isinstance(action, dict) and "tool" in action:
            tool_name = str(action["tool"])
            tool_args = action.get("args") if isinstance(action.get("args"), dict) else {}
            is_submit = tool_name == "submit"
            answer = action.get("answer")
        else:
            tool_name = "submit"
            tool_args = {}
            is_submit = True
            answer = action

        if is_submit:
            reward = float(verify(self.task, answer))
            self.done = True
            self.history.append(
                {
                    "step": self.steps,
                    "tool": "submit",
                    "answer": answer,
                    "reward": reward,
                }
            )
            info = {
                "task_id": self.task.id,
                "solution": self.task.solution,
                "steps": self.steps,
                "submitted": True,
                "truncated": False,
                "tool": "submit",
            }
            return self._build_observation(), reward, True, info

        output = self._execute_tool(tool_name, tool_args)
        self.history.append(
            {
                "step": self.steps,
                "tool": tool_name,
                "output": output,
            }
        )

        truncated = self.steps >= self.max_steps
        self.done = truncated
        info = {
            "task_id": self.task.id,
            "solution": self.task.solution if self.done else None,
            "steps": self.steps,
            "submitted": False,
            "truncated": truncated,
            "tool": tool_name,
            "tool_output": output,
        }
        return self._build_observation(), 0.0, self.done, info
