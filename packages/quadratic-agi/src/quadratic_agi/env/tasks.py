from dataclasses import dataclass, field
from typing import Any, Dict, Optional
import random

from ..core.quadratic_audit_v7 import (
    classify_h_graph,
    compute_arf_binary,
    h_to_g,
    is_agl_equivalent,
)


@dataclass
class Task:
    id: str
    kind: str
    prompt: str
    payload: Dict[str, Any]
    solution: Optional[Any] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class TaskGenerator:
    def __init__(self, seed: int = 0):
        self.rng = random.Random(seed)

    def _random_sol(self, k: int) -> dict:
        a0 = self.rng.randint(-4, 4)
        a = [self.rng.randint(-4, 4) for _ in range(k)]
        aij = {}
        for i in range(k):
            for j in range(i + 1, k):
                aij[(i, j)] = self.rng.choice([-4, -2, 0, 2, 4])
        return {"a0": a0, "a": a, "aij": aij}

    def generate(self, kind: str, k: int = 4) -> Task:
        if kind == "classify_graph":
            sol = self._random_sol(k)
            gtype, cycles = classify_h_graph(sol, k)
            return Task(
                id=f"classify_{k}_{self.rng.randint(0, 10**9)}",
                kind="classify_graph",
                prompt=f"Classifique o grafo de h: {sol}",
                payload={"sol": sol, "k": k},
                solution=(gtype, list(cycles)),
            )

        if kind == "compute_arf":
            sol = self._random_sol(k)
            rank, arf = compute_arf_binary(sol, k)
            return Task(
                id=f"arf_{k}_{self.rng.randint(0, 10**9)}",
                kind="compute_arf",
                prompt=f"Calcule (rank, Arf) para h: {sol}",
                payload={"sol": sol, "k": k},
                solution=(rank, arf),
            )

        if kind == "agl_equiv":
            sol1 = self._random_sol(k)
            sol2 = self._random_sol(k)
            g1 = h_to_g(sol1, k)
            g2 = h_to_g(sol2, k)
            X = frozenset(x for x, v in g1.items() if v == 1)
            Y = frozenset(x for x, v in g2.items() if v == 1)
            try:
                answer = is_agl_equivalent(X, Y, k)
            except Exception:
                answer = False
            return Task(
                id=f"agl_{k}_{self.rng.randint(0, 10**9)}",
                kind="agl_equiv",
                prompt=f"X e Y são AGL-equivalentes? X={sorted(X)}, Y={sorted(Y)}",
                payload={"X": X, "Y": Y, "k": k},
                solution=bool(answer),
            )

        raise ValueError(f"Unknown task kind: {kind}")
