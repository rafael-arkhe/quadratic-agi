from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
import random

from ..core.quadratic_audit_v7 import (
    HAS_BOOLCRYPT,
    classify_h_graph,
    compute_arf_binary,
    enumerate_quadratic_h,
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
        self._sol_cache: Dict[int, List[dict]] = {}

    def _get_solutions(self, k: int) -> List[dict]:
        if k <= 0:
            raise ValueError(f"Dimensão inválida k={k}; esperado k >= 1")
        if k > 4:
            raise ValueError(
                f"Amostragem CP-SAT em TaskGenerator suporta apenas k <= 4 "
                f"(recebido k={k}); para k >= 5 não há cache completo nem "
                "oráculo AGL garantido."
            )
        if k not in self._sol_cache:
            sols, timed_out = enumerate_quadratic_h(k, verbose=False)
            if timed_out or not sols:
                raise RuntimeError(
                    f"Falha ao enumerar soluções CP-SAT completas para k={k}"
                )
            self._sol_cache[k] = sols
        return self._sol_cache[k]

    def _sample_sol(self, k: int) -> dict:
        sols = self._get_solutions(k)
        sol = self.rng.choice(sols)
        return {
            "a0": sol["a0"],
            "a": list(sol["a"]),
            "aij": dict(sol["aij"]),
        }

    def generate(self, kind: str, k: int = 4) -> Task:
        if kind == "classify_graph":
            sol = self._sample_sol(k)
            gtype, cycles = classify_h_graph(sol, k)
            return Task(
                id=f"classify_{k}_{self.rng.randint(0, 10**9)}",
                kind="classify_graph",
                prompt=f"Classifique o grafo de h: {sol}",
                payload={"sol": sol, "k": k},
                solution=(gtype, list(cycles)),
            )

        if kind == "compute_arf":
            sol = self._sample_sol(k)
            rank, arf = compute_arf_binary(sol, k)
            return Task(
                id=f"arf_{k}_{self.rng.randint(0, 10**9)}",
                kind="compute_arf",
                prompt=f"Calcule (rank, Arf) para h: {sol}",
                payload={"sol": sol, "k": k},
                solution=(rank, arf),
            )

        if kind == "agl_equiv":
            if k >= 5 and not HAS_BOOLCRYPT:
                raise ValueError(
                    f"Oráculo AGL indisponível para k={k} (boolcrypt não instalado)"
                )
            sol1 = self._sample_sol(k)
            sol2 = self._sample_sol(k)
            g1 = h_to_g(sol1, k)
            g2 = h_to_g(sol2, k)
            X = frozenset(x for x, v in g1.items() if v == 1)
            Y = frozenset(x for x, v in g2.items() if v == 1)
            answer = is_agl_equivalent(X, Y, k)
            if answer is None:
                raise ValueError(
                    f"Oráculo AGL retornou None para k={k}; "
                    "boolcrypt é necessário para k >= 5"
                )
            return Task(
                id=f"agl_{k}_{self.rng.randint(0, 10**9)}",
                kind="agl_equiv",
                prompt=f"X e Y são AGL-equivalentes? X={sorted(X)}, Y={sorted(Y)}",
                payload={"X": X, "Y": Y, "k": k},
                solution=bool(answer),
            )

        raise ValueError(f"Unknown task kind: {kind}")
