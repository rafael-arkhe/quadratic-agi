from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence
import random

from ..core.quadratic_audit_v7 import (
    HAS_BOOLCRYPT,
    classify_h_graph,
    compute_arf_binary,
    enumerate_quadratic_h,
    h_to_g,
    is_agl_equivalent,
)

DEFAULT_TASK_KINDS = ("classify_graph", "compute_arf", "agl_equiv")


@dataclass
class Task:
    id: str
    kind: str
    prompt: str
    payload: Dict[str, Any]
    solution: Optional[Any] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class TaskGenerator:
    """Gerador híbrido de tarefas algébricas.

    - Para ``k <= 4``, usa cache de enumeração CP-SAT completa.
    - Para ``k >= 5``, usa amostragem CP-SAT limitada sob demanda, mantendo a
      exigência de ``HAS_BOOLCRYPT`` para tarefas ``agl_equiv``.
    """

    def __init__(
        self,
        seed: int = 0,
        bounded_timeout: int = 10,
        bounded_batch_size: int = 64,
        k5_timeout: Optional[int] = None,
        k5_max_solutions: Optional[int] = None,
    ):
        self.rng = random.Random(seed)
        self.bounded_timeout = k5_timeout if k5_timeout is not None else bounded_timeout
        self.bounded_batch_size = (
            k5_max_solutions if k5_max_solutions is not None else bounded_batch_size
        )
        self._sol_cache: Dict[int, List[dict]] = {}
        self._bounded_pool: Dict[tuple[int, int, int], List[dict]] = {}

    def _get_solutions(
        self,
        k: int,
        *,
        timeout: Optional[int] = None,
        max_solutions: Optional[int] = None,
    ) -> List[dict]:
        if k <= 0:
            raise ValueError(f"Dimensão inválida k={k}; esperado k >= 1")
        if k <= 4:
            if k not in self._sol_cache:
                sols, timed_out = enumerate_quadratic_h(k, verbose=False)
                if timed_out or not sols:
                    raise RuntimeError(
                        f"Falha ao enumerar soluções CP-SAT completas para k={k}"
                    )
                self._sol_cache[k] = sols
            return self._sol_cache[k]

        return self._sample_bounded_pool(
            k, timeout=timeout, max_solutions=max_solutions
        )

    def _sample_bounded_pool(
        self,
        k: int,
        *,
        timeout: Optional[int] = None,
        max_solutions: Optional[int] = None,
    ) -> List[dict]:
        effective_timeout = self.bounded_timeout if timeout is None else timeout
        effective_max_solutions = (
            self.bounded_batch_size if max_solutions is None else max_solutions
        )
        cache_key = (k, effective_timeout, effective_max_solutions)
        pool = self._bounded_pool.get(cache_key)
        if not pool:
            sols, _ = enumerate_quadratic_h(
                k,
                timeout=effective_timeout,
                max_solutions=effective_max_solutions,
                verbose=False,
            )
            if not sols:
                raise RuntimeError(
                    f"Falha na amostragem CP-SAT limitada sob demanda para k={k}"
                )
            self._bounded_pool[cache_key] = sols
            pool = sols
        return pool

    def _sample_sol(
        self,
        k: int,
        *,
        timeout: Optional[int] = None,
        max_solutions: Optional[int] = None,
    ) -> dict:
        sols = self._get_solutions(
            k, timeout=timeout, max_solutions=max_solutions
        )
        sol = self.rng.choice(sols)
        return {
            "a0": sol["a0"],
            "a": list(sol["a"]),
            "aij": dict(sol["aij"]),
        }

    def curriculum_k(
        self,
        step: int,
        total_steps: int,
        k_schedule: Sequence[int] = (2, 3, 4),
    ) -> int:
        if not k_schedule:
            raise ValueError("k_schedule não pode ser vazio")
        if total_steps <= 1:
            return int(k_schedule[-1])
        progress = max(0.0, min(0.999999, step / float(total_steps)))
        idx = int(progress * len(k_schedule))
        return int(k_schedule[idx])

    def sample_curriculum(
        self,
        step: int,
        total_steps: int,
        kinds: Sequence[str] = DEFAULT_TASK_KINDS,
        k_schedule: Sequence[int] = (2, 3, 4),
    ) -> Task:
        k = self.curriculum_k(step, total_steps, k_schedule=k_schedule)
        kind = self.rng.choice(list(kinds))
        task = self.generate(kind=kind, k=k)
        task.metadata["curriculum_step"] = step
        task.metadata["curriculum_k"] = k
        return task

    def generate(
        self,
        kind: str,
        k: int = 4,
        *,
        timeout: Optional[int] = None,
        max_solutions: Optional[int] = None,
    ) -> Task:
        if kind == "classify_graph":
            sol = self._sample_sol(
                k, timeout=timeout, max_solutions=max_solutions
            )
            gtype, cycles = classify_h_graph(sol, k)
            return Task(
                id=f"classify_{k}_{self.rng.randint(0, 10**9)}",
                kind="classify_graph",
                prompt=f"Classifique o grafo de h: {sol}",
                payload={"sol": sol, "k": k},
                solution=(gtype, list(cycles)),
                metadata={"k": k, "bounded_search": k >= 5},
            )

        if kind == "compute_arf":
            sol = self._sample_sol(
                k, timeout=timeout, max_solutions=max_solutions
            )
            rank, arf = compute_arf_binary(sol, k)
            return Task(
                id=f"arf_{k}_{self.rng.randint(0, 10**9)}",
                kind="compute_arf",
                prompt=f"Calcule (rank, Arf) para h: {sol}",
                payload={"sol": sol, "k": k},
                solution=(rank, arf),
                metadata={"k": k, "bounded_search": k >= 5},
            )

        if kind == "agl_equiv":
            if k >= 5 and not HAS_BOOLCRYPT:
                raise ValueError(
                    f"Oráculo AGL indisponível para k={k} (boolcrypt não instalado)"
                )
            sol1 = self._sample_sol(
                k, timeout=timeout, max_solutions=max_solutions
            )
            sol2 = self._sample_sol(
                k, timeout=timeout, max_solutions=max_solutions
            )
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
                metadata={"k": k, "bounded_search": k >= 5},
            )

        raise ValueError(f"Unknown task kind: {kind}")
