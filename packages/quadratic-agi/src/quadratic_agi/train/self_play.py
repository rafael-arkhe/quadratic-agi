from typing import Dict, List

from ..core.quadratic_audit_v7 import (
    classify_h_graph,
    enumerate_quadratic_h,
    h_to_g,
    is_agl_equivalent,
)


def run_self_play(
    k: int = 4,
    timeout: int = 60,
    max_solutions: int = 1_000_000,
    require_complete: bool = True,
) -> List[Dict]:
    sols, timed_out = enumerate_quadratic_h(
        k, timeout=timeout, max_solutions=max_solutions, verbose=False
    )
    if timed_out and require_complete:
        raise RuntimeError(
            f"Enumeração CP-SAT incompleta em run_self_play(k={k}): "
            f"obtidas {len(sols)} soluções (timeout={timeout}s, "
            f"max_solutions={max_solutions})."
        )
    results = []

    for sol in sols:
        gtype, cycles = classify_h_graph(sol, k)
        if gtype == "cycle_4":
            g = h_to_g(sol, k)
            X = frozenset(x for x, v in g.items() if v == 1)
            Y = frozenset(x for x, v in g.items() if v == -1)
            try:
                eq = is_agl_equivalent(X, Y, k)
            except Exception:
                eq = None
            results.append(
                {
                    "gtype": gtype,
                    "cycles": cycles,
                    "agl_equiv": eq,
                    "sol": sol,
                }
            )

    return results
