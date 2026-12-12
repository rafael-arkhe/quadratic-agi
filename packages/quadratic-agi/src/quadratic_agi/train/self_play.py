from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from agi_core.metacognition.interrupt import MetacognitiveProfile
from agi_core.orchestration.cost_model import Plan
from agi_core.orchestration.guarded_runtime import GuardedRuntime
from agi_core.teleology.constraint_engine import VerificationOutcome

from ..core.quadratic_audit_v7 import (
    classify_h_graph,
    enumerate_quadratic_h,
    h_to_g,
    is_agl_equivalent,
)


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
    runtime: Optional[GuardedRuntime] = None,
    telemetry_hook: Optional[
        Callable[[Dict[str, Any]], MetacognitiveProfile]
    ] = None,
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

    active_runtime = runtime if runtime is not None else GuardedRuntime()
    state_layer = _SelfPlayStateLayer()
    active_runtime.register_layer("self_play", state_layer)

    # Record initial verified checkpoint before processing any candidate solutions.
    batch_results: List[Dict[str, Any]] = []
    agl_errors = 0

    for sol in sols:
        state_layer.processed_count += 1
        gtype, cycles = classify_h_graph(sol, k)
        if gtype == "cycle_4":
            g = h_to_g(sol, k)
            X = frozenset(x for x, v in g.items() if v == 1)
            Y = frozenset(x for x, v in g.items() if v == -1)
            try:
                eq = is_agl_equivalent(X, Y, k)
            except Exception:
                eq = None
                agl_errors += 1
                state_layer.agl_error_count += 1
            batch_results.append(
                {
                    "gtype": gtype,
                    "cycles": cycles,
                    "agl_equiv": eq,
                    "sol": sol,
                }
            )

    trajectory = {
        "k": int(k),
        "total_solutions": len(sols),
        "timed_out": bool(timed_out),
        "cycle_4_count": len(batch_results),
        "agl_error_count": agl_errors,
    }

    def _compute_profile() -> MetacognitiveProfile:
        if telemetry_hook is not None:
            return telemetry_hook(trajectory)
        ma = (
            VerificationOutcome.FAIL
            if (timed_out and require_complete)
            else VerificationOutcome.PASS
        )
        er = (
            VerificationOutcome.PASS
            if agl_errors == 0
            else VerificationOutcome.FAIL
        )
        return MetacognitiveProfile(
            metacognitive_accuracy=ma,
            error_recovery=er,
        )

    def _commit_results() -> List[Dict[str, Any]]:
        state_layer.results.extend(batch_results)
        return state_layer.results

    try:
        profile = _compute_profile()
    except Exception as exc:
        cp_id = active_runtime.checkpoint()
        active_runtime._rollback_fail_closed(
            cp_id,
            f"Fail-closed halt: self_play telemetry_hook raised an error: {exc}",
            error=str(exc),
            action="halt",
        )
        return list(state_layer.results)

    guarded = active_runtime.guard_commit(
        profile=profile,
        trajectory=trajectory,
        objective=f"self_play:k={k}",
        commit_fn=_commit_results,
        plan=Plan(
            name=f"self_play_k{k}",
            operations=max(1, len(sols)),
            energy_cost=0.0,
            expected_mfu=0.0,
        ),
    )

    if not guarded.committed:
        return list(state_layer.results)

    return list(state_layer.results)
