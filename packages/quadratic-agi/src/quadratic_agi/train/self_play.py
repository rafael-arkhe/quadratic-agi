from __future__ import annotations

import os
from typing import Any, Callable, Dict, List, Mapping, Optional

from agi_core.infra import (
    GovernanceSidecarClient,
    SidecarConfig,
    blake3_hex,
    build_rsi_evidence_bundle,
    canonical_json_bytes,
)
from agi_core.metacognition.interrupt import MetacognitiveProfile
from agi_core.metacognition.rollback import RollbackManager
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
        if not store.is_bound(self._layer_name):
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
        accepted = int(state.get("accepted_count", state.get("committed_count", 0)))
        del self.results[accepted:]
        if "processed_count" in state:
            self.processed_count = int(state["processed_count"])
        if "agl_error_count" in state:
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
    governance_client: Optional[GovernanceSidecarClient] = None,
    rollback_manager: Optional[RollbackManager] = None,
    checkpoint_window: int = 256,
    profile: Optional[MetacognitiveProfile] = None,
    constraint_outcomes: Optional[Mapping[str, VerificationOutcome]] = None,
) -> List[Dict]:
    if checkpoint_window <= 0:
        raise ValueError("checkpoint_window deve ser > 0.")

    client: Optional[GovernanceSidecarClient] = governance_client
    if client is None and os.environ.get("ARKHE_GOVERNANCE_SOCKET"):
        client = GovernanceSidecarClient(
            SidecarConfig.from_env(runtime_id="quadratic-agi-self-play")
        )

    rb_manager = rollback_manager or RollbackManager()
    sidecar_profile = profile or MetacognitiveProfile(
        metacognitive_accuracy=VerificationOutcome.PASS,
        error_recovery=VerificationOutcome.PASS,
    )
    sidecar_constraints = (
        dict(constraint_outcomes)
        if constraint_outcomes is not None
        else {"self_play_integrity": VerificationOutcome.PASS}
    )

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

    batch_results: List[Dict[str, Any]] = []
    staged: List[Dict[str, Any]] = []
    agl_errors = 0
    window_index = 0
    last_cp_id = "self_play_cp_0"

    def _merged_layers(committed_count: int) -> Dict[str, Any]:
        layers: Dict[str, Any] = {}
        if (
            rb_manager.current_state_id
            and rb_manager.current_state_id in rb_manager.checkpoints
        ):
            prev = rb_manager.checkpoints[rb_manager.current_state_id].layer_states
            for lname, lval in prev.items():
                layers[lname] = lval
        layers["self_play"] = {"committed_count": committed_count, "k": k}
        return layers

    if client is not None:
        if not rb_manager.state_store.is_bound("self_play"):
            rb_manager.state_store.bind_layer(
                "self_play", {"committed_count": 0, "k": k}
            )
        base_cp_id = "self_play_cp_0"
        if base_cp_id not in rb_manager.checkpoints:
            rb_manager.save_checkpoint(base_cp_id, _merged_layers(0))
        last_cp_id = rb_manager.current_state_id or base_cp_id

    def _commit_window(window_sols_seen: int) -> None:
        nonlocal window_index, last_cp_id
        if client is None:
            return
        window_index += 1
        checkpoint_digest = blake3_hex(
            canonical_json_bytes(
                {
                    "committed_count": len(batch_results),
                    "k": k,
                    "staged_count": len(staged),
                    "window_index": window_index,
                    "window_sols_seen": window_sols_seen,
                }
            )
        )
        evidence_bundle = build_rsi_evidence_bundle(
            [
                {
                    "effective_rank": float(max(1, len(staged))),
                    "entropy": 0.5,
                    "grad_norm": 0.0,
                    "loss": 0.0,
                    "purity": 1.0,
                    "visibility": 1.0,
                    "s_measure": 1.0,
                    "param_delta_hash": checkpoint_digest,
                }
            ],
            dim=k,
            mode="quadratic_self_play",
            optimizer="cp_sat_batch",
            signing_key=client.config.telemetry_signing_key_hex,
        )
        client.request_gate_lease(
            checkpoint_digest=checkpoint_digest,
            profile=sidecar_profile,
            constraint_outcomes=sidecar_constraints,
            evidence_bundle=evidence_bundle,
            rollback_manager=rb_manager,
            checkpoint_id=last_cp_id,
        )
        batch_results.extend(staged)
        staged.clear()
        next_cp_id = f"self_play_cp_{window_index}"
        if next_cp_id not in rb_manager.checkpoints:
            rb_manager.save_checkpoint(next_cp_id, _merged_layers(len(batch_results)))
            last_cp_id = next_cp_id

    window_seen = 0
    for sol in sols:
        state_layer.processed_count += 1
        window_seen += 1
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
            item = {
                "gtype": gtype,
                "cycles": cycles,
                "agl_equiv": eq,
                "sol": sol,
            }
            if client is not None:
                staged.append(item)
            else:
                batch_results.append(item)

        if client is not None and window_seen >= checkpoint_window:
            _commit_window(window_seen)
            window_seen = 0

    if client is not None and (window_seen > 0 or window_index == 0):
        _commit_window(window_seen)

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
        if profile is not None:
            return profile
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
        commit_profile = _compute_profile()
    except Exception as exc:
        cp_id = active_runtime.checkpoint()
        active_runtime._rollback_fail_closed(
            cp_id,
            f"Fail-closed halt: self_play telemetry_hook raised an error: {exc}",
            error=str(exc),
            action="halt",
        )
        return list(state_layer.results)

    active_runtime.guard_commit(
        profile=commit_profile,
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

    return list(state_layer.results)
