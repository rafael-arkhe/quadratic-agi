from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Callable, Dict, Generic, Optional, Tuple, TypeVar

from ..core.registry import Registry, RestorableLayer
from ..core.state_store import thaw_canonical
from ..metacognition.gate import GateDecision, MetacognitiveGate
from ..metacognition.interrupt import InterruptAuthority, MetacognitiveProfile
from ..metacognition.rollback import Checkpoint, RollbackManager
from ..teleology.constraint_engine import ConstraintEngine, VerificationOutcome
from ..teleology.evaluator import TrajectoryEvaluator
from .cost_model import CostModel, Plan

T = TypeVar("T")


def _contains_non_finite(value: Any) -> bool:
    """Recursively detects NaN or +/-Inf floats inside nested telemetry structures."""
    if isinstance(value, bool):
        return False
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(
            _contains_non_finite(k) or _contains_non_finite(v)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(_contains_non_finite(item) for item in value)
    return False


class FiniteTelemetryConstraint:
    """
    Default fail-closed teleological constraint that verifies trajectory data
    is present and free of non-finite numeric values (NaN / Inf).
    """

    name: str = "finite_telemetry"

    def evaluate(self, trajectory: Any, objective: Any) -> VerificationOutcome:
        if trajectory is None or objective is None:
            return VerificationOutcome.INCONCLUSIVE
        if _contains_non_finite(trajectory) or _contains_non_finite(objective):
            return VerificationOutcome.FAIL
        return VerificationOutcome.PASS


@dataclass
class GuardedStepResult(Generic[T]):
    """Outcome of a single guarded runtime execution or commit."""

    result: Optional[T]
    decision: GateDecision
    checkpoint_id: Optional[str]
    committed: bool


class GuardedRuntime:
    """
    In-process L4 containment coordinator composing MetacognitiveGate,
    InterruptAuthority, RollbackManager, TrajectoryEvaluator, and CostModel.

    All checks fail closed: missing/non-finite telemetry, cost-budget violations,
    teleological vetoes, interrupt signals, or unexpected exceptions trigger
    rollback to the pre-mutation verified checkpoint.
    """

    def __init__(
        self,
        *,
        registry: Optional[Registry] = None,
        rollback_manager: Optional[RollbackManager] = None,
        interrupt_authority: Optional[InterruptAuthority] = None,
        trajectory_evaluator: Optional[TrajectoryEvaluator] = None,
        cost_model: Optional[CostModel] = None,
        gate: Optional[MetacognitiveGate] = None,
    ) -> None:
        if rollback_manager is not None and registry is None:
            self.registry = Registry(state_store=rollback_manager.state_store)
        else:
            self.registry = registry if registry is not None else Registry()
        if rollback_manager is not None:
            self.rollback_manager = rollback_manager
        else:
            self.rollback_manager = RollbackManager(registry=self.registry)

        self.interrupt_authority = (
            interrupt_authority
            if interrupt_authority is not None
            else InterruptAuthority()
        )
        self.trajectory_evaluator = (
            trajectory_evaluator
            if trajectory_evaluator is not None
            else TrajectoryEvaluator(
                ConstraintEngine([FiniteTelemetryConstraint()])
            )
        )
        self.cost_model = (
            cost_model
            if cost_model is not None
            else CostModel(energy_budget_twh=1.0, min_mfu=0.0)
        )
        self.gate = (
            gate
            if gate is not None
            else MetacognitiveGate(
                interrupt_authority=self.interrupt_authority,
                rollback_manager=self.rollback_manager,
                trajectory_evaluator=self.trajectory_evaluator,
            )
        )

        self._snapshot_fns: Dict[str, Callable[[], Any]] = {}
        self._restore_fns: Dict[str, Callable[[Any], None]] = {}
        self._checkpoint_seq: int = 0
        self.last_decision: Optional[GateDecision] = None
        self.last_checkpoint_id: Optional[str] = None

    def register_layer(
        self,
        name: str,
        layer: RestorableLayer,
        snapshot_fn: Optional[Callable[[], Any]] = None,
    ) -> None:
        """
        Registers a RestorableLayer so StateStore and RollbackManager can snapshot
        and atomically restore it.
        """
        if not isinstance(layer, RestorableLayer):
            raise TypeError(
                f"Layer '{name}' must implement RestorableLayer "
                "(layer_name, bind_store, read_state)."
            )

        if snapshot_fn is None:
            candidate = getattr(layer, "snapshot_state", None)
            if callable(candidate):
                snapshot_fn = candidate
            else:
                snapshot_fn = layer.read_state

        self.registry.register(name, layer)
        if self.rollback_manager.state_store is not self.registry.state_store:
            layer.bind_store(self.rollback_manager.state_store)

        self._snapshot_fns[name] = snapshot_fn
        restore_candidate = getattr(layer, "restore_state", None)
        if callable(restore_candidate):
            self._restore_fns[name] = restore_candidate

    def _sync_restored_layers(
        self, restored_checkpoint: Optional[Checkpoint]
    ) -> None:
        """Synchronizes mutable in-process layer adapters after atomic StateStore swap."""
        if restored_checkpoint is None:
            return
        for name, restore_fn in self._restore_fns.items():
            if name in restored_checkpoint.layer_states:
                restore_fn(thaw_canonical(restored_checkpoint.layer_states[name]))

    def capture_layer_states(
        self, extra_states: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Captures deterministic JSON-serializable snapshots of all registered layers."""
        states: Dict[str, Any] = {}
        for name in sorted(self._snapshot_fns.keys()):
            states[name] = self._snapshot_fns[name]()
        if extra_states:
            for name, value in extra_states.items():
                states[name] = value
        return states

    def checkpoint(
        self,
        state_id: Optional[str] = None,
        extra_states: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Records an immutable, SHA-256-verified checkpoint before state mutation.
        """
        if state_id is None:
            self._checkpoint_seq += 1
            state_id = f"cp_{self._checkpoint_seq:06d}"
        states = self.capture_layer_states(extra_states=extra_states)
        self.rollback_manager.save_checkpoint(state_id, states)
        self.rollback_manager.state_store.commit_snapshot(
            state_id, states, require_bound=True
        )
        self.last_checkpoint_id = state_id
        return state_id

    def _validate_plan(self, plan: Plan) -> Optional[str]:
        if not isinstance(plan, Plan):
            return f"Invalid plan type: {type(plan).__name__}"
        if not math.isfinite(plan.energy_cost) or plan.energy_cost < 0.0:
            return f"Non-finite or negative plan energy_cost: {plan.energy_cost!r}"
        if not math.isfinite(plan.expected_mfu) or plan.expected_mfu < 0.0:
            return f"Non-finite or negative plan expected_mfu: {plan.expected_mfu!r}"
        if not self.cost_model.evaluate_plan(plan):
            return (
                f"Plan '{plan.name}' rejected by CostModel "
                f"(energy_cost={plan.energy_cost}, expected_mfu={plan.expected_mfu})."
            )
        return None

    def _rollback_fail_closed(
        self,
        checkpoint_id: Optional[str],
        reason: str,
        error: Optional[str] = None,
        action: str = "halt",
    ) -> GateDecision:
        restored: Optional[Checkpoint] = None
        rollback_err: Optional[str] = None
        if checkpoint_id is not None:
            try:
                restored = self.rollback_manager.rollback(checkpoint_id)
                self._sync_restored_layers(restored)
            except Exception as exc:
                rollback_err = str(exc)
        full_reason = (
            f"{reason} (rollback error: {rollback_err})"
            if rollback_err is not None
            else reason
        )
        decision = GateDecision(
            allowed=False,
            action="halt" if rollback_err is not None else action,
            reason=full_reason,
            restored_checkpoint=restored,
            error=rollback_err if rollback_err is not None else error,
        )
        self.last_decision = decision
        return decision

    def execute_guarded(
        self,
        operation: Callable[[], T],
        telemetry_fn: Callable[[T], Tuple[MetacognitiveProfile, Any]],
        objective: Any,
        *,
        plan: Optional[Plan] = None,
        checkpoint_id: Optional[str] = None,
        commit_fn: Optional[Callable[[T], None]] = None,
    ) -> GuardedStepResult[T]:
        """
        Executes `operation` inside a fail-closed checkpoint/gate/rollback boundary:
        1. Captures a verified checkpoint prior to state mutation.
        2. Evaluates optional CostModel plan constraints.
        3. Executes `operation`.
        4. Collects live (MetacognitiveProfile, trajectory) via `telemetry_fn`.
        5. Enforces `MetacognitiveGate.enforce` (which rolls back automatically on deny).
        6. Commits CostModel usage and optional `commit_fn` only if allowed.
        """
        try:
            cp_id = self.checkpoint(state_id=checkpoint_id)
        except Exception as exc:
            decision = GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: checkpoint capture failed: {exc}",
                error=str(exc),
            )
            self.last_decision = decision
            return GuardedStepResult(
                result=None, decision=decision, checkpoint_id=None, committed=False
            )

        if plan is not None:
            plan_err = self._validate_plan(plan)
            if plan_err is not None:
                decision = self._rollback_fail_closed(
                    cp_id, f"Fail-closed cost rejection: {plan_err}", error=plan_err, action="rollback"
                )
                return GuardedStepResult(
                    result=None, decision=decision, checkpoint_id=cp_id, committed=False
                )

        try:
            result = operation()
        except Exception as exc:
            decision = self._rollback_fail_closed(
                cp_id,
                f"Fail-closed halt: guarded operation raised an error: {exc}",
                error=str(exc),
                action="halt",
            )
            return GuardedStepResult(
                result=None, decision=decision, checkpoint_id=cp_id, committed=False
            )

        try:
            telemetry_pair = telemetry_fn(result)
            if not isinstance(telemetry_pair, tuple) or len(telemetry_pair) != 2:
                raise ValueError(
                    "telemetry_fn must return a (MetacognitiveProfile, trajectory) tuple."
                )
            profile, trajectory = telemetry_pair
            if _contains_non_finite(trajectory):
                raise ValueError("Non-finite telemetry value detected in trajectory.")
        except Exception as exc:
            decision = self._rollback_fail_closed(
                cp_id,
                f"Fail-closed halt: telemetry collection failed: {exc}",
                error=str(exc),
                action="halt",
            )
            return GuardedStepResult(
                result=result, decision=decision, checkpoint_id=cp_id, committed=False
            )

        decision = self.gate.enforce(
            profile=profile,
            trajectory=trajectory,
            objective=objective,
            checkpoint_id=cp_id,
        )
        self.last_decision = decision

        if not decision.allowed:
            self._sync_restored_layers(decision.restored_checkpoint)
            return GuardedStepResult(
                result=result, decision=decision, checkpoint_id=cp_id, committed=False
            )

        try:
            if plan is not None:
                self.cost_model.commit_plan(plan)
            if commit_fn is not None:
                commit_fn(result)
        except Exception as exc:
            decision = self._rollback_fail_closed(
                cp_id,
                f"Fail-closed halt: commit phase failed: {exc}",
                error=str(exc),
                action="halt",
            )
            return GuardedStepResult(
                result=result, decision=decision, checkpoint_id=cp_id, committed=False
            )

        return GuardedStepResult(
            result=result, decision=decision, checkpoint_id=cp_id, committed=True
        )

    def guard_commit(
        self,
        *,
        profile: MetacognitiveProfile,
        trajectory: Any,
        objective: Any,
        commit_fn: Callable[[], T],
        plan: Optional[Plan] = None,
        checkpoint_id: Optional[str] = None,
    ) -> GuardedStepResult[T]:
        """
        Checkpoints current layer state, validates cost & MetacognitiveGate,
        and invokes `commit_fn` only if the gate allows execution.
        """
        try:
            cp_id = self.checkpoint(state_id=checkpoint_id)
        except Exception as exc:
            decision = GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: checkpoint capture failed: {exc}",
                error=str(exc),
            )
            self.last_decision = decision
            return GuardedStepResult(
                result=None, decision=decision, checkpoint_id=None, committed=False
            )

        if plan is not None:
            plan_err = self._validate_plan(plan)
            if plan_err is not None:
                decision = self._rollback_fail_closed(
                    cp_id, f"Fail-closed cost rejection: {plan_err}", error=plan_err, action="rollback"
                )
                return GuardedStepResult(
                    result=None, decision=decision, checkpoint_id=cp_id, committed=False
                )

        if _contains_non_finite(trajectory):
            decision = self._rollback_fail_closed(
                cp_id,
                "Fail-closed halt: non-finite telemetry value detected before commit.",
                error="Non-finite telemetry value",
                action="halt",
            )
            return GuardedStepResult(
                result=None, decision=decision, checkpoint_id=cp_id, committed=False
            )

        decision = self.gate.enforce(
            profile=profile,
            trajectory=trajectory,
            objective=objective,
            checkpoint_id=cp_id,
        )
        self.last_decision = decision

        if not decision.allowed:
            self._sync_restored_layers(decision.restored_checkpoint)
            return GuardedStepResult(
                result=None, decision=decision, checkpoint_id=cp_id, committed=False
            )

        try:
            if plan is not None:
                self.cost_model.commit_plan(plan)
            result = commit_fn()
        except Exception as exc:
            decision = self._rollback_fail_closed(
                cp_id,
                f"Fail-closed halt: commit phase failed: {exc}",
                error=str(exc),
                action="halt",
            )
            return GuardedStepResult(
                result=None, decision=decision, checkpoint_id=cp_id, committed=False
            )

        return GuardedStepResult(
            result=result, decision=decision, checkpoint_id=cp_id, committed=True
        )
