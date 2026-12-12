from collections.abc import Mapping
from typing import Any, Optional

from ..core.state_store import StateStore
from ..orchestration.cost_model import CostModel, Plan
from ..teleology.evaluator import TrajectoryEvaluator
from .gate import GateDecision, MetacognitiveGate, _combine_errors
from .interrupt import InterruptAuthority, MetacognitiveProfile
from .rollback import Checkpoint, RollbackManager


class ContainmentBoundary:
    """
    Sealed, immutable containment facade assembling InterruptAuthority,
    TrajectoryEvaluator, RollbackManager, and CostModel behind a single
    fail-closed enforcement boundary.

    Freezes policy configuration (including sealing the underlying ConstraintEngine)
    at construction time and blocks in-process runtime mutation of thresholds,
    engines, registries, and checkpoints.
    """

    def __init__(
        self,
        interrupt_authority: InterruptAuthority,
        trajectory_evaluator: TrajectoryEvaluator,
        rollback_manager: RollbackManager,
        cost_model: CostModel,
    ) -> None:
        if not isinstance(interrupt_authority, InterruptAuthority):
            raise TypeError(
                "interrupt_authority must be an InterruptAuthority instance."
            )
        if not isinstance(trajectory_evaluator, TrajectoryEvaluator):
            raise TypeError(
                "trajectory_evaluator must be a TrajectoryEvaluator instance."
            )
        if not isinstance(rollback_manager, RollbackManager):
            raise TypeError("rollback_manager must be a RollbackManager instance.")
        if not isinstance(cost_model, CostModel):
            raise TypeError("cost_model must be a CostModel instance.")

        trajectory_evaluator.engine.seal()
        gate = MetacognitiveGate(
            interrupt_authority=interrupt_authority,
            rollback_manager=rollback_manager,
            trajectory_evaluator=trajectory_evaluator,
        )

        object.__setattr__(self, "_interrupt_authority", interrupt_authority)
        object.__setattr__(self, "_trajectory_evaluator", trajectory_evaluator)
        object.__setattr__(self, "_rollback_manager", rollback_manager)
        object.__setattr__(self, "_cost_model", cost_model)
        object.__setattr__(self, "_gate", gate)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("ContainmentBoundary is sealed and immutable.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("ContainmentBoundary is sealed and immutable.")

    @property
    def interrupt_authority(self) -> InterruptAuthority:
        return self._interrupt_authority

    @property
    def trajectory_evaluator(self) -> TrajectoryEvaluator:
        return self._trajectory_evaluator

    @property
    def rollback_manager(self) -> RollbackManager:
        return self._rollback_manager

    @property
    def cost_model(self) -> CostModel:
        return self._cost_model

    @property
    def gate(self) -> MetacognitiveGate:
        return self._gate

    @property
    def state_store(self) -> StateStore:
        return self._rollback_manager.state_store

    @property
    def is_halted(self) -> bool:
        return self._gate.is_halted

    @property
    def halt_reason(self) -> Optional[str]:
        return self._gate.halt_reason

    def save_checkpoint(
        self, state_id: str, layer_states: Mapping[str, Any]
    ) -> Checkpoint:
        return self._rollback_manager.save_checkpoint(state_id, layer_states)

    def rollback(self, state_id: str) -> Checkpoint:
        return self._rollback_manager.rollback(state_id)

    def enforce(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        plan: Optional[Plan] = None,
        checkpoint_id: Optional[str] = None,
    ) -> GateDecision:
        """
        Enforces metacognitive, teleological, and cost-model containment invariants.
        If any invariant fails, triggers an atomic StateStore rollback (or latches
        a persistent halt if rollback verification fails).
        """
        decision = self._gate.enforce(
            profile=profile,
            trajectory=trajectory,
            objective=objective,
            checkpoint_id=checkpoint_id,
        )
        if not decision.allowed:
            return decision

        if plan is not None:
            try:
                plan_ok = self._cost_model.evaluate_plan(plan)
            except Exception as exc:
                restored, rollback_err = self._gate._try_rollback(checkpoint_id)
                reason = f"Fail-closed halt: CostModel raised an error: {exc}"
                if rollback_err is not None:
                    reason = f"{reason} ({rollback_err})"
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=reason,
                    interrupt_signal=decision.interrupt_signal,
                    verdict=decision.verdict,
                    restored_checkpoint=restored,
                    error=_combine_errors(str(exc), rollback_err),
                )

            if not plan_ok:
                restored, rollback_err = self._gate._try_rollback(checkpoint_id)
                plan_name = getattr(plan, "name", repr(plan))
                if rollback_err is not None:
                    return GateDecision(
                        allowed=False,
                        action="halt",
                        reason=(
                            f"Fail-closed halt: Plan '{plan_name}' rejected by "
                            f"CostModel ({rollback_err})"
                        ),
                        interrupt_signal=decision.interrupt_signal,
                        verdict=decision.verdict,
                        restored_checkpoint=None,
                        error=_combine_errors(
                            f"CostModel rejected plan '{plan_name}'.", rollback_err
                        ),
                    )
                return GateDecision(
                    allowed=False,
                    action="rollback",
                    reason=f"Plan '{plan_name}' rejected by CostModel constraints.",
                    interrupt_signal=decision.interrupt_signal,
                    verdict=decision.verdict,
                    restored_checkpoint=restored,
                )

            try:
                self._cost_model.commit_plan(plan)
            except Exception as exc:
                restored, rollback_err = self._gate._try_rollback(checkpoint_id)
                reason = f"Fail-closed halt: CostModel commit failed: {exc}"
                if rollback_err is not None:
                    reason = f"{reason} ({rollback_err})"
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=reason,
                    interrupt_signal=decision.interrupt_signal,
                    verdict=decision.verdict,
                    restored_checkpoint=restored,
                    error=_combine_errors(str(exc), rollback_err),
                )

        return decision
