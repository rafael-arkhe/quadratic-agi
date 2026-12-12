from dataclasses import dataclass
from typing import Any, Optional

from .interrupt import InterruptAuthority, InterruptSignal, MetacognitiveProfile
from .rollback import Checkpoint, RollbackManager
from ..teleology.constraint_engine import VerificationOutcome
from ..teleology.evaluator import TrajectoryEvaluator, Verdict


@dataclass
class GateDecision:
    """Outcome emitted by the L4 MetacognitiveGate enforcement boundary."""
    allowed: bool
    action: str  # "continue", "rollback", or "halt"
    reason: str
    interrupt_signal: Optional[InterruptSignal] = None
    verdict: Optional[Verdict] = None
    restored_checkpoint: Optional[Checkpoint] = None
    error: Optional[str] = None


class MetacognitiveGate:
    """
    Composable L4 fail-closed enforcement boundary coordinating
    InterruptAuthority, TrajectoryEvaluator, and RollbackManager.
    """

    __slots__ = (
        "_interrupt_authority",
        "_rollback_manager",
        "_trajectory_evaluator",
    )

    def __init__(
        self,
        interrupt_authority: InterruptAuthority,
        rollback_manager: RollbackManager,
        trajectory_evaluator: TrajectoryEvaluator,
    ):
        if interrupt_authority is None:
            raise ValueError("interrupt_authority must not be None.")
        if rollback_manager is None:
            raise ValueError("rollback_manager must not be None.")
        if trajectory_evaluator is None:
            raise ValueError("trajectory_evaluator must not be None.")
        self._interrupt_authority = interrupt_authority
        self._rollback_manager = rollback_manager
        self._trajectory_evaluator = trajectory_evaluator

    @property
    def interrupt_authority(self) -> InterruptAuthority:
        return self._interrupt_authority

    @property
    def rollback_manager(self) -> RollbackManager:
        return self._rollback_manager

    @property
    def trajectory_evaluator(self) -> TrajectoryEvaluator:
        return self._trajectory_evaluator

    def _try_rollback(
        self,
        checkpoint_id: Optional[str],
    ) -> tuple[Optional[Checkpoint], Optional[str]]:
        target_id = (
            checkpoint_id
            if checkpoint_id is not None
            else self._rollback_manager.current_state_id
        )
        if target_id is None:
            return None, "No checkpoint available for rollback."
        try:
            restored = self._rollback_manager.rollback(target_id)
            return restored, None
        except Exception as exc:
            return None, f"Rollback to checkpoint '{target_id}' failed: {exc}"

    @staticmethod
    def _combine_error(
        base_reason: str,
        base_error: str,
        rollback_err: Optional[str],
    ) -> tuple[str, str]:
        if rollback_err is None:
            return base_reason, base_error
        return f"{base_reason} ({rollback_err})", f"{base_error}; {rollback_err}"

    def enforce(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        checkpoint_id: Optional[str] = None,
    ) -> GateDecision:
        """
        Enforces L4 metacognitive and teleological invariants.

        - If RollbackManager is latched in a tainted halt state, immediately returns
          a fail-closed halt decision without executing further checks.
        - If InterruptAuthority interrupts or TrajectoryEvaluator vetoes, executes
          rollback to the target checkpoint (or latest saved checkpoint) and returns
          a non-allowed decision.
        - If no checkpoint exists, rollback fails, or any authority/evaluator/constraint/
          callback raises an exception, returns a fail-closed halt decision preserving
          both the triggering error and any rollback error.
        """
        if self._rollback_manager.is_tainted:
            taint_msg = (
                self._rollback_manager.taint_reason or "RollbackManager is tainted."
            )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: RollbackManager is tainted ({taint_msg})",
                error=taint_msg,
            )

        try:
            signal = self._interrupt_authority.analyze_profile(profile)
        except Exception as exc:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            reason, error = self._combine_error(
                f"Fail-closed halt: InterruptAuthority raised an error: {exc}",
                str(exc),
                rollback_err,
            )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                restored_checkpoint=restored,
                error=error,
            )

        if signal.requires_interrupt:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            if rollback_err is not None:
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {signal.reason} ({rollback_err})",
                    interrupt_signal=signal,
                    restored_checkpoint=None,
                    error=rollback_err,
                )
            action = "halt" if signal.suggested_action == "halt" else "rollback"
            return GateDecision(
                allowed=False,
                action=action,
                reason=signal.reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
            )

        if self._trajectory_evaluator is None:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            reason, error = self._combine_error(
                "Fail-closed halt: trajectory_evaluator is None.",
                "trajectory_evaluator must not be None.",
                rollback_err,
            )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=error,
            )

        try:
            verdict = self._trajectory_evaluator.evaluate(trajectory, objective)
        except Exception as exc:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            reason, error = self._combine_error(
                f"Fail-closed halt: TrajectoryEvaluator raised an error: {exc}",
                str(exc),
                rollback_err,
            )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=error,
            )

        if not isinstance(verdict, Verdict):
            restored, rollback_err = self._try_rollback(checkpoint_id)
            reason, error = self._combine_error(
                (
                    "Fail-closed halt: TrajectoryEvaluator returned invalid verdict "
                    f"{verdict!r}."
                ),
                f"Invalid verdict type: {type(verdict).__name__}",
                rollback_err,
            )
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=error,
            )

        if verdict.veto or verdict.outcome is not VerificationOutcome.PASS:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            if rollback_err is not None:
                return GateDecision(
                    allowed=False,
                    action="halt",
                    reason=f"Fail-closed halt: {verdict.reason} ({rollback_err})",
                    interrupt_signal=signal,
                    verdict=verdict,
                    restored_checkpoint=None,
                    error=rollback_err,
                )
            return GateDecision(
                allowed=False,
                action="rollback",
                reason=verdict.reason,
                interrupt_signal=signal,
                verdict=verdict,
                restored_checkpoint=restored,
            )

        return GateDecision(
            allowed=True,
            action="continue",
            reason="L4 gate checks passed.",
            interrupt_signal=signal,
            verdict=verdict,
        )
