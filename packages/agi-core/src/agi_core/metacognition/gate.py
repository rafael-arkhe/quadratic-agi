from dataclasses import dataclass
from typing import Any, Optional

from .interrupt import InterruptAuthority, InterruptSignal, MetacognitiveProfile
from .rollback import Checkpoint, RollbackManager, RollbackVerificationError
from ..teleology.constraint_engine import VerificationOutcome
from ..teleology.evaluator import TrajectoryEvaluator, Verdict


def _combine_errors(primary_error: str, rollback_err: Optional[str]) -> str:
    if rollback_err is None:
        return primary_error
    return f"{primary_error}; {rollback_err}"


@dataclass(frozen=True)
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
        "_halted",
        "_halt_reason",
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
        object.__setattr__(self, "_interrupt_authority", interrupt_authority)
        object.__setattr__(self, "_rollback_manager", rollback_manager)
        object.__setattr__(self, "_trajectory_evaluator", trajectory_evaluator)
        object.__setattr__(self, "_halted", False)
        object.__setattr__(self, "_halt_reason", None)

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("MetacognitiveGate is immutable.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("MetacognitiveGate is immutable.")

    @property
    def interrupt_authority(self) -> InterruptAuthority:
        return self._interrupt_authority

    @property
    def rollback_manager(self) -> RollbackManager:
        return self._rollback_manager

    @property
    def trajectory_evaluator(self) -> TrajectoryEvaluator:
        return self._trajectory_evaluator

    @property
    def is_halted(self) -> bool:
        return self._halted or self._rollback_manager.is_halted

    @property
    def halt_reason(self) -> Optional[str]:
        return self._halt_reason or self._rollback_manager.halt_reason

    def _latch_halt(self, reason: str) -> None:
        object.__setattr__(self, "_halted", True)
        if self._halt_reason is None:
            object.__setattr__(self, "_halt_reason", reason)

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
        except RollbackVerificationError as exc:
            err = f"Rollback to checkpoint '{target_id}' failed: {exc}"
            if not self._rollback_manager.is_halted:
                self._latch_halt(err)
            return None, err
        except Exception as exc:
            err = f"Rollback to checkpoint '{target_id}' failed: {exc}"
            return None, err

    def enforce(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        checkpoint_id: Optional[str] = None,
    ) -> GateDecision:
        """
        Enforces L4 metacognitive and teleological invariants.

        - If a persistent halt / tainted state is latched, immediately returns a
          fail-closed halt decision without executing further checks.
        - If InterruptAuthority interrupts or TrajectoryEvaluator vetoes, executes
          verified/atomic rollback to the target checkpoint (or latest saved checkpoint)
          and returns a non-allowed decision.
        - If no checkpoint exists, rollback fails, or any authority/evaluator/constraint/
          callback raises an exception, returns a fail-closed halt decision preserving
          both the triggering error and any rollback error.
        """
        if self.is_halted:
            halt_msg = self.halt_reason or "RollbackManager is tainted."
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed persistent halt: RollbackManager is tainted ({halt_msg})",
                restored_checkpoint=None,
                error=halt_msg,
            )

        try:
            signal = self._interrupt_authority.analyze_profile(profile)
        except Exception as exc:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            reason = f"Fail-closed halt: InterruptAuthority raised an error: {exc}"
            if rollback_err is not None:
                reason = f"{reason} ({rollback_err})"
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                restored_checkpoint=restored,
                error=_combine_errors(str(exc), rollback_err),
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
            reason = "Fail-closed halt: trajectory_evaluator is None."
            if rollback_err is not None:
                reason = f"{reason} ({rollback_err})"
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=_combine_errors(
                    "trajectory_evaluator must not be None.", rollback_err
                ),
            )

        try:
            verdict = self._trajectory_evaluator.evaluate(trajectory, objective)
        except Exception as exc:
            restored, rollback_err = self._try_rollback(checkpoint_id)
            reason = f"Fail-closed halt: TrajectoryEvaluator raised an error: {exc}"
            if rollback_err is not None:
                reason = f"{reason} ({rollback_err})"
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=_combine_errors(str(exc), rollback_err),
            )

        if not isinstance(verdict, Verdict):
            restored, rollback_err = self._try_rollback(checkpoint_id)
            reason = (
                "Fail-closed halt: TrajectoryEvaluator returned invalid verdict "
                f"{verdict!r}."
            )
            if rollback_err is not None:
                reason = f"{reason} ({rollback_err})"
            return GateDecision(
                allowed=False,
                action="halt",
                reason=reason,
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=_combine_errors(
                    f"Invalid verdict type: {type(verdict).__name__}", rollback_err
                ),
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
