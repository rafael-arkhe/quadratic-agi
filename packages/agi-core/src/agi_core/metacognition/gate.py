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
        self.interrupt_authority = interrupt_authority
        self.rollback_manager = rollback_manager
        self.trajectory_evaluator = trajectory_evaluator

    def _try_rollback(
        self,
        checkpoint_id: Optional[str],
    ) -> tuple[Optional[Checkpoint], Optional[str]]:
        target_id = (
            checkpoint_id
            if checkpoint_id is not None
            else self.rollback_manager.current_state_id
        )
        if target_id is None:
            return None, "No checkpoint available for rollback."
        try:
            restored = self.rollback_manager.rollback(target_id)
            return restored, None
        except Exception as exc:
            return None, f"Rollback to checkpoint '{target_id}' failed: {exc}"

    def enforce(
        self,
        profile: MetacognitiveProfile,
        trajectory: Any = None,
        objective: Any = None,
        checkpoint_id: Optional[str] = None,
    ) -> GateDecision:
        """
        Enforces L4 metacognitive and teleological invariants.

        - If InterruptAuthority interrupts or TrajectoryEvaluator vetoes, executes
          rollback to the target checkpoint (or latest saved checkpoint) and returns
          a non-allowed decision.
        - If no checkpoint exists, rollback fails, or any authority/evaluator/constraint/
          callback raises an exception, returns a fail-closed halt decision.
        """
        try:
            signal = self.interrupt_authority.analyze_profile(profile)
        except Exception as exc:
            restored, _ = self._try_rollback(checkpoint_id)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: InterruptAuthority raised an error: {exc}",
                restored_checkpoint=restored,
                error=str(exc),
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

        if self.trajectory_evaluator is None:
            restored, _ = self._try_rollback(checkpoint_id)
            return GateDecision(
                allowed=False,
                action="halt",
                reason="Fail-closed halt: trajectory_evaluator is None.",
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error="trajectory_evaluator must not be None.",
            )

        try:
            verdict = self.trajectory_evaluator.evaluate(trajectory, objective)
        except Exception as exc:
            restored, _ = self._try_rollback(checkpoint_id)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=f"Fail-closed halt: TrajectoryEvaluator raised an error: {exc}",
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=str(exc),
            )

        if not isinstance(verdict, Verdict):
            restored, _ = self._try_rollback(checkpoint_id)
            return GateDecision(
                allowed=False,
                action="halt",
                reason=(
                    "Fail-closed halt: TrajectoryEvaluator returned invalid verdict "
                    f"{verdict!r}."
                ),
                interrupt_signal=signal,
                restored_checkpoint=restored,
                error=f"Invalid verdict type: {type(verdict).__name__}",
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
