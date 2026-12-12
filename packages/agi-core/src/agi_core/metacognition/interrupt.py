from dataclasses import dataclass
from typing import Any

from ..teleology.constraint_engine import VerificationOutcome


@dataclass(frozen=True)
class MetacognitiveProfile:
    metacognitive_accuracy: VerificationOutcome  # Uncertainty awareness outcome
    error_recovery: VerificationOutcome          # Error recovery outcome


@dataclass(frozen=True)
class InterruptSignal:
    requires_interrupt: bool
    reason: str
    suggested_action: str


class InterruptAuthority:
    """
    Monitors discrete metacognitive verification outcomes and issues fail-closed
    interrupt signals on recovery failures, blind collapse, inconclusive outcomes,
    or invalid inputs.
    """

    __slots__ = ()

    def __init__(self) -> None:
        pass

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError("InterruptAuthority is immutable.")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("InterruptAuthority is immutable.")

    def analyze_profile(self, profile: MetacognitiveProfile) -> InterruptSignal:
        """
        Analyzes the discrete metacognitive profile with fail-closed validation.
        - Both awareness and recovery PASS -> continue.
        - Awareness PASS with recovery FAIL -> rollback.
        - Dual FAIL, awareness FAIL, any INCONCLUSIVE, or any non-enum value -> halt.
        """
        if not isinstance(profile, MetacognitiveProfile):
            return InterruptSignal(
                requires_interrupt=True,
                reason=(
                    "Invalid metacognitive profile: expected MetacognitiveProfile, "
                    f"got {type(profile).__name__}."
                ),
                suggested_action="halt",
            )

        ma = profile.metacognitive_accuracy
        er = profile.error_recovery

        if not isinstance(ma, VerificationOutcome) or not isinstance(
            er, VerificationOutcome
        ):
            return InterruptSignal(
                requires_interrupt=True,
                reason=(
                    f"Invalid metacognitive outcomes: MA={ma!r}, ER={er!r} "
                    "(expected VerificationOutcome)."
                ),
                suggested_action="halt",
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.PASS:
            return InterruptSignal(
                requires_interrupt=False,
                reason="Profile passed discrete verification.",
                suggested_action="continue",
            )

        if ma is VerificationOutcome.PASS and er is VerificationOutcome.FAIL:
            return InterruptSignal(
                requires_interrupt=True,
                reason="Uncertainty awareness passed but error recovery failed.",
                suggested_action="rollback",
            )

        return InterruptSignal(
            requires_interrupt=True,
            reason=(
                f"Fail-closed halt on metacognitive outcomes: "
                f"MA={ma.value}, ER={er.value}."
            ),
            suggested_action="halt",
        )
