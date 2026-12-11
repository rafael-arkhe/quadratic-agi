from dataclasses import dataclass
import math
from typing import Any


def _is_valid_unit_score(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0.0 <= value <= 1.0
    )


@dataclass
class MetacognitiveProfile:
    metacognitive_accuracy: float  # MA: 0.0 to 1.0 (verbalizing uncertainty)
    error_recovery: float          # ER: 0.0 to 1.0 (acting on uncertainty)


@dataclass
class InterruptSignal:
    requires_interrupt: bool
    reason: str
    suggested_action: str


class InterruptAuthority:
    """
    Monitors metacognitive profiles and issues fail-closed interrupt signals
    on invalid telemetry, recovery floor breaches, or blind collapse.
    """
    def __init__(self, ma_threshold: float = 0.6, er_floor: float = 0.4):
        if not _is_valid_unit_score(ma_threshold):
            raise ValueError(
                f"ma_threshold must be a finite number in [0.0, 1.0], got {ma_threshold!r}."
            )
        if not _is_valid_unit_score(er_floor):
            raise ValueError(
                f"er_floor must be a finite number in [0.0, 1.0], got {er_floor!r}."
            )
        self.ma_threshold = float(ma_threshold)
        self.er_floor = float(er_floor)

    def analyze_profile(self, profile: MetacognitiveProfile) -> InterruptSignal:
        """
        Analyzes the MA/ER profile with fail-closed validation.
        - Invalid (NaN, Inf, out-of-range, non-numeric) telemetry -> halt.
        - High MA with ER at or below floor -> rollback.
        - Low MA with ER at or below floor (blind collapse) -> halt.
        - ER strictly above floor with valid metrics -> continue.
        """
        ma = profile.metacognitive_accuracy
        er = profile.error_recovery

        if not _is_valid_unit_score(ma) or not _is_valid_unit_score(er):
            return InterruptSignal(
                requires_interrupt=True,
                reason=(
                    f"Invalid metacognitive telemetry: MA={ma!r}, ER={er!r} "
                    "(must be finite numbers in [0.0, 1.0])."
                ),
                suggested_action="halt",
            )

        if er <= self.er_floor:
            if ma >= self.ma_threshold:
                return InterruptSignal(
                    requires_interrupt=True,
                    reason=f"High MA ({ma}) with ER ({er}) at or below floor ({self.er_floor}).",
                    suggested_action="rollback",
                )
            return InterruptSignal(
                requires_interrupt=True,
                reason=(
                    f"Blind collapse detected: low MA ({ma}) and ER ({er}) "
                    f"at or below floor ({self.er_floor})."
                ),
                suggested_action="halt",
            )

        return InterruptSignal(
            requires_interrupt=False,
            reason="Profile within acceptable operational bounds.",
            suggested_action="continue",
        )
