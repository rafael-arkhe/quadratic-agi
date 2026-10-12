from dataclasses import dataclass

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
    Monitors metacognitive profiles and issues interrupt signals
    when the system detects high uncertainty but fails to act (high MA, low ER).
    """
    def __init__(self, ma_threshold: float = 0.6, er_floor: float = 0.4):
        self.ma_threshold = ma_threshold
        self.er_floor = er_floor

    def analyze_profile(self, profile: MetacognitiveProfile) -> InterruptSignal:
        """
        Analyzes the MA/ER profile. If MA is high but ER is low,
        an interrupt is required (typically triggering a rollback or escalation).
        """
        if profile.metacognitive_accuracy > self.ma_threshold and profile.error_recovery < self.er_floor:
            return InterruptSignal(
                requires_interrupt=True,
                reason=f"High MA ({profile.metacognitive_accuracy}) but low ER ({profile.error_recovery}).",
                suggested_action="rollback"
            )

        return InterruptSignal(
            requires_interrupt=False,
            reason="Profile within acceptable operational bounds.",
            suggested_action="continue"
        )
