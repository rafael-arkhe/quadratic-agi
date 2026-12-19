"""Subpacote isolado da orquestração adaptativa AGI-N1 (Estágio 2).

O verificador externo independente nunca importa `agi_core.copilot`
(`assert "agi_core.copilot" not in sys.modules`).
"""

from __future__ import annotations

from .core import (
    AdaptiveMode,
    CopilotProposal,
    N1AdaptiveOrchestrator,
    N1TicketRequest,
)
from .simulation import (
    DEFAULT_CALIBRATION_SEEDS,
    Stage2MultiSeedSimulationResult,
    Stage2SimulationResult,
    run_anti_mimicry_negative_control,
    run_reactive_baseline_simulation,
    run_stage2_multi_seed_calibration_simulation,
    run_stage2_simulation,
)

__all__ = [
    "AdaptiveMode",
    "CopilotProposal",
    "DEFAULT_CALIBRATION_SEEDS",
    "N1AdaptiveOrchestrator",
    "N1TicketRequest",
    "Stage2MultiSeedSimulationResult",
    "Stage2SimulationResult",
    "run_anti_mimicry_negative_control",
    "run_reactive_baseline_simulation",
    "run_stage2_multi_seed_calibration_simulation",
    "run_stage2_simulation",
]
