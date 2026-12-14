"""Subpacote isolado do copiloto adaptativo AGI-N1 (Estágio 2).

O verificador externo independente nunca importa este subpacote
(`assert 'agi_core.copilot' not in sys.modules`).
"""

from __future__ import annotations

from .orchestrator import (
    AdaptiveMode,
    CopilotProposal,
    N1AdaptiveOrchestrator,
    N1TicketRequest,
)
from .simulation import run_stage2_simulation

__all__ = [
    "AdaptiveMode",
    "CopilotProposal",
    "N1AdaptiveOrchestrator",
    "N1TicketRequest",
    "run_stage2_simulation",
]
