"""Submódulo do copiloto AGI-N1 (Estágio 0) com separação estrita entre proposta e verificação."""

from __future__ import annotations

from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.propose import ActionGateCopilotClient, load_action_gate_abi
from agi_core.copilot.schemas import (
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
    ProposalOutcome,
    SafetyDecision,
)

__all__ = [
    "ActionGateCopilotClient",
    "HumanDecision",
    "MockCopilotBackend",
    "N1Proposal",
    "OnChainReceipt",
    "ProposalOutcome",
    "SafetyDecision",
    "load_action_gate_abi",
]
