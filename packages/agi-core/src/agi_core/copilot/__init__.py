"""Subpacote isolado do copiloto AGI-N1 (Estágios 0 a 3) com separação estrita entre proposta e verificação.

O verificador externo independente nunca importa este subpacote
(`assert 'agi_core.copilot' not in sys.modules`).
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

from agi_core.copilot.effect_ledger import (
    AACA_OPERATIONAL_SEAMS_VERSION,
    MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL,
    REASON_REJECTED_ALGORITHM_MISMATCH,
    REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE,
    REASON_REJECTED_NO_ADMISSION,
    REASON_REJECTED_UNRECONCILED_FAILURE,
    AacaCompetenceReceiptRef,
    AacaEpistemicState,
    AacaOperationalSeamError,
    AacaReconciliationRecord,
    AacaReconciliationStatus,
    ContainmentLevel,
    CopilotEffectLedgerPort,
    EffectLedgerError,
    EffectLedgerState,
    EffectReservation,
    EffectReservationStatus,
    LedgerPurgeReceipt,
    ProposalEffectRecord,
    SeamS5BindingVerdict,
    SqliteProposalEffectLedger,
)
from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.propose import (
    DEFAULT_MAX_P99_MS,
    ActionGateCopilotClient,
    OperationalEnvelopeConfig,
    OperationalEnvelopeEnforcer,
    OperationalEnvelopeError,
    OperationalEnvelopePort,
    OperationalEnvelopeResult,
    ProposalVerifierPort,
    RuntimeClientError,
    RuntimeHandoffPort,
    compute_p99_ms,
    load_action_gate_abi,
)
from agi_core.copilot.schemas import (
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
    ProposalOutcome,
    SafetyDecision,
)
from agi_core.langgraph_contract import ArkheGraphAdapter

if TYPE_CHECKING:
    from agi_core.copilot.orchestrator import (
        AdaptiveMode,
        CopilotProposal,
        N1AdaptiveOrchestrator,
        N1TicketRequest,
    )
    from agi_core.copilot.simulation import Stage2SimulationResult, run_stage2_simulation

_STAGE2_EXPORTS: dict[str, tuple[str, str]] = {
    "AdaptiveMode": ("agi_core.copilot.orchestrator", "AdaptiveMode"),
    "CopilotProposal": ("agi_core.copilot.orchestrator", "CopilotProposal"),
    "N1AdaptiveOrchestrator": ("agi_core.copilot.orchestrator", "N1AdaptiveOrchestrator"),
    "N1TicketRequest": ("agi_core.copilot.orchestrator", "N1TicketRequest"),
    "Stage2SimulationResult": ("agi_core.copilot.simulation", "Stage2SimulationResult"),
    "run_stage2_simulation": ("agi_core.copilot.simulation", "run_stage2_simulation"),
}

_LAZY_SUBMODULES: frozenset[str] = frozenset(
    {"governance", "orchestrator", "propose", "simulation"}
)

__all__ = [
    "AACA_OPERATIONAL_SEAMS_VERSION",
    "DEFAULT_MAX_P99_MS",
    "MIN_EPISTEMIC_STATE_BY_CONTAINMENT_LEVEL",
    "REASON_REJECTED_ALGORITHM_MISMATCH",
    "REASON_REJECTED_INSUFFICIENT_EPISTEMIC_STATE",
    "REASON_REJECTED_NO_ADMISSION",
    "REASON_REJECTED_UNRECONCILED_FAILURE",
    "AacaCompetenceReceiptRef",
    "AacaEpistemicState",
    "AacaOperationalSeamError",
    "AacaReconciliationRecord",
    "AacaReconciliationStatus",
    "ActionGateCopilotClient",
    "AdaptiveMode",
    "ArkheGraphAdapter",
    "ContainmentLevel",
    "CopilotEffectLedgerPort",
    "CopilotProposal",
    "EffectLedgerError",
    "EffectLedgerState",
    "EffectReservation",
    "EffectReservationStatus",
    "HumanDecision",
    "LedgerPurgeReceipt",
    "MockCopilotBackend",
    "N1AdaptiveOrchestrator",
    "N1Proposal",
    "N1TicketRequest",
    "OnChainReceipt",
    "OperationalEnvelopeConfig",
    "OperationalEnvelopeEnforcer",
    "OperationalEnvelopeError",
    "OperationalEnvelopePort",
    "OperationalEnvelopeResult",
    "ProposalEffectRecord",
    "ProposalOutcome",
    "ProposalVerifierPort",
    "RuntimeClientError",
    "RuntimeHandoffPort",
    "SafetyDecision",
    "SeamS5BindingVerdict",
    "SqliteProposalEffectLedger",
    "Stage2SimulationResult",
    "compute_p99_ms",
    "governance",
    "load_action_gate_abi",
    "orchestrator",
    "propose",
    "run_stage2_simulation",
    "simulation",
]


def __getattr__(name: str) -> Any:
    if name in _STAGE2_EXPORTS:
        module_name, attr_name = _STAGE2_EXPORTS[name]
        module = import_module(module_name)
        return getattr(module, attr_name)
    if name in _LAZY_SUBMODULES:
        return import_module(f"agi_core.copilot.{name}")
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
