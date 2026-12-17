"""Adaptador temporário de compatibilidade entre interfaces legadas e `AgiN1GateFacade`.

Este módulo traduz chamadas legadas de `ActionGateCopilotClient` e `AgiN1ABIRegistry`
para os contratos canônicos de `rafael-arkhe/arkhe-chain` (`AgiN1GateFacade`,
`SafetyPlane` e `ModelRegistry`), emitindo `DeprecationWarning` explícito com prazo
de remoção programado e gate de encerramento em CI.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from agi_core.copilot.schemas import N1Proposal, OnChainReceipt

ADAPTER_DEPRECATION_STAGE = "agi-n1-facade-compat-v1"
ADAPTER_SUNSET_RELEASE = "0.2.0"
ADAPTER_REMOVAL_DEADLINE = "2027-03-31"

LEGACY_CONTRACT_MAP: dict[str, str] = {
    "AgiN1ActionGate": "AgiN1GateFacade",
    "AgiN1SafetyPlane": "SafetyPlane",
    "AgiN1Stage3SafetyPlane": "SafetyPlane",
    "ModelVersionRegistry": "ModelRegistry",
}

LEGACY_CONSUMERS: tuple[str, ...] = (
    "packages/agi-core/src/agi_core/copilot/orchestrator.py",
    "packages/agi-core/src/agi_core/verifier.py",
    "packages/agi-core/src/agi_core/copilot/simulation.py",
)


@dataclass(frozen=True)
class FacadeProposal:
    """Representação tipada da struct `AgiN1GateFacade.Proposal`."""

    proposal_hash: str
    model_id: str
    model_name: str
    model_version: str
    context_hash: str
    payload: bytes
    action_type: str
    risk_score: int
    is_write_action: bool
    evidence_refs: tuple[str, ...]
    evidence_coverage: int
    pubkey: bytes
    signature_scheme: str
    nonce: int


@dataclass(frozen=True)
class FacadeComplianceContext:
    """Representação tipada da struct `AgiN1GateFacade.ComplianceContext` (Marco M6)."""

    consent_scope: str
    pii_commitment: str
    regulatory_trail_hash: str
    pii_exposed: bool
    pii_sanitized: bool
    decree13135_human_oversight: bool
    lgpd_anonymization_opinion: bool


def emit_adapter_deprecation_warning(
    legacy_symbol: str,
    canonical_symbol: str,
    *,
    stacklevel: int = 3,
) -> None:
    """Emite `DeprecationWarning` explícito com prazo de remoção do adaptador."""
    warnings.warn(
        (
            f"Adaptador temporário ({ADAPTER_DEPRECATION_STAGE}): '{legacy_symbol}' está "
            f"depreciado em favor de '{canonical_symbol}' e será removido na release "
            f"{ADAPTER_SUNSET_RELEASE} (prazo máximo: {ADAPTER_REMOVAL_DEADLINE})."
        ),
        DeprecationWarning,
        stacklevel=stacklevel,
    )


def resolve_legacy_contract_name(contract_name: str) -> str:
    """Resolve um nome de contrato legado para seu nome canônico em `arkhe-chain`."""
    if contract_name in LEGACY_CONTRACT_MAP:
        canonical = LEGACY_CONTRACT_MAP[contract_name]
        emit_adapter_deprecation_warning(contract_name, canonical)
        return canonical
    return contract_name


def compute_signer_key(signature_scheme: str, pubkey_bytes: bytes) -> str:
    """Calcula `keccak256(abi.encode(signatureScheme, pubkey))` conforme `AgiN1GateFacade`."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def translate_n1_proposal_to_facade(
    proposal: N1Proposal,
    *,
    nonce: int,
    policy_id: str,
    policy_version: str,
    emit_warning: bool = True,
) -> tuple[FacadeProposal, FacadeComplianceContext]:
    """Traduz `N1Proposal` legada para `(FacadeProposal, FacadeComplianceContext)`."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def encode_facade_proposal_tuple(proposal: FacadeProposal) -> bytes:
    """Codifica a struct `AgiN1GateFacade.Proposal` em ABI Solidity."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def encode_facade_compliance_tuple(compliance: FacadeComplianceContext) -> bytes:
    """Codifica a struct `AgiN1GateFacade.ComplianceContext` em ABI Solidity."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def encode_facade_last_nonce_calldata(signer_key: str, selector: bytes) -> str:
    """Codifica calldata de `lastNonce(bytes32)`."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def encode_facade_compute_signing_digest_calldata(
    proposal: FacadeProposal,
    selector: bytes,
) -> str:
    """Codifica calldata de `computeSigningDigest(Proposal)`."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def encode_facade_evaluate_proposal_calldata(
    proposal: FacadeProposal,
    signature: bytes,
    selector: bytes,
) -> str:
    """Codifica calldata de `evaluateProposal(Proposal,bytes)`."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def encode_facade_evaluate_with_compliance_calldata(
    proposal: FacadeProposal,
    compliance: FacadeComplianceContext,
    signature: bytes,
    selector: bytes,
) -> str:
    """Codifica calldata de `evaluateProposalWithCompliance(Proposal,ComplianceContext,bytes)`."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def decode_facade_decision(raw_hex: str) -> dict[str, Any]:
    """Decodifica o retorno ABI `FacadeDecision` (18 campos de `SealedReceipt`)."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def facade_decision_to_onchain_receipt(
    decoded: dict[str, Any],
    *,
    proposal: N1Proposal,
    chain_id: int,
    gate_address: str,
    tx_hash: str,
    block_number: int,
    log_index: int,
    signing_digest: str,
    signature_hex: str,
) -> OnChainReceipt:
    """Converte `FacadeDecision` decodificada para `OnChainReceipt` preservando modo fail-closed."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")


def check_adapter_sunset_gate(
    repo_root: Path | None = None,
    *,
    today: date | None = None,
) -> tuple[bool, str]:
    """Verifica o gate de encerramento em CI para remoção obrigatória de `facade_adapter.py`."""
    raise NotImplementedError("Interface publicada antes da implementação ABI")
