"""Modelos de domínio tipados e construtores determinísticos de mensagens CosmWasm/`x/clock`.

Alinhado com `contracts/cosmwasm/receipt-anchor/src/msg.rs`, `state.rs` e o supervisor `x/clock` v2:
- `LivenessEnvelopeSnapshot`, `JailRecoveryCapability` e `build_xclock_heartbeat_payload`
- `FunctionalEvidencePayload`
- `ExecuteMsg::CommitPrereg` (`build_commit_prereg_msg`)
- `ExecuteMsg::AnchorReceipt` (`build_anchor_receipt_msg`)
- `ExecuteMsg::ExecuteAxelarGmp` (`build_axelar_gmp_execute_msg`)
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

VALID_FUNCTIONAL_EVIDENCE_PROVENANCES: frozenset[str] = frozenset(
    {"hardware_attested", "in_memory_simulation"}
)
VALID_TAU_LABELS: frozenset[str] = frozenset(
    {"CONFIRMADO", "REPORTADO", "DERIVADO", "HIPÓTESE", "NÃO ENCONTRADO"}
)
MAX_U32 = 0xFFFFFFFF

XCLOCK_DECISION_HEALTHY = "HEALTHY"
XCLOCK_DECISION_REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"
ZERO_PROOF_HASH = "0x" + ("00" * 32)


@dataclass(frozen=True)
class LivenessEnvelopeSnapshot:
    """Snapshot tipado da consulta `QueryMsg::EvaluateLivenessEnvelope` do supervisor `x/clock` v2."""

    decision_code: str
    evaluated_at_secs: int
    tick_count: int
    last_block_height: int
    last_block_time: int
    last_hash: str
    unjail_count: int = 0
    last_unjail_height: int = 0
    last_unjail_time: int = 0
    jailed_since: int | None = None
    unjail_recovery_pending: bool = False
    last_ood_drift_secs: int = 0
    hold_active: bool = False
    status_reason: str | None = None
    max_heartbeat_ttl_secs: int | None = None
    max_ood_drift_secs: int | None = None

    @classmethod
    def from_query_response(cls, data: Mapping[str, Any]) -> LivenessEnvelopeSnapshot:
        """Constrói o snapshot a partir da resposta JSON de `EvaluateLivenessEnvelope`."""
        from .transport import _build_liveness_envelope_snapshot_impl

        return _build_liveness_envelope_snapshot_impl(cls, data)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot para JSON estruturado."""
        return {
            "decision_code": self.decision_code,
            "evaluated_at_secs": self.evaluated_at_secs,
            "tick_count": self.tick_count,
            "last_block_height": self.last_block_height,
            "last_block_time": self.last_block_time,
            "last_hash": self.last_hash,
            "unjail_count": self.unjail_count,
            "last_unjail_height": self.last_unjail_height,
            "last_unjail_time": self.last_unjail_time,
            "jailed_since": self.jailed_since,
            "unjail_recovery_pending": self.unjail_recovery_pending,
            "last_ood_drift_secs": self.last_ood_drift_secs,
            "hold_active": self.hold_active,
            "status_reason": self.status_reason,
            "max_heartbeat_ttl_secs": self.max_heartbeat_ttl_secs,
            "max_ood_drift_secs": self.max_ood_drift_secs,
        }


@dataclass(frozen=True)
class JailRecoveryCapability:
    """Snapshot tipado da consulta `QueryMsg::JailRecoveryCapability` do supervisor `x/clock` v2."""

    sudo_unjail_supported: bool
    contract_name: str
    contract_version: str
    admin: str
    max_endblocker_gas: int
    unjail_count: int = 0
    last_unjail_height: int = 0
    last_unjail_time: int = 0

    @classmethod
    def from_query_response(cls, data: Mapping[str, Any]) -> JailRecoveryCapability:
        """Constrói a capacidade de recuperação a partir da resposta JSON de `JailRecoveryCapability`."""
        from .transport import _build_jail_recovery_capability_impl

        return _build_jail_recovery_capability_impl(cls, data)

    def to_dict(self) -> dict[str, Any]:
        """Serializa a capacidade de recuperação para JSON estruturado."""
        return {
            "sudo_unjail_supported": self.sudo_unjail_supported,
            "contract_name": self.contract_name,
            "contract_version": self.contract_version,
            "admin": self.admin,
            "max_endblocker_gas": self.max_endblocker_gas,
            "unjail_count": self.unjail_count,
            "last_unjail_height": self.last_unjail_height,
            "last_unjail_time": self.last_unjail_time,
        }


def build_xclock_heartbeat_payload(
    envelope: LivenessEnvelopeSnapshot,
    capability: JailRecoveryCapability,
) -> dict[str, Any]:
    """Monta em modo fail-closed o payload pronto para `SafetyPlane.recordHeartbeat`."""
    from .transport import _build_xclock_heartbeat_payload_impl

    return _build_xclock_heartbeat_payload_impl(envelope, capability)


@dataclass(frozen=True)
class FunctionalEvidencePayload:
    """Referência estruturada de evidência funcional ACAL e disciplina epistêmica `τ`.

    Alinhada com `FunctionalEvidenceRef` em `contracts/cosmwasm/receipt-anchor/src/state.rs`.
    """

    evidence_digest: str
    provenance: str
    tau_label: str
    prereg_id: str

    def __post_init__(self) -> None:
        from .transport import _validate_functional_evidence_payload_impl

        _validate_functional_evidence_payload_impl(self)

    def to_dict(self) -> dict[str, str]:
        """Serializa a referência no formato JSON esperado por `ReceiptAnchor`."""
        return {
            "evidence_digest": self.evidence_digest.strip(),
            "provenance": self.provenance.strip(),
            "tau_label": self.tau_label.strip(),
            "prereg_id": self.prereg_id.strip(),
        }


def build_commit_prereg_msg(
    prereg_id: str,
    protocol_hash: str,
    seed_count: int,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::CommitPrereg` compatível com `receipt-anchor/src/msg.rs`."""
    from .transport import _build_commit_prereg_msg_impl

    return _build_commit_prereg_msg_impl(
        prereg_id=prereg_id,
        protocol_hash=protocol_hash,
        seed_count=seed_count,
    )


def build_anchor_receipt_msg(
    *,
    source_chain: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str | bytes,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::AnchorReceipt` compatível com `receipt-anchor/src/msg.rs:L58-L70`."""
    from .transport import _build_anchor_receipt_msg_impl

    return _build_anchor_receipt_msg_impl(
        source_chain=source_chain,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
        model_id=model_id,
        chat_seed=chat_seed,
        functional_evidence=functional_evidence,
    )


def build_axelar_gmp_execute_msg(
    *,
    source_chain: str,
    source_address: str,
    receipt_hash: str,
    timestamp: int,
    emitter_address: str,
    signature: str | bytes,
    model_id: str | None = None,
    chat_seed: str | None = None,
    functional_evidence: FunctionalEvidencePayload | Mapping[str, Any] | None = None,
) -> dict[str, dict[str, Any]]:
    """Monta `ExecuteMsg::ExecuteAxelarGmp` compatível com `receipt-anchor/src/msg.rs:L75-L79`."""
    from .transport import _build_axelar_gmp_execute_msg_impl

    return _build_axelar_gmp_execute_msg_impl(
        source_chain=source_chain,
        source_address=source_address,
        receipt_hash=receipt_hash,
        timestamp=timestamp,
        emitter_address=emitter_address,
        signature=signature,
        model_id=model_id,
        chat_seed=chat_seed,
        functional_evidence=functional_evidence,
    )


__all__ = [
    "MAX_U32",
    "VALID_FUNCTIONAL_EVIDENCE_PROVENANCES",
    "VALID_TAU_LABELS",
    "XCLOCK_DECISION_HEALTHY",
    "XCLOCK_DECISION_REJECTED_INDETERMINATE",
    "ZERO_PROOF_HASH",
    "FunctionalEvidencePayload",
    "JailRecoveryCapability",
    "LivenessEnvelopeSnapshot",
    "build_anchor_receipt_msg",
    "build_axelar_gmp_execute_msg",
    "build_commit_prereg_msg",
    "build_xclock_heartbeat_payload",
]
