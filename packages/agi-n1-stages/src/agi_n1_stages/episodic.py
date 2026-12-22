"""Leitor episódico N1 do WormGraph para o copiloto AGI-N1 (Estágio 1).

Mantém operação estritamente fail-closed:
- Episódios sem finalização on-chain (`evm_tx_hash` + `mmr_root` + `finalized_onchain`)
  ou sem `HumanDecision` assinada e verificada nunca são aceitos.
- Qualquer indisponibilidade da memória episódica retorna `REJECTED_INDETERMINATE`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

from agi_n1_stages.runtime_client import (
    HttpRuntimeClient,
    RuntimeClientError,
    RuntimeEvidencePort,
)

REASON_OK = "OK"
REASON_REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"
REASON_RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
REASON_RECONCILED_ONCHAIN = "RECONCILED_ONCHAIN"
REASON_INVALID_ANCHOR_REQUEST = "INVALID_ANCHOR_REQUEST"

_BYTES32_HEX_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_ZERO_BYTES32 = "0x" + ("0" * 64)

VALID_HUMAN_DECISION_TYPES: frozenset[str] = frozenset(
    {"APPROVE", "EDIT_AND_APPROVE", "ESCALATE", "REJECT"}
)


def _is_valid_nonzero_bytes32(value: str | None) -> bool:
    """Valida se `value` é um digest hexadecimal `0x` + 64 dígitos diferente de zero."""
    if not isinstance(value, str):
        return False
    return bool(_BYTES32_HEX_RE.match(value)) and value.lower() != _ZERO_BYTES32


class AnchorState(StrEnum):
    """Estados explícitos da máquina de estados de ancoragem episódica (`N1EpisodeAnchor`)."""

    PENDING = "PENDING"
    SUBMITTED = "SUBMITTED"
    RECONCILIATION_REQUIRED = "RECONCILIATION_REQUIRED"
    CONFIRMED = "CONFIRMED"
    FAILED = "FAILED"

    @property
    def is_terminal(self) -> bool:
        return self in {AnchorState.CONFIRMED, AnchorState.FAILED}


ALLOWED_ANCHOR_TRANSITIONS: dict[AnchorState, frozenset[AnchorState]] = {
    AnchorState.PENDING: frozenset({AnchorState.SUBMITTED, AnchorState.FAILED}),
    AnchorState.SUBMITTED: frozenset(
        {AnchorState.CONFIRMED, AnchorState.RECONCILIATION_REQUIRED, AnchorState.FAILED}
    ),
    AnchorState.RECONCILIATION_REQUIRED: frozenset(
        {AnchorState.CONFIRMED, AnchorState.SUBMITTED, AnchorState.FAILED}
    ),
    AnchorState.CONFIRMED: frozenset(),
    AnchorState.FAILED: frozenset(),
}


@dataclass(frozen=True)
class HumanDecision:
    """Decisão humana auditável vinculada a uma proposta N1 (apenas hashes/metadados)."""

    proposal_hash: str
    decision_type: str
    operator_id_hash: str
    rationale_hash: str
    decided_at: int
    signature_verified: bool = False

    @property
    def is_valid(self) -> bool:
        return bool(
            self.proposal_hash
            and self.decision_type in VALID_HUMAN_DECISION_TYPES
            and self.operator_id_hash
            and self.rationale_hash
            and self.decided_at > 0
            and self.signature_verified
        )

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> HumanDecision:
        return cls(
            proposal_hash=str(payload["proposal_hash"]),
            decision_type=str(payload["decision_type"]).upper(),
            operator_id_hash=str(payload["operator_id_hash"]),
            rationale_hash=str(payload.get("rationale_hash", "")),
            decided_at=int(payload.get("decided_at", 0)),
            signature_verified=bool(payload.get("signature_verified", False)),
        )


@dataclass(frozen=True)
class N1Episode:
    """Episódio N1 ancorado no WormGraph com proposta e `HumanDecision` finalizadas on-chain."""

    record_hash: str
    proposal_hash: str
    intent_category: str
    consent_scope: str
    mmr_root: str | None
    evm_tx_hash: str | None
    evm_block_number: int | None
    finalized_onchain: bool
    human_decision: HumanDecision | None
    resolution_template_id: str = ""
    evidence_coverage_bps: int = 0
    risk_score_bps: int = 0

    @property
    def is_onchain_finalized(self) -> bool:
        return bool(
            self.finalized_onchain
            and self.evm_tx_hash
            and self.evm_tx_hash.startswith("0x")
            and len(self.evm_tx_hash) == 66
            and self.mmr_root
            and self.mmr_root.startswith("0x")
            and len(self.mmr_root) == 66
            and self.proposal_hash
            and self.human_decision is not None
            and self.human_decision.is_valid
            and self.human_decision.proposal_hash == self.proposal_hash
        )

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> N1Episode:
        raw_decision = payload.get("human_decision")
        decision = HumanDecision.from_dict(raw_decision) if isinstance(raw_decision, dict) else None
        return cls(
            record_hash=str(payload["record_hash"]),
            proposal_hash=str(payload.get("proposal_hash", "")),
            intent_category=str(payload.get("intent_category") or payload.get("goal") or ""),
            consent_scope=str(payload.get("consent_scope", "")),
            mmr_root=payload.get("mmr_root"),
            evm_tx_hash=payload.get("evm_tx_hash"),
            evm_block_number=(
                int(payload["evm_block_number"])
                if payload.get("evm_block_number") is not None
                else None
            ),
            finalized_onchain=bool(payload.get("finalized_onchain", False)),
            human_decision=decision,
            resolution_template_id=str(payload.get("resolution_template_id", "")),
            evidence_coverage_bps=int(payload.get("evidence_coverage_bps", 0)),
            risk_score_bps=int(payload.get("risk_score_bps", 0)),
        )


@dataclass(frozen=True)
class EpisodicQueryResult:
    """Resultado fail-closed de consulta à memória episódica N1."""

    available: bool
    reason_code: str
    episodes: tuple[N1Episode, ...] = ()
    error: str | None = None


class N1EpisodicReader(Protocol):
    """Protocolo de leitura episódica N1 consumido pela orquestração adaptativa."""

    def query_finalized_n1_episodes(
        self,
        *,
        intent_category: str | None = None,
        consent_scope: str | None = None,
        limit: int = 16,
    ) -> EpisodicQueryResult: ...


class InMemoryN1EpisodicReader:
    """Implementação em memória para simulações e testes determinísticos (suporta simulação de indisponibilidade)."""

    def __init__(
        self,
        episodes: list[N1Episode] | None = None,
        *,
        available: bool = True,
    ) -> None:
        self._episodes: list[N1Episode] = list(episodes or [])
        self.available = available

    def add_episode(self, episode: N1Episode) -> None:
        self._episodes.append(episode)

    def query_finalized_n1_episodes(
        self,
        *,
        intent_category: str | None = None,
        consent_scope: str | None = None,
        limit: int = 16,
    ) -> EpisodicQueryResult:
        if not self.available:
            return EpisodicQueryResult(
                available=False,
                reason_code=REASON_REJECTED_INDETERMINATE,
                episodes=(),
                error="memória episódica WormGraph indisponível",
            )

        matched: list[N1Episode] = []
        for ep in reversed(self._episodes):
            if len(matched) >= max(0, int(limit)):
                break
            if not ep.is_onchain_finalized:
                continue
            if intent_category is not None and ep.intent_category != intent_category:
                continue
            if consent_scope is not None and ep.consent_scope != consent_scope:
                continue
            matched.append(ep)

        return EpisodicQueryResult(
            available=True,
            reason_code=REASON_OK,
            episodes=tuple(matched),
        )


class HttpN1EpisodicReader:
    """Cliente HTTP fail-closed roteado pelo SDK canônico `runtime_client.py` para `/v1/wormgraph/receipts`."""

    def __init__(
        self,
        base_url: str | None = None,
        *,
        timeout_secs: float = 2.0,
        delegation_key: bytes | str | None = None,
        actor: str = "quadratic-agi-n1",
        runtime_client: RuntimeEvidencePort | None = None,
    ) -> None:
        self.timeout_secs = float(timeout_secs)
        if runtime_client is not None:
            self._runtime_client: RuntimeEvidencePort = runtime_client
            self.base_url = (
                base_url.rstrip("/")
                if base_url
                else str(getattr(runtime_client, "base_url", "")).rstrip("/")
            )
            return

        if not base_url:
            raise RuntimeClientError(
                "FAIL_CLOSED: informe runtime_client ou base_url para HttpN1EpisodicReader."
            )
        effective_key: bytes | str = (
            delegation_key
            if delegation_key is not None
            else os.environ.get("ARKHE_RUNTIME_DELEGATION_KEY", "")
        )
        self._runtime_client = HttpRuntimeClient(
            base_url=base_url,
            delegation_key=effective_key,
            actor=actor,
            timeout_secs=timeout_secs,
        )
        self.base_url = base_url.rstrip("/")

    def query_finalized_n1_episodes(
        self,
        *,
        intent_category: str | None = None,
        consent_scope: str | None = None,
        limit: int = 16,
    ) -> EpisodicQueryResult:
        try:
            items = self._runtime_client.query_episodic_receipts(
                intent_category=intent_category,
                consent_scope=consent_scope,
                limit=limit,
                timeout_secs=self.timeout_secs,
            )
            episodes = [N1Episode.from_dict(item) for item in items if isinstance(item, dict)]
            finalized = tuple(
                ep
                for ep in episodes
                if ep.is_onchain_finalized
                and (consent_scope is None or ep.consent_scope == consent_scope)
            )
            return EpisodicQueryResult(
                available=True,
                reason_code=REASON_OK,
                episodes=finalized,
            )
        except (RuntimeClientError, TimeoutError, OSError, ValueError, KeyError) as exc:
            return EpisodicQueryResult(
                available=False,
                reason_code=REASON_REJECTED_INDETERMINATE,
                error=str(exc),
            )


@dataclass(frozen=True)
class EpisodeAnchorRequest:
    """Solicitação de ancoragem episódica N1 para o contrato `N1EpisodeAnchor`."""

    receipt_hash: str
    proposal_hash: str
    model_id: str
    chat_seed: str
    consent_scope: str
    human_decision: HumanDecision

    @property
    def is_valid(self) -> bool:
        return bool(
            _is_valid_nonzero_bytes32(self.receipt_hash)
            and _is_valid_nonzero_bytes32(self.proposal_hash)
            and _is_valid_nonzero_bytes32(self.model_id)
            and _is_valid_nonzero_bytes32(self.chat_seed)
            and bool(self.consent_scope and self.consent_scope.strip())
            and self.human_decision.is_valid
            and self.human_decision.proposal_hash.lower() == self.proposal_hash.lower()
        )


@dataclass(frozen=True)
class OnChainEpisodeReceipt:
    """Recibo episódico retornado por `N1EpisodeAnchor` (ancoragem ou reconsulta idempotente)."""

    receipt_hash: str
    finalized: bool
    sequence: int | None = None
    mmr_root: str | None = None
    proposal_hash: str | None = None
    decision_type: str | None = None
    evm_tx_hash: str | None = None
    evm_block_number: int | None = None

    @property
    def is_verified_finalized(self) -> bool:
        return bool(
            self.finalized
            and _is_valid_nonzero_bytes32(self.receipt_hash)
            and _is_valid_nonzero_bytes32(self.mmr_root)
            and _is_valid_nonzero_bytes32(self.proposal_hash)
            and (self.sequence is None or self.sequence > 0)
        )


@dataclass(frozen=True)
class AnchorTransition:
    """Registro auditável de transição explícita da máquina de estados de ancoragem."""

    from_state: AnchorState
    to_state: AnchorState
    reason_code: str
    details: str = ""


@dataclass(frozen=True)
class EpisodeAnchorRecord:
    """Estado consolidado de uma ancoragem episódica no reconciliador `N1EpisodeAnchor`."""

    receipt_hash: str
    proposal_hash: str
    state: AnchorState
    reason_code: str
    attempts: int
    reconciliation_checks: int
    onchain_receipt: OnChainEpisodeReceipt | None = None
    transitions: tuple[AnchorTransition, ...] = ()
    error: str | None = None


@runtime_checkable
class N1EpisodeAnchorTransport(Protocol):
    """Porta de transporte RPC para submissão e consulta idempotente em `N1EpisodeAnchor`."""

    def submit_anchor_episode(self, request: EpisodeAnchorRequest) -> OnChainEpisodeReceipt: ...

    def query_onchain_receipt(self, receipt_hash: str) -> OnChainEpisodeReceipt | None: ...


@runtime_checkable
class EpisodeAnchorReconciler(Protocol):
    """Interface da máquina de estados de ancoragem episódica com reconciliação idempotente."""

    def get_state(self, receipt_hash: str) -> AnchorState | None: ...

    def get_record(self, receipt_hash: str) -> EpisodeAnchorRecord | None: ...

    def anchor_episode(self, request: EpisodeAnchorRequest) -> EpisodeAnchorRecord: ...

    def reconcile(
        self,
        receipt_hash: str,
        *,
        resubmit_if_absent: bool = False,
    ) -> EpisodeAnchorRecord: ...


class N1EpisodeAnchorReconciler:
    """Implementação da máquina de estados explícita para ancoragem em `N1EpisodeAnchor`.

    Substitui retries cegos por transição explícita para `AnchorState.RECONCILIATION_REQUIRED`
    em timeouts de RPC e reconsulta idempotente on-chain antes de qualquer reenvio.
    """

    def __init__(self, transport: N1EpisodeAnchorTransport) -> None:
        self._transport = transport

    def get_state(self, receipt_hash: str) -> AnchorState | None:
        raise NotImplementedError("Reconciliação idempotente ainda não implementada.")

    def get_record(self, receipt_hash: str) -> EpisodeAnchorRecord | None:
        raise NotImplementedError("Reconciliação idempotente ainda não implementada.")

    def anchor_episode(self, request: EpisodeAnchorRequest) -> EpisodeAnchorRecord:
        raise NotImplementedError("Reconciliação idempotente ainda não implementada.")

    def reconcile(
        self,
        receipt_hash: str,
        *,
        resubmit_if_absent: bool = False,
    ) -> EpisodeAnchorRecord:
        raise NotImplementedError("Reconciliação idempotente ainda não implementada.")

