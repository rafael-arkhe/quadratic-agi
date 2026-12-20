"""Leitor episódico N1 do WormGraph para o copiloto AGI-N1 (Estágio 1).

Mantém operação estritamente fail-closed:
- Episódios sem finalização on-chain (`evm_tx_hash` + `mmr_root` + `finalized_onchain`)
  ou sem `HumanDecision` assinada e verificada nunca são aceitos.
- Qualquer indisponibilidade da memória episódica retorna `REJECTED_INDETERMINATE`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Protocol

from agi_n1_stages.runtime_client import (
    HttpRuntimeClient,
    RuntimeClientError,
    RuntimeEvidencePort,
)

REASON_OK = "OK"
REASON_REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"

VALID_HUMAN_DECISION_TYPES: frozenset[str] = frozenset(
    {"APPROVE", "EDIT_AND_APPROVE", "ESCALATE", "REJECT"}
)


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
