"""Contratos, protocolos e modelos de dados somente-leitura para o piloto Juno `uni-7`.

Define a fronteira de interface fail-closed para leitura dos contratos `agent-registry`
(`codeId 69`), `task-ledger` e `escrow` na testnet `uni-7`, bem como os registros de
telemetria e payload de promoção para `ActionGate` e `Uni7BridgeReceiver`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from .crypto import keccak256_hex

PINNED_JUNO_CHAIN_ID = "uni-7"
PINNED_AGENT_REGISTRY_CODE_ID = 69
FORBIDDEN_JUNO_CHAIN_IDS = frozenset({"juno-1"})
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
UNI7_SOURCE_CHAIN_ID = keccak256_hex(PINNED_JUNO_CHAIN_ID.encode("utf-8"))
UNI7_BRIDGE_DOMAIN_TAG = keccak256_hex(b"ARKHE_UNI7_MODEL_PROMOTION_BRIDGE_V1")

TRUST_FIXED_POINT_SCALE = 1_000_000
SECONDS_PER_DAY = 86_400


class Uni7Error(RuntimeError):
    """Erro base fail-closed do cliente somente-leitura Juno `uni-7`."""


class Uni7ScopeError(Uni7Error):
    """Erro fail-closed quando `chain_id` ou `codeId` viola o escopo piloto `uni-7`."""


class Uni7QueryError(Uni7Error):
    """Erro fail-closed ao consultar, validar ou codificar estado da Juno `uni-7` / AGIEVM."""


@runtime_checkable
class Uni7HttpTransport(Protocol):
    """Protocolo mínimo de transporte HTTP GET JSON somente-leitura para a LCD `uni-7`."""

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        """Executa GET na URL informada e retorna o objeto JSON decodificado."""
        ...


@dataclass(frozen=True)
class Uni7ClientConfig:
    """Configuração imutável do cliente somente-leitura fixado em `uni-7` e `codeId 69`."""

    agent_registry_address: str
    task_ledger_escrow_address: str
    chain_id: str = PINNED_JUNO_CHAIN_ID
    agent_registry_code_id: int = PINNED_AGENT_REGISTRY_CODE_ID
    task_ledger_escrow_code_id: int | None = None
    task_ledger_address: str | None = None
    task_ledger_code_id: int | None = None
    escrow_address: str | None = None
    escrow_code_id: int | None = None
    metacognitive_gate_address: str | None = None
    rest_endpoint: str = "https://lcd.uni.junonetwork.io"
    timeout_secs: float = 5.0


@dataclass(frozen=True)
class Uni7AgentTrustRecord:
    """Registro de confiança lido do contrato `agent-registry` (`codeId 69`) na `uni-7`."""

    agent_id: str
    active: bool
    revoked: bool
    trust_score: int
    last_updated_at: int
    chain_id: str = PINNED_JUNO_CHAIN_ID
    code_id: int = PINNED_AGENT_REGISTRY_CODE_ID


@dataclass(frozen=True)
class Uni7EscrowRecord:
    """Registro de escrow/disputa lido do contrato `task-ledger`/`escrow` na `uni-7`."""

    agent_id: str
    proposal_id: str
    escrow_amount: int
    disputed: bool
    slashed: bool
    active: bool
    code_id: int = 0
    chain_id: str = PINNED_JUNO_CHAIN_ID


@dataclass(frozen=True)
class Uni7TaskLedgerRecord:
    """Registro de tarefa lido do contrato `task-ledger` na Juno `uni-7`."""

    task_id: str
    status: str
    assignee: str | None
    escrow_id: str | None
    active: bool
    code_id: int
    chain_id: str = PINNED_JUNO_CHAIN_ID
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Uni7EscrowDetailRecord:
    """Registro de custódia lido do contrato `escrow` na Juno `uni-7`."""

    escrow_id: str
    status: str
    amount: int
    denom: str
    payer: str | None
    payee: str | None
    active: bool
    code_id: int
    chain_id: str = PINNED_JUNO_CHAIN_ID
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Uni7AgentTelemetry:
    """Instantâneo consolidado somente-leitura da `uni-7` para orquestração e telemetria."""

    agent: Uni7AgentTrustRecord
    escrow: Uni7EscrowRecord
    effective_trust_score: int
    lambda_per_day: int
    observed_at: int


@dataclass(frozen=True)
class Uni7PromotionPayload:
    """Payload canônico `Uni7BridgeReceiver.PromotionPayload` para promoção cross-chain `uni-7`."""

    source_contract_hash: str
    target_chain_id: int
    target_bridge_receiver: str
    bridge_nonce: int
    proposal_id: str
    model_name: str
    model_version: str
    new_model_address: str
    model_hash_before: str
    model_hash_after: str
    proof_hash: str
    mandate_expires_at: int
    daodao_mandate_active: bool
    agents_dao_mandate_active: bool
    pin_version: bool
    source_chain_id: str = UNI7_SOURCE_CHAIN_ID
