"""Cliente somente-leitura fixado na testnet Juno `uni-7` e `agent-registry` (`codeId 69`).

Fornece leitores read-only para orquestração off-chain e telemetria dos contratos
`agent-registry` (`codeId 69`) e `task-ledger`/`escrow` na Juno `uni-7`, falhando
de forma fechada em `juno-1` ou em qualquer `codeId` não verificado.
"""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen

from .governance import GovernanceError
from .mcp_discovery import JsonRpcFn, keccak256, keccak256_hex

PINNED_JUNO_CHAIN_ID = "uni-7"
PINNED_AGENT_REGISTRY_CODE_ID = 69
FORBIDDEN_JUNO_CHAIN_IDS = frozenset({"juno-1"})
EXPECTED_ABI_SCHEMA_VERSION = "agievm-abi-v1"
UNI7_SOURCE_CHAIN_ID = keccak256_hex(PINNED_JUNO_CHAIN_ID)
UNI7_BRIDGE_DOMAIN_TAG = keccak256_hex("ARKHE_UNI7_MODEL_PROMOTION_BRIDGE_V1")

TRUST_FIXED_POINT_SCALE = 1_000_000
SECONDS_PER_DAY = 86_400
_WAD = 10**18
_E_WAD = 2_718_281_828_459_045_235
_MAX_DECAY_EXPONENT_FP = 20_000_000


class Uni7ScopeError(GovernanceError):
    """Erro fail-closed quando a cadeia ou o `codeId` viola o escopo piloto `uni-7`/`codeId 69`."""


class Uni7QueryError(GovernanceError):
    """Erro fail-closed ao consultar ou decodificar estado somente-leitura na Juno `uni-7`."""


def compute_effective_trust_fp(
    trust_score: int,
    lambda_per_day: int,
    elapsed_days: int,
) -> int:
    """Calcula `effective_trust = trust_score * exp(-lambda * days)` em ponto fixo `1e6`.

    Implementação inteira determinística em paridade exata com `ActionGate.computeEffectiveTrust`
    (aritmética interna `1e18` usando `1 / exp(x)` para monotonicidade estrita).
    """
    if trust_score < 0 or trust_score > TRUST_FIXED_POINT_SCALE:
        raise ValueError(
            f"trust_score fora do intervalo [0, {TRUST_FIXED_POINT_SCALE}]: {trust_score}"
        )
    if lambda_per_day < 0 or elapsed_days < 0:
        raise ValueError("lambda_per_day e elapsed_days devem ser não negativos.")
    if trust_score == 0:
        return 0
    if lambda_per_day == 0 or elapsed_days == 0:
        return trust_score
    if elapsed_days > _MAX_DECAY_EXPONENT_FP // lambda_per_day:
        return 0
    x_fp = lambda_per_day * elapsed_days
    if x_fp >= _MAX_DECAY_EXPONENT_FP:
        return 0

    k = x_fp // TRUST_FIXED_POINT_SCALE
    r_fp = x_fp % TRUST_FIXED_POINT_SCALE
    r_wad = r_fp * 10**12

    exp_r_wad = _WAD
    term = _WAD
    for i in range(1, 13):
        term = (term * r_wad) // (i * _WAD)
        exp_r_wad += term

    exp_k_wad = _WAD
    for _ in range(k):
        exp_k_wad = (exp_k_wad * _E_WAD) // _WAD

    exp_x_wad = (exp_k_wad * exp_r_wad) // _WAD
    if exp_x_wad <= _WAD:
        return trust_score
    return (trust_score * _WAD) // exp_x_wad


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

    def __post_init__(self) -> None:
        normalized_chain = self.chain_id.strip()
        if normalized_chain in FORBIDDEN_JUNO_CHAIN_IDS or normalized_chain != PINNED_JUNO_CHAIN_ID:
            raise Uni7ScopeError(
                f"Cadeia '{self.chain_id}' rejeitada: piloto restrito estritamente a "
                f"'{PINNED_JUNO_CHAIN_ID}' (mainnet 'juno-1' bloqueada)."
            )
        if self.agent_registry_code_id != PINNED_AGENT_REGISTRY_CODE_ID:
            raise Uni7ScopeError(
                f"agent-registry codeId {self.agent_registry_code_id} rejeitado: "
                f"o piloto exige estritamente codeId {PINNED_AGENT_REGISTRY_CODE_ID}."
            )
        if not self.agent_registry_address.strip():
            raise Uni7ScopeError("agent_registry_address não pode ser vazio.")
        if not self.task_ledger_escrow_address.strip():
            raise Uni7ScopeError("task_ledger_escrow_address não pode ser vazio.")
        if not self.rest_endpoint.strip():
            raise Uni7ScopeError("rest_endpoint não pode ser vazio.")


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

    def effective_trust(self, lambda_per_day: int, now_secs: int | None = None) -> int:
        """Calcula a confiança efetiva decaída em ponto fixo `1e6` até `now_secs`."""
        now = int(time.time()) if now_secs is None else int(now_secs)
        elapsed_days = (
            (now - self.last_updated_at) // SECONDS_PER_DAY if now > self.last_updated_at else 0
        )
        return compute_effective_trust_fp(self.trust_score, lambda_per_day, elapsed_days)


@dataclass(frozen=True)
class Uni7EscrowRecord:
    """Registro de escrow/disputa lido do contrato `task-ledger`/`escrow` na `uni-7`."""

    agent_id: str
    proposal_id: str
    escrow_amount: int
    disputed: bool
    slashed: bool
    active: bool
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
    raw: Mapping[str, Any] = None  # type: ignore[assignment]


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
    raw: Mapping[str, Any] = None  # type: ignore[assignment]


@dataclass(frozen=True)
class Uni7AgentTelemetry:
    """Instantâneo consolidado somente-leitura da `uni-7` para orquestração e telemetria."""

    agent: Uni7AgentTrustRecord
    escrow: Uni7EscrowRecord
    effective_trust_score: int
    lambda_per_day: int
    observed_at: int


HttpGetJson = Callable[[str, float], Mapping[str, Any]]


def _default_http_get_json(url: str, timeout_secs: float) -> Mapping[str, Any]:
    req = Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urlopen(req, timeout=timeout_secs) as resp:  # noqa: S310 - URL REST somente-leitura configurada
            raw = resp.read().decode("utf-8")
    except (OSError, URLError) as exc:
        raise Uni7QueryError(f"Falha ao consultar endpoint REST uni-7 '{url}': {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise Uni7QueryError(f"Resposta JSON inválida do endpoint uni-7 '{url}': {exc}") from exc
    if not isinstance(parsed, Mapping):
        raise Uni7QueryError("Resposta REST uni-7 deve ser um objeto JSON.")
    return parsed


class Uni7ReadOnlyClient:
    """Cliente somente-leitura para `agent-registry` (`codeId 69`) e `task-ledger`/`escrow` na Juno `uni-7`."""

    def __init__(
        self,
        config: Uni7ClientConfig,
        *,
        transport: HttpGetJson | None = None,
    ) -> None:
        self.config = config
        self._transport: HttpGetJson = transport or _default_http_get_json
        self._verified_code_id: int | None = None

    def _base_url(self) -> str:
        return self.config.rest_endpoint.rstrip("/")

    def _query_smart(
        self, contract_addr: str, query_payload: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        encoded = base64.urlsafe_b64encode(
            json.dumps(query_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        url = f"{self._base_url()}/cosmwasm/wasm/v1/contract/{contract_addr}/smart/{encoded}"
        response = self._transport(url, self.config.timeout_secs)
        data = response.get("data", response)
        if not isinstance(data, Mapping):
            raise Uni7QueryError(
                f"Smart query para '{contract_addr}' retornou payload 'data' inválido."
            )
        return data

    def verify_agent_registry_code_id(self) -> int:
        """Confirma via endpoint de metadados do contrato que `agent-registry` usa estritamente `codeId 69`."""
        url = f"{self._base_url()}/cosmwasm/wasm/v1/contract/{self.config.agent_registry_address}"
        response = self._transport(url, self.config.timeout_secs)
        contract_info = response.get("contract_info")
        if not isinstance(contract_info, Mapping) or "code_id" not in contract_info:
            raise Uni7QueryError(
                "Resposta de contract_info da uni-7 não contém 'contract_info.code_id'."
            )
        try:
            actual_code_id = int(contract_info["code_id"])
        except (TypeError, ValueError) as exc:
            raise Uni7QueryError(f"code_id inválido retornado pela uni-7: {exc}") from exc

        if actual_code_id != PINNED_AGENT_REGISTRY_CODE_ID:
            raise Uni7ScopeError(
                f"Contrato agent-registry '{self.config.agent_registry_address}' possui "
                f"codeId {actual_code_id}, divergente do piloto obrigatório codeId "
                f"{PINNED_AGENT_REGISTRY_CODE_ID}."
            )
        self._verified_code_id = actual_code_id
        return actual_code_id

    def read_agent_trust(self, agent_id: str) -> Uni7AgentTrustRecord:
        """Lê o registro de confiança de `agent_id` no `agent-registry` (`codeId 69`) da `uni-7`."""
        if not agent_id.strip():
            raise Uni7QueryError("agent_id não pode ser vazio.")
        if self._verified_code_id != PINNED_AGENT_REGISTRY_CODE_ID:
            self.verify_agent_registry_code_id()

        data = self._query_smart(
            self.config.agent_registry_address,
            {"get_agent": {"agent_id": agent_id}},
        )
        try:
            trust_score = int(data["trust_score"])
            last_updated_at = int(data["last_updated_at"])
            active = bool(data["active"])
            revoked = bool(data["revoked"])
            returned_agent_id = str(data["agent_id"])
        except (KeyError, TypeError, ValueError) as exc:
            raise Uni7QueryError(f"Registro de agente malformado na uni-7: {exc}") from exc

        if returned_agent_id != agent_id:
            raise Uni7QueryError(
                f"Inconsistência de agent_id: esperado '{agent_id}', obtido '{returned_agent_id}'."
            )
        if trust_score < 0 or trust_score > TRUST_FIXED_POINT_SCALE:
            raise Uni7QueryError(
                f"trust_score fora da escala 1e6 [0, {TRUST_FIXED_POINT_SCALE}]: {trust_score}"
            )

        return Uni7AgentTrustRecord(
            agent_id=returned_agent_id,
            active=active,
            revoked=revoked,
            trust_score=trust_score,
            last_updated_at=last_updated_at,
        )

    def read_task_escrow(self, agent_id: str, proposal_id: str) -> Uni7EscrowRecord:
        """Lê o estado de `task-ledger`/`escrow` na `uni-7` para `(agent_id, proposal_id)`."""
        if not agent_id.strip() or not proposal_id.strip():
            raise Uni7QueryError("agent_id e proposal_id não podem ser vazios.")

        data = self._query_smart(
            self.config.task_ledger_escrow_address,
            {"get_escrow_status": {"agent_id": agent_id, "proposal_id": proposal_id}},
        )
        try:
            escrow_amount = int(data["escrow_amount"])
            disputed = bool(data["disputed"])
            slashed = bool(data["slashed"])
            active = bool(data["active"])
            returned_agent = str(data["agent_id"])
            returned_proposal = str(data["proposal_id"])
        except (KeyError, TypeError, ValueError) as exc:
            raise Uni7QueryError(
                f"Registro de task-ledger/escrow malformado na uni-7: {exc}"
            ) from exc

        if returned_agent != agent_id or returned_proposal != proposal_id:
            raise Uni7QueryError("Inconsistência de chaves no registro de task-ledger/escrow.")
        if escrow_amount < 0:
            raise Uni7QueryError(f"escrow_amount negativo rejeitado: {escrow_amount}")

        return Uni7EscrowRecord(
            agent_id=returned_agent,
            proposal_id=returned_proposal,
            escrow_amount=escrow_amount,
            disputed=disputed,
            slashed=slashed,
            active=active,
        )

    def read_agent_telemetry(
        self,
        agent_id: str,
        proposal_id: str,
        *,
        lambda_per_day: int = 50_000,
        now_secs: int | None = None,
    ) -> Uni7AgentTelemetry:
        """Retorna telemetria consolidada de confiança (com decay) e escrow na Juno `uni-7`."""
        observed_at = int(time.time()) if now_secs is None else int(now_secs)
        agent = self.read_agent_trust(agent_id)
        escrow = self.read_task_escrow(agent_id, proposal_id)
        effective = agent.effective_trust(lambda_per_day=lambda_per_day, now_secs=observed_at)
        return Uni7AgentTelemetry(
            agent=agent,
            escrow=escrow,
            effective_trust_score=effective,
            lambda_per_day=lambda_per_day,
            observed_at=observed_at,
        )

    def verify_chain_id(self) -> str:
        """Verifica `node_info.network == 'uni-7'` (implementado no passo de wiring)."""
        raise NotImplementedError("verify_chain_id será implementado no Commit 4.")

    def verify_contract_code_id(self, contract_address: str, expected_code_id: int) -> int:
        """Verifica `contract_info.code_id == expected_code_id` em `uni-7`."""
        raise NotImplementedError("verify_contract_code_id será implementado no Commit 4.")

    def query_task_ledger(self, task_id: str) -> Uni7TaskLedgerRecord:
        """Consulta estado de tarefa no contrato `task-ledger` em `uni-7` com validação de `code_id`."""
        raise NotImplementedError("query_task_ledger será implementado no Commit 4.")

    def query_escrow(self, escrow_id: str) -> Uni7EscrowDetailRecord:
        """Consulta estado de custódia no contrato `escrow` em `uni-7` com validação de `code_id`."""
        raise NotImplementedError("query_escrow será implementado no Commit 4.")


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

    def compute_message_hash(self) -> str:
        """Calcula o hash canônico compatível com `Uni7BridgeReceiver.computeMessageHash`."""
        raise NotImplementedError("compute_message_hash será implementado no Commit 4.")


class ActionGateAbi:
    """Carregador e codificador ABI determinístico para `ActionGate.json`."""

    def __init__(self, payload: Mapping[str, Any]) -> None:
        self.payload = payload

    @classmethod
    def from_file(cls, abi_path: str | Path) -> ActionGateAbi:
        raise NotImplementedError("ActionGateAbi.from_file será implementado no Commit 4.")


class Uni7BridgeReceiverAbi:
    """Carregador e codificador ABI determinístico para `Uni7BridgeReceiver`."""

    def __init__(self, payload: Mapping[str, Any]) -> None:
        self.payload = payload

    @classmethod
    def from_file(cls, abi_path: str | Path) -> Uni7BridgeReceiverAbi:
        raise NotImplementedError("Uni7BridgeReceiverAbi.from_file será implementado no Commit 4.")


class Uni7EvmAdapter:
    """Adaptador EVM orientado por ABI (`ActionGate.json` e `Uni7BridgeReceiver`) para a ponte `uni-7`."""

    def __init__(
        self,
        *,
        action_gate_abi: ActionGateAbi | None = None,
        bridge_receiver_abi: Uni7BridgeReceiverAbi | None = None,
        evm_rpc_url: str | None = None,
        timeout_secs: float = 10.0,
        rpc_call: JsonRpcFn | None = None,
    ) -> None:
        self.action_gate_abi = action_gate_abi
        self.bridge_receiver_abi = bridge_receiver_abi
        self.evm_rpc_url = evm_rpc_url
        self.timeout_secs = timeout_secs
        self._rpc_call = rpc_call

