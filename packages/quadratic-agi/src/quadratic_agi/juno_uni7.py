"""Cliente read-only CosmWasm restrito ao piloto Juno `uni-7`.

Consulta contratos `agent-registry` (`codeId 69`), `task-ledger` e `escrow` na testnet
Juno `uni-7` em modo estritamente fail-closed:
- Rejeita `juno-1` (mainnet) ou qualquer `chain_id != "uni-7"` em tempo de configuração
  e na verificação de `/cosmos/base/tendermint/v1beta1/node_info`.
- Verifica `code_id == 69` via `/cosmwasm/wasm/v1/contract/{address}` antes de confiar
  em qualquer registro retornado por `agent-registry`.
- Não realiza assinatura, broadcast nem altera o isolamento IPC de `governance.py`.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

EXPECTED_CHAIN_ID = "uni-7"
FORBIDDEN_MAINNET_CHAIN_ID = "juno-1"
EXPECTED_AGENT_REGISTRY_CODE_ID = 69


class JunoUni7Error(RuntimeError):
    """Erro base fail-closed do leitor Juno `uni-7`."""


class JunoChainScopeError(JunoUni7Error):
    """Erro disparado quando a cadeia configurada ou reportada não é `uni-7`."""


class JunoCodeIdMismatchError(JunoUni7Error):
    """Erro disparado quando o `code_id` de `agent-registry` difere de 69."""


class JunoQueryError(JunoUni7Error):
    """Erro disparado em falhas de transporte, HTTP ou payload malformado."""


class HttpJsonTransport(Protocol):
    """Protocolo mínimo de transporte HTTP GET JSON para facilitar testes determinísticos."""

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        """Executa GET na URL informada e retorna o objeto JSON decodificado."""
        ...


class UrllibJsonTransport:
    """Transporte padrão read-only baseado exclusivamente na biblioteca padrão Python."""

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        req = Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": "quadratic-agi-juno-uni7-reader/1.0",
            },
            method="GET",
        )
        try:
            with urlopen(req, timeout=timeout_secs) as resp:
                raw = resp.read().decode("utf-8")
        except (HTTPError, URLError, OSError, TimeoutError, ValueError) as exc:
            raise JunoQueryError(f"Falha ao consultar endpoint Juno uni-7 ({url}): {exc}") from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise JunoQueryError(f"Resposta JSON inválida de {url}: {exc}") from exc

        if not isinstance(parsed, Mapping):
            raise JunoQueryError(f"Resposta de {url} não é um objeto JSON.")
        return parsed


@dataclass(frozen=True)
class JunoUni7Config:
    """Configuração imutável e fail-closed para o leitor piloto Juno `uni-7`."""

    rest_url: str
    agent_registry_address: str
    chain_id: str = EXPECTED_CHAIN_ID
    agent_registry_code_id: int = EXPECTED_AGENT_REGISTRY_CODE_ID
    task_ledger_address: str | None = None
    escrow_address: str | None = None
    timeout_secs: float = 10.0
    task_ledger_code_id: int | None = None
    escrow_code_id: int | None = None

    def __post_init__(self) -> None:
        if self.chain_id != EXPECTED_CHAIN_ID:
            raise JunoChainScopeError(
                f"Piloto restrito à testnet '{EXPECTED_CHAIN_ID}'; "
                f"chain_id rejeitado: '{self.chain_id}'."
            )

        if (
            isinstance(self.agent_registry_code_id, bool)
            or not isinstance(self.agent_registry_code_id, int)
            or self.agent_registry_code_id != EXPECTED_AGENT_REGISTRY_CODE_ID
        ):
            raise JunoCodeIdMismatchError(
                f"agent-registry exige code_id={EXPECTED_AGENT_REGISTRY_CODE_ID}; "
                f"recebido: {self.agent_registry_code_id!r}."
            )

        if self.task_ledger_code_id is not None and (
            isinstance(self.task_ledger_code_id, bool)
            or not isinstance(self.task_ledger_code_id, int)
            or self.task_ledger_code_id <= 0
        ):
            raise JunoCodeIdMismatchError(
                f"task-ledger exige code_id inteiro positivo; "
                f"recebido: {self.task_ledger_code_id!r}."
            )

        if self.escrow_code_id is not None and (
            isinstance(self.escrow_code_id, bool)
            or not isinstance(self.escrow_code_id, int)
            or self.escrow_code_id <= 0
        ):
            raise JunoCodeIdMismatchError(
                f"escrow exige code_id inteiro positivo; recebido: {self.escrow_code_id!r}."
            )

        parsed = urlparse(self.rest_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise JunoChainScopeError(f"rest_url inválida para Juno uni-7: {self.rest_url!r}.")

        lowered_url = self.rest_url.lower()
        if FORBIDDEN_MAINNET_CHAIN_ID in lowered_url:
            raise JunoChainScopeError(
                f"Endpoint mainnet '{FORBIDDEN_MAINNET_CHAIN_ID}' proibido no piloto uni-7: "
                f"{self.rest_url!r}."
            )

        if (
            not isinstance(self.agent_registry_address, str)
            or not self.agent_registry_address.strip()
        ):
            raise JunoQueryError("agent_registry_address deve ser um endereço não vazio.")

        if self.task_ledger_address is not None and not self.task_ledger_address.strip():
            raise JunoQueryError("task_ledger_address não pode ser vazio quando informado.")

        if self.escrow_address is not None and not self.escrow_address.strip():
            raise JunoQueryError("escrow_address não pode ser vazio quando informado.")

        if not isinstance(self.timeout_secs, (int, float)) or self.timeout_secs <= 0:
            raise JunoQueryError("timeout_secs deve ser positivo.")


@dataclass(frozen=True)
class AgentTrustRecord:
    """Registro de confiança verificado proveniente do `agent-registry` (`codeId 69`)."""

    agent_id: str
    trust_score: int
    last_verified_at: int
    active: bool
    code_id: int
    chain_id: str
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class TaskLedgerRecord:
    """Registro de tarefa lido do contrato `task-ledger` em `uni-7`."""

    task_id: str
    status: str
    assignee: str | None
    escrow_id: str | None
    chain_id: str
    raw: Mapping[str, Any]


@dataclass(frozen=True)
class EscrowRecord:
    """Registro de custódia lido do contrato `escrow` em `uni-7`."""

    escrow_id: str
    status: str
    amount: int
    denom: str
    payer: str | None
    payee: str | None
    chain_id: str
    raw: Mapping[str, Any]


def _encode_smart_query(query_msg: Mapping[str, Any]) -> str:
    canonical = json.dumps(
        query_msg,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return base64.b64encode(canonical).decode("ascii")


def _parse_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool):
        raise JunoQueryError(f"Campo '{field_name}' inválido (booleano): {value!r}.")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip().isdigit():
        parsed = int(value.strip())
    else:
        raise JunoQueryError(f"Campo '{field_name}' deve ser inteiro não negativo: {value!r}.")
    if parsed < 0:
        raise JunoQueryError(f"Campo '{field_name}' não pode ser negativo: {parsed}.")
    return parsed


class JunoUni7Reader:
    """Leitor CosmWasm read-only fixado em `uni-7` com verificação fail-closed de `codeId 69`."""

    def __init__(
        self,
        config: JunoUni7Config,
        *,
        transport: HttpJsonTransport | None = None,
    ) -> None:
        self.config = config
        self._transport: HttpJsonTransport = (
            transport if transport is not None else UrllibJsonTransport()
        )
        self._base_url = config.rest_url.rstrip("/")

    def verify_chain_id(self) -> str:
        """Consulta `node_info` e exige que o nó responda `network == 'uni-7'`."""
        url = f"{self._base_url}/cosmos/base/tendermint/v1beta1/node_info"
        payload = self._transport.get_json(url, self.config.timeout_secs)
        node_info = payload.get("default_node_info")
        if not isinstance(node_info, Mapping):
            raise JunoChainScopeError("Resposta node_info sem objeto 'default_node_info'.")

        network = node_info.get("network")
        if not isinstance(network, str) or network != EXPECTED_CHAIN_ID:
            raise JunoChainScopeError(
                f"Chain ID divergente no endpoint: esperado '{EXPECTED_CHAIN_ID}', "
                f"obtido {network!r}."
            )
        return network

    def verify_contract_code_id(self, contract_address: str, expected_code_id: int) -> int:
        """Verifica via LCD que o contrato implantado possui exatamente `expected_code_id`."""
        self.verify_chain_id()
        encoded_addr = quote(contract_address, safe="")
        url = f"{self._base_url}/cosmwasm/wasm/v1/contract/{encoded_addr}"
        payload = self._transport.get_json(url, self.config.timeout_secs)

        contract_info = payload.get("contract_info")
        if not isinstance(contract_info, Mapping):
            raise JunoCodeIdMismatchError(
                f"Contrato {contract_address} sem objeto 'contract_info' na resposta."
            )

        raw_code_id = contract_info.get("code_id")
        try:
            actual_code_id = _parse_non_negative_int(raw_code_id, "code_id")
        except JunoQueryError as exc:
            raise JunoCodeIdMismatchError(str(exc)) from exc

        if actual_code_id != expected_code_id:
            raise JunoCodeIdMismatchError(
                f"Contrato {contract_address} possui code_id={actual_code_id}, "
                f"esperado code_id={expected_code_id}."
            )
        return actual_code_id

    def verify_agent_registry_code_id(self) -> int:
        """Verifica que `agent-registry` está em `uni-7` e possui `code_id == 69`."""
        return self.verify_contract_code_id(
            self.config.agent_registry_address,
            EXPECTED_AGENT_REGISTRY_CODE_ID,
        )

    def query_contract_smart(
        self,
        contract_address: str,
        query_msg: Mapping[str, Any],
        *,
        expected_code_id: int | None = None,
    ) -> Mapping[str, Any]:
        """Executa consulta CosmWasm smart read-only após validar `uni-7` (e `code_id` opcional)."""
        if expected_code_id is not None:
            self.verify_contract_code_id(contract_address, expected_code_id)
        else:
            self.verify_chain_id()

        encoded_addr = quote(contract_address, safe="")
        encoded_query = quote(_encode_smart_query(query_msg), safe="")
        url = f"{self._base_url}/cosmwasm/wasm/v1/contract/{encoded_addr}/smart/{encoded_query}"
        payload = self._transport.get_json(url, self.config.timeout_secs)

        data = payload.get("data")
        if not isinstance(data, Mapping):
            raise JunoQueryError(
                f"Consulta smart ao contrato {contract_address} retornou 'data' inválido."
            )
        return data

    def query_agent_record(self, agent_id: str) -> AgentTrustRecord:
        """Consulta registro de confiança no `agent-registry` após verificar `uni-7` e `codeId 69`."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise JunoQueryError("agent_id deve ser uma string não vazia.")

        data = self.query_contract_smart(
            self.config.agent_registry_address,
            {"get_agent": {"agent_id": agent_id}},
            expected_code_id=EXPECTED_AGENT_REGISTRY_CODE_ID,
        )
        agent_payload = data.get("agent")
        record: Mapping[str, Any] = agent_payload if isinstance(agent_payload, Mapping) else data

        trust_score = _parse_non_negative_int(record.get("trust_score"), "trust_score")
        last_verified_at = _parse_non_negative_int(
            record.get("last_verified_at"), "last_verified_at"
        )
        active = record.get("active")
        if not isinstance(active, bool):
            raise JunoQueryError(
                f"Campo 'active' ausente ou não booleano para agent_id={agent_id!r}: {active!r}."
            )

        return AgentTrustRecord(
            agent_id=str(record.get("agent_id", agent_id)),
            trust_score=trust_score,
            last_verified_at=last_verified_at,
            active=active,
            code_id=EXPECTED_AGENT_REGISTRY_CODE_ID,
            chain_id=EXPECTED_CHAIN_ID,
            raw=dict(record),
        )

    def query_task_ledger(self, task_id: str) -> TaskLedgerRecord:
        """Consulta estado de tarefa no contrato `task-ledger` em `uni-7` após verificar `code_id`."""
        if not self.config.task_ledger_address:
            raise JunoQueryError("task_ledger_address não configurado no JunoUni7Config.")
        if self.config.task_ledger_code_id is None:
            raise JunoCodeIdMismatchError("task_ledger_code_id não configurado no JunoUni7Config.")
        if not isinstance(task_id, str) or not task_id.strip():
            raise JunoQueryError("task_id deve ser uma string não vazia.")

        data = self.query_contract_smart(
            self.config.task_ledger_address,
            {"get_task": {"task_id": task_id}},
            expected_code_id=self.config.task_ledger_code_id,
        )
        task_payload = data.get("task")
        record: Mapping[str, Any] = task_payload if isinstance(task_payload, Mapping) else data

        status = record.get("status")
        if not isinstance(status, str) or not status.strip():
            raise JunoQueryError(
                f"Registro task-ledger sem status válido para task_id={task_id!r}."
            )

        assignee = record.get("assignee")
        escrow_id = record.get("escrow_id")
        return TaskLedgerRecord(
            task_id=str(record.get("task_id", task_id)),
            status=status,
            assignee=str(assignee) if assignee is not None else None,
            escrow_id=str(escrow_id) if escrow_id is not None else None,
            chain_id=EXPECTED_CHAIN_ID,
            raw=dict(record),
        )

    def query_escrow(self, escrow_id: str) -> EscrowRecord:
        """Consulta estado de custódia no contrato `escrow` em `uni-7` após verificar `code_id`."""
        if not self.config.escrow_address:
            raise JunoQueryError("escrow_address não configurado no JunoUni7Config.")
        if self.config.escrow_code_id is None:
            raise JunoCodeIdMismatchError("escrow_code_id não configurado no JunoUni7Config.")
        if not isinstance(escrow_id, str) or not escrow_id.strip():
            raise JunoQueryError("escrow_id deve ser uma string não vazia.")

        data = self.query_contract_smart(
            self.config.escrow_address,
            {"get_escrow": {"escrow_id": escrow_id}},
            expected_code_id=self.config.escrow_code_id,
        )
        escrow_payload = data.get("escrow")
        record: Mapping[str, Any] = escrow_payload if isinstance(escrow_payload, Mapping) else data

        status = record.get("status")
        if not isinstance(status, str) or not status.strip():
            raise JunoQueryError(f"Registro escrow sem status válido para escrow_id={escrow_id!r}.")

        amount = _parse_non_negative_int(record.get("amount"), "amount")
        denom = record.get("denom")
        if not isinstance(denom, str) or not denom.strip():
            raise JunoQueryError(f"Registro escrow sem denom válido para escrow_id={escrow_id!r}.")

        payer = record.get("payer")
        payee = record.get("payee")
        return EscrowRecord(
            escrow_id=str(record.get("escrow_id", escrow_id)),
            status=status,
            amount=amount,
            denom=denom,
            payer=str(payer) if payer is not None else None,
            payee=str(payee) if payee is not None else None,
            chain_id=EXPECTED_CHAIN_ID,
            raw=dict(record),
        )
