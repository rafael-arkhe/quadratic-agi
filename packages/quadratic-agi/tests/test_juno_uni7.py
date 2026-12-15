"""Testes unitários do leitor Juno `uni-7` e da preservação de isolamento IPC em `governance.py`."""

from __future__ import annotations

import base64
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from quadratic_agi.governance import CognitionBridgeClient, CognitionBridgeConfig
from quadratic_agi.juno_uni7 import (
    EXPECTED_AGENT_REGISTRY_CODE_ID,
    EXPECTED_CHAIN_ID,
    JunoChainScopeError,
    JunoCodeIdMismatchError,
    JunoQueryError,
    JunoUni7Config,
    JunoUni7Reader,
)

AGENT_REGISTRY_ADDR = "juno1agentregistryuni7pilot000000000000000000000000"
TASK_LEDGER_ADDR = "juno1taskledgeruni7pilot00000000000000000000000000"
ESCROW_ADDR = "juno1escrowuni7pilot000000000000000000000000000000"
TASK_LEDGER_CODE_ID = 71
ESCROW_CODE_ID = 72
UNI7_REST_URL = "https://api.uni.junonetwork.io"


class MockJunoTransport:
    """Transporte HTTP determinístico para simular endpoints LCD CosmWasm em `uni-7`."""

    def __init__(
        self,
        *,
        network: str = EXPECTED_CHAIN_ID,
        contract_code_ids: Mapping[str, int | str] | None = None,
        smart_responses: Mapping[tuple[str, str], Mapping[str, Any]] | None = None,
    ) -> None:
        self.network = network
        self.contract_code_ids = dict(
            contract_code_ids
            if contract_code_ids is not None
            else {AGENT_REGISTRY_ADDR: EXPECTED_AGENT_REGISTRY_CODE_ID}
        )
        self.smart_responses = dict(smart_responses or {})
        self.calls: list[str] = []

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        assert timeout_secs > 0
        self.calls.append(url)

        if url.endswith("/cosmos/base/tendermint/v1beta1/node_info"):
            return {"default_node_info": {"network": self.network}}

        if "/cosmwasm/wasm/v1/contract/" in url and "/smart/" not in url:
            contract = unquote(url.rsplit("/cosmwasm/wasm/v1/contract/", 1)[1])
            if contract not in self.contract_code_ids:
                raise JunoQueryError(f"Contrato não encontrado: {contract}")
            return {"contract_info": {"code_id": str(self.contract_code_ids[contract])}}

        if "/cosmwasm/wasm/v1/contract/" in url and "/smart/" in url:
            tail = url.split("/cosmwasm/wasm/v1/contract/", 1)[1]
            contract_enc, query_enc = tail.split("/smart/", 1)
            contract = unquote(contract_enc)
            query_raw = base64.b64decode(unquote(query_enc)).decode("utf-8")
            query_obj = json.loads(query_raw)
            query_key = json.dumps(query_obj, sort_keys=True, separators=(",", ":"))
            if (contract, query_key) not in self.smart_responses:
                raise JunoQueryError(f"Sem resposta mock para {(contract, query_key)}")
            return {"data": self.smart_responses[(contract, query_key)]}

        raise JunoQueryError(f"URL inesperada: {url}")


def _make_config(**overrides: Any) -> JunoUni7Config:
    params: dict[str, Any] = {
        "rest_url": UNI7_REST_URL,
        "agent_registry_address": AGENT_REGISTRY_ADDR,
        "task_ledger_address": TASK_LEDGER_ADDR,
        "escrow_address": ESCROW_ADDR,
        "task_ledger_code_id": TASK_LEDGER_CODE_ID,
        "escrow_code_id": ESCROW_CODE_ID,
    }
    params.update(overrides)
    return JunoUni7Config(**params)


def test_config_rejects_juno1_mainnet_and_non_69_code_id() -> None:
    """Falsificador de escopo do piloto: rejeita `juno-1` e qualquer `code_id != 69` na configuração."""
    with pytest.raises(JunoChainScopeError):
        _make_config(chain_id="juno-1")

    with pytest.raises(JunoChainScopeError):
        _make_config(chain_id="uni-6")

    with pytest.raises(JunoChainScopeError):
        _make_config(rest_url="https://api.juno-1.junonetwork.io")

    with pytest.raises(JunoCodeIdMismatchError):
        _make_config(agent_registry_code_id=68)

    with pytest.raises(JunoCodeIdMismatchError):
        _make_config(agent_registry_code_id=70)

    with pytest.raises(JunoCodeIdMismatchError):
        _make_config(agent_registry_code_id=True)  # type: ignore[arg-type]


def test_queries_agent_registry_task_ledger_and_escrow_on_uni7() -> None:
    """Consulta bem-sucedida em `uni-7` valida `codeId 69` antes de confiar em registros."""
    agent_query = json.dumps(
        {"get_agent": {"agent_id": "agent-107"}}, sort_keys=True, separators=(",", ":")
    )
    task_query = json.dumps(
        {"get_task": {"task_id": "task-42"}}, sort_keys=True, separators=(",", ":")
    )
    escrow_query = json.dumps(
        {"get_escrow": {"escrow_id": "escrow-99"}}, sort_keys=True, separators=(",", ":")
    )

    transport = MockJunoTransport(
        network="uni-7",
        contract_code_ids={
            AGENT_REGISTRY_ADDR: 69,
            TASK_LEDGER_ADDR: TASK_LEDGER_CODE_ID,
            ESCROW_ADDR: ESCROW_CODE_ID,
        },
        smart_responses={
            (AGENT_REGISTRY_ADDR, agent_query): {
                "agent": {
                    "agent_id": "agent-107",
                    "trust_score": "950000",
                    "last_verified_at": 1765600000,
                    "active": True,
                }
            },
            (TASK_LEDGER_ADDR, task_query): {
                "task": {
                    "task_id": "task-42",
                    "status": "OPEN",
                    "assignee": "agent-107",
                    "escrow_id": "escrow-99",
                }
            },
            (ESCROW_ADDR, escrow_query): {
                "escrow": {
                    "escrow_id": "escrow-99",
                    "status": "LOCKED",
                    "amount": "5000000",
                    "denom": "ujunox",
                    "payer": "juno1payer",
                    "payee": "juno1payee",
                }
            },
        },
    )

    reader = JunoUni7Reader(_make_config(), transport=transport)

    agent = reader.query_agent_record("agent-107")
    assert agent.agent_id == "agent-107"
    assert agent.trust_score == 950_000
    assert agent.last_verified_at == 1765600000
    assert agent.active is True
    assert agent.code_id == 69
    assert agent.chain_id == "uni-7"

    # Garante que node_info e contract_info foram verificados antes da consulta smart.
    assert transport.calls[0].endswith("/cosmos/base/tendermint/v1beta1/node_info")
    assert transport.calls[1].endswith(f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}")
    assert "/smart/" in transport.calls[2]

    task = reader.query_task_ledger("task-42")
    assert task.task_id == "task-42"
    assert task.status == "OPEN"
    assert task.assignee == "agent-107"
    assert task.escrow_id == "escrow-99"
    assert task.chain_id == "uni-7"

    escrow = reader.query_escrow("escrow-99")
    assert escrow.escrow_id == "escrow-99"
    assert escrow.status == "LOCKED"
    assert escrow.amount == 5_000_000
    assert escrow.denom == "ujunox"
    assert escrow.payer == "juno1payer"
    assert escrow.payee == "juno1payee"
    assert escrow.chain_id == "uni-7"


def test_fails_closed_when_live_node_reports_juno1_or_wrong_code_id() -> None:
    """Falha fechada se o nó remoto reportar `juno-1` ou se o contrato tiver `code_id != 69`."""
    agent_query = json.dumps(
        {"get_agent": {"agent_id": "agent-1"}}, sort_keys=True, separators=(",", ":")
    )
    smart_payload = {
        (AGENT_REGISTRY_ADDR, agent_query): {
            "agent_id": "agent-1",
            "trust_score": 900_000,
            "last_verified_at": 1765600000,
            "active": True,
        }
    }

    # Nó reportando juno-1 (mainnet) deve ser rejeitado antes de qualquer consulta smart.
    mainnet_transport = MockJunoTransport(
        network="juno-1",
        contract_code_ids={AGENT_REGISTRY_ADDR: 69},
        smart_responses=smart_payload,
    )
    mainnet_reader = JunoUni7Reader(_make_config(), transport=mainnet_transport)
    with pytest.raises(JunoChainScopeError):
        mainnet_reader.query_agent_record("agent-1")
    assert all("/smart/" not in call for call in mainnet_transport.calls)

    # Contrato com code_id != 69 deve ser rejeitado antes de confiar no registro.
    wrong_code_transport = MockJunoTransport(
        network="uni-7",
        contract_code_ids={AGENT_REGISTRY_ADDR: 70},
        smart_responses=smart_payload,
    )
    wrong_code_reader = JunoUni7Reader(_make_config(), transport=wrong_code_transport)
    with pytest.raises(JunoCodeIdMismatchError):
        wrong_code_reader.query_agent_record("agent-1")
    assert all("/smart/" not in call for call in wrong_code_transport.calls)


def test_fails_closed_on_malformed_or_missing_contract_config() -> None:
    """Falha fechada em campos negativos/ausentes ou endereços não configurados."""
    agent_query = json.dumps(
        {"get_agent": {"agent_id": "agent-bad"}}, sort_keys=True, separators=(",", ":")
    )
    transport = MockJunoTransport(
        network="uni-7",
        contract_code_ids={AGENT_REGISTRY_ADDR: 69},
        smart_responses={
            (AGENT_REGISTRY_ADDR, agent_query): {
                "agent_id": "agent-bad",
                "trust_score": -10,
                "last_verified_at": 1765600000,
            }
        },
    )
    reader = JunoUni7Reader(
        _make_config(task_ledger_address=None, escrow_address=None),
        transport=transport,
    )

    with pytest.raises(JunoQueryError):
        reader.query_agent_record("agent-bad")

    with pytest.raises(JunoQueryError):
        reader.query_task_ledger("task-1")

    with pytest.raises(JunoQueryError):
        reader.query_escrow("escrow-1")


def test_fails_closed_on_missing_or_non_boolean_active_field() -> None:
    """Falha fechada quando `active` está ausente ou não é booleano em `agent-registry`."""
    agent_missing_query = json.dumps(
        {"get_agent": {"agent_id": "agent-no-active"}}, sort_keys=True, separators=(",", ":")
    )
    agent_str_query = json.dumps(
        {"get_agent": {"agent_id": "agent-str-active"}}, sort_keys=True, separators=(",", ":")
    )
    agent_int_query = json.dumps(
        {"get_agent": {"agent_id": "agent-int-active"}}, sort_keys=True, separators=(",", ":")
    )
    transport = MockJunoTransport(
        network="uni-7",
        contract_code_ids={AGENT_REGISTRY_ADDR: 69},
        smart_responses={
            (AGENT_REGISTRY_ADDR, agent_missing_query): {
                "agent_id": "agent-no-active",
                "trust_score": 800_000,
                "last_verified_at": 1765600000,
            },
            (AGENT_REGISTRY_ADDR, agent_str_query): {
                "agent_id": "agent-str-active",
                "trust_score": 800_000,
                "last_verified_at": 1765600000,
                "active": "true",
            },
            (AGENT_REGISTRY_ADDR, agent_int_query): {
                "agent_id": "agent-int-active",
                "trust_score": 800_000,
                "last_verified_at": 1765600000,
                "active": 1,
            },
        },
    )
    reader = JunoUni7Reader(_make_config(), transport=transport)

    for bad_id in ("agent-no-active", "agent-str-active", "agent-int-active"):
        with pytest.raises(JunoQueryError, match="active"):
            reader.query_agent_record(bad_id)


def test_fails_closed_on_missing_or_mismatched_task_ledger_and_escrow_code_id() -> None:
    """Verifica `code_id` em `task-ledger` e `escrow` antes de executar consultas smart."""
    task_query = json.dumps(
        {"get_task": {"task_id": "task-42"}}, sort_keys=True, separators=(",", ":")
    )
    escrow_query = json.dumps(
        {"get_escrow": {"escrow_id": "escrow-99"}}, sort_keys=True, separators=(",", ":")
    )

    # Configuração sem code_id falha fechada antes de qualquer chamada de rede.
    no_code_id_transport = MockJunoTransport(network="uni-7")
    no_code_id_reader = JunoUni7Reader(
        _make_config(task_ledger_code_id=None, escrow_code_id=None),
        transport=no_code_id_transport,
    )
    with pytest.raises(JunoCodeIdMismatchError, match="task_ledger_code_id"):
        no_code_id_reader.query_task_ledger("task-42")
    with pytest.raises(JunoCodeIdMismatchError, match="escrow_code_id"):
        no_code_id_reader.query_escrow("escrow-99")
    assert no_code_id_transport.calls == []

    # code_id inválido na configuração é rejeitado em __post_init__.
    with pytest.raises(JunoCodeIdMismatchError):
        _make_config(task_ledger_code_id=0)
    with pytest.raises(JunoCodeIdMismatchError):
        _make_config(escrow_code_id=True)  # type: ignore[arg-type]

    # Divergência de code_id remoto em task-ledger e escrow bloqueia antes de /smart/.
    mismatch_transport = MockJunoTransport(
        network="uni-7",
        contract_code_ids={
            AGENT_REGISTRY_ADDR: 69,
            TASK_LEDGER_ADDR: 999,
            ESCROW_ADDR: 888,
        },
        smart_responses={
            (TASK_LEDGER_ADDR, task_query): {"task_id": "task-42", "status": "OPEN"},
            (ESCROW_ADDR, escrow_query): {
                "escrow_id": "escrow-99",
                "status": "LOCKED",
                "amount": 100,
                "denom": "ujunox",
            },
        },
    )
    mismatch_reader = JunoUni7Reader(_make_config(), transport=mismatch_transport)

    with pytest.raises(JunoCodeIdMismatchError):
        mismatch_reader.query_task_ledger("task-42")
    with pytest.raises(JunoCodeIdMismatchError):
        mismatch_reader.query_escrow("escrow-99")
    assert all("/smart/" not in call for call in mismatch_transport.calls)


def test_governance_ipc_isolation_strips_juno_urls_and_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Falsificador de isolamento IPC: `bridge_worker` nunca recebe URLs Juno nem credenciais de rede."""
    monkeypatch.setenv("JUNO_RPC_URL", "https://rpc.uni.junonetwork.io")
    monkeypatch.setenv("JUNO_REST_URL", UNI7_REST_URL)
    monkeypatch.setenv("JUNO_CHAIN_ID", "uni-7")
    monkeypatch.setenv("ARKHE_API_KEY", "secret-token-must-not-leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:8888")

    pkg_dir = tmp_path / "arkhe_runtime"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "bridge_worker.py").write_text(
        "\n".join(
            [
                "import json, os, sys",
                "sys.stdin.read()",
                "payload = {",
                "    'anchor': 'NOMINAL_ACTIVE',",
                "    'action': 'MAINTAIN_STEADY_STATE',",
                "    'saturation': 0.1,",
                "    'goal': 'MAINTAIN_STABILITY',",
                "    'prediction_error': 0.01,",
                "    'horizon': 1,",
                "    'env_keys_seen': sorted(os.environ.keys()),",
                "}",
                "sys.stdout.write(json.dumps(payload))",
            ]
        ),
        encoding="utf-8",
    )

    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="ipc-isolation-uni7",
            python_bin=sys.executable,
            runtime_dir=str(pkg_dir.parent),
        )
    )
    decision = client.query_cognition({"cpu_usage": 15.0})

    seen = set(decision.env_keys_seen)
    assert "JUNO_RPC_URL" not in seen
    assert "JUNO_REST_URL" not in seen
    assert "JUNO_CHAIN_ID" not in seen
    assert "ARKHE_API_KEY" not in seen
    assert "HTTPS_PROXY" not in seen
    assert {"PYTHONPATH", "ARKHE_BRIDGE_CPU_LIMIT_SECS", "PYTHONNOUSERSITE"}.issubset(seen)
