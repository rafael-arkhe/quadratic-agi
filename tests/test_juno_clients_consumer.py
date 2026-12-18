"""Testes de consumidor/integração para os clientes Juno MCP (`juno-1`) e piloto `uni-7`.

Valida o consumo ponta a ponta dos clientes restaurados em `arkhe_juno_relayer`:
- `JunoSkillMcpClient` (`juno-1`, `codeId 5145`, ABI `AegisPolicyRegistry.json`)
- `Uni7ReadOnlyClient` (`uni-7`, `agent-registry` `codeId 69`, `task-ledger`, `escrow`)
- `Uni7EvmAdapter` (ABIs `ActionGate.json` e `Uni7BridgeReceiver.json`)
"""

from __future__ import annotations

import hashlib
import inspect
import json
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import arkhe_juno_relayer as pkg
import httpx
import pytest
from arkhe_juno_relayer import (
    EXPECTED_ABI_SCHEMA_VERSION,
    JUNO_MAINNET_CHAIN_ID,
    JUNO_SKILL_REGISTRY_CODE_ID,
    PINNED_AGENT_REGISTRY_CODE_ID,
    PINNED_JUNO_CHAIN_ID,
    REASON_CODE_NAME_TO_HASH,
    UNI7_SOURCE_CHAIN_ID,
    AbiLoadError,
    ActionGateAbi,
    EvmRpcTransport,
    HttpEvmRpcTransport,
    JunoSkillMcpClient,
    JunoSkillMcpError,
    McpTransport,
    Uni7BridgeReceiverAbi,
    Uni7ClientConfig,
    Uni7EvmAdapter,
    Uni7HttpTransport,
    Uni7PromotionPayload,
    Uni7QueryError,
    Uni7ReadOnlyClient,
    Uni7ScopeError,
    UrllibUni7HttpTransport,
    compute_effective_trust_fp,
    compute_skill_hash,
    compute_skill_id,
    load_pinned_skill_registry_abi,
)
from arkhe_juno_relayer import juno_skill_mcp as juno_skill_mcp_mod
from arkhe_juno_relayer import uni7_client as uni7_client_mod

REPO_ROOT = Path(__file__).resolve().parents[1]
AGIEVM_ABI_DIR = REPO_ROOT / "packages" / "agievm-client" / "src" / "agievm_client" / "abi"
AEGIS_ABI_PATH = AGIEVM_ABI_DIR / "AegisPolicyRegistry.json"
ACTION_GATE_ABI_PATH = AGIEVM_ABI_DIR / "ActionGate.json"
ARKHE_CHAIN_UNI7_BRIDGE_ABI_PATH = (
    REPO_ROOT.parent / "arkhe-chain" / "contracts" / "agievm" / "abi" / "Uni7BridgeReceiver.json"
)

REGISTRY_ADDR = "0x1111111111111111111111111111111111111111"
ACTION_GATE_ADDR = "0x2222222222222222222222222222222222222222"
BRIDGE_RECEIVER_ADDR = "0x3333333333333333333333333333333333333333"
MODEL_ADDR = "0x4444444444444444444444444444444444444444"
AGENT_REGISTRY_ADDR = "juno1agentregistry6900000000000000000000000"
TASK_ESCROW_ADDR = "juno1taskescrow7000000000000000000000000000"
TASK_LEDGER_ADDR = "juno1taskledger7100000000000000000000000000"
ESCROW_ADDR = "juno1escrow72000000000000000000000000000000"


def _resolve_uni7_bridge_abi_path(tmp_path: Path) -> Path:
    """Usa `Uni7BridgeReceiver.json` canônico de `arkhe-chain` quando presente; caso contrário gera o envelope `agievm-abi-v1` equivalente."""
    if ARKHE_CHAIN_UNI7_BRIDGE_ABI_PATH.is_file():
        return ARKHE_CHAIN_UNI7_BRIDGE_ABI_PATH

    payload_components = [
        {"name": "sourceChainId", "type": "bytes32"},
        {"name": "sourceContractHash", "type": "bytes32"},
        {"name": "targetChainId", "type": "uint256"},
        {"name": "targetBridgeReceiver", "type": "address"},
        {"name": "bridgeNonce", "type": "uint64"},
        {"name": "proposalId", "type": "bytes32"},
        {"name": "modelName", "type": "string"},
        {"name": "modelVersion", "type": "string"},
        {"name": "newModelAddress", "type": "address"},
        {"name": "modelHashBefore", "type": "bytes32"},
        {"name": "modelHashAfter", "type": "bytes32"},
        {"name": "proofHash", "type": "bytes32"},
        {"name": "mandateExpiresAt", "type": "uint64"},
        {"name": "daodaoMandateActive", "type": "bool"},
        {"name": "agentsDaoMandateActive", "type": "bool"},
        {"name": "pinVersion", "type": "bool"},
    ]
    abi = [
        {
            "type": "function",
            "name": "computeMessageHash",
            "inputs": [{"name": "payload", "type": "tuple", "components": payload_components}],
            "outputs": [{"name": "", "type": "bytes32"}],
            "stateMutability": "pure",
        },
        {
            "type": "function",
            "name": "relayPromotion",
            "inputs": [
                {"name": "payload", "type": "tuple", "components": payload_components},
                {"name": "signature", "type": "bytes"},
                {"name": "pubkey", "type": "bytes"},
                {"name": "signatureScheme", "type": "bytes32"},
            ],
            "outputs": [
                {
                    "name": "result",
                    "type": "tuple",
                    "components": [
                        {"name": "promoted", "type": "bool"},
                        {"name": "reasonCode", "type": "bytes32"},
                        {"name": "modelId", "type": "bytes32"},
                        {"name": "messageHash", "type": "bytes32"},
                    ],
                }
            ],
            "stateMutability": "nonpayable",
        },
    ]
    abi_sha256 = hashlib.sha256(
        json.dumps(abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    envelope = {
        "schema_version": EXPECTED_ABI_SCHEMA_VERSION,
        "contract": "Uni7BridgeReceiver",
        "abi_sha256": abi_sha256,
        "abi": abi,
    }
    target = tmp_path / "Uni7BridgeReceiver.json"
    target.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return target


def _encode_verify_skill_return(allowed: bool, reason_name: str) -> str:
    bool_word = (1 if allowed else 0).to_bytes(32, "big").hex()
    reason_word = REASON_CODE_NAME_TO_HASH[reason_name][2:]
    return "0x" + bool_word + reason_word


class _StubMcpTransport:
    def __init__(self, response: Mapping[str, Any]) -> None:
        self.response = response
        self.calls: list[tuple[str, Mapping[str, Any]]] = []

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        self.calls.append((tool_name, dict(arguments)))
        return self.response


class _StubEvmTransport:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str]] = []

    def eth_call(self, to: str, data: str) -> str:
        self.calls.append((to, data))
        return self._handler(to, data)


class _StubUni7Transport:
    def __init__(self, routes: Mapping[str, Mapping[str, Any]]) -> None:
        self.routes = dict(routes)
        self.urls: list[str] = []

    def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
        self.urls.append(url)
        for suffix, payload in self.routes.items():
            if url.endswith(suffix) or suffix in url:
                return payload
        raise Uni7QueryError(f"Rota não configurada no stub uni-7: {url}")


def test_mcp_skill_discovery_and_uni7_pilot_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor obrigatório (Guardrail 1): falha se `juno_skill_mcp.py` ou `uni7_client.py` for removido."""
    # --- 1) Fase 1: Descoberta MCP na Juno mainnet (`juno-1`, `codeId 5145`) + AegisPolicyRegistry ---
    approved_payload = {"name": "arkhe.verify", "version": "1.2.0", "entrypoint": "verify.wasm"}
    approved_id = compute_skill_id("arkhe.verify")
    approved_hash = compute_skill_hash(approved_payload)

    revoked_payload = {"name": "arkhe.legacy", "version": "0.1.0"}
    revoked_id = compute_skill_id("arkhe.legacy")
    revoked_hash = compute_skill_hash(revoked_payload)

    tampered_payload = {"name": "arkhe.tampered", "version": "2.0.0"}

    mcp_transport = _StubMcpTransport(
        {
            "chain_id": JUNO_MAINNET_CHAIN_ID,
            "code_id": JUNO_SKILL_REGISTRY_CODE_ID,
            "skills": [
                {
                    "name": "arkhe.verify",
                    "version": "1.2.0",
                    "payload": approved_payload,
                    "skill_hash": approved_hash,
                    "publisher": "juno1publisher",
                },
                {
                    "name": "arkhe.legacy",
                    "version": "0.1.0",
                    "payload": revoked_payload,
                    "skill_hash": revoked_hash,
                },
                {
                    "name": "arkhe.tampered",
                    "version": "2.0.0",
                    "payload": tampered_payload,
                    "skill_hash": "0x" + ("ff" * 32),
                },
            ],
        }
    )
    assert isinstance(mcp_transport, McpTransport)

    aegis_abi = load_pinned_skill_registry_abi(AEGIS_ABI_PATH)
    expected_approved_calldata = aegis_abi.encode_verify_skill(approved_id, approved_hash)
    expected_revoked_calldata = aegis_abi.encode_verify_skill(revoked_id, revoked_hash)

    def _aegis_eth_call(to: str, data: str) -> str:
        assert to == REGISTRY_ADDR
        if data == expected_approved_calldata:
            return _encode_verify_skill_return(True, "APPROVED")
        if data == expected_revoked_calldata:
            return _encode_verify_skill_return(False, "REJECTED_REVOKED_SKILL")
        raise RuntimeError("rpc timeout")

    evm_transport = _StubEvmTransport(_aegis_eth_call)
    assert isinstance(evm_transport, EvmRpcTransport)

    mcp_client = JunoSkillMcpClient(
        mcp_transport=mcp_transport,
        evm_transport=evm_transport,
        registry_address=REGISTRY_ADDR,
        abi=AEGIS_ABI_PATH,
    )
    results = mcp_client.discover_and_verify_skills(contract_address="juno1skillregistry5145")
    assert len(results) == 3

    rec_ok, ver_ok = results[0]
    assert rec_ok.chain_id == JUNO_MAINNET_CHAIN_ID
    assert rec_ok.code_id == JUNO_SKILL_REGISTRY_CODE_ID
    assert ver_ok.allowed is True
    assert ver_ok.reason_code == "APPROVED"
    assert ver_ok.abi_sha256 == aegis_abi.abi_sha256

    _, ver_revoked = results[1]
    assert ver_revoked.allowed is False
    assert ver_revoked.reason_code == "REJECTED_REVOKED_SKILL"

    _, ver_tampered = results[2]
    assert ver_tampered.allowed is False
    assert ver_tampered.reason_code == "REJECTED_SKILL_HASH_MISMATCH"

    # Falha de transporte RPC deve fechar com REJECTED_UNPINNED_SKILL.
    ver_rpc_err = mcp_client.verify_skill_pin(compute_skill_id("arkhe.missing"), "0x" + ("aa" * 32))
    assert ver_rpc_err.allowed is False
    assert ver_rpc_err.reason_code == "REJECTED_UNPINNED_SKILL"

    # --- 2) Fase 4: Leitura piloto `uni-7` (`agent-registry` `codeId 69`, `task-ledger`, `escrow`) ---
    uni7_transport = _StubUni7Transport(
        {
            "/cosmos/base/tendermint/v1beta1/node_info": {
                "default_node_info": {"network": PINNED_JUNO_CHAIN_ID}
            },
            f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}/smart/": {
                "data": {
                    "agent": {
                        "agent_id": "agent-alpha",
                        "trust_score": 900_000,
                        "last_updated_at": 1_700_000_000,
                        "active": True,
                        "revoked": False,
                    }
                }
            },
            f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}": {
                "contract_info": {"code_id": str(PINNED_AGENT_REGISTRY_CODE_ID)}
            },
            f"/cosmwasm/wasm/v1/contract/{TASK_ESCROW_ADDR}/smart/": {
                "data": {
                    "agent_id": "agent-alpha",
                    "proposal_id": "prop-42",
                    "escrow_amount": 500_000,
                    "disputed": False,
                    "slashed": False,
                    "active": True,
                }
            },
            f"/cosmwasm/wasm/v1/contract/{TASK_ESCROW_ADDR}": {"contract_info": {"code_id": "70"}},
            f"/cosmwasm/wasm/v1/contract/{TASK_LEDGER_ADDR}/smart/": {
                "data": {
                    "task": {
                        "task_id": "task-1",
                        "status": "completed",
                        "assignee": "agent-alpha",
                        "escrow_id": "escrow-1",
                        "active": True,
                    }
                }
            },
            f"/cosmwasm/wasm/v1/contract/{TASK_LEDGER_ADDR}": {"contract_info": {"code_id": "71"}},
            f"/cosmwasm/wasm/v1/contract/{ESCROW_ADDR}/smart/": {
                "data": {
                    "escrow": {
                        "escrow_id": "escrow-1",
                        "status": "locked",
                        "amount": 500_000,
                        "denom": "ujunox",
                        "payer": "juno1payer",
                        "payee": "juno1payee",
                        "active": True,
                    }
                }
            },
            f"/cosmwasm/wasm/v1/contract/{ESCROW_ADDR}": {"contract_info": {"code_id": "72"}},
        }
    )
    assert isinstance(uni7_transport, Uni7HttpTransport)

    cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=TASK_ESCROW_ADDR,
        task_ledger_escrow_code_id=70,
        task_ledger_address=TASK_LEDGER_ADDR,
        task_ledger_code_id=71,
        escrow_address=ESCROW_ADDR,
        escrow_code_id=72,
    )
    uni7_client = Uni7ReadOnlyClient(cfg, transport=uni7_transport)
    telemetry = uni7_client.read_agent_telemetry(
        "agent-alpha",
        "prop-42",
        lambda_per_day=50_000,
        now_secs=1_700_000_000 + (2 * 86_400),
    )
    assert telemetry.agent.chain_id == PINNED_JUNO_CHAIN_ID
    assert telemetry.agent.code_id == PINNED_AGENT_REGISTRY_CODE_ID
    assert telemetry.agent.active is True
    assert telemetry.effective_trust_score == compute_effective_trust_fp(900_000, 50_000, 2)
    assert telemetry.escrow.escrow_amount == 500_000

    task_rec = uni7_client.query_task_ledger("task-1")
    escrow_rec = uni7_client.query_escrow("escrow-1")
    assert task_rec.status == "completed" and task_rec.active is True
    assert escrow_rec.denom == "ujunox" and escrow_rec.active is True

    # --- 3) Adaptador EVM: ActionGate.json + Uni7BridgeReceiver.json ---
    bridge_abi_path = _resolve_uni7_bridge_abi_path(tmp_path)
    expected_decayed = compute_effective_trust_fp(900_000, 50_000, 2)
    ag_evm_transport = _StubEvmTransport(
        lambda _to, _data: "0x" + expected_decayed.to_bytes(32, "big").hex()
    )

    adapter = Uni7EvmAdapter.from_abi_paths(
        action_gate_abi_path=ACTION_GATE_ABI_PATH,
        bridge_receiver_abi_path=bridge_abi_path,
        evm_transport=ag_evm_transport,
    )
    assert adapter.action_gate_abi is not None
    assert adapter.bridge_receiver_abi is not None

    onchain_trust = adapter.verify_trust_decay_parity(ACTION_GATE_ADDR, 900_000, 50_000, 2)
    assert onchain_trust == expected_decayed

    attest_calldata = adapter.encode_trust_attestation("0x" + ("11" * 32), telemetry.agent)
    assert attest_calldata.startswith(adapter.action_gate_abi.set_agent_trust_attestation_selector)

    promo = Uni7PromotionPayload(
        source_contract_hash="0x" + ("ab" * 32),
        target_chain_id=31337,
        target_bridge_receiver=BRIDGE_RECEIVER_ADDR,
        bridge_nonce=1,
        proposal_id="0x" + ("cd" * 32),
        model_name="arkhe-core",
        model_version="1.0.0",
        new_model_address=MODEL_ADDR,
        model_hash_before="0x" + ("01" * 32),
        model_hash_after="0x" + ("02" * 32),
        proof_hash="0x" + ("03" * 32),
        mandate_expires_at=1_900_000_000,
        daodao_mandate_active=True,
        agents_dao_mandate_active=True,
        pin_version=True,
        source_chain_id=UNI7_SOURCE_CHAIN_ID,
    )
    msg_hash = promo.compute_message_hash()
    assert msg_hash.startswith("0x") and len(msg_hash) == 66

    hash_calldata = adapter.encode_promotion_message_hash(promo)
    assert hash_calldata.startswith(adapter.bridge_receiver_abi.compute_message_hash_selector)

    relay_calldata = adapter.encode_relay_promotion(
        promo,
        signature=b"\x11" * 64,
        pubkey=b"\x02" + (b"\x22" * 32),
        signature_scheme="0x" + ("ee" * 32),
    )
    assert relay_calldata.startswith(adapter.bridge_receiver_abi.relay_promotion_selector)

    encoded_relay_result = (
        "0x" + (1).to_bytes(32, "big").hex() + ("aa" * 32) + ("bb" * 32) + msg_hash[2:]
    )
    promoted, reason_code, model_id, decoded_hash = adapter.bridge_receiver_abi.decode_relay_result(
        encoded_relay_result
    )
    assert promoted is True
    assert reason_code == "0x" + ("aa" * 32)
    assert model_id == "0x" + ("bb" * 32)
    assert decoded_hash == msg_hash


def test_juno_mcp_rejects_wrong_chain_code_id_and_tampered_abi(tmp_path: Path) -> None:
    """Garante falha fechada para `chain_id`, `code_id` e integridade `abi_sha256`."""
    tampered_abi = json.loads(AEGIS_ABI_PATH.read_text(encoding="utf-8"))
    tampered_abi["abi_sha256"] = "0" * 64
    tampered_path = tmp_path / "AegisPolicyRegistry.json"
    tampered_path.write_text(json.dumps(tampered_abi), encoding="utf-8")

    with pytest.raises(AbiLoadError, match="Integridade de ABI violada"):
        load_pinned_skill_registry_abi(tampered_path)

    stub_mcp = _StubMcpTransport({"chain_id": "uni-7", "code_id": 5145, "skills": []})
    stub_evm = _StubEvmTransport(lambda _to, _data: _encode_verify_skill_return(True, "APPROVED"))

    with pytest.raises(JunoSkillMcpError, match="Cadeia Juno não suportada"):
        JunoSkillMcpClient(
            mcp_transport=stub_mcp,
            evm_transport=stub_evm,
            registry_address=REGISTRY_ADDR,
            abi=AEGIS_ABI_PATH,
            chain_id="uni-7",
        )

    client = JunoSkillMcpClient(
        mcp_transport=stub_mcp,
        evm_transport=stub_evm,
        registry_address=REGISTRY_ADDR,
        abi=AEGIS_ABI_PATH,
    )
    with pytest.raises(JunoSkillMcpError, match="chain_id divergente"):
        client.discover_skills()

    wrong_code_client = JunoSkillMcpClient(
        mcp_transport=_StubMcpTransport({"chain_id": "juno-1", "code_id": 9999, "skills": []}),
        evm_transport=stub_evm,
        registry_address=REGISTRY_ADDR,
        abi=AEGIS_ABI_PATH,
    )
    with pytest.raises(JunoSkillMcpError, match="code_id divergente"):
        wrong_code_client.discover_skills()


def test_juno_mcp_jsonrpc_tool_dispatch() -> None:
    """Verifica o despacho JSON-RPC 2.0 consolidado (`tools/list` e `tools/call`)."""
    payload = {"name": "arkhe.audit", "version": "1.0.0"}
    skill_id = compute_skill_id("arkhe.audit")
    skill_hash = compute_skill_hash(payload)
    mcp_transport = _StubMcpTransport(
        {
            "chain_id": JUNO_MAINNET_CHAIN_ID,
            "code_id": JUNO_SKILL_REGISTRY_CODE_ID,
            "skills": [{"name": "arkhe.audit", "payload": payload, "skill_hash": skill_hash}],
        }
    )
    evm_transport = _StubEvmTransport(
        lambda _to, _data: _encode_verify_skill_return(True, "APPROVED")
    )
    client = JunoSkillMcpClient(
        mcp_transport=mcp_transport,
        evm_transport=evm_transport,
        registry_address=REGISTRY_ADDR,
        abi=AEGIS_ABI_PATH,
    )

    tools_resp = client.handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = [tool["name"] for tool in tools_resp["result"]["tools"]]
    assert tool_names == ["discover_juno_skills", "verify_skill_pin"]

    call_resp = client.handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "verify_skill_pin",
                "arguments": {"skill_id": skill_id, "skill_hash": skill_hash},
            },
        }
    )
    assert call_resp["result"]["pin_status"]["allowed"] is True
    assert call_resp["result"]["pin_status"]["reason_code"] == "APPROVED"


def test_uni7_client_rejects_mainnet_code_id_mismatch_and_non_bool_active() -> None:
    """Exige bloqueio de `juno-1`, validação de `node_info`/`code_id 69` e `active` estritamente booleano."""
    with pytest.raises(Uni7ScopeError, match="mainnet 'juno-1' bloqueada"):
        Uni7ClientConfig(
            agent_registry_address=AGENT_REGISTRY_ADDR,
            task_ledger_escrow_address=TASK_ESCROW_ADDR,
            chain_id="juno-1",
        )

    with pytest.raises(Uni7ScopeError, match="Endpoint mainnet 'juno-1' proibido"):
        Uni7ClientConfig(
            agent_registry_address=AGENT_REGISTRY_ADDR,
            task_ledger_escrow_address=TASK_ESCROW_ADDR,
            rest_endpoint="https://lcd.juno-1.example.invalid",
        )

    with pytest.raises(Uni7ScopeError, match="codeId 69"):
        Uni7ClientConfig(
            agent_registry_address=AGENT_REGISTRY_ADDR,
            task_ledger_escrow_address=TASK_ESCROW_ADDR,
            agent_registry_code_id=70,
        )

    cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=TASK_ESCROW_ADDR,
        task_ledger_escrow_code_id=70,
    )

    # Nó remoto reportando juno-1 em node_info deve falhar fechado.
    mainnet_client = Uni7ReadOnlyClient(
        cfg,
        transport=_StubUni7Transport(
            {
                "/cosmos/base/tendermint/v1beta1/node_info": {
                    "default_node_info": {"network": "juno-1"}
                }
            }
        ),
    )
    with pytest.raises(Uni7ScopeError, match="Chain ID divergente"):
        mainnet_client.read_agent_trust("agent-alpha")

    # code_id diferente de 69 em contract_info deve falhar fechado.
    wrong_code_client = Uni7ReadOnlyClient(
        cfg,
        transport=_StubUni7Transport(
            {
                "/cosmos/base/tendermint/v1beta1/node_info": {
                    "default_node_info": {"network": PINNED_JUNO_CHAIN_ID}
                },
                f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}": {
                    "contract_info": {"code_id": "999"}
                },
            }
        ),
    )
    with pytest.raises(Uni7ScopeError, match="divergente do codeId pinado 69"):
        wrong_code_client.read_agent_trust("agent-alpha")

    # Campo `active` não booleano ("true" ou ausente) deve falhar fechado.
    bad_active_client = Uni7ReadOnlyClient(
        cfg,
        transport=_StubUni7Transport(
            {
                "/cosmos/base/tendermint/v1beta1/node_info": {
                    "default_node_info": {"network": PINNED_JUNO_CHAIN_ID}
                },
                f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}/smart/": {
                    "data": {
                        "agent": {
                            "agent_id": "agent-alpha",
                            "trust_score": 800_000,
                            "last_updated_at": 1_700_000_000,
                            "active": "true",
                            "revoked": False,
                        }
                    }
                },
                f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}": {
                    "contract_info": {"code_id": "69"}
                },
            }
        ),
    )
    with pytest.raises(Uni7QueryError, match="deve ser booleano explícito"):
        bad_active_client.read_agent_trust("agent-alpha")


def test_uni7_evm_adapter_rejects_tampered_abi_and_inactive_agent(tmp_path: Path) -> None:
    """Garante falha fechada ao detectar ABI adulterada ou agente inativo no adaptador EVM."""
    tampered = json.loads(ACTION_GATE_ABI_PATH.read_text(encoding="utf-8"))
    tampered["abi_sha256"] = "f" * 64
    tampered_path = tmp_path / "ActionGate.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")

    with pytest.raises(Uni7QueryError, match="Falha de integridade"):
        ActionGateAbi.from_file(tampered_path)

    adapter = Uni7EvmAdapter.from_abi_paths(
        action_gate_abi_path=ACTION_GATE_ABI_PATH,
        bridge_receiver_abi_path=_resolve_uni7_bridge_abi_path(tmp_path),
    )
    inactive_record = pkg.Uni7AgentTrustRecord(
        agent_id="agent-inactive",
        active=False,
        revoked=False,
        trust_score=900_000,
        last_updated_at=1_700_000_000,
    )
    with pytest.raises(Uni7QueryError, match="inativo ou revogado"):
        adapter.encode_trust_attestation("0x" + ("11" * 32), inactive_record)


def test_no_duplicated_keccak256_in_juno_clients(tmp_path: Path) -> None:
    """Garante reutilização canônica de `keccak256`/`keccak256_hex` de `arkhe_juno_relayer.crypto`."""
    mcp_src = inspect.getsource(juno_skill_mcp_mod)
    uni7_src = inspect.getsource(uni7_client_mod)
    assert "def _keccak_f1600" not in mcp_src
    assert "def _keccak_f1600" not in uni7_src
    assert "from .crypto import keccak256, keccak256_hex" in mcp_src
    assert "from .crypto import keccak256, keccak256_hex" in uni7_src
    assert isinstance(ActionGateAbi.from_file(ACTION_GATE_ABI_PATH), ActionGateAbi)
    assert isinstance(
        Uni7BridgeReceiverAbi.from_file(_resolve_uni7_bridge_abi_path(tmp_path)),
        Uni7BridgeReceiverAbi,
    )


def test_uni7_telemetry_uses_code_id_cache_and_runs_concurrently() -> None:
    """Valida cache TTL de `node_info`/`contract_info`, execução concorrente de smart queries e mapeamento `httpx`."""
    routes: dict[str, Mapping[str, Any]] = {
        "/cosmos/base/tendermint/v1beta1/node_info": {
            "default_node_info": {"network": PINNED_JUNO_CHAIN_ID}
        },
        f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}/smart/": {
            "data": {
                "agent": {
                    "agent_id": "agent-alpha",
                    "trust_score": 900_000,
                    "last_updated_at": 1_700_000_000,
                    "active": True,
                    "revoked": False,
                }
            }
        },
        f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}": {
            "contract_info": {"code_id": str(PINNED_AGENT_REGISTRY_CODE_ID)}
        },
        f"/cosmwasm/wasm/v1/contract/{TASK_ESCROW_ADDR}/smart/": {
            "data": {
                "agent_id": "agent-alpha",
                "proposal_id": "prop-42",
                "escrow_amount": 500_000,
                "disputed": False,
                "slashed": False,
                "active": True,
            }
        },
        f"/cosmwasm/wasm/v1/contract/{TASK_ESCROW_ADDR}": {"contract_info": {"code_id": "70"}},
    }

    lock = threading.Lock()
    smart_barrier = threading.Barrier(2, timeout=2.0)
    counts = {"node_info": 0, "agent_contract": 0, "escrow_contract": 0, "smart": 0}

    class _ConcurrentUni7Transport:
        def get_json(self, url: str, timeout_secs: float) -> Mapping[str, Any]:
            _ = timeout_secs
            if "/smart/" in url:
                # Barreira exige execução concorrente das duas smart queries em read_agent_telemetry.
                smart_barrier.wait()
                with lock:
                    counts["smart"] += 1
            elif url.endswith("/cosmos/base/tendermint/v1beta1/node_info"):
                with lock:
                    counts["node_info"] += 1
            elif url.endswith(f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}"):
                with lock:
                    counts["agent_contract"] += 1
            elif url.endswith(f"/cosmwasm/wasm/v1/contract/{TASK_ESCROW_ADDR}"):
                with lock:
                    counts["escrow_contract"] += 1

            for suffix, payload in routes.items():
                if url.endswith(suffix) or suffix in url:
                    return payload
            raise Uni7QueryError(f"Rota não configurada: {url}")

    cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=TASK_ESCROW_ADDR,
        task_ledger_escrow_code_id=70,
        verification_cache_ttl_secs=300.0,
    )
    client = Uni7ReadOnlyClient(cfg, transport=_ConcurrentUni7Transport())

    t1 = client.read_agent_telemetry(
        "agent-alpha",
        "prop-42",
        lambda_per_day=50_000,
        now_secs=1_700_000_000 + (2 * 86_400),
    )
    t2 = client.read_agent_telemetry(
        "agent-alpha",
        "prop-42",
        lambda_per_day=50_000,
        now_secs=1_700_000_000 + (2 * 86_400),
    )

    assert t1.effective_trust_score == t2.effective_trust_score
    assert t1.escrow.escrow_amount == 500_000
    assert counts["node_info"] == 1
    assert counts["agent_contract"] == 1
    assert counts["escrow_contract"] == 1
    assert counts["smart"] == 4

    # TTL zero desabilita cache e força nova verificação em chamadas subsequentes.
    no_cache_cfg = Uni7ClientConfig(
        agent_registry_address=AGENT_REGISTRY_ADDR,
        task_ledger_escrow_address=TASK_ESCROW_ADDR,
        task_ledger_escrow_code_id=70,
        verification_cache_ttl_secs=0.0,
    )
    no_cache_stub = _StubUni7Transport(routes)
    no_cache_client = Uni7ReadOnlyClient(no_cache_cfg, transport=no_cache_stub)
    no_cache_client.verify_agent_registry_code_id()
    no_cache_client.verify_agent_registry_code_id()
    assert sum(1 for u in no_cache_stub.urls if u.endswith("/node_info")) == 2
    assert sum(1 for u in no_cache_stub.urls if u.endswith(f"/{AGENT_REGISTRY_ADDR}")) == 2

    # Valida transporte real baseado em httpx.Client e mapeamento fail-closed de httpx.HTTPError.
    def _mock_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/fail"):
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, json={"default_node_info": {"network": PINNED_JUNO_CHAIN_ID}})

    with httpx.Client(transport=httpx.MockTransport(_mock_handler)) as mock_http:
        with UrllibUni7HttpTransport(client=mock_http) as pooled_transport:
            ok_payload = pooled_transport.get_json(
                "https://lcd.uni.junonetwork.io/cosmos/base/tendermint/v1beta1/node_info",
                timeout_secs=2.0,
            )
            assert ok_payload["default_node_info"]["network"] == PINNED_JUNO_CHAIN_ID
            with pytest.raises(Uni7QueryError, match="Falha ao consultar endpoint REST uni-7"):
                pooled_transport.get_json(
                    "https://lcd.uni.junonetwork.io/fail",
                    timeout_secs=2.0,
                )


def test_juno_skill_mcp_verifies_skills_concurrently() -> None:
    """Garante verificação concorrente limitada de pins de skills preservando a ordem de entrada."""
    skill_specs = [
        ("arkhe.s1", {"name": "arkhe.s1", "v": 1}, True, "APPROVED"),
        ("arkhe.s2", {"name": "arkhe.s2", "v": 2}, False, "REJECTED_REVOKED_SKILL"),
        ("arkhe.s3", {"name": "arkhe.s3", "v": 3}, True, "APPROVED"),
        ("arkhe.s4", {"name": "arkhe.s4", "v": 4}, False, "REJECTED_UNPINNED_SKILL"),
    ]
    aegis_abi = load_pinned_skill_registry_abi(AEGIS_ABI_PATH)
    calldata_to_response: dict[str, str] = {}
    skills_payload: list[dict[str, Any]] = []
    for name, payload, allowed, reason in skill_specs:
        skill_id = compute_skill_id(name)
        skill_hash = compute_skill_hash(payload)
        calldata = aegis_abi.encode_verify_skill(skill_id, skill_hash)
        calldata_to_response[calldata] = _encode_verify_skill_return(allowed, reason)
        skills_payload.append(
            {
                "name": name,
                "version": "1.0.0",
                "payload": payload,
                "skill_hash": skill_hash,
            }
        )

    mcp_transport = _StubMcpTransport(
        {
            "chain_id": JUNO_MAINNET_CHAIN_ID,
            "code_id": JUNO_SKILL_REGISTRY_CODE_ID,
            "skills": skills_payload,
        }
    )

    lock = threading.Lock()
    barrier = threading.Barrier(3, timeout=2.0)
    entered_barrier = 0
    in_flight = 0
    max_in_flight = 0

    class _ConcurrentEvmTransport:
        def eth_call(self, to: str, data: str) -> str:
            nonlocal entered_barrier, in_flight, max_in_flight
            assert to == REGISTRY_ADDR
            with lock:
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
                should_wait = entered_barrier < 3
                if should_wait:
                    entered_barrier += 1
            try:
                if should_wait:
                    # Falha com BrokenBarrierError se discover_and_verify_skills rodar sequencialmente.
                    barrier.wait()
                else:
                    time.sleep(0.01)
                return calldata_to_response[data]
            finally:
                with lock:
                    in_flight -= 1

    with JunoSkillMcpClient(
        mcp_transport=mcp_transport,
        evm_transport=_ConcurrentEvmTransport(),
        registry_address=REGISTRY_ADDR,
        abi=AEGIS_ABI_PATH,
        max_workers=3,
    ) as client:
        results = client.discover_and_verify_skills()

    assert max_in_flight == 3
    assert [record.skill_name for record, _ in results] == [s[0] for s in skill_specs]
    assert [(ver.allowed, ver.reason_code) for _, ver in results] == [
        (s[2], s[3]) for s in skill_specs
    ]

    # Valida HttpEvmRpcTransport com httpx.Client e mapeamento fail-closed de httpx.HTTPError.
    def _rpc_mock(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/err"):
            raise httpx.ReadTimeout("rpc timeout", request=request)
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "result": _encode_verify_skill_return(True, "APPROVED"),
            },
        )

    with httpx.Client(transport=httpx.MockTransport(_rpc_mock)) as mock_http:
        with HttpEvmRpcTransport("https://rpc.example.invalid/ok", client=mock_http) as rpc_ok:
            raw = rpc_ok.eth_call(REGISTRY_ADDR, "0x1234")
            assert raw == _encode_verify_skill_return(True, "APPROVED")
        with HttpEvmRpcTransport("https://rpc.example.invalid/err", client=mock_http) as rpc_err:
            with pytest.raises(JunoSkillMcpError, match="Falha em `eth_call`"):
                rpc_err.eth_call(REGISTRY_ADDR, "0x1234")
