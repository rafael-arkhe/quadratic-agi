"""Testes do cliente somente-leitura Juno `uni-7` (`agent-registry` `codeId 69`, `task-ledger`, `escrow`)
e do adaptador EVM orientado por ABIs canônicas (`ActionGate.json` e `Uni7BridgeReceiver`).
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from quadratic_agi.mcp_discovery import keccak256, keccak256_hex
from quadratic_agi.uni7_client import (
    PINNED_AGENT_REGISTRY_CODE_ID,
    PINNED_JUNO_CHAIN_ID,
    TRUST_FIXED_POINT_SCALE,
    UNI7_SOURCE_CHAIN_ID,
    ActionGateAbi,
    Uni7AgentTrustRecord,
    Uni7BridgeReceiverAbi,
    Uni7ClientConfig,
    Uni7EvmAdapter,
    Uni7PromotionPayload,
    Uni7QueryError,
    Uni7ReadOnlyClient,
    Uni7ScopeError,
    compute_effective_trust_fp,
)

AGENT_REGISTRY_ADDR = "juno1agentregistryuni7code690000000000000000"
ESCROW_ADDR = "juno1taskledgerescrowuni7000000000000000000"
TASK_LEDGER_ADDR = "juno1taskledgeruni7pilot0000000000000000000"
SEPARATE_ESCROW_ADDR = "juno1escrowuni7pilot0000000000000000000000"
PINNED_TASK_ESCROW_CODE_ID = 71
PINNED_TASK_LEDGER_CODE_ID = 72
PINNED_ESCROW_CODE_ID = 73
BASE_TIME = 1_765_000_000

FIXTURE_ACTION_GATE_ABI_PATH = Path(__file__).resolve().parent / "fixtures" / "ActionGate.json"
ACTION_GATE_ADDR = "0x2222222222222222222222222222222222222222"
BRIDGE_RECEIVER_ADDR = "0x3333333333333333333333333333333333333333"
MODEL_ADDR = "0x4444444444444444444444444444444444444444"


def _make_uni7_bridge_receiver_abi_artifact() -> dict[str, Any]:
    promotion_components = [
        {"internalType": "bytes32", "name": "sourceChainId", "type": "bytes32"},
        {"internalType": "bytes32", "name": "sourceContractHash", "type": "bytes32"},
        {"internalType": "uint256", "name": "targetChainId", "type": "uint256"},
        {"internalType": "address", "name": "targetBridgeReceiver", "type": "address"},
        {"internalType": "uint64", "name": "bridgeNonce", "type": "uint64"},
        {"internalType": "bytes32", "name": "proposalId", "type": "bytes32"},
        {"internalType": "string", "name": "modelName", "type": "string"},
        {"internalType": "string", "name": "modelVersion", "type": "string"},
        {"internalType": "address", "name": "newModelAddress", "type": "address"},
        {"internalType": "bytes32", "name": "modelHashBefore", "type": "bytes32"},
        {"internalType": "bytes32", "name": "modelHashAfter", "type": "bytes32"},
        {"internalType": "bytes32", "name": "proofHash", "type": "bytes32"},
        {"internalType": "uint64", "name": "mandateExpiresAt", "type": "uint64"},
        {"internalType": "bool", "name": "daodaoMandateActive", "type": "bool"},
        {"internalType": "bool", "name": "agentsDaoMandateActive", "type": "bool"},
        {"internalType": "bool", "name": "pinVersion", "type": "bool"},
    ]
    abi_entries = [
        {
            "inputs": [
                {
                    "components": promotion_components,
                    "internalType": "struct Uni7BridgeReceiver.PromotionPayload",
                    "name": "payload",
                    "type": "tuple",
                }
            ],
            "name": "computeMessageHash",
            "outputs": [{"internalType": "bytes32", "name": "", "type": "bytes32"}],
            "stateMutability": "pure",
            "type": "function",
        },
        {
            "inputs": [
                {
                    "components": promotion_components,
                    "internalType": "struct Uni7BridgeReceiver.PromotionPayload",
                    "name": "payload",
                    "type": "tuple",
                },
                {"internalType": "bytes", "name": "signature", "type": "bytes"},
                {"internalType": "bytes", "name": "pubkey", "type": "bytes"},
                {"internalType": "bytes32", "name": "signatureScheme", "type": "bytes32"},
            ],
            "name": "relayPromotion",
            "outputs": [
                {
                    "components": [
                        {"internalType": "bool", "name": "promoted", "type": "bool"},
                        {"internalType": "bytes32", "name": "reasonCode", "type": "bytes32"},
                        {"internalType": "bytes32", "name": "modelId", "type": "bytes32"},
                        {"internalType": "bytes32", "name": "messageHash", "type": "bytes32"},
                    ],
                    "internalType": "struct Uni7BridgeReceiver.RelayResult",
                    "name": "result",
                    "type": "tuple",
                }
            ],
            "stateMutability": "nonpayable",
            "type": "function",
        },
    ]
    canonical = json.dumps(abi_entries, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return {
        "schema_version": "agievm-abi-v1",
        "contract": "Uni7BridgeReceiver",
        "solc_version": "0.8.28",
        "evm_version": "cancun",
        "abi_sha256": hashlib.sha256(canonical).hexdigest(),
        "abi": abi_entries,
    }


def _make_mock_transport(
    *,
    network: str = PINNED_JUNO_CHAIN_ID,
    registry_code_id: int = PINNED_AGENT_REGISTRY_CODE_ID,
    task_escrow_code_id: int = PINNED_TASK_ESCROW_CODE_ID,
    task_ledger_code_id: int = PINNED_TASK_LEDGER_CODE_ID,
    escrow_code_id: int = PINNED_ESCROW_CODE_ID,
    agent_data: Mapping[str, Any] | None = None,
    escrow_data: Mapping[str, Any] | None = None,
    task_ledger_data: Mapping[str, Any] | None = None,
    escrow_detail_data: Mapping[str, Any] | None = None,
    calls_out: list[str] | None = None,
):
    code_ids = {
        AGENT_REGISTRY_ADDR: registry_code_id,
        ESCROW_ADDR: task_escrow_code_id,
        TASK_LEDGER_ADDR: task_ledger_code_id,
        SEPARATE_ESCROW_ADDR: escrow_code_id,
    }

    def _transport(url: str, _timeout: float) -> Mapping[str, Any]:
        if calls_out is not None:
            calls_out.append(url)

        if url.endswith("/cosmos/base/tendermint/v1beta1/node_info"):
            return {"default_node_info": {"network": network}}

        if "/cosmwasm/wasm/v1/contract/" in url and "/smart/" not in url:
            contract = unquote(url.rsplit("/cosmwasm/wasm/v1/contract/", 1)[1])
            if contract not in code_ids:
                raise AssertionError(f"Contrato inesperado: {contract}")
            return {"contract_info": {"code_id": str(code_ids[contract])}}

        if f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}/smart/" in url:
            encoded = unquote(url.rsplit("/smart/", 1)[1])
            query = json.loads(base64.b64decode(encoded).decode("utf-8"))
            assert "get_agent" in query
            return {
                "data": agent_data
                if agent_data is not None
                else {
                    "agent_id": query["get_agent"]["agent_id"],
                    "active": True,
                    "revoked": False,
                    "trust_score": 900_000,
                    "last_updated_at": BASE_TIME,
                }
            }

        if f"/cosmwasm/wasm/v1/contract/{ESCROW_ADDR}/smart/" in url:
            encoded = unquote(url.rsplit("/smart/", 1)[1])
            query = json.loads(base64.b64decode(encoded).decode("utf-8"))
            assert "get_escrow_status" in query
            return {
                "data": escrow_data
                if escrow_data is not None
                else {
                    "agent_id": query["get_escrow_status"]["agent_id"],
                    "proposal_id": query["get_escrow_status"]["proposal_id"],
                    "escrow_amount": 5_000,
                    "disputed": False,
                    "slashed": False,
                    "active": True,
                }
            }

        if f"/cosmwasm/wasm/v1/contract/{TASK_LEDGER_ADDR}/smart/" in url:
            encoded = unquote(url.rsplit("/smart/", 1)[1])
            query = json.loads(base64.b64decode(encoded).decode("utf-8"))
            assert "get_task" in query
            return {
                "data": {
                    "task": task_ledger_data
                    if task_ledger_data is not None
                    else {
                        "task_id": query["get_task"]["task_id"],
                        "status": "OPEN",
                        "assignee": "agent-uni7-01",
                        "escrow_id": "escrow-99",
                        "active": True,
                    }
                }
            }

        if f"/cosmwasm/wasm/v1/contract/{SEPARATE_ESCROW_ADDR}/smart/" in url:
            encoded = unquote(url.rsplit("/smart/", 1)[1])
            query = json.loads(base64.b64decode(encoded).decode("utf-8"))
            assert "get_escrow" in query
            return {
                "data": {
                    "escrow": escrow_detail_data
                    if escrow_detail_data is not None
                    else {
                        "escrow_id": query["get_escrow"]["escrow_id"],
                        "status": "LOCKED",
                        "amount": "5000000",
                        "denom": "ujunox",
                        "payer": "juno1payer",
                        "payee": "juno1payee",
                        "active": True,
                    }
                }
            }

        raise AssertionError(f"URL inesperada: {url}")

    return _transport


def _make_config(**overrides: Any) -> Uni7ClientConfig:
    params: dict[str, Any] = {
        "agent_registry_address": AGENT_REGISTRY_ADDR,
        "task_ledger_escrow_address": ESCROW_ADDR,
        "task_ledger_escrow_code_id": PINNED_TASK_ESCROW_CODE_ID,
        "task_ledger_address": TASK_LEDGER_ADDR,
        "task_ledger_code_id": PINNED_TASK_LEDGER_CODE_ID,
        "escrow_address": SEPARATE_ESCROW_ADDR,
        "escrow_code_id": PINNED_ESCROW_CODE_ID,
    }
    params.update(overrides)
    return Uni7ClientConfig(**params)


def test_pilot_scope_accepts_uni7_code69_and_rejects_juno1_or_unverified_code_id() -> None:
    cfg = _make_config()
    assert cfg.chain_id == PINNED_JUNO_CHAIN_ID
    assert cfg.agent_registry_code_id == PINNED_AGENT_REGISTRY_CODE_ID

    with pytest.raises(Uni7ScopeError, match="juno-1"):
        _make_config(chain_id="juno-1")

    with pytest.raises(Uni7ScopeError, match="uni-7"):
        _make_config(chain_id="uni-6")

    with pytest.raises(Uni7ScopeError, match="juno-1"):
        _make_config(rest_endpoint="https://api.juno-1.junonetwork.io")

    with pytest.raises(Uni7ScopeError, match="codeId 69"):
        _make_config(agent_registry_code_id=70)

    with pytest.raises(Uni7ScopeError, match="codeId 69"):
        _make_config(agent_registry_code_id=True)  # type: ignore[arg-type]


def test_remote_node_info_juno1_and_code_id_mismatch_fail_closed_before_smart_query() -> None:
    # 1. Nó remoto reportando juno-1 falha fechado antes de qualquer consulta smart.
    mainnet_calls: list[str] = []
    mainnet_client = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(network="juno-1", calls_out=mainnet_calls),
    )
    with pytest.raises(Uni7ScopeError, match="juno-1"):
        mainnet_client.read_agent_trust("agent-uni7-01")
    assert all("/smart/" not in call for call in mainnet_calls)

    # 2. code_id divergente em agent-registry falha fechado antes de /smart/.
    wrong_reg_calls: list[str] = []
    wrong_reg_client = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(registry_code_id=70, calls_out=wrong_reg_calls),
    )
    with pytest.raises(Uni7ScopeError, match="codeId 70"):
        wrong_reg_client.read_agent_trust("agent-uni7-01")
    assert all("/smart/" not in call for call in wrong_reg_calls)

    # 3. code_id divergente em task-ledger falha fechado antes de /smart/.
    wrong_task_calls: list[str] = []
    wrong_task_client = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(task_ledger_code_id=999, calls_out=wrong_task_calls),
    )
    with pytest.raises(Uni7ScopeError, match="codeId 999"):
        wrong_task_client.query_task_ledger("task-42")
    assert all("/smart/" not in call for call in wrong_task_calls)

    # 4. code_id divergente em escrow falha fechado antes de /smart/.
    wrong_escrow_calls: list[str] = []
    wrong_escrow_client = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(escrow_code_id=888, calls_out=wrong_escrow_calls),
    )
    with pytest.raises(Uni7ScopeError, match="codeId 888"):
        wrong_escrow_client.query_escrow("escrow-99")
    assert all("/smart/" not in call for call in wrong_escrow_calls)

    # 5. code_id não pinado (None) em task-ledger / escrow / task_ledger_escrow falha fechado.
    unpinned_client = Uni7ReadOnlyClient(
        _make_config(
            task_ledger_escrow_code_id=None,
            task_ledger_code_id=None,
            escrow_code_id=None,
        ),
        transport=_make_mock_transport(),
    )
    with pytest.raises(Uni7ScopeError, match="task_ledger_escrow_code_id"):
        unpinned_client.read_task_escrow("agent-uni7-01", "prop-001")
    with pytest.raises(Uni7ScopeError, match="task_ledger_code_id"):
        unpinned_client.query_task_ledger("task-42")
    with pytest.raises(Uni7ScopeError, match="escrow_code_id"):
        unpinned_client.query_escrow("escrow-99")


def test_reads_agent_registry_task_ledger_and_escrow_with_node_info_and_code_id_checks() -> None:
    calls: list[str] = []
    client = Uni7ReadOnlyClient(_make_config(), transport=_make_mock_transport(calls_out=calls))

    telemetry = client.read_agent_telemetry(
        "agent-uni7-01",
        "prop-001",
        lambda_per_day=50_000,
        now_secs=BASE_TIME + 10 * 86_400,
    )
    assert telemetry.agent.active is True
    assert telemetry.agent.revoked is False
    assert telemetry.agent.trust_score == 900_000
    assert telemetry.escrow.escrow_amount == 5_000
    assert telemetry.escrow.code_id == PINNED_TASK_ESCROW_CODE_ID
    # 900_000 * exp(-0.05 * 10) = 900_000 * exp(-0.5) ~= 545_877
    assert abs(telemetry.effective_trust_score - 545_877) <= 2

    # Verifica ordem: node_info -> contract_info -> smart query.
    assert calls[0].endswith("/cosmos/base/tendermint/v1beta1/node_info")
    assert calls[1].endswith(f"/cosmwasm/wasm/v1/contract/{AGENT_REGISTRY_ADDR}")
    assert "/smart/" in calls[2]

    task = client.query_task_ledger("task-42")
    assert task.task_id == "task-42"
    assert task.status == "OPEN"
    assert task.active is True
    assert task.code_id == PINNED_TASK_LEDGER_CODE_ID
    assert task.chain_id == PINNED_JUNO_CHAIN_ID

    escrow = client.query_escrow("escrow-99")
    assert escrow.escrow_id == "escrow-99"
    assert escrow.status == "LOCKED"
    assert escrow.amount == 5_000_000
    assert escrow.denom == "ujunox"
    assert escrow.active is True
    assert escrow.code_id == PINNED_ESCROW_CODE_ID
    assert escrow.chain_id == PINNED_JUNO_CHAIN_ID


def test_missing_or_non_bool_active_and_malformed_records_fail_closed() -> None:
    # 1. `active` ausente em agent-registry falha fechado (sem default True!).
    client_missing_active = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(
            agent_data={
                "agent_id": "agent-uni7-01",
                "revoked": False,
                "trust_score": 900_000,
                "last_updated_at": BASE_TIME,
            }
        ),
    )
    with pytest.raises(Uni7QueryError, match="active"):
        client_missing_active.read_agent_trust("agent-uni7-01")

    # 2. `active` não booleano ("true") falha fechado.
    client_str_active = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(
            agent_data={
                "agent_id": "agent-uni7-01",
                "active": "true",
                "revoked": False,
                "trust_score": 900_000,
                "last_updated_at": BASE_TIME,
            }
        ),
    )
    with pytest.raises(Uni7QueryError, match="booleano explícito"):
        client_str_active.read_agent_trust("agent-uni7-01")

    # 3. `active` ausente em task-ledger e escrow falha fechado.
    client_missing_task_active = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(
            task_ledger_data={"task_id": "task-1", "status": "OPEN"},
            escrow_detail_data={
                "escrow_id": "esc-1",
                "status": "LOCKED",
                "amount": 100,
                "denom": "ujunox",
            },
        ),
    )
    with pytest.raises(Uni7QueryError, match="active"):
        client_missing_task_active.query_task_ledger("task-1")
    with pytest.raises(Uni7QueryError, match="active"):
        client_missing_task_active.query_escrow("esc-1")

    # 4. trust_score fora da escala falha fechado.
    client_bad_score = Uni7ReadOnlyClient(
        _make_config(),
        transport=_make_mock_transport(
            agent_data={
                "agent_id": "agent-uni7-01",
                "active": True,
                "revoked": False,
                "trust_score": TRUST_FIXED_POINT_SCALE + 1,
                "last_updated_at": BASE_TIME,
            }
        ),
    )
    with pytest.raises(Uni7QueryError, match="trust_score fora da escala"):
        client_bad_score.read_agent_trust("agent-uni7-01")


def test_action_gate_abi_and_trust_decay_parity_adapter() -> None:
    abi = ActionGateAbi.from_file(FIXTURE_ACTION_GATE_ABI_PATH)
    assert abi.schema_version == "agievm-abi-v1"
    assert abi.has_function("computeEffectiveTrust")
    assert abi.has_function("setAgentTrustAttestation")
    assert (
        abi.compute_effective_trust_selector
        == "0x" + keccak256(b"computeEffectiveTrust(uint256,uint256,uint256)")[:4].hex()
    )

    # Adulteração de abi_sha256 falha fechado.
    tampered = json.loads(FIXTURE_ACTION_GATE_ABI_PATH.read_text(encoding="utf-8"))
    tampered["abi_sha256"] = "0" * 64
    with pytest.raises(Uni7QueryError, match="integridade"):
        ActionGateAbi(tampered)

    # Se arkhe-chain estiver lado a lado, valida também o ActionGate.json real.
    sibling_abi = (
        Path(__file__).resolve().parents[4]
        / "arkhe-chain"
        / "contracts"
        / "agievm"
        / "abi"
        / "ActionGate.json"
    )
    if sibling_abi.is_file():
        real_abi = ActionGateAbi.from_file(sibling_abi)
        assert real_abi.abi_sha256 == abi.abi_sha256

    expected_local = compute_effective_trust_fp(1_000_000, 50_000, 10)
    seen_calls: list[tuple[str, str]] = []

    def fake_rpc(_url: str, method: str, params: list[Any], _timeout: float) -> str:
        assert method == "eth_call"
        seen_calls.append((params[0]["to"], params[0]["data"]))
        return "0x" + expected_local.to_bytes(32, "big").hex()

    adapter = Uni7EvmAdapter(
        action_gate_abi=abi,
        evm_rpc_url="http://127.0.0.1:8545",
        rpc_call=fake_rpc,
    )
    onchain = adapter.verify_trust_decay_parity(ACTION_GATE_ADDR, 1_000_000, 50_000, 10)
    assert onchain == expected_local
    assert len(seen_calls) == 1
    assert seen_calls[0][1].startswith(abi.compute_effective_trust_selector)

    # Codificação de setAgentTrustAttestation exige agente ativo e não revogado.
    signer_key = keccak256_hex("agent-uni7-01")
    active_record = Uni7AgentTrustRecord(
        agent_id="agent-uni7-01",
        active=True,
        revoked=False,
        trust_score=900_000,
        last_updated_at=BASE_TIME,
    )
    calldata = adapter.encode_trust_attestation(signer_key, active_record)
    assert calldata.startswith(abi.set_agent_trust_attestation_selector)
    assert len(calldata) == 10 + (3 * 64)

    inactive_record = Uni7AgentTrustRecord(
        agent_id="agent-uni7-01",
        active=False,
        revoked=False,
        trust_score=900_000,
        last_updated_at=BASE_TIME,
    )
    with pytest.raises(Uni7QueryError, match="inativo ou revogado"):
        adapter.encode_trust_attestation(signer_key, inactive_record)


def test_uni7_bridge_receiver_abi_and_promotion_payload_encoding() -> None:
    artifact = _make_uni7_bridge_receiver_abi_artifact()
    br_abi = Uni7BridgeReceiverAbi(artifact)
    assert br_abi.schema_version == "agievm-abi-v1"

    # Adulteração de abi_sha256 falha fechado.
    tampered = dict(artifact)
    tampered["abi_sha256"] = "f" * 64
    with pytest.raises(Uni7QueryError, match="integridade"):
        Uni7BridgeReceiverAbi(tampered)

    payload = Uni7PromotionPayload(
        source_contract_hash=keccak256_hex("juno1metacognitivegateuni7"),
        target_chain_id=421614,
        target_bridge_receiver=BRIDGE_RECEIVER_ADDR,
        bridge_nonce=1,
        proposal_id=keccak256_hex("prop-uni7-001"),
        model_name="arkhe-rsi-core",
        model_version="v1.2.0",
        new_model_address=MODEL_ADDR,
        model_hash_before=keccak256_hex("model-v1.1.0"),
        model_hash_after=keccak256_hex("model-v1.2.0"),
        proof_hash=keccak256_hex("proof-001"),
        mandate_expires_at=BASE_TIME + 86_400,
        daodao_mandate_active=True,
        agents_dao_mandate_active=True,
        pin_version=True,
    )
    assert payload.source_chain_id == UNI7_SOURCE_CHAIN_ID
    msg_hash = payload.compute_message_hash()
    assert msg_hash.startswith("0x") and len(msg_hash) == 66

    # source_chain_id diferente de keccak256("uni-7") (ex.: juno-1) falha fechado.
    with pytest.raises(Uni7ScopeError, match="source_chain_id"):
        Uni7PromotionPayload(
            source_chain_id=keccak256_hex("juno-1"),
            source_contract_hash=payload.source_contract_hash,
            target_chain_id=payload.target_chain_id,
            target_bridge_receiver=payload.target_bridge_receiver,
            bridge_nonce=1,
            proposal_id=payload.proposal_id,
            model_name=payload.model_name,
            model_version=payload.model_version,
            new_model_address=payload.new_model_address,
            model_hash_before=payload.model_hash_before,
            model_hash_after=payload.model_hash_after,
            proof_hash=payload.proof_hash,
            mandate_expires_at=payload.mandate_expires_at,
            daodao_mandate_active=True,
            agents_dao_mandate_active=True,
            pin_version=True,
        )

    adapter = Uni7EvmAdapter(bridge_receiver_abi=br_abi)
    hash_calldata = adapter.encode_promotion_message_hash(payload)
    assert hash_calldata.startswith(br_abi.compute_message_hash_selector)
    assert hash_calldata[10:74] == f"{32:064x}"

    relay_calldata = adapter.encode_relay_promotion(
        payload,
        signature=b"\x11" * 65,
        pubkey=b"\x22" * 33,
        signature_scheme=keccak256_hex("ECDSA_SECP256K1"),
    )
    assert relay_calldata.startswith(br_abi.relay_promotion_selector)
    # Primeiro offset do head aponta para 4 * 32 = 128 bytes.
    assert relay_calldata[10:74] == f"{128:064x}"

    # Decodificação de RelayResult.
    encoded_result = (
        "0x"
        + (1).to_bytes(32, "big").hex()
        + keccak256_hex("AUTHORIZED_FOR_INTEGRATION")[2:]
        + keccak256_hex("model-id")[2:]
        + msg_hash[2:]
    )
    promoted, reason_code, model_id, decoded_hash = br_abi.decode_relay_result(encoded_result)
    assert promoted is True
    assert reason_code == keccak256_hex("AUTHORIZED_FOR_INTEGRATION")
    assert model_id == keccak256_hex("model-id")
    assert decoded_hash == msg_hash


def test_fixed_point_decay_parity_and_monotonicity() -> None:
    # Paridade com os vetores de referência em `ActionGateTrustDecay.t.sol`
    assert abs(compute_effective_trust_fp(1_000_000, 50_000, 10) - 606_530) <= 2
    assert abs(compute_effective_trust_fp(1_000_000, 100_000, 10) - 367_879) <= 2
    assert abs(compute_effective_trust_fp(1_000_000, 200_000, 10) - 135_335) <= 2

    prev = 1_000_000
    for day in range(0, 100):
        curr = compute_effective_trust_fp(1_000_000, 75_000, day)
        assert curr <= 1_000_000
        assert curr <= prev
        prev = curr


def test_governance_ipc_isolation_strips_juno_urls_and_credentials(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Falsificador de isolamento IPC: `bridge_worker` nunca recebe URLs Juno nem credenciais de rede."""
    from quadratic_agi.governance import CognitionBridgeClient, CognitionBridgeConfig

    monkeypatch.setenv("JUNO_RPC_URL", "https://rpc.uni.junonetwork.io")
    monkeypatch.setenv("JUNO_REST_URL", "https://api.uni.junonetwork.io")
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
