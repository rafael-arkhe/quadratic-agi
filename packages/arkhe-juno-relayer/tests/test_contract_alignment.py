"""Testes de contrato contra o schema CosmWasm exportado de `arkhe-chain`, `error.rs` e `msg.rs`."""

from __future__ import annotations

import base64
import copy
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from arkhe_juno_relayer import (
    CONTRACT_REJECTION_CODES,
    DEFAULT_CHAIN_ID,
    DEFAULT_FEEPAY_WALLET_LIMIT,
    FAIL_CLOSED_REJECTION_CODES,
    FEEPAY_ZERO_FEE,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_EMPTY_ALLOWLIST,
    REJECTED_EMPTY_EMITTER_ALLOWLIST,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_AXELAR_PAYLOAD,
    REJECTED_INVALID_EMITTER_PUBKEY,
    REJECTED_INVALID_INPUT,
    REJECTED_INVALID_RATE_LIMIT,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_SPONSOR_EXHAUSTED,
    REJECTED_UNAUTHORIZED_ADMIN,
    REJECTED_UNAUTHORIZED_AXELAR_SOURCE,
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_UNEXPECTED_FUNDS,
    REJECTED_UNKNOWN_EMITTER,
    REJECTED_UNVERIFIED_EVIDENCE,
    JunoRelayerConfig,
    Uni7AgentTrustRecord,
    Uni7ClientConfig,
    Uni7EvmAdapter,
    Uni7QueryError,
    Uni7ReadOnlyClient,
    build_anchor_receipt_msg,
    build_axelar_gmp_execute_msg,
    build_junod_execute_cmd,
    classify_fail_closed_rejection,
    validate_axelar_trust_declaration,
    validate_trust_declaration,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
RECEIPT_ANCHOR_REL_DIR = Path("contracts/cosmwasm/receipt-anchor")


def _resolve_arkhe_chain_receipt_anchor_dir() -> Path:
    env_schema = os.environ.get("ARKHE_RECEIPT_ANCHOR_SCHEMA_PATH")
    if env_schema:
        schema_path = Path(env_schema)
        if schema_path.is_file():
            return schema_path.parent.parent
    candidates = (
        REPO_ROOT / ".arkhe-chain-canonical" / RECEIPT_ANCHOR_REL_DIR,
        REPO_ROOT.parent / "arkhe-chain" / RECEIPT_ANCHOR_REL_DIR,
    )
    for candidate in candidates:
        if (candidate / "schema" / "receipt-anchor.json").is_file():
            return candidate
    raise FileNotFoundError(
        "schema/receipt-anchor.json não encontrado em .arkhe-chain-canonical/ nem em ../arkhe-chain/"
    )


def _load_exported_cosmwasm_schema() -> dict[str, Any]:
    schema_path = _resolve_arkhe_chain_receipt_anchor_dir() / "schema" / "receipt-anchor.json"
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _load_canonical_axelar_manifest() -> dict[str, Any]:
    manifest_path = _resolve_arkhe_chain_receipt_anchor_dir() / "axelar-trust-declaration.v1.json"
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def _resolve_json_pointer(root: Mapping[str, Any], ref: str) -> Mapping[str, Any]:
    if not ref.startswith("#/"):
        raise ValueError(f"Referência JSON Schema não suportada: {ref}")
    node: Any = root
    for part in ref[2:].split("/"):
        node = node[part]
    assert isinstance(node, Mapping)
    return node


def _validate_against_subschema(
    instance: Any,
    schema: Mapping[str, Any],
    root_schema: Mapping[str, Any],
    path: str = "$",
) -> list[str]:
    errors: list[str] = []

    if "$ref" in schema:
        target = _resolve_json_pointer(root_schema, str(schema["$ref"]))
        return _validate_against_subschema(instance, target, root_schema, path)

    if "allOf" in schema:
        for branch in schema["allOf"]:
            errors.extend(_validate_against_subschema(instance, branch, root_schema, path))
        return errors

    if "anyOf" in schema:
        branch_errors = [
            _validate_against_subschema(instance, branch, root_schema, path)
            for branch in schema["anyOf"]
        ]
        if any(len(errs) == 0 for errs in branch_errors):
            return []
        return [f"{path}: não corresponde a nenhuma variante de anyOf ({branch_errors})"]

    if "oneOf" in schema:
        branch_errors = [
            _validate_against_subschema(instance, branch, root_schema, path)
            for branch in schema["oneOf"]
        ]
        matches = sum(1 for errs in branch_errors if len(errs) == 0)
        if matches == 1:
            return []
        return [f"{path}: esperado exatamente 1 match em oneOf, obtido {matches}"]

    expected_type = schema.get("type")
    if isinstance(expected_type, list):
        if not any(
            len(_validate_against_subschema(instance, {"type": t}, root_schema, path)) == 0
            for t in expected_type
        ):
            return [f"{path}: tipo inválido {type(instance).__name__}, esperado {expected_type}"]
    elif expected_type == "null":
        if instance is not None:
            return [f"{path}: esperado null, obtido {type(instance).__name__}"]
        return []
    elif expected_type == "string":
        if not isinstance(instance, str):
            return [f"{path}: esperado string, obtido {type(instance).__name__}"]
        return []
    elif expected_type == "integer":
        if isinstance(instance, bool) or not isinstance(instance, int):
            return [f"{path}: esperado integer, obtido {type(instance).__name__}"]
        minimum = schema.get("minimum")
        if minimum is not None and instance < minimum:
            return [f"{path}: valor {instance} abaixo do mínimo {minimum}"]
        return []
    elif expected_type == "boolean":
        if not isinstance(instance, bool):
            return [f"{path}: esperado boolean, obtido {type(instance).__name__}"]
        return []
    elif expected_type == "array":
        if not isinstance(instance, list):
            return [f"{path}: esperado array, obtido {type(instance).__name__}"]
        item_schema = schema.get("items")
        if isinstance(item_schema, Mapping):
            for idx, item in enumerate(instance):
                errors.extend(
                    _validate_against_subschema(item, item_schema, root_schema, f"{path}[{idx}]")
                )
        return errors
    elif expected_type == "object":
        if not isinstance(instance, Mapping):
            return [f"{path}: esperado object, obtido {type(instance).__name__}"]
        required = schema.get("required", [])
        for req_key in required:
            if req_key not in instance:
                errors.append(f"{path}: campo obrigatório ausente '{req_key}'")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in instance:
                if key not in properties:
                    errors.append(f"{path}: campo adicional não permitido '{key}'")
        for key, value in instance.items():
            if key in properties:
                errors.extend(
                    _validate_against_subschema(
                        value, properties[key], root_schema, f"{path}.{key}"
                    )
                )
        return errors

    return errors


EXPECTED_ERROR_RS_CODES: tuple[str, ...] = (
    REJECTED_UNAUTHORIZED_RELAYER,
    REJECTED_UNAUTHORIZED_ADMIN,
    REJECTED_UNKNOWN_EMITTER,
    REJECTED_HIGH_S_SIGNATURE,
    REJECTED_INVALID_SIGNATURE,
    REJECTED_RATE_LIMIT_EXCEEDED,
    REJECTED_INVALID_RATE_LIMIT,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_UNAUTHORIZED_AXELAR_SOURCE,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_INVALID_AXELAR_PAYLOAD,
    REJECTED_EMPTY_ALLOWLIST,
    REJECTED_EMPTY_EMITTER_ALLOWLIST,
    REJECTED_INVALID_EMITTER_PUBKEY,
    REJECTED_INVALID_INPUT,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_UNEXPECTED_FUNDS,
    REJECTED_UNVERIFIED_EVIDENCE,
)


def test_default_testnet_chain_id_is_uni7_and_feepay_defaults() -> None:
    assert DEFAULT_CHAIN_ID == "uni-7"
    assert DEFAULT_FEEPAY_WALLET_LIMIT == 100
    assert FEEPAY_ZERO_FEE == "0ujuno"

    cfg = JunoRelayerConfig(contract_address="juno1contract", from_key="arkhe-relayer")
    assert cfg.chain_id == "uni-7"
    cmd = build_junod_execute_cmd(cfg, {"anchor_receipt": {}})
    assert cmd[cmd.index("--chain-id") + 1] == "uni-7"
    assert cmd[cmd.index("--fees") + 1] == "0ujuno"


def test_all_error_rs_rejection_codes_are_classified_fail_closed() -> None:
    assert set(CONTRACT_REJECTION_CODES) == set(EXPECTED_ERROR_RS_CODES)
    assert REJECTED_DUPLICATE_RECEIPT in FAIL_CLOSED_REJECTION_CODES
    assert REJECTED_AXELAR_NOT_CONFIGURED in FAIL_CLOSED_REJECTION_CODES

    for code in EXPECTED_ERROR_RS_CODES:
        assert classify_fail_closed_rejection(f"execute wasm failed: {code}: detail") == code

    assert (
        classify_fail_closed_rejection("x/feepay: sponsor exhausted") == REJECTED_SPONSOR_EXHAUSTED
    )
    assert classify_fail_closed_rejection("temporary 503 EOF") is None


def test_canonical_axelar_trust_declaration_v1_passes_validation() -> None:
    manifest = _load_canonical_axelar_manifest()
    result = validate_trust_declaration(manifest)
    assert result.valid is True
    assert result.reason_code is None
    validate_axelar_trust_declaration(manifest)
    assert "REJECTED_AXELAR_NOT_CONFIGURED" in manifest["reason_codes"]
    assert "REJECTED_GMP_INACTIVE" not in manifest["reason_codes"]


@pytest.mark.parametrize(
    "mutator",
    [
        lambda m: m["axelar_gmp_profile"].__setitem__("validator_set_size", 49),
        lambda m: m["axelar_gmp_profile"].__setitem__("voting_mechanism", "linear_voting"),
        lambda m: m["axelar_gmp_profile"]["threshold"].__setitem__("numerator", 1),
        lambda m: m["axelar_gmp_profile"]["threshold"].__setitem__("denominator", 2),
        lambda m: m["target_network"].__setitem__("feepay_wallet_limit", 50),
        lambda m: m["target_network"].__setitem__("testnet_chain_id", "uni-6"),
        lambda m: m["target_network"].__setitem__("mainnet_chain_id", "juno-99"),
        lambda m: m.pop("target_network"),
        lambda m: m.pop("axelar_gmp_profile"),
    ],
)
def test_canonical_axelar_trust_declaration_rejects_invalid_mutations(mutator: Any) -> None:
    manifest = copy.deepcopy(_load_canonical_axelar_manifest())
    mutator(manifest)
    result = validate_trust_declaration(manifest)
    assert result.valid is False
    assert result.reason_code == REJECTED_INVALID_TRUST_DECLARATION


def test_execute_msg_and_trust_response_match_exported_cosmwasm_schema() -> None:
    schema = _load_exported_cosmwasm_schema()
    execute_schema = schema["execute"]
    trust_response_schema = schema["responses"]["get_trust_declaration"]
    sig_bytes = b"\x22" * 64
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

    direct_msg = build_anchor_receipt_msg(
        source_chain="arbitrum",
        receipt_hash="0x" + "11" * 32,
        timestamp=1_765_000_000,
        emitter_address="02" + "aa" * 32,
        signature=sig_bytes,
        model_id="0x" + "bb" * 32,
        chat_seed="0x" + "cc" * 32,
    )
    assert _validate_against_subschema(direct_msg, execute_schema, execute_schema) == []

    # Verifica que o validador rejeita campos desconhecidos contra o subschema exportado.
    bad_direct = copy.deepcopy(direct_msg)
    bad_direct["anchor_receipt"]["unexpected_field"] = True
    assert _validate_against_subschema(bad_direct, execute_schema, execute_schema) != []

    gmp_msg = build_axelar_gmp_execute_msg(
        source_chain="arbitrum",
        source_address="0x1234567890abcdef1234567890abcdef12345678",
        receipt_hash="0x" + "11" * 32,
        timestamp=1_765_000_000,
        emitter_address="02" + "aa" * 32,
        signature=sig_bytes,
        model_id="0x" + "bb" * 32,
        chat_seed="0x" + "cc" * 32,
    )
    assert _validate_against_subschema(gmp_msg, execute_schema, execute_schema) == []
    decoded_payload = json.loads(
        base64.b64decode(gmp_msg["execute_axelar_gmp"]["payload"]).decode("utf-8")
    )
    assert decoded_payload == {
        "receipt_hash": "0x" + "11" * 32,
        "timestamp": 1_765_000_000,
        "emitter_address": "02" + "aa" * 32,
        "signature": sig_b64,
        "model_id": "0x" + "bb" * 32,
        "chat_seed": "0x" + "cc" * 32,
    }

    # Resposta on-chain canônica de QueryMsg::GetTrustDeclaration validada contra o schema exportado.
    onchain_trust_response: dict[str, Any] = {
        "trust_declaration": {
            "validator_set_size": 50,
            "voting_model": "quadratic_voting",
            "quorum_numerator": 2,
            "quorum_denominator": 3,
            "axelar_chain_id": "axelar-dojo-1",
        }
    }
    assert (
        _validate_against_subschema(
            onchain_trust_response, trust_response_schema, trust_response_schema
        )
        == []
    )
    res_ok = validate_trust_declaration(onchain_trust_response)
    assert res_ok.valid is True
    assert res_ok.reason_code is None

    # Também aceita AxelarTrustDeclaration desenvelopada quando conforme os invariantes.
    res_unwrapped = validate_trust_declaration(onchain_trust_response["trust_declaration"])
    assert res_unwrapped.valid is True

    # Resposta GetTrustDeclaration com trust_declaration=null é válida no schema, mas falha fechado no relayer.
    null_response: dict[str, Any] = {"trust_declaration": None}
    assert (
        _validate_against_subschema(null_response, trust_response_schema, trust_response_schema)
        == []
    )
    res_null = validate_trust_declaration(null_response)
    assert res_null.valid is False
    assert res_null.reason_code == REJECTED_INVALID_TRUST_DECLARATION

    # Mutações inválidas na resposta on-chain devem falhar fechado.
    for field_name, bad_val in (
        ("validator_set_size", 49),
        ("voting_model", "linear_voting"),
        ("quorum_numerator", 1),
        ("quorum_denominator", 2),
        ("axelar_chain_id", ""),
        ("axelar_chain_id", "   "),
    ):
        mutated = copy.deepcopy(onchain_trust_response)
        mutated["trust_declaration"][field_name] = bad_val
        res_bad = validate_trust_declaration(mutated)
        assert res_bad.valid is False
        assert res_bad.reason_code == REJECTED_INVALID_TRUST_DECLARATION


def test_uni7_client_rejects_elevated_trust_without_anchored_evidence() -> None:
    """Consumidor off-chain: rejeita confiança elevada sem evidence_digest ancorado ou com disciplina τ violada."""
    agent_registry = "juno1agentregistry6900000000000000000000000"
    task_escrow = "juno1taskescrow7000000000000000000000000000"
    cfg = Uni7ClientConfig(
        agent_registry_address=agent_registry,
        task_ledger_escrow_address=task_escrow,
        task_ledger_escrow_code_id=70,
    )
    valid_digest = "0x" + ("ab" * 32)

    def _make_client(agent_payload: dict[str, Any]) -> Uni7ReadOnlyClient:
        routes: dict[str, Mapping[str, Any]] = {
            "/cosmos/base/tendermint/v1beta1/node_info": {
                "default_node_info": {"network": "uni-7"}
            },
            f"/cosmwasm/wasm/v1/contract/{agent_registry}/smart/": {
                "data": {"agent": agent_payload}
            },
            f"/cosmwasm/wasm/v1/contract/{agent_registry}": {"contract_info": {"code_id": "69"}},
        }

        def _get_json(url: str, _timeout: float) -> Mapping[str, Any]:
            for suffix, payload in routes.items():
                if url.endswith(suffix) or suffix in url:
                    return payload
            raise Uni7QueryError(f"Rota inesperada: {url}")

        return Uni7ReadOnlyClient(cfg, transport=_get_json)

    # 1. Confiança elevada sem evidence_digest deve falhar fechado.
    with pytest.raises(Uni7QueryError, match="evidence_digest"):
        _make_client(
            {
                "agent_id": "agent-acal-1",
                "trust_score": 950_000,
                "last_updated_at": 1_765_100_000,
                "active": True,
                "revoked": False,
                "provenance": "hardware_attested",
                "tau_label": "CONFIRMADO",
            }
        ).read_agent_trust("agent-acal-1")

    # 2. evidence_digest nulo (32 bytes zero) deve falhar fechado.
    with pytest.raises(Uni7QueryError, match="não pode ser nulo"):
        _make_client(
            {
                "agent_id": "agent-acal-1",
                "trust_score": 950_000,
                "last_updated_at": 1_765_100_000,
                "active": True,
                "revoked": False,
                "evidence_digest": "0x" + ("00" * 32),
                "provenance": "hardware_attested",
                "tau_label": "CONFIRMADO",
            }
        ).read_agent_trust("agent-acal-1")

    # 3. CONFIRMADO sem hardware_attested (in_memory_simulation) viola disciplina τ.
    with pytest.raises(Uni7QueryError, match="Disciplina τ violada"):
        _make_client(
            {
                "agent_id": "agent-acal-1",
                "trust_score": 950_000,
                "last_updated_at": 1_765_100_000,
                "active": True,
                "revoked": False,
                "evidence_digest": valid_digest,
                "provenance": "in_memory_simulation",
                "tau_label": "CONFIRMADO",
            }
        ).read_agent_trust("agent-acal-1")

    # 4. Rótulo HIPÓTESE não pode encaminhar confiança atestada ao ActionGate.
    with pytest.raises(Uni7QueryError, match="Disciplina τ violada"):
        _make_client(
            {
                "agent_id": "agent-acal-1",
                "trust_score": 950_000,
                "last_updated_at": 1_765_100_000,
                "active": True,
                "revoked": False,
                "evidence_digest": valid_digest,
                "provenance": "in_memory_simulation",
                "tau_label": "HIPÓTESE",
            }
        ).read_agent_trust("agent-acal-1")

    # 5. Registro válido com hardware_attested + CONFIRMADO + digest 32 bytes não nulo é aceito
    #    e codificado corretamente para ActionGate.setAgentTrustAttestation.
    valid_record = _make_client(
        {
            "agent_id": "agent-acal-1",
            "trust_score": 950_000,
            "last_updated_at": 1_765_100_000,
            "active": True,
            "revoked": False,
            "evidence_digest": valid_digest,
            "provenance": "hardware_attested",
            "tau_label": "CONFIRMADO",
        }
    ).read_agent_trust("agent-acal-1")
    assert valid_record.evidence_digest == valid_digest
    assert valid_record.tau_label == "CONFIRMADO"
    assert valid_record.provenance == "hardware_attested"

    action_gate_abi = (
        REPO_ROOT
        / "packages"
        / "agievm-client"
        / "src"
        / "agievm_client"
        / "abi"
        / "ActionGate.json"
    )
    adapter = Uni7EvmAdapter.from_abi_paths(action_gate_abi_path=action_gate_abi)
    calldata = adapter.encode_trust_attestation("0x" + ("11" * 32), valid_record)
    assert adapter.action_gate_abi is not None
    assert calldata.startswith(adapter.action_gate_abi.set_agent_trust_attestation_selector)

    # 6. Uni7EvmAdapter.encode_trust_attestation também rejeita record construído sem evidence_digest.
    unverified_record = Uni7AgentTrustRecord(
        agent_id="agent-acal-1",
        active=True,
        revoked=False,
        trust_score=950_000,
        last_updated_at=1_765_100_000,
    )
    with pytest.raises(Uni7QueryError, match="evidence_digest"):
        adapter.encode_trust_attestation("0x" + ("11" * 32), unverified_record)
