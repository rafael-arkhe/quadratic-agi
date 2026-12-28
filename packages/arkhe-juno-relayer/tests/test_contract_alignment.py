"""Testes de contrato contra o schema CosmWasm exportado de `arkhe-chain`, `error.rs` e `msg.rs`."""

from __future__ import annotations

import base64
import copy
import json
import os
import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from arkhe_juno_relayer import (
    CONTRACT_REJECTION_CODES,
    DEFAULT_CHAIN_ID,
    DEFAULT_FEEPAY_WALLET_LIMIT,
    EXIT_CODE_ANCHOR,
    EXIT_CODE_VALIDATION,
    EXIT_CODES,
    FAIL_CLOSED_REJECTION_CODES,
    FEEPAY_ZERO_FEE,
    REJECTED_AXELAR_NOT_CONFIGURED,
    REJECTED_DUPLICATE_PREREG_COMMITMENT,
    REJECTED_DUPLICATE_RECEIPT,
    REJECTED_INVALID_PREREG_COMMITMENT,
    REJECTED_INVALID_TRUST_DECLARATION,
    REJECTED_MISSING_PREREG_COMMITMENT,
    REJECTED_SPONSOR_EXHAUSTED,
    AnchorReceiptPayload,
    FunctionalEvidencePayload,
    JunoAnchorRelayer,
    JunoRelayerConfig,
    Uni7AgentTrustRecord,
    Uni7ClientConfig,
    Uni7EvmAdapter,
    Uni7QueryError,
    Uni7ReadOnlyClient,
    build_anchor_receipt_msg,
    build_axelar_gmp_execute_msg,
    build_commit_prereg_msg,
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


def _extract_error_rs_rejection_codes() -> tuple[str, ...]:
    """Extrai diretamente todos os códigos `REJECTED_*` do enum `ContractError` em `error.rs`."""
    error_rs_path = _resolve_arkhe_chain_receipt_anchor_dir() / "src" / "error.rs"
    content = error_rs_path.read_text(encoding="utf-8")
    matches = re.findall(r'#\[error\(\s*"(REJECTED_[A-Z0-9_]+):', content)
    extracted = tuple(dict.fromkeys(matches))
    assert extracted, f"Nenhum código REJECTED_* encontrado em {error_rs_path}"
    return extracted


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
    error_rs_codes = _extract_error_rs_rejection_codes()
    assert set(CONTRACT_REJECTION_CODES) == set(error_rs_codes)
    assert REJECTED_DUPLICATE_RECEIPT in FAIL_CLOSED_REJECTION_CODES
    assert REJECTED_AXELAR_NOT_CONFIGURED in FAIL_CLOSED_REJECTION_CODES

    for code in error_rs_codes:
        assert classify_fail_closed_rejection(f"execute wasm failed: {code}: detail") == code

    assert (
        classify_fail_closed_rejection("x/feepay: sponsor exhausted") == REJECTED_SPONSOR_EXHAUSTED
    )
    assert classify_fail_closed_rejection("temporary 503 EOF") is None


def test_prereg_rejection_codes_fail_closed_and_commit_prereg_schema_alignment() -> None:
    """Valida paridade dos 21 códigos de `error.rs`, schema de `CommitPrereg`/`functional_evidence` e fail-closed sem retry."""
    error_rs_codes = _extract_error_rs_rejection_codes()
    assert len(error_rs_codes) == 21
    assert set(CONTRACT_REJECTION_CODES) == set(error_rs_codes)
    assert len(CONTRACT_REJECTION_CODES) == 21

    for prereg_code in (
        REJECTED_MISSING_PREREG_COMMITMENT,
        REJECTED_DUPLICATE_PREREG_COMMITMENT,
        REJECTED_INVALID_PREREG_COMMITMENT,
    ):
        assert prereg_code in CONTRACT_REJECTION_CODES
        assert prereg_code in FAIL_CLOSED_REJECTION_CODES
        assert (
            classify_fail_closed_rejection(f"execute wasm failed: {prereg_code}: detalhe")
            == prereg_code
        )
    assert EXIT_CODES[REJECTED_INVALID_PREREG_COMMITMENT] == EXIT_CODE_VALIDATION
    assert EXIT_CODES[REJECTED_MISSING_PREREG_COMMITMENT] == EXIT_CODE_ANCHOR
    assert EXIT_CODES[REJECTED_DUPLICATE_PREREG_COMMITMENT] == EXIT_CODE_ANCHOR

    schema = _load_exported_cosmwasm_schema()
    execute_schema = schema["execute"]
    sig_bytes = b"\x22" * 64
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    protocol_hash = "0x" + ("ab" * 32)
    evidence_digest = "0x" + ("cd" * 32)

    # 1. `build_commit_prereg_msg` deve validar contra `schema/receipt-anchor.json`.
    commit_msg = build_commit_prereg_msg(
        prereg_id="acal-prereg-2026-001",
        protocol_hash=protocol_hash,
        seed_count=5,
    )
    assert commit_msg == {
        "commit_prereg": {
            "prereg_id": "acal-prereg-2026-001",
            "protocol_hash": protocol_hash,
            "seed_count": 5,
        }
    }
    assert _validate_against_subschema(commit_msg, execute_schema, execute_schema) == []

    # Entradas inválidas para CommitPrereg falham fechado antes do broadcast.
    with pytest.raises(ValueError, match="seed_count"):
        build_commit_prereg_msg("acal-prereg-2026-001", protocol_hash, 0)
    with pytest.raises(ValueError, match="protocol_hash"):
        build_commit_prereg_msg("acal-prereg-2026-001", "0x" + ("00" * 32), 5)
    with pytest.raises(ValueError, match="prereg_id"):
        build_commit_prereg_msg("   ", protocol_hash, 5)

    # 2. `build_anchor_receipt_msg` e `AnchorReceiptPayload` com `functional_evidence` validam contra o schema.
    evidence = FunctionalEvidencePayload(
        evidence_digest=evidence_digest,
        provenance="hardware_attested",
        tau_label="CONFIRMADO",
        prereg_id="acal-prereg-2026-001",
    )
    anchor_msg = build_anchor_receipt_msg(
        source_chain="arbitrum",
        receipt_hash="0x" + ("11" * 32),
        timestamp=1_765_000_100,
        emitter_address="02" + ("aa" * 32),
        signature=sig_bytes,
        functional_evidence=evidence,
    )
    assert _validate_against_subschema(anchor_msg, execute_schema, execute_schema) == []
    assert anchor_msg["anchor_receipt"]["functional_evidence"] == {
        "evidence_digest": evidence_digest,
        "provenance": "hardware_attested",
        "tau_label": "CONFIRMADO",
        "prereg_id": "acal-prereg-2026-001",
    }

    payload_obj = AnchorReceiptPayload(
        source_chain="arbitrum",
        receipt_hash="0x" + ("11" * 32),
        timestamp=1_765_000_100,
        emitter_address="02" + ("aa" * 32),
        signature=sig_b64,
        functional_evidence=evidence,
    )
    assert (
        _validate_against_subschema(payload_obj.to_execute_msg(), execute_schema, execute_schema)
        == []
    )

    # Violação de disciplina τ falha fechado.
    with pytest.raises(ValueError, match="CONFIRMADO"):
        FunctionalEvidencePayload(
            evidence_digest=evidence_digest,
            provenance="in_memory_simulation",
            tau_label="CONFIRMADO",
            prereg_id="acal-prereg-2026-001",
        )

    # 3. `JunoAnchorRelayer` rejeita `REJECTED_MISSING_PREREG_COMMITMENT` em 1 tentativa (sem retry).
    cfg = JunoRelayerConfig(
        contract_address="juno1contract",
        from_key="arkhe-relayer",
        max_retries=3,
        retry_backoff_seconds=0.1,
    )
    missing_prereg_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=1,
            stdout="",
            stderr=(
                f"execute wasm failed: {REJECTED_MISSING_PREREG_COMMITMENT}: "
                "pré-registro 'acal-prereg-2026-001' ausente"
            ),
        )
    )
    sleep_mock = MagicMock()
    relayer = JunoAnchorRelayer(cfg, runner=missing_prereg_runner, sleep_fn=sleep_mock)
    ok = relayer.anchor_receipt(
        source_chain="arbitrum",
        receipt_hash="0x" + ("11" * 32),
        timestamp=1_765_000_100,
        emitter_address="02" + ("aa" * 32),
        signature=sig_b64,
        functional_evidence=evidence,
    )
    assert ok is False
    assert relayer.last_rejection_code == REJECTED_MISSING_PREREG_COMMITMENT
    assert missing_prereg_runner.call_count == 1
    sleep_mock.assert_not_called()

    # 4. `JunoAnchorRelayer.commit_prereg` envia payload válido em sucesso e não faz retry em rejeição terminal.
    ok_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=0,
            stdout=json.dumps({"code": 0, "txhash": "TX_COMMIT_PREREG_OK"}),
            stderr="",
        )
    )
    ok_relayer = JunoAnchorRelayer(cfg, runner=ok_runner, sleep_fn=MagicMock())
    assert ok_relayer.commit_prereg("acal-prereg-2026-001", protocol_hash, 5) is True
    assert ok_relayer.last_tx_hash == "TX_COMMIT_PREREG_OK"
    sent_cmd = ok_runner.call_args.args[0]
    sent_msg = json.loads(sent_cmd[5])
    assert _validate_against_subschema(sent_msg, execute_schema, execute_schema) == []
    assert sent_msg == commit_msg

    dup_runner = MagicMock(
        return_value=subprocess.CompletedProcess(
            args=["junod"],
            returncode=1,
            stdout="",
            stderr=f"execute wasm failed: {REJECTED_DUPLICATE_PREREG_COMMITMENT}: já comprometido",
        )
    )
    dup_sleep = MagicMock()
    dup_relayer = JunoAnchorRelayer(cfg, runner=dup_runner, sleep_fn=dup_sleep)
    assert dup_relayer.commit_prereg("acal-prereg-2026-001", protocol_hash, 5) is False
    assert dup_relayer.last_rejection_code == REJECTED_DUPLICATE_PREREG_COMMITMENT
    assert dup_runner.call_count == 1
    dup_sleep.assert_not_called()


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


def test_f01_nfc_jcs_closed_trust_schema_and_nan_rejection_fail_closed() -> None:
    """Teste consumidor AACA/F0.1: paridade NFC/JCS, schema fechado de confiança e rejeição fail-closed de NaN/Inf."""
    from arkhe_juno_relayer.cli import build_purge_ledger_receipt_payload
    from arkhe_juno_relayer.juno_skill_mcp import (
        canonical_jcs_bytes,
        compute_skill_hash,
        compute_skill_id,
    )
    from arkhe_juno_relayer.ledger import RelayerLedgerPurgeReceipt
    from arkhe_juno_relayer.transport import JunoReceiptAnchorClient
    from arkhe_juno_relayer.trust import (
        ALLOWED_GMP_PROFILE_KEYS,
        ALLOWED_ROOT_KEYS,
        ALLOWED_TARGET_NETWORK_KEYS,
        ALLOWED_THRESHOLD_KEYS,
        ALLOWED_TRUST_STATUSES,
        FORBIDDEN_PLACEHOLDER_MARKERS,
    )

    # (a) Paridade NFC vs NFD em compute_skill_id, compute_skill_hash e build_purge_ledger_receipt_payload,
    #     ordenação UTF-16-BE em canonical_jcs_bytes e rejeição fail-closed de colisão de chaves NFC.
    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    assert nfc != nfd

    assert compute_skill_id(nfc) == compute_skill_id(nfd)
    assert compute_skill_hash(nfc) == compute_skill_hash(nfd)
    assert compute_skill_hash({"chave": nfc, nfc: 1}) == compute_skill_hash({"chave": nfd, nfd: 1})

    # Ordenação UTF-16-BE (RFC 8785 §3.2.3): U+10000 (0xD800 0xDC00) precede U+E000 (0xE000).
    utf16_bytes = canonical_jcs_bytes({"\ue000": 1, "\U00010000": 2})
    assert utf16_bytes.index("\U00010000".encode()) < utf16_bytes.index("\ue000".encode())

    # Colisão de chaves após normalização NFC deve falhar fechado.
    with pytest.raises(ValueError, match="NFC"):
        canonical_jcs_bytes({nfc: 1, nfd: 2})
    with pytest.raises(ValueError, match="NFC"):
        compute_skill_hash({nfc: 1, nfd: 2})

    purge_receipt = RelayerLedgerPurgeReceipt(
        purged_effects=3,
        preserved_non_terminal=1,
        cutoff_epoch=1_765_000_000.0,
        executed_at_epoch=1_765_003_600.0,
        max_age_seconds=3600.0,
    )
    purge_nfc = build_purge_ledger_receipt_payload(
        ledger_path=f"/tmp/{nfc}.db",
        receipt=purge_receipt,
    )
    purge_nfd = build_purge_ledger_receipt_payload(
        ledger_path=f"/tmp/{nfd}.db",
        receipt=purge_receipt,
    )
    assert purge_nfc["receipt_digest"] == purge_nfd["receipt_digest"]

    # (b) Validação fail-closed do schema fechado em validate_trust_declaration.
    schema_path = _resolve_arkhe_chain_receipt_anchor_dir() / "axelar-trust-declaration.schema.json"
    trust_schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert ALLOWED_ROOT_KEYS == frozenset(trust_schema["properties"].keys())
    assert ALLOWED_GMP_PROFILE_KEYS == frozenset(
        trust_schema["properties"]["axelar_gmp_profile"]["properties"].keys()
    )
    assert ALLOWED_THRESHOLD_KEYS == frozenset(
        trust_schema["properties"]["axelar_gmp_profile"]["properties"]["threshold"][
            "properties"
        ].keys()
    )
    assert ALLOWED_TARGET_NETWORK_KEYS == frozenset(
        trust_schema["properties"]["target_network"]["properties"].keys()
    )
    assert ALLOWED_TRUST_STATUSES == frozenset(
        trust_schema["properties"]["axelar_gmp_profile"]["properties"]["status"]["enum"]
    )
    assert set(FORBIDDEN_PLACEHOLDER_MARKERS) >= {"PLACEHOLDER_TODO", "TODO", "TBD"}

    base_manifest = _load_canonical_axelar_manifest()

    # Chaves desconhecidas em raiz / axelar_gmp_profile / threshold / target_network.
    for mutator in (
        lambda m: m.__setitem__("unexpected_root_key", "x"),
        lambda m: m["axelar_gmp_profile"].__setitem__("unexpected_profile_key", "x"),
        lambda m: m["axelar_gmp_profile"]["threshold"].__setitem__("unexpected_threshold_key", 1),
        lambda m: m["target_network"].__setitem__("unexpected_target_key", "x"),
        # Ausência de testnet_chain_id e mainnet_chain_id.
        lambda m: m["target_network"].pop("testnet_chain_id"),
        lambda m: m["target_network"].pop("mainnet_chain_id"),
        # status fora de {"inactive_until_governance_activation", "active"}.
        lambda m: m["axelar_gmp_profile"].__setitem__("status", "pending_review"),
        lambda m: m["axelar_gmp_profile"].__setitem__("status", ""),
        lambda m: m["axelar_gmp_profile"].__setitem__("status", None),
        # Placeholders proibidos (PLACEHOLDER_TODO, TODO, TBD).
        lambda m: m.__setitem__(
            "direct_relayer_trust_assumption",
            "Assunção temporária PLACEHOLDER_TODO aguardando auditoria.",
        ),
        lambda m: m.__setitem__(
            "direct_relayer_trust_assumption",
            "Assunção temporária TODO aguardando auditoria final.",
        ),
        lambda m: m["axelar_gmp_profile"]["activation_procedure"].__setitem__(
            0, "TBD: definir endereço do contrato receptor Axelar GMP"
        ),
    ):
        mutated = copy.deepcopy(base_manifest)
        mutator(mutated)
        res = validate_trust_declaration(mutated)
        assert res.valid is False
        assert res.reason_code == REJECTED_INVALID_TRUST_DECLARATION

    # (c) Rejeição fail-closed (ValueError) para NaN e Inf nas fronteiras de serialização JSON.
    cfg = JunoRelayerConfig(contract_address="juno1contract", from_key="arkhe-relayer")
    client = JunoReceiptAnchorClient(
        lcd_url="https://lcd.uni.junonetwork.io",
        rpc_url="https://rpc.uni.junonetwork.io",
        contract_address="juno1contract",
        runner=MagicMock(),
        http_get=MagicMock(),
    )
    sig_bytes = b"\x22" * 64

    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            canonical_jcs_bytes({"metric": non_finite})

        with pytest.raises(ValueError):
            build_axelar_gmp_execute_msg(
                source_chain="arbitrum",
                source_address="0x1234567890abcdef1234567890abcdef12345678",
                receipt_hash="0x" + ("11" * 32),
                timestamp=1_765_000_000,
                emitter_address="02" + ("aa" * 32),
                signature=sig_bytes,
                model_id=non_finite,  # type: ignore[arg-type]
            )

        with pytest.raises(ValueError):
            build_junod_execute_cmd(cfg, {"anchor_receipt": {"score": non_finite}})

        with pytest.raises(ValueError):
            build_purge_ledger_receipt_payload(
                ledger_path="/tmp/relayer.db",
                receipt=RelayerLedgerPurgeReceipt(
                    purged_effects=1,
                    preserved_non_terminal=0,
                    cutoff_epoch=non_finite,
                    executed_at_epoch=1_765_003_600.0,
                    max_age_seconds=3600.0,
                ),
            )

        with pytest.raises(ValueError):
            client._submit_via_junod({"anchor_receipt": {"score": non_finite}})

        with pytest.raises(ValueError):
            client.smart_query({"get_receipt": {"score": non_finite}})


def test_f01_strict_json_rejects_duplicate_keys_and_non_finite_across_relayer_boundaries(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor AACA/F0.1: rejeição fail-closed de key smuggling (duplicata/NFC),
    overflow IEEE-754, surrogates UTF-8, normalização NFC e guarda AST em `juno_skill_mcp.py`.
    """
    import ast
    import inspect
    import io
    import subprocess

    import arkhe_juno_relayer.juno_skill_codec as codec_mod
    import arkhe_juno_relayer.juno_skill_mcp as mcp_mod
    import arkhe_juno_relayer.transport as transport_mod
    import httpx
    from arkhe_juno_relayer import cli, strict_json_loads
    from arkhe_juno_relayer.errors import REJECTED_INVALID_INPUT
    from arkhe_juno_relayer.juno_skill_mcp import (
        HttpEvmRpcTransport,
        HttpMcpTransport,
        canonical_jcs_bytes,
    )
    from arkhe_juno_relayer.transport import JunoReceiptAnchorClient
    from arkhe_juno_relayer.uni7_client import Uni7QueryError, UrllibUni7HttpTransport
    from arkhe_juno_relayer.watcher import _evm_json_rpc, _evm_json_rpc_batch

    nfc = "caf\u00e9"
    nfd = "cafe\u0301"
    assert nfc != nfd

    # Guarda AST: a chamada única `json.loads` em `juno_skill_codec.py` deve exigir
    # `object_pairs_hook`, `parse_constant` e `parse_float`, e `juno_skill_mcp.py`
    # não deve invocar `json.loads` diretamente.
    def _find_json_loads_calls(module: object) -> list[ast.Call]:
        source = Path(inspect.getsourcefile(module) or "").read_text(encoding="utf-8")
        tree = ast.parse(source)
        return [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "json"
            and node.func.attr == "loads"
        ]

    codec_json_loads_calls = _find_json_loads_calls(codec_mod)
    assert len(codec_json_loads_calls) == 1
    loads_kwargs = {kw.arg for kw in codec_json_loads_calls[0].keywords if kw.arg is not None}
    assert {"object_pairs_hook", "parse_constant", "parse_float"} <= loads_kwargs
    assert _find_json_loads_calls(mcp_mod) == []

    # Validação direta da fronteira centralizada `strict_json_loads`.
    assert strict_json_loads('{"ok": true}') == {"ok": True}
    assert strict_json_loads(b'{"ok": 1}') == {"ok": 1}
    assert strict_json_loads('{"cafe\u0301": "a\u0301"}') == {"caf\u00e9": "\u00e1"}
    assert strict_json_loads('{"cafe\\u0301": ["a\\u0301", {"e\\u0301": "o\\u0303"}]}') == {
        "caf\u00e9": ["\u00e1", {"\u00e9": "\u00f5"}]
    }
    assert strict_json_loads('{"emoji": "\\ud83d\\ude00"}') == {"emoji": "\U0001f600"}
    for bad_json in (
        '{"a": 1, "a": 2}',
        '{"nested": {"k": 1, "k": 2}}',
        f'{{"{nfc}": 1, "{nfd}": 2}}',
        '{"score": NaN}',
        '{"score": Infinity}',
        '{"score": -Infinity}',
        '{"score": 1e309}',
        '{"score": -1e309}',
        '{"k": "\ud800"}',
        '{"k": "\\ud800"}',
        '{"\\ud800": 1}',
        '{"text": "\\udfff"}',
        '{"nested": ["\\ud800"]}',
        b'{"score": 1e309}',
        b'{"text": "\\ud800"}',
    ):
        with pytest.raises(json.JSONDecodeError):
            strict_json_loads(bad_json)

    # `canonical_jcs_bytes` também rejeita lone surrogates em chaves e valores.
    for surrogate_payload in ({"k": "\ud800"}, {"\ud800": "v"}):
        with pytest.raises(ValueError):
            canonical_jcs_bytes(surrogate_payload)

    # (a) `cli.run_cli(["verify", "--manifest", ..., "--json"])` deve retornar código de saída
    #     não-zero e `REJECTED_INVALID_INPUT` para chave duplicada (`validator_set_size` ou `status`),
    #     literal `NaN`, overflow IEEE-754 (`1e309`/`-1e309`) ou *lone surrogate* (`\ud800`).
    base_manifest = _load_canonical_axelar_manifest()
    base_manifest_json = json.dumps(base_manifest)

    dup_validator_manifest = base_manifest_json.replace(
        '"validator_set_size": 50',
        '"validator_set_size": 1, "validator_set_size": 50',
        1,
    )
    assert '"validator_set_size": 1, "validator_set_size": 50' in dup_validator_manifest

    dup_status_manifest = base_manifest_json.replace(
        '"status": "inactive_until_governance_activation"',
        '"status": "PLACEHOLDER_TODO", "status": "inactive_until_governance_activation"',
        1,
    )
    assert '"status": "PLACEHOLDER_TODO", "status":' in dup_status_manifest

    nan_manifest = base_manifest_json.replace(
        '"validator_set_size": 50',
        '"validator_set_size": NaN',
        1,
    )

    overflow_pos_manifest = base_manifest_json.replace(
        '"validator_set_size": 50',
        '"validator_set_size": 1e309',
        1,
    )
    overflow_neg_manifest = base_manifest_json.replace(
        '"validator_set_size": 50',
        '"validator_set_size": -1e309',
        1,
    )
    surrogate_manifest = base_manifest_json.replace(
        '"status": "inactive_until_governance_activation"',
        '"status": "inactive_\\ud800_activation"',
        1,
    )

    for idx, poisoned_manifest in enumerate(
        (
            dup_validator_manifest,
            dup_status_manifest,
            nan_manifest,
            overflow_pos_manifest,
            overflow_neg_manifest,
            surrogate_manifest,
        )
    ):
        manifest_file = tmp_path / f"poisoned-manifest-{idx}.json"
        manifest_file.write_text(poisoned_manifest, encoding="utf-8")
        rc = cli.run_cli(["verify", "--manifest", str(manifest_file), "--json"])
        captured = capsys.readouterr()
        assert rc != 0
        envelope = json.loads(captured.out)
        assert envelope["ok"] is False
        assert envelope["error"]["code"] == REJECTED_INVALID_INPUT

    # (b) `_parse_functional_evidence_arg` rejeita chave duplicada (`evidence_digest`),
    #     colisão NFC, overflow IEEE-754 (`1e309`/`-1e309`) e *lone surrogate* (`\ud800`).
    dup_evidence = (
        '{"evidence_digest": "'
        + ("00" * 32)
        + '", "evidence_digest": "'
        + ("11" * 32)
        + '", "provenance": "ablation_v1", "tau_label": "tau_calibrated", "prereg_id": "prereg-1"}'
    )
    with pytest.raises(ValueError):
        cli._parse_functional_evidence_arg(dup_evidence)

    nfc_collision_evidence = (
        f'{{"{nfc}": "a", "{nfd}": "b", "evidence_digest": "'
        + ("11" * 32)
        + '", "provenance": "ablation_v1", "tau_label": "tau_calibrated", "prereg_id": "prereg-1"}'
    )
    with pytest.raises(ValueError):
        cli._parse_functional_evidence_arg(nfc_collision_evidence)

    for poisoned_evidence in (
        '{"evidence_digest": "'
        + ("11" * 32)
        + '", "provenance": "ablation_v1", "tau_label": "tau_calibrated", "prereg_id": 1e309}',
        '{"evidence_digest": "'
        + ("11" * 32)
        + '", "provenance": "ablation_v1", "tau_label": "tau_calibrated", "prereg_id": -1e309}',
        '{"evidence_digest": "'
        + ("11" * 32)
        + '", "provenance": "ablation_v1", "tau_label": "tau_calibrated", "prereg_id": "prereg-\\ud800"}',
        '{"evidence_digest": "'
        + ("11" * 32)
        + '", "provenance": "ablation_v1", "tau_label": "tau_calibrated", "prereg_id": "prereg-\ud800"}',
    ):
        with pytest.raises(ValueError) as exc_info:
            cli._parse_functional_evidence_arg(poisoned_evidence)
        assert isinstance(exc_info.value.__cause__, json.JSONDecodeError)

    # (c) `_evm_json_rpc`, `_evm_json_rpc_batch`, `HttpMcpTransport.call_tool` e
    #     `HttpEvmRpcTransport.eth_call` rejeitam `float("nan")`/`float("inf")` com `ValueError`.
    dummy_httpx = httpx.Client(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, text="{}"))
    )
    mcp_transport = HttpMcpTransport("https://mcp.example.com", client=dummy_httpx)
    evm_transport = HttpEvmRpcTransport("https://rpc.example.com", client=dummy_httpx)
    try:
        for non_finite in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(ValueError):
                _evm_json_rpc(
                    "https://rpc.example.com",
                    "eth_call",
                    [{"score": non_finite}],
                    client=dummy_httpx,
                )
            with pytest.raises(ValueError):
                _evm_json_rpc_batch(
                    "https://rpc.example.com",
                    [("eth_call", [{"score": non_finite}])],
                    client=dummy_httpx,
                )
            with pytest.raises(ValueError):
                mcp_transport.call_tool("get_skill", {"score": non_finite})
            with pytest.raises(ValueError):
                evm_transport.eth_call(
                    "0x1234567890abcdef1234567890abcdef12345678",
                    non_finite,  # type: ignore[arg-type]
                )
    finally:
        dummy_httpx.close()

    # (d) `UrllibUni7HttpTransport.get_json` e `JunoReceiptAnchorClient` rejeitam respostas com
    #     chaves duplicadas ou `NaN`.
    for bad_body in ('{"data": {"a": 1, "a": 2}}', '{"data": {"score": NaN}}'):
        uni7_httpx = httpx.Client(
            transport=httpx.MockTransport(
                lambda _req, payload=bad_body: httpx.Response(200, text=payload)
            )
        )
        uni7_transport = UrllibUni7HttpTransport(client=uni7_httpx)
        try:
            with pytest.raises(Uni7QueryError):
                uni7_transport.get_json("https://lcd.uni.junonetwork.io/test", 5.0)
        finally:
            uni7_httpx.close()

        class _FakeUrllibResponse:
            status = 200

            def __init__(self, body: bytes) -> None:
                self._buf = io.BytesIO(body)

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

            def __enter__(self) -> _FakeUrllibResponse:
                return self

            def __exit__(self, *_exc: object) -> None:
                return None

        monkeypatch.setattr(
            transport_mod._NO_REDIRECT_OPENER,
            "open",
            lambda _req, timeout=None, body=bad_body.encode("utf-8"): _FakeUrllibResponse(body),
        )
        with pytest.raises(ValueError):
            JunoReceiptAnchorClient._default_http_get("https://lcd.uni.junonetwork.io/test", 5.0)

        poisoned_runner = MagicMock(
            return_value=subprocess.CompletedProcess(
                args=["junod"],
                returncode=0,
                stdout=bad_body,
                stderr="",
            )
        )
        anchor_client = JunoReceiptAnchorClient(
            lcd_url="https://lcd.uni.junonetwork.io",
            rpc_url="https://rpc.uni.junonetwork.io",
            contract_address="juno1contract",
            runner=poisoned_runner,
            http_get=MagicMock(),
        )
        with pytest.raises(ValueError):
            anchor_client._submit_via_junod({"anchor_receipt": {}})
