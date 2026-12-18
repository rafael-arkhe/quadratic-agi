"""Testes de contrato contra `axelar-trust-declaration.v1.json`, `error.rs` e `msg.rs`."""

from __future__ import annotations

import base64
import copy
import json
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
    JunoRelayerConfig,
    build_anchor_receipt_msg,
    build_axelar_gmp_execute_msg,
    build_junod_execute_cmd,
    classify_fail_closed_rejection,
    validate_axelar_trust_declaration,
    validate_trust_declaration,
)

# Espelho fiel de `rafael-arkhe/arkhe-chain:contracts/cosmwasm/receipt-anchor/axelar-trust-declaration.v1.json`.
CANONICAL_AXELAR_TRUST_DECLARATION_V1: dict[str, Any] = {
    "$schema": "./axelar-trust-declaration.schema.json",
    "schema_version": "1.0.0",
    "contract": "contracts/cosmwasm/receipt-anchor",
    "target_network": {
        "testnet_chain_id": "uni-7",
        "mainnet_chain_id": "juno-1",
        "feepay_wallet_limit": 100,
    },
    "transport_mode": "direct_relayer_with_staged_axelar_gmp",
    "direct_relayer_trust_assumption": (
        "Enquanto o hook Axelar GMP permanecer inativo, o modo de relayer direto depende "
        "de chaves de relayer gerenciadas pelo operador e listadas em allowed_relayers."
    ),
    "axelar_gmp_profile": {
        "status": "inactive_until_governance_activation",
        "validator_set_size": 50,
        "voting_mechanism": "quadratic_voting",
        "threshold": {
            "numerator": 2,
            "denominator": 3,
        },
        "activation_procedure": [
            "ExecuteMsg::UpdateAllowedRelayers com o endereço do contrato receptor Axelar GMP",
            "ExecuteMsg::UpdateAxelarConfig com a configuração da ponte Axelar GMP e declaração de confiança sem migração de estado",
        ],
    },
    "reason_codes": [
        "REJECTED_HIGH_S_SIGNATURE",
        "REJECTED_RATE_LIMIT_EXCEEDED",
        "REJECTED_UNAUTHORIZED_RELAYER",
        "REJECTED_SPONSOR_EXHAUSTED",
        "REJECTED_AXELAR_NOT_CONFIGURED",
    ],
}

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
    manifest = copy.deepcopy(CANONICAL_AXELAR_TRUST_DECLARATION_V1)
    result = validate_trust_declaration(manifest)
    assert result.valid is True
    assert result.reason_code is None
    validate_axelar_trust_declaration(manifest)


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
    manifest = copy.deepcopy(CANONICAL_AXELAR_TRUST_DECLARATION_V1)
    mutator(manifest)
    result = validate_trust_declaration(manifest)
    assert result.valid is False
    assert result.reason_code == REJECTED_INVALID_TRUST_DECLARATION


def test_onchain_get_trust_declaration_response_passes_validation() -> None:
    onchain_response: dict[str, Any] = {
        "trust_declaration": {
            "validator_set_size": 50,
            "voting_model": "quadratic_voting",
            "quorum_numerator": 2,
            "quorum_denominator": 3,
            "axelar_chain_id": "axelar-dojo-1",
        }
    }
    result = validate_trust_declaration(onchain_response)
    assert result.valid is True
    assert result.reason_code is None

    invalid_payloads: list[dict[str, Any]] = [
        {"trust_declaration": None},
        {
            "trust_declaration": {
                **onchain_response["trust_declaration"],
                "validator_set_size": 49,
            }
        },
        {
            "trust_declaration": {
                **onchain_response["trust_declaration"],
                "voting_model": "linear_voting",
            }
        },
        {
            "trust_declaration": {
                **onchain_response["trust_declaration"],
                "quorum_numerator": 1,
            }
        },
        {
            "trust_declaration": {
                **onchain_response["trust_declaration"],
                "quorum_denominator": 2,
            }
        },
        {
            "trust_declaration": {
                **onchain_response["trust_declaration"],
                "axelar_chain_id": "   ",
            }
        },
    ]
    for bad_payload in invalid_payloads:
        bad_res = validate_trust_declaration(bad_payload)
        assert bad_res.valid is False
        assert bad_res.reason_code == REJECTED_INVALID_TRUST_DECLARATION


def test_execute_msg_builders_match_cosmwasm_msg_rs_contract() -> None:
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
    assert direct_msg == {
        "anchor_receipt": {
            "source_chain": "arbitrum",
            "receipt_hash": "0x" + "11" * 32,
            "timestamp": 1_765_000_000,
            "emitter_address": "02" + "aa" * 32,
            "signature": sig_b64,
            "model_id": "0x" + "bb" * 32,
            "chat_seed": "0x" + "cc" * 32,
        }
    }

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
    assert list(gmp_msg.keys()) == ["execute_axelar_gmp"]
    gmp = gmp_msg["execute_axelar_gmp"]
    assert gmp["source_chain"] == "arbitrum"
    assert gmp["source_address"] == "0x1234567890abcdef1234567890abcdef12345678"
    decoded_payload = json.loads(base64.b64decode(gmp["payload"]).decode("utf-8"))
    assert decoded_payload == {
        "receipt_hash": "0x" + "11" * 32,
        "timestamp": 1_765_000_000,
        "emitter_address": "02" + "aa" * 32,
        "signature": sig_b64,
        "model_id": "0x" + "bb" * 32,
        "chat_seed": "0x" + "cc" * 32,
    }
