"""Teste de contrato parametrizado provando paridade entre dublê unitário e bytecode Solidity real.

Executa `computeSigningDigest` e `evaluateProposalWithCompliance` contra `LocalAnvilActionGateNode`
e contra o bytecode canônico `AgiN1GateFacade.sol` de `rafael-arkhe/arkhe-chain` em Anvil real,
verificando identidade bit-a-bit de seletores, digest, 18 campos de `SealedReceipt` e `receiptHash`.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Any

import pytest
from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.propose import (
    build_default_compliance_context,
    decode_facade_decision,
    encode_compute_signing_digest_calldata,
    encode_evaluate_proposal_with_compliance_calldata,
    load_action_gate_abi,
    private_key_to_address,
    sign_digest_secp256k1,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_SAFETY_VETO,
    ZERO_BYTES32,
)

from tests.helpers.real_anvil import (
    ANVIL_ACCOUNT0_PRIVATE_KEY,
    RealAnvilEnvironment,
    record_signed_safety_veto,
    start_real_anvil_environment,
)
from tests.unit.fakes.anvil_double import (
    LocalAnvilActionGateNode,
    serve_local_anvil_double,
)


def _json_rpc(rpc_url: str, method: str, params: list[Any]) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        separators=(",", ":"),
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body and body["error"] is not None:
        raise RuntimeError(f"Erro JSON-RPC em {method}: {body['error']}")
    return body.get("result")


@pytest.fixture(scope="module")
def real_anvil_env() -> RealAnvilEnvironment:
    with start_real_anvil_environment() as env:
        yield env


@pytest.fixture(scope="module")
def parity_backends(real_anvil_env: RealAnvilEnvironment) -> dict[str, dict[str, Any]]:
    double_node = LocalAnvilActionGateNode(
        gate_address=real_anvil_env.gate_address,
        safety_plane_address=real_anvil_env.safety_plane_address,
    )
    indet_double_node = LocalAnvilActionGateNode(
        gate_address=real_anvil_env.indeterminate_gate_address,
        safety_plane_address=real_anvil_env.safety_plane_address,
        safety_plane_unavailable=True,
    )
    with (
        serve_local_anvil_double(double_node) as (_, double_url),
        serve_local_anvil_double(indet_double_node) as (_, indet_url),
    ):
        yield {
            "real_anvil": {
                "rpc_url": real_anvil_env.rpc_url,
                "gate_address": real_anvil_env.gate_address,
                "safety_plane_address": real_anvil_env.safety_plane_address,
                "indeterminate_rpc_url": real_anvil_env.rpc_url,
                "indeterminate_gate_address": real_anvil_env.indeterminate_gate_address,
                "double_node": None,
            },
            "unit_double": {
                "rpc_url": double_url,
                "gate_address": real_anvil_env.gate_address,
                "safety_plane_address": real_anvil_env.safety_plane_address,
                "indeterminate_rpc_url": indet_url,
                "indeterminate_gate_address": real_anvil_env.indeterminate_gate_address,
                "double_node": double_node,
            },
        }


@pytest.mark.anvil_integration
@pytest.mark.parametrize(
    ("scenario", "expected_approved", "expected_code", "tamper_sig", "record_signed_veto"),
    [
        ("approved", True, REASON_APPROVED, False, False),
        ("rejected_safety_veto", False, REASON_REJECTED_COMPLIANCE_VIOLATION, False, False),
        ("approved", False, REASON_SAFETY_VETO, False, True),
        ("rejected_policy", False, REASON_REJECTED_POLICY_VIOLATION, False, False),
        ("rejected_evidence", False, REASON_REJECTED_INSUFFICIENT_EVIDENCE, False, False),
        ("rejected_invalid_signature", False, REASON_REJECTED_INVALID_SIGNATURE, True, False),
        ("indeterminate", False, REASON_REJECTED_INDETERMINATE, False, False),
    ],
)
def test_compute_signing_digest_and_evaluate_parity(
    parity_backends: dict[str, dict[str, Any]],
    scenario: str,
    expected_approved: bool,
    expected_code: str,
    tamper_sig: bool,
    record_signed_veto: bool,
) -> None:
    """Prova paridade exata entre `LocalAnvilActionGateNode` e bytecode `AgiN1GateFacade` real em Anvil."""
    abi_bundle = load_action_gate_abi()
    digest_sel = abi_bundle["selectors"]["computeSigningDigest"]
    eval_sel = abi_bundle["selectors"]["evaluateProposalWithCompliance"]

    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=909)
    proposal = backend.generate_proposal(scenario)  # type: ignore[arg-type]
    compliance = build_default_compliance_context(proposal)
    nonce = 1

    if record_signed_veto:
        record_signed_safety_veto(
            parity_backends["real_anvil"]["rpc_url"],
            parity_backends["real_anvil"]["safety_plane_address"],
            proposal.proposal_hash,
        )
        parity_backends["unit_double"]["double_node"].record_signed_safety_veto(
            proposal.proposal_hash
        )

    results: dict[str, dict[str, Any]] = {}
    digests: dict[str, str] = {}

    for label, cfg in parity_backends.items():
        if scenario == "indeterminate":
            rpc_url = cfg["indeterminate_rpc_url"]
            gate_addr = cfg["indeterminate_gate_address"]
        else:
            rpc_url = cfg["rpc_url"]
            gate_addr = cfg["gate_address"]

        digest_calldata = encode_compute_signing_digest_calldata(
            proposal, compliance, digest_sel, nonce=nonce, abi_bundle=abi_bundle
        )
        digest_hex = str(
            _json_rpc(rpc_url, "eth_call", [{"to": gate_addr, "data": digest_calldata}, "latest"])
        ).lower()
        digests[label] = digest_hex

        sig = (
            b"\x00" * 65
            if tamper_sig
            else sign_digest_secp256k1(ANVIL_ACCOUNT0_PRIVATE_KEY, digest_hex)
        )
        eval_calldata = encode_evaluate_proposal_with_compliance_calldata(
            proposal, compliance, sig, eval_sel, nonce=nonce
        )
        raw_eval = str(
            _json_rpc(
                rpc_url,
                "eth_call",
                [{"from": signer_addr, "to": gate_addr, "data": eval_calldata}, "latest"],
            )
        )
        decoded = decode_facade_decision(raw_eval)
        assert decoded["approved"] is expected_approved
        assert decoded["reason_code"] == expected_code
        assert decoded["decision_code"] == expected_code
        if expected_code in (REASON_SAFETY_VETO, REASON_REJECTED_COMPLIANCE_VIOLATION):
            assert decoded["safety_veto_hash"] != ZERO_BYTES32
        results[label] = decoded

    # Paridade bit-a-bit entre dublê unitário e contrato Solidity real em Anvil.
    assert digests["unit_double"] == digests["real_anvil"]
    assert results["unit_double"] == results["real_anvil"]
