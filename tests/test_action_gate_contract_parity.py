"""Teste de contrato parametrizado provando paridade entre dublê unitário e bytecode Solidity real.

Executa `computeSigningDigest` e `evaluateProposalWithCompliance` contra `LocalAnvilActionGateNode`
e contra o bytecode canônico `AgiN1GateFacade.sol` de `rafael-arkhe/arkhe-chain` em Anvil real,
verificando identidade bit-a-bit de seletores, digest, 18 campos de `SealedReceipt` e `receiptHash`.
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from agi_core.copilot.facade_adapter import (
    decode_facade_decision,
    encode_facade_compute_signing_digest_calldata,
    encode_facade_evaluate_with_compliance_calldata,
    translate_n1_proposal_to_facade,
)
from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.propose import (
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
    ZERO_BYTES32,
)

from tests.helpers.real_anvil import (
    ANVIL_ACCOUNT0_PRIVATE_KEY,
    DEFAULT_POLICY_ID,
    DEFAULT_POLICY_VERSION,
    RealAnvilEnvironment,
    start_real_anvil_environment,
)
from tests.unit.fakes.anvil_double import (
    CANONICAL_FACADE_ABI_PATH,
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
def parity_backends(real_anvil_env: RealAnvilEnvironment) -> dict[str, dict[str, str]]:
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
                "indeterminate_rpc_url": real_anvil_env.rpc_url,
                "indeterminate_gate_address": real_anvil_env.indeterminate_gate_address,
            },
            "unit_double": {
                "rpc_url": double_url,
                "gate_address": real_anvil_env.gate_address,
                "indeterminate_rpc_url": indet_url,
                "indeterminate_gate_address": real_anvil_env.indeterminate_gate_address,
            },
        }


@pytest.mark.anvil_integration
@pytest.mark.parametrize(
    ("scenario", "expected_approved", "expected_code", "tamper_sig"),
    [
        ("approved", True, REASON_APPROVED, False),
        ("rejected_safety_veto", False, REASON_REJECTED_COMPLIANCE_VIOLATION, False),
        ("rejected_policy", False, REASON_REJECTED_POLICY_VIOLATION, False),
        ("rejected_evidence", False, REASON_REJECTED_INSUFFICIENT_EVIDENCE, False),
        ("rejected_invalid_signature", False, REASON_REJECTED_INVALID_SIGNATURE, True),
        ("indeterminate", False, REASON_REJECTED_INDETERMINATE, False),
    ],
)
def test_compute_signing_digest_and_evaluate_parity(
    parity_backends: dict[str, dict[str, str]],
    scenario: str,
    expected_approved: bool,
    expected_code: str,
    tamper_sig: bool,
) -> None:
    """Prova paridade exata entre `LocalAnvilActionGateNode` e bytecode `AgiN1GateFacade` real em Anvil."""
    abi_bundle = load_action_gate_abi(Path(CANONICAL_FACADE_ABI_PATH))
    digest_sel = abi_bundle["selectors"]["computeSigningDigest"]
    eval_sel = abi_bundle["selectors"]["evaluateProposalWithCompliance"]

    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=909)
    proposal = backend.generate_proposal(scenario)  # type: ignore[arg-type]
    facade_proposal, compliance = translate_n1_proposal_to_facade(
        proposal,
        nonce=1,
        policy_id=DEFAULT_POLICY_ID,
        policy_version=DEFAULT_POLICY_VERSION,
        emit_warning=False,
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

        digest_calldata = encode_facade_compute_signing_digest_calldata(facade_proposal, digest_sel)
        digest_hex = str(
            _json_rpc(rpc_url, "eth_call", [{"to": gate_addr, "data": digest_calldata}, "latest"])
        ).lower()
        digests[label] = digest_hex

        sig = (
            b"\x00" * 65
            if tamper_sig
            else sign_digest_secp256k1(ANVIL_ACCOUNT0_PRIVATE_KEY, digest_hex)
        )
        eval_calldata = encode_facade_evaluate_with_compliance_calldata(
            facade_proposal, compliance, sig, eval_sel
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
        if scenario == "rejected_safety_veto":
            assert decoded["safety_veto_hash"] != ZERO_BYTES32
        results[label] = decoded

    # Paridade bit-a-bit entre dublê unitário e contrato Solidity real em Anvil.
    assert digests["unit_double"] == digests["real_anvil"]
    assert results["unit_double"] == results["real_anvil"]
