"""Testes unitários rápidos (Nível 1) do copiloto AGI-N1 sem dependência de Foundry.

Usa exclusivamente o dublê isolado em `tests/unit/fakes/anvil_double.py` (alinhado à ABI
`agi-n1-abi-v1` de 14 campos) para fornecer feedback local imediato em segundos.
"""

from __future__ import annotations

import pytest
from agi_core.copilot.mock_backend import DEFAULT_MODEL_VERSION, MockCopilotBackend
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    load_action_gate_abi,
    private_key_to_address,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_SAFETY_VETO,
    ZERO_BYTES32,
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
)

from tests.unit.fakes.anvil_double import GATE_ADDRESS, serve_local_anvil_double

UNIT_TEST_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"


@pytest.fixture()
def unit_double_rpc() -> str:
    with serve_local_anvil_double() as (_, rpc_url):
        yield rpc_url


def test_unit_abi_loader_verifies_agi_n1_v1_manifest() -> None:
    bundle = load_action_gate_abi()
    assert bundle["schema_version"] == "agi-n1-abi-v1"
    assert bundle["contract"] == "AgiN1GateFacade"
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluateProposal" in bundle["selectors"]
    assert "AgiN1ReceiptSealed" in bundle["event_topics"]
    assert len(bundle["abi_sha256"]) == 64
    assert len(bundle["file_sha256"]) == 64


def test_unit_client_fail_closed_routing_and_14_field_receipt(unit_double_rpc: str) -> None:
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=11)
    client = ActionGateCopilotClient(
        rpc_url=unit_double_rpc,
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
    )

    def attendant(prop: N1Proposal, rec: OnChainReceipt) -> HumanDecision:
        return HumanDecision(
            decision_id=f"hd-unit-{prop.proposal_id}",
            proposal_id=prop.proposal_id,
            receipt_hash=rec.receipt_hash,
            attendant_id="attendant-unit-01",
            accepted=True,
            rationale_code="UNIT_APPROVED",
        )

    approved = client.propose_and_deliver(
        backend.generate_proposal("approved"), attendant_callback=attendant
    )
    assert approved.receipt.approved is True
    assert approved.receipt.decision_code == REASON_APPROVED
    assert approved.receipt.model_version == DEFAULT_MODEL_VERSION
    assert approved.receipt.pii_commitment != ZERO_BYTES32
    assert approved.receipt.regulatory_trail_hash != ZERO_BYTES32
    assert approved.receipt.pinned_model_id != ZERO_BYTES32
    assert approved.forwarded_to_attendant is True

    veto = client.propose_and_deliver(
        backend.generate_proposal("rejected_safety_veto"), attendant_callback=attendant
    )
    assert veto.receipt.approved is False
    assert veto.receipt.decision_code == REASON_REJECTED_SAFETY_VETO
    assert veto.forwarded_to_attendant is False
    assert veto.human_decision is None


def test_unit_unreachable_rpc_fails_closed_indeterminate() -> None:
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=22)
    client = ActionGateCopilotClient(
        rpc_url="http://127.0.0.1:1",
        gate_address=GATE_ADDRESS,
        private_key=UNIT_TEST_PK,
        timeout_secs=0.2,
    )
    outcome = client.propose_and_deliver(backend.generate_proposal("approved"))
    assert outcome.receipt.approved is False
    assert outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert outcome.forwarded_to_attendant is False
    assert outcome.human_decision is None
