"""Testes unitários rápidos (Nível 1) do copiloto AGI-N1 sem dependência de Foundry.

Usa exclusivamente o dublê isolado em `tests/unit/fakes/anvil_double.py` (alinhado à ABI
`agi-n1-abi-v1` de 14 campos) para fornecer feedback local imediato em segundos.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from agi_core.copilot.mock_backend import DEFAULT_MODEL_VERSION, MockCopilotBackend
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    build_default_compliance_context,
    encode_compute_signing_digest_calldata,
    load_action_gate_abi,
    private_key_to_address,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INDETERMINATE,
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
    assert len(bundle["abi_sha256"]) == 64
    assert len(bundle["file_sha256"]) == 64
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluateProposalWithCompliance" in bundle["selectors"]
    assert "AgiN1ReceiptSealed" in bundle["event_topics"]


def test_unit_abi_loader_verifies_agi_n1_gate_facade_contract(tmp_path: Path) -> None:
    facade_abi = [
        {
            "type": "function",
            "name": "computeSigningDigest",
            "inputs": [{"name": "proposalHash", "type": "bytes32"}],
            "outputs": [{"name": "", "type": "bytes32"}],
        },
        {
            "type": "function",
            "name": "evaluateProposalWithCompliance",
            "inputs": [
                {"name": "proposalHash", "type": "bytes32"},
                {"name": "complianceHash", "type": "bytes32"},
                {"name": "signature", "type": "bytes"},
            ],
            "outputs": [{"name": "approved", "type": "bool"}],
        },
        {
            "type": "event",
            "name": "AgiN1ReceiptSealed",
            "anonymous": False,
            "inputs": [{"name": "receiptHash", "type": "bytes32", "indexed": True}],
        },
    ]
    canonical = json.dumps(facade_abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    abi_sha256 = hashlib.sha256(canonical).hexdigest()
    abi_payload = (
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contract": "AgiN1GateFacade",
                "abi_sha256": abi_sha256,
                "abi": facade_abi,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    abi_file = tmp_path / "AgiN1GateFacade.json"
    abi_file.write_text(abi_payload, encoding="utf-8")
    file_sha256 = hashlib.sha256(abi_file.read_bytes()).hexdigest()
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contracts": {
                    "AgiN1GateFacade": {
                        "file": "AgiN1GateFacade.json",
                        "abi_sha256": abi_sha256,
                        "file_sha256": file_sha256,
                    }
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    bundle = load_action_gate_abi(abi_file)
    assert bundle["contract"] == "AgiN1GateFacade"
    assert bundle["abi_sha256"] == abi_sha256
    assert "computeSigningDigest" in bundle["selectors"]
    assert "evaluateProposalWithCompliance" in bundle["selectors"]
    assert "AgiN1ReceiptSealed" in bundle["event_topics"]

    incomplete_abi = [
        entry for entry in facade_abi if entry["name"] != "evaluateProposalWithCompliance"
    ]
    incomplete_sha = hashlib.sha256(
        json.dumps(incomplete_abi, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    bad_file = tmp_path / "IncompleteFacade.json"
    bad_file.write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contract": "AgiN1GateFacade",
                "abi_sha256": incomplete_sha,
                "abi": incomplete_abi,
            }
        ),
        encoding="utf-8",
    )
    bad_file_sha256 = hashlib.sha256(bad_file.read_bytes()).hexdigest()
    (tmp_path / "manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "agi-n1-abi-v1",
                "contracts": {
                    "AgiN1GateFacade": {
                        "file": "IncompleteFacade.json",
                        "abi_sha256": incomplete_sha,
                        "file_sha256": bad_file_sha256,
                    }
                },
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="evaluateProposalWithCompliance"):
        load_action_gate_abi(bad_file)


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
    assert approved.receipt.signature_valid is True
    assert approved.receipt.to_dict()["signature_valid"] is True
    assert OnChainReceipt.from_dict(approved.receipt.to_dict()).signature_valid is True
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
    assert veto.receipt.decision_code == REASON_REJECTED_COMPLIANCE_VIOLATION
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
    assert outcome.receipt.signature_valid is False
    assert outcome.receipt.to_dict()["signature_valid"] is False
    assert outcome.receipt.decision_code == REASON_REJECTED_INDETERMINATE
    assert outcome.forwarded_to_attendant is False
    assert outcome.human_decision is None


def test_unit_compute_signing_digest_calldata_encodes_proposal_and_compliance() -> None:
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=33)
    proposal = backend.generate_proposal("approved")
    compliance = build_default_compliance_context(proposal)
    selector = load_action_gate_abi()["selectors"]["computeSigningDigest"]

    calldata_hex = encode_compute_signing_digest_calldata(proposal, compliance, selector, nonce=1)
    calldata = bytes.fromhex(calldata_hex[2:])
    assert calldata[:4] == selector
    body = calldata[4:]
    # Cabeçalho ABI: 1 offset de Proposal + 7 palavras estáticas de ComplianceContext = 8 * 32 bytes.
    assert len(body) >= 8 * 32
    prop_offset = int.from_bytes(body[:32], "big")
    assert prop_offset == 8 * 32
    assert "0x" + body[32:64].hex() == compliance.consent_scope
    assert "0x" + body[64:96].hex() == compliance.pii_commitment
    assert "0x" + body[96:128].hex() == compliance.regulatory_trail_hash
    assert (int.from_bytes(body[128:160], "big") != 0) is compliance.pii_exposed
    assert (int.from_bytes(body[160:192], "big") != 0) is compliance.pii_sanitized
    assert (int.from_bytes(body[192:224], "big") != 0) is compliance.decree13135_human_oversight
    assert (int.from_bytes(body[224:256], "big") != 0) is compliance.lgpd_anonymization_opinion


def test_unit_anvil_double_rejects_single_tuple_compute_signing_digest_calldata() -> None:
    from agi_core.copilot.propose import encode_proposal_tuple, encode_tuple

    from tests.unit.fakes.anvil_double import LocalAnvilActionGateNode

    node = LocalAnvilActionGateNode()
    signer_addr = private_key_to_address(UNIT_TEST_PK)
    proposal = MockCopilotBackend(signer_address=signer_addr, seed=44).generate_proposal("approved")
    legacy_single_tuple = (
        "0x"
        + (
            node.compute_digest_selector + encode_tuple([(True, encode_proposal_tuple(proposal))])
        ).hex()
    )
    with pytest.raises(ValueError, match="tupla única rejeitada"):
        node.handle_rpc("eth_call", [{"to": GATE_ADDRESS, "data": legacy_single_tuple}, "latest"])
