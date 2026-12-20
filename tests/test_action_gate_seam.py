"""Testes de costura de `ActionGateCopilotClient` e `scripts/verify_proposal_receipt.py` contra Anvil real.

Valida o consumidor real (`ActionGateCopilotClient` via `facade_adapter.py`) e o verificador
isolado (`scripts/verify_proposal_receipt.py`) diretamente contra o RPC do Anvil executando
o bytecode canônico `AgiN1GateFacade` de `rafael-arkhe/arkhe-chain`.
"""

from __future__ import annotations

import json
import subprocess
import sys
import warnings
from pathlib import Path

import pytest
from agi_core.copilot.mock_backend import (
    DEFAULT_MODEL_NAME,
    DEFAULT_MODEL_VERSION,
    MockCopilotBackend,
)
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    _json_rpc,
    encode_tuple,
    private_key_to_address,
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
from agi_core.receipt_kernel import keccak256
from agi_n1_stages.model_registry import ModelVersionRegistryClient

from tests.helpers.real_anvil import (
    ANVIL_ACCOUNT0_PRIVATE_KEY,
    RealAnvilEnvironment,
    record_signed_safety_veto,
    start_real_anvil_environment,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_proposal_receipt.py"


@pytest.fixture(scope="module")
def real_anvil_env() -> RealAnvilEnvironment:
    with start_real_anvil_environment() as env:
        yield env


@pytest.mark.anvil_integration
def test_client_seam_against_real_anvil_all_gates(real_anvil_env: RealAnvilEnvironment) -> None:
    """Valida a costura completa de `ActionGateCopilotClient` contra o `AgiN1GateFacade` real."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=707)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    # Verifica paridade de ModelVersionRegistryClient.compute_model_id contra ModelRegistry.computeModelId on-chain.
    def _enc_str(s: str) -> bytes:
        raw = s.encode("utf-8")
        rem = len(raw) % 32
        padded = raw if rem == 0 else raw + (b"\x00" * (32 - rem))
        return len(raw).to_bytes(32, "big") + padded

    selector = keccak256(b"computeModelId(string,string)")[:4]
    calldata = (
        "0x"
        + (
            selector
            + encode_tuple(
                [(True, _enc_str(DEFAULT_MODEL_NAME)), (True, _enc_str(DEFAULT_MODEL_VERSION))]
            )
        ).hex()
    )
    onchain_model_id = str(
        _json_rpc(
            real_anvil_env.rpc_url,
            "eth_call",
            [{"to": real_anvil_env.model_registry_address, "data": calldata}, "latest"],
        )
    ).lower()
    local_model_id = ModelVersionRegistryClient.compute_model_id(
        DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION
    )
    assert local_model_id == onchain_model_id

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", DeprecationWarning)
        approved = client.submit_proposal(backend.generate_proposal("approved"))
    assert any(issubclass(w.category, DeprecationWarning) for w in caught), (
        "Adaptador temporário deve emitir DeprecationWarning explícito"
    )
    assert approved.approved is True
    assert approved.decision_code == REASON_APPROVED
    assert approved.model_version == DEFAULT_MODEL_VERSION
    assert approved.model_id == onchain_model_id
    assert approved.receipt_hash != ZERO_BYTES32
    assert approved.pii_commitment != ZERO_BYTES32
    assert approved.regulatory_trail_hash != ZERO_BYTES32
    assert approved.pinned_model_id != ZERO_BYTES32

    # Valida também o modo direto `evaluateProposal` (sem conformidade M6 estendida).
    approved_base = client.submit_proposal(
        backend.generate_proposal("approved"), enforce_compliance=False
    )
    assert approved_base.approved is True
    assert approved_base.decision_code == REASON_APPROVED
    assert approved_base.receipt_hash != ZERO_BYTES32

    compliance_veto = client.submit_proposal(backend.generate_proposal("rejected_safety_veto"))
    assert compliance_veto.approved is False
    assert compliance_veto.decision_code == REASON_REJECTED_COMPLIANCE_VIOLATION
    assert compliance_veto.safety_plane_decision.approved is False
    assert compliance_veto.safety_plane_decision.veto_hash != ZERO_BYTES32

    vetoed_proposal = backend.generate_proposal("approved")
    record_signed_safety_veto(
        real_anvil_env.rpc_url,
        real_anvil_env.safety_plane_address,
        vetoed_proposal.proposal_hash,
    )
    signed_veto = client.submit_proposal(vetoed_proposal)
    assert signed_veto.approved is False
    assert signed_veto.decision_code == REASON_SAFETY_VETO
    assert signed_veto.safety_plane_decision.approved is False
    assert signed_veto.safety_plane_decision.veto_hash != ZERO_BYTES32

    policy = client.submit_proposal(backend.generate_proposal("rejected_policy"))
    assert policy.approved is False
    assert policy.decision_code == REASON_REJECTED_POLICY_VIOLATION

    evidence = client.submit_proposal(backend.generate_proposal("rejected_evidence"))
    assert evidence.approved is False
    assert evidence.decision_code == REASON_REJECTED_INSUFFICIENT_EVIDENCE

    bad_sig = client.submit_proposal(
        backend.generate_proposal("rejected_invalid_signature"),
        override_signature=b"\x00" * 65,
    )
    assert bad_sig.approved is False
    assert bad_sig.decision_code == REASON_REJECTED_INVALID_SIGNATURE

    # Rota fail-closed real: SafetyPlane sem bytecode retorna REJECTED_INDETERMINATE.
    indet_client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.indeterminate_gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )
    indeterminate = indet_client.submit_proposal(backend.generate_proposal("indeterminate"))
    assert indeterminate.approved is False
    assert indeterminate.decision_code == REASON_REJECTED_INDETERMINATE


@pytest.mark.anvil_integration
def test_verifier_seam_against_real_anvil_and_tamper_rejection(
    real_anvil_env: RealAnvilEnvironment, tmp_path: Path
) -> None:
    """Valida `scripts/verify_proposal_receipt.py` contra logs reais `AgiN1ReceiptSealed` de `AgiN1GateFacade`."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=808)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    approved_receipt = {
        **client.submit_proposal(backend.generate_proposal("approved")).to_dict(),
        "signature_valid": True,
    }
    veto_receipt = {
        **client.submit_proposal(backend.generate_proposal("rejected_safety_veto")).to_dict(),
        "signature_valid": True,
    }

    signed_veto_proposal = backend.generate_proposal("approved")
    record_signed_safety_veto(
        real_anvil_env.rpc_url,
        real_anvil_env.safety_plane_address,
        signed_veto_proposal.proposal_hash,
    )
    signed_veto_receipt = {
        **client.submit_proposal(signed_veto_proposal).to_dict(),
        "signature_valid": True,
    }

    for name, receipt in (
        ("approved", approved_receipt),
        ("compliance_veto", veto_receipt),
        ("signed_safety_veto", signed_veto_receipt),
    ):
        receipt_path = tmp_path / f"seam_{name}.json"
        receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(receipt_path),
                "--rpc-url",
                real_anvil_env.rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"Verificador falhou para {name}: {proc.stdout}\n{proc.stderr}"
        assert "agi_core.copilot_loaded=False" in proc.stdout

    # Qualquer adulteração nos 19 campos (incluindo proposal_hash, model_id e conformidade) deve ser rejeitada.
    tamper_patches = [
        ("receipt_hash", {"receipt_hash": "0x" + ("11" * 32)}),
        ("proposal_hash", {"proposal_hash": "0x" + ("12" * 32)}),
        ("model_id", {"model_id": "0x" + ("13" * 32)}),
        ("pii_commitment", {"pii_commitment": "0x" + ("22" * 32)}),
        ("regulatory_trail_hash", {"regulatory_trail_hash": "0x" + ("33" * 32)}),
        ("pinned_model_id", {"pinned_model_id": "0x" + ("44" * 32)}),
        ("consent_scope", {"consent_scope": "0x" + ("55" * 32)}),
        ("missing_signature_valid", {"signature_valid": None}),
    ]
    for label, patch in tamper_patches:
        tampered = dict(approved_receipt)
        if label == "missing_signature_valid":
            tampered.pop("signature_valid", None)
        else:
            tampered.update(patch)
        tampered_path = tmp_path / f"seam_tampered_{label}.json"
        tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                "--receipt",
                str(tampered_path),
                "--rpc-url",
                real_anvil_env.rpc_url,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, f"Verificador deveria rejeitar adulteração em {label}"
