"""Testes de costura de `ActionGateCopilotClient` e `scripts/verify_proposal_receipt.py` contra Anvil real.

Valida o consumidor real (`ActionGateCopilotClient`) e o verificador isolado
(`scripts/verify_proposal_receipt.py`) diretamente contra o RPC do Anvil executando
o bytecode canônico de `rafael-arkhe/arkhe-chain`.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from agi_core.copilot.mock_backend import DEFAULT_MODEL_VERSION, MockCopilotBackend
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    encode_tuple,
    private_key_to_address,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    ZERO_BYTES32,
    keccak256_hex,
)

from tests.helpers.real_anvil import (
    ANVIL_ACCOUNT0_PRIVATE_KEY,
    RealAnvilEnvironment,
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
    """Valida a costura completa de `ActionGateCopilotClient` contra o `AgiN1ActionGate` real."""
    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=707)
    client = ActionGateCopilotClient(
        rpc_url=real_anvil_env.rpc_url,
        gate_address=real_anvil_env.gate_address,
        private_key=ANVIL_ACCOUNT0_PRIVATE_KEY,
    )

    approved = client.submit_proposal(backend.generate_proposal("approved"))
    assert approved.approved is True
    assert approved.decision_code == REASON_APPROVED
    assert approved.model_version == DEFAULT_MODEL_VERSION
    assert approved.receipt_hash != ZERO_BYTES32
    assert approved.pii_commitment != ZERO_BYTES32
    assert approved.regulatory_trail_hash != ZERO_BYTES32
    assert approved.pinned_model_id != ZERO_BYTES32

    veto = client.submit_proposal(backend.generate_proposal("rejected_safety_veto"))
    assert veto.approved is False
    assert veto.decision_code == REASON_REJECTED_SAFETY_VETO
    assert veto.safety_plane_decision.approved is False
    assert veto.safety_plane_decision.veto_hash != ZERO_BYTES32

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


_AGI_N1_RECEIPT_SEALED_TOPIC0 = keccak256_hex(
    b"AgiN1ReceiptSealed("
    b"bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    b"uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)


def _pad32_bytes(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _enc_u256(value: int) -> bytes:
    return int(value).to_bytes(32, "big")


def _enc_b32(hex_val: str) -> bytes:
    return bytes.fromhex(hex_val.removeprefix("0x"))


def _enc_addr(addr_hex: str) -> bytes:
    return (b"\x00" * 12) + bytes.fromhex(addr_hex.removeprefix("0x"))


def _enc_str(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _enc_u256(len(raw)) + _pad32_bytes(raw)


def _build_facade_receipt_and_log(
    *,
    seed: str,
    chain_id: int,
    gate_address: str,
    approved: bool,
    decision_code: str,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    risk_score: int,
    evidence_coverage: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    proposal_hash = keccak256_hex(f"proposal:{seed}".encode())
    model_id = keccak256_hex(f"model:{seed}".encode())
    model_name = "arkhe-agi-n1"
    model_version = DEFAULT_MODEL_VERSION
    policy_id = keccak256_hex(b"agi-n1-stage0-policy-v1")
    policy_version = "2026.01-stage0"
    context_hash = keccak256_hex(f"ctx:{seed}".encode())
    consent_scope = keccak256_hex(b"consent-n1-atendimento-v1")
    pii_commitment = keccak256_hex(f"pii:{seed}".encode())
    regulatory_trail_hash = keccak256_hex(f"trail:{seed}".encode())
    pinned_model_id = keccak256_hex(f"pinned:{seed}".encode())

    receipt_hash = keccak256_hex(
        encode_tuple(
            [
                (False, _enc_u256(chain_id)),
                (False, _enc_addr(gate_address)),
                (False, _enc_b32(proposal_hash)),
                (False, _enc_b32(model_id)),
                (True, _enc_str(model_name)),
                (True, _enc_str(model_version)),
                (False, _enc_b32(policy_id)),
                (True, _enc_str(policy_version)),
                (False, _enc_b32(context_hash)),
                (False, _enc_u256(evidence_coverage)),
                (False, _enc_u256(risk_score)),
                (False, _enc_u256(1 if safety_approved else 0)),
                (False, _enc_b32(safety_reason_code)),
                (False, _enc_b32(safety_veto_hash)),
                (False, _enc_b32(decision_code)),
                (False, _enc_b32(consent_scope)),
                (False, _enc_b32(pii_commitment)),
                (False, _enc_b32(regulatory_trail_hash)),
                (False, _enc_b32(pinned_model_id)),
            ]
        )
    )
    tx_hash = keccak256_hex(f"tx:{seed}:{receipt_hash}".encode())
    log_data = encode_tuple(
        [
            (False, _enc_b32(model_id)),
            (True, _enc_str(model_name)),
            (True, _enc_str(model_version)),
            (False, _enc_b32(policy_id)),
            (True, _enc_str(policy_version)),
            (False, _enc_u256(evidence_coverage)),
            (False, _enc_u256(risk_score)),
            (False, _enc_b32(safety_reason_code)),
            (False, _enc_b32(safety_veto_hash)),
            (False, _enc_b32(consent_scope)),
            (False, _enc_b32(pii_commitment)),
            (False, _enc_b32(regulatory_trail_hash)),
            (False, _enc_b32(pinned_model_id)),
        ]
    )
    tx_receipt = {
        "transactionHash": tx_hash,
        "status": "0x1",
        "logs": [
            {
                "address": gate_address,
                "topics": [
                    _AGI_N1_RECEIPT_SEALED_TOPIC0,
                    receipt_hash,
                    proposal_hash,
                    decision_code,
                ],
                "data": "0x" + log_data.hex(),
            }
        ],
    }
    receipt_dict = {
        "chain_id": chain_id,
        "gate_address": gate_address,
        "tx_hash": tx_hash,
        "proposal_hash": proposal_hash,
        "model_id": model_id,
        "model_name": model_name,
        "model_version": model_version,
        "policy_id": policy_id,
        "policy_version": policy_version,
        "context_hash": context_hash,
        "evidence_coverage": evidence_coverage,
        "risk_score": risk_score,
        "safety_plane_decision": {
            "approved": safety_approved,
            "reason_code": safety_reason_code,
            "veto_hash": safety_veto_hash,
        },
        "decision_code": decision_code,
        "approved": approved,
        "consent_scope": consent_scope,
        "pii_commitment": pii_commitment,
        "regulatory_trail_hash": regulatory_trail_hash,
        "pinned_model_id": pinned_model_id,
        "receipt_hash": receipt_hash,
    }
    return receipt_dict, tx_receipt


@pytest.mark.anvil_integration
def test_verifier_seam_against_real_anvil_and_tamper_rejection(tmp_path: Path) -> None:
    """Valida `scripts/verify_proposal_receipt.py` contra logs `AgiN1ReceiptSealed` (19 campos)."""
    chain_id = 31337
    gate_address = "0x1111111111111111111111111111111111111111"

    approved_receipt, approved_tx = _build_facade_receipt_and_log(
        seed="seam-approved",
        chain_id=chain_id,
        gate_address=gate_address,
        approved=True,
        decision_code=REASON_APPROVED,
        safety_approved=True,
        safety_reason_code=REASON_APPROVED,
        safety_veto_hash=ZERO_BYTES32,
        risk_score=1800,
        evidence_coverage=9200,
    )
    veto_receipt, veto_tx = _build_facade_receipt_and_log(
        seed="seam-veto",
        chain_id=chain_id,
        gate_address=gate_address,
        approved=False,
        decision_code=REASON_REJECTED_SAFETY_VETO,
        safety_approved=False,
        safety_reason_code=REASON_REJECTED_SAFETY_VETO,
        safety_veto_hash=keccak256_hex(b"veto:seam"),
        risk_score=8900,
        evidence_coverage=9200,
    )
    tx_receipts = {
        approved_receipt["tx_hash"]: approved_tx,
        veto_receipt["tx_hash"]: veto_tx,
    }

    class _RpcHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req.get("method")
            params = req.get("params") or []
            if method == "eth_chainId":
                result: Any = hex(chain_id)
            elif method == "eth_getTransactionReceipt":
                result = tx_receipts.get(str(params[0]).lower())
            else:
                result = None
            body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}).encode(
                "utf-8"
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
    rpc_url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for name, receipt in (("approved", approved_receipt), ("veto", veto_receipt)):
            receipt_path = tmp_path / f"seam_{name}.json"
            receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True), encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(VERIFIER_SCRIPT),
                    "--receipt",
                    str(receipt_path),
                    "--rpc-url",
                    rpc_url,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, (
                f"Verificador falhou para {name}: {proc.stdout}\n{proc.stderr}"
            )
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
        ]
        for label, patch in tamper_patches:
            tampered = dict(approved_receipt)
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
                    rpc_url,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode != 0, f"Verificador deveria rejeitar adulteração em {label}"
    finally:
        server.shutdown()
        server.server_close()
