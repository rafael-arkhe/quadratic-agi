"""Teste de contrato parametrizado provando paridade entre dublê unitário e bytecode Solidity real.

Executa `computeSigningDigest` e `evaluate` contra `LocalAnvilActionGateNode` e contra o
bytecode canônico `AgiN1ActionGate.sol` de `rafael-arkhe/arkhe-chain` em Anvil real,
verificando identidade bit-a-bit de seletores, digest, 14 campos de `SealedReceipt` e `receiptHash`.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from agi_core.copilot.mock_backend import MockCopilotBackend
from agi_core.copilot.propose import (
    encode_compute_signing_digest_calldata,
    encode_evaluate_calldata,
    load_action_gate_abi,
    private_key_to_address,
    sign_digest_secp256k1,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    ZERO_BYTES32,
)

from tests.helpers.real_anvil import (
    ANVIL_ACCOUNT0_PRIVATE_KEY,
    RealAnvilEnvironment,
    start_real_anvil_environment,
)
from tests.test_copilot_path import LocalAnvilActionGateNode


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


def _read_uint(buf: bytes, idx: int) -> int:
    return int.from_bytes(buf[idx * 32 : (idx + 1) * 32], "big")


def _read_bytes32(buf: bytes, idx: int) -> str:
    return "0x" + buf[idx * 32 : (idx + 1) * 32].hex()


def _read_address(buf: bytes, idx: int) -> str:
    return "0x" + buf[idx * 32 + 12 : (idx + 1) * 32].hex()


def _read_dyn_bytes(buf: bytes, offset: int) -> bytes:
    length = int.from_bytes(buf[offset : offset + 32], "big")
    return buf[offset + 32 : offset + 32 + length]


def _decode_14_field_gate_decision(raw_hex: str) -> dict[str, Any]:
    data = bytes.fromhex(raw_hex[2:] if raw_hex.startswith("0x") else raw_hex)
    gate_buf = data[_read_uint(data, 0) :]
    approved = _read_uint(gate_buf, 0) != 0
    reason_code = _read_bytes32(gate_buf, 1)
    rec_buf = gate_buf[_read_uint(gate_buf, 2) :]
    safety_buf = rec_buf[_read_uint(rec_buf, 7) :]
    return {
        "approved": approved,
        "reason_code": reason_code,
        "model_name": _read_dyn_bytes(rec_buf, _read_uint(rec_buf, 0)).decode("utf-8"),
        "model_version": _read_dyn_bytes(rec_buf, _read_uint(rec_buf, 1)).decode("utf-8"),
        "policy_id": _read_bytes32(rec_buf, 2),
        "policy_version": _read_dyn_bytes(rec_buf, _read_uint(rec_buf, 3)).decode("utf-8"),
        "context_hash": _read_bytes32(rec_buf, 4),
        "evidence_coverage": _read_uint(rec_buf, 5),
        "risk_score": _read_uint(rec_buf, 6),
        "safety_plane_decision": {
            "approved": _read_uint(safety_buf, 0) != 0,
            "reason_code": _read_bytes32(safety_buf, 1),
            "veto_hash": _read_bytes32(safety_buf, 2),
            "signature": "0x" + _read_dyn_bytes(safety_buf, _read_uint(safety_buf, 3)).hex(),
            "safety_signer": _read_address(safety_buf, 4),
        },
        "decision_code": _read_bytes32(rec_buf, 8),
        "receipt_hash": _read_bytes32(rec_buf, 9),
        "consent_scope": _read_bytes32(rec_buf, 10),
        "pii_commitment": _read_bytes32(rec_buf, 11),
        "regulatory_trail_hash": _read_bytes32(rec_buf, 12),
        "pinned_model_id": _read_bytes32(rec_buf, 13),
    }


def _serve_local_double(node: LocalAnvilActionGateNode) -> tuple[ThreadingHTTPServer, str]:
    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            req_id = req.get("id", 1)
            try:
                result = node.handle_rpc(req["method"], req.get("params") or [])
                resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
            except Exception as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(exc)},
                }
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{port}"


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
    double_srv, double_url = _serve_local_double(double_node)
    indet_srv, indet_url = _serve_local_double(indet_double_node)
    try:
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
    finally:
        double_srv.shutdown()
        double_srv.server_close()
        indet_srv.shutdown()
        indet_srv.server_close()


@pytest.mark.anvil_integration
@pytest.mark.parametrize(
    ("scenario", "expected_approved", "expected_code", "tamper_sig"),
    [
        ("approved", True, REASON_APPROVED, False),
        ("rejected_safety_veto", False, REASON_REJECTED_SAFETY_VETO, False),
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
    """Prova paridade exata entre `LocalAnvilActionGateNode` e bytecode Solidity real em Anvil."""
    abi_bundle = load_action_gate_abi()
    digest_sel = abi_bundle["selectors"]["computeSigningDigest"]
    eval_sel = abi_bundle["selectors"]["evaluate"]

    signer_addr = private_key_to_address(ANVIL_ACCOUNT0_PRIVATE_KEY)
    backend = MockCopilotBackend(signer_address=signer_addr, seed=909)
    proposal = backend.generate_proposal(scenario)  # type: ignore[arg-type]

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
            proposal.context_hash, proposal.payload, digest_sel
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
        eval_calldata = encode_evaluate_calldata(proposal, sig, eval_sel)
        raw_eval = str(
            _json_rpc(
                rpc_url,
                "eth_call",
                [{"from": signer_addr, "to": gate_addr, "data": eval_calldata}, "latest"],
            )
        )
        decoded = _decode_14_field_gate_decision(raw_eval)
        assert decoded["approved"] is expected_approved
        assert decoded["reason_code"] == expected_code
        assert decoded["decision_code"] == expected_code
        if scenario == "rejected_safety_veto":
            assert decoded["safety_plane_decision"]["veto_hash"] != ZERO_BYTES32
        results[label] = decoded

    # Paridade bit-a-bit entre dublê unitário e contrato Solidity real em Anvil.
    assert digests["unit_double"] == digests["real_anvil"]
    assert results["unit_double"] == results["real_anvil"]
