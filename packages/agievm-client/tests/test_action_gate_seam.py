"""Testes de costura (seam) do `ActionGateClient` com `ISafetyPlane.evaluateAction` (Stage 3)."""

from __future__ import annotations

import http.server
import json
import sys
import threading
from pathlib import Path
from typing import Any, Self

from agievm_client import (
    ARBITRUM_SEPOLIA_CHAIN_ID,
    DEFAULT_GATE_VERSION,
    DEFAULT_POLICY_ID,
    ActionGateClient,
    ActionType,
    ReasonCodes,
    compute_receipt_hash,
    compute_signed_veto_digest,
    compute_signer_key,
    compute_skill_bound_receipt_hash,
    compute_typed_receipt_hash,
    sign_message_hash,
)
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from web3 import Web3

_TESTS_DIR = str(Path(__file__).resolve().parent)
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from test_safety_plane_contract import (  # noqa: E402
    AGENT_PK,
    GUARDIAN_PK,
    MODEL_ID,
    PROPOSAL_OK,
    PROPOSAL_VETO,
    SAFETY_PLANE_ADDRESS,
    FakeSafetyPlane,
)

GATE_ADDRESS = Web3.to_checksum_address("0x5FC8d32690cc91D4c39d9d3abcBD16989F875707")
SKILL_ID = bytes(Web3.keccak(text="skill.swap.v1"))
SKILL_HASH = bytes(Web3.keccak(text="skill-sha256-pinned-v1"))
DAPP_NAME = "arkhe-dex-v1"
PROMPT = b"executar acao stage3"
REPLY = b"resposta-stage3-ok"
CHAT_SEED = bytes(Web3.keccak(text="seed-stage3-001"))


class _UnavailableSafetyPlane(FakeSafetyPlane):
    def evaluate_action(
        self,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> tuple[bool, bytes]:
        raise RuntimeError("SafetyPlane RPC indisponível")


class _MockStage3ActionGateRPC:
    """Servidor JSON-RPC local para `ActionGate` Stage 3 (8-field, 10-field skill e 11-field typed)."""

    SEL_EXEC_8 = bytes(
        Web3.keccak(text="executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32)")
    )[:4]
    SEL_EXEC_SKILL = bytes(
        Web3.keccak(
            text="executeAction(bytes32,bytes32,uint256,bytes,bytes32,bytes32,bytes,bytes,bytes32)"
        )
    )[:4]
    SEL_EXEC_TYPED = bytes(
        Web3.keccak(
            text=(
                "executeTypedAction((bytes32,bytes32,uint256,bytes,bytes,bytes,"
                "bytes32,uint8,string,bytes32))"
            )
        )
    )[:4]

    def __init__(self) -> None:
        self.eth_calls: list[bytes] = []
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def _handle_eth_call(self, call_obj: dict[str, Any]) -> str:
        data_hex = call_obj.get("data") or call_obj.get("input") or "0x"
        calldata = bytes.fromhex(data_hex.removeprefix("0x"))
        selector, payload = calldata[:4], calldata[4:]
        self.eth_calls.append(selector)
        reply_hash = bytes(Web3.keccak(REPLY))

        if selector == self.SEL_EXEC_8:
            proposal_hash, model_id, nonce, _prompt, _sig, _pk, scheme = abi_decode(
                ["bytes32", "bytes32", "uint256", "bytes", "bytes", "bytes", "bytes32"],
                payload,
            )
            receipt_hash = compute_receipt_hash(
                proposal_hash=bytes(proposal_hash),
                model_id=bytes(model_id),
                nonce=int(nonce),
                chat_seed=CHAT_SEED,
                reply_hash=reply_hash,
                gate_version=DEFAULT_GATE_VERSION,
                policy_id=DEFAULT_POLICY_ID,
                signature_scheme=bytes(scheme),
            )
            encoded = abi_encode(
                ["(bool,bytes32,bytes32,bytes32,bytes32,bytes)"],
                [(True, ReasonCodes.APPROVED, receipt_hash, CHAT_SEED, reply_hash, REPLY)],
            )
            return "0x" + encoded.hex()

        if selector == self.SEL_EXEC_SKILL:
            (
                proposal_hash,
                model_id,
                nonce,
                _prompt,
                skill_id,
                skill_hash,
                _sig,
                _pk,
                scheme,
            ) = abi_decode(
                [
                    "bytes32",
                    "bytes32",
                    "uint256",
                    "bytes",
                    "bytes32",
                    "bytes32",
                    "bytes",
                    "bytes",
                    "bytes32",
                ],
                payload,
            )
            receipt_hash = compute_skill_bound_receipt_hash(
                proposal_hash=bytes(proposal_hash),
                model_id=bytes(model_id),
                nonce=int(nonce),
                chat_seed=CHAT_SEED,
                reply_hash=reply_hash,
                gate_version=DEFAULT_GATE_VERSION,
                policy_id=DEFAULT_POLICY_ID,
                signature_scheme=bytes(scheme),
                skill_id=bytes(skill_id),
                skill_hash=bytes(skill_hash),
            )
            encoded = abi_encode(
                ["(bool,bytes32,bytes32,bytes32,bytes32,bytes)"],
                [(True, ReasonCodes.APPROVED, receipt_hash, CHAT_SEED, reply_hash, REPLY)],
            )
            return "0x" + encoded.hex()

        if selector == self.SEL_EXEC_TYPED:
            (req,) = abi_decode(
                ["(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint8,string,bytes32)"],
                payload,
            )
            (
                proposal_hash,
                model_id,
                nonce,
                _prompt,
                _sig,
                _pk,
                scheme,
                action_type,
                dapp_name,
                skill_hash,
            ) = req
            receipt_hash = compute_typed_receipt_hash(
                proposal_hash=bytes(proposal_hash),
                model_id=bytes(model_id),
                nonce=int(nonce),
                chat_seed=CHAT_SEED,
                reply_hash=reply_hash,
                gate_version=DEFAULT_GATE_VERSION,
                policy_id=DEFAULT_POLICY_ID,
                signature_scheme=bytes(scheme),
                action_type=int(action_type),
                dapp_name=str(dapp_name),
                skill_hash=bytes(skill_hash),
            )
            encoded = abi_encode(
                ["(bool,bytes32,bytes32,bytes32,bytes32,bytes,bytes32)"],
                [
                    (
                        True,
                        ReasonCodes.APPROVED,
                        receipt_hash,
                        CHAT_SEED,
                        reply_hash,
                        REPLY,
                        bytes(skill_hash),
                    )
                ],
            )
            return "0x" + encoded.hex()

        raise ValueError(f"Seletor ActionGate inesperado: 0x{selector.hex()}")

    def __enter__(self) -> Self:
        rpc = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                method = req.get("method")
                req_id = req.get("id", 1)
                try:
                    if method == "eth_chainId":
                        result = hex(ARBITRUM_SEPOLIA_CHAIN_ID)
                    elif method == "eth_call":
                        result = rpc._handle_eth_call(req["params"][0])
                    else:
                        raise ValueError(f"Método RPC não suportado: {method}")
                    body = json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}).encode(
                        "utf-8"
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32000, "message": str(exc)},
                        }
                    ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)


def test_action_gate_client_seam_evaluates_safety_plane_and_blocks_on_veto() -> None:
    _, guardian_pubkey = sign_message_hash(GUARDIAN_PK, b"\x01" * 32)
    plane = FakeSafetyPlane(guardians={Web3.to_checksum_address(guardian_pubkey)})

    # Registra veto assinado irreversível para PROPOSAL_VETO.
    veto_digest = compute_signed_veto_digest(
        chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
        safety_plane_address=SAFETY_PLANE_ADDRESS,
        proposal_hash=PROPOSAL_VETO,
        reason_code=ReasonCodes.SAFETY_VETO,
    )
    veto_sig, guardian_pk_bytes = sign_message_hash(GUARDIAN_PK, veto_digest)
    plane.record_signed_safety_veto(
        proposal_hash=PROPOSAL_VETO,
        reason_code=ReasonCodes.SAFETY_VETO,
        signature=veto_sig,
        pubkey=guardian_pk_bytes,
    )

    with _MockStage3ActionGateRPC() as rpc:
        w3 = Web3(Web3.HTTPProvider(rpc.url))
        client = ActionGateClient(
            w3,
            GATE_ADDRESS,
            chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
            gate_version=DEFAULT_GATE_VERSION,
            policy_id=DEFAULT_POLICY_ID,
            safety_plane=plane,
        )

        # 1. Proposta vetada falha fechado em G1 (SafetyPlane.evaluateAction) sem chamar ActionGate.
        vetoed_req = client.sign_skill_action(
            private_key=AGENT_PK,
            proposal_hash=PROPOSAL_VETO,
            model_id=MODEL_ID,
            nonce=1,
            prompt=PROMPT,
            skill_id=SKILL_ID,
            skill_hash=SKILL_HASH,
        )
        veto_res = client.execute_skill_action_call(vetoed_req)
        assert veto_res.approved is False
        assert veto_res.reason_code == ReasonCodes.SAFETY_VETO
        assert veto_res.receipt_hash == b"\x00" * 32
        assert rpc.eth_calls == []
        expected_signer_key = compute_signer_key(vetoed_req.signature_scheme, vetoed_req.pubkey)
        assert plane.evaluate_calls[-1] == (PROPOSAL_VETO, MODEL_ID, expected_signer_key)

        # 2. Ação skill-bound (10 campos) aprovada pelo SafetyPlane executa executeAction Stage 3.
        ok_skill_req = client.sign_skill_action(
            private_key=AGENT_PK,
            proposal_hash=PROPOSAL_OK,
            model_id=MODEL_ID,
            nonce=2,
            prompt=PROMPT,
            skill_id=SKILL_ID,
            skill_hash=SKILL_HASH,
        )
        skill_res = client.execute_skill_action_call(ok_skill_req)
        assert skill_res.approved is True
        assert skill_res.reason_code == ReasonCodes.APPROVED
        assert rpc.eth_calls[-1] == rpc.SEL_EXEC_SKILL

        # 3. Ação tipada (11 campos) aprovada pelo SafetyPlane executa executeTypedAction Stage 3.
        ok_typed_req = client.sign_typed_action(
            private_key=AGENT_PK,
            proposal_hash=PROPOSAL_OK,
            model_id=MODEL_ID,
            nonce=3,
            prompt=PROMPT,
            action_type=ActionType.TOOL_CALL,
            dapp_name=DAPP_NAME,
            skill_hash=SKILL_HASH,
        )
        typed_res = client.execute_typed_action_call(ok_typed_req)
        assert typed_res.approved is True
        assert typed_res.reason_code == ReasonCodes.APPROVED
        assert typed_res.skill_hash == SKILL_HASH
        assert rpc.eth_calls[-1] == rpc.SEL_EXEC_TYPED


def test_action_gate_client_seam_fails_closed_with_indeterminate_when_safety_plane_errors() -> None:
    broken_plane = _UnavailableSafetyPlane()
    with _MockStage3ActionGateRPC() as rpc:
        w3 = Web3(Web3.HTTPProvider(rpc.url))
        client = ActionGateClient(
            w3,
            GATE_ADDRESS,
            chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
            safety_plane=broken_plane,
        )
        req = client.sign_typed_action(
            private_key=AGENT_PK,
            proposal_hash=PROPOSAL_OK,
            model_id=MODEL_ID,
            nonce=1,
            prompt=PROMPT,
            action_type=ActionType.TOOL_CALL,
            dapp_name=DAPP_NAME,
            skill_hash=SKILL_HASH,
        )
        res = client.execute_typed_action_call(req)
        assert res.approved is False
        assert res.reason_code == ReasonCodes.REJECTED_INDETERMINATE
        assert rpc.eth_calls == []
