"""Testes do caminho de portão S1/S2/S3 e do verificador independente AGIEVM Stage 0."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from agievm_verifier.abi import (
    ACTION_RECEIPT_ANCHORED_TOPIC,
    ACTION_RECEIPT_V2_ANCHORED_TOPIC,
    ACTION_TYPE_STATE_TRANSITION,
    RECEIPT_ANCHORED_SIGNATURE,
    RECEIPT_ANCHORED_TOPIC,
    SELECTOR_CARD,
    SELECTOR_CHAT,
    SELECTOR_COMPUTE_MESSAGE_HASH,
    SELECTOR_COMPUTE_REQUEST_V2_MESSAGE_HASH,
    SELECTOR_EVALUATE_ACTION,
    SELECTOR_EXECUTE_ACTION,
    SELECTOR_EXECUTE_REQUEST_V2,
    SELECTOR_MODEL_REGISTRY,
    SELECTOR_REPLAY,
    SELECTOR_RESOLVE,
    SELECTOR_SET_MODEL,
    SELECTOR_VERIFY,
    AbiDecodingError,
    ActionReceiptAnchoredEvent,
    ActionReceiptV2AnchoredEvent,
    Answer,
    GateResult,
    ReasonCodes,
    ReceiptAnchoredEvent,
    WormGraphReceiptAnchoredEvent,
    bytes_to_hex,
    compute_message_hash_local,
    compute_receipt_hash,
    compute_receipt_hash_v2,
    compute_skill_bound_receipt_hash,
    compute_typed_receipt_hash,
    decode_action_receipt_anchored_log,
    decode_action_receipt_v2_anchored_log,
    decode_answer,
    decode_card,
    decode_execute_action_calldata,
    decode_gate_result,
    decode_receipt_anchored_log,
    decode_resolve,
    decode_wormgraph_receipt_log,
    encode_action_receipt_anchored_log,
    encode_action_receipt_v2_anchored_log,
    encode_address,
    encode_answer,
    encode_bytes32,
    encode_bytes_tail,
    encode_card,
    encode_card_return,
    encode_chat,
    encode_compute_message_hash,
    encode_evaluate_action,
    encode_execute_action,
    encode_gate_result,
    encode_receipt_anchored_log,
    encode_replay,
    encode_resolve,
    encode_set_model,
    encode_uint256,
    encode_verify,
    encode_wormgraph_receipt_log,
    function_selector,
    hex_to_bytes,
    keccak256,
    load_contract_abi,
    selector_from_abi,
    verify_pinned_abis,
)
from agievm_verifier.client import (
    ReceiptVerificationError,
    verify_offline_mmr_bundle,
    verify_stage0_receipt,
    verify_stage1_receipts,
    verify_stage3_receipt,
)
from agievm_verifier.mmr import (
    ZERO_BYTES32,
    bag_mmr_peaks,
    blake3_hash,
    compute_wormgraph_mmr_root,
    hash_mmr_leaf,
    hash_mmr_node,
)
from agievm_verifier.replay_oracle import (
    ERR_REPLAY_READ_MISMATCH,
    ERR_REPLAY_REPLY_HASH_MISMATCH,
    ERR_REPLAY_SEED_MISMATCH,
    ERR_REPLAY_TRANSCRIPT_MISMATCH,
    REPLAY_ORACLE_DOMAIN_TAG,
    REPLAY_ORACLE_SCHEMA_VERSION,
    CanonicalReplayDifferentialOracle,
    ReplayDifferentialOracle,
    ReplayOracleError,
    compute_replay_transcript_hash,
    load_canonical_replay_suite,
    verify_canonical_replay_vector,
    verify_replay_answer,
)
from agievm_verifier.rpc import JsonRpcClient
from agievm_verifier.signing import (
    SECP256K1_HALF_N,
    SECP256K1_N,
    derive_signer_address,
    make_high_s_malleable,
    sign_digest_low_s,
    verify_ecdsa_signature,
)


@dataclass(frozen=True)
class _TestSignedRequest:
    message_hash: bytes
    signature: bytes
    pubkey: bytes
    signature_scheme: bytes
    calldata: bytes


def build_signed_action_request(
    *,
    chain_id: int,
    gate_address: str,
    gate_version: bytes | str,
    policy_id: bytes | str,
    proposal_hash: bytes | str,
    model_id: bytes | str,
    nonce: int,
    prompt: bytes,
    private_key: bytes | str,
    signature_scheme: bytes | str = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    policy_epoch: int = 0,
) -> _TestSignedRequest:
    """Helper local de teste (S1 permanece exclusivo em `packages/agievm-client`)."""
    digest = compute_message_hash_local(
        chain_id=chain_id,
        gate_address=gate_address,
        gate_version=gate_version,
        policy_id=policy_id,
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
        policy_epoch=policy_epoch,
    )
    signature = sign_digest_low_s(private_key, digest)
    pubkey = derive_signer_address(private_key)
    scheme_bytes = hex_to_bytes(signature_scheme, expected_len=32)
    calldata = encode_execute_action(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=nonce,
        prompt=prompt,
        signature=signature,
        pubkey=pubkey,
        signature_scheme=scheme_bytes,
        policy_epoch=policy_epoch,
    )
    return _TestSignedRequest(
        message_hash=digest,
        signature=signature,
        pubkey=pubkey,
        signature_scheme=scheme_bytes,
        calldata=calldata,
    )


VERIFIER_ROOT = Path(__file__).resolve().parents[1]
VERIFY_RECEIPT_SCRIPT = VERIFIER_ROOT / "verify_receipt.py"
SRC_DIR = VERIFIER_ROOT / "src" / "agievm_verifier"

# Constantes alinhadas com ActionGate.t.sol (rafael-arkhe/arkhe-chain)
CHAIN_ID = 421614  # Arbitrum Sepolia
SIGNER_PK = (0xA11CE).to_bytes(32, "big")
OTHER_PK = (0xB0B).to_bytes(32, "big")

SAFETY_PLANE_ADDR = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
VERIFIER_ADDR = "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512"
REGISTRY_ADDR = "0x9fe46736679d2d9a65f0992f2272de9f3c7fa6e0"
MOCK_MODEL_ADDR = "0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9"
GATE_ADDR = "0x5fc8d32690cc91d4c39d9d3abcbd16989f875707"

GATE_VERSION = keccak256(b"agievm-stage0-v0.1.0")
POLICY_ID = keccak256(b"policy-stage0-default")
MODEL_ID = keccak256(b"chatevm-mock-v0")
PROPOSAL_HASH = keccak256(b"proposal-001")
PROMPT = b"verificar acao stage0"
DEFAULT_REPLY = b"resposta-stage0-ok"
FIXED_SEED = keccak256(b"seed-stage0-deterministica")


def _default_replay_handler(prompt: bytes, seed: bytes) -> Answer:
    """Handler determinístico único de replay para testes de recibo (sem fixtures inline duplicados)."""
    return Answer(read=prompt, reply=DEFAULT_REPLY, seed=seed)


# ---------------------------------------------------------------------------
# Simulador local do pipeline Stage 0 (espelho fiel de ActionGate.sol)
# ---------------------------------------------------------------------------


class Stage0GateSimulator:
    """Espelho determinístico de ActionGate.sol + SafetyPlaneStub + ECDSAVerifier + MockChatModel."""

    def __init__(self) -> None:
        self.veto_all = False
        self.vetoed_proposals: set[bytes] = set()
        self.vetoed_models: set[bytes] = set()
        self.models: dict[bytes, str] = {MODEL_ID: MOCK_MODEL_ADDR}
        self.last_nonce: dict[bytes, int] = {}
        self.default_reply = DEFAULT_REPLY
        self.fixed_seed = FIXED_SEED
        self.card_text = "mock-chatevm-stage0"

        self.verifier_call_count = 0
        self.chat_call_count = 0
        self.replay_call_count = 0
        self.emitted_logs: list[dict[str, Any]] = []

    def is_action_allowed(self, proposal_hash: bytes, model_id: bytes) -> tuple[bool, bytes]:
        if (
            self.veto_all
            or proposal_hash in self.vetoed_proposals
            or model_id in self.vetoed_models
        ):
            return False, ReasonCodes.REJECTED_SAFETY_PLANE
        return True, ReasonCodes.APPROVED

    def _rejected(self, reason_code: bytes) -> GateResult:
        return GateResult(
            approved=False,
            reason_code=reason_code,
            receipt_hash=b"\x00" * 32,
            chat_seed=b"\x00" * 32,
            reply_hash=b"\x00" * 32,
            reply=b"",
        )

    def execute_action_calldata(self, calldata: bytes) -> GateResult:
        args = decode_execute_action_calldata(calldata)
        return self.execute_action(
            proposal_hash=args["proposal_hash"],
            model_id=args["model_id"],
            nonce=args["nonce"],
            prompt=args["prompt"],
            signature=args["signature"],
            pubkey=args["pubkey"],
            signature_scheme=args["signature_scheme"],
            policy_epoch=args["policy_epoch"],
        )

    def execute_action(
        self,
        *,
        proposal_hash: bytes,
        model_id: bytes,
        nonce: int,
        prompt: bytes,
        signature: bytes,
        pubkey: bytes,
        signature_scheme: bytes,
        policy_epoch: int = 0,
    ) -> GateResult:
        # 1. Plano de segurança (SafetyPlaneStub)
        allowed, safety_reason = self.is_action_allowed(proposal_hash, model_id)
        if not allowed:
            return self._rejected(safety_reason)

        # 2. Verificação de assinatura (ISignatureVerifier)
        self.verifier_call_count += 1
        message_hash = compute_message_hash_local(
            chain_id=CHAIN_ID,
            gate_address=GATE_ADDR,
            gate_version=GATE_VERSION,
            policy_id=POLICY_ID,
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            prompt=prompt,
            policy_epoch=policy_epoch,
        )
        valid_sig, verify_reason = verify_ecdsa_signature(
            message_hash=message_hash,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )
        if not valid_sig:
            return self._rejected(verify_reason)

        # 3. Nonce monotônico por signatário + esquema
        signer_key = keccak256(signature_scheme + pubkey)
        if nonce <= self.last_nonce.get(signer_key, 0):
            return self._rejected(ReasonCodes.REJECTED_REPLAY_NONCE)

        # 4. Resolução do modelo no ModelRegistry
        model_addr = self.models.get(model_id)
        if not model_addr:
            return self._rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL)

        # 5. Atualiza nonce e invoca IChatModel.chat(bytes)
        self.last_nonce[signer_key] = nonce
        self.chat_call_count += 1
        answer = Answer(read=prompt, reply=self.default_reply, seed=self.fixed_seed)

        # 6. Ancora ReceiptAnchored
        reply_hash = keccak256(answer.reply)
        receipt_hash = compute_receipt_hash(
            proposal_hash=proposal_hash,
            model_id=model_id,
            nonce=nonce,
            chat_seed=answer.seed,
            reply_hash=reply_hash,
            gate_version=GATE_VERSION,
            policy_id=POLICY_ID,
            signature_scheme=signature_scheme,
        )
        event = ReceiptAnchoredEvent(
            receipt_hash=receipt_hash,
            proposal_hash=proposal_hash,
            model_id=model_id,
            chat_seed=answer.seed,
            reply_hash=reply_hash,
            gate_version=GATE_VERSION,
            policy_id=POLICY_ID,
            signature_scheme=signature_scheme,
            emitter=GATE_ADDR,
        )
        self.emitted_logs.append(encode_receipt_anchored_log(event, GATE_ADDR))

        return GateResult(
            approved=True,
            reason_code=ReasonCodes.APPROVED,
            receipt_hash=receipt_hash,
            chat_seed=answer.seed,
            reply_hash=reply_hash,
            reply=answer.reply,
        )


class MockJsonRpcServer:
    """Servidor JSON-RPC HTTP local mínimo para validar S3 e `verify_receipt.py`."""

    def __init__(
        self,
        *,
        tx_receipts: dict[str, dict[str, Any]],
        models: dict[bytes, str],
        replay_handler: Any,
        card_text: str = "mock-chatevm-stage0",
        logs: list[dict[str, Any]] | None = None,
    ) -> None:
        self.tx_receipts = tx_receipts
        self.models = models
        self.replay_handler = replay_handler
        self.card_text = card_text
        self.logs = logs or []
        self.requests: list[dict[str, Any]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> MockJsonRpcServer:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                parent.requests.append(req)
                method = req.get("method")
                params = req.get("params", [])
                req_id = req.get("id", 1)

                try:
                    result = parent._dispatch(method, params)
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

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _dispatch(self, method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(CHAIN_ID)
        if method == "eth_getTransactionReceipt":
            return self.tx_receipts.get(params[0])
        if method == "eth_getLogs":
            return list(self.logs)
        if method == "eth_call":
            call_obj = params[0]
            to = call_obj["to"].lower()
            data = hex_to_bytes(call_obj["data"])
            selector = data[:4]

            if to == GATE_ADDR and selector == SELECTOR_MODEL_REGISTRY:
                return bytes_to_hex(encode_address(REGISTRY_ADDR))

            if to == REGISTRY_ADDR and selector == SELECTOR_RESOLVE:
                model_id = data[4:36]
                resolved = self.models.get(model_id, "0x" + ("00" * 20))
                return bytes_to_hex(encode_address(resolved))

            if to == MOCK_MODEL_ADDR and selector == SELECTOR_REPLAY:
                body = data[4:]
                prompt_offset = int.from_bytes(body[0:32], "big")
                seed = body[32:64]
                prompt_len = int.from_bytes(body[prompt_offset : prompt_offset + 32], "big")
                prompt = body[prompt_offset + 32 : prompt_offset + 32 + prompt_len]
                answer = self.replay_handler(prompt, seed)
                return bytes_to_hex(encode_answer(answer))

            if to == MOCK_MODEL_ADDR and selector == SELECTOR_CARD:
                return bytes_to_hex(encode_card_return(self.card_text))

            raise RuntimeError(f"eth_call não mapeada: to={to}, selector={selector.hex()}")

        raise RuntimeError(f"Método JSON-RPC não suportado: {method}")


# ---------------------------------------------------------------------------
# 1. Paridade de ABI canônica (IChatModel, ModelRegistry, ActionGate)
# ---------------------------------------------------------------------------


def test_stage0_selectors_and_event_topic_parity() -> None:
    assert SELECTOR_CHAT == function_selector("chat(bytes)")
    assert SELECTOR_REPLAY == function_selector("replay(bytes,bytes32)")
    assert SELECTOR_CARD == function_selector("card()")
    assert SELECTOR_RESOLVE == function_selector("resolve(bytes32)")
    assert SELECTOR_SET_MODEL == function_selector("setModel(bytes32,address)")
    assert SELECTOR_COMPUTE_MESSAGE_HASH == function_selector(
        "computeMessageHash(bytes32,bytes32,uint256,bytes,uint64)"
    )
    assert SELECTOR_EXECUTE_ACTION == function_selector(
        "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint64)"
    )
    assert SELECTOR_EVALUATE_ACTION == function_selector("evaluateAction(bytes32,bytes32,bytes32)")
    assert SELECTOR_VERIFY == function_selector("verify(bytes32,bytes,bytes,bytes32)")
    assert RECEIPT_ANCHORED_TOPIC == keccak256(RECEIPT_ANCHORED_SIGNATURE.encode("utf-8"))


@pytest.mark.parametrize(
    "prompt",
    [
        b"",
        b"a",
        b"x" * 31,
        b"x" * 32,
        b"x" * 33,
        b"verificar acao stage0 com acentuacao utf-8 e mais de 64 bytes para testar padding!",
    ],
)
def test_canonical_abi_bytes_and_answer_tuple_roundtrip(prompt: bytes) -> None:
    # chat(bytes) layout: selector(4) || offset(0x20) || len || padded(prompt)
    chat_cd = encode_chat(prompt)
    expected_chat = SELECTOR_CHAT + encode_uint256(32) + encode_bytes_tail(prompt)
    assert chat_cd == expected_chat
    assert (len(chat_cd) - 4) % 32 == 0

    # replay(bytes,bytes32) layout: selector(4) || offset(0x40) || seed(32) || len || padded(prompt)
    replay_cd = encode_replay(prompt, FIXED_SEED)
    expected_replay = (
        SELECTOR_REPLAY
        + encode_uint256(64)
        + encode_bytes32(FIXED_SEED)
        + encode_bytes_tail(prompt)
    )
    assert replay_cd == expected_replay
    assert (len(replay_cd) - 4) % 32 == 0

    # Answer(bytes read, bytes reply, bytes32 seed) tuple round-trip
    answer = Answer(read=prompt, reply=DEFAULT_REPLY, seed=FIXED_SEED)
    encoded_answer = encode_answer(answer)
    assert len(encoded_answer) % 32 == 0
    # Top-level offset 0x20, inner read offset 0x60, seed at 0x20 + 0x40
    assert int.from_bytes(encoded_answer[0:32], "big") == 32
    assert int.from_bytes(encoded_answer[32:64], "big") == 96
    assert encoded_answer[96:128] == FIXED_SEED
    assert decode_answer(encoded_answer) == answer


def test_canonical_abi_card_registry_gate_result_and_auxiliary_encoders() -> None:
    assert encode_card() == SELECTOR_CARD
    assert decode_card(encode_card_return("mock-chatevm-stage0")) == "mock-chatevm-stage0"

    resolve_cd = encode_resolve(MODEL_ID)
    assert resolve_cd == SELECTOR_RESOLVE + MODEL_ID
    assert decode_resolve(encode_address(MOCK_MODEL_ADDR)) == MOCK_MODEL_ADDR

    set_model_cd = encode_set_model(MODEL_ID, MOCK_MODEL_ADDR)
    assert set_model_cd == SELECTOR_SET_MODEL + MODEL_ID + encode_address(MOCK_MODEL_ADDR)

    msg_hash_cd = encode_compute_message_hash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT)
    assert msg_hash_cd[:4] == SELECTOR_COMPUTE_MESSAGE_HASH
    assert (len(msg_hash_cd) - 4) % 32 == 0

    signer_key = keccak256(ReasonCodes.SCHEME_ECDSA_SECP256K1 + derive_signer_address(SIGNER_PK))
    eval_cd = encode_evaluate_action(PROPOSAL_HASH, MODEL_ID, signer_key)
    assert eval_cd == SELECTOR_EVALUATE_ACTION + PROPOSAL_HASH + MODEL_ID + signer_key

    sig = sign_digest_low_s(SIGNER_PK, keccak256(b"msg"))
    pubkey = derive_signer_address(SIGNER_PK)
    verify_cd = encode_verify(keccak256(b"msg"), sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1)
    assert verify_cd[:4] == SELECTOR_VERIFY
    assert (len(verify_cd) - 4) % 32 == 0

    gate_res = GateResult(
        approved=True,
        reason_code=ReasonCodes.APPROVED,
        receipt_hash=keccak256(b"r"),
        chat_seed=FIXED_SEED,
        reply_hash=keccak256(DEFAULT_REPLY),
        reply=DEFAULT_REPLY,
    )
    encoded_res = encode_gate_result(gate_res)
    assert len(encoded_res) % 32 == 0
    assert decode_gate_result(encoded_res) == gate_res


# ---------------------------------------------------------------------------
# 2. S1: Assinatura ECDSA low-s estrita e codificação de requisição
# ---------------------------------------------------------------------------


def test_s1_low_s_signing_and_execute_action_encoding() -> None:
    for nonce in range(1, 20):
        req = build_signed_action_request(
            chain_id=CHAIN_ID,
            gate_address=GATE_ADDR,
            gate_version=GATE_VERSION,
            policy_id=POLICY_ID,
            proposal_hash=PROPOSAL_HASH,
            model_id=MODEL_ID,
            nonce=nonce,
            prompt=PROMPT,
            private_key=SIGNER_PK,
        )
        assert len(req.signature) == 65
        assert len(req.pubkey) == 20
        s = int.from_bytes(req.signature[32:64], "big")
        v = req.signature[64]
        assert 1 <= s <= SECP256K1_HALF_N
        assert v in (27, 28)

        valid, reason = verify_ecdsa_signature(
            req.message_hash, req.signature, req.pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        )
        assert valid is True
        assert reason == ReasonCodes.APPROVED

        decoded = decode_execute_action_calldata(req.calldata)
        assert decoded["proposal_hash"] == PROPOSAL_HASH
        assert decoded["model_id"] == MODEL_ID
        assert decoded["nonce"] == nonce
        assert decoded["prompt"] == PROMPT
        assert decoded["signature"] == req.signature
        assert decoded["pubkey"] == req.pubkey
        assert decoded["signature_scheme"] == ReasonCodes.SCHEME_ECDSA_SECP256K1


# ---------------------------------------------------------------------------
# 3. S2: Caminhos de aprovação e rejeição (high-s, veto, nonce, esquema)
# ---------------------------------------------------------------------------


def test_s2_valid_low_s_signature_approves_and_calls_chat_once() -> None:
    gate = Stage0GateSimulator()
    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    res = gate.execute_action_calldata(req.calldata)

    assert res.approved is True
    assert res.reason_code == ReasonCodes.APPROVED
    assert res.chat_seed == FIXED_SEED
    assert res.reply_hash == keccak256(DEFAULT_REPLY)
    assert res.reply == DEFAULT_REPLY
    assert gate.chat_call_count == 1
    assert len(gate.emitted_logs) == 1

    decoded_event = decode_receipt_anchored_log(gate.emitted_logs[0])
    assert decoded_event.receipt_hash == res.receipt_hash
    assert decoded_event.chat_seed == FIXED_SEED
    assert decoded_event.model_id == MODEL_ID


def test_s2_high_s_malleable_signature_rejects_without_calling_chat() -> None:
    gate = Stage0GateSimulator()
    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    malleable_sig = make_high_s_malleable(req.signature)
    high_s = int.from_bytes(malleable_sig[32:64], "big")
    assert SECP256K1_HALF_N < high_s < SECP256K1_N

    malleable_calldata = encode_execute_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        signature=malleable_sig,
        pubkey=req.pubkey,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    res = gate.execute_action_calldata(malleable_calldata)

    assert res.approved is False
    assert res.reason_code == ReasonCodes.REJECTED_INVALID_SIGNATURE
    assert res.receipt_hash == b"\x00" * 32
    assert gate.chat_call_count == 0
    assert len(gate.emitted_logs) == 0


def test_s2_wrong_signer_and_invalid_v_reject_without_calling_chat() -> None:
    gate = Stage0GateSimulator()
    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        private_key=OTHER_PK,
    )
    res_wrong_signer = gate.execute_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        signature=req.signature,
        pubkey=derive_signer_address(SIGNER_PK),
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    assert res_wrong_signer.approved is False
    assert res_wrong_signer.reason_code == ReasonCodes.REJECTED_INVALID_SIGNATURE
    assert gate.chat_call_count == 0

    bad_v_sig = req.signature[:64] + bytes([0])
    res_bad_v = gate.execute_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        signature=bad_v_sig,
        pubkey=req.pubkey,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    assert res_bad_v.approved is False
    assert res_bad_v.reason_code == ReasonCodes.REJECTED_INVALID_SIGNATURE
    assert gate.chat_call_count == 0


def test_s2_safety_plane_veto_blocks_before_verifier_and_never_calls_chat() -> None:
    gate = Stage0GateSimulator()
    gate.vetoed_proposals.add(PROPOSAL_HASH)

    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    res = gate.execute_action_calldata(req.calldata)

    assert res.approved is False
    assert res.reason_code == ReasonCodes.REJECTED_SAFETY_PLANE
    assert res.receipt_hash == b"\x00" * 32
    assert gate.verifier_call_count == 0
    assert gate.chat_call_count == 0
    assert len(gate.emitted_logs) == 0


def test_s2_unsupported_scheme_replay_nonce_and_unknown_model_never_call_chat() -> None:
    gate = Stage0GateSimulator()

    # Esquema não suportado (ED25519)
    res_ed = gate.execute_action(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        signature=b"\xde\xad\xbe\xef",
        pubkey=b"\x12\x34",
        signature_scheme=ReasonCodes.SCHEME_ED25519,
    )
    assert res_ed.approved is False
    assert res_ed.reason_code == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
    assert gate.chat_call_count == 0

    # Nonce repetido
    req1 = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    assert gate.execute_action_calldata(req1.calldata).approved is True
    assert gate.chat_call_count == 1

    res_replay = gate.execute_action_calldata(req1.calldata)
    assert res_replay.approved is False
    assert res_replay.reason_code == ReasonCodes.REJECTED_REPLAY_NONCE
    assert gate.chat_call_count == 1

    # Modelo desconhecido
    unknown_model = keccak256(b"chatevm-unknown")
    req2 = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=unknown_model,
        nonce=2,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    res_unknown = gate.execute_action_calldata(req2.calldata)
    assert res_unknown.approved is False
    assert res_unknown.reason_code == ReasonCodes.REJECTED_UNKNOWN_MODEL
    assert gate.chat_call_count == 1


# ---------------------------------------------------------------------------
# 4. S3: Rederivação de recibo e execução do script standalone verify_receipt.py
# ---------------------------------------------------------------------------


def test_s3_receipt_rederivation_and_standalone_verify_receipt_cli(tmp_path: Path) -> None:
    gate = Stage0GateSimulator()
    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=7,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    res = gate.execute_action_calldata(req.calldata)
    assert res.approved is True

    tx_hash = bytes_to_hex(keccak256(b"tx-stage0-007"))
    tx_receipt = {
        "transactionHash": tx_hash,
        "blockNumber": "0x10",
        "status": "0x1",
        "logs": gate.emitted_logs,
    }

    with MockJsonRpcServer(
        tx_receipts={tx_hash: tx_receipt},
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as rpc_server:
        # 4a. Validação via cliente da biblioteca (JsonRpcClient + verify_stage0_receipt)
        client = JsonRpcClient(rpc_server.url)
        assert client.eth_chain_id() == CHAIN_ID

        verified = verify_stage0_receipt(
            client,
            tx_hash=tx_hash,
            prompt=PROMPT,
            nonce=7,
            expected_chat_seed=FIXED_SEED,
            expected_model_id=MODEL_ID,
            expected_receipt_hash=res.receipt_hash,
        )
        assert verified.model_address == MOCK_MODEL_ADDR
        assert verified.event.chat_seed == FIXED_SEED
        assert verified.event.model_id == MODEL_ID
        assert verified.computed_receipt_hash == res.receipt_hash
        assert verified.replay_answer.reply == DEFAULT_REPLY

        # 4b. Validação via CLI standalone verify_receipt.py com arquivo JSON de recibo
        receipt_file = tmp_path / "receipt.json"
        receipt_file.write_text(
            json.dumps(
                {
                    "tx_hash": tx_hash,
                    "prompt": PROMPT.decode("utf-8"),
                    "nonce": 7,
                    "chat_seed": bytes_to_hex(FIXED_SEED),
                    "model_id": bytes_to_hex(MODEL_ID),
                    "receipt_hash": bytes_to_hex(res.receipt_hash),
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--rpc-url",
                rpc_server.url,
                "--receipt",
                str(receipt_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        output = json.loads(proc.stdout)
        assert output["verified"] is True
        assert output["chat_seed"] == bytes_to_hex(FIXED_SEED)
        assert output["model_id"] == bytes_to_hex(MODEL_ID)
        assert output["receipt_hash"] == bytes_to_hex(res.receipt_hash)
        assert output["receipt_hash_rederived"] is True

        # 4c. Adulteração de chat_seed esperado deve falhar no CLI
        tampered_file = tmp_path / "tampered.json"
        tampered_file.write_text(
            json.dumps(
                {
                    "tx_hash": tx_hash,
                    "prompt": PROMPT.decode("utf-8"),
                    "nonce": 7,
                    "chat_seed": bytes_to_hex(keccak256(b"seed-adulterada")),
                }
            ),
            encoding="utf-8",
        )
        tampered_proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--rpc-url",
                rpc_server.url,
                "--receipt",
                str(tampered_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert tampered_proc.returncode != 0
        assert "chat_seed" in tampered_proc.stderr


def test_s3_replay_mismatch_and_reverted_tx_fail_verification() -> None:
    gate = Stage0GateSimulator()
    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    res = gate.execute_action_calldata(req.calldata)
    assert res.approved is True

    tx_hash_ok = bytes_to_hex(keccak256(b"tx-mismatch"))
    tx_hash_reverted = bytes_to_hex(keccak256(b"tx-reverted"))
    receipts = {
        tx_hash_ok: {
            "transactionHash": tx_hash_ok,
            "blockNumber": "0x20",
            "status": "0x1",
            "logs": gate.emitted_logs,
        },
        tx_hash_reverted: {
            "transactionHash": tx_hash_reverted,
            "blockNumber": "0x21",
            "status": "0x0",
            "logs": [],
        },
    }

    def replay_tampered(prompt: bytes, seed: bytes) -> Answer:
        return Answer(read=prompt, reply=b"resposta-adulterada", seed=seed)

    with MockJsonRpcServer(
        tx_receipts=receipts,
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=replay_tampered,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url)

        with pytest.raises(ReceiptVerificationError, match="replyHash"):
            verify_stage0_receipt(client, tx_hash=tx_hash_ok, prompt=PROMPT, nonce=1)

        with pytest.raises(ReceiptVerificationError, match="falhou on-chain"):
            verify_stage0_receipt(client, tx_hash=tx_hash_reverted, prompt=PROMPT, nonce=1)


# ---------------------------------------------------------------------------
# 5. Verificação AST: zero imports de `arkhe` e `web3`
# ---------------------------------------------------------------------------


def _collect_imported_roots(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def test_ast_zero_arkhe_and_web3_imports_in_verify_receipt_and_package() -> None:
    forbidden_roots = {"arkhe", "arkhe_runtime", "agi_core", "agi_n1_copilot", "web3"}

    def _is_forbidden(mod: str) -> bool:
        return mod in forbidden_roots or mod.startswith("arkhe_")

    verify_imports = _collect_imported_roots(VERIFY_RECEIPT_SCRIPT)
    forbidden = {mod for mod in verify_imports if _is_forbidden(mod)}
    assert forbidden == set(), f"Imports proibidos em verify_receipt.py: {forbidden}"

    for py_file in sorted(SRC_DIR.rglob("*.py")):
        pkg_imports = _collect_imported_roots(py_file)
        pkg_forbidden = {mod for mod in pkg_imports if _is_forbidden(mod)}
        assert pkg_forbidden == set(), f"Imports proibidos em {py_file.name}: {pkg_forbidden}"


@pytest.mark.parametrize(
    ("contract_mode", "expected_selector"),
    [
        ("fake_stub", function_selector("isActionAllowed(bytes32,bytes32)")),
        ("real_safety_plane", function_selector("evaluateAction(bytes32,bytes32,bytes32)")),
    ],
)
def test_safety_plane_contract_selectors_fake_and_real(
    contract_mode: str, expected_selector: bytes
) -> None:
    """Teste de contrato parametrizado (passo 3a) validando seletores fake e real no manifesto."""
    verified = verify_pinned_abis()
    assert len(verified) == 20
    assert {
        "ActionGate",
        "AegisPolicyRegistry",
        "AgiN1GateFacade",
        "AutomataDcapQuoteAdapter",
        "Bls12381VerifierAdapter",
        "Bn254Groth16Adapter",
        "IChatModel",
        "IOpenACVerifier",
        "ISeamS6",
        "ISeamS7",
        "LeanIMTPlus",
        "MetacognitiveGate",
        "ModelRegistry",
        "PqStarkVerifierAdapter",
        "ProofSchemeRouter",
        "SafetyPlane",
        "SeamS6AxiomaticCore",
        "SeamS7AuthorityVerifier",
        "Uni7BridgeReceiver",
        "WavsSgxTeeVerifier",
    } == set(verified.keys())
    assert ACTION_RECEIPT_ANCHORED_TOPIC == keccak256(
        b"ActionReceiptAnchored(bytes32,bytes32,bytes32,uint8,string,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
    )

    if contract_mode == "fake_stub":
        assert (
            selector_from_abi(
                "SafetyPlane",
                "isActionAllowed",
                input_types=("bytes32", "bytes32"),
            )
            == expected_selector
        )
    else:
        assert SELECTOR_EVALUATE_ACTION == expected_selector
        assert (
            selector_from_abi(
                "SafetyPlane",
                "evaluateAction",
                input_types=("bytes32", "bytes32", "bytes32"),
            )
            == expected_selector
        )
        abi_entries = load_contract_abi("SafetyPlane")
        eval_entries = [e for e in abi_entries if e.get("name") == "evaluateAction"]
        eval_input_sigs = {tuple(i["type"] for i in e["inputs"]) for e in eval_entries}
        assert ("bytes32", "bytes32", "bytes32") in eval_input_sigs


def test_seam_agievm_verifier_stage3_manifest_selectors() -> None:
    """Teste de costura (passo 3b) garantindo derivação dos seletores Stage 0 + V2 via manifesto."""
    assert selector_from_abi(
        "SafetyPlane",
        "evaluateAction",
        input_types=("bytes32", "bytes32", "bytes32"),
    ) == function_selector("evaluateAction(bytes32,bytes32,bytes32)")
    assert selector_from_abi(
        "ActionGate",
        "executeAction",
        input_types=(
            "bytes32",
            "bytes32",
            "uint256",
            "bytes",
            "bytes",
            "bytes",
            "bytes32",
            "uint64",
        ),
    ) == function_selector(
        "executeAction(bytes32,bytes32,uint256,bytes,bytes,bytes,bytes32,uint64)"
    )
    assert selector_from_abi("ActionGate", "executeRequestV2") == SELECTOR_EXECUTE_REQUEST_V2
    assert (
        selector_from_abi("ActionGate", "computeRequestV2MessageHash")
        == SELECTOR_COMPUTE_REQUEST_V2_MESSAGE_HASH
    )
    assert ACTION_RECEIPT_V2_ANCHORED_TOPIC == keccak256(
        b"ActionReceiptV2Anchored(bytes32,bytes32,bytes32,uint256,bytes32,uint256,bytes32,bytes32,bytes32,bytes32,uint256,uint8,string,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,bytes32,bytes32,bytes32)"
    )
    for contract_name in (
        "Uni7BridgeReceiver",
        "ProofSchemeRouter",
        "Bn254Groth16Adapter",
        "WavsSgxTeeVerifier",
    ):
        assert len(load_contract_abi(contract_name)) > 0


# ---------------------------------------------------------------------------
# 6. Verificação S3 dos modos stage1, stage3 e offline-mmr
# ---------------------------------------------------------------------------


def test_s3_mode_stage1_wormgraph_chain_mmr_and_cli(tmp_path: Path) -> None:
    anchor_addr = "0x000000000000000000000000000000000000a1c0"
    r1_hash = keccak256(b"wg-receipt-1")
    r2_hash = keccak256(b"wg-receipt-2")
    r3_hash = keccak256(b"wg-receipt-3")
    seed_3 = keccak256(b"wg-seed-3")

    mmr_1 = compute_wormgraph_mmr_root([r1_hash])
    mmr_2 = compute_wormgraph_mmr_root([r1_hash, r2_hash])
    mmr_3 = compute_wormgraph_mmr_root([r1_hash, r2_hash, r3_hash])

    events = [
        WormGraphReceiptAnchoredEvent(
            receipt_hash=r1_hash,
            parent_hash=ZERO_BYTES32,
            model_id=MODEL_ID,
            chat_seed=keccak256(b"wg-seed-1"),
            sequence=1,
            mmr_root=mmr_1,
            emitter=anchor_addr,
            block_number=10,
            tx_hash=bytes_to_hex(keccak256(b"tx-wg-1")),
        ),
        WormGraphReceiptAnchoredEvent(
            receipt_hash=r2_hash,
            parent_hash=r1_hash,
            model_id=MODEL_ID,
            chat_seed=keccak256(b"wg-seed-2"),
            sequence=2,
            mmr_root=mmr_2,
            emitter=anchor_addr,
            block_number=11,
            tx_hash=bytes_to_hex(keccak256(b"tx-wg-2")),
        ),
        WormGraphReceiptAnchoredEvent(
            receipt_hash=r3_hash,
            parent_hash=r2_hash,
            model_id=MODEL_ID,
            chat_seed=seed_3,
            sequence=3,
            mmr_root=mmr_3,
            emitter=anchor_addr,
            block_number=12,
            tx_hash=bytes_to_hex(keccak256(b"tx-wg-3")),
        ),
    ]
    encoded_logs = [encode_wormgraph_receipt_log(ev, anchor_addr) for ev in events]
    assert decode_wormgraph_receipt_log(encoded_logs[-1]).mmr_root == mmr_3

    with MockJsonRpcServer(
        tx_receipts={},
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
        logs=encoded_logs,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url)
        res = verify_stage1_receipts(
            client,
            anchor_address=anchor_addr,
            model_address=MOCK_MODEL_ADDR,
            prompt=PROMPT,
            expected_reply_hash=keccak256(DEFAULT_REPLY),
        )
        assert len(res.receipts) == 3
        assert res.latest_mmr_root == mmr_3
        assert res.replay_answer is not None

        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--mode",
                "stage1",
                "--rpc-url",
                rpc_server.url,
                "--anchor-address",
                anchor_addr,
                "--model-address",
                MOCK_MODEL_ADDR,
                "--prompt",
                PROMPT.decode("utf-8"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        cli_out = json.loads(proc.stdout)
        assert cli_out["verified"] is True
        assert cli_out["mode"] == "stage1"
        assert cli_out["receipt_count"] == 3
        assert cli_out["latest_mmr_root"] == bytes_to_hex(mmr_3)

    # Adulteração no mmrRoot deve falhar
    tampered_event = WormGraphReceiptAnchoredEvent(
        receipt_hash=r2_hash,
        parent_hash=r1_hash,
        model_id=MODEL_ID,
        chat_seed=keccak256(b"wg-seed-2"),
        sequence=2,
        mmr_root=keccak256(b"tampered-mmr"),
        emitter=anchor_addr,
    )
    tampered_logs = [encoded_logs[0], encode_wormgraph_receipt_log(tampered_event, anchor_addr)]
    with MockJsonRpcServer(
        tx_receipts={},
        models={},
        replay_handler=_default_replay_handler,
        logs=tampered_logs,
    ) as bad_rpc:
        with pytest.raises(ReceiptVerificationError, match="mmrRoot inválido"):
            verify_stage1_receipts(JsonRpcClient(bad_rpc.url), anchor_address=anchor_addr)


def test_s3_mode_stage3_skill_bound_and_typed_actions_and_cli(tmp_path: Path) -> None:
    skill_id = keccak256(b"skill-defi-swap-v1")
    skill_hash = keccak256(b"skill-bytecode-hash-v1")
    chat_seed = keccak256(b"stage3-seed-001")
    reply_hash = keccak256(DEFAULT_REPLY)

    # 1. Variante skill-bound (10 campos) -> emite ReceiptAnchored
    sb_receipt_hash = compute_skill_bound_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=11,
        skill_id=skill_id,
        skill_hash=skill_hash,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    sb_event = ReceiptAnchoredEvent(
        receipt_hash=sb_receipt_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        emitter=GATE_ADDR,
    )
    tx_sb = bytes_to_hex(keccak256(b"tx-stage3-sb"))

    # 2. Variante tipada (11 campos) -> emite ActionReceiptAnchored com string dappName
    typed_receipt_hash = compute_typed_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=12,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        action_type=ACTION_TYPE_STATE_TRANSITION,
        dapp_name="uniswap-v4-router",
        skill_hash=skill_hash,
    )
    typed_event = ActionReceiptAnchoredEvent(
        receipt_hash=typed_receipt_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        action_type=ACTION_TYPE_STATE_TRANSITION,
        dapp_name="uniswap-v4-router",
        skill_hash=skill_hash,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        emitter=GATE_ADDR,
    )
    typed_log = encode_action_receipt_anchored_log(typed_event, GATE_ADDR)
    decoded_typed = decode_action_receipt_anchored_log(typed_log)
    assert decoded_typed.dapp_name == "uniswap-v4-router"
    assert decoded_typed.action_type == ACTION_TYPE_STATE_TRANSITION
    assert decoded_typed.skill_hash == skill_hash

    # Caso negativo: actionType fora do enum fechado ActionGate.ActionType (0, 1, 2) deve falhar fechado
    invalid_typed_event = ActionReceiptAnchoredEvent(
        receipt_hash=typed_receipt_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        action_type=3,
        dapp_name="uniswap-v4-router",
        skill_hash=skill_hash,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        emitter=GATE_ADDR,
    )
    invalid_typed_log = encode_action_receipt_anchored_log(invalid_typed_event, GATE_ADDR)
    with pytest.raises(AbiDecodingError, match="actionType fora do enum"):
        decode_action_receipt_anchored_log(invalid_typed_log)

    tx_typed = bytes_to_hex(keccak256(b"tx-stage3-typed"))

    with MockJsonRpcServer(
        tx_receipts={
            tx_sb: {
                "transactionHash": tx_sb,
                "blockNumber": "0x20",
                "status": "0x1",
                "logs": [encode_receipt_anchored_log(sb_event, GATE_ADDR)],
            },
            tx_typed: {
                "transactionHash": tx_typed,
                "blockNumber": "0x21",
                "status": "0x1",
                "logs": [typed_log],
            },
        },
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url)

        res_sb = verify_stage3_receipt(
            client,
            tx_hash=tx_sb,
            prompt=PROMPT,
            nonce=11,
            skill_id=skill_id,
            skill_hash=skill_hash,
        )
        assert res_sb.variant == "skill-bound-10"
        assert res_sb.computed_receipt_hash == sb_receipt_hash

        res_typed = verify_stage3_receipt(
            client,
            tx_hash=tx_typed,
            prompt=PROMPT,
            nonce=12,
        )
        assert res_typed.variant == "typed-11"
        assert res_typed.computed_receipt_hash == typed_receipt_hash

        # CLI --mode stage3 para recibo tipado
        receipt_file = tmp_path / "stage3_typed.json"
        receipt_file.write_text(
            json.dumps(
                {
                    "tx_hash": tx_typed,
                    "prompt": PROMPT.decode("utf-8"),
                    "nonce": 12,
                    "skill_hash": bytes_to_hex(skill_hash),
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--mode",
                "stage3",
                "--rpc-url",
                rpc_server.url,
                "--receipt",
                str(receipt_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        cli_out = json.loads(proc.stdout)
        assert cli_out["verified"] is True
        assert cli_out["mode"] == "stage3"
        assert cli_out["variant"] == "typed-11"
        assert cli_out["dapp_name"] == "uniswap-v4-router"


def test_s3_mode_stage3_v2_receipt_and_tamper_rejection(tmp_path: Path) -> None:
    """Valida verificação S3 de `ActionReceiptV2Anchored` (15 campos) e rejeição de adulteração."""
    chat_seed = keccak256(b"v2-seed-1")
    reply_hash = keccak256(DEFAULT_REPLY)
    capability_flags = (1 << 0) | (1 << 1) | (1 << 3)
    skill_id = keccak256(b"juno.swap.v1")
    skill_hash = keccak256(b"skill-manifest-v1")
    proof_scheme_id = keccak256(b"PROOF_SCHEME_BN254_GROTH16_TEE_V1")
    proof_digest = keccak256(b"dual-factor-proof-digest-v1")

    v2_receipt_hash = compute_receipt_hash_v2(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=21,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=capability_flags,
        action_type=1,
        dapp_name="juno.swap.v1",
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=proof_digest,
    )
    v2_event = ActionReceiptV2AnchoredEvent(
        receipt_hash=v2_receipt_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=21,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=capability_flags,
        action_type=1,
        dapp_name="juno.swap.v1",
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=proof_digest,
        emitter=GATE_ADDR,
    )
    v2_log = encode_action_receipt_v2_anchored_log(v2_event, GATE_ADDR)
    decoded_v2 = decode_action_receipt_v2_anchored_log(v2_log)
    assert decoded_v2.capability_flags == capability_flags
    assert decoded_v2.dapp_name == "juno.swap.v1"
    assert decoded_v2.proof_digest == proof_digest

    tampered_event = ActionReceiptV2AnchoredEvent(
        receipt_hash=v2_receipt_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=21,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=capability_flags,
        action_type=1,
        dapp_name="juno.swap.v1",
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=b"\xee" * 32,
        emitter=GATE_ADDR,
    )
    tampered_log = encode_action_receipt_v2_anchored_log(tampered_event, GATE_ADDR)

    tx_v2 = bytes_to_hex(keccak256(b"tx-stage3-v2"))
    tx_v2_bad = bytes_to_hex(keccak256(b"tx-stage3-v2-bad"))

    with MockJsonRpcServer(
        tx_receipts={
            tx_v2: {
                "transactionHash": tx_v2,
                "blockNumber": "0x22",
                "status": "0x1",
                "logs": [v2_log],
            },
            tx_v2_bad: {
                "transactionHash": tx_v2_bad,
                "blockNumber": "0x23",
                "status": "0x1",
                "logs": [tampered_log],
            },
        },
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url)
        res_v2 = verify_stage3_receipt(client, tx_hash=tx_v2, prompt=PROMPT)
        assert res_v2.variant == "v2-15"
        assert res_v2.computed_receipt_hash == v2_receipt_hash

        with pytest.raises(ReceiptVerificationError, match="receiptHash V2 rederivado"):
            verify_stage3_receipt(client, tx_hash=tx_v2_bad, prompt=PROMPT)

        receipt_file = tmp_path / "stage3_v2.json"
        receipt_file.write_text(
            json.dumps(
                {
                    "tx_hash": tx_v2,
                    "prompt": PROMPT.decode("utf-8"),
                    "nonce": 21,
                    "skill_id": bytes_to_hex(skill_id),
                    "skill_hash": bytes_to_hex(skill_hash),
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--mode",
                "stage3",
                "--rpc-url",
                rpc_server.url,
                "--receipt",
                str(receipt_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        cli_out = json.loads(proc.stdout)
        assert cli_out["verified"] is True
        assert cli_out["mode"] == "stage3"
        assert cli_out["variant"] == "v2-15"
        assert cli_out["capability_flags"] == capability_flags
        assert cli_out["proof_digest"] == bytes_to_hex(proof_digest)


def test_s3_mode_offline_mmr_blake3_vectors_and_cli(tmp_path: Path) -> None:
    # Vetor oficial BLAKE3-256 para entrada vazia
    assert blake3_hash(b"").hex() == (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    )

    chat_seed = keccak256(b"offline-seed-1")
    reply_hash = keccak256(DEFAULT_REPLY)
    receipt_hash = compute_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=5,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )

    # Constrói árvore AKG-MMR-v2 com 3 folhas: pico 0 (altura 1 = h(leaf0, leaf1)), pico 1 (altura 0 = leaf2)
    leaf0 = hash_mmr_leaf(receipt_hash)
    leaf1 = hash_mmr_leaf(keccak256(b"other-leaf-1"))
    leaf2 = hash_mmr_leaf(keccak256(b"other-leaf-2"))
    peak0 = hash_mmr_node(leaf0, leaf1)
    peak1 = leaf2
    onchain_root = bag_mmr_peaks([peak0, peak1])

    bundle = {
        "onchain_root": bytes_to_hex(onchain_root),
        "receipt": {
            "receipt_hash": bytes_to_hex(receipt_hash),
            "proposal_hash": bytes_to_hex(PROPOSAL_HASH),
            "model_id": bytes_to_hex(MODEL_ID),
            "nonce": 5,
            "chat_seed": bytes_to_hex(chat_seed),
            "reply_hash": bytes_to_hex(reply_hash),
            "gate_version": bytes_to_hex(GATE_VERSION),
            "policy_id": bytes_to_hex(POLICY_ID),
            "signature_scheme": bytes_to_hex(ReasonCodes.SCHEME_ECDSA_SECP256K1),
        },
        "mmr_proof": {
            "leaf_digest": bytes_to_hex(receipt_hash),
            "siblings": [{"hash": bytes_to_hex(leaf1), "side": "right"}],
            "peaks": [bytes_to_hex(peak0), bytes_to_hex(peak1)],
            "peak_index": 0,
        },
    }

    res = verify_offline_mmr_bundle(bundle)
    assert res.verified is True
    assert res.onchain_root == bytes_to_hex(onchain_root)

    bundle_file = tmp_path / "offline_bundle.json"
    bundle_file.write_text(json.dumps(bundle), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFY_RECEIPT_SCRIPT),
            "--mode",
            "offline-mmr",
            "--bundle",
            str(bundle_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cli_out = json.loads(proc.stdout)
    assert cli_out["verified"] is True
    assert cli_out["mode"] == "offline-mmr"

    # Adulteração na raiz on-chain deve falhar
    bad_bundle = dict(bundle)
    bad_bundle["onchain_root"] = bytes_to_hex(keccak256(b"wrong-root"))
    with pytest.raises(ReceiptVerificationError, match="mmr_root_mismatch"):
        verify_offline_mmr_bundle(bad_bundle)


def test_s3_stage3_verifies_canonical_action_gate_v2_golden_log() -> None:
    """Valida verificação S3 contra vetores golden reais de `ActionGate.sol` (`0440bbd8c`, 22 parâmetros / 19 palavras)."""
    from agievm_verifier.abi import CANONICAL_CONSTITUTIONAL_ROOT

    # Vetor golden 1 (672 bytes): emitido por ActionGate.sol (0440bbd8c) com gasUsed=0,
    # dappName="juno.swap.v1", Seam S6 ativo (hash de 17 campos), campos HTN zerados e
    # dapp_offset=0x260 (608), alinhado com ActionGate.json canônico.
    golden_topic0 = bytes_to_hex(ACTION_RECEIPT_V2_ANCHORED_TOPIC)
    golden_receipt_hash = "0x35790ae7c6cccf1806fffe9fde10b05462b1e6e0d82b9a19fa10ab336bcab841"
    golden_proposal_hash = "0x06f0addc1dc132b0f0ca300f76ff7a6c098454288d6d30baff3b92762af79e4f"
    golden_model_id = "0xf7b70dcaed300726ed226ff429469b6a086f3382b4f875e793df9730cf1d9e45"
    golden_data = (
        "0x"
        "000000000000000000000000000000000000000000000000000000000000002a"
        "bc242f83d2a033fc57189ae9ca3f19fef506ed40735e59017b75a74afbb5784c"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "40c014384969cc61b960c9fab88f62d0b54cd27d68b34e34437f7aa4d1de32d3"
        "63d190a2e21bddec9b62de5999ddddf9a7765bf980785cf03297fc484650acd6"
        "587b6954188a0f953d4494b8cb3c3ed1fb3cc90ae027979da411962d9a0d501e"
        "96eac0935664d19b611cbe212cd7f5eddedcaa2eba334832172d3b2e06dcf8c5"
        "000000000000000000000000000000000000000000000000000000000000000b"
        "0000000000000000000000000000000000000000000000000000000000000001"
        "0000000000000000000000000000000000000000000000000000000000000260"
        "7ca3ac44f20ee824b45fec93f99719f01c0221ae338b627213de198a6751ebec"
        "897f72e3f475c8190c70885b178c9217c1dfb1f22462b703eef7c061ac084846"
        "15871e53162fb5e77cda3132b8566f1eab17eb02cbb028bfb25027e1c5b11c4c"
        "1b1d7a4c58eecded29e9635f6729fd7859de374e5ba24eab5f0cbe4de046a494"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "c5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e"
        "80020bf5fcb49d02c4c5d6d6084ecb16a618b4d903176062e5d798dd9cab7830"
        "000000000000000000000000000000000000000000000000000000000000000c"
        "6a756e6f2e737761702e76310000000000000000000000000000000000000000"
    )
    golden_log = {
        "address": GATE_ADDR,
        "topics": [
            golden_topic0,
            golden_receipt_hash,
            golden_proposal_hash,
            golden_model_id,
        ],
        "data": golden_data,
    }
    assert len(hex_to_bytes(golden_data)) == 672

    # Vetor golden 2 (640 bytes): caso de borda dappName="" e Seam S6/HTN zerados (hash de 15 campos;
    # 19 palavras = 608 + length 0 = 32)
    empty_dapp_receipt_hash = "0x6ca7dd631f13dbe70ba838a6d77ecf85525ed234602a9a1798cceeba29aefa03"
    empty_dapp_data = (
        "0x"
        "000000000000000000000000000000000000000000000000000000000000002b"
        "f0efc103839e6d8d9d63b525e3a2f92db8c92298418a15804f0b410f8f759fbb"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "40c014384969cc61b960c9fab88f62d0b54cd27d68b34e34437f7aa4d1de32d3"
        "63d190a2e21bddec9b62de5999ddddf9a7765bf980785cf03297fc484650acd6"
        "587b6954188a0f953d4494b8cb3c3ed1fb3cc90ae027979da411962d9a0d501e"
        "96eac0935664d19b611cbe212cd7f5eddedcaa2eba334832172d3b2e06dcf8c5"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000260"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
        "0000000000000000000000000000000000000000000000000000000000000000"
    )
    empty_dapp_log = {
        "address": GATE_ADDR,
        "topics": [
            golden_topic0,
            empty_dapp_receipt_hash,
            golden_proposal_hash,
            golden_model_id,
        ],
        "data": empty_dapp_data,
    }
    assert len(hex_to_bytes(empty_dapp_data)) == 640

    # Rejeição fail-closed de dapp_offset != 608 (ex.: layouts legados de 416, 480 ou 576 bytes)
    for invalid_offset in (416, 480, 576):
        bad_offset_bytes = bytearray(hex_to_bytes(golden_data))
        bad_offset_bytes[288:320] = encode_uint256(invalid_offset)
        bad_offset_log = {
            "address": GATE_ADDR,
            "topics": golden_log["topics"],
            "data": bytes_to_hex(bytes(bad_offset_bytes)),
        }
        with pytest.raises(AbiDecodingError, match="Offset ABI inválido"):
            decode_action_receipt_v2_anchored_log(bad_offset_log)

    tx_full = bytes_to_hex(keccak256(b"tx-golden-v2-full"))
    tx_empty = bytes_to_hex(keccak256(b"tx-golden-v2-empty-dapp"))

    with MockJsonRpcServer(
        tx_receipts={
            tx_full: {
                "transactionHash": tx_full,
                "blockNumber": "0x44",
                "status": "0x1",
                "logs": [golden_log],
            },
            tx_empty: {
                "transactionHash": tx_empty,
                "blockNumber": "0x45",
                "status": "0x1",
                "logs": [empty_dapp_log],
            },
        },
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url)

        res_full = verify_stage3_receipt(
            client,
            tx_hash=tx_full,
            prompt=PROMPT,
            nonce=42,
            expected_receipt_hash=golden_receipt_hash,
            expected_constitutional_root=CANONICAL_CONSTITUTIONAL_ROOT,
            require_seam_s6=True,
        )
        assert res_full.variant == "v2-15"
        assert isinstance(res_full.event, ActionReceiptV2AnchoredEvent)
        assert res_full.event.dapp_name == "juno.swap.v1"
        assert res_full.event.capability_flags == ((1 << 0) | (1 << 1) | (1 << 3))
        assert res_full.event.constitutional_root == CANONICAL_CONSTITUTIONAL_ROOT
        assert res_full.computed_receipt_hash == hex_to_bytes(golden_receipt_hash, expected_len=32)

        res_empty = verify_stage3_receipt(
            client,
            tx_hash=tx_empty,
            prompt=PROMPT,
            nonce=43,
            expected_receipt_hash=empty_dapp_receipt_hash,
        )
        assert res_empty.variant == "v2-15"
        assert isinstance(res_empty.event, ActionReceiptV2AnchoredEvent)
        assert res_empty.event.dapp_name == ""
        assert res_empty.event.constitutional_root == ZERO_BYTES32
        assert res_empty.event.quorum_digest == ZERO_BYTES32
        assert res_empty.computed_receipt_hash == hex_to_bytes(
            empty_dapp_receipt_hash, expected_len=32
        )


def test_verify_receipt_s6_rejects_hold_or_root_mismatch(tmp_path: Path) -> None:
    """Valida decodificação de `constitutionalRoot`/`quorumDigest` e rejeição fail-closed em HOLD ou divergência de raiz."""
    from agievm_verifier.abi import CANONICAL_CONSTITUTIONAL_ROOT

    quorum_digest = keccak256(b"quorum-l7-camada0-v1")
    wrong_root = keccak256(b"wrong-constitutional-root")
    chat_seed = keccak256(b"s6-seed-1")
    reply_hash = keccak256(DEFAULT_REPLY)

    # 1. Recibo V2 válido com constitutionalRoot canônico e quorumDigest não-nulo
    valid_hash = compute_receipt_hash_v2(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=99,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        constitutional_root=CANONICAL_CONSTITUTIONAL_ROOT,
        quorum_digest=quorum_digest,
    )
    valid_event = ActionReceiptV2AnchoredEvent(
        receipt_hash=valid_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=99,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=0,
        action_type=0,
        dapp_name="",
        skill_id=ZERO_BYTES32,
        skill_hash=ZERO_BYTES32,
        proof_scheme_id=ZERO_BYTES32,
        proof_digest=ZERO_BYTES32,
        constitutional_root=CANONICAL_CONSTITUTIONAL_ROOT,
        quorum_digest=quorum_digest,
        emitter=GATE_ADDR,
    )
    valid_log = encode_action_receipt_v2_anchored_log(valid_event, GATE_ADDR)
    decoded = decode_action_receipt_v2_anchored_log(valid_log)
    assert decoded.constitutional_root == CANONICAL_CONSTITUTIONAL_ROOT
    assert decoded.quorum_digest == quorum_digest

    # 2. Recibo V2 sem âncoras Seam S6 (zeros)
    zero_s6_hash = compute_receipt_hash_v2(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=100,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    zero_s6_event = ActionReceiptV2AnchoredEvent(
        receipt_hash=zero_s6_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=100,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=0,
        action_type=0,
        dapp_name="",
        skill_id=ZERO_BYTES32,
        skill_hash=ZERO_BYTES32,
        proof_scheme_id=ZERO_BYTES32,
        proof_digest=ZERO_BYTES32,
        emitter=GATE_ADDR,
    )
    zero_s6_log = encode_action_receipt_v2_anchored_log(zero_s6_event, GATE_ADDR)

    tx_valid = bytes_to_hex(keccak256(b"tx-s6-valid"))
    tx_zero = bytes_to_hex(keccak256(b"tx-s6-zero"))

    with MockJsonRpcServer(
        tx_receipts={
            tx_valid: {
                "transactionHash": tx_valid,
                "blockNumber": "0x40",
                "status": "0x1",
                "logs": [valid_log],
            },
            tx_zero: {
                "transactionHash": tx_zero,
                "blockNumber": "0x41",
                "status": "0x1",
                "logs": [zero_s6_log],
            },
        },
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url)

        # Aprova recibo V2 com Seam S6 canônico válido
        res_ok = verify_stage3_receipt(
            client,
            tx_hash=tx_valid,
            prompt=PROMPT,
            nonce=99,
            expected_constitutional_root=CANONICAL_CONSTITUTIONAL_ROOT,
            require_seam_s6=True,
        )
        assert isinstance(res_ok.event, ActionReceiptV2AnchoredEvent)
        assert res_ok.event.constitutional_root == CANONICAL_CONSTITUTIONAL_ROOT
        assert res_ok.event.quorum_digest == quorum_digest
        assert res_ok.computed_receipt_hash == valid_hash

        # Rejeita fail-closed em WARDEN_HOLD
        with pytest.raises(ReceiptVerificationError, match="WARDEN_HOLD"):
            verify_stage3_receipt(
                client,
                tx_hash=tx_valid,
                prompt=PROMPT,
                reason_code=ReasonCodes.WARDEN_HOLD,
            )

        # Rejeita fail-closed em divergência de constitutionalRoot
        with pytest.raises(ReceiptVerificationError, match="Divergência em constitutionalRoot"):
            verify_stage3_receipt(
                client,
                tx_hash=tx_valid,
                prompt=PROMPT,
                expected_constitutional_root=wrong_root,
                require_seam_s6=True,
            )

        # Rejeita fail-closed quando require_seam_s6=True sobre recibo com âncoras zeradas
        with pytest.raises(ReceiptVerificationError, match="constitutionalRoot nulo"):
            verify_stage3_receipt(
                client,
                tx_hash=tx_zero,
                prompt=PROMPT,
                require_seam_s6=True,
            )

        # CLI verify_receipt.py aprova recibo V2 válido com --require-seam-s6
        receipt_file = tmp_path / "s6_valid_v2.json"
        receipt_file.write_text(
            json.dumps(
                {
                    "tx_hash": tx_valid,
                    "prompt": PROMPT.decode("utf-8"),
                    "nonce": 99,
                    "expected_constitutional_root": bytes_to_hex(CANONICAL_CONSTITUTIONAL_ROOT),
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--mode",
                "stage3",
                "--rpc-url",
                rpc_server.url,
                "--receipt",
                str(receipt_file),
                "--require-seam-s6",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        cli_out = json.loads(proc.stdout)
        assert cli_out["verified"] is True
        assert cli_out["constitutional_root"] == bytes_to_hex(CANONICAL_CONSTITUTIONAL_ROOT)
        assert cli_out["quorum_digest"] == bytes_to_hex(quorum_digest)


def test_agievm_verify_cli_entrypoint_and_structured_exit_codes(tmp_path: Path) -> None:
    """Teste de integração do consumidor: entrypoint `agievm-verify`, `error_code` e códigos 0/2/3/4."""
    import shutil
    import socket
    import threading
    import tomllib
    from http.server import BaseHTTPRequestHandler, HTTPServer

    # 1. Valida registro de [project.scripts] em pyproject.toml
    pyproject_data = tomllib.loads((VERIFIER_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    scripts = pyproject_data.get("project", {}).get("scripts", {})
    assert scripts.get("agievm-verify") == "agievm_verifier.cli:main"

    # Resolve executável instalado no ambiente ou fallback para módulo
    installed_bin = Path(sys.executable).parent / "agievm-verify"
    if not installed_bin.exists():
        found = shutil.which("agievm-verify")
        if found:
            installed_bin = Path(found)
    cli_cmd = (
        [str(installed_bin)]
        if installed_bin.exists()
        else [sys.executable, "-m", "agievm_verifier.cli"]
    )

    # 2. Exit 0: execução fora do diretório do repositório com bundle offline-mmr válido
    chat_seed = keccak256(b"cli-offline-seed-1")
    reply_hash = keccak256(DEFAULT_REPLY)
    receipt_hash = compute_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=9,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    leaf0 = hash_mmr_leaf(receipt_hash)
    leaf1 = hash_mmr_leaf(keccak256(b"cli-other-leaf"))
    peak0 = hash_mmr_node(leaf0, leaf1)
    onchain_root = bag_mmr_peaks([peak0])
    valid_bundle = {
        "onchain_root": bytes_to_hex(onchain_root),
        "receipt": {
            "receipt_hash": bytes_to_hex(receipt_hash),
            "proposal_hash": bytes_to_hex(PROPOSAL_HASH),
            "model_id": bytes_to_hex(MODEL_ID),
            "nonce": 9,
            "chat_seed": bytes_to_hex(chat_seed),
            "reply_hash": bytes_to_hex(reply_hash),
            "gate_version": bytes_to_hex(GATE_VERSION),
            "policy_id": bytes_to_hex(POLICY_ID),
            "signature_scheme": bytes_to_hex(ReasonCodes.SCHEME_ECDSA_SECP256K1),
        },
        "mmr_proof": {
            "leaf_digest": bytes_to_hex(receipt_hash),
            "siblings": [{"hash": bytes_to_hex(leaf1), "side": "right"}],
            "peaks": [bytes_to_hex(peak0)],
            "peak_index": 0,
        },
    }
    valid_bundle_file = tmp_path / "valid_bundle.json"
    valid_bundle_file.write_text(json.dumps(valid_bundle), encoding="utf-8")

    ok_proc = subprocess.run(
        [*cli_cmd, "--mode", "offline-mmr", "--bundle", str(valid_bundle_file)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    assert json.loads(ok_proc.stdout)["verified"] is True

    # 3. Exit 2: CLI_USAGE_ERROR (argumentos faltando ou flag desconhecida)
    usage_proc = subprocess.run(
        [*cli_cmd, "--mode", "stage3"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert usage_proc.returncode == 2
    usage_err = json.loads(usage_proc.stderr)
    assert usage_err["verified"] is False
    assert usage_err["mode"] == "stage3"
    assert usage_err["error_code"] == "CLI_USAGE_ERROR"
    assert usage_err["error"]

    # 4. Exit 2: INVALID_RECEIPT_JSON (JSON malformado em --bundle e não-objeto em --receipt)
    bad_json_file = tmp_path / "broken.json"
    bad_json_file.write_text("{not-valid-json", encoding="utf-8")
    bad_json_proc = subprocess.run(
        [*cli_cmd, "--mode", "offline-mmr", "--bundle", str(bad_json_file)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_json_proc.returncode == 2
    bad_json_err = json.loads(bad_json_proc.stderr)
    assert bad_json_err["verified"] is False
    assert bad_json_err["mode"] == "offline-mmr"
    assert bad_json_err["error_code"] == "INVALID_RECEIPT_JSON"

    list_json_file = tmp_path / "list_receipt.json"
    list_json_file.write_text("[1, 2, 3]", encoding="utf-8")
    list_json_proc = subprocess.run(
        [
            *cli_cmd,
            "--mode",
            "stage0",
            "--rpc-url",
            "http://127.0.0.1:1",
            "--receipt",
            str(list_json_file),
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert list_json_proc.returncode == 2
    list_json_err = json.loads(list_json_proc.stderr)
    assert list_json_err["verified"] is False
    assert list_json_err["error_code"] == "INVALID_RECEIPT_JSON"

    # 5. Exit 3: MMR_PROOF_INVALID, RECEIPT_NOT_FOUND, TX_REVERTED, VERIFICATION_MISMATCH
    bad_mmr_bundle = dict(valid_bundle)
    bad_mmr_bundle["onchain_root"] = bytes_to_hex(keccak256(b"tampered-root"))
    bad_mmr_file = tmp_path / "bad_mmr.json"
    bad_mmr_file.write_text(json.dumps(bad_mmr_bundle), encoding="utf-8")
    mmr_proc = subprocess.run(
        [*cli_cmd, "--mode", "offline-mmr", "--bundle", str(bad_mmr_file)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert mmr_proc.returncode == 3
    mmr_err = json.loads(mmr_proc.stderr)
    assert mmr_err["verified"] is False
    assert mmr_err["mode"] == "offline-mmr"
    assert mmr_err["error_code"] == "MMR_PROOF_INVALID"

    tx_reverted = bytes_to_hex(keccak256(b"cli-tx-reverted"))
    tx_missing = bytes_to_hex(keccak256(b"cli-tx-missing"))
    with MockJsonRpcServer(
        tx_receipts={
            tx_reverted: {
                "transactionHash": tx_reverted,
                "blockNumber": "0x10",
                "status": "0x0",
                "logs": [],
            }
        },
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as rpc_server:
        reverted_proc = subprocess.run(
            [
                *cli_cmd,
                "--mode",
                "stage0",
                "--rpc-url",
                rpc_server.url,
                "--tx-hash",
                tx_reverted,
                "--prompt",
                "hello",
            ],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            check=False,
        )
        assert reverted_proc.returncode == 3
        assert json.loads(reverted_proc.stderr)["error_code"] == "TX_REVERTED"

        missing_proc = subprocess.run(
            [
                *cli_cmd,
                "--mode",
                "stage0",
                "--rpc-url",
                rpc_server.url,
                "--tx-hash",
                tx_missing,
                "--prompt",
                "hello",
            ],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            check=False,
        )
        assert missing_proc.returncode == 3
        assert json.loads(missing_proc.stderr)["error_code"] == "RECEIPT_NOT_FOUND"

    # 6. Exit 4: RPC_TRANSPORT_ERROR (porta fechada) e RPC_PROTOCOL_ERROR (envelope inválido)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]

    transport_proc = subprocess.run(
        [
            *cli_cmd,
            "--mode",
            "stage3",
            "--rpc-url",
            f"http://127.0.0.1:{closed_port}",
            "--tx-hash",
            tx_missing,
            "--prompt",
            "hello",
            "--timeout",
            "1.0",
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert transport_proc.returncode == 4
    transport_err = json.loads(transport_proc.stderr)
    assert transport_err["verified"] is False
    assert transport_err["mode"] == "stage3"
    assert transport_err["error_code"] == "RPC_TRANSPORT_ERROR"

    class _InvalidJsonRpcHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = json.dumps(
                {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "upstream err"}}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    proto_server = HTTPServer(("127.0.0.1", 0), _InvalidJsonRpcHandler)
    proto_thread = threading.Thread(target=proto_server.serve_forever, daemon=True)
    proto_thread.start()
    try:
        proto_port = proto_server.server_address[1]
        proto_proc = subprocess.run(
            [
                *cli_cmd,
                "--mode",
                "stage0",
                "--rpc-url",
                f"http://127.0.0.1:{proto_port}",
                "--tx-hash",
                tx_missing,
                "--prompt",
                "hello",
            ],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        proto_server.shutdown()
        proto_server.server_close()
    assert proto_proc.returncode == 4
    proto_err = json.loads(proto_proc.stderr)
    assert proto_err["verified"] is False
    assert proto_err["error_code"] == "RPC_PROTOCOL_ERROR"


def test_verifier_cli_structured_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Teste consumidor exigindo códigos de erro e saída (0, 2, 3, 4) em `agievm_verifier.cli`."""
    from agievm_verifier import cli as verifier_cli

    assert verifier_cli.EXIT_OK == 0
    assert verifier_cli.EXIT_USAGE_ERROR == 2
    assert verifier_cli.EXIT_VERIFICATION_ERROR == 3
    assert verifier_cli.EXIT_RPC_ERROR == 4
    assert verifier_cli.ERROR_CLI_USAGE == "CLI_USAGE_ERROR"
    assert verifier_cli.ERROR_INVALID_RECEIPT_JSON == "INVALID_RECEIPT_JSON"
    assert verifier_cli.ERROR_VERIFICATION_MISMATCH == "VERIFICATION_MISMATCH"
    assert verifier_cli.ERROR_RPC_TRANSPORT == "RPC_TRANSPORT_ERROR"
    assert verifier_cli.ERROR_RPC_PROTOCOL == "RPC_PROTOCOL_ERROR"

    # 1. Erro de uso CLI (flag desconhecida e falta de --rpc-url) -> exit 2 + CLI_USAGE_ERROR
    rc_flag = verifier_cli.main(["--flag-inexistente"])
    captured = capsys.readouterr()
    assert rc_flag == 2
    err_flag = json.loads(captured.err)
    assert err_flag["ok"] is False
    assert err_flag["command"] == "verify"
    assert err_flag["verified"] is False
    assert err_flag["error_code"] == "CLI_USAGE_ERROR"

    rc_usage = verifier_cli.main(["--mode", "stage0"])
    captured = capsys.readouterr()
    assert rc_usage == 2
    err_usage = json.loads(captured.err)
    assert err_usage["ok"] is False
    assert err_usage["verified"] is False
    assert err_usage["error_code"] == "CLI_USAGE_ERROR"

    # 2. JSON inválido e JSON não-objeto -> exit 2 + INVALID_RECEIPT_JSON
    bad_json = tmp_path / "broken.json"
    bad_json.write_text("{json-invalido", encoding="utf-8")
    rc_bad_json = verifier_cli.main(["--mode", "offline-mmr", "--bundle", str(bad_json)])
    captured = capsys.readouterr()
    assert rc_bad_json == 2
    err_bad_json = json.loads(captured.err)
    assert err_bad_json["ok"] is False
    assert err_bad_json["verified"] is False
    assert err_bad_json["error_code"] == "INVALID_RECEIPT_JSON"

    list_json = tmp_path / "list.json"
    list_json.write_text("[]", encoding="utf-8")
    rc_list_json = verifier_cli.main(["--mode", "offline-mmr", "--bundle", str(list_json)])
    captured = capsys.readouterr()
    assert rc_list_json == 2
    assert json.loads(captured.err)["error_code"] == "INVALID_RECEIPT_JSON"

    # 3. Divergência criptográfica offline-mmr -> exit 3 + MMR_PROOF_INVALID (e 0 quando válido)
    chat_seed = keccak256(b"cli-structured-seed")
    reply_hash = keccak256(DEFAULT_REPLY)
    receipt_hash = compute_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=11,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    leaf0 = hash_mmr_leaf(receipt_hash)
    onchain_root = bag_mmr_peaks([leaf0])
    valid_bundle = {
        "onchain_root": bytes_to_hex(onchain_root),
        "receipt": {
            "receipt_hash": bytes_to_hex(receipt_hash),
            "proposal_hash": bytes_to_hex(PROPOSAL_HASH),
            "model_id": bytes_to_hex(MODEL_ID),
            "nonce": 11,
            "chat_seed": bytes_to_hex(chat_seed),
            "reply_hash": bytes_to_hex(reply_hash),
            "gate_version": bytes_to_hex(GATE_VERSION),
            "policy_id": bytes_to_hex(POLICY_ID),
            "signature_scheme": bytes_to_hex(ReasonCodes.SCHEME_ECDSA_SECP256K1),
        },
        "mmr_proof": {
            "leaf_digest": bytes_to_hex(receipt_hash),
            "siblings": [],
            "peaks": [bytes_to_hex(leaf0)],
            "peak_index": 0,
        },
    }
    valid_bundle_file = tmp_path / "valid_bundle.json"
    valid_bundle_file.write_text(json.dumps(valid_bundle), encoding="utf-8")
    rc_ok = verifier_cli.main(["--mode", "offline-mmr", "--bundle", str(valid_bundle_file)])
    captured = capsys.readouterr()
    assert rc_ok == 0
    ok_payload = json.loads(captured.out)
    assert ok_payload["ok"] is True
    assert ok_payload["verified"] is True

    tampered_bundle = dict(valid_bundle)
    tampered_bundle["onchain_root"] = bytes_to_hex(keccak256(b"tampered-root"))
    tampered_file = tmp_path / "tampered_bundle.json"
    tampered_file.write_text(json.dumps(tampered_bundle), encoding="utf-8")
    rc_mismatch = verifier_cli.main(["--mode", "offline-mmr", "--bundle", str(tampered_file)])
    captured = capsys.readouterr()
    assert rc_mismatch == 3
    err_mismatch = json.loads(captured.err)
    assert err_mismatch["ok"] is False
    assert err_mismatch["verified"] is False
    assert err_mismatch["error_code"] == "MMR_PROOF_INVALID"

    # 4. Erro de transporte RPC (porta indisponível) -> exit 4 + RPC_TRANSPORT_ERROR
    rc_transport = verifier_cli.main(
        [
            "--mode",
            "stage0",
            "--rpc-url",
            "http://127.0.0.1:1",
            "--tx-hash",
            bytes_to_hex(keccak256(b"tx-unreachable")),
            "--prompt",
            "teste",
            "--timeout",
            "1.0",
        ]
    )
    captured = capsys.readouterr()
    assert rc_transport == 4
    err_transport = json.loads(captured.err)
    assert err_transport["ok"] is False
    assert err_transport["verified"] is False
    assert err_transport["error_code"] == "RPC_TRANSPORT_ERROR"

    # 5. Erro de protocolo JSON-RPC -> exit 4 + RPC_PROTOCOL_ERROR
    class _ProtocolErrorHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": -32000, "message": "execution reverted"},
                }
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            _ = (format, args)

    err_server = ThreadingHTTPServer(("127.0.0.1", 0), _ProtocolErrorHandler)
    err_thread = threading.Thread(target=err_server.serve_forever, daemon=True)
    err_thread.start()
    try:
        err_url = f"http://127.0.0.1:{err_server.server_address[1]}"
        rc_proto = verifier_cli.main(
            [
                "--mode",
                "stage0",
                "--rpc-url",
                err_url,
                "--tx-hash",
                bytes_to_hex(keccak256(b"tx-proto-error")),
                "--prompt",
                "teste",
            ]
        )
        captured = capsys.readouterr()
        assert rc_proto == 4
        err_proto = json.loads(captured.err)
        assert err_proto["ok"] is False
        assert err_proto["verified"] is False
        assert err_proto["error_code"] == "RPC_PROTOCOL_ERROR"
    finally:
        err_server.shutdown()
        err_server.server_close()
        err_thread.join(timeout=2.0)

    # 6. Wrapper verify_receipt.py preserva exatamente o mesmo código de saída e envelope
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFY_RECEIPT_SCRIPT),
            "--mode",
            "offline-mmr",
            "--bundle",
            str(tampered_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 3
    wrapper_err = json.loads(proc.stderr)
    assert wrapper_err["error_code"] == "MMR_PROOF_INVALID"
    assert wrapper_err["verified"] is False


def test_cli_verifies_v2_action_receipt_and_replay(tmp_path: Path) -> None:
    """Valida `verify_tx_receipt_auto` (modo auto/stage3) e CLI sobre `ActionReceiptV2Anchored` + `replay()`."""
    from agievm_verifier.client import verify_tx_receipt_auto

    chat_seed = keccak256(b"cli-v2-auto-seed")
    reply_hash = keccak256(DEFAULT_REPLY)
    skill_id = keccak256(b"skill.auto.v2")
    skill_hash = keccak256(b"skill.auto.v2.hash")
    proof_scheme_id = keccak256(b"PROOF_BN254_GROTH16")
    proof_digest = keccak256(b"proof.auto.v2")
    constitutional_root = keccak256(b"constitutional.root.v2")
    quorum_digest = keccak256(b"quorum.digest.v2")
    nonce = 77
    dapp_name = "arkhe-auto-v2"

    v2_receipt_hash = compute_receipt_hash_v2(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=nonce,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=3,
        action_type=1,
        dapp_name=dapp_name,
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=proof_digest,
        constitutional_root=constitutional_root,
        quorum_digest=quorum_digest,
    )
    v2_event = ActionReceiptV2AnchoredEvent(
        receipt_hash=v2_receipt_hash,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=nonce,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=3,
        action_type=1,
        dapp_name=dapp_name,
        skill_id=skill_id,
        skill_hash=skill_hash,
        proof_scheme_id=proof_scheme_id,
        proof_digest=proof_digest,
        constitutional_root=constitutional_root,
        quorum_digest=quorum_digest,
        emitter=GATE_ADDR,
    )
    v2_log = encode_action_receipt_v2_anchored_log(v2_event, GATE_ADDR)
    tx_v2 = bytes_to_hex(keccak256(b"tx-cli-v2-auto"))

    with MockJsonRpcServer(
        tx_receipts={
            tx_v2: {
                "transactionHash": tx_v2,
                "blockNumber": "0x55",
                "status": "0x1",
                "logs": [v2_log],
            }
        },
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as rpc_server:
        client = JsonRpcClient(rpc_server.url)
        auto_res = verify_tx_receipt_auto(
            client,
            mode="auto",
            tx_hash=tx_v2,
            prompt=PROMPT,
            expected_constitutional_root=constitutional_root,
            require_seam_s6=True,
        )
        assert auto_res.verified is True
        assert auto_res.mode == "stage3"
        assert auto_res.variant == "v2-15"
        assert auto_res.stage3 is not None
        assert auto_res.stage3.computed_receipt_hash == v2_receipt_hash

        receipt_json = tmp_path / "v2_auto_receipt.json"
        receipt_json.write_text(
            json.dumps(
                {
                    "tx_hash": tx_v2,
                    "prompt": PROMPT.decode("utf-8"),
                    "expected_constitutional_root": bytes_to_hex(constitutional_root),
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFY_RECEIPT_SCRIPT),
                "--mode",
                "stage3",
                "--rpc-url",
                rpc_server.url,
                "--receipt",
                str(receipt_json),
                "--require-seam-s6",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        parsed = json.loads(proc.stdout)
        assert parsed["verified"] is True
        assert parsed["variant"] == "v2-15"
        assert parsed["dapp_name"] == dapp_name
        assert parsed["receipt_hash"] == bytes_to_hex(v2_receipt_hash)


def test_verifier_cli_resolves_rpc_url_from_env_with_flag_precedence(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Teste consumidor: fallback `AGIEVM_RPC_URL`/`ETH_RPC_URL` e precedência em `agievm-verify`."""
    from agievm_verifier import cli as verifier_cli
    from agievm_verifier.rpc import resolve_rpc_url

    # 1. Contrato de resolução: flag > AGIEVM_RPC_URL > ETH_RPC_URL
    assert (
        resolve_rpc_url(
            "http://flag.local",
            environ={"AGIEVM_RPC_URL": "http://agievm.local", "ETH_RPC_URL": "http://eth.local"},
        )
        == "http://flag.local"
    )
    assert (
        resolve_rpc_url(
            None,
            environ={"AGIEVM_RPC_URL": "http://agievm.local", "ETH_RPC_URL": "http://eth.local"},
        )
        == "http://agievm.local"
    )
    assert (
        resolve_rpc_url(
            None,
            environ={"AGIEVM_RPC_URL": "", "ETH_RPC_URL": "http://eth.local"},
        )
        == "http://eth.local"
    )
    assert resolve_rpc_url(None, environ={}) is None

    # 2. `--help` documenta os fallbacks AGIEVM_RPC_URL e ETH_RPC_URL
    help_text = verifier_cli.build_parser().format_help()
    assert "AGIEVM_RPC_URL" in help_text
    assert "ETH_RPC_URL" in help_text

    # Limpa variáveis de ambiente para validar erro CLI_USAGE_ERROR em stage0/stage1/stage3
    monkeypatch.delenv("AGIEVM_RPC_URL", raising=False)
    monkeypatch.delenv("ETH_RPC_URL", raising=False)

    tx_hash = bytes_to_hex(keccak256(b"env-fallback-tx"))
    anchor_addr = "0x000000000000000000000000000000000000a11c"
    mode_invocations: list[tuple[str, list[str]]] = [
        ("stage0", ["--mode", "stage0", "--tx-hash", tx_hash, "--prompt", "teste"]),
        ("stage1", ["--mode", "stage1", "--anchor-address", anchor_addr]),
        ("stage3", ["--mode", "stage3", "--tx-hash", tx_hash, "--prompt", "teste"]),
    ]

    for mode, argv in mode_invocations:
        rc_missing = verifier_cli.main(argv)
        captured = capsys.readouterr()
        assert rc_missing == 2
        err_missing = json.loads(captured.err)
        assert err_missing["ok"] is False
        assert err_missing["mode"] == mode
        assert err_missing["error_code"] == "CLI_USAGE_ERROR"

    hits: list[str] = []

    def _start_probe_rpc(label: str) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
        class _ProbeHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                hits.append(label)
                body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {"code": -32000, "message": f"probe:{label}"},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                _ = (format, args)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread, f"http://127.0.0.1:{server.server_address[1]}"

    eth_srv, eth_thr, eth_url = _start_probe_rpc("eth_env")
    agievm_srv, agievm_thr, agievm_url = _start_probe_rpc("agievm_env")
    flag_srv, flag_thr, flag_url = _start_probe_rpc("flag_explicit")
    try:
        # 3. Apenas ETH_RPC_URL definido -> stage0/stage1/stage3 usam ETH_RPC_URL
        monkeypatch.setenv("ETH_RPC_URL", eth_url)
        for _mode, argv in mode_invocations:
            rc = verifier_cli.main(argv)
            captured = capsys.readouterr()
            assert rc == 4
            err_payload = json.loads(captured.err)
            assert err_payload["error_code"] == "RPC_PROTOCOL_ERROR"
            assert "probe:eth_env" in err_payload["error"]
        assert hits == ["eth_env", "eth_env", "eth_env"]

        # 4. AGIEVM_RPC_URL + ETH_RPC_URL -> AGIEVM_RPC_URL tem precedência
        hits.clear()
        monkeypatch.setenv("AGIEVM_RPC_URL", agievm_url)
        for _mode, argv in mode_invocations:
            rc = verifier_cli.main(argv)
            captured = capsys.readouterr()
            assert rc == 4
            err_payload = json.loads(captured.err)
            assert err_payload["error_code"] == "RPC_PROTOCOL_ERROR"
            assert "probe:agievm_env" in err_payload["error"]
        assert hits == ["agievm_env", "agievm_env", "agievm_env"]

        # 5. Flag explícita `--rpc-url` tem precedência sobre AGIEVM_RPC_URL e ETH_RPC_URL
        hits.clear()
        for _mode, argv in mode_invocations:
            rc = verifier_cli.main([*argv, "--rpc-url", flag_url])
            captured = capsys.readouterr()
            assert rc == 4
            err_payload = json.loads(captured.err)
            assert err_payload["error_code"] == "RPC_PROTOCOL_ERROR"
            assert "probe:flag_explicit" in err_payload["error"]
        assert hits == ["flag_explicit", "flag_explicit", "flag_explicit"]
    finally:
        for srv, thr in ((eth_srv, eth_thr), (agievm_srv, agievm_thr), (flag_srv, flag_thr)):
            srv.shutdown()
            srv.server_close()
            thr.join(timeout=2.0)


# ---------------------------------------------------------------------------
# Onda A.4: Isolamento de TCB (sys.modules) + Separação Telemetria vs Prova
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_module",
    [
        "arkhe_runtime",
        "arkhe_runtime.server",
        "arkhe",
        "arkhe.agent",
        "agi_core",
        "agi_core.copilot",
        "agi_core.receipt_kernel",
        "agi_n1_copilot",
    ],
)
def test_agievm_verifier_sys_modules_tcb_guard_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    forbidden_module: str,
) -> None:
    """Garante falha fechada se qualquer módulo do runtime produtor estiver em sys.modules."""
    from types import ModuleType

    from agievm_verifier.agi_n1_receipt_canon import (
        ERR_TCB_ISOLATION_VIOLATION,
        assert_tcb_isolated,
    )

    monkeypatch.setitem(sys.modules, forbidden_module, ModuleType(forbidden_module))
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        assert_tcb_isolated(allow_receipt_kernel=False)
    with pytest.raises(AssertionError, match=ERR_TCB_ISOLATION_VIOLATION):
        verify_offline_mmr_bundle(
            {"receipt": {}, "mmr_proof": {}, "onchain_root": "0x" + "11" * 32}
        )


def test_agievm_verifier_rejects_observational_telemetry_as_proof_and_unattested_confirmado() -> (
    None
):
    """Rejeita fail-closed payloads de telemetria observacional tentando se passar por recibo/prova."""
    from agievm_verifier.agi_n1_receipt_canon import (
        ERR_TELEMETRY_AS_PROOF_REJECTED,
        ERR_UNATTESTED_CONFIRMADO_REJECTED,
        derive_stage0_decision_fail_closed,
        validate_evidence_not_observational_telemetry,
    )

    reply_hash = keccak256(DEFAULT_REPLY)
    receipt_hash = compute_receipt_hash(
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        chat_seed=FIXED_SEED,
        reply_hash=reply_hash,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
    )
    leaf = hash_mmr_leaf(receipt_hash)
    root = bag_mmr_peaks([leaf])

    valid_bundle: dict[str, Any] = {
        "receipt": {
            "proposal_hash": bytes_to_hex(PROPOSAL_HASH),
            "model_id": bytes_to_hex(MODEL_ID),
            "nonce": 1,
            "chat_seed": bytes_to_hex(FIXED_SEED),
            "reply_hash": bytes_to_hex(reply_hash),
            "gate_version": bytes_to_hex(GATE_VERSION),
            "policy_id": bytes_to_hex(POLICY_ID),
            "signature_scheme": bytes_to_hex(ReasonCodes.SCHEME_ECDSA_SECP256K1),
            "receipt_hash": bytes_to_hex(receipt_hash),
        },
        "mmr_proof": {
            "leaf_digest": bytes_to_hex(receipt_hash),
            "siblings": [],
            "peaks": [bytes_to_hex(leaf)],
            "peak_index": 0,
        },
        "onchain_root": bytes_to_hex(root),
    }

    # Baseline válido deve passar.
    assert verify_offline_mmr_bundle(valid_bundle).verified is True

    # 1. Telemetria observacional explícita deve falhar mesmo com hashes consistentes.
    telemetry_bundle = dict(valid_bundle)
    telemetry_bundle["evidence_kind"] = "observational_telemetry"
    with pytest.raises(ReceiptVerificationError, match=ERR_TELEMETRY_AS_PROOF_REJECTED):
        verify_offline_mmr_bundle(telemetry_bundle)

    telemetry_only_bundle = dict(valid_bundle)
    telemetry_only_bundle["telemetry_only"] = True
    with pytest.raises(ReceiptVerificationError, match=ERR_TELEMETRY_AS_PROOF_REJECTED):
        verify_offline_mmr_bundle(telemetry_only_bundle)

    # 2. Payload não assinado reivindicando CONFIRMADO sem prova criptográfica deve ser rejeitado.
    unsigned_confirmado = {
        "epistemic_label": "CONFIRMADO",
        "signature_valid": True,
        "model_version": "1.0.0",
        "safety_plane_decision": {"approved": True},
        "risk_score": 100,
        "evidence_coverage": 9500,
    }
    ok, reason = validate_evidence_not_observational_telemetry(unsigned_confirmado)
    assert ok is False
    assert ERR_UNATTESTED_CONFIRMADO_REJECTED in reason
    assert derive_stage0_decision_fail_closed(unsigned_confirmado) == "REJECTED_INVALID_SIGNATURE"

    # 3. Recibo com onchain_root ou signature_scheme todo-zero deve ser rejeitado fail-closed.
    zero_scheme_bundle = json.loads(json.dumps(valid_bundle))
    zero_scheme_bundle["receipt"]["signature_scheme"] = "0x" + ("00" * 32)
    with pytest.raises(ReceiptVerificationError, match="zero_signature_scheme"):
        verify_offline_mmr_bundle(zero_scheme_bundle)


# ---------------------------------------------------------------------------
# 7. Oráculo Diferencial Canônico de `IChatModel.replay()` (Solidity <-> Python)
# ---------------------------------------------------------------------------


def test_replay_differential_oracle_canonical_vectors_and_cross_repo_parity() -> None:
    """Valida o vetor canônico compartilhado `agievm-replay-oracle-v1.json` e rejeição fail-closed."""
    oracle = CanonicalReplayDifferentialOracle()
    assert isinstance(oracle, ReplayDifferentialOracle)

    suite = load_canonical_replay_suite()
    assert suite.schema_version == REPLAY_ORACLE_SCHEMA_VERSION
    assert suite.domain_tag == REPLAY_ORACLE_DOMAIN_TAG
    assert suite.replay_selector == SELECTOR_REPLAY
    assert len(suite.vectors) == 3

    # Paridade byte-a-byte contra o checkout irmão de rafael-arkhe/arkhe-chain quando disponível
    sibling_canonical = Path(
        "/app/arkhe-chain/contracts/golden-vectors/agievm-replay-oracle-v1.json"
    )
    packaged_canonical = SRC_DIR / "vectors" / "agievm-replay-oracle-v1.json"
    if sibling_canonical.is_file():
        assert packaged_canonical.read_bytes() == sibling_canonical.read_bytes(), (
            "Drift detectado entre agievm-replay-oracle-v1.json em quadratic-agi e arkhe-chain"
        )

    for vector in suite.vectors:
        verdict = oracle.verify_vector(vector)
        assert verdict.valid is True
        assert verdict.reason_code == "REPLAY_OK"
        assert verdict.transcript_hash == vector.transcript_hash
        assert verdict.reply_hash == vector.expected_reply_hash

        # 1. Divergência de 1 byte na resposta falha fechado
        with pytest.raises(ReplayOracleError) as exc_reply:
            verify_canonical_replay_vector(
                vector,
                actual_answer=Answer(
                    read=vector.prompt,
                    reply=vector.expected_reply + b"\x01",
                    seed=vector.seed,
                ),
            )
        assert exc_reply.value.error_code == ERR_REPLAY_TRANSCRIPT_MISMATCH
        assert exc_reply.value.reason_code == ERR_REPLAY_REPLY_HASH_MISMATCH

        # 2. Divergência de seed falha fechado
        tampered_seed = bytes([vector.seed[0] ^ 0x01]) + vector.seed[1:]
        with pytest.raises(ReplayOracleError) as exc_seed:
            verify_canonical_replay_vector(
                vector,
                actual_answer=Answer(
                    read=vector.prompt,
                    reply=vector.expected_reply,
                    seed=tampered_seed,
                ),
            )
        assert exc_seed.value.error_code == ERR_REPLAY_TRANSCRIPT_MISMATCH
        assert exc_seed.value.reason_code == ERR_REPLAY_SEED_MISMATCH

        # 3. Divergência em read falha fechado
        with pytest.raises(ReplayOracleError) as exc_read:
            verify_canonical_replay_vector(
                vector,
                actual_answer=Answer(
                    read=vector.prompt + b"!",
                    reply=vector.expected_reply,
                    seed=vector.seed,
                ),
            )
        assert exc_read.value.error_code == ERR_REPLAY_TRANSCRIPT_MISMATCH
        assert exc_read.value.reason_code == ERR_REPLAY_READ_MISMATCH

        # 4. Divergência explícita em expected_transcript_hash falha fechado
        tampered_transcript = bytes([vector.transcript_hash[0] ^ 0x01]) + vector.transcript_hash[1:]
        with pytest.raises(ReplayOracleError) as exc_transcript:
            verify_replay_answer(
                prompt=vector.prompt,
                expected_seed=vector.seed,
                answer=Answer(
                    read=vector.prompt,
                    reply=vector.expected_reply,
                    seed=vector.seed,
                ),
                expected_reply_hash=vector.expected_reply_hash,
                expected_transcript_hash=tampered_transcript,
            )
        assert exc_transcript.value.error_code == ERR_REPLAY_TRANSCRIPT_MISMATCH


def test_replay_differential_oracle_cli_fails_closed_on_transcript_divergence(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Teste consumidor/CLI: `--mode replay-oracle` aprova o vetor canônico e falha fechado (exit 3) em divergência."""
    from agievm_verifier import cli as verifier_cli

    suite = load_canonical_replay_suite()

    # 1. Execução offline sobre o vetor canônico embutido -> exit 0
    rc_ok = verifier_cli.main(["--mode", "replay-oracle"])
    captured = capsys.readouterr()
    assert rc_ok == 0, captured.err
    payload_ok = json.loads(captured.out)
    assert payload_ok["ok"] is True
    assert payload_ok["verified"] is True
    assert payload_ok["mode"] == "replay-oracle"
    assert payload_ok["schema_version"] == REPLAY_ORACLE_SCHEMA_VERSION
    assert payload_ok["verified_count"] == 3
    assert payload_ok["cases"][0]["transcript_hash"] == bytes_to_hex(
        suite.vectors[0].transcript_hash
    )

    # 2. Execução via JSON-RPC contra modelo canônico -> exit 0
    def canonical_model_replay(prompt: bytes, seed: bytes) -> Answer:
        return Answer(read=prompt, reply=suite.default_reply, seed=seed)

    with MockJsonRpcServer(
        tx_receipts={},
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=canonical_model_replay,
    ) as ok_rpc:
        rc_rpc_ok = verifier_cli.main(
            [
                "--mode",
                "replay-oracle",
                "--rpc-url",
                ok_rpc.url,
                "--model-address",
                MOCK_MODEL_ADDR,
            ]
        )
        captured = capsys.readouterr()
        assert rc_rpc_ok == 0, captured.err
        assert json.loads(captured.out)["verified_count"] == 3

    # 3. Modelo remoto que diverge na resposta de replay() -> exit 3 + REPLAY_TRANSCRIPT_MISMATCH
    def divergent_model_replay(prompt: bytes, seed: bytes) -> Answer:
        return Answer(read=prompt, reply=b"resposta-adulterada-no-replay", seed=seed)

    with MockJsonRpcServer(
        tx_receipts={},
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=divergent_model_replay,
    ) as bad_rpc:
        rc_rpc_bad = verifier_cli.main(
            [
                "--mode",
                "replay-oracle",
                "--rpc-url",
                bad_rpc.url,
                "--model-address",
                MOCK_MODEL_ADDR,
                "--case-id",
                "canonical_utf8_prompt",
            ]
        )
        captured = capsys.readouterr()
        assert rc_rpc_bad == verifier_cli.EXIT_VERIFICATION_FAILED
        err_rpc = json.loads(captured.err)
        assert err_rpc["ok"] is False
        assert err_rpc["verified"] is False
        assert err_rpc["error_code"] == "REPLAY_TRANSCRIPT_MISMATCH"

    # 4. Arquivo de vetor com transcript_hash adulterado -> exit 3 + REPLAY_TRANSCRIPT_MISMATCH
    raw_doc = json.loads(
        (SRC_DIR / "vectors" / "agievm-replay-oracle-v1.json").read_text(encoding="utf-8")
    )
    raw_doc["vectors"][0]["transcript_hash"] = bytes_to_hex(keccak256(b"transcript-adulterado"))
    tampered_vector_file = tmp_path / "tampered_replay_vector.json"
    tampered_vector_file.write_text(json.dumps(raw_doc), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFY_RECEIPT_SCRIPT),
            "--mode",
            "replay-oracle",
            "--vector",
            str(tampered_vector_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 3
    err_tampered = json.loads(proc.stderr)
    assert err_tampered["ok"] is False
    assert err_tampered["verified"] is False
    assert err_tampered["error_code"] == "REPLAY_TRANSCRIPT_MISMATCH"


def test_stage0_stage1_stage3_replay_divergence_returns_replay_transcript_mismatch_exit3(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Teste de integração: divergência de replay em stage0/stage1/stage3 falha fechado com exit 3 e REPLAY_TRANSCRIPT_MISMATCH."""
    from agievm_verifier import cli as verifier_cli

    gate = Stage0GateSimulator()
    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=1,
        prompt=PROMPT,
        private_key=SIGNER_PK,
    )
    res = gate.execute_action_calldata(req.calldata)
    assert res.approved is True

    tx_hash = bytes_to_hex(keccak256(b"tx-oracle-divergence"))
    tx_receipt = {
        "transactionHash": tx_hash,
        "blockNumber": "0x30",
        "status": "0x1",
        "logs": gate.emitted_logs,
    }

    # 1. Caminho válido emite replay_transcript_hash idêntico ao oráculo canônico
    with MockJsonRpcServer(
        tx_receipts={tx_hash: tx_receipt},
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=_default_replay_handler,
    ) as ok_rpc:
        rc_ok = verifier_cli.main(
            [
                "--mode",
                "stage0",
                "--rpc-url",
                ok_rpc.url,
                "--tx-hash",
                tx_hash,
                "--prompt",
                PROMPT.decode("utf-8"),
                "--nonce",
                "1",
            ]
        )
        captured = capsys.readouterr()
        assert rc_ok == 0, captured.err
        out_ok = json.loads(captured.out)
        expected_th = compute_replay_transcript_hash(
            prompt=PROMPT,
            seed=FIXED_SEED,
            answer=Answer(read=PROMPT, reply=DEFAULT_REPLY, seed=FIXED_SEED),
        )
        assert out_ok["replay_transcript_hash"] == bytes_to_hex(expected_th)

    # 2. Divergência de replay em stage0 retorna exit 3 + REPLAY_TRANSCRIPT_MISMATCH
    with MockJsonRpcServer(
        tx_receipts={tx_hash: tx_receipt},
        models={MODEL_ID: MOCK_MODEL_ADDR},
        replay_handler=lambda prompt, seed: Answer(read=prompt, reply=b"replay-forjado", seed=seed),
    ) as bad_rpc:
        rc_bad = verifier_cli.main(
            [
                "--mode",
                "stage0",
                "--rpc-url",
                bad_rpc.url,
                "--tx-hash",
                tx_hash,
                "--prompt",
                PROMPT.decode("utf-8"),
                "--nonce",
                "1",
            ]
        )
        captured = capsys.readouterr()
        assert rc_bad == 3
        err_bad = json.loads(captured.err)
        assert err_bad["verified"] is False
        assert err_bad["error_code"] == "REPLAY_TRANSCRIPT_MISMATCH"


def test_policy_epoch_and_gas_used_event_layouts_reject_legacy_truncation() -> None:
    """Valida codecs S1/S3 com `policyEpoch` e `gasUsed` (192 B e >=608 B) e rejeição fail-closed de layouts legados."""
    # 1. computeMessageHash (5 palavras de cabeçalho = 160 B) e executeAction (8 palavras = 256 B)
    msg_cd = encode_compute_message_hash(PROPOSAL_HASH, MODEL_ID, 3, PROMPT, policy_epoch=12)
    assert msg_cd[:4] == SELECTOR_COMPUTE_MESSAGE_HASH
    assert int.from_bytes(msg_cd[4 + 96 : 4 + 128], "big") == 160
    assert int.from_bytes(msg_cd[4 + 128 : 4 + 160], "big") == 12

    req = build_signed_action_request(
        chain_id=CHAIN_ID,
        gate_address=GATE_ADDR,
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=9,
        prompt=PROMPT,
        private_key=SIGNER_PK,
        policy_epoch=42,
    )
    decoded_cd = decode_execute_action_calldata(req.calldata)
    assert decoded_cd["policy_epoch"] == 42
    assert decoded_cd["nonce"] == 9
    assert decoded_cd["prompt"] == PROMPT

    # 2. ReceiptAnchored exige exatamente 192 bytes (com gasUsed) e rejeita layout legado de 160 bytes.
    ra_event = ReceiptAnchoredEvent(
        receipt_hash=keccak256(b"ra-192"),
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        chat_seed=FIXED_SEED,
        gas_used=123_456,
        reply_hash=keccak256(DEFAULT_REPLY),
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        emitter=GATE_ADDR,
    )
    ra_log = encode_receipt_anchored_log(ra_event, GATE_ADDR)
    assert len(hex_to_bytes(ra_log["data"])) == 192
    decoded_ra = decode_receipt_anchored_log(ra_log)
    assert decoded_ra.gas_used == 123_456
    assert decoded_ra == ra_event

    legacy_160_log = dict(ra_log, data=bytes_to_hex(hex_to_bytes(ra_log["data"])[:160]))
    with pytest.raises(AbiDecodingError, match="192 bytes"):
        decode_receipt_anchored_log(legacy_160_log)

    # 3. ActionReceiptV2Anchored exige mínimo 608 bytes (com gasUsed) e rejeita layout legado de 576 bytes.
    v2_event = ActionReceiptV2AnchoredEvent(
        receipt_hash=keccak256(b"v2-608"),
        proposal_hash=PROPOSAL_HASH,
        model_id=MODEL_ID,
        nonce=9,
        chat_seed=FIXED_SEED,
        gas_used=654_321,
        reply_hash=keccak256(DEFAULT_REPLY),
        gate_version=GATE_VERSION,
        policy_id=POLICY_ID,
        signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        capability_flags=3,
        action_type=1,
        dapp_name="arkhe-dex",
        skill_id=keccak256(b"skill-id"),
        skill_hash=keccak256(b"skill-hash"),
        proof_scheme_id=keccak256(b"proof-scheme"),
        proof_digest=keccak256(b"proof-digest"),
        emitter=GATE_ADDR,
    )
    v2_log = encode_action_receipt_v2_anchored_log(v2_event, GATE_ADDR)
    v2_raw = hex_to_bytes(v2_log["data"])
    assert len(v2_raw) >= 608
    decoded_v2 = decode_action_receipt_v2_anchored_log(v2_log)
    assert decoded_v2.gas_used == 654_321
    assert decoded_v2 == v2_event

    legacy_576_log = dict(v2_log, data=bytes_to_hex(v2_raw[:576]))
    with pytest.raises(AbiDecodingError, match="608 bytes"):
        decode_action_receipt_v2_anchored_log(legacy_576_log)


def test_strict_json_and_sha256_nfc_jcs_contract() -> None:
    """Valida o contrato canônico AACA/F0.1 em `agi_n1_receipt_canon.py`."""
    from decimal import Decimal

    from agievm_verifier import (
        loads_strict_json,
        loads_strict_json_object,
        sha256_nfc_jcs_json,
    )

    # 1. Parsing estrito com parse_float=Decimal e listas/objetos válidos.
    assert loads_strict_json("[1, 2, 3]") == [1, 2, 3]
    parsed_obj = loads_strict_json_object('{"max_weight_norm": 25.0}', parse_float=Decimal)
    assert parsed_obj == {"max_weight_norm": Decimal("25.0")}

    # 2. Raiz não-objeto é rejeitada fail-closed em loads_strict_json_object.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        loads_strict_json_object("[1, 2]", context="recibo")

    # 3. Constantes não-finitas (NaN, Infinity, -Infinity) são rejeitadas fail-closed.
    for token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            loads_strict_json(f'{{"x": {token}}}')
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            loads_strict_json_object(f'{{"x": {token}}}')

    # 4. Chaves duplicadas (literais e colisões pós-NFC) são rejeitadas fail-closed.
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        loads_strict_json('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        loads_strict_json_object('{"caf\\u00e9": 1, "cafe\\u0301": 2}')

    # 5. sha256_nfc_jcs_json produz digest idêntico para entradas NFC e NFD e suporta prefix_0x.
    digest_nfc = sha256_nfc_jcs_json({"caf\u00e9": "a\u00e7\u00e3o", "z": 1})
    digest_nfd = sha256_nfc_jcs_json({"z": 1, "cafe\u0301": "ac\u0327a\u0303o"})
    assert digest_nfc == digest_nfd
    assert len(digest_nfc) == 64
    assert sha256_nfc_jcs_json({"a": 1}, prefix_0x=True) == f"0x{sha256_nfc_jcs_json({'a': 1})}"
    with pytest.raises(ValueError):
        sha256_nfc_jcs_json({"x": float("nan")})
