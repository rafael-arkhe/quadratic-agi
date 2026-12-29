"""Testes de contrato parametrizados para `ISafetyPlane` (Stage 3): fake vs `SafetyPlaneClient` real."""

from __future__ import annotations

import http.server
import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Self

import pytest
from agievm_client import (
    ARBITRUM_SEPOLIA_CHAIN_ID,
    EpQuorumRiskTier,
    ReasonCodes,
    SafetyPlaneClient,
    SafetyPlaneProtocol,
    SignedSafetyVetoRecord,
    compute_signed_veto_digest,
    compute_signer_key,
    sign_message_hash,
    verify_ecdsa_signature,
)
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from web3 import Web3

SAFETY_PLANE_ADDRESS = Web3.to_checksum_address("0x7777000000000000000000000000000000000001")
GUARDIAN_PK = "0x" + f"{0xC0FFEE:064x}"
AGENT_PK = "0x" + f"{0xA11CE:064x}"
MODEL_ID = bytes(Web3.keccak(text="chatevm-stage3-v1"))
OTHER_MODEL_ID = bytes(Web3.keccak(text="chatevm-unlisted-v1"))
PROPOSAL_OK = bytes(Web3.keccak(text="proposal-stage3-ok"))
PROPOSAL_VETO = bytes(Web3.keccak(text="proposal-stage3-veto"))


@dataclass
class FakeSafetyPlane:
    """Implementação em memória fiel à semântica Stage 3 de `SafetyPlane.sol`."""

    chain_id: int = ARBITRUM_SEPOLIA_CHAIN_ID
    address: str = SAFETY_PLANE_ADDRESS
    guardians: set[str] = field(default_factory=set)
    allowed_models: set[bytes] = field(default_factory=lambda: {MODEL_ID})
    circuit_breaker_tripped: bool = False
    heartbeat_fresh: bool = True
    vetoed_proposals: set[bytes] = field(default_factory=set)
    signed_vetos: dict[bytes, SignedSafetyVetoRecord] = field(default_factory=dict)
    evaluate_calls: list[tuple[bytes, bytes, bytes]] = field(default_factory=list)

    def is_action_allowed(self, proposal_hash: bytes, model_id: bytes) -> tuple[bool, bytes]:
        if proposal_hash in self.signed_vetos:
            return False, ReasonCodes.SAFETY_VETO
        if self.circuit_breaker_tripped:
            return False, ReasonCodes.REJECTED_CIRCUIT_BREAKER
        if not self.heartbeat_fresh:
            return False, ReasonCodes.REJECTED_INDETERMINATE
        if proposal_hash in self.vetoed_proposals:
            return False, ReasonCodes.REJECTED_SAFETY_PLANE
        if model_id not in self.allowed_models:
            return False, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED
        return True, ReasonCodes.APPROVED

    def evaluate_action(
        self,
        proposal_hash: bytes,
        model_id: bytes,
        signer_key: bytes,
    ) -> tuple[bool, bytes]:
        self.evaluate_calls.append((proposal_hash, model_id, signer_key))
        return self.is_action_allowed(proposal_hash, model_id)

    def record_signed_safety_veto(
        self,
        *,
        proposal_hash: bytes,
        reason_code: bytes,
        signature: bytes,
        pubkey: bytes,
        signature_scheme: bytes = ReasonCodes.SCHEME_ECDSA_SECP256K1,
    ) -> bytes:
        if proposal_hash == b"\x00" * 32 or not signature or not pubkey:
            raise ValueError("InvalidVetoSignature")
        if proposal_hash in self.signed_vetos:
            raise ValueError("SignedVetoIrreversible")
        guardian = Web3.to_checksum_address(pubkey)
        if guardian not in self.guardians:
            raise ValueError("Unauthorized")

        effective_reason = ReasonCodes.SAFETY_VETO if reason_code == b"\x00" * 32 else reason_code
        digest = compute_signed_veto_digest(
            chain_id=self.chain_id,
            safety_plane_address=self.address,
            proposal_hash=proposal_hash,
            reason_code=effective_reason,
        )
        valid, verify_reason = verify_ecdsa_signature(
            message_hash=digest,
            signature=signature,
            pubkey=pubkey,
            signature_scheme=signature_scheme,
        )
        if not valid or verify_reason != ReasonCodes.APPROVED:
            raise ValueError("InvalidVetoSignature")

        self.vetoed_proposals.add(proposal_hash)
        self.signed_vetos[proposal_hash] = SignedSafetyVetoRecord(
            active=True,
            veto_hash=digest,
            guardian=guardian,
            reason_code=effective_reason,
            signature_scheme=signature_scheme,
            signature=signature,
            recorded_at=int(time.time()),
        )
        return digest

    def get_signed_safety_veto(self, proposal_hash: bytes) -> SignedSafetyVetoRecord:
        existing = self.signed_vetos.get(proposal_hash)
        if existing is not None:
            return existing
        return SignedSafetyVetoRecord(
            active=False,
            veto_hash=b"\x00" * 32,
            guardian="0x" + "00" * 20,
            reason_code=b"\x00" * 32,
            signature_scheme=b"\x00" * 32,
            signature=b"",
            recorded_at=0,
        )


class _MockSafetyPlaneRPC:
    """Servidor JSON-RPC local codificando/decodificando chamadas ABI reais de `SafetyPlane.json`."""

    SEL_IS_ACTION_ALLOWED = bytes(Web3.keccak(text="isActionAllowed(bytes32,bytes32)"))[:4]
    SEL_EVALUATE_ACTION = bytes(Web3.keccak(text="evaluateAction(bytes32,bytes32,bytes32)"))[:4]
    SEL_RECORD_VETO = bytes(
        Web3.keccak(text="recordSignedSafetyVeto(bytes32,bytes32,bytes,bytes,bytes32)")
    )[:4]
    SEL_GET_VETO = bytes(Web3.keccak(text="getSignedSafetyVeto(bytes32)"))[:4]
    SEL_VERIFY_EP_QUORUM = bytes(Web3.keccak(text="verifyEpQuorum(bytes32)"))[:4]
    SEL_VERIFY_EP_QUORUM_FOR_TIER = bytes(Web3.keccak(text="verifyEpQuorumForTier(bytes32,uint8)"))[
        :4
    ]
    SEL_GET_EP_QUORUM_STATE = bytes(Web3.keccak(text="getEpQuorumState(bytes32)"))[:4]

    def __init__(self, state: FakeSafetyPlane) -> None:
        self.state = state
        self._server: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def _handle_eth_call(self, call_obj: dict[str, Any]) -> str:
        to_addr = Web3.to_checksum_address(call_obj["to"])
        if to_addr != self.state.address:
            raise ValueError(f"Contrato inesperado: {to_addr}")
        data_hex = call_obj.get("data") or call_obj.get("input") or "0x"
        calldata = bytes.fromhex(data_hex.removeprefix("0x"))
        selector, payload = calldata[:4], calldata[4:]

        if selector == self.SEL_IS_ACTION_ALLOWED:
            proposal_hash, model_id = abi_decode(["bytes32", "bytes32"], payload)
            allowed, reason = self.state.is_action_allowed(bytes(proposal_hash), bytes(model_id))
            return "0x" + abi_encode(["bool", "bytes32"], [allowed, reason]).hex()

        if selector == self.SEL_EVALUATE_ACTION:
            proposal_hash, model_id, signer_key = abi_decode(
                ["bytes32", "bytes32", "bytes32"], payload
            )
            allowed, reason = self.state.evaluate_action(
                bytes(proposal_hash), bytes(model_id), bytes(signer_key)
            )
            return "0x" + abi_encode(["bool", "bytes32"], [allowed, reason]).hex()

        if selector == self.SEL_RECORD_VETO:
            proposal_hash, reason_code, signature, pubkey, scheme = abi_decode(
                ["bytes32", "bytes32", "bytes", "bytes", "bytes32"], payload
            )
            veto_hash = self.state.record_signed_safety_veto(
                proposal_hash=bytes(proposal_hash),
                reason_code=bytes(reason_code),
                signature=bytes(signature),
                pubkey=bytes(pubkey),
                signature_scheme=bytes(scheme),
            )
            return "0x" + abi_encode(["bytes32"], [veto_hash]).hex()

        if selector == self.SEL_GET_VETO:
            (proposal_hash,) = abi_decode(["bytes32"], payload)
            rec = self.state.get_signed_safety_veto(bytes(proposal_hash))
            encoded = abi_encode(
                ["(bool,bytes32,address,bytes32,bytes32,bytes,uint64)"],
                [
                    (
                        rec.active,
                        rec.veto_hash,
                        rec.guardian,
                        rec.reason_code,
                        rec.signature_scheme,
                        rec.signature,
                        rec.recorded_at,
                    )
                ],
            )
            return "0x" + encoded.hex()

        if selector == self.SEL_VERIFY_EP_QUORUM:
            (proposal_hash,) = abi_decode(["bytes32"], payload)
            ok = bytes(proposal_hash) == PROPOSAL_OK
            reason = ReasonCodes.APPROVED if ok else ReasonCodes.REJECTED_EP_QUORUM_NOT_FOUND
            return "0x" + abi_encode(["bool", "bytes32"], [ok, reason]).hex()

        if selector == self.SEL_VERIFY_EP_QUORUM_FOR_TIER:
            proposal_hash, min_tier = abi_decode(["bytes32", "uint8"], payload)
            if bytes(proposal_hash) != PROPOSAL_OK:
                return (
                    "0x"
                    + abi_encode(
                        ["bool", "bytes32"], [False, ReasonCodes.REJECTED_EP_QUORUM_NOT_FOUND]
                    ).hex()
                )
            if int(min_tier) > int(EpQuorumRiskTier.HIGH):
                return (
                    "0x"
                    + abi_encode(
                        ["bool", "bytes32"], [False, ReasonCodes.REJECTED_EP_QUORUM_RISK_MISMATCH]
                    ).hex()
                )
            return "0x" + abi_encode(["bool", "bytes32"], [True, ReasonCodes.APPROVED]).hex()

        if selector == self.SEL_GET_EP_QUORUM_STATE:
            (proposal_hash,) = abi_decode(["bytes32"], payload)
            exists = bytes(proposal_hash) == PROPOSAL_OK
            encoded = abi_encode(
                ["(bool,bool,uint8,uint8,uint8,uint64,uint64,uint64,bool,uint64)"],
                [
                    (
                        exists,
                        False,
                        int(EpQuorumRiskTier.HIGH) if exists else 0,
                        2 if exists else 0,
                        2 if exists else 0,
                        86400 if exists else 0,
                        1700000000 if exists else 0,
                        1700086400 if exists else 0,
                        True if exists else False,
                        1 if exists else 0,
                    )
                ],
            )
            return "0x" + encoded.hex()

        raise ValueError(f"Seletor não suportado: 0x{selector.hex()}")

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
                        result = hex(rpc.state.chain_id)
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


@contextmanager
def _safety_plane_fixture(backend: str) -> Iterator[tuple[SafetyPlaneProtocol, FakeSafetyPlane]]:
    _, guardian_pubkey = sign_message_hash(GUARDIAN_PK, b"\x01" * 32)
    state = FakeSafetyPlane(guardians={Web3.to_checksum_address(guardian_pubkey)})
    if backend == "fake":
        yield state, state
        return
    with _MockSafetyPlaneRPC(state) as rpc:
        w3 = Web3(Web3.HTTPProvider(rpc.url))
        client = SafetyPlaneClient(w3, SAFETY_PLANE_ADDRESS, chain_id=ARBITRUM_SEPOLIA_CHAIN_ID)
        yield client, state


@pytest.mark.parametrize("backend", ["fake", "real_abi_client"])
def test_safety_plane_contract_evaluate_and_signed_veto(backend: str) -> None:
    _, agent_pubkey = sign_message_hash(AGENT_PK, b"\x02" * 32)
    signer_key = compute_signer_key(ReasonCodes.SCHEME_ECDSA_SECP256K1, agent_pubkey)

    with _safety_plane_fixture(backend) as (plane, state):
        # 1. Ação permitida quando política, modelo e heartbeat estão válidos.
        allowed, reason = plane.evaluate_action(PROPOSAL_OK, MODEL_ID, signer_key)
        assert allowed is True
        assert reason == ReasonCodes.APPROVED
        assert state.evaluate_calls[-1] == (PROPOSAL_OK, MODEL_ID, signer_key)

        # 2. Modelo fora da allowlist rejeitado fail-closed.
        allowed_unlisted, reason_unlisted = plane.evaluate_action(
            PROPOSAL_OK, OTHER_MODEL_ID, signer_key
        )
        assert allowed_unlisted is False
        assert reason_unlisted == ReasonCodes.REJECTED_MODEL_NOT_ALLOWED

        # 3. Heartbeat expirado falha fechado com REJECTED_INDETERMINATE.
        state.heartbeat_fresh = False
        allowed_hb, reason_hb = plane.evaluate_action(PROPOSAL_OK, MODEL_ID, signer_key)
        assert allowed_hb is False
        assert reason_hb == ReasonCodes.REJECTED_INDETERMINATE
        state.heartbeat_fresh = True

        # 4. Disjuntor global falha fechado com REJECTED_CIRCUIT_BREAKER.
        state.circuit_breaker_tripped = True
        allowed_cb, reason_cb = plane.evaluate_action(PROPOSAL_OK, MODEL_ID, signer_key)
        assert allowed_cb is False
        assert reason_cb == ReasonCodes.REJECTED_CIRCUIT_BREAKER
        state.circuit_breaker_tripped = False

        # 5. SAFETY_VETO assinado é irreversível e tem prioridade máxima.
        veto_digest = compute_signed_veto_digest(
            chain_id=ARBITRUM_SEPOLIA_CHAIN_ID,
            safety_plane_address=SAFETY_PLANE_ADDRESS,
            proposal_hash=PROPOSAL_VETO,
            reason_code=ReasonCodes.SAFETY_VETO,
        )
        veto_sig, guardian_pubkey = sign_message_hash(GUARDIAN_PK, veto_digest)
        veto_hash = plane.record_signed_safety_veto(
            proposal_hash=PROPOSAL_VETO,
            reason_code=ReasonCodes.SAFETY_VETO,
            signature=veto_sig,
            pubkey=guardian_pubkey,
            signature_scheme=ReasonCodes.SCHEME_ECDSA_SECP256K1,
        )
        assert veto_hash == veto_digest

        allowed_veto, reason_veto = plane.evaluate_action(PROPOSAL_VETO, MODEL_ID, signer_key)
        assert allowed_veto is False
        assert reason_veto == ReasonCodes.SAFETY_VETO

        allowed_view, reason_view = plane.is_action_allowed(PROPOSAL_VETO, MODEL_ID)
        assert allowed_view is False
        assert reason_view == ReasonCodes.SAFETY_VETO

        record = plane.get_signed_safety_veto(PROPOSAL_VETO)
        assert record.active is True
        assert record.veto_hash == veto_digest
        assert record.guardian == Web3.to_checksum_address(guardian_pubkey)
        assert record.reason_code == ReasonCodes.SAFETY_VETO
        assert record.signature == veto_sig


def test_safety_plane_client_ep_quorum_rpc_contract() -> None:
    _, guardian_pubkey = sign_message_hash(GUARDIAN_PK, b"\x01" * 32)
    state = FakeSafetyPlane(guardians={Web3.to_checksum_address(guardian_pubkey)})
    with _MockSafetyPlaneRPC(state) as rpc:
        w3 = Web3(Web3.HTTPProvider(rpc.url))
        client = SafetyPlaneClient(w3, SAFETY_PLANE_ADDRESS, chain_id=ARBITRUM_SEPOLIA_CHAIN_ID)

        eval_ok = client.verify_ep_quorum(PROPOSAL_OK, min_risk_tier=EpQuorumRiskTier.HIGH)
        assert eval_ok.allowed is True
        assert eval_ok.reason_code == ReasonCodes.APPROVED
        assert eval_ok.reason_name == "APPROVED"

        eval_mismatch = client.verify_ep_quorum(
            PROPOSAL_OK, min_risk_tier=EpQuorumRiskTier.CRITICAL
        )
        assert eval_mismatch.allowed is False
        assert eval_mismatch.reason_code == ReasonCodes.REJECTED_EP_QUORUM_RISK_MISMATCH
        assert eval_mismatch.reason_name == "REJECTED_EP_QUORUM_RISK_MISMATCH"

        eval_missing = client.verify_ep_quorum(PROPOSAL_VETO)
        assert eval_missing.allowed is False
        assert eval_missing.reason_code == ReasonCodes.REJECTED_EP_QUORUM_NOT_FOUND

        qstate = client.get_ep_quorum_state(PROPOSAL_OK)
        assert qstate.exists is True
        assert qstate.risk_tier == EpQuorumRiskTier.HIGH
        assert qstate.required_approvals == 2
        assert qstate.approval_count == 2
        assert qstate.approval_window == 86400
        assert qstate.requires_order is True


def test_safety_plane_v5_ep_quorum_leash_and_zombie_reason_codes() -> None:
    """Teste consumidor fail-first: exige os 4 ReasonCodes R-I36..R-I37 e sua resolução."""
    from agievm_client.constants import _REASON_CODE_NAMES, decode_reason_code

    expected_codes = (
        "REJECTED_EP_QUORUM_LEASH_REQUIRED",
        "REJECTED_EP_QUORUM_LEASH_INVALID",
        "REJECTED_EP_QUORUM_LEASH_EXPIRED",
        "REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION",
    )
    for code_name in expected_codes:
        assert hasattr(ReasonCodes, code_name), f"ReasonCodes.{code_name} ausente"
        code_bytes = getattr(ReasonCodes, code_name)
        assert code_bytes == bytes(Web3.keccak(text=code_name))
        assert _REASON_CODE_NAMES.get(code_bytes) == code_name
        assert decode_reason_code(code_bytes) == code_name
