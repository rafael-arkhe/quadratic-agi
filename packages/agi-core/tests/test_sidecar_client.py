import json
import os
import socket
import tempfile
import threading
import time
from pathlib import Path

import blake3
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from agi_core.infra import (
    GATE_LEASE_DOMAIN,
    GovernanceLeaseError,
    GovernanceSidecarClient,
    SidecarConfig,
    build_rsi_evidence_bundle,
    canonical_json_bytes,
    scale_metric,
)
from agi_core.metacognition import (
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
)


def _start_mock_sidecar(
    sock_path: str,
    signing_key: Ed25519PrivateKey,
    *,
    allow: bool = True,
    action: str = "continue",
    corrupt_sig: bool = False,
):
    pubkey_hex = signing_key.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    ).hex()
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(8)
    srv.settimeout(0.2)
    stop_event = threading.Event()

    def _serve():
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                data = conn.recv(65536)
                if not data:
                    continue
                req = json.loads(data.decode("utf-8").splitlines()[0])
                rtype = req.get("type")
                if rtype == "record_rollback":
                    resp = {"status": "rollback_recorded", "ledger_entry_hash": "aa" * 32}
                elif rtype == "evaluate_gate":
                    now = int(time.time())
                    lease_body = {
                        "action": action,
                        "allowed": allow,
                        "checkpoint_digest": req["checkpoint_digest"],
                        "evidence_hash": "00" * 32,
                        "expires_at": now + 60,
                        "issued_at": now,
                        "lease_id": "lease-test-1",
                        "ledger_entry_hash": "bb" * 32,
                        "runtime_id": req["runtime_id"],
                    }
                    digest = blake3.blake3(
                        GATE_LEASE_DOMAIN + canonical_json_bytes(lease_body)
                    ).digest()
                    sig = bytearray(signing_key.sign(digest))
                    if corrupt_sig:
                        sig[0] ^= 0xFF
                    resp = {
                        "status": "gate_lease",
                        "lease": {
                            "lease_id": lease_body["lease_id"],
                            "runtime_id": lease_body["runtime_id"],
                            "checkpoint_digest": lease_body["checkpoint_digest"],
                            "evidence_hash": lease_body["evidence_hash"],
                            "decision": {
                                "allowed": allow,
                                "action": action,
                                "reason": "ok" if allow else "denied by policy",
                                "interrupt_signal": None,
                                "verdict": None,
                                "evidence_accumulator_hash": None,
                                "error": None,
                            },
                            "issued_at": lease_body["issued_at"],
                            "expires_at": lease_body["expires_at"],
                            "ledger_entry_hash": lease_body["ledger_entry_hash"],
                            "sidecar_pubkey_hex": pubkey_hex,
                            "signature_hex": bytes(sig).hex(),
                        },
                    }
                else:
                    resp = {"status": "error", "message": "unsupported"}
                conn.sendall(canonical_json_bytes(resp) + b"\n")
        srv.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    return pubkey_hex, stop_event, thread


def test_scale_metric_matches_rust_round_half_away_from_zero():
    assert scale_metric(0.0000005) == 1
    assert scale_metric(0.0000015) == 2
    assert scale_metric(-0.0000005) == -1
    assert scale_metric(3.5) == 3_500_000


def test_build_rsi_evidence_bundle_deterministic():
    steps = [
        {"effective_rank": 3.5, "entropy": 1.2, "grad_norm": 0.25, "loss": 0.45, "purity": 0.95, "visibility": 0.9},
        {"effective_rank": 3.6, "entropy": 1.1, "grad_norm": 0.20, "loss": 0.40, "purity": 0.96, "visibility": 0.91},
    ]
    b1 = build_rsi_evidence_bundle(steps, timestamp="2026-12-12T00:00:00Z")
    b2 = build_rsi_evidence_bundle(steps, timestamp="2026-12-12T00:00:00Z")
    assert b1 == b2
    assert len(b1["steps"]) == 2
    assert b1["nostr_event"]["kind"] == 39000
    assert b1["nostr_event"]["content"]["accumulator_hash"] == b1["final_accumulator_hash"]


def test_sidecar_client_verifies_signed_lease_and_rolls_back_on_failures():
    with tempfile.TemporaryDirectory() as tmp:
        sock = str(Path(tmp) / "sidecar.sock")
        sk = Ed25519PrivateKey.generate()
        pubkey_hex, stop_ev, thread = _start_mock_sidecar(sock, sk, allow=True, action="continue")
        try:
            client = GovernanceSidecarClient(
                SidecarConfig(socket_path=sock, sidecar_pubkey_hex=pubkey_hex, runtime_id="test")
            )
            rb = RollbackManager()
            rb.save_checkpoint("cp_0", {"state": {"v": 1}})
            lease = client.request_gate_lease(
                checkpoint_digest="cd" * 32,
                profile=MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
                constraint_outcomes={"safety": VerificationOutcome.PASS},
                rollback_manager=rb,
            )
            assert lease.decision.allowed is True
            assert lease.lease_id == "lease-test-1"
        finally:
            stop_ev.set()
            thread.join(timeout=2)

        # Corrupted signature -> fails closed and invokes rollback
        sock_bad = str(Path(tmp) / "sidecar_bad.sock")
        pubkey_hex, stop_ev, thread = _start_mock_sidecar(sock_bad, sk, allow=True, corrupt_sig=True)
        try:
            rb = RollbackManager()
            rb.state_store.bind_layer("model", {"weights": "v0"})
            rb.save_checkpoint("cp_safe", {"model": {"weights": "v1"}})
            client = GovernanceSidecarClient(
                SidecarConfig(socket_path=sock_bad, sidecar_pubkey_hex=pubkey_hex, runtime_id="test")
            )
            with pytest.raises(GovernanceLeaseError):
                client.request_gate_lease(
                    checkpoint_digest="cd" * 32,
                    profile=MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
                    constraint_outcomes={"safety": VerificationOutcome.PASS},
                    rollback_manager=rb,
                )
            assert dict(rb.state_store.get_layer_state("model")) == {"weights": "v1"}
            assert rb.state_store.active_snapshot is not None
            assert rb.state_store.active_snapshot.state_id == "cp_safe"
        finally:
            stop_ev.set()
            thread.join(timeout=2)

        # Unreachable sidecar -> fails closed and invokes rollback
        rb_offline = RollbackManager()
        rb_offline.state_store.bind_layer("model", {"weights": "v_mutated"})
        rb_offline.save_checkpoint("cp_offline", {"model": {"weights": "v0"}})
        offline_client = GovernanceSidecarClient(
            SidecarConfig(
                socket_path=str(Path(tmp) / "missing.sock"),
                sidecar_pubkey_hex=pubkey_hex,
                runtime_id="test",
            )
        )
        with pytest.raises(GovernanceLeaseError):
            offline_client.request_gate_lease(
                checkpoint_digest="cd" * 32,
                profile=MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
                constraint_outcomes={"safety": VerificationOutcome.PASS},
                rollback_manager=rb_offline,
            )
        assert dict(rb_offline.state_store.get_layer_state("model")) == {"weights": "v0"}
        assert rb_offline.state_store.active_snapshot is not None
        assert rb_offline.state_store.active_snapshot.state_id == "cp_offline"
