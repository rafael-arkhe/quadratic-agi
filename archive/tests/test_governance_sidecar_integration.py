"""Cross-language integration tests spanning Python `agi-core`, `quadratic-agi`,
and the compiled Rust `governance-sidecar` daemon (`arkhe-openclaw` + `arkhe-ann-spec`).
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

import blake3
import pytest
from agi_core.infra import (
    GovernanceLeaseError,
    GovernanceSidecarClient,
    SidecarConfig,
    build_rsi_evidence_bundle,
    canonical_json_bytes,
)
from agi_core.metacognition import (
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from quadratic_agi.env.environment import QuadraticEnv
from quadratic_agi.env.tasks import TaskGenerator
from quadratic_agi.train.policy import RandomPolicy
from quadratic_agi.train.rlvr import train_rlvr
from quadratic_agi.train.self_play import run_self_play

REPO_ROOT = Path(__file__).resolve().parents[1]
P2P_WORKSPACE = Path(
    os.environ.get("ARKHE_CHAIN_P2P_DIR", str(REPO_ROOT.parent / "arkhe-chain" / "p2p"))
)
SIDECAR_BIN = P2P_WORKSPACE / "target" / "debug" / "governance-sidecar"
HUMAN_QUORUM_SIG_DOMAIN = b"ARKHE:GOVERNANCE:HUMAN_QUORUM_SIG:v1:"


class RecordingPolicy(RandomPolicy):
    def __init__(self, seed: int = 0):
        super().__init__(seed=seed)
        self.update_calls = 0

    def update(self, trajectories: list) -> None:
        self.update_calls += 1


def _ed25519_hex_pair() -> tuple[Ed25519PrivateKey, str, str]:
    sk = Ed25519PrivateKey.generate()
    sk_hex = sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return sk, sk_hex, pk_hex


def _ensure_sidecar_binary() -> Path:
    if not SIDECAR_BIN.exists():
        subprocess.run(
            ["cargo", "build", "--bin", "governance-sidecar"],
            cwd=P2P_WORKSPACE,
            check=True,
        )
    assert SIDECAR_BIN.exists(), f"Sidecar binary not found at {SIDECAR_BIN}"
    return SIDECAR_BIN


def _start_rust_sidecar(tmp_dir: Path):
    binary = _ensure_sidecar_binary()
    sidecar_sk, sidecar_sk_hex, sidecar_pk_hex = _ed25519_hex_pair()
    telemetry_sk, telemetry_sk_hex, telemetry_pk_hex = _ed25519_hex_pair()
    val0_sk, _, val0_pk_hex = _ed25519_hex_pair()
    op0_sk, _, op0_pk_hex = _ed25519_hex_pair()
    op1_sk, _, op1_pk_hex = _ed25519_hex_pair()

    sock_path = tmp_dir / "rust-governance.sock"
    ledger_path = tmp_dir / "audit-ledger.ndjson"
    cfg_path = tmp_dir / "sidecar-config.json"

    cfg = {
        "socket_path": str(sock_path),
        "ledger_path": str(ledger_path),
        "sidecar_signing_key_hex": sidecar_sk_hex,
        "validators": {"val_0": val0_pk_hex},
        "byzantine_nodes": 0,
        "human_operators": {"op_0": op0_pk_hex, "op_1": op1_pk_hex},
        "human_quorum_threshold": 2,
        "lease_ttl_secs": 120,
        "trusted_telemetry_pubkeys": [telemetry_pk_hex],
    }
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    proc = subprocess.Popen(
        [str(binary), "--config", str(cfg_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline().strip()
    assert ready_line, f"Sidecar exited early: {proc.stderr.read() if proc.stderr else ''}"
    banner = json.loads(ready_line)
    assert banner["status"] == "ready"
    assert banner["sidecar_pubkey_hex"] == sidecar_pk_hex

    return {
        "proc": proc,
        "sock_path": str(sock_path),
        "ledger_path": ledger_path,
        "sidecar_pubkey_hex": sidecar_pk_hex,
        "telemetry_sk": telemetry_sk,
        "telemetry_sk_hex": telemetry_sk_hex,
        "val0_sk": val0_sk,
        "op0_sk": op0_sk,
        "op1_sk": op1_sk,
    }


def test_cross_language_rust_sidecar_end_to_end():
    with tempfile.TemporaryDirectory() as tmp:
        ctx = _start_rust_sidecar(Path(tmp))
        proc = ctx["proc"]
        try:
            client = GovernanceSidecarClient(
                SidecarConfig(
                    socket_path=ctx["sock_path"],
                    sidecar_pubkey_hex=ctx["sidecar_pubkey_hex"],
                    runtime_id="quadratic-agi-cross-lang",
                    telemetry_signing_key_hex=ctx["telemetry_sk_hex"],
                )
            )

            # 1. Health check confirms validator and human quorum key loading
            health = client.health()
            assert health["sidecar_pubkey_hex"] == ctx["sidecar_pubkey_hex"]
            assert health["validator_count"] == 1
            assert health["human_operator_count"] == 2
            assert health["human_quorum_threshold"] == 2

            # 2. Cross-language canonical digest verification: Python RsiEvidenceBundle -> Rust verify_rsi_evidence_bundle
            bundle = build_rsi_evidence_bundle(
                [
                    {
                        "effective_rank": 3.5,
                        "entropy": 1.2,
                        "grad_norm": 0.25,
                        "loss": 0.45,
                        "purity": 0.95,
                        "visibility": 0.9,
                        "s_measure": 0.99,
                    },
                    {
                        "effective_rank": 3.7,
                        "entropy": 1.15,
                        "grad_norm": 0.18,
                        "loss": 0.38,
                        "purity": 0.96,
                        "visibility": 0.92,
                        "s_measure": 0.995,
                    },
                ],
                dim=4,
                mode="quadratic_rlvr",
                optimizer="adamw",
                seed=7,
                signing_key=ctx["telemetry_sk"],
            )
            lease = client.request_gate_lease(
                checkpoint_digest="ab" * 32,
                profile=MetacognitiveProfile(VerificationOutcome.PASS, VerificationOutcome.PASS),
                constraint_outcomes={"safety": VerificationOutcome.PASS},
                evidence_bundle=bundle,
            )
            assert lease.decision.allowed is True
            assert lease.evidence_hash == bundle["final_accumulator_hash"]

            # 3. Tampered RsiEvidenceBundle -> Rust sidecar denies with rollback & Python triggers RollbackManager
            tampered = json.loads(json.dumps(bundle))
            tampered["steps"][0]["payload"]["loss_e6"] += 1
            rb = RollbackManager()
            rb.state_store.bind_layer("weights", {"epoch": 99})
            rb.save_checkpoint("cp_before_tamper", {"weights": {"epoch": 1}})
            with pytest.raises(GovernanceLeaseError) as exc_info:
                client.request_gate_lease(
                    checkpoint_digest="cd" * 32,
                    profile=MetacognitiveProfile(
                        VerificationOutcome.PASS, VerificationOutcome.PASS
                    ),
                    constraint_outcomes={"safety": VerificationOutcome.PASS},
                    evidence_bundle=tampered,
                    rollback_manager=rb,
                )
            assert exc_info.value.decision is not None
            assert exc_info.value.decision.action == "rollback"
            assert dict(rb.state_store.get_layer_state("weights")) == {"epoch": 1}

            # 4. Failing MetacognitiveProfile -> Rust sidecar returns halt & records in ledger
            with pytest.raises(GovernanceLeaseError) as halt_exc:
                client.request_gate_lease(
                    checkpoint_digest="ef" * 32,
                    profile=MetacognitiveProfile(
                        VerificationOutcome.FAIL, VerificationOutcome.PASS
                    ),
                    constraint_outcomes={"safety": VerificationOutcome.PASS},
                    rollback_manager=rb,
                )
            assert halt_exc.value.decision is not None
            assert halt_exc.value.decision.action == "halt"

            # 5. Live QuadraticEnv.step, train_rlvr, and run_self_play succeed with live Rust sidecar
            env = QuadraticEnv(TaskGenerator(seed=0), governance_client=client)
            policy = RecordingPolicy(seed=0)
            trajs = train_rlvr(
                policy,
                env,
                episodes=6,
                seed=0,
                governance_client=client,
                checkpoint_window=3,
            )
            assert len(trajs) == 6
            assert policy.update_calls == 1

            sp_results = run_self_play(
                k=4,
                timeout=30,
                max_solutions=40,
                require_complete=False,
                governance_client=client,
                checkpoint_window=20,
            )
            assert isinstance(sp_results, list)

            # 6. Protected SelfImprovementProposal requires human quorum (rejects ApprovedByBft)
            proposal_id_bytes = list(blake3.blake3(b"prop-cross-lang-1").digest())
            eval_verdict_bytes = list(blake3.blake3(b"eval-cross-lang-1").digest())
            proposal = {
                "proposal_id": proposal_id_bytes,
                "proposer_id": "quadratic-agi-cross-lang",
                "description": "Upgrade policy weights v2",
                "new_weights_cid": "bafk2-cross-lang-v2",
                "eval_verdict_hash": eval_verdict_bytes,
                "submitted_at": int(time.time()),
            }
            with pytest.raises(GovernanceLeaseError):
                client.submit_proposal(
                    proposal=proposal,
                    round_num=1,
                    is_protected=True,
                    evidence_bundle=bundle,
                    requested_verdict="ApprovedByBft",
                )

            prop_res = client.submit_proposal(
                proposal=proposal,
                round_num=1,
                is_protected=True,
                evidence_bundle=bundle,
            )
            assert prop_res["verdict"] == "RequiresHumanQuorum"
            assert prop_res["lease"] is None
            assert prop_res["human_quorum_certificate"] is None

            # Submit 2 human operator Ed25519 signatures over canonical payload
            prop_id_hex = bytes(proposal_id_bytes).hex()
            eval_hex = bytes(eval_verdict_bytes).hex()
            sigs = []
            for op_id, op_sk in [("op_0", ctx["op0_sk"]), ("op_1", ctx["op1_sk"])]:
                vote_payload = {
                    "eval_verdict_hash": eval_hex,
                    "evidence_hash": bundle["final_accumulator_hash"],
                    "new_weights_cid": proposal["new_weights_cid"],
                    "operator_id": op_id,
                    "proposal_id": prop_id_hex,
                }
                digest = blake3.blake3(
                    HUMAN_QUORUM_SIG_DOMAIN + canonical_json_bytes(vote_payload)
                ).digest()
                sigs.append({"operator_id": op_id, "signature_hex": op_sk.sign(digest).hex()})

            quorum_res = client.submit_human_quorum_signatures(
                proposal_id=prop_id_hex, signatures=sigs
            )
            assert quorum_res["human_signatures_collected"] == 2

            # 7. Audit ledger is hash-chained, valid, and persisted on disk
            ledger = client.get_audit_ledger()
            assert ledger["chain_valid"] is True
            assert len(ledger["entries"]) >= 10
            assert ctx["ledger_path"].exists()

            # 8. Stop Rust sidecar -> train_rlvr & run_self_play fail closed & trigger rollback
            proc.terminate()
            proc.wait(timeout=5)
            if os.path.exists(ctx["sock_path"]):
                os.unlink(ctx["sock_path"])

            rb_after_crash = RollbackManager()
            rb_after_crash.save_checkpoint(
                "cp_crash", {"rlvr": {"committed_episodes": 0, "seed": 1}}
            )
            policy2 = RecordingPolicy(seed=1)
            with pytest.raises(GovernanceLeaseError):
                train_rlvr(
                    policy2,
                    env,
                    episodes=2,
                    seed=1,
                    governance_client=client,
                    rollback_manager=rb_after_crash,
                )
            assert policy2.update_calls == 0
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
