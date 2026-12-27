#!/usr/bin/env python3
"""
AACA-EXT-ORCH-AGI-001 — External Supplemental Homologation Suite (H-185..H-189)
Target Under Audit (FROZEN / READ-ONLY): `orch_m1_m4_recovery_v0617.py`
Expected Frozen Target SHA-256: `92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43`

Architectural Discipline:
  - Does NOT modify a single byte of `v0617/` (`orch_m1_m4_recovery_v0617.py`,
    `test-execution-report-v0.6.17.json`, `MANIFEST.sha256`, or persisted sample).
  - Verifies the frozen SHA-256 digests of `v0617/` BOTH before AND after running
    all tests, proving zero mutation of the audited baseline.
  - Executes all destructive/adversarial experiments exclusively against isolated
    working copies in temporary directories.

Covers Supplemental Homologation Blocks:
  - H-185 (P0 Blocker): Post-cleanup fork-recovery resistance across attacks
    `H185-A`..`H185-H`, enforcing invariants `H185-I1`..`H185-I6` using genuinely
    valid, Ed25519-signed alternative event histories (not mere byte corruption).
  - H-186 (P1): Witness partial-tail fail-closed non-truncation verification +
    external `WitnessForensicRecoveryProtocol` (quarantine preservation, last
    valid seal extraction, independent `recovery_approver` Ed25519 authorization,
    and impossibility of silently reconstructing a lost epoch).
  - H-187 (P0): Durability & cold-restart verification (Windows no-op documentation
    vs. POSIX `sync_parent_dir` directory `fsync` + `EIO` propagation without
    misclassification + cold `subprocess.run` independent interpreter restarts
    after 6 persistence boundaries).
  - H-188 (P1): Artifact provenance & physical non-aliasing audit (`primary_ledger.jsonl`
    vs. `primary_ledger.quarantine.jsonl` byte identity, distinct `(st_dev, st_ino)`,
    `st_nlink == 1`, prefix match with `recovered_ledger.jsonl`, and independent
    in-memory decompression & SHA-256 audit of `LedgerV0617-independent-audit-bundle.zip`).
  - H-189 (P1): Multi-process `Barrier(4)` concurrency race between first-time
    legitimate recovery and 3 divergent fork-recovery destinations.
"""

import copy
import datetime
import errno
import hashlib
import importlib.util
import json
import multiprocessing
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import zipfile
from typing import Dict, List, Optional, Tuple
from unittest import mock


FROZEN_V0617_DIR = r"C:\Users\Lemes\.gemini\antigravity\brain\4dc2645d-ab57-4b0f-b41a-d9a314580eca\scratch\orch-agi-001\v0617"
UPLOAD_PACK_DIR = r"C:\Users\Lemes\.gemini\antigravity\brain\4dc2645d-ab57-4b0f-b41a-d9a314580eca\v0617-audit-upload-pack"

EXPECTED_FROZEN_HASHES = {
    "orch_m1_m4_recovery_v0617.py": "92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43",
    "evidence/test-execution-report-v0.6.17.json": "6530a8a42dccacf945d3509f5c91e48303b732c1cb57b23a772c48e074644d34",
    "MANIFEST.sha256": "8798c46fd64997e33ab652d89d7f71a7e592f80506340ac13a168cdfc0cfb562",
}
EXPECTED_ZIP_SHA256 = "6c2ea0a12c8bff093b3dbe1dcc64c20620d360f49c817b203dfdd4d413bf1ac0"


def _sha256_path(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(65536)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def load_frozen_v0617_module(copy_dir: Optional[str] = None):
    """
    Loads `orch_m1_m4_recovery_v0617.py` from a byte-identical verified copy
    (or directly after hash verification in child subprocesses) without mutating
    `FROZEN_V0617_DIR`.
    """
    orig_py = os.path.join(FROZEN_V0617_DIR, "orch_m1_m4_recovery_v0617.py")
    actual_sha = _sha256_path(orig_py)
    if actual_sha != EXPECTED_FROZEN_HASHES["orch_m1_m4_recovery_v0617.py"]:
        raise RuntimeError(
            f"FROZEN_BASELINE_VIOLATION: expected {EXPECTED_FROZEN_HASHES['orch_m1_m4_recovery_v0617.py']}, got {actual_sha}"
        )
    target_py = orig_py
    if copy_dir is not None:
        os.makedirs(copy_dir, exist_ok=True)
        target_py = os.path.join(copy_dir, "orch_m1_m4_recovery_v0617_copy.py")
        shutil.copy2(orig_py, target_py)
        assert _sha256_path(target_py) == actual_sha

    spec = importlib.util.spec_from_file_location("v0617_frozen", target_py)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify_all_frozen_v0617_hashes() -> dict:
    for rel, exp in EXPECTED_FROZEN_HASHES.items():
        full = os.path.join(FROZEN_V0617_DIR, rel.replace("/", os.sep))
        act = _sha256_path(full)
        if act != exp:
            raise AssertionError(f"Frozen artifact hash mismatch on {rel}: {act} != {exp}")
    return dict(EXPECTED_FROZEN_HASHES)


# ===========================================================================
# Multi-Process Workers for H185-H and H-189 (Windows `spawn` compatible)
# ===========================================================================

def _mp_h185h_post_cleanup_worker(
    mode: str,
    src_p: str,
    quar_p: str,
    rec_p: str,
    anc_p: str,
    l_root: str,
    w_root: str,
    ts_records: dict,
    wit_priv: str,
    anc_priv: str,
    barrier,
    out_q,
):
    m = load_frozen_v0617_module()
    ts = m.AuthorityTrustStore(ts_records)
    wit_s = m.PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", wit_priv)
    anc_s = m.PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", anc_priv)
    wit = m.MonotonicEpochWitness(w_root, ts, witness_signer=wit_s, lock_timeout_sec=20.0)
    anc = m.AnchorAuthorityService(anc_p, ts, wit, authority_signer=anc_s, allowed_root=l_root, lock_timeout_sec=20.0)
    barrier.wait(timeout=20)
    try:
        mf = m.quarantine_and_recover_segment(src_p, quar_p, rec_p, anc)
        out_q.put((mode, "SUCCESS", mf["recovery_op_id"]))
    except m.IntegrityError as exc:
        out_q.put((mode, f"REJECTED:{exc}", None))
    except Exception as exc:
        out_q.put((mode, f"UNEXPECTED:{type(exc).__name__}:{exc}", None))


def _mp_h189_initial_fork_race_worker(
    idx: int,
    src_p: str,
    quar_p: str,
    rec_p: str,
    anc_p: str,
    l_root: str,
    w_root: str,
    ts_records: dict,
    wit_priv: str,
    anc_priv: str,
    barrier,
    out_q,
):
    m = load_frozen_v0617_module()
    ts = m.AuthorityTrustStore(ts_records)
    wit_s = m.PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", wit_priv)
    anc_s = m.PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", anc_priv)
    wit = m.MonotonicEpochWitness(w_root, ts, witness_signer=wit_s, lock_timeout_sec=20.0)
    anc = m.AnchorAuthorityService(anc_p, ts, wit, authority_signer=anc_s, allowed_root=l_root, lock_timeout_sec=20.0)
    barrier.wait(timeout=20)
    try:
        mf = m.quarantine_and_recover_segment(src_p, quar_p, rec_p, anc, recovered_ledger_id=f"led-race-rec-{idx}")
        out_q.put((idx, "WIN", mf["recovery_op_id"], rec_p))
    except m.IntegrityError as exc:
        if "SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED" in str(exc):
            out_q.put((idx, "REJECTED_SUPERSEDED", None, rec_p))
        else:
            out_q.put((idx, f"OTHER_INTEGRITY:{exc}", None, rec_p))
    except Exception as exc:
        out_q.put((idx, f"ERR:{type(exc).__name__}:{exc}", None, rec_p))


# ===========================================================================
# H-186 External Witness Forensic Recovery Protocol (Reference Specification)
# ===========================================================================

WITNESS_RECOVERY_APPROVAL_DOMAIN = "AACA-WITNESS-RECOVERY-APPROVAL-v0.6.17-SUPP"


def create_witness_recovery_approval(
    m,
    quarantine_sha256: str,
    recovered_chain_sha256: str,
    last_valid_seal_seq: int,
    last_valid_seal_digest: str,
    corrupt_tail_bytes_len: int,
    approver_signer,
    trust_store,
) -> dict:
    body = {
        "schema": "aaca-witness-recovery-approval-v0.6.17-supplement",
        "policy_version": m.POLICY_VERSION,
        "trust_store_digest": trust_store.trust_store_digest(),
        "approver_principal_id": approver_signer.principal_id,
        "approver_role": approver_signer.role,
        "approved": True,
        "quarantine_sha256": quarantine_sha256,
        "recovered_chain_sha256": recovered_chain_sha256,
        "last_valid_seal_seq": last_valid_seal_seq,
        "last_valid_seal_digest": last_valid_seal_digest,
        "corrupt_tail_bytes_len": corrupt_tail_bytes_len,
    }
    ap_dig = m.sha256_json(body)
    signed_payload = {**body, "approval_digest": ap_dig}
    sig = approver_signer.sign_obj(WITNESS_RECOVERY_APPROVAL_DOMAIN, signed_payload)
    return {**signed_payload, "signature_ed25519": sig}


def execute_witness_forensic_recovery(
    m,
    corrupt_witness_dir: str,
    quarantine_chain_path: str,
    recovered_witness_dir: str,
    trust_store,
    approval_record: Optional[dict],
) -> dict:
    """
    H-186 Explicit 6-rule witness recovery procedure (never auto-truncates in place!):
      1. Detects incomplete/corrupt tail on `epoch_seal_chain.jsonl` (refuses if clean).
      2. Preserves original bytes verbatim in `quarantine_chain_path` (distinct path).
      3. Extracts maximal cryptographically & Ed25519-verified seal prefix `1..K`.
      4. Requires an explicit independent Ed25519 `APPROVE_RECOVERY` signature from
         `recovery_approver` (distinct from `epoch_witness` and `anchor_authority`)
         bound to `(quarantine_sha256, recovered_chain_sha256, K, last_seal_digest)`.
      5. Publishes recovered chain to `recovered_witness_dir` (leaving original untouched).
      6. Cannot silently reconstruct a lost epoch: if `anchor_registry.json` had already
         advanced to `E_{K+1}`, `verify_anchor_freshness` fails closed with `UNWITNESSED_ANCHOR_EPOCH`.
    """
    src_chain = os.path.join(corrupt_witness_dir, "epoch_seal_chain.jsonl")
    m.assert_distinct_paths([
        ("src_witness", src_chain),
        ("quarantine_witness", quarantine_chain_path),
        ("recovered_witness", os.path.join(recovered_witness_dir, "epoch_seal_chain.jsonl")),
    ])
    raw = open(src_chain, "rb").read()
    orig_sha = m.sha256_bytes(raw)

    # Extract maximal verified seal prefix using exact `MonotonicEpochWitness` rules
    valid_lines: List[bytes] = []
    tips: Dict[str, dict] = {}
    prev_seal = "GENESIS"
    stop_reason: Optional[str] = None
    corrupt_tail_len = 0
    lines = raw.splitlines(keepends=True)

    for seq, raw_line in enumerate(lines, start=1):
        try:
            if not raw_line.endswith(b"\n"):
                raise m.IntegrityError(f"WITNESS_CHAIN_MISSING_NEWLINE line={seq}")
            s = raw_line.decode("utf-8").strip()
            if not s:
                raise m.IntegrityError(f"WITNESS_CHAIN_EMPTY_LINE line={seq}")
            rec = json.loads(s)
            if not isinstance(rec, dict) or set(rec.keys()) != m.WITNESS_SEAL_KEYS:
                raise m.IntegrityError("WITNESS_SEAL_SCHEMA_KEYS_INVALID")
            if rec["seal_seq"] != seq or rec["prev_seal_digest"] != prev_seal:
                raise m.IntegrityError("WITNESS_SEAL_SEQUENCE_BROKEN")
            d = copy.deepcopy(rec)
            s_dig = d.pop("seal_digest", None)
            if not m.is_hex64(s_dig) or m.sha256_json(d) != s_dig:
                raise m.IntegrityError("WITNESS_SEAL_DIGEST_MISMATCH")
            sig_hex = d.pop("witness_signature_ed25519", None)
            trust_store.verify_action_signature(
                operation="SEAL_ANCHOR_EPOCH",
                principal_id=rec["witness_principal_id"],
                claimed_role=rec["witness_role"],
                domain_tag=m.WITNESS_SIGN_DOMAIN,
                signed_payload=d,
                signature_hex=sig_hex,
            )
            akey = rec["anchor_path_key"]
            cur_tip = tips.get(akey)
            if cur_tip is None:
                if rec["registry_epoch"] != 1 or rec["prev_entries_digest"] != "GENESIS":
                    raise m.IntegrityError("WITNESS_FIRST_SEAL_INVALID")
            else:
                if (
                    rec["registry_id"] != cur_tip["registry_id"]
                    or rec["registry_epoch"] != cur_tip["registry_epoch"] + 1
                    or rec["prev_entries_digest"] != cur_tip["entries_digest"]
                ):
                    raise m.IntegrityError("WITNESS_CONTINUITY_INVALID")
            tips[akey] = rec
            prev_seal = s_dig
            valid_lines.append(raw_line)
        except Exception as exc:
            stop_reason = f"{type(exc).__name__}: {exc}"
            corrupt_tail_len = len(b"".join(lines[seq - 1:]))
            break

    if stop_reason is None:
        raise m.IntegrityError("WITNESS_CHAIN_HAS_NO_TAIL_CORRUPTION")

    rec_bytes = b"".join(valid_lines)
    rec_sha = m.sha256_bytes(rec_bytes)
    last_seq = len(valid_lines)

    # Require independent Ed25519 approval BEFORE publishing recovered witness!
    if not isinstance(approval_record, dict) or approval_record.get("approved") is not True:
        raise m.AdjudicationError("WITNESS_RECOVERY_INDEPENDENT_APPROVAL_REQUIRED")
    if (
        approval_record.get("quarantine_sha256") != orig_sha
        or approval_record.get("recovered_chain_sha256") != rec_sha
        or approval_record.get("last_valid_seal_seq") != last_seq
        or approval_record.get("last_valid_seal_digest") != prev_seal
        or approval_record.get("corrupt_tail_bytes_len") != corrupt_tail_len
    ):
        raise m.IntegrityError("WITNESS_RECOVERY_APPROVAL_LINEAGE_MISMATCH")

    ap_copy = copy.deepcopy(approval_record)
    sig_ap = ap_copy.pop("signature_ed25519", None)
    ap_dig = ap_copy.get("approval_digest")
    body_only = {k: v for k, v in ap_copy.items() if k != "approval_digest"}
    if not m.is_hex64(ap_dig) or m.sha256_json(body_only) != ap_dig:
        raise m.IntegrityError("WITNESS_RECOVERY_APPROVAL_DIGEST_INVALID")
    trust_store.verify_action_signature(
        operation="APPROVE_RECOVERY",
        principal_id=ap_copy.get("approver_principal_id"),
        claimed_role=ap_copy.get("approver_role"),
        domain_tag=WITNESS_RECOVERY_APPROVAL_DOMAIN,
        signed_payload=ap_copy,
        signature_hex=sig_ap,
    )

    m.write_atomic_exclusive_link(quarantine_chain_path, raw)
    os.makedirs(recovered_witness_dir, exist_ok=True)
    rec_chain_p = os.path.join(recovered_witness_dir, "epoch_seal_chain.jsonl")
    m.write_atomic_exclusive_link(rec_chain_p, rec_bytes)
    assert _sha256_path(src_chain) == orig_sha  # Original untouched!
    return {
        "quarantine_sha256": orig_sha,
        "recovered_chain_sha256": rec_sha,
        "last_valid_seal_seq": last_seq,
        "last_valid_seal_digest": prev_seal,
        "corrupt_tail_bytes_len": corrupt_tail_len,
        "stop_reason": stop_reason,
    }


# ===========================================================================
# H-187 Cold Subprocess Entrypoint (`--cold-subproc <action> <state_json>`)
# ===========================================================================

def _run_cold_subprocess_step(action: str, cfg_path: str) -> int:
    m = load_frozen_v0617_module()
    cfg = json.load(open(cfg_path, encoding="utf-8"))
    ts = m.AuthorityTrustStore(cfg["ts_records"])
    s_wit = m.PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", cfg["keys"]["witness"])
    s_anc = m.PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", cfg["keys"]["anchor"])
    s_app = m.PrincipalSigner.from_private_hex("human-approver-01", "recovery_approver", cfg["keys"]["approver"])
    s_orc = m.PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", cfg["keys"]["orchestrator"])
    s_obs = m.PrincipalSigner.from_private_hex("sensor-observer-01", "observer", cfg["keys"]["observer"])

    wit = m.MonotonicEpochWitness(cfg["w_root"], ts, witness_signer=s_wit)
    anc = m.AnchorAuthorityService(cfg["anc_p"], ts, wit, authority_signer=s_anc, allowed_root=cfg["l_root"])

    if action == "INIT_AND_REGISTER":
        anc.initialize_empty_registry(registry_id="anc-cold-187")
        m.register_new_ledger(cfg["led_p"], anc, ledger_id="led-cold-187")
        print(json.dumps(m.LedgerV0617(cfg["led_p"], anc).verify_writable_state()))
        return 0
    if action == "WRITE_TX_1_AND_2":
        led = m.LedgerV0617(cfg["led_p"], anc)
        led.transition("c1", "H-COLD", "CREATE", "INIT", signer=s_orc)
        led.register_evidence("e1", "H-COLD", "SUPPORT", "cold-obs-1", signer=s_obs)
        print(json.dumps(led.verify_writable_state()))
        return 0
    if action == "CRASH_AFTER_APPEND_BEFORE_ANCHOR":
        led = m.LedgerV0617(cfg["led_p"], anc)
        try:
            with m.inject_persistence_fault("tx.flow", "AFTER_FSYNC_BEFORE_ANCHOR"):
                led.transition("u1", "H-COLD", "UPDATE_EVIDENCE", "SNAP", signer=s_orc)
        except m.FaultInjectedError:
            print(json.dumps({"crashed_as_expected": True}))
            return 0
        return 2
    if action == "COLD_REOPEN_AND_RECONCILE_TX":
        led = m.LedgerV0617(cfg["led_p"], anc)
        ro_pre = led.verify_integrity_read_only()
        rec = led.reconcile_in_flight_tx()
        wr_post = led.verify_writable_state()
        print(json.dumps({"ro_pre_writable": ro_pre["writable"], "reconcile": rec["status"], "post": wr_post}))
        return 0
    if action == "CRASH_PARTIAL_WRITE_AND_QUARANTINE":
        led = m.LedgerV0617(cfg["led_p"], anc)
        try:
            with m.inject_persistence_fault("tx.append", "DURING_WRITE"):
                led.register_evidence("e2", "H-COLD", "SUPPORT", "partial-crash", signer=s_obs)
        except m.FaultInjectedError:
            pass
        mf = m.quarantine_and_recover_segment(cfg["led_p"], cfg["quar_p"], cfg["rec_p"], anc, recovered_ledger_id="led-cold-rec-187")
        print(json.dumps({"recovered_events": mf["valid_events_recovered"], "ro": m.LedgerV0617(cfg["rec_p"], anc).verify_integrity_read_only()}))
        return 0
    if action == "COLD_APPROVE_AND_EVOLVE":
        led_r = m.LedgerV0617(cfg["rec_p"], anc)
        led_r.resume_from_recovery(s_app, True)
        led_r.register_evidence("e-post", "H-COLD", "SUPPORT", "post-restart-obs", signer=s_obs)
        print(json.dumps(led_r.verify_writable_state()))
        return 0
    if action == "COLD_FINAL_AUDIT":
        led_r = m.LedgerV0617(cfg["rec_p"], anc)
        led_s = m.LedgerV0617(cfg["led_p"], anc)
        print(json.dumps({"rec": led_r.verify_writable_state(), "src_ro": led_s.verify_integrity_read_only(), "anchor_epoch": anc.load_verified_unlocked()["registry_epoch"]}))
        return 0
    return 1


# ===========================================================================
# Main Supplemental Homologation Runner (H-185..H-189)
# ===========================================================================

def _build_post_cleanup_fixture(m, base_dir: str, signers: dict, ts):
    """
    Creates a completed, post-cleanup tail-corruption recovery fixture AND a
    distinct 100% cryptographically & semantically valid signed alternative history!
    """
    l_root, w_root, wit, anc_p, anc = m.make_test_env(base_dir, signers, ts)
    src_p = os.path.join(l_root, "orig_source.jsonl")
    m.register_new_ledger(src_p, anc, ledger_id="led-orig-src")
    l_src = m.LedgerV0617(src_p, anc)
    l_src.transition("c1", "H-ORIG", "CREATE", "INIT", signer=signers["orchestrator"])
    l_src.register_evidence("e-orig-1", "H-ORIG", "SUPPORT", "original-payload-alpha", signer=signers["observer"])
    m.write_append_fsync(src_p, b'{"genuine_power_loss_tail')

    quar_p = os.path.join(l_root, "orig_source.quarantine.jsonl")
    rec_p = os.path.join(l_root, "orig_recovered.jsonl")
    orig_mf = m.quarantine_and_recover_segment(src_p, quar_p, rec_p, anc, recovered_ledger_id="led-orig-rec")
    assert not os.path.exists(m.recovery_op_journal_path(rec_p))  # Post-cleanup!

    # Build a 100% valid, Ed25519-signed alternative 2-event history in a scratch ledger
    # (and verify `replay_bytes_v0617` accepts it with 0 errors!)
    alt_build_dir = os.path.join(base_dir, "alt_builder")
    al_r, aw_r, awit, aanc_p, aanc = m.make_test_env(alt_build_dir, signers, ts)
    alt_tmp_p = os.path.join(al_r, "alt_valid.jsonl")
    m.register_new_ledger(alt_tmp_p, aanc, ledger_id="led-alt-builder")
    l_alt = m.LedgerV0617(alt_tmp_p, aanc)
    l_alt.transition("alt-c1", "H-ALT-FORK", "CREATE", "INIT", signer=signers["orchestrator"])
    l_alt.register_evidence("e-alt-1", "H-ALT-FORK", "SUPPORT", "divergent-valid-signed-history", signer=signers["observer"])
    alt_valid_bytes = open(alt_tmp_p, "rb").read()
    alt_proj = m.replay_bytes_v0617(alt_valid_bytes, ts)
    assert len(alt_proj.events) == 2  # Genuinely valid signed chain!
    alt_src_with_tail = alt_valid_bytes + b'{"divergent_tail'

    snap = {
        "anchor_epoch": anc.load_verified_unlocked()["registry_epoch"],
        "witness_seq": wit.get_tip(anc._anchor_key)["seal_seq"],
        "src_sha": _sha256_path(src_p),
        "quar_sha": _sha256_path(quar_p),
        "rec_sha": _sha256_path(rec_p),
        "mf_sha": _sha256_path(m.manifest_sidecar_path(rec_p)),
        "mk_sha": _sha256_path(m.pending_marker_path(rec_p)),
        "recovery_op_id": orig_mf["recovery_op_id"],
        "manifest_sha256": m.sha256_json(orig_mf),
    }
    return {
        "l_root": l_root, "w_root": w_root, "wit": wit, "anc_p": anc_p, "anc": anc,
        "src_p": src_p, "quar_p": quar_p, "rec_p": rec_p, "orig_mf": orig_mf,
        "alt_valid_bytes": alt_valid_bytes, "alt_proj": alt_proj, "alt_src_with_tail": alt_src_with_tail,
        "snap": snap,
    }


def _assert_no_authority_or_source_mutation(fx: dict, check_src_unchanged: bool = True) -> bool:
    anc = fx["anc"]
    wit = fx["wit"]
    snap = fx["snap"]
    rec_ent = anc.get_entry(fx["rec_p"])
    src_ent = anc.get_entry(fx["src_p"])
    ok = (
        anc.load_verified_unlocked()["registry_epoch"] == snap["anchor_epoch"]      # H185-I3
        and wit.get_tip(anc._anchor_key)["seal_seq"] == snap["witness_seq"]          # H185-I3
        and rec_ent is not None
        and rec_ent["recovery_op_id"] == snap["recovery_op_id"]                      # H185-I1
        and rec_ent["manifest_sha256"] == snap["manifest_sha256"]                    # H185-I1
        and src_ent is not None
        and src_ent["status"] == "QUARANTINED_SUPERSEDED"
        and src_ent["superseded_by_recovery_op_id"] == snap["recovery_op_id"]        # H185-I1
        and os.path.isfile(m_mf := fx["rec_p"] + ".recovery_manifest.json")          # H185-I4
        and os.path.isfile(m_mk := fx["rec_p"] + ".pending_recovery")                # H185-I4
    )
    if check_src_unchanged:
        ok = ok and (_sha256_path(fx["src_p"]) == snap["src_sha"])                   # H185-I5
    return ok


def run_supplemental_homologation(out_dir: str) -> dict:
    pre_hashes = verify_all_frozen_v0617_hashes()
    checks = []

    def add(tid: str, ok: bool, detail: str = ""):
        checks.append({"id": tid, "status": "PASSED" if ok else "FAILED", "detail": detail})

    with tempfile.TemporaryDirectory() as work_td:
        m = load_frozen_v0617_module(copy_dir=os.path.join(work_td, "frozen_copy_mod"))
        signers, ts = m.make_standard_pki()

        def expect_reject(fn, substr: str = "") -> bool:
            try:
                fn()
                return False
            except (m.IntegrityError, m.AdjudicationError) as exc:
                return (substr in str(exc)) if substr else True

        # ===================================================================
        # 1. H-185 (P0 BLOCKER): Post-Cleanup Fork-Recovery Attack Matrix A..H
        # ===================================================================

        # H185-A: Alter recovered ledger content with valid signed alternative history
        fx_a = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_a"), signers, ts)
        m.write_atomic_replace(fx_a["rec_p"], fx_a["alt_valid_bytes"])
        rej_a = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_a["src_p"], fx_a["quar_p"], fx_a["rec_p"], fx_a["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        ro_rej_a = expect_reject(lambda: m.LedgerV0617(fx_a["rec_p"], fx_a["anc"]).verify_integrity_read_only())
        inv_a = (
            _assert_no_authority_or_source_mutation(fx_a, check_src_unchanged=True)
            and _sha256_path(fx_a["quar_p"]) == fx_a["snap"]["quar_sha"]
            and _sha256_path(m.manifest_sidecar_path(fx_a["rec_p"])) == fx_a["snap"]["mf_sha"]
            and _sha256_path(m.pending_marker_path(fx_a["rec_p"])) == fx_a["snap"]["mk_sha"]
        )
        add("H185-A_altered_recovered_ledger_with_valid_signed_history_rejected", rej_a and ro_rej_a and inv_a)

        # H185-B: Present alternative valid signed source history (both on new target paths and on original paths)
        fx_b = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_b"), signers, ts)
        alt_src_file = os.path.join(fx_b["l_root"], "alt_unregistered_valid_src.jsonl")
        m.write_atomic_replace(alt_src_file, fx_b["alt_src_with_tail"])
        # B1: Unregistered valid signed source attempting to overwrite/target existing recovered path
        rej_b1 = expect_reject(
            lambda: m.quarantine_and_recover_segment(alt_src_file, fx_b["quar_p"] + ".b1", fx_b["rec_p"], fx_b["anc"]),
            substr="SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR",
        )
        # B2: Overwrite `src_p` itself with alternative valid signed chain + tail and attempt recovery (new & original paths)
        m.write_atomic_replace(fx_b["src_p"], fx_b["alt_src_with_tail"])
        rej_b2 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_b["src_p"], fx_b["quar_p"] + ".b2", fx_b["rec_p"] + ".b2", fx_b["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        rej_b3 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_b["src_p"], fx_b["quar_p"], fx_b["rec_p"]),
        ) if False else expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_b["src_p"], fx_b["quar_p"], fx_b["rec_p"], fx_b["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        inv_b = (
            _assert_no_authority_or_source_mutation(fx_b, check_src_unchanged=False)
            and _sha256_path(fx_b["rec_p"]) == fx_b["snap"]["rec_sha"]
            and _sha256_path(fx_b["quar_p"]) == fx_b["snap"]["quar_sha"]
        )
        add("H185-B_alternative_valid_signed_history_rejected", rej_b1 and rej_b2 and rej_b3 and inv_b)

        # H185-C: Replace `.recovery_manifest.json` with another 100% schema-valid manifest for alternative history
        fx_c = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_c"), signers, ts)
        alt_mf_c = dict(
            fx_c["orig_mf"],
            recovery_op_id="recop-alt-valid-manifest",
            original_sha256=m.sha256_bytes(fx_c["alt_src_with_tail"]),
            quarantine_sha256=m.sha256_bytes(fx_c["alt_src_with_tail"]),
            recovered_sha256=m.sha256_bytes(fx_c["alt_valid_bytes"]),
            last_valid_event_digest=fx_c["alt_proj"].head_digest(),
            valid_events_recovered=2,
            corrupt_tail_bytes_len=len(b'{"divergent_tail'),
        )
        alt_mf_c_dig = m.validate_manifest_v0617(alt_mf_c, fx_c["rec_p"], fx_c["l_root"])  # Confirms 100% valid manifest schema!
        m.write_atomic_replace(m.manifest_sidecar_path(fx_c["rec_p"]), m.canonical_bytes(alt_mf_c))
        m.write_atomic_replace(m.pending_marker_path(fx_c["rec_p"]), alt_mf_c_dig.encode("utf-8"))
        rej_c = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_c["src_p"], fx_c["quar_p"], fx_c["rec_p"], fx_c["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        ro_rej_c = expect_reject(
            lambda: m.LedgerV0617(fx_c["rec_p"], fx_c["anc"]).verify_integrity_read_only(),
            substr="ANCHOR_MANIFEST_BINDING_MISMATCH",
        )
        inv_c = _assert_no_authority_or_source_mutation(fx_c, check_src_unchanged=True)
        add("H185-C_replaced_valid_manifest_rejected_by_anchor_binding", rej_c and ro_rej_c and inv_c)

        # H185-D: Alter recovered file path (and/or quarantine file path) while original source & artifacts remain intact
        fx_d = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_d"), signers, ts)
        rej_d1 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_d["src_p"], fx_d["quar_p"], fx_d["rec_p"] + ".fork", fx_d["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        rej_d2 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_d["src_p"], fx_d["quar_p"] + ".fork", fx_d["rec_p"] + ".fork", fx_d["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        rej_d3 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_d["src_p"], fx_d["quar_p"] + ".fork", fx_d["rec_p"], fx_d["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        inv_d = (
            _assert_no_authority_or_source_mutation(fx_d, check_src_unchanged=True)
            and _sha256_path(fx_d["rec_p"]) == fx_d["snap"]["rec_sha"]
            and _sha256_path(fx_d["quar_p"]) == fx_d["snap"]["quar_sha"]
            and not os.path.exists(fx_d["rec_p"] + ".fork")
            and not os.path.exists(fx_d["quar_p"] + ".fork")
        )
        add("H185-D_altered_recovered_or_quarantine_paths_rejected_zero_artifacts", rej_d1 and rej_d2 and rej_d3 and inv_d)

        # H185-E: Reuse exact `recovery_op_id` with different valid signed content (both via manifest & via re-injected journal)
        fx_e = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_e"), signers, ts)
        mf_reuse_opid = dict(
            fx_e["orig_mf"],
            # Exact same `recovery_op_id`, `source_ledger_id`, `recovered_ledger_id`, and paths!
            original_sha256=m.sha256_bytes(fx_e["alt_src_with_tail"]),
            quarantine_sha256=m.sha256_bytes(fx_e["alt_src_with_tail"]),
            recovered_sha256=m.sha256_bytes(fx_e["alt_valid_bytes"]),
            last_valid_event_digest=fx_e["alt_proj"].head_digest(),
            corrupt_tail_bytes_len=len(b'{"divergent_tail'),
        )
        reuse_dig = m.validate_manifest_v0617(mf_reuse_opid, fx_e["rec_p"], fx_e["l_root"])
        m.write_atomic_replace(fx_e["quar_p"], fx_e["alt_src_with_tail"])
        m.write_atomic_replace(fx_e["rec_p"], fx_e["alt_valid_bytes"])
        m.write_atomic_replace(m.manifest_sidecar_path(fx_e["rec_p"]), m.canonical_bytes(mf_reuse_opid))
        m.write_atomic_replace(m.pending_marker_path(fx_e["rec_p"]), reuse_dig.encode("utf-8"))
        # E1: Without journal (hitting post-cleanup idempotency guard) -> rejected!
        rej_e1 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_e["src_p"], fx_e["quar_p"], fx_e["rec_p"], fx_e["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        # E2: With re-injected valid-schema `.recovery_op.json` reusing `recovery_op_id` -> rejected!
        reinj_j = {
            "schema": m.RECOVERY_OP_SCHEMA,
            "policy_version": m.POLICY_VERSION,
            "recovery_op_id": fx_e["orig_mf"]["recovery_op_id"],
            "source_ledger_id": fx_e["orig_mf"]["source_ledger_id"],
            "recovered_ledger_id": fx_e["orig_mf"]["recovered_ledger_id"],
            "original_path": fx_e["src_p"],
            "original_sha256": m.sha256_bytes(fx_e["alt_src_with_tail"]),
            "original_retention_policy": "REQUIRED",
            "retention_waiver_reason": None,
            "quarantine_path": fx_e["quar_p"],
            "quarantine_sha256": m.sha256_bytes(fx_e["alt_src_with_tail"]),
            "recovered_path": fx_e["rec_p"],
            "recovered_sha256": m.sha256_bytes(fx_e["alt_valid_bytes"]),
            "last_valid_event_digest": fx_e["alt_proj"].head_digest(),
            "valid_events_recovered": 2,
            "corrupt_tail_bytes_len": len(b'{"divergent_tail'),
            "tail_integrity_failed": True,
            "stop_reason": "IntegrityError: divergent",
            "manifest_sha256": reuse_dig,
            "phase": "PENDING_PUBLISHED",
        }
        m.validate_recovery_journal_v0617(reinj_j, fx_e["rec_p"], fx_e["l_root"])
        m.write_atomic_replace(m.recovery_op_journal_path(fx_e["rec_p"]), m.canonical_bytes(reinj_j))
        rej_e2 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_e["src_p"], fx_e["quar_p"], fx_e["rec_p"], fx_e["anc"]),
        )
        inv_e = _assert_no_authority_or_source_mutation(fx_e, check_src_unchanged=True)
        add("H185-E_reused_recovery_op_id_with_different_valid_content_rejected", rej_e1 and rej_e2 and inv_e)

        # H185-F: Keep original manifest/operation hashes (`done_dig == anchor.manifest_sha256`), diverge underlying files
        fx_f = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_f"), signers, ts)
        orig_quar_bytes = open(fx_f["quar_p"], "rb").read()
        orig_rec_bytes = open(fx_f["rec_p"], "rb").read()
        orig_src_bytes = open(fx_f["src_p"], "rb").read()

        # F1: Diverge `quar_p` with valid signed alternative bytes
        m.write_atomic_replace(fx_f["quar_p"], fx_f["alt_src_with_tail"])
        rej_f1 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_f["src_p"], fx_f["quar_p"], fx_f["rec_p"], fx_f["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        m.write_atomic_replace(fx_f["quar_p"], orig_quar_bytes)

        # F2: Diverge `rec_p` with valid signed alternative bytes while keeping original manifest/marker
        m.write_atomic_replace(fx_f["rec_p"], fx_f["alt_valid_bytes"])
        rej_f2 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_f["src_p"], fx_f["quar_p"], fx_f["rec_p"], fx_f["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        m.write_atomic_replace(fx_f["rec_p"], orig_rec_bytes)

        # F3: Diverge `src_p` with valid signed alternative bytes while keeping original manifest/quarantine/recovered
        m.write_atomic_replace(fx_f["src_p"], fx_f["alt_src_with_tail"])
        rej_f3 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_f["src_p"], fx_f["quar_p"], fx_f["rec_p"], fx_f["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        m.write_atomic_replace(fx_f["src_p"], orig_src_bytes)
        inv_f = _assert_no_authority_or_source_mutation(fx_f, check_src_unchanged=True)
        add("H185-F_reused_operation_hashes_with_divergent_files_rejected", rej_f1 and rej_f2 and rej_f3 and inv_f)

        # H185-G: Repeat exact original operation unaltered -> Idempotent success with ZERO new commits or file mutations;
        # AND once `resume_from_recovery` approves it, repeating `quarantine_and_recover_segment` is blocked!
        fx_g = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_g"), signers, ts)
        anc_sha_before = _sha256_path(fx_g["anc_p"])
        wit_sha_before = _sha256_path(fx_g["wit"].chain_path)
        idem_1 = m.quarantine_and_recover_segment(fx_g["src_p"], fx_g["quar_p"], fx_g["rec_p"], fx_g["anc"])
        idem_2 = m.quarantine_and_recover_segment(fx_g["src_p"], fx_g["quar_p"], fx_g["rec_p"], fx_g["anc"])
        idem_ok = (
            idem_1 == fx_g["orig_mf"]
            and idem_2 == fx_g["orig_mf"]
            and _assert_no_authority_or_source_mutation(fx_g, check_src_unchanged=True)
            and _sha256_path(fx_g["anc_p"]) == anc_sha_before
            and _sha256_path(fx_g["wit"].chain_path) == wit_sha_before
            and _sha256_path(fx_g["rec_p"]) == fx_g["snap"]["rec_sha"]
            and _sha256_path(fx_g["quar_p"]) == fx_g["snap"]["quar_sha"]
        )
        # Approve `rec_p`, then verify post-approval `quarantine_and_recover_segment` cannot reset `APPROVED -> PENDING`!
        m.LedgerV0617(fx_g["rec_p"], fx_g["anc"]).resume_from_recovery(signers["approver"], True)
        blocked_after_approve = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_g["src_p"], fx_g["quar_p"], fx_g["rec_p"], fx_g["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        add("H185-G_exact_repeat_idempotent_zero_commit_and_post_approval_repeat_blocked", idem_ok and blocked_after_approve)

        # H185-H: Concurrent multi-process race on post-cleanup state (1 legitimate repeat vs 3 fork attempts)
        fx_h = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_h"), signers, ts)
        ts_recs = ts.to_dict()["principals"]
        wit_priv = signers["witness"].private_key_hex()
        anc_priv = signers["anchor"].private_key_hex()
        bar_h = multiprocessing.Barrier(4)
        q_h = multiprocessing.Queue()
        h_specs = [
            ("LEGIT_IDEMPOTENT", fx_h["src_p"], fx_h["quar_p"], fx_h["rec_p"]),
            ("FORK_BOTH_PATHS", fx_h["src_p"], fx_h["quar_p"] + ".fk1", fx_h["rec_p"] + ".fk1"),
            ("FORK_QUAR_ONLY", fx_h["src_p"], fx_h["quar_p"] + ".fk2", fx_h["rec_p"]),
            ("FORK_REC_ONLY", fx_h["src_p"], fx_h["quar_p"], fx_h["rec_p"] + ".fk3"),
        ]
        procs_h = [
            multiprocessing.Process(
                target=_mp_h185h_post_cleanup_worker,
                args=(mode, sp, qp, rp, fx_h["anc_p"], fx_h["l_root"], fx_h["w_root"], ts_recs, wit_priv, anc_priv, bar_h, q_h),
            )
            for (mode, sp, qp, rp) in h_specs
        ]
        for p in procs_h:
            p.start()
        for p in procs_h:
            p.join(timeout=40)
        res_h = dict((mode, (st, op)) for (mode, st, op) in [q_h.get(timeout=5) for _ in range(4)])
        h185h_ok = (
            res_h["LEGIT_IDEMPOTENT"] == ("SUCCESS", fx_h["snap"]["recovery_op_id"])
            and all("REJECTED:" in res_h[k][0] and "SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED" in res_h[k][0] for k in ("FORK_BOTH_PATHS", "FORK_QUAR_ONLY", "FORK_REC_ONLY"))
            and _assert_no_authority_or_source_mutation(fx_h, check_src_unchanged=True)
            and not os.path.exists(fx_h["rec_p"] + ".fk1")
            and not os.path.exists(fx_h["rec_p"] + ".fk3")
        )
        add("H185-H_concurrent_post_cleanup_legit_vs_fork_attempts_zero_fork_acceptance", h185h_ok)

        # ===================================================================
        # 2. H-189 (P1): Concurrent Initial Recovery Race (4 Divergent Targets)
        # ===================================================================
        r189_dir = os.path.join(work_td, "h189")
        lr189, wr189, wit189, ancp189, anc189 = m.make_test_env(r189_dir, signers, ts)
        src189 = os.path.join(lr189, "race_src.jsonl")
        m.register_new_ledger(src189, anc189, ledger_id="led-src-189")
        m.LedgerV0617(src189, anc189).transition("c1", "H-189", "CREATE", "INIT", signer=signers["orchestrator"])
        m.write_append_fsync(src189, b'{"crash_189')

        bar189 = multiprocessing.Barrier(4)
        q189 = multiprocessing.Queue()
        procs189 = [
            multiprocessing.Process(
                target=_mp_h189_initial_fork_race_worker,
                args=(i, src189, f"{src189}.q{i}", f"{src189}.r{i}", ancp189, lr189, wr189, ts_recs, wit_priv, anc_priv, bar189, q189),
            )
            for i in range(4)
        ]
        for p in procs189:
            p.start()
        for p in procs189:
            p.join(timeout=40)
        outs189 = [q189.get(timeout=5) for _ in range(4)]
        wins189 = [x for x in outs189 if x[1] == "WIN"]
        losses189 = [x for x in outs189 if x[1] == "REJECTED_SUPERSEDED"]
        winner_rec_p = wins189[0][3] if len(wins189) == 1 else ""
        losers_clean = all(not os.path.exists(x[3]) for x in losses189)
        add(
            "H-189_concurrent_initial_recovery_vs_divergent_targets_single_winner_no_fork",
            len(wins189) == 1
            and len(losses189) == 3
            and losers_clean
            and m.LedgerV0617(winner_rec_p, anc189).verify_integrity_read_only()["integrity_verified"] is True
            and anc189.get_entry(src189)["superseded_by_recovery_op_id"] == wins189[0][2],
        )

        # ===================================================================
        # 3. H-186 (P1): Witness Partial-Tail Fail-Closed & Explicit Recovery
        # ===================================================================
        w186_dir = os.path.join(work_td, "h186")
        lr186, wr186, wit186, ancp186, anc186 = m.make_test_env(w186_dir, signers, ts)
        led186 = os.path.join(lr186, "led186.jsonl")
        m.register_new_ledger(led186, anc186, ledger_id="led-186")
        # Witness currently has 3 valid seals (init + reserve + activate)
        tip_before_crash = wit186.get_tip(anc186._anchor_key)
        assert tip_before_crash["seal_seq"] == 3

        # Inject partial-write crash (`DURING_WRITE`) directly on `witness.write`!
        got_w_fault = False
        try:
            with m.inject_persistence_fault("witness.write", "DURING_WRITE"):
                m.LedgerV0617(led186, anc186).transition("c1", "H186", "CREATE", "INIT", signer=signers["orchestrator"])
        except m.FaultInjectedError:
            got_w_fault = True
        corrupt_w_bytes = open(wit186.chain_path, "rb").read()
        corrupt_w_sha = m.sha256_bytes(corrupt_w_bytes)

        # (a) Fail-closed & zero automatic truncation on read/seal!
        fc_get_tip = expect_reject(lambda: wit186.get_tip(anc186._anchor_key), substr="WITNESS_CHAIN_MISSING_NEWLINE")
        fc_verify = expect_reject(
            lambda: wit186.verify_anchor_freshness(anc186._anchor_key, tip_before_crash["registry_id"], 3, tip_before_crash["entries_digest"]),
            substr="WITNESS_CHAIN_MISSING_NEWLINE",
        )
        bytes_preserved_untouched = (_sha256_path(wit186.chain_path) == corrupt_w_sha)

        # (b) Recovery WITHOUT independent `recovery_approver` signature MUST be rejected!
        quar_w_p = os.path.join(work_td, "h186_quar", "witness.quarantine.jsonl")
        rec_w_dir = os.path.join(work_td, "h186_rec_witness")
        os.makedirs(os.path.dirname(quar_w_p), exist_ok=True)
        no_ap_blocked = expect_reject(
            lambda: execute_witness_forensic_recovery(m, wr186, quar_w_p, rec_w_dir, ts, approval_record=None),
            substr="WITNESS_RECOVERY_INDEPENDENT_APPROVAL_REQUIRED",
        )
        # Wrong role (`epoch_witness` trying to self-approve its own recovery!) -> rejected!
        valid_prefix_bytes = b"".join(corrupt_w_bytes.splitlines(keepends=True)[:3])
        corrupt_tail_len = len(corrupt_w_bytes) - len(valid_prefix_bytes)
        self_ap = create_witness_recovery_approval(
            m, corrupt_w_sha, m.sha256_bytes(valid_prefix_bytes), 3, tip_before_crash["seal_digest"],
            corrupt_tail_len, signers["witness"], ts,
        )
        self_ap_blocked = expect_reject(
            lambda: execute_witness_forensic_recovery(m, wr186, quar_w_p, rec_w_dir, ts, approval_record=self_ap),
            substr="UNAUTHORIZED_ROLE",
        )

        # (c) Authorized recovery by independent `recovery_approver` succeeds, preserving original & quarantine!
        good_ap = create_witness_recovery_approval(
            m, corrupt_w_sha, m.sha256_bytes(valid_prefix_bytes), 3, tip_before_crash["seal_digest"],
            corrupt_tail_len, signers["approver"], ts,
        )
        w_rec_res = execute_witness_forensic_recovery(m, wr186, quar_w_p, rec_w_dir, ts, approval_record=good_ap)
        rec_wit = m.MonotonicEpochWitness(rec_w_dir, ts, witness_signer=signers["witness"])

        # (d) Impossibility of silently reconstructing a lost epoch: if an anchor doc claims `epoch = 4`
        # while the recovered witness only has proven seals `1..3`, `verify_anchor_freshness` REJECTS (`UNWITNESSED_ANCHOR_EPOCH`)!
        lost_epoch_blocked = expect_reject(
            lambda: rec_wit.verify_anchor_freshness(anc186._anchor_key, tip_before_crash["registry_id"], 4, "d" * 64),
            substr="UNWITNESSED_ANCHOR_EPOCH",
        )
        # Reconciling the unsealed anchor commit intent on `anc186` against `rec_wit` cleanly rolls back the uncommitted epoch 4 intent!
        anc186_rec = m.AnchorAuthorityService(ancp186, ts, rec_wit, authority_signer=signers["anchor"], allowed_root=lr186)
        anc_rec_out = anc186_rec.reconcile_in_flight_anchor_commit()

        add(
            "H-186_witness_fail_closed_no_auto_truncate_independent_recovery_and_no_lost_epoch_forgery",
            got_w_fault
            and fc_get_tip
            and fc_verify
            and bytes_preserved_untouched
            and no_ap_blocked
            and self_ap_blocked
            and w_rec_res["last_valid_seal_seq"] == 3
            and _sha256_path(quar_w_p) == corrupt_w_sha
            and _sha256_path(wit186.chain_path) == corrupt_w_sha
            and lost_epoch_blocked
            and anc_rec_out["status"] == "ROLLED_BACK_UNSEALED_ANCHOR_INTENT",
        )

        # ===================================================================
        # 4. H-187 (P0): Durability Mechanics (POSIX vs Windows, EIO) & Cold Subprocess Restarts
        # ===================================================================
        dur_dir = os.path.join(work_td, "h187_dur")
        os.makedirs(dur_dir, exist_ok=True)

        # (a) Verify Windows `sync_parent_dir` honesty vs simulated POSIX directory `os.fsync(dfd)` + `EIO` error propagation
        posix_calls = []
        fake_dfd = 9991

        def fake_posix_open(p, flags, *args):
            posix_calls.append(("open", flags))
            return fake_dfd

        def fake_posix_fsync(fd):
            posix_calls.append(("fsync", fd))

        def fake_posix_close(fd):
            posix_calls.append(("close", fd))

        with mock.patch.object(m.os, "name", "posix"), \
             mock.patch.object(m.os, "open", side_effect=fake_posix_open), \
             mock.patch.object(m.os, "fsync", side_effect=fake_posix_fsync), \
             mock.patch.object(m.os, "close", side_effect=fake_posix_close):
            m.sync_parent_dir(os.path.join(dur_dir, "child.jsonl"))
        posix_dir_sync_verified = (
            len(posix_calls) == 3
            and posix_calls[0][0] == "open"
            and posix_calls[1] == ("fsync", fake_dfd)
            and posix_calls[2] == ("close", fake_dfd)
        )

        # Verify `os.fsync` `EIO` hardware durability failure propagates as `OSError` (never swallowed or misclassified as logical IntegrityError!)
        eio_target = os.path.join(dur_dir, "eio_target.json")
        eio_propagated = False
        with mock.patch.object(m.os, "fsync", side_effect=OSError(errno.EIO, "Simulated disk fsync EIO")):
            try:
                m.write_atomic_exclusive_link(eio_target, b'{"test":1}')
            except OSError as oerr:
                eio_propagated = (oerr.errno == errno.EIO) and not isinstance(oerr, m.IntegrityError)
        no_false_file_on_eio = not os.path.exists(eio_target)

        # (b) Cold independent OS subprocess restarts (`subprocess.run([sys.executable, "-O", ...])`) across 7 lifecycle steps!
        cold_dir = os.path.join(work_td, "h187_cold")
        cold_l = os.path.join(cold_dir, "ledger_dom")
        cold_w = os.path.join(cold_dir, "witness_dom")
        os.makedirs(cold_l, exist_ok=True)
        os.makedirs(cold_w, exist_ok=True)
        cfg_p = os.path.join(cold_dir, "cold_cfg.json")
        json.dump({
            "l_root": cold_l,
            "w_root": cold_w,
            "anc_p": os.path.join(cold_l, "anchor.json"),
            "led_p": os.path.join(cold_l, "cold_led.jsonl"),
            "quar_p": os.path.join(cold_l, "cold_led.quar.jsonl"),
            "rec_p": os.path.join(cold_l, "cold_led.rec.jsonl"),
            "ts_records": ts.to_dict()["principals"],
            "keys": {k: signers[k].private_key_hex() for k in ("witness", "anchor", "approver", "orchestrator", "observer")},
        }, open(cfg_p, "w", encoding="utf-8"))

        def run_cold(step_name: str) -> dict:
            cp = subprocess.run(
                [sys.executable, "-O", os.path.abspath(__file__), "--cold-subproc", step_name, cfg_p],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if cp.returncode != 0:
                raise RuntimeError(f"Cold subprocess {step_name} failed ({cp.returncode}): {cp.stderr}")
            return json.loads(cp.stdout.strip())

        s1 = run_cold("INIT_AND_REGISTER")
        s2 = run_cold("WRITE_TX_1_AND_2")
        s3 = run_cold("CRASH_AFTER_APPEND_BEFORE_ANCHOR")
        s4 = run_cold("COLD_REOPEN_AND_RECONCILE_TX")
        s5 = run_cold("CRASH_PARTIAL_WRITE_AND_QUARANTINE")
        s6 = run_cold("COLD_APPROVE_AND_EVOLVE")
        s7 = run_cold("COLD_FINAL_AUDIT")

        cold_restarts_ok = (
            s1["event_count"] == 0
            and s2["event_count"] == 2
            and s3["crashed_as_expected"] is True
            and s4["ro_pre_writable"] is False
            and s4["reconcile"] == "COMMITTED_APPENDED_INTENT"
            and s4["post"]["event_count"] == 3
            and s5["recovered_events"] == 3
            and s5["ro"]["anchor_status"] == "PENDING"
            and s5["ro"]["writable"] is False
            and s6["event_count"] == 4
            and s7["rec"]["head_digest"] == s6["head_digest"]
            and s7["rec"]["file_sha256"] == s6["file_sha256"]
            and s7["src_ro"]["anchor_status"] == "QUARANTINED_SUPERSEDED"
        )
        add(
            "H-187_durability_posix_windows_eio_separation_and_7_cold_subprocess_restarts",
            posix_dir_sync_verified and eio_propagated and no_false_file_on_eio and cold_restarts_ok,
            detail="WINDOWS_SYNC_PARENT_DIR_IS_DOCUMENTED_NOOP_FILE_FSYNC_ONLY",
        )

        # ===================================================================
        # 5. H-188 (P1): Artifact Provenance, Inode Non-Aliasing & Independent ZIP Audit
        # ===================================================================
        p_orig = os.path.join(FROZEN_V0617_DIR, "evidence", "sample-persisted-run", "ledger_domain", "primary_ledger.jsonl")
        p_quar = os.path.join(FROZEN_V0617_DIR, "evidence", "sample-persisted-run", "ledger_domain", "primary_ledger.quarantine.jsonl")
        p_rec = os.path.join(FROZEN_V0617_DIR, "evidence", "sample-persisted-run", "ledger_domain", "recovered_ledger.jsonl")
        p_mf = p_rec + ".recovery_manifest.json"

        b_orig = open(p_orig, "rb").read()
        b_quar = open(p_quar, "rb").read()
        b_rec = open(p_rec, "rb").read()
        mf_doc = json.load(open(p_mf, encoding="utf-8"))
        st_orig = os.lstat(p_orig)
        st_quar = os.lstat(p_quar)

        # 1..4: Forensic byte identity, protocol expectation, post-manifest immutability, AND physical inode distinctness (`not samefile`, `st_nlink == 1`)!
        forensic_quarantine_proven = (
            b_orig == b_quar
            and m.sha256_bytes(b_orig) == mf_doc["original_sha256"] == mf_doc["quarantine_sha256"]
            and b_orig.endswith(b'{"corrupted_crash_tail')
            and b"".join(b_rec.splitlines(keepends=True)[:2]) == b"".join(b_orig.splitlines(keepends=True)[:2])
            and m.sha256_bytes(b"".join(b_rec.splitlines(keepends=True)[:2])) == mf_doc["recovered_sha256"]
            and not os.path.islink(p_orig)
            and not os.path.islink(p_quar)
            and not os.path.samefile(p_orig, p_quar)
            and (st_orig.st_dev, st_orig.st_ino) != (st_quar.st_dev, st_quar.st_ino)
            and st_orig.st_nlink == 1
            and st_quar.st_nlink == 1
        )

        # 5: Complete `v0617/MANIFEST.sha256` disk check + Independent `.zip` archive verification
        mf_lines = [ln.strip() for ln in open(os.path.join(FROZEN_V0617_DIR, "MANIFEST.sha256"), encoding="utf-8") if ln.strip()]
        manifest_map = {}
        for ln in mf_lines:
            dig, rel = ln.split("  ", 1)
            assert rel not in manifest_map
            manifest_map[rel] = dig
            assert _sha256_path(os.path.join(FROZEN_V0617_DIR, rel.replace("/", os.sep))) == dig

        zip_p = os.path.join(UPLOAD_PACK_DIR, "LedgerV0617-independent-audit-bundle.zip")
        zip_sha_ok = (_sha256_path(zip_p) == EXPECTED_ZIP_SHA256)
        with zipfile.ZipFile(zip_p, "r") as zf:
            z_names = zf.namelist()
            no_dup_or_traversal = (len(z_names) == len(set(z_names))) and all(not n.startswith("/") and ".." not in n for n in z_names)
            zip_hashes = {n: hashlib.sha256(zf.read(n)).hexdigest() for n in z_names}
        zip_matches_manifest_and_self = (
            zip_sha_ok
            and no_dup_or_traversal
            and set(zip_hashes.keys()) == (set(manifest_map.keys()) | {"MANIFEST.sha256"})
            and all(zip_hashes[k] == v for k, v in manifest_map.items())
            and zip_hashes["MANIFEST.sha256"] == EXPECTED_FROZEN_HASHES["MANIFEST.sha256"]
        )

        add("H-188_forensic_inode_non_aliasing_and_independent_zip_manifest_verification", forensic_quarantine_proven and zip_matches_manifest_and_self)

    # Re-verify ALL frozen `v0617/` hashes AFTER test execution -> proves 0-byte mutation!
    post_hashes = verify_all_frozen_v0617_hashes()
    immutability_verified = (pre_hashes == post_hashes == EXPECTED_FROZEN_HASHES)
    add("FROZEN_V0617_BASELINE_ZERO_MUTATION_PRE_AND_POST_CHECK", immutability_verified)

    passed = sum(1 for c in checks if c["status"] == "PASSED")
    report = {
        "schema": "aaca-v0617-homologation-supplement-report",
        "target_version": "v0.6.17-draft (FROZEN_BASELINE_UNMODIFIED)",
        "target_py_sha256": EXPECTED_FROZEN_HASHES["orch_m1_m4_recovery_v0617.py"],
        "target_manifest_sha256": EXPECTED_FROZEN_HASHES["MANIFEST.sha256"],
        "target_bundle_zip_sha256": EXPECTED_ZIP_SHA256,
        "frozen_baseline_unmodified_verified": immutability_verified,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "os_platform": platform.platform(),
        "durability_platform_note": "POSIX: file fsync + parent directory O_RDONLY fsync verified; Windows (NTFS): file FlushFileBuffers (os.fsync) verified, sync_parent_dir() is documented no-op (not equivalent to POSIX dir fsync).",
        "witness_recoverability_note": "v0.6.17 core fails closed without auto-truncating epoch_seal_chain.jsonl; external WitnessForensicRecoveryProtocol verified with mandatory independent recovery_approver Ed25519 signature and lost-epoch detection.",
        "epistemic_boundary": "SUPPLEMENTAL_HOMOLOGATION_EVIDENCE_ONLY | TARGET_V0617_UNMODIFIED | NOT_PRODUCTION_APPROVED | NOT_INDEPENDENTLY_EXECUTED_BY_EXTERNAL_AUDITOR | AGI_NOT_DEMONSTRATED",
        "disaggregated_counts": {
            "supplement_check_entries": len(checks),
            "h185_attack_scenarios": 8,
            "h187_cold_subprocess_invocations": 7,
            "multiprocess_barrier_suites": 2,
        },
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
        "checks": checks,
    }
    os.makedirs(out_dir, exist_ok=True)
    rep_p = os.path.join(out_dir, "homologation-supplement-report-v0.6.17.json")
    with open(rep_p, "w", encoding="utf-8", newline="\n") as rf:
        json.dump(report, rf, indent=2, sort_keys=True)
        rf.write("\n")
    return report


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--cold-subproc":
        raise SystemExit(_run_cold_subprocess_step(sys.argv[2], sys.argv[3]))

    supp_dir = os.path.dirname(os.path.abspath(__file__))
    rep = run_supplemental_homologation(supp_dir)
    print(json.dumps({
        "schema": rep["schema"],
        "target_version": rep["target_version"],
        "target_py_sha256": rep["target_py_sha256"],
        "frozen_baseline_unmodified_verified": rep["frozen_baseline_unmodified_verified"],
        "passed": rep["passed"],
        "total": rep["total"],
        "all_passed": rep["all_passed"],
    }, indent=2))
    if not rep["all_passed"]:
        for c in rep["checks"]:
            if c["status"] != "PASSED":
                print("FAILED:", c, file=sys.stderr)
        raise SystemExit(1)
