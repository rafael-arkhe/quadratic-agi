#!/usr/bin/env python3
"""
Comprehensive Adversarial, Fault-Injection, Multi-Process & Homologation Suite
for LedgerV0616 (H-165..H-172).

Covers:
  - H-165: Complete APPROVED schema & bidirectional approval_digest + Ed25519 checks.
  - H-166: Full Anchor Registry validation across ALL entries + Ed25519 anchor auth.
  - H-167 & H-170: Post-approval causal continuity, byte-prefix snapshot derivation,
                   external valid-event injection rejection, rewrite & rollback rejection.
  - H-168 & H-171: Fault injection at EVERY persistence boundary (6 recovery phases,
                   4 approval phases, 4 tx phases) + 4-process OS concurrency tests.
  - H-169: Closed manifest schema, path collision, allowed_root, & ancestor symlinks.
  - H-172: Negative & lifecycle homologation across all 8 event kinds and public APIs.

Persists durable evidence artifacts + SHA-256 manifest in `v0616/evidence/`.
"""

import ast
import copy
import datetime
import inspect
import json
import multiprocessing
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

import pytest
from agi_core.aaca_ledger import (
    ANCHOR_DEPLOYMENT_SCOPE,
    AUTHORITY_SCOPE,
    POLICY_VERSION,
    AdjudicationError,
    AnchorAuthorityService,
    AnchorAuthorityServiceProtocol,
    AuthorityTrustStore,
    AuthorityTrustStoreProtocol,
    FaultInjectedError,
    IntegrityError,
    KernelFileLock,
    LedgerV0616,
    LedgerV0616Protocol,
    PrincipalSigner,
    PrincipalSignerProtocol,
    ProjectionV0616,
    activate_reserved_ledger,
    apply_event_semantic,
    approval_op_journal_path,
    approval_record_path,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    canonical_json,
    compute_m4_pass,
    manifest_sidecar_path,
    pending_marker_path,
    quarantine_and_recover_segment,
    recovery_op_journal_path,
    register_new_ledger,
    replay_v0616,
    reserve_new_ledger,
    sha256_bytes,
    sha256_file,
    sha256_json,
    sign_and_finalize_event,
    validate_anchor_entry_v0616,
    validate_manifest_v0616,
    write_append_fsync,
    write_atomic_replace,
)
from agi_core.aaca_ledger import crypto_and_locks_v0616 as cl_mod


def make_standard_pki():
    """Creates distinct Ed25519 keypairs per role + read-only public-key trust store."""
    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-01", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-01", "recovery_approver"),
        "approver_revoked": PrincipalSigner.generate("human-approver-revoked", "recovery_approver"),
        "observer": PrincipalSigner.generate("sensor-observer-01", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-01", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-01", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-01", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-01", "operator"),
        "rogue": PrincipalSigner.generate("untrusted-rogue-01", "recovery_approver"),
    }
    ts = AuthorityTrustStore()
    for key_name, s in signers.items():
        if key_name == "rogue":
            continue  # Not registered in trust store!
        ts.register_principal(
            principal_id=s.principal_id,
            public_key_hex=s.public_key_hex(),
            roles=[s.role],
            active=(key_name != "approver_revoked"),
        )
    return signers, ts


# ---------------------------------------------------------------------------
# Multi-process workers (Windows `spawn` safe)
# ---------------------------------------------------------------------------


def _mp_distinct_writer(
    idx: int,
    ledger_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    orch_priv_hex: str,
    obs_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    orch_sig = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", orch_priv_hex
    )
    obs_sig = PrincipalSigner.from_private_hex("sensor-observer-01", "observer", obs_priv_hex)
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    led = LedgerV0616(ledger_path, anc, lock_timeout_sec=15.0)
    barrier.wait(timeout=15)
    try:
        hid = f"H-MP-{idx}"
        led.transition(f"ev-c-{idx}", hid, "CREATE", "INIT", signer=orch_sig)
        led.register_evidence(f"e-mp-{idx}", hid, "SUPPORT", f"payload-{idx}", signer=obs_sig)
        out_q.put(("OK", idx))
    except Exception as exc:
        out_q.put((f"ERR:{type(exc).__name__}:{exc}", idx))


def _mp_race_same_h_writer(
    idx: int,
    ledger_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    orch_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    orch_sig = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", orch_priv_hex
    )
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    led = LedgerV0616(ledger_path, anc, lock_timeout_sec=15.0)
    barrier.wait(timeout=15)
    try:
        led.transition(f"race-c-{idx}", "H-RACE", "CREATE", "RACE", signer=orch_sig)
        out_q.put("WIN")
    except IntegrityError as exc:
        if "INVALID_TRANSITION" in str(exc):
            out_q.put("EXPECTED_LOSS")
        else:
            out_q.put(f"UNEXPECTED_INTEGRITY:{exc}")
    except Exception as exc:
        out_q.put(f"ERR:{exc}")


def _mp_recovery_racer(
    src_path: str,
    quar_path: str,
    rec_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    barrier.wait(timeout=15)
    try:
        mf = quarantine_and_recover_segment(src_path, quar_path, rec_path, anc)
        out_q.put(("REC_OK", mf["valid_events_recovered"]))
    except Exception as exc:
        out_q.put((f"REC_ERR:{type(exc).__name__}:{exc}", -1))


def _mp_writer_vs_recovery_racer(
    src_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    orch_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    orch_sig = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", orch_priv_hex
    )
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    led = LedgerV0616(src_path, anc, lock_timeout_sec=15.0)
    barrier.wait(timeout=15)
    try:
        led.transition("c-vs-rec", "H-VS-REC", "CREATE", "RACE", signer=orch_sig)
        out_q.put(("WRITE_WON_FIRST", 1))
    except IntegrityError as exc:
        if "QUARANTINED_SUPERSEDED" in str(exc):
            out_q.put(("WRITE_BLOCKED_AFTER_QUARANTINE", 0))
        else:
            out_q.put((f"WRITE_UNEXPECTED:{exc}", -1))
    except Exception as exc:
        out_q.put((f"WRITE_ERR:{exc}", -1))


# ---------------------------------------------------------------------------
# Comprehensive Suite Runner
# ---------------------------------------------------------------------------


def run_comprehensive_suite(evidence_dir: str) -> dict:
    checks = []

    def add(tid: str, ok: bool, detail: str = ""):
        checks.append({"id": tid, "status": "PASSED" if ok else "FAILED", "detail": detail})

    def expect_err(fn, exc_types=(IntegrityError, AdjudicationError), substr: str = "") -> bool:
        try:
            fn()
            return False
        except exc_types as exc:
            return (substr in str(exc)) if substr else True

    signers, ts = make_standard_pki()

    # =======================================================================
    # 1. H-165: APPROVED schema & bidirectional approval_digest + Ed25519
    # =======================================================================
    h64 = "a" * 64
    base_approved_entry = {
        "ledger_id": "led-test-1",
        "status": "APPROVED",
        "entry_epoch": 2,
        "current_head_digest": h64,
        "current_event_count": 1,
        "current_file_sha256": h64,
        "recovery_op_id": "recop-01",
        "manifest_sha256": h64,
        "snapshot_recovered_sha256": h64,
        "snapshot_head_digest": h64,
        "snapshot_event_count": 1,
        "expected_original_path": os.path.abspath("/tmp/orig.jsonl"),
        "expected_quarantine_path": os.path.abspath("/tmp/quar.jsonl"),
        "approval_digest": "b" * 64,
    }
    validate_anchor_entry_v0616(base_approved_entry)  # valid baseline

    bad_no_ap = dict(base_approved_entry, approval_digest=None)
    add(
        "H-165a_approved_missing_approval_digest_rejected",
        expect_err(
            lambda: validate_anchor_entry_v0616(bad_no_ap),
            substr="APPROVED_ANCHOR_MISSING_OR_INVALID_APPROVAL_DIGEST",
        ),
    )

    bad_clean_ap = {
        "ledger_id": "led-c",
        "status": "REGISTERED_CLEAN",
        "entry_epoch": 1,
        "current_head_digest": "GENESIS",
        "current_event_count": 0,
        "current_file_sha256": h64,
        "recovery_op_id": None,
        "manifest_sha256": None,
        "snapshot_recovered_sha256": None,
        "snapshot_head_digest": None,
        "snapshot_event_count": None,
        "expected_original_path": None,
        "expected_quarantine_path": None,
        "approval_digest": h64,
    }
    bad_cv_ap = dict(base_approved_entry, status="CLEAN_VERIFIED", approval_digest=h64)
    bad_pend_ap = dict(base_approved_entry, status="PENDING", approval_digest=h64)
    add(
        "H-165b_non_approved_forbids_approval_digest",
        expect_err(lambda: validate_anchor_entry_v0616(bad_clean_ap), substr="FORBIDDEN")
        and expect_err(
            lambda: validate_anchor_entry_v0616(bad_cv_ap),
            substr="FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_VERIFIED",
        )
        and expect_err(
            lambda: validate_anchor_entry_v0616(bad_pend_ap),
            substr="FORBIDDEN_APPROVAL_DIGEST_ON_PENDING",
        ),
    )

    with tempfile.TemporaryDirectory() as td:
        anc_p = os.path.join(td, "anchor.json")
        anc = AnchorAuthorityService(anc_p, ts, authority_signer=signers["anchor"], allowed_root=td)
        anc.initialize_empty_registry()

        src_p = os.path.join(td, "src165.jsonl")
        register_new_ledger(src_p, anc, ledger_id="led-src165")
        l_src = LedgerV0616(src_p, anc)
        l_src.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        write_append_fsync(src_p, b'{"event_id":"corrupt_tail')

        q_p, r_p = src_p + ".quar", src_p + ".rec"
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)
        l_rec = LedgerV0616(r_p, anc)

        # H-165d/e/f: Untrusted, wrong-role, and revoked Ed25519 signers MUST fail approval
        add(
            "H-165d_untrusted_ed25519_approver_blocked",
            expect_err(
                lambda: l_rec.resume_from_recovery(signers["rogue"], True),
                substr="UNKNOWN_PRINCIPAL",
            ),
        )
        add(
            "H-165e_wrong_role_ed25519_approver_blocked",
            expect_err(
                lambda: l_rec.resume_from_recovery(signers["observer"], True),
                substr="UNAUTHORIZED_ROLE",
            ),
        )
        add(
            "H-165f_revoked_ed25519_approver_blocked",
            expect_err(
                lambda: l_rec.resume_from_recovery(signers["approver_revoked"], True),
                substr="REVOKED_PRINCIPAL",
            ),
        )

        # Valid approval succeeds
        l_rec.resume_from_recovery(signers["approver"], True)

        # H-165c: Anchor signed with mismatched approval_digest MUST be caught by gate!
        doc = anc.load_verified_unlocked()
        orig_doc_bytes = open(anc_p, "rb").read()
        r_key = anc._canon_key(r_p)
        tampered_entries = copy.deepcopy(doc["entries"])
        tampered_entries[r_key]["approval_digest"] = "f" * 64
        forged_signed_doc = anc._sign_registry_doc(doc["registry_epoch"] + 1, tampered_entries)
        write_atomic_replace(anc_p, canonical_bytes(forged_signed_doc))
        add(
            "H-165c_anchor_sidecar_approval_digest_mismatch_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="ANCHOR_APPROVAL_DIGEST_MISMATCH"
            ),
        )
        write_atomic_replace(anc_p, orig_doc_bytes)
        assert l_rec.verify_ledger_integrity()["verified"] is True

        # H-165g: Exhaustive sidecar coherence matrix across REGISTERED_CLEAN, CLEAN_VERIFIED, PENDING, APPROVED
        coh_ok = True
        # (a) REGISTERED_CLEAN: any of the 7 non-empty (mk, mf, ap) sidecar combos must fail closed
        coh_clean_p = os.path.join(td, "coh_clean.jsonl")
        register_new_ledger(coh_clean_p, anc)
        l_coh_clean = LedgerV0616(coh_clean_p, anc)
        for mk_b, mf_b, ap_b in [
            (a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1) if (a, b, c) != (0, 0, 0)
        ]:
            if mk_b:
                open(pending_marker_path(coh_clean_p), "wb").write(b"x")
            if mf_b:
                open(manifest_sidecar_path(coh_clean_p), "wb").write(b"{}")
            if ap_b:
                open(approval_record_path(coh_clean_p), "wb").write(b"{}")
            if not expect_err(
                lambda: l_coh_clean.verify_ledger_integrity(),
                substr="UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN",
            ):
                coh_ok = False
            for sp in (
                pending_marker_path(coh_clean_p),
                manifest_sidecar_path(coh_clean_p),
                approval_record_path(coh_clean_p),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
        # (b) CLEAN_VERIFIED: clean recovery (no tail corruption) -> only (mk=0, mf=1, ap=0) valid
        coh_cv_src = os.path.join(td, "coh_cv_src.jsonl")
        register_new_ledger(coh_cv_src, anc)
        LedgerV0616(coh_cv_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        coh_cv_q, coh_cv_r = coh_cv_src + ".q", coh_cv_src + ".r"
        quarantine_and_recover_segment(coh_cv_src, coh_cv_q, coh_cv_r, anc)
        l_coh_cv = LedgerV0616(coh_cv_r, anc)
        saved_cv_mf = open(manifest_sidecar_path(coh_cv_r), "rb").read()
        assert l_coh_cv.verify_ledger_integrity()["anchor_status"] == "CLEAN_VERIFIED"
        for mk_b, mf_b, ap_b in [
            (a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1) if (a, b, c) != (0, 1, 0)
        ]:
            for sp in (
                pending_marker_path(coh_cv_r),
                manifest_sidecar_path(coh_cv_r),
                approval_record_path(coh_cv_r),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
            if mk_b:
                open(pending_marker_path(coh_cv_r), "wb").write(b"x")
            if mf_b:
                open(manifest_sidecar_path(coh_cv_r), "wb").write(saved_cv_mf)
            if ap_b:
                open(approval_record_path(coh_cv_r), "wb").write(b"{}")
            if not expect_err(
                lambda: l_coh_cv.verify_ledger_integrity(),
                substr="CLEAN_VERIFIED_SIDECAR_INCONSISTENT",
            ):
                coh_ok = False
        open(manifest_sidecar_path(coh_cv_r), "wb").write(saved_cv_mf)
        for sp in (pending_marker_path(coh_cv_r), approval_record_path(coh_cv_r)):
            if os.path.exists(sp):
                os.unlink(sp)
        # (c) PENDING: all 8 combos blocked in write gate + missing marker or orphan approval sidecar blocked in resume_from_recovery!
        coh_pd_src = os.path.join(td, "coh_pd_src.jsonl")
        register_new_ledger(coh_pd_src, anc)
        LedgerV0616(coh_pd_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(coh_pd_src, b'{"tail_cut')
        coh_pd_q, coh_pd_r = coh_pd_src + ".q", coh_pd_src + ".r"
        quarantine_and_recover_segment(coh_pd_src, coh_pd_q, coh_pd_r, anc)
        l_coh_pd = LedgerV0616(coh_pd_r, anc)
        saved_pd_mk = open(pending_marker_path(coh_pd_r), "rb").read()
        saved_pd_mf = open(manifest_sidecar_path(coh_pd_r), "rb").read()
        saved_valid_ap_bytes = open(approval_record_path(r_p), "rb").read()
        for mk_b, mf_b, ap_b in [(a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1)]:
            for sp in (
                pending_marker_path(coh_pd_r),
                manifest_sidecar_path(coh_pd_r),
                approval_record_path(coh_pd_r),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
            if mk_b:
                open(pending_marker_path(coh_pd_r), "wb").write(saved_pd_mk)
            if mf_b:
                open(manifest_sidecar_path(coh_pd_r), "wb").write(saved_pd_mf)
            if ap_b:
                open(approval_record_path(coh_pd_r), "wb").write(saved_valid_ap_bytes)
            if not expect_err(
                lambda: l_coh_pd.verify_ledger_integrity(), substr="ANCHOR_PENDING_NOT_WRITABLE"
            ):
                coh_ok = False
        # Missing marker on PENDING blocks resume_from_recovery
        open(manifest_sidecar_path(coh_pd_r), "wb").write(saved_pd_mf)
        for sp in (pending_marker_path(coh_pd_r), approval_record_path(coh_pd_r)):
            if os.path.exists(sp):
                os.unlink(sp)
        if not expect_err(
            lambda: l_coh_pd.resume_from_recovery(signers["approver"], True),
            substr="PENDING_STATE_MISSING_MARKER_SIDECAR",
        ):
            coh_ok = False
        # Orphan approval sidecar without `.approval_op.json` on PENDING blocks resume_from_recovery
        open(pending_marker_path(coh_pd_r), "wb").write(saved_pd_mk)
        open(approval_record_path(coh_pd_r), "wb").write(saved_valid_ap_bytes)
        if not expect_err(
            lambda: l_coh_pd.resume_from_recovery(signers["approver"], True),
            substr="PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL",
        ):
            coh_ok = False
        os.unlink(approval_record_path(coh_pd_r))
        # (d) APPROVED: all 7 combos other than (mk=0, mf=1, ap=1) fail closed
        saved_r_mf = open(manifest_sidecar_path(r_p), "rb").read()
        saved_r_ap = open(approval_record_path(r_p), "rb").read()
        for mk_b, mf_b, ap_b in [
            (a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1) if (a, b, c) != (0, 1, 1)
        ]:
            for sp in (
                pending_marker_path(r_p),
                manifest_sidecar_path(r_p),
                approval_record_path(r_p),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
            if mk_b:
                open(pending_marker_path(r_p), "wb").write(b"x")
            if mf_b:
                open(manifest_sidecar_path(r_p), "wb").write(saved_r_mf)
            if ap_b:
                open(approval_record_path(r_p), "wb").write(saved_r_ap)
            if not expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="APPROVED_SIDECAR_INCONSISTENT"
            ):
                coh_ok = False
        for sp in (pending_marker_path(r_p), manifest_sidecar_path(r_p), approval_record_path(r_p)):
            if os.path.exists(sp):
                os.unlink(sp)
        open(manifest_sidecar_path(r_p), "wb").write(saved_r_mf)
        open(approval_record_path(r_p), "wb").write(saved_r_ap)
        assert l_rec.verify_ledger_integrity()["verified"] is True
        add("H-165g_exhaustive_sidecar_coherence_matrix_all_32_combos", coh_ok)

        # ===================================================================
        # 2. H-166: Full Anchor Registry validation across ALL entries & sig
        # ===================================================================
        doc = anc.load_verified_unlocked()
        orig_doc_bytes = open(anc_p, "rb").read()

        # Inject malformed sibling entry `/sibling.jsonl` (signed with authority key to test entry loop!)
        sib_key = anc._canon_key(os.path.join(td, "sibling_bad.jsonl"))
        bad_entries_status = copy.deepcopy(doc["entries"])
        bad_entries_status[sib_key] = dict(base_approved_entry, status="UNKNOWN_BOGUS")
        write_atomic_replace(
            anc_p,
            canonical_bytes(anc._sign_registry_doc(doc["registry_epoch"] + 1, bad_entries_status)),
        )
        add(
            "H-166a_invalid_sibling_entry_status_blocks_load",
            expect_err(lambda: l_rec.verify_ledger_integrity(), substr="UNKNOWN_ANCHOR_STATUS"),
        )

        bad_entries_keys = copy.deepcopy(doc["entries"])
        bad_entries_keys[sib_key] = {"status": "PENDING"}
        write_atomic_replace(
            anc_p,
            canonical_bytes(anc._sign_registry_doc(doc["registry_epoch"] + 1, bad_entries_keys)),
        )
        add(
            "H-166b_sibling_entry_missing_keys_blocks_load",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="MALFORMED_ANCHOR_ENTRY_KEYS"
            ),
        )

        # Direct unsigned edit on disk
        unsigned_doc = copy.deepcopy(doc)
        unsigned_doc["registry_epoch"] = 999
        write_atomic_replace(anc_p, canonical_bytes(unsigned_doc))
        add(
            "H-166c_unsigned_anchor_edit_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="ANCHOR_ENTRIES_DIGEST_MISMATCH"
            ),
        )

        # Signature with wrong key on valid digest
        bad_sig_doc = copy.deepcopy(doc)
        bad_sig_doc["authority_signature_ed25519"] = "00" * 64
        write_atomic_replace(anc_p, canonical_bytes(bad_sig_doc))
        add(
            "H-166d_bad_ed25519_anchor_signature_blocked",
            expect_err(lambda: l_rec.verify_ledger_integrity(), substr="ED25519_SIGNATURE_INVALID"),
        )

        # Root non-dict
        write_atomic_replace(anc_p, b"[]")
        add(
            "H-166e_non_dict_anchor_root_blocked",
            expect_err(lambda: anc.load_verified_unlocked(), substr="ANCHOR_ROOT_SCHEMA_INVALID"),
        )
        write_atomic_replace(anc_p, orig_doc_bytes)

        # ===================================================================
        # 3. H-167 & H-170: Post-approval continuity, snapshot derivation & tampering
        # ===================================================================
        snap_before = anc.get_entry(r_p)
        l_rec.register_evidence(
            "e1", "H1", "SUPPORT", "empirical-obs-1", signer=signers["observer"]
        )
        l_rec.adjudicate_evidence(
            "adj1", "e1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
        )
        l_rec.transition("u1", "H1", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
        l_rec.issue_m4_receipt("rc1", "H1", signer=signers["m4_gate"])
        l_rec.transition(
            "res1", "H1", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc1"
        )

        snap_after = anc.get_entry(r_p)
        integ = l_rec.verify_ledger_integrity()
        add(
            "H-167a_legitimate_post_approval_evolution_preserves_snapshot",
            integ["verified"] is True
            and integ["event_count"] == 6
            and snap_after["snapshot_recovered_sha256"] == snap_before["snapshot_recovered_sha256"]
            and snap_after["snapshot_head_digest"] == snap_before["snapshot_head_digest"]
            and snap_after["snapshot_event_count"] == 1
            and snap_after["current_event_count"] == 6
            and snap_after["current_head_digest"] != snap_after["snapshot_head_digest"],
        )

        saved_valid_ledger_bytes = open(r_p, "rb").read()

        # H-170a: External writer appends a 100% cryptographically & semantically VALID signed event directly!
        proj_cur, _ = replay_v0616(r_p, ts)
        sv_ext = {
            "hypothesis_id": "H-EXT",
            "episode_id": "H-EXT-ep1",
            "state_version": 1,
            "previous_state_digest": None,
            "epistemic_status": "ACTIVE",
            "evidence_ids": [],
            "policy_version": POLICY_VERSION,
        }
        sv_ext["state_digest"] = sha256_json(sv_ext)
        ext_core = {
            "event_id": "ext-bypass-1",
            "event_kind": "HYPOTHESIS_TRANSITION",
            "hypothesis_id": "H-EXT",
            "episode_id": "H-EXT-ep1",
            "from_state_version": 0,
            "to_state_version": 1,
            "to_state_digest": sv_ext["state_digest"],
            "state_version_record": sv_ext,
            "transition_type": "CREATE",
            "reason_code": "INIT",
            "receipt_id": None,
            "receipt_digest": None,
            "evidence_ids": [],
            "policy_version": POLICY_VERSION,
        }
        ext_ev = sign_and_finalize_event(ext_core, proj_cur.head_digest(), signers["orchestrator"])
        # Confirm event is 100% semantically valid in isolation:
        apply_event_semantic(copy.deepcopy(proj_cur), ext_ev, proj_cur.head_digest(), ts)
        write_append_fsync(r_p, (canonical_json(ext_ev) + "\n").encode("utf-8"))
        add(
            "H-170a_external_valid_signed_event_injected_post_approval_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(),
                substr="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK",
            )
            and expect_err(
                lambda: l_rec.transition(
                    "c9", "H9", "CREATE", "INIT", signer=signers["orchestrator"]
                ),
                substr="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK",
            ),
        )

        # H-170b: Rewrite entire file with a DIFFERENT semantically valid 6-event history -> caught by snapshot prefix derivation!
        alt_ev0 = sign_and_finalize_event(ext_core, "GENESIS", signers["orchestrator"])
        write_atomic_replace(r_p, (canonical_json(alt_ev0) + "\n").encode("utf-8"))
        add(
            "H-170b_post_approval_history_rewrite_blocked_by_snapshot_prefix",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="SNAPSHOT_PREFIX_BYTES_DIVERGED"
            ),
        )

        # H-170c: Rollback truncation back to initial 1-event approved snapshot -> caught by monotonic current_event_count!
        first_line = saved_valid_ledger_bytes.splitlines(keepends=True)[0]
        write_atomic_replace(r_p, first_line)
        add(
            "H-170c_post_approval_rollback_truncation_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(),
                substr="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK",
            ),
        )
        write_atomic_replace(r_p, saved_valid_ledger_bytes)
        assert l_rec.verify_ledger_integrity()["verified"] is True

        # H-170d: Quarantined source is permanently non-writable AND cannot fork a second recovery!
        add(
            "H-170d_quarantined_source_non_writable_and_no_fork_recovery",
            expect_err(
                lambda: l_src.transition(
                    "c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"]
                ),
                substr="LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE",
            )
            and expect_err(
                lambda: quarantine_and_recover_segment(src_p, src_p + ".q2", src_p + ".r2", anc),
                substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
            ),
        )

        # H-170e: RESERVED ledger is non-writable until activate_reserved_ledger()
        res_p = os.path.join(td, "reserved_only.jsonl")
        reserve_new_ledger(res_p, anc, ledger_id="led-res-01")
        l_res = LedgerV0616(res_p, anc)
        blocked_before_act = expect_err(
            lambda: l_res.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]),
            substr="ANCHOR_RESERVED_NOT_INITIALIZED",
        )
        activate_reserved_ledger(res_p, anc)
        l_res.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        add(
            "H-170e_reserved_lifecycle_enforced",
            blocked_before_act and l_res.verify_ledger_integrity()["event_count"] == 1,
        )

        # ===================================================================
        # 4. H-168 & H-171: Fault Injection at ALL Boundaries + Multi-Process
        # ===================================================================
        rec_fault_points = [
            "AFTER_STARTED",
            "AFTER_QUARANTINE_PUBLISHED",
            "AFTER_RECOVERED_PUBLISHED",
            "AFTER_MANIFEST_PUBLISHED",
            "AFTER_PENDING_PUBLISHED",
            "AFTER_ANCHOR_COMMITTED",
        ]
        all_rec_phases_ok = True
        for idx_fp, fp in enumerate(rec_fault_points):
            fp_src = os.path.join(td, f"fp_src_{idx_fp}.jsonl")
            register_new_ledger(fp_src, anc)
            l_fp_src = LedgerV0616(fp_src, anc)
            l_fp_src.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
            write_append_fsync(fp_src, b'{"broken_tail')
            fp_q, fp_r = fp_src + ".q", fp_src + ".rec"

            threw_fault = expect_err(
                lambda: quarantine_and_recover_segment(fp_src, fp_q, fp_r, anc, fault_at=fp),
                exc_types=(FaultInjectedError,),
            )
            # Intermediate state MUST be FailClosed for writes!
            l_fp_rec = LedgerV0616(fp_r, anc)
            fail_closed_mid = expect_err(
                lambda: l_fp_rec.transition(
                    "c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"]
                ),
            )
            # Resuming without fault MUST succeed idempotently!
            mf_done = quarantine_and_recover_segment(fp_src, fp_q, fp_r, anc)
            if not (
                threw_fault
                and fail_closed_mid
                and mf_done["valid_events_recovered"] == 1
                and not os.path.exists(recovery_op_journal_path(fp_r))
            ):
                all_rec_phases_ok = False
        add("H-168a_recovery_crash_at_all_6_phases_resumes_safely", all_rec_phases_ok)

        # H-168b: Conflicting partial artifact during interrupted recovery fails closed
        cf_src = os.path.join(td, "cf_src.jsonl")
        register_new_ledger(cf_src, anc)
        LedgerV0616(cf_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(cf_src, b'{"broken')
        cf_q, cf_r = cf_src + ".q", cf_src + ".rec"
        try:
            quarantine_and_recover_segment(
                cf_src, cf_q, cf_r, anc, fault_at="AFTER_QUARANTINE_PUBLISHED"
            )
        except FaultInjectedError:
            pass
        # Corrupt the partial quarantine file with bytes from another source
        write_atomic_replace(cf_q, b"conflicting-bytes-from-other-run")
        add(
            "H-168b_conflicting_partial_recovery_artifact_fails_closed",
            expect_err(
                lambda: quarantine_and_recover_segment(cf_src, cf_q, cf_r, anc),
                substr="CONFLICTING_PARTIAL_QUARANTINE_FILE",
            ),
        )

        # H-168c: Fault injection at ALL 4 phases of resume_from_recovery()
        ap_fault_points = [
            "AFTER_APPROVAL_JOURNAL",
            "AFTER_APPROVAL_PUBLISHED",
            "AFTER_ANCHOR_APPROVED",
            "AFTER_MARKER_REMOVED",
        ]
        all_ap_phases_ok = True
        for idx_ap, fp in enumerate(ap_fault_points):
            ap_src = os.path.join(td, f"ap_src_{idx_ap}.jsonl")
            register_new_ledger(ap_src, anc)
            LedgerV0616(ap_src, anc).transition(
                "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
            )
            write_append_fsync(ap_src, b'{"broken')
            ap_q, ap_r = ap_src + ".q", ap_src + ".rec"
            quarantine_and_recover_segment(ap_src, ap_q, ap_r, anc)

            threw_fault = expect_err(
                lambda: LedgerV0616(ap_r, anc).resume_from_recovery(
                    signers["approver"], True, fault_at=fp
                ),
                exc_types=(FaultInjectedError,),
            )
            # Brand-new LedgerV0616 instance MUST be FailClosed before completion!
            fresh_mid = LedgerV0616(ap_r, anc)
            fail_closed_mid = expect_err(
                lambda: fresh_mid.transition(
                    "c2", "H2", "CREATE", "POST_RECOVERY", signer=signers["orchestrator"]
                ),
            )
            # Brand-new LedgerV0616 instance resumes to SafeCompletion!
            fresh_resume = LedgerV0616(ap_r, anc)
            fresh_resume.resume_from_recovery(signers["approver"], True)
            fresh_resume.transition(
                "c2", "H2", "CREATE", "POST_RECOVERY", signer=signers["orchestrator"]
            )
            if not (
                threw_fault
                and fail_closed_mid
                and fresh_resume.verify_ledger_integrity()["event_count"] == 2
            ):
                all_ap_phases_ok = False
        add("H-168c_approval_crash_at_all_4_phases_resumes_safely", all_ap_phases_ok)

        # H-168d (P1-03): APPROVED anchor with deleted `.recovery_approved.json` fails closed without creating new sidecar!
        p103_r = os.path.join(td, "ap_src_0.jsonl.rec")
        ap_sidecar = approval_record_path(p103_r)
        saved_ap = open(ap_sidecar, "rb").read()
        os.unlink(ap_sidecar)
        l_p103 = LedgerV0616(p103_r, anc)
        add(
            "H-168d_approved_anchor_missing_sidecar_fails_closed_no_recreate",
            expect_err(
                lambda: l_p103.resume_from_recovery(signers["approver"], True),
                substr="APPROVED_ANCHOR_MISSING_APPROVAL_SIDECAR",
            )
            and not os.path.exists(ap_sidecar),
        )
        write_atomic_replace(ap_sidecar, saved_ap)

        # H-168e/f/g/h: `_run_tx()` fault injection & `reconcile_in_flight_tx()`
        tx_p = os.path.join(td, "tx_faults.jsonl")
        register_new_ledger(tx_p, anc)
        l_tx = LedgerV0616(tx_p, anc)

        # e: Crash AFTER_TX_INTENT (before file append)
        expect_err(
            lambda: l_tx.transition(
                "c1",
                "H1",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="AFTER_TX_INTENT",
            ),
            exc_types=(FaultInjectedError,),
        )
        blocked_e = expect_err(
            lambda: l_tx.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]),
            substr="UNCOMMITTED_TX_INTENT",
        )
        rec_e = l_tx.reconcile_in_flight_tx()
        add(
            "H-168e_tx_crash_before_append_rolls_back",
            blocked_e
            and rec_e["status"] == "ROLLED_BACK_UNAPPENDED_INTENT"
            and l_tx.verify_ledger_integrity()["event_count"] == 0,
        )

        # f: Crash AFTER_EVENT_APPENDED (before anchor head update)
        expect_err(
            lambda: l_tx.transition(
                "c1",
                "H1",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="AFTER_EVENT_APPENDED",
            ),
            exc_types=(FaultInjectedError,),
        )
        blocked_f = expect_err(
            lambda: l_tx.verify_ledger_integrity(), substr="UNCOMMITTED_TX_INTENT"
        )
        rec_f = l_tx.reconcile_in_flight_tx()
        add(
            "H-168f_tx_crash_after_append_commits_anchor",
            blocked_f
            and rec_f["status"] == "COMMITTED_APPENDED_INTENT"
            and l_tx.verify_ledger_integrity()["event_count"] == 1,
        )

        # g: Crash AFTER_ANCHOR_HEAD_UPDATED (before clearing intent)
        expect_err(
            lambda: l_tx.transition(
                "c2",
                "H2",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="AFTER_ANCHOR_HEAD_UPDATED",
            ),
            exc_types=(FaultInjectedError,),
        )
        rec_g = l_tx.reconcile_in_flight_tx()
        add(
            "H-168g_tx_crash_after_anchor_clears_intent",
            rec_g["status"] == "COMMITTED_APPENDED_INTENT"
            and l_tx.verify_ledger_integrity()["event_count"] == 2,
        )

        # h: Crash DURING_APPEND_PARTIAL_WRITE -> fails closed into quarantine recovery!
        expect_err(
            lambda: l_tx.transition(
                "c3",
                "H3",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="DURING_APPEND_PARTIAL_WRITE",
            ),
            exc_types=(FaultInjectedError,),
        )
        corrupt_blocked = expect_err(
            lambda: l_tx.reconcile_in_flight_tx(),
            substr="TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY",
        )
        tx_q, tx_r = tx_p + ".q", tx_p + ".rec"
        mf_tx = quarantine_and_recover_segment(tx_p, tx_q, tx_r, anc)
        l_tx_rec = LedgerV0616(tx_r, anc)
        l_tx_rec.resume_from_recovery(signers["approver"], True)
        add(
            "H-168h_tx_partial_write_quarantined_and_recovered",
            corrupt_blocked
            and mf_tx["valid_events_recovered"] == 2
            and l_tx_rec.verify_ledger_integrity()["event_count"] == 2,
        )

        # H-171a: 4-process barrier-synchronized serialized multi-writer test
        mp_led_p = os.path.join(td, "mp_shared.jsonl")
        register_new_ledger(mp_led_p, anc)
        ts_recs = ts.to_dict()["principals"]
        anc_priv = signers["anchor"].private_key_hex()
        orch_priv = signers["orchestrator"].private_key_hex()
        obs_priv = signers["observer"].private_key_hex()

        bar4 = multiprocessing.Barrier(4)
        q4 = multiprocessing.Queue()
        procs = [
            multiprocessing.Process(
                target=_mp_distinct_writer,
                args=(i, mp_led_p, anc_p, td, ts_recs, anc_priv, orch_priv, obs_priv, bar4, q4),
            )
            for i in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
        mp_outs = [q4.get(timeout=5) for _ in range(4)]
        mp_integ = LedgerV0616(mp_led_p, anc).verify_ledger_integrity()
        add(
            "H-171a_multiprocess_4_writers_serialized_8_events_zero_forks",
            all(status == "OK" for status, _ in mp_outs)
            and mp_integ["verified"] is True
            and mp_integ["event_count"] == 8,
        )

        # H-171b: 4-process barrier race on CREATE H-RACE -> EXACTLY 1 WIN, 3 EXPECTED_LOSS!
        race_p = os.path.join(td, "mp_race.jsonl")
        register_new_ledger(race_p, anc)
        bar_r = multiprocessing.Barrier(4)
        q_r = multiprocessing.Queue()
        r_procs = [
            multiprocessing.Process(
                target=_mp_race_same_h_writer,
                args=(i, race_p, anc_p, td, ts_recs, anc_priv, orch_priv, bar_r, q_r),
            )
            for i in range(4)
        ]
        for p in r_procs:
            p.start()
        for p in r_procs:
            p.join(timeout=30)
        race_outs = [q_r.get(timeout=5) for _ in range(4)]
        race_integ = LedgerV0616(race_p, anc).verify_ledger_integrity()
        add(
            "H-171b_multiprocess_race_same_h_exactly_one_wins",
            race_outs.count("WIN") == 1
            and race_outs.count("EXPECTED_LOSS") == 3
            and race_integ["event_count"] == 1,
        )

        # H-171c: Non-blocking KernelFileLock exclusion
        kl_p = os.path.join(td, "ktest.lock")
        with KernelFileLock(kl_p, timeout_sec=1.0):
            busy_rejected = expect_err(
                lambda: KernelFileLock(kl_p, timeout_sec=0.03).__enter__(), substr="LOCK_BUSY"
            )
        add("H-171c_kernel_lock_exclusion_and_persistence", busy_rejected and os.path.exists(kl_p))

        # H-171d (P1-08): Concurrent writer process vs quarantine_and_recover_segment serialized by MultiKernelFileLock
        wr_rec_src = os.path.join(td, "mp_writer_vs_rec.jsonl")
        register_new_ledger(wr_rec_src, anc)
        LedgerV0616(wr_rec_src, anc).transition(
            "c-init", "H-INIT", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        wr_rec_q, wr_rec_r = wr_rec_src + ".q", wr_rec_src + ".r"
        bar_wr = multiprocessing.Barrier(2)
        q_wr = multiprocessing.Queue()
        p_rec_proc = multiprocessing.Process(
            target=_mp_recovery_racer,
            args=(wr_rec_src, wr_rec_q, wr_rec_r, anc_p, td, ts_recs, anc_priv, bar_wr, q_wr),
        )
        p_wrt_proc = multiprocessing.Process(
            target=_mp_writer_vs_recovery_racer,
            args=(wr_rec_src, anc_p, td, ts_recs, anc_priv, orch_priv, bar_wr, q_wr),
        )
        p_rec_proc.start()
        p_wrt_proc.start()
        p_rec_proc.join(timeout=30)
        p_wrt_proc.join(timeout=30)
        wr_outs = dict([q_wr.get(timeout=5), q_wr.get(timeout=5)])
        rec_led_audit = LedgerV0616(wr_rec_r, anc).verify_ledger_integrity()
        # Either writer ran strictly BEFORE recovery (recovered count == 2) OR strictly AFTER quarantine (writer blocked, recovered count == 1)!
        consistent_wr_vs_rec = (
            ("REC_OK" in wr_outs)
            and (
                (
                    "WRITE_WON_FIRST" in wr_outs
                    and wr_outs["REC_OK"] == 2
                    and rec_led_audit["event_count"] == 2
                )
                or (
                    "WRITE_BLOCKED_AFTER_QUARANTINE" in wr_outs
                    and wr_outs["REC_OK"] == 1
                    and rec_led_audit["event_count"] == 1
                )
            )
            and rec_led_audit["verified"] is True
        )
        add("H-171d_concurrent_writer_and_recovery_serialized", consistent_wr_vs_rec)

        # ===================================================================
        # 5. H-169: Closed Manifest, Path Collision, Root & Ancestor Symlinks
        # ===================================================================
        valid_mf = json.load(open(manifest_sidecar_path(r_p), encoding="utf-8"))
        validate_manifest_v0616(valid_mf, r_p, td)

        mf_bad_lvd1 = dict(valid_mf, last_valid_event_digest="not-a-hex")
        mf_bad_lvd2 = dict(valid_mf, last_valid_event_digest="GENESIS", valid_events_recovered=1)
        mf_bad_lvd3 = dict(valid_mf, last_valid_event_digest=h64, valid_events_recovered=0)
        add(
            "H-169a_invalid_last_valid_event_digest_cross_checks",
            expect_err(lambda: validate_manifest_v0616(mf_bad_lvd1, r_p, td))
            and expect_err(
                lambda: validate_manifest_v0616(mf_bad_lvd2, r_p, td),
                substr="NONZERO_COUNT_REQUIRES_HEX64_HEAD",
            )
            and expect_err(
                lambda: validate_manifest_v0616(mf_bad_lvd3, r_p, td),
                substr="ZERO_COUNT_REQUIRES_GENESIS",
            ),
        )

        mf_col1 = dict(valid_mf, quarantine_path=valid_mf["original_path"])
        mf_col2 = dict(valid_mf, quarantine_path=valid_mf["recovered_path"])
        mf_col3 = dict(valid_mf, original_path=valid_mf["recovered_path"])
        add(
            "H-169b_pairwise_path_collisions_rejected",
            expect_err(
                lambda: validate_manifest_v0616(mf_col1, r_p, td), substr="PATH_COLLISION_DETECTED"
            )
            and expect_err(
                lambda: validate_manifest_v0616(mf_col2, r_p, td), substr="PATH_COLLISION_DETECTED"
            )
            and expect_err(
                lambda: validate_manifest_v0616(mf_col3, r_p, td), substr="PATH_COLLISION_DETECTED"
            ),
        )

        outside_dir = tempfile.mkdtemp()
        try:
            mf_out = dict(valid_mf, quarantine_path=os.path.join(outside_dir, "out.q"))
            add(
                "H-169c_path_outside_allowed_root_rejected",
                expect_err(
                    lambda: validate_manifest_v0616(mf_out, r_p, td),
                    substr="PATH_OUTSIDE_ALLOWED_ROOT",
                ),
            )
        finally:
            shutil.rmtree(outside_dir, ignore_errors=True)

        # Intermediate directory symlink check (deterministic mock + OS symlink if permitted)
        mid_dir = os.path.join(td, "mid_sym_dir")
        os.makedirs(mid_dir, exist_ok=True)
        nested_target = os.path.join(mid_dir, "child", "led.jsonl")
        orig_islink = os.path.islink
        with mock.patch(
            "os.path.islink",
            side_effect=lambda p: (
                True if os.path.normcase(p) == os.path.normcase(mid_dir) else orig_islink(p)
            ),
        ):
            sym_mid_blocked = expect_err(
                lambda: assert_safe_path_no_symlinks(nested_target, td, "nested"),
                substr="SYMLINK_COMPONENT_REJECTED",
            )
        add("H-169d_intermediate_directory_symlink_rejected", sym_mid_blocked)

        unreg_p = os.path.join(td, "unregistered.jsonl")
        open(unreg_p, "wb").write(b"{}\n")
        add(
            "H-169e_unregistered_source_recovery_blocked",
            expect_err(
                lambda: quarantine_and_recover_segment(
                    unreg_p, unreg_p + ".q", unreg_p + ".r", anc
                ),
                substr="SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR",
            ),
        )

        # H-169f: Retention NOT_RETAINED waiver rules
        nr_src = os.path.join(td, "nr_src.jsonl")
        register_new_ledger(nr_src, anc)
        LedgerV0616(nr_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(nr_src, b'{"cut')
        no_waiver_blocked = expect_err(
            lambda: quarantine_and_recover_segment(
                nr_src, nr_src + ".q", nr_src + ".r", anc, original_retention_policy="NOT_RETAINED"
            ),
            substr="WAIVER_REQUIRED_WHEN_NOT_RETAINED",
        )
        quarantine_and_recover_segment(
            nr_src,
            nr_src + ".q",
            nr_src + ".r",
            anc,
            original_retention_policy="NOT_RETAINED",
            retention_waiver_reason="ephemeral-disk-evacuation-policy-01",
        )
        os.unlink(nr_src)  # Allowed ONLY because NOT_RETAINED + explicit waiver!
        LedgerV0616(nr_src + ".r", anc).resume_from_recovery(signers["approver"], True)
        add(
            "H-169f_retention_waiver_rules_enforced",
            no_waiver_blocked
            and LedgerV0616(nr_src + ".r", anc).verify_ledger_integrity()["verified"] is True,
        )

        # ===================================================================
        # 6. H-172: Full Public API & Semantic Replay Homologation
        # ===================================================================
        api_p = os.path.join(td, "api_homolog.jsonl")
        register_new_ledger(api_p, anc)
        l_api = LedgerV0616(api_p, anc)
        l_api.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        l_api.transition("c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"])
        l_api.transition("c3", "H3", "CREATE", "INIT", signer=signers["orchestrator"])

        # H-172a: register_evidence negative tests
        l_api.register_evidence("e-sup-1", "H1", "SUPPORT", "obs-1", signer=signers["observer"])
        add(
            "H-172a_register_evidence_negatives",
            expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-role", "H1", "SUPPORT", "x", signer=signers["adjudicator"]
                ),
                substr="UNAUTHORIZED_ROLE",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-sup-1", "H1", "SUPPORT", "dup", signer=signers["observer"]
                ),
                substr="DUPLICATE",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-pol", "H1", "MAYBE", "x", signer=signers["observer"]
                ),
                substr="INVALID_POLARITY",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-ns",
                    "H1",
                    "SUPPORT",
                    "x",
                    signer=signers["observer"],
                    evidence_namespace="GOLD",
                ),
                substr="UNAUTHORIZED_NAMESPACE",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-raw", "H1", "SUPPORT", 12345, signer=signers["observer"]
                ),
                substr="RAW_CONTENT_MUST_BE_STR",
            ),
        )

        # H-172b & H-172c: adjudicate_evidence negatives + SUPERSEDED replacement flow
        l_api.register_evidence(
            "e-con-1", "H1", "CONTRADICT", "old-sensor-glitch", signer=signers["observer"]
        )
        l_api.register_evidence("e-other-h2", "H2", "SUPPORT", "h2-obs", signer=signers["observer"])
        l_api.adjudicate_evidence(
            "adj-sup-1", "e-sup-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
        )

        # While e-con-1 is PENDING, M4 receipt must evaluate all_pass == False
        rc_blocked = l_api.issue_m4_receipt("rc-blocked", "H1", signer=signers["m4_gate"])

        adj_negs_ok = (
            expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-role", "e-con-1", "QUALIFIED", "REJECTED", signer=signers["observer"]
                ),
                substr="UNAUTHORIZED_ROLE",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-miss", "ghost", "QUALIFIED", "REJECTED", signer=signers["adjudicator"]
                ),
                substr="MISSING_EVIDENCE_REFERENCE",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-unq1", "e-con-1", "UNQUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
                ),
                substr="INCONSISTENT_QUAL_ADJ_PAIR",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-unq2", "e-con-1", "UNQUALIFIED", "REJECTED", signer=signers["adjudicator"]
                ),
                substr="INCONSISTENT_QUAL_ADJ_PAIR",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-back", "e-sup-1", "UNQUALIFIED", "PENDING", signer=signers["adjudicator"]
                ),
                substr="FORBIDDEN_ADJ_TRANSITION",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-sup-none",
                    "e-con-1",
                    "QUALIFIED",
                    "SUPERSEDED",
                    signer=signers["adjudicator"],
                ),
                substr="SUPERSEDED_REQUIRES_VALID_REPLACEMENT",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-sup-wrongh",
                    "e-con-1",
                    "QUALIFIED",
                    "SUPERSEDED",
                    signer=signers["adjudicator"],
                    superseded_by_evidence_id="e-other-h2",
                ),
                substr="SUPERSEDED_REPLACEMENT_HYPOTHESIS_MISMATCH",
            )
        )
        add("H-172b_adjudicate_evidence_negatives", adj_negs_ok and rc_blocked["all_pass"] is False)

        # Valid SUPERSEDED replacement unblocks M4!
        l_api.adjudicate_evidence(
            "adj-con-sup",
            "e-con-1",
            "QUALIFIED",
            "SUPERSEDED",
            signer=signers["adjudicator"],
            superseded_by_evidence_id="e-sup-1",
        )
        # Rej -> Acc forbidden check on H2
        l_api.adjudicate_evidence(
            "adj-h2-rej", "e-other-h2", "QUALIFIED", "REJECTED", signer=signers["adjudicator"]
        )
        rej_to_acc_blocked = expect_err(
            lambda: l_api.adjudicate_evidence(
                "adj-h2-acc", "e-other-h2", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
            ),
            substr="FORBIDDEN_ADJ_TRANSITION",
        )
        rc_unblocked = l_api.issue_m4_receipt("rc-unblocked", "H1", signer=signers["m4_gate"])
        add(
            "H-172c_superseded_flow_and_rej_to_acc_block",
            rej_to_acc_blocked and rc_unblocked["all_pass"] is True,
        )

        # H-172d: M4 receipt negatives & staleness after UPDATE_EVIDENCE
        tampered_map = {
            "e1": {
                "polarity": "SUPPORT",
                "qualification_status": "QUALIFIED",
                "adjudication_status": "ACCEPTED",
                "evidence_namespace": "EMPIRICAL_UNVERIFIED",
                "content_integrity": "DIGEST_MATCH",
                "raw_content": "tampered",
                "content_digest": sha256_bytes(b"original"),
            }
        }
        l_api.transition("u-stale", "H1", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
        m4_negs_ok = (
            expect_err(
                lambda: l_api.issue_m4_receipt("rc-role", "H1", signer=signers["observer"]),
                substr="UNAUTHORIZED_ROLE",
            )
            and expect_err(
                lambda: l_api.issue_m4_receipt("rc-unblocked", "H1", signer=signers["m4_gate"]),
                substr="DUPLICATE",
            )
            and expect_err(
                lambda: compute_m4_pass(tampered_map, ["e1"]),
                substr="RAW_CONTENT_DIGEST_VERIFICATION_FAILED",
            )
            and expect_err(
                lambda: compute_m4_pass(tampered_map, ["e1", "e1"]),
                substr="DUPLICATE_EVIDENCE_IDS_IN_M4_LIST",
            )
            and expect_err(
                lambda: l_api.transition(
                    "res-stale",
                    "H1",
                    "RESOLVE",
                    "DONE",
                    signer=signers["m4_gate"],
                    receipt_id="rc-unblocked",
                ),
                substr="INVALID_OR_STALE_RECEIPT",
            )
        )
        add("H-172d_m4_receipt_negatives_and_state_staleness", m4_negs_ok)

        # H-172e: Dependency cycle detection & ARCHIVE bidirectional blocking
        l_api.register_dependency("dep-12", "H1", "H2", signer=signers["operator"])
        l_api.register_dependency("dep-23", "H2", "H3", signer=signers["operator"])
        dep_ok = (
            expect_err(
                lambda: l_api.register_dependency(
                    "dep-self", "H1", "H1", signer=signers["operator"]
                ),
                substr="DEPENDENCY_CYCLE_REJECTED",
            )
            and expect_err(
                lambda: l_api.register_dependency(
                    "dep-cyc", "H3", "H1", signer=signers["operator"]
                ),
                substr="DEPENDENCY_CYCLE_REJECTED",
            )
            and expect_err(
                lambda: l_api.close_dependency("dep-miss", "H1", "H3", signer=signers["operator"]),
                substr="CLOSING_NONEXISTENT_DEPENDENCY",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h1", "H1", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="PENDING_DEPENDENTS_BLOCK_ARCHIVE",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h2", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="PENDING_DEPENDENTS_BLOCK_ARCHIVE",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h3", "H3", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="OPEN_UPSTREAM_DEPENDENCY_BLOCKS_ARCHIVE",
            )
        )
        l_api.close_dependency("dep-c23", "H2", "H3", signer=signers["operator"])
        l_api.transition("arch-h3-ok", "H3", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
        add("H-172e_dependency_cycles_and_bidirectional_archive_block", dep_ok)

        # H-172f: Mandatory investigation lifecycle
        l_api.close_dependency("dep-c12", "H1", "H2", signer=signers["operator"])
        l_api.open_mandatory_inv("inv-o1", "INV-01", "H2", signer=signers["operator"])
        inv_ok = (
            expect_err(
                lambda: l_api.open_mandatory_inv(
                    "inv-dup", "INV-01", "H2", signer=signers["operator"]
                ),
                substr="INVESTIGATION_ALREADY_OPEN",
            )
            and expect_err(
                lambda: l_api.close_mandatory_inv(
                    "inv-wrongh", "INV-01", "H1", signer=signers["operator"]
                ),
                substr="CLOSING_NONEXISTENT_OR_MISMATCHED_INVESTIGATION",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h2-inv", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="MANDATORY_INVESTIGATION_OPEN",
            )
        )
        l_api.close_mandatory_inv("inv-c1", "INV-01", "H2", signer=signers["adjudicator"])
        l_api.transition("arch-h2-ok", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
        add("H-172f_mandatory_investigation_lifecycle", inv_ok)

        # H-172g: Episode sequence CREATE (ep1) -> ARCHIVE -> REACTIVATE (ep2) -> RESOLVE -> REOPEN (ep3)
        l_api.transition(
            "react-h2",
            "H2",
            "REACTIVATE",
            "REACTIVATE_NEW_EVIDENCE",
            signer=signers["orchestrator"],
        )
        l_api.register_evidence("e-h2-win", "H2", "SUPPORT", "h2-good", signer=signers["observer"])
        l_api.adjudicate_evidence(
            "adj-h2-win", "e-h2-win", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
        )
        l_api.issue_m4_receipt("rc-h2", "H2", signer=signers["m4_gate"])
        l_api.transition(
            "res-h2", "H2", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-h2"
        )
        reop_ev = l_api.transition(
            "reop-h2", "H2", "REOPEN", "REOPEN_CHALLENGE", signer=signers["orchestrator"]
        )
        add(
            "H-172g_episode_sequence_ep1_ep2_ep3",
            reop_ev["episode_id"] == "H2-ep3"
            and l_api.verify_ledger_integrity()["verified"] is True,
        )

        # H-172h: Direct replay rejection of blank lines, missing newline, bad digest, bad sig, & cross-hypothesis ref
        bl_p = os.path.join(td, "blank.jsonl")
        open(bl_p, "wb").write(b"\n")
        nn_p = os.path.join(td, "nonl.jsonl")
        first_ev_raw = open(api_p, "rb").read().splitlines(keepends=False)[0]
        open(nn_p, "wb").write(first_ev_raw)
        bad_dig_ev = json.loads(first_ev_raw.decode("utf-8"))
        bad_dig_ev["reason_code"] = "PRUNE"  # mutates body without updating event_digest
        bad_sig_ev = json.loads(first_ev_raw.decode("utf-8"))
        bad_sig_ev["actor_signature_ed25519"] = "11" * 64
        bad_sig_ev.pop("event_digest", None)
        bad_sig_ev["event_digest"] = sha256_json(bad_sig_ev)

        # Cross-hypothesis evidence reference in transition
        proj_xh, _ = replay_v0616(api_p, ts)
        cur_v1 = proj_xh.latest_version["H1"]
        prev_sd1 = proj_xh.versions[("H1", cur_v1)]["state_digest"]
        sv_xh = {
            "hypothesis_id": "H1",
            "episode_id": f"H1-ep{proj_xh.ep_counter['H1']}",
            "state_version": cur_v1 + 1,
            "previous_state_digest": prev_sd1,
            "epistemic_status": "ACTIVE",
            "evidence_ids": ["e-other-h2"],  # belongs to H2, NOT H1!
            "policy_version": POLICY_VERSION,
        }
        sv_xh["state_digest"] = sha256_json(sv_xh)
        ev_xh = sign_and_finalize_event(
            {
                "event_id": "xh-violation",
                "event_kind": "HYPOTHESIS_TRANSITION",
                "hypothesis_id": "H1",
                "episode_id": sv_xh["episode_id"],
                "from_state_version": cur_v1,
                "to_state_version": cur_v1 + 1,
                "to_state_digest": sv_xh["state_digest"],
                "state_version_record": sv_xh,
                "transition_type": "UPDATE_EVIDENCE",
                "reason_code": "SNAP",
                "receipt_id": None,
                "receipt_digest": None,
                "evidence_ids": ["e-other-h2"],
                "policy_version": POLICY_VERSION,
            },
            proj_xh.head_digest(),
            signers["orchestrator"],
        )

        add(
            "H-172h_replay_rejects_blank_line_missing_nl_bad_digest_forged_sig_and_cross_h_ref",
            expect_err(lambda: replay_v0616(bl_p, ts), substr="EMPTY_LINE_FORBIDDEN")
            and expect_err(lambda: replay_v0616(nn_p, ts), substr="MISSING_TRAILING_NEWLINE")
            and expect_err(
                lambda: apply_event_semantic(ProjectionV0616(), bad_dig_ev, "GENESIS", ts),
                substr="BAD_EVENT_DIGEST",
            )
            and expect_err(
                lambda: apply_event_semantic(ProjectionV0616(), bad_sig_ev, "GENESIS", ts),
                substr="ED25519_SIGNATURE_INVALID",
            )
            and expect_err(
                lambda: apply_event_semantic(
                    copy.deepcopy(proj_xh), ev_xh, proj_xh.head_digest(), ts
                ),
                substr="EVIDENCE_HYPOTHESIS_BINDING_VIOLATION",
            ),
        )

    # =======================================================================
    # Persist Durable Sample Run & Verification Bundle on Disk (No Temp Loss!)
    # =======================================================================
    sample_dir = os.path.join(evidence_dir, "sample-persisted-run")
    if os.path.exists(sample_dir):
        shutil.rmtree(sample_dir)
    os.makedirs(sample_dir, exist_ok=True)

    p_anc = os.path.join(sample_dir, "anchor_registry.json")
    anc_persist = AnchorAuthorityService(
        p_anc, ts, authority_signer=signers["anchor"], allowed_root=sample_dir
    )
    anc_persist.initialize_empty_registry()
    with open(
        os.path.join(sample_dir, "trust_store_public_keys.json"), "w", encoding="utf-8"
    ) as tf:
        json.dump(ts.to_dict(), tf, indent=2, sort_keys=True)

    p_orig = os.path.join(sample_dir, "primary_ledger.jsonl")
    register_new_ledger(p_orig, anc_persist, ledger_id="led-persisted-primary")
    l_p = LedgerV0616(p_orig, anc_persist)
    l_p.transition("c1", "H-PERSIST", "CREATE", "INIT", signer=signers["orchestrator"])
    l_p.register_evidence(
        "ev-p1", "H-PERSIST", "SUPPORT", "persisted-observation", signer=signers["observer"]
    )
    write_append_fsync(p_orig, b'{"corrupted_crash_tail')

    p_quar = os.path.join(sample_dir, "primary_ledger.quarantine.jsonl")
    p_rec = os.path.join(sample_dir, "recovered_ledger.jsonl")
    quarantine_and_recover_segment(
        p_orig, p_quar, p_rec, anc_persist, recovered_ledger_id="led-persisted-recovered"
    )
    l_p_rec = LedgerV0616(p_rec, anc_persist)
    l_p_rec.resume_from_recovery(signers["approver"], True)
    l_p_rec.adjudicate_evidence(
        "adj-p1", "ev-p1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    l_p_rec.issue_m4_receipt("rc-p1", "H-PERSIST", signer=signers["m4_gate"])
    l_p_rec.transition(
        "res-p1", "H-PERSIST", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-p1"
    )
    persisted_audit = l_p_rec.verify_ledger_integrity()
    add(
        "PERSISTED_BUNDLE_END_TO_END_AUDIT",
        persisted_audit["verified"] is True and persisted_audit["event_count"] == 5,
    )

    passed = sum(1 for c in checks if c["status"] == "PASSED")
    report = {
        "schema": "aaca-v0616-test-execution-report",
        "policy_version": POLICY_VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "python_version": platform.python_version(),
        "os_platform": platform.platform(),
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
        "authority_scope": cl_mod.AUTHORITY_SCOPE,
        "anchor_deployment_scope": cl_mod.ANCHOR_DEPLOYMENT_SCOPE,
        "epistemic_boundary": "LEDGER_INTEGRITY_VERIFIED_IN_SCOPE_ONLY | NOT_EXTERNAL_PKI_OR_REMOTE_ANCHOR | NOT_PREREGISTERED | NOT_FROZEN | AGI_NOT_DEMONSTRATED",
        "persisted_sample_audit": persisted_audit,
        "checks": checks,
    }
    report_path = os.path.join(evidence_dir, "test-execution-report-v0.6.16.json")
    write_atomic_replace(report_path, json.dumps(report, indent=2, sort_keys=True).encode("utf-8"))
    return report


def write_sha256_manifest(v0616_root: str) -> str:
    entries = []
    for root, _, files in os.walk(v0616_root):
        if "__pycache__" in root:
            continue
        for fn in sorted(files):
            if fn == "MANIFEST.sha256" or fn.endswith(".lock"):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, v0616_root).replace("\\", "/")
            entries.append(f"{sha256_file(full)}  {rel}")
    entries.sort(key=lambda line: line.split("  ", 1)[1])
    mf_path = os.path.join(v0616_root, "MANIFEST.sha256")
    write_atomic_replace(mf_path, ("\n".join(entries) + "\n").encode("utf-8"))
    return mf_path


if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.abspath(__file__))
    ev_dir = os.path.join(base_dir, "evidence")
    os.makedirs(ev_dir, exist_ok=True)
    rep = run_comprehensive_suite(ev_dir)
    mf_file = write_sha256_manifest(base_dir)
    print(
        json.dumps(
            {
                "schema": rep["schema"],
                "policy_version": rep["policy_version"],
                "passed": rep["passed"],
                "total": rep["total"],
                "all_passed": rep["all_passed"],
                "persisted_sample_audit": rep["persisted_sample_audit"],
                "manifest_sha256_file": mf_file,
            },
            indent=2,
        )
    )
    if not rep["all_passed"]:
        for c in rep["checks"]:
            if c["status"] != "PASSED":
                print("FAILED:", c, file=sys.stderr)
        raise SystemExit(1)


# ===========================================================================
# Testes consumidores fail-closed e regressivos da auditoria estática v0.6.16
# ===========================================================================


def test_v0616_canonical_homologation_suite_all_45_checks_pass(tmp_path: Path) -> None:
    """Executa todos os 45 checks canônicos da suíte v0.6.16 em diretório isolado."""
    evidence_dir = tmp_path / "evidence"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    report = run_comprehensive_suite(str(evidence_dir))
    failed = [c for c in report["checks"] if c["status"] != "PASSED"]
    assert report["all_passed"] is True, f"Falhas na suíte canônica v0.6.16: {failed}"
    assert report["passed"] == 45
    assert report["total"] == 45
    assert report["authority_scope"] == AUTHORITY_SCOPE
    assert report["anchor_deployment_scope"] == ANCHOR_DEPLOYMENT_SCOPE


@pytest.mark.parametrize(
    "bad_value",
    [
        {"score": float("nan")},
        {"score": float("inf")},
        {"score": float("-inf")},
        [1, float("nan")],
    ],
)
def test_static_audit_fix_1_canonical_json_rejects_nan_and_infinity(bad_value: object) -> None:
    """Ajuste 1 da auditoria estática: `canonical_json` exige `allow_nan=False`."""
    with pytest.raises(ValueError):
        canonical_json(bad_value)


def test_static_audit_fix_2_resume_from_recovery_branch_b_accepts_journal_recorded_crash_window(
    tmp_path: Path,
) -> None:
    """Ajuste 2 da auditoria estática: Ramo B aceita crash entre escrita de
    `.recovery_approved.json` e atualização de fase para `APPROVAL_PUBLISHED`.
    """
    signers, ts = make_standard_pki()
    base = str(tmp_path)
    anc = AnchorAuthorityService(
        os.path.join(base, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=base,
    )
    anc.initialize_empty_registry()

    p_orig = os.path.join(base, "orig.jsonl")
    p_quar = os.path.join(base, "orig.quarantine.jsonl")
    p_rec = os.path.join(base, "recovered.jsonl")

    register_new_ledger(p_orig, anc, ledger_id="led-branch-b-orig")
    led = LedgerV0616(p_orig, anc)
    led.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
    write_append_fsync(p_orig, b'{"truncated_crash')

    quarantine_and_recover_segment(
        p_orig, p_quar, p_rec, anc, recovered_ledger_id="led-branch-b-rec"
    )
    rec_led = LedgerV0616(p_rec, anc)

    # Força parada após publicação de `.recovery_approved.json`, depois regride apenas
    # o journal para `JOURNAL_RECORDED` simulando crash exato entre write_atomic_exclusive_link(ap_p)
    # e write_atomic_replace(ap_op_p, phase="APPROVAL_PUBLISHED").
    with pytest.raises(FaultInjectedError):
        rec_led.resume_from_recovery(signers["approver"], True, fault_at="AFTER_APPROVAL_PUBLISHED")

    ap_op_p = approval_op_journal_path(p_rec)
    ap_p = approval_record_path(p_rec)
    assert os.path.isfile(ap_p)
    assert os.path.isfile(ap_op_p)

    with open(ap_op_p, encoding="utf-8") as jf:
        jdoc = json.load(jf)
    assert jdoc["phase"] == "APPROVAL_PUBLISHED"

    # Regride para `JOURNAL_RECORDED` preservando os mesmos digests válidos: deve retomar!
    jdoc_crash_window = {**jdoc, "phase": "JOURNAL_RECORDED"}
    write_atomic_replace(ap_op_p, canonical_bytes(jdoc_crash_window))

    # Fase inválida continua bloqueada fail-closed
    jdoc_bad_phase = {**jdoc, "phase": "INVALID_PHASE"}
    write_atomic_replace(ap_op_p, canonical_bytes(jdoc_bad_phase))
    with pytest.raises(IntegrityError, match="APPROVAL_JOURNAL_DIGEST_CONFLICT"):
        rec_led.resume_from_recovery(signers["approver"], True)

    # Restaura janela `JOURNAL_RECORDED` e confirma retomada idempotente bem-sucedida
    write_atomic_replace(ap_op_p, canonical_bytes(jdoc_crash_window))
    res = rec_led.resume_from_recovery(signers["approver"], True)
    assert res["approved"] is True
    assert res["approval_digest"] == jdoc["approval_digest"]
    audit = rec_led.verify_ledger_integrity()
    assert audit["verified"] is True
    assert audit["anchor_status"] == "APPROVED"


def test_static_audit_fix_3_quarantine_and_recover_segment_has_no_dead_if_true() -> None:
    """Ajuste 3 da auditoria estática: `quarantine_and_recover_segment` não contém `if True:`."""
    source = inspect.getsource(quarantine_and_recover_segment)
    tree = ast.parse(source)
    dead_if_true = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Constant)
        and node.test.value is True
    ]
    assert dead_if_true == [], "Bloco morto `if True:` encontrado em quarantine_and_recover_segment"


def test_aaca_ledger_protocol_conformance_and_copilot_isolation(tmp_path: Path) -> None:
    """Valida conformidade com os protocolos da interface e isolamento de `agi_core.copilot`."""
    signers, ts = make_standard_pki()
    assert isinstance(signers["observer"], PrincipalSignerProtocol)
    assert isinstance(ts, AuthorityTrustStoreProtocol)

    base = str(tmp_path)
    anc = AnchorAuthorityService(
        os.path.join(base, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=base,
    )
    anc.initialize_empty_registry()
    assert isinstance(anc, AnchorAuthorityServiceProtocol)

    p_led = os.path.join(base, "proto.jsonl")
    register_new_ledger(p_led, anc, ledger_id="led-proto")
    led = LedgerV0616(p_led, anc)
    assert isinstance(led, LedgerV0616Protocol)

    repo_root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    agi_core_src = str(repo_root / "packages" / "agi-core" / "src")
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{agi_core_src}{os.pathsep}{existing_pp}" if existing_pp else agi_core_src
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys, agi_core.aaca_ledger as al; "
            "assert al.POLICY_VERSION == 'ocrh-policy-v0.6.16'; "
            "assert 'agi_core.copilot' not in sys.modules",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_f01_strict_json_and_hex_rejects_shadowing_nan_and_whitespace(tmp_path: Path) -> None:
    """Guardrail #1 (F0.1): rejeita JSON permissivo (shadowing/NaN/1e309/NFC/surrogates/UTF-8 inválido)
    e hex Ed25519 com whitespace em modo estritamente fail-closed (`IntegrityError`).
    """
    from agi_core.aaca_ledger.contracts import (
        is_hex64,
        strict_json_loads,
        validate_hex_ascii,
    )

    # 1. Contrato F0.1 direto em strict_json_loads
    for poisoned_json in (
        '{"event_id":"SHADOWED_FORGERY","event_id":"ev-001"}',
        '{"e\u0301":1,"\u00e9":2}',
        '{"score":NaN}',
        '{"score":Infinity}',
        '{"score":-Infinity}',
        '{"score":1e309}',
        '{"score":-1e309}',
        '{"bad":"\\ud800"}',
        b"\xff\xfe",
    ):
        with pytest.raises(IntegrityError):
            strict_json_loads(poisoned_json)

    # 2. Validação estrita HEX64/ASCII e SAFE_ID_RE (rejeita whitespace interno, newline final, uppercase e formatos inválidos)
    signers, ts = make_standard_pki()
    valid_priv_hex = signers["orchestrator"].private_key_hex()
    assert is_hex64(valid_priv_hex) is True
    assert is_hex64(valid_priv_hex + "\n") is False
    assert cl_mod.HEX64_RE.match("a" * 64 + "\n") is None
    assert cl_mod.HEX64_RE.fullmatch("a" * 64 + "\n") is None
    assert cl_mod.validate_identifier("obs-1") == "obs-1"
    with pytest.raises(IntegrityError):
        cl_mod.validate_identifier("obs-1\n")
    assert cl_mod.SAFE_ID_RE.match("obs-1\n") is None
    assert cl_mod.SAFE_ID_RE.fullmatch("obs-1\n") is None
    assert is_hex64(" " + valid_priv_hex) is False
    assert is_hex64(valid_priv_hex.upper()) is False
    assert (
        validate_hex_ascii(valid_priv_hex, expected_length=64, field_name="priv_hex")
        == valid_priv_hex
    )

    invalid_hex_inputs = (
        f" \t{valid_priv_hex[:32]} \n {valid_priv_hex[32:]} ",
        f"{valid_priv_hex}\n",
        f" {valid_priv_hex}",
        f"{valid_priv_hex} ",
        f"{valid_priv_hex}\t",
        f"{valid_priv_hex[:16]}\t{valid_priv_hex[16:]}",
        valid_priv_hex.upper(),
        f"0x{valid_priv_hex}",
        valid_priv_hex[:-2],
    )
    for bad_hex in invalid_hex_inputs:
        with pytest.raises(IntegrityError, match="INVALID_ED25519_PRIVKEY_HEX"):
            PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", bad_hex)

    # Controle positivo: 64 chars hex ASCII minúsculos continuam aceitos
    rebuilt = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", valid_priv_hex
    )
    assert rebuilt.public_key_hex() == signers["orchestrator"].public_key_hex()

    # Verifica também que AuthorityTrustStore.verify_action_signature rejeita whitespace em signature_hex de 128 chars
    sample_payload = {"ok": True}
    valid_sig = signers["orchestrator"].sign_obj("AACA-LEDGER-EVENT-v0.6.16", sample_payload)
    ws_sig_128 = " " + valid_sig[1:-1] + " "
    assert len(ws_sig_128) == 128
    with pytest.raises(AdjudicationError, match="NON_HEX_ED25519_SIGNATURE"):
        ts.verify_action_signature(
            operation="TRANSITION_HYPOTHESIS",
            principal_id=signers["orchestrator"].principal_id,
            claimed_role=signers["orchestrator"].role,
            domain_tag="AACA-LEDGER-EVENT-v0.6.16",
            signed_payload=sample_payload,
            signature_hex=ws_sig_128,
        )

    # 3. PoCs ao vivo em replay_v0616, quarantine_and_recover_segment, AnchorAuthorityService e sidecars
    base = str(tmp_path)
    anc_path = os.path.join(base, "anchor.json")
    anc = AnchorAuthorityService(
        anc_path,
        ts,
        authority_signer=signers["anchor"],
        allowed_root=base,
    )
    anc.initialize_empty_registry()

    clean_path = os.path.join(base, "clean.jsonl")
    register_new_ledger(clean_path, anc, ledger_id="led-f01-clean")
    LedgerV0616(clean_path, anc).transition(
        "ev-001", "H-F01", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    valid_line = Path(clean_path).read_text(encoding="utf-8").strip()
    assert valid_line.startswith("{")

    # (a) replay_v0616 deve falhar fechado (IntegrityError) para shadowing, NaN, 1e309, NFC, surrogate e UTF-8 inválido
    poisoned_payloads = {
        "duplicate_shadow": '{"event_id":"SHADOWED_FORGERY",' + valid_line[1:],
        "nan_shadow": '{"event_id":"SHADOWED_FORGERY","event_id":NaN,' + valid_line[1:],
        "overflow_1e309": '{"event_id":1e309,' + valid_line[1:],
        "nfc_collision": '{"caf\u00e9":1,"cafe\u0301":2,' + valid_line[1:],
        "utf16_surrogate": '{"event_id":"\\ud800",' + valid_line[1:],
    }
    for label, payload in poisoned_payloads.items():
        poisoned_path = os.path.join(base, f"replay_{label}.jsonl")
        Path(poisoned_path).write_text(payload + "\n", encoding="utf-8")
        with pytest.raises(IntegrityError, match="INVALID_JSON_ON_REPLAY"):
            replay_v0616(poisoned_path, ts)

    invalid_utf8_path = os.path.join(base, "replay_invalid_utf8.jsonl")
    Path(invalid_utf8_path).write_bytes(b"\xff\xfe\n")
    with pytest.raises(IntegrityError, match="INVALID_JSON_ON_REPLAY"):
        replay_v0616(invalid_utf8_path, ts)

    # (b) quarantine_and_recover_segment deve isolar linha envenenada em quarentena (0 eventos recuperados)
    src_path = os.path.join(base, "poisoned_src.jsonl")
    quar_path = os.path.join(base, "poisoned_src.quarantine.jsonl")
    rec_path = os.path.join(base, "poisoned_src.recovered.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-f01-poisoned")
    poisoned_line = '{"event_id":"SHADOWED_FORGERY","event_id":NaN,' + valid_line[1:] + "\n"
    Path(src_path).write_text(poisoned_line, encoding="utf-8")
    manifest = quarantine_and_recover_segment(src_path, quar_path, rec_path, anc)
    assert manifest["valid_events_recovered"] == 0
    assert manifest["tail_integrity_failed"] is True
    assert Path(rec_path).read_bytes() == b""

    # (c) AnchorAuthorityService.load_verified_unlocked deve rejeitar anchor.json sombreado, NaN ou 1e309
    orig_anchor_text = Path(anc_path).read_text(encoding="utf-8").strip()
    assert orig_anchor_text.startswith("{")
    for anchor_poison in (
        '{"schema":"SHADOWED_FORGERY",' + orig_anchor_text[1:],
        '{"schema":NaN,' + orig_anchor_text[1:],
        '{"schema":1e309,' + orig_anchor_text[1:],
    ):
        write_atomic_replace(anc_path, anchor_poison.encode("utf-8"))
        with pytest.raises(IntegrityError, match="ANCHOR_CORRUPT_JSON"):
            anc.load_verified_unlocked()
    write_atomic_replace(anc_path, orig_anchor_text.encode("utf-8"))
    assert anc.load_verified_unlocked()["schema"] == "aaca-anchor-registry-v0.6.16"

    # (d) Sidecars (manifest) com chave sombreada também falham fechado
    mf_p = manifest_sidecar_path(rec_path)
    orig_mf_text = Path(mf_p).read_text(encoding="utf-8").strip()
    write_atomic_replace(mf_p, ('{"schema":"SHADOWED_FORGERY",' + orig_mf_text[1:]).encode("utf-8"))
    rec_led = LedgerV0616(rec_path, anc)
    with pytest.raises(IntegrityError):
        rec_led.resume_from_recovery(signers["approver"], True)


def test_consumer_rejects_trailing_newline_in_identifier_and_hex() -> None:
    """Regressão fail-closed: SAFE_ID_RE, HEX64_RE e HEX64_ASCII_RE rejeitam '\\n' final."""
    from agi_core.aaca_ledger.contracts import HEX64_ASCII_RE, HEX128_ASCII_RE, is_hex64

    assert cl_mod.validate_identifier("obs-1", "principal_id") == "obs-1"
    assert cl_mod.SAFE_ID_RE.match("obs-1\n") is None
    assert cl_mod.SAFE_ID_RE.fullmatch("obs-1\n") is None
    with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
        cl_mod.validate_identifier("obs-1\n", "principal_id")
    with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
        PrincipalSigner.generate("obs-1\n", "observer")

    valid_hex64 = "a" * 64
    valid_hex128 = "a" * 128
    assert is_hex64(valid_hex64) is True
    assert is_hex64(valid_hex64 + "\n") is False
    assert cl_mod.HEX64_RE.match(valid_hex64 + "\n") is None
    assert HEX64_ASCII_RE.match(valid_hex64 + "\n") is None
    assert HEX128_ASCII_RE.match(valid_hex128 + "\n") is None
