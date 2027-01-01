#!/usr/bin/env python3
"""
LedgerV0616 (v0.6.16-draft) — Complete Self-Contained Hardening of M1/M4 Ledger & Recovery.

Closes all pending findings from the v0.6.15 static audit (H-165..H-172, P1-01..P1-08,
plus carried-over H-143, H-156, H-160, and frozen invariants I-1..I-5):
  - H-165 (I-2): Closed anchor entry schema; `approval_digest` is MANDATORY hex64 on
                 `APPROVED`, FORBIDDEN (must be None) on all other states, and
                 strictly matched against `.recovery_approved.json` in the gate.
  - H-166: Closed anchor root schema, Ed25519 signature by `anchor_authority`, and
           validation of ALL entries in the registry on every load.
  - H-167 (I-3): Post-approval causal continuity separating immutable `snapshot_*`
                 from evolving monotonic `current_*` (`current_head_digest`,
                 `current_event_count`, `current_file_sha256`), verifying byte-prefix
                 derivation from `snapshot_recovered_sha256` on every transaction/audit.
  - H-168 (I-4): Resumable persistent phase state machines across ALL multi-step
                 persistence operations (`quarantine_and_recover_segment`,
                 `resume_from_recovery`, and `_run_tx` + `reconcile_in_flight_tx`).
  - H-169: Closed manifest validation (all 21 fields, `last_valid_event_digest` vs
           count cross-check, path distinctness, full-ancestor anti-symlink check,
           `allowed_root` containment, explicit retention policy).
  - H-172: Complete public operational API (`register_evidence`, `adjudicate_evidence`,
           `issue_m4_receipt`, `transition`, `register_dependency`, `close_dependency`,
           `open_mandatory_inv`, `close_mandatory_inv`, `verify_ledger_integrity`).
"""

import copy
import os
import uuid

from agi_core.aaca_ledger.crypto_and_locks_v0616 import (
    ANCHOR_DEPLOYMENT_SCOPE,
    AUTHORITY_SCOPE,
    AdjudicationError,
    AuthorityTrustStore,
    FaultInjectedError,
    IntegrityError,
    KernelFileLock,
    MultiKernelFileLock,
    PrincipalSigner,
    assert_distinct_paths,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    canonical_json,
    is_hex64,
    is_nonneg_int,
    is_pos_int,
    sha256_bytes,
    sha256_file,
    sha256_json,
    strict_json_loads_v0616,
    unlink_and_sync,
    validate_identifier,
    write_append_fsync,
    write_atomic_exclusive_link,
    write_atomic_replace,
)
from agi_core.aaca_ledger.domain_semantics_v0616 import (
    ALLOWED_HYP_TRANSITIONS,
    NAMESPACE_ENUM,
    POLARITY_ENUM,
    POLICY_VERSION,
    ProjectionV0616,
    apply_event_semantic,
    compute_m4_pass,
    replay_v0616,
    sign_and_finalize_event,
)

ANCHOR_SCHEMA = "aaca-anchor-registry-v0.6.16"
MANIFEST_SCHEMA = "aaca-recovery-manifest-v0.6.16"
APPROVAL_SCHEMA = "aaca-recovery-approval-v0.6.16"
RECOVERY_OP_SCHEMA = "aaca-recovery-op-journal-v0.6.16"
APPROVAL_OP_SCHEMA = "aaca-approval-op-journal-v0.6.16"
TX_INTENT_SCHEMA = "aaca-tx-intent-journal-v0.6.16"

ANCHOR_SIGN_DOMAIN = "AACA-ANCHOR-REGISTRY-v0.6.16"
APPROVAL_SIGN_DOMAIN = "AACA-RECOVERY-APPROVAL-v0.6.16"

RETENTION_ENUM = frozenset({"REQUIRED", "NOT_RETAINED"})
ANCHOR_STATUSES = frozenset(
    {
        "RESERVED",
        "REGISTERED_CLEAN",
        "QUARANTINED_SUPERSEDED",
        "CLEAN_VERIFIED",
        "PENDING",
        "APPROVED",
    }
)

ALLOWED_ANCHOR_TRANSITIONS = frozenset(
    {
        (None, "RESERVED"),
        ("RESERVED", "REGISTERED_CLEAN"),
        ("REGISTERED_CLEAN", "REGISTERED_CLEAN"),
        ("REGISTERED_CLEAN", "QUARANTINED_SUPERSEDED"),
        ("CLEAN_VERIFIED", "CLEAN_VERIFIED"),
        ("CLEAN_VERIFIED", "QUARANTINED_SUPERSEDED"),
        ("APPROVED", "APPROVED"),
        ("APPROVED", "QUARANTINED_SUPERSEDED"),
        (None, "PENDING"),
        (None, "CLEAN_VERIFIED"),
        ("RESERVED", "PENDING"),
        ("RESERVED", "CLEAN_VERIFIED"),
        ("PENDING", "APPROVED"),
    }
)

ANCHOR_ROOT_KEYS = frozenset(
    {
        "schema",
        "policy_version",
        "trust_store_digest",
        "deployment_scope",
        "registry_epoch",
        "entries",
        "entries_digest",
        "authority_principal_id",
        "authority_role",
        "authority_signature_ed25519",
    }
)

ANCHOR_ENTRY_KEYS = frozenset(
    {
        "ledger_id",
        "status",
        "entry_epoch",
        "current_head_digest",
        "current_event_count",
        "current_file_sha256",
        "recovery_op_id",
        "manifest_sha256",
        "snapshot_recovered_sha256",
        "snapshot_head_digest",
        "snapshot_event_count",
        "expected_original_path",
        "expected_quarantine_path",
        "approval_digest",
    }
)

MANIFEST_KEYS = frozenset(
    {
        "schema",
        "policy_version",
        "recovery_op_id",
        "source_ledger_id",
        "recovered_ledger_id",
        "original_path",
        "original_sha256",
        "original_retention_policy",
        "retention_waiver_reason",
        "original_unchanged_during_recovery_verified",
        "quarantine_path",
        "quarantine_sha256",
        "recovered_path",
        "recovered_sha256",
        "last_valid_event_digest",
        "valid_events_recovered",
        "corrupt_tail_bytes_len",
        "verified_by_recovery_procedure",
        "tail_integrity_failed",
        "recovery_status",
        "stop_reason",
    }
)

APPROVAL_KEYS = frozenset(
    {
        "schema",
        "policy_version",
        "authority_scope",
        "trust_store_digest",
        "approver_principal_id",
        "approver_role",
        "approved",
        "recovery_op_id",
        "source_ledger_id",
        "recovered_ledger_id",
        "manifest_sha256",
        "original_sha256",
        "quarantine_sha256",
        "snapshot_recovered_sha256",
        "snapshot_head_digest",
        "snapshot_event_count",
        "approval_digest",
        "signature_ed25519",
    }
)


def pending_marker_path(p: str) -> str:
    return p + ".pending_recovery"


def manifest_sidecar_path(p: str) -> str:
    return p + ".recovery_manifest.json"


def approval_record_path(p: str) -> str:
    return p + ".recovery_approved.json"


def recovery_op_journal_path(p: str) -> str:
    return p + ".recovery_op.json"


def approval_op_journal_path(p: str) -> str:
    return p + ".approval_op.json"


def tx_intent_journal_path(p: str) -> str:
    return p + ".tx_intent.json"


def all_sidecar_paths(p: str) -> tuple[str, ...]:
    return (
        pending_marker_path(p),
        manifest_sidecar_path(p),
        approval_record_path(p),
        recovery_op_journal_path(p),
        approval_op_journal_path(p),
        tx_intent_journal_path(p),
    )


def _maybe_fault(fault_at: str | None, point: str) -> None:
    if fault_at == point:
        raise FaultInjectedError(f"FAULT_INJECTED_AT:{point}")


# ---------------------------------------------------------------------------
# Closed Schema Validators: Anchor Entries, Manifests, Approvals
# ---------------------------------------------------------------------------


def _validate_head_vs_count(head: object, count: object, label: str) -> None:
    if not is_nonneg_int(count):
        raise IntegrityError(f"INVALID_COUNT_INT ({label})")
    if count == 0:
        if head != "GENESIS":
            raise IntegrityError(f"ZERO_COUNT_REQUIRES_GENESIS ({label})")
    else:
        if not is_hex64(head):
            raise IntegrityError(f"NONZERO_COUNT_REQUIRES_HEX64_HEAD ({label})")


def validate_anchor_entry_v0616(entry: object, ledger_key: str = "<entry>") -> None:
    """H-165 & H-166: strict closed-schema validation of an individual anchor entry."""
    if not isinstance(entry, dict) or set(entry.keys()) != ANCHOR_ENTRY_KEYS:
        raise IntegrityError(f"H-166: MALFORMED_ANCHOR_ENTRY_KEYS ({ledger_key})")
    validate_identifier(entry["ledger_id"], "ledger_id")
    st = entry["status"]
    if st not in ANCHOR_STATUSES:
        raise IntegrityError(f"H-166: UNKNOWN_ANCHOR_STATUS ({ledger_key}: {st})")
    if not is_pos_int(entry["entry_epoch"]):
        raise IntegrityError(f"H-166: INVALID_ENTRY_EPOCH ({ledger_key})")

    _validate_head_vs_count(
        entry["current_head_digest"], entry["current_event_count"], f"{ledger_key}.current"
    )

    null_recovery_fields = (
        "recovery_op_id",
        "manifest_sha256",
        "snapshot_recovered_sha256",
        "snapshot_head_digest",
        "snapshot_event_count",
        "expected_original_path",
        "expected_quarantine_path",
    )

    if st == "RESERVED":
        if entry["current_event_count"] != 0 or entry["current_file_sha256"] is not None:
            raise IntegrityError("H-166: RESERVED_MUST_HAVE_ZERO_COUNT_AND_NULL_FILE_SHA")
        for nf in (*null_recovery_fields, "approval_digest"):
            if entry[nf] is not None:
                raise IntegrityError(f"H-165: FORBIDDEN_FIELD_ON_RESERVED ({nf})")
        return

    if not is_hex64(entry["current_file_sha256"]):
        raise IntegrityError(f"H-166: INVALID_CURRENT_FILE_SHA256 ({ledger_key})")

    if st == "REGISTERED_CLEAN":
        for nf in (*null_recovery_fields, "approval_digest"):
            if entry[nf] is not None:
                raise IntegrityError(f"H-165: FORBIDDEN_FIELD_ON_REGISTERED_CLEAN ({nf})")
        return

    if st == "QUARANTINED_SUPERSEDED":
        # May derive from REGISTERED_CLEAN (null recovery fields) or recovered state
        ap_dig = entry["approval_digest"]
        if ap_dig is not None and not is_hex64(ap_dig):
            raise IntegrityError("INVALID_APPROVAL_DIGEST_ON_QUARANTINED")
        return

    # States: CLEAN_VERIFIED, PENDING, APPROVED
    validate_identifier(entry["recovery_op_id"], "recovery_op_id")
    if not is_hex64(entry["manifest_sha256"]) or not is_hex64(entry["snapshot_recovered_sha256"]):
        raise IntegrityError(f"H-166: INVALID_RECOVERY_HASHES ({ledger_key})")
    _validate_head_vs_count(
        entry["snapshot_head_digest"], entry["snapshot_event_count"], f"{ledger_key}.snapshot"
    )
    if entry["current_event_count"] < entry["snapshot_event_count"]:
        raise IntegrityError("H-167: CURRENT_COUNT_BELOW_SNAPSHOT")
    for pk in ("expected_original_path", "expected_quarantine_path"):
        pv = entry[pk]
        if not isinstance(pv, str) or not os.path.isabs(pv) or "\x00" in pv:
            raise IntegrityError(f"H-166: INVALID_EXPECTED_PATH ({pk})")

    if st == "PENDING":
        if (
            entry["current_event_count"] != entry["snapshot_event_count"]
            or entry["current_head_digest"] != entry["snapshot_head_digest"]
            or entry["current_file_sha256"] != entry["snapshot_recovered_sha256"]
        ):
            raise IntegrityError("H-166: PENDING_ENTRY_MUST_MATCH_SNAPSHOT")
        if entry["approval_digest"] is not None:
            raise IntegrityError("H-165: FORBIDDEN_APPROVAL_DIGEST_ON_PENDING")
    elif st == "CLEAN_VERIFIED":
        if entry["approval_digest"] is not None:
            raise IntegrityError("H-165: FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_VERIFIED")
    elif st == "APPROVED":
        if not is_hex64(entry["approval_digest"]):
            raise IntegrityError("H-165: APPROVED_ANCHOR_MISSING_OR_INVALID_APPROVAL_DIGEST")


def validate_manifest_v0616(
    mf: object,
    expected_recovered_path: str,
    allowed_root: str | None = None,
) -> str:
    """H-169: Closed-schema manifest & path provenance validator."""
    if not isinstance(mf, dict) or set(mf.keys()) != MANIFEST_KEYS:
        raise IntegrityError("H-169: INVALID_MANIFEST_KEYS")
    if mf["schema"] != MANIFEST_SCHEMA or mf["policy_version"] != POLICY_VERSION:
        raise IntegrityError("H-169: INVALID_MANIFEST_SCHEMA_OR_POLICY")
    validate_identifier(mf["recovery_op_id"], "recovery_op_id")
    validate_identifier(mf["source_ledger_id"], "source_ledger_id")
    validate_identifier(mf["recovered_ledger_id"], "recovered_ledger_id")

    for hk in ("original_sha256", "quarantine_sha256", "recovered_sha256"):
        if not is_hex64(mf[hk]):
            raise IntegrityError(f"H-169: INVALID_SHA256_FORMAT ({hk})")
    if mf["original_sha256"] != mf["quarantine_sha256"]:
        raise IntegrityError("H-169: ORIGINAL_QUARANTINE_SHA_MISMATCH")

    _validate_head_vs_count(mf["last_valid_event_digest"], mf["valid_events_recovered"], "manifest")
    if not is_nonneg_int(mf["corrupt_tail_bytes_len"]):
        raise IntegrityError("H-169: INVALID_CORRUPT_TAIL_LEN")

    pol = mf["original_retention_policy"]
    if pol not in RETENTION_ENUM:
        raise IntegrityError("H-169: INVALID_RETENTION_POLICY")
    waiver = mf["retention_waiver_reason"]
    if pol == "REQUIRED" and waiver is not None:
        raise IntegrityError("H-169: WAIVER_FORBIDDEN_WHEN_RETENTION_REQUIRED")
    if pol == "NOT_RETAINED" and (not isinstance(waiver, str) or not waiver.strip()):
        raise IntegrityError("H-169: WAIVER_REQUIRED_WHEN_NOT_RETAINED")

    if (
        mf["original_unchanged_during_recovery_verified"] is not True
        or mf["verified_by_recovery_procedure"] is not True
    ):
        raise IntegrityError("H-169: MANIFEST_VERIFICATION_FLAGS_MUST_BE_TRUE")
    if not isinstance(mf["tail_integrity_failed"], bool):
        raise IntegrityError("H-169: TAIL_FLAG_MUST_BE_BOOL")

    tail_failed = mf["tail_integrity_failed"]
    exp_status = "RECOVERY_PENDING_ADJUDICATION" if tail_failed else "RECOVERY_VERIFIED"
    if mf["recovery_status"] != exp_status:
        raise IntegrityError("H-169: INCONSISTENT_RECOVERY_STATUS")
    if tail_failed:
        if not isinstance(mf["stop_reason"], str) or not mf["stop_reason"].strip():
            raise IntegrityError("H-169: MISSING_STOP_REASON_ON_TAIL_FAILURE")
        if mf["corrupt_tail_bytes_len"] <= 0:
            raise IntegrityError("H-169: TAIL_FAILURE_MUST_HAVE_POSITIVE_TAIL_BYTES")
    else:
        if mf["stop_reason"] is not None or mf["corrupt_tail_bytes_len"] != 0:
            raise IntegrityError("H-169: CLEAN_RECOVERY_MUST_HAVE_NULL_REASON_AND_ZERO_TAIL")

    orig_p = assert_safe_path_no_symlinks(mf["original_path"], allowed_root, "original_path")
    quar_p = assert_safe_path_no_symlinks(mf["quarantine_path"], allowed_root, "quarantine_path")
    rec_p = assert_safe_path_no_symlinks(mf["recovered_path"], allowed_root, "recovered_path")
    exp_rec_p = assert_safe_path_no_symlinks(
        os.path.abspath(expected_recovered_path), allowed_root, "expected_recovered_path"
    )
    if os.path.normcase(rec_p) != os.path.normcase(exp_rec_p):
        raise IntegrityError("H-169: MANIFEST_RECOVERED_PATH_MISMATCH")
    assert_distinct_paths(
        [
            ("original_path", orig_p),
            ("quarantine_path", quar_p),
            ("recovered_path", rec_p),
        ]
    )
    return sha256_json(mf)


def validate_approval_v0616(
    ap: object,
    mf: dict,
    mf_digest: str,
    trust_store: AuthorityTrustStore,
) -> str:
    """H-165: Closed-schema Ed25519-authenticated recovery approval validator."""
    if not isinstance(ap, dict) or set(ap.keys()) != APPROVAL_KEYS:
        raise IntegrityError("H-165: INVALID_APPROVAL_KEYS")
    if ap["schema"] != APPROVAL_SCHEMA or ap["policy_version"] != POLICY_VERSION:
        raise IntegrityError("H-165: INVALID_APPROVAL_SCHEMA_OR_POLICY")
    if (
        ap["authority_scope"] != AUTHORITY_SCOPE
        or ap["trust_store_digest"] != trust_store.trust_store_digest()
    ):
        raise IntegrityError("H-165: APPROVAL_TRUST_STORE_MISMATCH")
    if ap["approved"] is not True:
        raise IntegrityError("H-165: APPROVAL_NOT_TRUE")
    if (
        ap["recovery_op_id"] != mf["recovery_op_id"]
        or ap["source_ledger_id"] != mf["source_ledger_id"]
        or ap["recovered_ledger_id"] != mf["recovered_ledger_id"]
        or ap["manifest_sha256"] != mf_digest
        or ap["original_sha256"] != mf["original_sha256"]
        or ap["quarantine_sha256"] != mf["quarantine_sha256"]
        or ap["snapshot_recovered_sha256"] != mf["recovered_sha256"]
        or ap["snapshot_head_digest"] != mf["last_valid_event_digest"]
        or ap["snapshot_event_count"] != mf["valid_events_recovered"]
    ):
        raise IntegrityError("H-165: APPROVAL_LINEAGE_MISMATCH")

    dig = ap["approval_digest"]
    sig = ap["signature_ed25519"]
    if not is_hex64(dig):
        raise IntegrityError("H-165: INVALID_APPROVAL_DIGEST_FORMAT")
    body = {k: v for k, v in ap.items() if k not in {"approval_digest", "signature_ed25519"}}
    if sha256_json(body) != dig:
        raise IntegrityError("H-165: APPROVAL_DIGEST_MISMATCH")
    signed_payload = {**body, "approval_digest": dig}
    trust_store.verify_action_signature(
        operation="APPROVE_RECOVERY",
        principal_id=ap["approver_principal_id"],
        claimed_role=ap["approver_role"],
        domain_tag=APPROVAL_SIGN_DOMAIN,
        signed_payload=signed_payload,
        signature_hex=sig,
    )
    return dig


# ---------------------------------------------------------------------------
# Signed Anchor Authority Registry Service (H-165, H-166, H-167)
# ---------------------------------------------------------------------------


class AnchorAuthorityService:
    """
    Manages the Ed25519-signed Anchor Registry file.
    - Every load verifies top-level schema, digest, Ed25519 authority signature,
      AND every single ledger entry in `entries` (H-166).
    - Enforces monotonic transitions, lineage preservation, and head advancement.
    """

    def __init__(
        self,
        registry_path: str,
        trust_store: AuthorityTrustStore,
        authority_signer: PrincipalSigner | None = None,
        allowed_root: str | None = None,
        lock_timeout_sec: float = 5.0,
    ):
        self.registry_path = assert_safe_path_no_symlinks(
            os.path.abspath(registry_path), allowed_root, "anchor_registry_path"
        )
        self.lock_path = self.registry_path + ".lock"
        self.trust_store = trust_store
        self.authority_signer = authority_signer
        self.allowed_root = allowed_root
        self.lock_timeout_sec = lock_timeout_sec

    def _canon_key(self, ledger_path: str) -> str:
        norm = assert_safe_path_no_symlinks(
            os.path.abspath(ledger_path), self.allowed_root, "ledger_path"
        )
        return os.path.normcase(norm) if os.name == "nt" else norm

    def initialize_empty_registry(self) -> dict:
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if os.path.exists(self.registry_path):
                raise IntegrityError("ANCHOR_REGISTRY_ALREADY_EXISTS")
            doc = self._sign_registry_doc(registry_epoch=1, entries={})
            write_atomic_exclusive_link(self.registry_path, canonical_bytes(doc))
            return doc

    def _sign_registry_doc(self, registry_epoch: int, entries: dict[str, dict]) -> dict:
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        core = {
            "schema": ANCHOR_SCHEMA,
            "policy_version": POLICY_VERSION,
            "trust_store_digest": self.trust_store.trust_store_digest(),
            "deployment_scope": ANCHOR_DEPLOYMENT_SCOPE,
            "registry_epoch": registry_epoch,
            "entries": entries,
        }
        entries_dig = sha256_json(core)
        signed_body = {
            **core,
            "entries_digest": entries_dig,
            "authority_principal_id": self.authority_signer.principal_id,
            "authority_role": self.authority_signer.role,
        }
        sig = self.authority_signer.sign_obj(ANCHOR_SIGN_DOMAIN, signed_body)
        # Verify our own signature against trust_store before persisting
        self.trust_store.verify_action_signature(
            operation="SIGN_ANCHOR_REGISTRY",
            principal_id=self.authority_signer.principal_id,
            claimed_role=self.authority_signer.role,
            domain_tag=ANCHOR_SIGN_DOMAIN,
            signed_payload=signed_body,
            signature_hex=sig,
        )
        return {**signed_body, "authority_signature_ed25519": sig}

    def load_verified_unlocked(self) -> dict:
        """H-166: Validates root schema, Ed25519 signature, AND EVERY entry in `entries`."""
        if not os.path.exists(self.registry_path):
            raise IntegrityError("ANCHOR_UNAVAILABLE_FAIL_CLOSED")
        assert_safe_path_no_symlinks(self.registry_path, self.allowed_root, "anchor_registry_path")
        with open(self.registry_path, "rb") as f:
            doc = strict_json_loads_v0616(f.read(), context="H-166: ANCHOR_CORRUPT_JSON")

        if not isinstance(doc, dict) or set(doc.keys()) != ANCHOR_ROOT_KEYS:
            raise IntegrityError("H-166: ANCHOR_ROOT_SCHEMA_INVALID")
        if doc["schema"] != ANCHOR_SCHEMA or doc["policy_version"] != POLICY_VERSION:
            raise IntegrityError("H-166: ANCHOR_SCHEMA_OR_POLICY_MISMATCH")
        if doc["trust_store_digest"] != self.trust_store.trust_store_digest():
            raise IntegrityError("H-166: ANCHOR_TRUST_STORE_DIGEST_MISMATCH")
        if doc["deployment_scope"] != ANCHOR_DEPLOYMENT_SCOPE:
            raise IntegrityError("H-166: ANCHOR_DEPLOYMENT_SCOPE_MISMATCH")
        if not is_pos_int(doc["registry_epoch"]):
            raise IntegrityError("H-166: INVALID_REGISTRY_EPOCH")
        entries = doc["entries"]
        if not isinstance(entries, dict):
            raise IntegrityError("H-166: ANCHOR_ENTRIES_MUST_BE_DICT")

        core = {
            "schema": doc["schema"],
            "policy_version": doc["policy_version"],
            "trust_store_digest": doc["trust_store_digest"],
            "deployment_scope": doc["deployment_scope"],
            "registry_epoch": doc["registry_epoch"],
            "entries": entries,
        }
        if sha256_json(core) != doc["entries_digest"]:
            raise IntegrityError("H-166: ANCHOR_ENTRIES_DIGEST_MISMATCH")

        signed_body = {k: v for k, v in doc.items() if k != "authority_signature_ed25519"}
        self.trust_store.verify_action_signature(
            operation="SIGN_ANCHOR_REGISTRY",
            principal_id=doc["authority_principal_id"],
            claimed_role=doc["authority_role"],
            domain_tag=ANCHOR_SIGN_DOMAIN,
            signed_payload=signed_body,
            signature_hex=doc["authority_signature_ed25519"],
        )

        # H-166: Validate EVERY entry in the registry (not only the requested ledger!)
        for lkey, entry in entries.items():
            if not isinstance(lkey, str) or not lkey or "\x00" in lkey or not os.path.isabs(lkey):
                raise IntegrityError(f"H-166: INVALID_ANCHOR_ENTRY_PATH_KEY ({lkey!r})")
            validate_anchor_entry_v0616(entry, lkey)

        return doc

    def get_entry(self, ledger_path: str) -> dict | None:
        key = self._canon_key(ledger_path)
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            doc = self.load_verified_unlocked()
            ent = doc["entries"].get(key)
            return copy.deepcopy(ent) if ent is not None else None

    def _mutate_under_lock(self, mutator_fn) -> dict:
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if os.path.exists(self.registry_path):
                doc = self.load_verified_unlocked()
                next_epoch = doc["registry_epoch"] + 1
                entries = copy.deepcopy(doc["entries"])
            else:
                next_epoch = 1
                entries = {}
            res = mutator_fn(entries)
            for lkey, ent in entries.items():
                validate_anchor_entry_v0616(ent, lkey)
            new_doc = self._sign_registry_doc(next_epoch, entries)
            write_atomic_replace(self.registry_path, canonical_bytes(new_doc))
            return res

    def reserve_ledger(self, ledger_path: str, ledger_id: str | None = None) -> dict:
        key = self._canon_key(ledger_path)
        lid = validate_identifier(ledger_id or f"led-{uuid.uuid4().hex[:12]}", "ledger_id")

        def mutate(entries: dict[str, dict]) -> dict:
            if key in entries:
                raise IntegrityError(f"LEDGER_ALREADY_IN_ANCHOR ({ledger_path})")
            ent = {
                "ledger_id": lid,
                "status": "RESERVED",
                "entry_epoch": 1,
                "current_head_digest": "GENESIS",
                "current_event_count": 0,
                "current_file_sha256": None,
                "recovery_op_id": None,
                "manifest_sha256": None,
                "snapshot_recovered_sha256": None,
                "snapshot_head_digest": None,
                "snapshot_event_count": None,
                "expected_original_path": None,
                "expected_quarantine_path": None,
                "approval_digest": None,
            }
            entries[key] = ent
            return copy.deepcopy(ent)

        return self._mutate_under_lock(mutate)

    def activate_reserved_ledger(self, ledger_path: str, empty_file_sha256: str) -> dict:
        key = self._canon_key(ledger_path)

        def mutate(entries: dict[str, dict]) -> dict:
            cur = entries.get(key)
            if cur is None or cur["status"] != "RESERVED":
                raise IntegrityError("ACTIVATE_REQUIRES_RESERVED_ANCHOR_STATE")
            if (cur["status"], "REGISTERED_CLEAN") not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError("NON_MONOTONIC_ANCHOR_TRANSITION")
            nxt = copy.deepcopy(cur)
            nxt["status"] = "REGISTERED_CLEAN"
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["current_file_sha256"] = empty_file_sha256
            entries[key] = nxt
            return copy.deepcopy(nxt)

        return self._mutate_under_lock(mutate)

    def commit_recovery_outcome(
        self,
        corrupt_path: str,
        recovered_path: str,
        manifest: dict,
        manifest_sha256: str,
    ) -> dict:
        src_key = self._canon_key(corrupt_path)
        rec_key = self._canon_key(recovered_path)
        target_status = "PENDING" if manifest["tail_integrity_failed"] else "CLEAN_VERIFIED"

        def mutate(entries: dict[str, dict]) -> dict:
            src_ent = entries.get(src_key)
            if src_ent is None:
                raise IntegrityError("H-161: SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR")
            if src_ent["ledger_id"] != manifest["source_ledger_id"]:
                raise IntegrityError("SOURCE_LEDGER_ID_MISMATCH")

            existing_rec = entries.get(rec_key)
            if existing_rec is not None:
                # Idempotent re-entry check for phased recovery crash resumption
                if (
                    existing_rec.get("recovery_op_id") == manifest["recovery_op_id"]
                    and existing_rec.get("manifest_sha256") == manifest_sha256
                    and existing_rec.get("status") == target_status
                ):
                    return copy.deepcopy(existing_rec)
                if existing_rec["status"] != "RESERVED":
                    raise IntegrityError("RECOVERED_PATH_ALREADY_COMMITTED_TO_DIFFERENT_OP")

            cur_rec_st = existing_rec["status"] if existing_rec else None
            if (cur_rec_st, target_status) not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(
                    f"NON_MONOTONIC_ANCHOR_TRANSITION ({cur_rec_st}->{target_status})"
                )

            # Transition source ledger to QUARANTINED_SUPERSEDED (forbids fork-recovery from already superseded source)
            if (src_ent["status"], "QUARANTINED_SUPERSEDED") not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(f"SOURCE_CANNOT_BE_QUARANTINED_FROM ({src_ent['status']})")
            q_src = copy.deepcopy(src_ent)
            q_src["status"] = "QUARANTINED_SUPERSEDED"
            q_src["entry_epoch"] = src_ent["entry_epoch"] + 1
            entries[src_key] = q_src

            rec_ent = {
                "ledger_id": manifest["recovered_ledger_id"],
                "status": target_status,
                "entry_epoch": (existing_rec["entry_epoch"] + 1) if existing_rec else 1,
                "current_head_digest": manifest["last_valid_event_digest"],
                "current_event_count": manifest["valid_events_recovered"],
                "current_file_sha256": manifest["recovered_sha256"],
                "recovery_op_id": manifest["recovery_op_id"],
                "manifest_sha256": manifest_sha256,
                "snapshot_recovered_sha256": manifest["recovered_sha256"],
                "snapshot_head_digest": manifest["last_valid_event_digest"],
                "snapshot_event_count": manifest["valid_events_recovered"],
                "expected_original_path": manifest["original_path"],
                "expected_quarantine_path": manifest["quarantine_path"],
                "approval_digest": None,
            }
            entries[rec_key] = rec_ent
            return copy.deepcopy(rec_ent)

        return self._mutate_under_lock(mutate)

    def commit_recovery_approval(
        self,
        recovered_path: str,
        manifest_sha256: str,
        recovered_sha256: str,
        recovery_op_id: str,
        approval_digest: str,
    ) -> dict:
        key = self._canon_key(recovered_path)
        if not is_hex64(approval_digest):
            raise IntegrityError("H-165: INVALID_APPROVAL_DIGEST")

        def mutate(entries: dict[str, dict]) -> dict:
            cur = entries.get(key)
            if cur is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            cur_st = cur["status"]
            if (cur_st, "APPROVED") not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(f"NON_MONOTONIC_ANCHOR_TRANSITION ({cur_st}->APPROVED)")
            if (
                cur["manifest_sha256"] != manifest_sha256
                or cur["snapshot_recovered_sha256"] != recovered_sha256
                or cur["recovery_op_id"] != recovery_op_id
            ):
                raise IntegrityError("H-149: ANCHOR_LINEAGE_MISMATCH_ON_APPROVAL")
            if cur_st == "APPROVED":
                if cur["approval_digest"] != approval_digest:
                    raise IntegrityError("H-165: CONFLICTING_APPROVED_ANCHOR_DIGEST")
                return copy.deepcopy(cur)
            nxt = copy.deepcopy(cur)
            nxt["status"] = "APPROVED"
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["approval_digest"] = approval_digest
            entries[key] = nxt
            return copy.deepcopy(nxt)

        return self._mutate_under_lock(mutate)

    def commit_head_advance(
        self,
        ledger_path: str,
        expected_prev_head: str,
        expected_prev_count: int,
        expected_prev_file_sha: str,
        new_event: dict,
        new_file_sha256: str,
    ) -> dict:
        """
        H-167 (I-3): Monotonically advances (current_head_digest, current_event_count,
        current_file_sha256) by exactly 1 signed event extending expected_prev_head,
        while preserving all immutable snapshot & approval lineage fields untouched.
        """
        key = self._canon_key(ledger_path)

        def mutate(entries: dict[str, dict]) -> dict:
            cur = entries.get(key)
            if cur is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            if cur["status"] not in {"REGISTERED_CLEAN", "CLEAN_VERIFIED", "APPROVED"}:
                raise IntegrityError(f"ANCHOR_STATE_NOT_WRITABLE ({cur['status']})")
            # Idempotent check for tx crash reconciliation
            if (
                cur["current_head_digest"] == new_event.get("event_digest")
                and cur["current_event_count"] == expected_prev_count + 1
                and cur["current_file_sha256"] == new_file_sha256
            ):
                return copy.deepcopy(cur)
            if (
                cur["current_head_digest"] != expected_prev_head
                or cur["current_event_count"] != expected_prev_count
                or cur["current_file_sha256"] != expected_prev_file_sha
            ):
                raise IntegrityError("H-167: ANCHOR_HEAD_PRECONDITION_MISMATCH")
            if new_event.get("previous_event_digest") != expected_prev_head:
                raise IntegrityError("H-167: EVENT_DOES_NOT_EXTEND_AUTHORIZED_HEAD")
            nxt = copy.deepcopy(cur)
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["current_head_digest"] = new_event["event_digest"]
            nxt["current_event_count"] = expected_prev_count + 1
            nxt["current_file_sha256"] = new_file_sha256
            entries[key] = nxt
            return copy.deepcopy(nxt)

        return self._mutate_under_lock(mutate)


# ---------------------------------------------------------------------------
# Ledger Lifecycle Initialization Helpers
# ---------------------------------------------------------------------------


def reserve_new_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
    ledger_id: str | None = None,
) -> dict:
    norm = assert_safe_path_no_symlinks(
        os.path.abspath(ledger_path), anchor_service.allowed_root, "ledger_path"
    )
    for p in (norm, *all_sidecar_paths(norm)):
        if os.path.lexists(p):
            raise IntegrityError(f"LEDGER_PATH_NOT_CLEAN ({p})")
    return anchor_service.reserve_ledger(norm, ledger_id=ledger_id)


def activate_reserved_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
) -> dict:
    norm = assert_safe_path_no_symlinks(
        os.path.abspath(ledger_path), anchor_service.allowed_root, "ledger_path"
    )
    with KernelFileLock(norm + ".lock", anchor_service.lock_timeout_sec):
        for sp in all_sidecar_paths(norm):
            if os.path.lexists(sp):
                raise IntegrityError(f"SIDECAR_PRESENT_ON_ACTIVATION ({sp})")
        if not os.path.exists(norm):
            write_atomic_exclusive_link(norm, b"")
        elif os.path.getsize(norm) != 0:
            raise IntegrityError("NON_EMPTY_FILE_ON_ACTIVATION")
        empty_sha = sha256_file(norm)
        return anchor_service.activate_reserved_ledger(norm, empty_sha)


def register_new_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
    ledger_id: str | None = None,
) -> dict:
    """Atomic two-phase initialization: None -> RESERVED -> REGISTERED_CLEAN (0-byte file created)."""
    reserve_new_ledger(ledger_path, anchor_service, ledger_id=ledger_id)
    return activate_reserved_ledger(ledger_path, anchor_service)


# ---------------------------------------------------------------------------
# Phased Resumable Quarantine & Prefix Recovery (H-156, H-168, H-169)
# ---------------------------------------------------------------------------


def quarantine_and_recover_segment(
    corrupt_path: str,
    quarantine_path: str,
    recovered_path: str,
    anchor_service: AnchorAuthorityService,
    original_retention_policy: str = "REQUIRED",
    retention_waiver_reason: str | None = None,
    recovered_ledger_id: str | None = None,
    fault_at: str | None = None,
) -> dict:
    """
    H-156 & H-168: Phased, crash-resumable forensic quarantine and semantic recovery.
    Phases recorded in `<recovered_path>.recovery_op.json`:
      STARTED -> QUARANTINE_PUBLISHED -> RECOVERED_PUBLISHED -> MANIFEST_PUBLISHED
      -> PENDING_PUBLISHED (if tail_failed) -> ANCHOR_COMMITTED -> journal cleared.
    """
    if original_retention_policy not in RETENTION_ENUM:
        raise IntegrityError("H-169: INVALID_RETENTION_POLICY")
    if original_retention_policy == "REQUIRED" and retention_waiver_reason is not None:
        raise IntegrityError("WAIVER_FORBIDDEN_WHEN_REQUIRED")
    if original_retention_policy == "NOT_RETAINED" and (
        not isinstance(retention_waiver_reason, str) or not retention_waiver_reason.strip()
    ):
        raise IntegrityError("WAIVER_REQUIRED_WHEN_NOT_RETAINED")

    allowed = anchor_service.allowed_root
    src_abs = assert_safe_path_no_symlinks(os.path.abspath(corrupt_path), allowed, "corrupt_path")
    quar_abs = assert_safe_path_no_symlinks(
        os.path.abspath(quarantine_path), allowed, "quarantine_path"
    )
    rec_abs = assert_safe_path_no_symlinks(
        os.path.abspath(recovered_path), allowed, "recovered_path"
    )
    assert_distinct_paths(
        [
            ("original_path", src_abs),
            ("quarantine_path", quar_abs),
            ("recovered_path", rec_abs),
        ]
    )

    # Hierarchical deterministic lock ordering across source, quarantine, and destination (P1-08)
    multi_lock = MultiKernelFileLock(
        [src_abs + ".lock", quar_abs + ".lock", rec_abs + ".lock"],
        anchor_service.lock_timeout_sec,
    )

    with multi_lock:
        src_entry = anchor_service.get_entry(src_abs)
        if src_entry is None:
            raise IntegrityError("H-161: SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR")
        if not os.path.exists(src_abs):
            raise IntegrityError("SOURCE_LEDGER_FILE_MISSING")

        with open(src_abs, "rb") as f:
            orig_bytes = f.read()
        orig_sha = sha256_bytes(orig_bytes)

        op_journal_p = recovery_op_journal_path(rec_abs)
        mf_p = manifest_sidecar_path(rec_abs)
        mk_p = pending_marker_path(rec_abs)
        ap_p = approval_record_path(rec_abs)

        if os.path.exists(op_journal_p):
            with open(op_journal_p, "rb") as jf:
                jdoc = strict_json_loads_v0616(
                    jf.read(), context="H-168: RECOVERY_OP_JOURNAL_CORRUPT_JSON"
                )
            if (
                not isinstance(jdoc, dict)
                or jdoc.get("schema") != RECOVERY_OP_SCHEMA
                or jdoc.get("original_path") != src_abs
                or jdoc.get("quarantine_path") != quar_abs
                or jdoc.get("recovered_path") != rec_abs
                or jdoc.get("original_sha256") != orig_sha
                or jdoc.get("original_retention_policy") != original_retention_policy
            ):
                raise IntegrityError("H-168: CONFLICTING_RECOVERY_OPERATION_IN_PROGRESS")
            op_id = jdoc["recovery_op_id"]
            rec_lid = jdoc["recovered_ledger_id"]
        else:
            if src_entry["status"] == "QUARANTINED_SUPERSEDED":
                raise IntegrityError("SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED")
            # Fresh recovery op: no untracked artifacts may pre-exist!
            for artifact in (quar_abs, rec_abs, mf_p, mk_p, ap_p):
                if os.path.lexists(artifact):
                    raise IntegrityError(
                        f"H-168: PREEXISTING_UNTRACKED_RECOVERY_ARTIFACT ({artifact})"
                    )
            existing_rec_ent = anchor_service.get_entry(rec_abs)
            if existing_rec_ent is not None and existing_rec_ent["status"] != "RESERVED":
                raise IntegrityError("RECOVERED_PATH_ALREADY_REGISTERED_ACTIVE")
            op_id = f"recop-{uuid.uuid4().hex[:16]}"
            rec_lid = validate_identifier(
                recovered_ledger_id
                or (
                    existing_rec_ent["ledger_id"]
                    if existing_rec_ent
                    else f"led-{uuid.uuid4().hex[:12]}"
                ),
                "recovered_ledger_id",
            )
            jdoc = {
                "schema": RECOVERY_OP_SCHEMA,
                "recovery_op_id": op_id,
                "source_ledger_id": src_entry["ledger_id"],
                "recovered_ledger_id": rec_lid,
                "original_path": src_abs,
                "original_sha256": orig_sha,
                "quarantine_path": quar_abs,
                "recovered_path": rec_abs,
                "original_retention_policy": original_retention_policy,
                "phase": "STARTED",
            }
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
        _maybe_fault(fault_at, "AFTER_STARTED")

        # Phase 1: QUARANTINE_PUBLISHED
        if os.path.exists(quar_abs):
            if sha256_file(quar_abs) != orig_sha:
                raise IntegrityError("H-168: CONFLICTING_PARTIAL_QUARANTINE_FILE")
        else:
            write_atomic_exclusive_link(quar_abs, orig_bytes)
            if sha256_file(quar_abs) != orig_sha:
                raise IntegrityError("QUARANTINE_HASH_MISMATCH")
        jdoc["phase"] = "QUARANTINE_PUBLISHED"
        write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
        _maybe_fault(fault_at, "AFTER_QUARANTINE_PUBLISHED")

        # Semantic prefix extraction (rejecting blank lines & normalizing final '\n')
        proj = ProjectionV0616()
        expected_prev = "GENESIS"
        valid_lines = []
        corrupt_tail_bytes = b""
        stop_reason: str | None = None
        lines = orig_bytes.splitlines(keepends=True)
        for idx, raw_line in enumerate(lines):
            try:
                s = raw_line.decode("utf-8", errors="strict").strip()
                if not s:
                    raise IntegrityError(f"EMPTY_LINE_IN_SOURCE line={idx + 1}")
                ev = strict_json_loads_v0616(s, context=f"INVALID_JSON_IN_SOURCE line={idx + 1}")
                cand = copy.deepcopy(proj)
                expected_prev = apply_event_semantic(
                    cand, ev, expected_prev, anchor_service.trust_store
                )
                proj = cand
                norm_line = raw_line if raw_line.endswith(b"\n") else (raw_line + b"\n")
                valid_lines.append(norm_line)
            except Exception as exc:
                stop_reason = f"{type(exc).__name__}: {exc}"
                tail_slice = b"".join(lines[idx:])
                corrupt_tail_bytes = tail_slice if tail_slice else b"<empty>"
                break

        rec_bytes = b"".join(valid_lines)
        rec_sha = sha256_bytes(rec_bytes)

        # Phase 2: RECOVERED_PUBLISHED
        if os.path.exists(rec_abs):
            if sha256_file(rec_abs) != rec_sha:
                raise IntegrityError("H-168: CONFLICTING_PARTIAL_RECOVERED_FILE")
        else:
            write_atomic_exclusive_link(rec_abs, rec_bytes)
            if sha256_file(rec_abs) != rec_sha:
                raise IntegrityError("RECOVERED_WRITE_VERIFY_MISMATCH")
        jdoc["phase"] = "RECOVERED_PUBLISHED"
        write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
        _maybe_fault(fault_at, "AFTER_RECOVERED_PUBLISHED")

        # Re-verify original unchanged during recovery under lock
        if sha256_file(src_abs) != orig_sha:
            raise IntegrityError("ORIGINAL_MODIFIED_DURING_RECOVERY")

        tail_failed = stop_reason is not None
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "policy_version": POLICY_VERSION,
            "recovery_op_id": op_id,
            "source_ledger_id": src_entry["ledger_id"],
            "recovered_ledger_id": rec_lid,
            "original_path": src_abs,
            "original_sha256": orig_sha,
            "original_retention_policy": original_retention_policy,
            "retention_waiver_reason": retention_waiver_reason,
            "original_unchanged_during_recovery_verified": True,
            "quarantine_path": quar_abs,
            "quarantine_sha256": orig_sha,
            "recovered_path": rec_abs,
            "recovered_sha256": rec_sha,
            "last_valid_event_digest": expected_prev,
            "valid_events_recovered": len(valid_lines),
            "corrupt_tail_bytes_len": len(corrupt_tail_bytes) if tail_failed else 0,
            "verified_by_recovery_procedure": True,
            "tail_integrity_failed": tail_failed,
            "recovery_status": "RECOVERY_PENDING_ADJUDICATION"
            if tail_failed
            else "RECOVERY_VERIFIED",
            "stop_reason": stop_reason,
        }
        mf_digest = validate_manifest_v0616(manifest, rec_abs, allowed)
        mf_bytes = canonical_bytes(manifest)

        # Phase 3: MANIFEST_PUBLISHED
        if os.path.exists(mf_p):
            if sha256_file(mf_p) != sha256_bytes(mf_bytes):
                raise IntegrityError("H-168: CONFLICTING_PARTIAL_MANIFEST_FILE")
        else:
            write_atomic_exclusive_link(mf_p, mf_bytes)
        jdoc["phase"] = "MANIFEST_PUBLISHED"
        write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
        _maybe_fault(fault_at, "AFTER_MANIFEST_PUBLISHED")

        # Phase 4: PENDING_PUBLISHED (only when tail_failed)
        if tail_failed:
            mk_bytes = mf_digest.encode("utf-8")
            if os.path.exists(mk_p):
                with open(mk_p, "rb") as mkf:
                    if mkf.read() != mk_bytes:
                        raise IntegrityError("H-168: CONFLICTING_PARTIAL_MARKER_FILE")
            else:
                write_atomic_exclusive_link(mk_p, mk_bytes)
            jdoc["phase"] = "PENDING_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
            _maybe_fault(fault_at, "AFTER_PENDING_PUBLISHED")

        # Phase 5: ANCHOR_COMMITTED
        anchor_service.commit_recovery_outcome(src_abs, rec_abs, manifest, mf_digest)
        jdoc["phase"] = "ANCHOR_COMMITTED"
        write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
        _maybe_fault(fault_at, "AFTER_ANCHOR_COMMITTED")

        # Finalize: remove recovery operation journal
        unlink_and_sync(op_journal_p)
        return manifest


class _NullContext:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return None


# ---------------------------------------------------------------------------
# LedgerV0616 — Main Operational Class
# ---------------------------------------------------------------------------


class LedgerV0616:
    def __init__(
        self,
        persist_path: str,
        anchor_service: AnchorAuthorityService,
        lock_timeout_sec: float = 5.0,
    ):
        self.anchor_service = anchor_service
        self.trust_store = anchor_service.trust_store
        self.allowed_root = anchor_service.allowed_root
        self.persist_path = assert_safe_path_no_symlinks(
            os.path.abspath(persist_path), self.allowed_root, "persist_path"
        )
        self.lock_path = self.persist_path + ".lock"
        self.lock_timeout_sec = lock_timeout_sec

    # -----------------------------------------------------------------------
    # Gate & Lineage Continuity Verification (I-1, I-2, I-3 / H-165, H-166, H-167)
    # -----------------------------------------------------------------------

    def _verify_writable_and_replay_unlocked(self) -> tuple[dict, ProjectionV0616, bytes]:
        """
        Executes inside `KernelFileLock(self.lock_path)`.
        Enforces:
          1. Zero incomplete operation journals (`.recovery_op.json`, `.approval_op.json`, `.tx_intent.json`).
          2. Signed Anchor Registry integrity across ALL entries (H-166) and mandatory entry for this ledger.
          3. Exhaustive state <-> sidecars coherence matrix (I-1 / H-157).
          4. Exact `anchor.approval_digest == sidecar.approval_digest` + Ed25519 signature check (I-2 / H-165).
          5. Full semantic replay (`replay_v0616`) + prefix byte/head derivation from immutable
             `snapshot_*` + exact match against monotonic `current_*` commitment (I-3 / H-167).
        """
        assert_safe_path_no_symlinks(self.persist_path, self.allowed_root, "persist_path")

        if os.path.lexists(recovery_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_RECOVERY_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(approval_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_APPROVAL_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(tx_intent_journal_path(self.persist_path)):
            raise IntegrityError("H-168: UNCOMMITTED_TX_INTENT_NEEDS_RECONCILE")

        anchor_entry = self.anchor_service.get_entry(self.persist_path)
        if anchor_entry is None:
            raise IntegrityError("H-145: ANCHOR_ENTRY_MISSING_FOR_LEDGER")
        st = anchor_entry["status"]

        mk_p = pending_marker_path(self.persist_path)
        mf_p = manifest_sidecar_path(self.persist_path)
        ap_p = approval_record_path(self.persist_path)
        mk_ex, mf_ex, ap_ex = os.path.lexists(mk_p), os.path.lexists(mf_p), os.path.lexists(ap_p)

        if st == "RESERVED":
            raise IntegrityError("I-1: ANCHOR_RESERVED_NOT_INITIALIZED")
        if st == "QUARANTINED_SUPERSEDED":
            raise IntegrityError("I-1: LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE")
        if st == "PENDING":
            raise IntegrityError("I-1: ANCHOR_PENDING_NOT_WRITABLE")

        if st == "REGISTERED_CLEAN":
            if mk_ex or mf_ex or ap_ex:
                raise IntegrityError("H-157: UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN")
        elif st == "CLEAN_VERIFIED":
            if not mf_ex or mk_ex or ap_ex:
                raise IntegrityError("H-157: CLEAN_VERIFIED_SIDECAR_INCONSISTENT")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if mf["tail_integrity_failed"]:
                raise IntegrityError("H-157: CLEAN_VERIFIED_CANNOT_HAVE_TAIL_FAILURE")
        elif st == "APPROVED":
            if not mf_ex or mk_ex or not ap_ex:
                raise IntegrityError("H-157: APPROVED_SIDECAR_INCONSISTENT")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-157: APPROVED_REQUIRES_TAIL_FAILURE_MANIFEST")
            with open(ap_p, "rb") as af:
                ap = strict_json_loads_v0616(
                    af.read(), context="H-165: APPROVAL_SIDECAR_CORRUPT_JSON"
                )
            ap_dig = validate_approval_v0616(ap, mf, mf_digest, self.trust_store)
            # H-165 / I-2: Anchor's approval_digest MUST match sidecar's approval_digest!
            if anchor_entry["approval_digest"] != ap_dig:
                raise IntegrityError("H-165: ANCHOR_APPROVAL_DIGEST_MISMATCH")
        else:
            raise IntegrityError(f"I-1: UNKNOWN_ANCHOR_STATE ({st})")

        if not os.path.isfile(self.persist_path):
            raise IntegrityError("LEDGER_FILE_MISSING")

        proj, raw_bytes = replay_v0616(self.persist_path, self.trust_store)
        actual_sha = sha256_bytes(raw_bytes)
        actual_head = proj.head_digest()
        actual_count = len(proj.events)

        # H-167 / I-3: Verify historical prefix derives byte-for-byte & head-for-head from approved snapshot!
        if st in {"CLEAN_VERIFIED", "APPROVED"}:
            snap_n = anchor_entry["snapshot_event_count"]
            if actual_count < snap_n:
                raise IntegrityError("H-167: LEDGER_TRUNCATED_BELOW_APPROVED_SNAPSHOT")
            lines = raw_bytes.splitlines(keepends=True)
            prefix_bytes = b"".join(lines[:snap_n])
            if sha256_bytes(prefix_bytes) != anchor_entry["snapshot_recovered_sha256"]:
                raise IntegrityError("H-167: SNAPSHOT_PREFIX_BYTES_DIVERGED")
            head_at_snap = "GENESIS" if snap_n == 0 else proj.events[snap_n - 1]["event_digest"]
            if head_at_snap != anchor_entry["snapshot_head_digest"]:
                raise IntegrityError("H-167: SNAPSHOT_HEAD_DIGEST_DIVERGED")

        # H-167 / I-3: Verify current ledger matches Anchor Authority's monotonic head commitment!
        if (
            actual_sha != anchor_entry["current_file_sha256"]
            or actual_head != anchor_entry["current_head_digest"]
            or actual_count != anchor_entry["current_event_count"]
        ):
            raise IntegrityError("H-167: UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK")

        return anchor_entry, proj, raw_bytes

    def _load_and_check_manifest_against_anchor(
        self, mf_path: str, anchor_entry: dict
    ) -> tuple[dict, str]:
        assert_safe_path_no_symlinks(mf_path, self.allowed_root, "manifest_sidecar")
        with open(mf_path, "rb") as f:
            mf = strict_json_loads_v0616(f.read(), context="H-169: MANIFEST_SIDECAR_CORRUPT_JSON")
        mf_digest = validate_manifest_v0616(mf, self.persist_path, self.allowed_root)
        if (
            anchor_entry["manifest_sha256"] != mf_digest
            or anchor_entry["recovery_op_id"] != mf["recovery_op_id"]
            or anchor_entry["ledger_id"] != mf["recovered_ledger_id"]
            or anchor_entry["snapshot_recovered_sha256"] != mf["recovered_sha256"]
            or anchor_entry["snapshot_head_digest"] != mf["last_valid_event_digest"]
            or anchor_entry["snapshot_event_count"] != mf["valid_events_recovered"]
            or anchor_entry["expected_original_path"] != mf["original_path"]
            or anchor_entry["expected_quarantine_path"] != mf["quarantine_path"]
        ):
            raise IntegrityError("H-138: ANCHOR_MANIFEST_BINDING_MISMATCH")
        return mf, mf_digest

    def verify_ledger_integrity(self) -> dict:
        """Public read-only audit verifying full gate, snapshot derivation, and head commitment."""
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            ent, proj, raw_bytes = self._verify_writable_and_replay_unlocked()
            return {
                "verified": True,
                "ledger_id": ent["ledger_id"],
                "anchor_status": ent["status"],
                "event_count": len(proj.events),
                "head_digest": proj.head_digest(),
                "file_sha256": sha256_bytes(raw_bytes),
            }

    # -----------------------------------------------------------------------
    # Phased Resumable Recovery Approval (P1-03, H-165, H-168)
    # -----------------------------------------------------------------------

    def resume_from_recovery(
        self,
        approver_signer: PrincipalSigner,
        approved: bool,
        fault_at: str | None = None,
    ) -> dict:
        """
        H-168 & P1-03: Phased, crash-resumable Ed25519-authenticated recovery approval.
        Phases recorded in `<persist_path>.approval_op.json`:
          JOURNAL_RECORDED -> APPROVAL_PUBLISHED -> ANCHOR_APPROVED -> MARKER_REMOVED -> complete.
        """
        if approved is not True:
            raise IntegrityError("RECOVERY_NOT_APPROVED")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if os.path.lexists(recovery_op_journal_path(self.persist_path)):
                raise IntegrityError("CANNOT_APPROVE_INCOMPLETE_RECOVERY_OP")

            anchor_entry = self.anchor_service.get_entry(self.persist_path)
            if anchor_entry is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            st = anchor_entry["status"]
            if st not in {"PENDING", "APPROVED"}:
                raise IntegrityError(f"H-161: ANCHOR_NOT_PENDING_FOR_APPROVAL ({st})")

            mf_p = manifest_sidecar_path(self.persist_path)
            if not os.path.exists(mf_p):
                raise IntegrityError("MANIFEST_MISSING_FOR_APPROVAL")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-154: NO_PENDING_RECOVERY_TO_APPROVE")

            # Verify quarantine and original lineage files
            if (
                not os.path.isfile(mf["quarantine_path"])
                or sha256_file(mf["quarantine_path"]) != mf["quarantine_sha256"]
            ):
                raise IntegrityError("QUARANTINE_FILE_SHA256_MISMATCH")
            if mf["original_retention_policy"] == "REQUIRED":
                if not os.path.isfile(mf["original_path"]):
                    raise IntegrityError("H-152: ORIGINAL_FILE_MISSING_REQUIRED")
                if sha256_file(mf["original_path"]) != mf["original_sha256"]:
                    raise IntegrityError("ORIGINAL_FILE_SHA256_MISMATCH")
            elif os.path.exists(mf["original_path"]):
                if sha256_file(mf["original_path"]) != mf["original_sha256"]:
                    raise IntegrityError("ORIGINAL_FILE_SHA256_MISMATCH")

            mk_p = pending_marker_path(self.persist_path)
            ap_p = approval_record_path(self.persist_path)
            ap_op_p = approval_op_journal_path(self.persist_path)

            # H-130: Whenever `.pending_recovery` is present, ALWAYS verify its content!
            if os.path.lexists(mk_p):
                assert_safe_path_no_symlinks(mk_p, self.allowed_root, "pending_marker")
                with open(mk_p, "rb") as mkf:
                    if mkf.read().decode("utf-8", errors="strict").strip() != mf_digest:
                        raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH")

            # P1-03 Branch A: Anchor is ALREADY `APPROVED` -> NEVER publish a new approval sidecar!
            if st == "APPROVED":
                if not os.path.isfile(ap_p):
                    raise IntegrityError("P1-03: APPROVED_ANCHOR_MISSING_APPROVAL_SIDECAR")
                with open(ap_p, "rb") as af:
                    existing = strict_json_loads_v0616(
                        af.read(), context="P1-03: APPROVAL_SIDECAR_CORRUPT_JSON"
                    )
                ap_dig = validate_approval_v0616(existing, mf, mf_digest, self.trust_store)
                if ap_dig != anchor_entry["approval_digest"]:
                    raise IntegrityError("H-165: ANCHOR_APPROVAL_DIGEST_MISMATCH")
                # Verify prefix derivation still holds on disk
                proj, raw_bytes = replay_v0616(self.persist_path, self.trust_store)
                snap_n = mf["valid_events_recovered"]
                if (
                    len(proj.events) < snap_n
                    or sha256_bytes(b"".join(raw_bytes.splitlines(keepends=True)[:snap_n]))
                    != mf["recovered_sha256"]
                ):
                    raise IntegrityError("RECOVERED_PREFIX_SHA256_MISMATCH")
                if os.path.lexists(mk_p):
                    unlink_and_sync(mk_p)
                _maybe_fault(fault_at, "AFTER_MARKER_REMOVED")
                if os.path.lexists(ap_op_p):
                    unlink_and_sync(ap_op_p)
                return {"status": "IDEMPOTENT_RESUME_COMPLETED", "approval_digest": ap_dig}

            # Branch B: Anchor is `PENDING` -> marker MUST exist and recovered file MUST match snapshot
            if not os.path.isfile(mk_p):
                raise IntegrityError("H-157: PENDING_STATE_MISSING_MARKER_SIDECAR")
            if (
                not os.path.isfile(self.persist_path)
                or sha256_file(self.persist_path) != mf["recovered_sha256"]
            ):
                raise IntegrityError("RECOVERED_FILE_SHA256_MISMATCH")
            proj, _ = replay_v0616(self.persist_path, self.trust_store)
            if (
                proj.head_digest() != mf["last_valid_event_digest"]
                or len(proj.events) != mf["valid_events_recovered"]
            ):
                raise IntegrityError("REPLAY_LINEAGE_COUNT_OR_HEAD_MISMATCH")

            # Check if `.recovery_approved.json` was already written before a crash
            if os.path.isfile(ap_p):
                if not os.path.isfile(ap_op_p):
                    raise IntegrityError("H-157: PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL")
                with open(ap_p, "rb") as af:
                    approval = strict_json_loads_v0616(
                        af.read(), context="H-168: APPROVAL_SIDECAR_CORRUPT_JSON"
                    )
                ap_dig = validate_approval_v0616(approval, mf, mf_digest, self.trust_store)
                with open(ap_op_p, "rb") as jf:
                    jdoc = strict_json_loads_v0616(
                        jf.read(), context="H-168: APPROVAL_OP_JOURNAL_CORRUPT_JSON"
                    )
                if (
                    not isinstance(jdoc, dict)
                    or jdoc.get("schema") != APPROVAL_OP_SCHEMA
                    or jdoc.get("phase") not in {"JOURNAL_RECORDED", "APPROVAL_PUBLISHED"}
                    or jdoc.get("approval_digest") != ap_dig
                    or jdoc.get("manifest_sha256") != mf_digest
                ):
                    raise IntegrityError("H-168: APPROVAL_JOURNAL_DIGEST_CONFLICT")
            else:
                if os.path.exists(ap_op_p):
                    with open(ap_op_p, "rb") as jf:
                        jdoc = strict_json_loads_v0616(
                            jf.read(), context="H-168: PRE_PUBLISH_APPROVAL_JOURNAL_CORRUPT_JSON"
                        )
                    if (
                        not isinstance(jdoc, dict)
                        or jdoc.get("schema") != APPROVAL_OP_SCHEMA
                        or jdoc.get("phase") != "JOURNAL_RECORDED"
                        or jdoc.get("manifest_sha256") != mf_digest
                    ):
                        raise IntegrityError("H-168: INVALID_PRE_PUBLISH_APPROVAL_JOURNAL")
                body = {
                    "schema": APPROVAL_SCHEMA,
                    "policy_version": POLICY_VERSION,
                    "authority_scope": AUTHORITY_SCOPE,
                    "trust_store_digest": self.trust_store.trust_store_digest(),
                    "approver_principal_id": approver_signer.principal_id,
                    "approver_role": approver_signer.role,
                    "approved": True,
                    "recovery_op_id": mf["recovery_op_id"],
                    "source_ledger_id": mf["source_ledger_id"],
                    "recovered_ledger_id": mf["recovered_ledger_id"],
                    "manifest_sha256": mf_digest,
                    "original_sha256": mf["original_sha256"],
                    "quarantine_sha256": mf["quarantine_sha256"],
                    "snapshot_recovered_sha256": mf["recovered_sha256"],
                    "snapshot_head_digest": mf["last_valid_event_digest"],
                    "snapshot_event_count": mf["valid_events_recovered"],
                }
                ap_dig = sha256_json(body)
                signed_payload = {**body, "approval_digest": ap_dig}
                sig_hex = approver_signer.sign_obj(APPROVAL_SIGN_DOMAIN, signed_payload)
                approval = {**signed_payload, "signature_ed25519": sig_hex}
                # Self-verify against trust store BEFORE touching disk!
                validate_approval_v0616(approval, mf, mf_digest, self.trust_store)

                # Phase 1: JOURNAL_RECORDED
                write_atomic_replace(
                    ap_op_p,
                    canonical_bytes(
                        {
                            "schema": APPROVAL_OP_SCHEMA,
                            "manifest_sha256": mf_digest,
                            "approval_digest": ap_dig,
                            "phase": "JOURNAL_RECORDED",
                        }
                    ),
                )
                _maybe_fault(fault_at, "AFTER_APPROVAL_JOURNAL")

                # Phase 2: APPROVAL_PUBLISHED
                write_atomic_exclusive_link(ap_p, canonical_bytes(approval))
                write_atomic_replace(
                    ap_op_p,
                    canonical_bytes(
                        {
                            "schema": APPROVAL_OP_SCHEMA,
                            "manifest_sha256": mf_digest,
                            "approval_digest": ap_dig,
                            "phase": "APPROVAL_PUBLISHED",
                        }
                    ),
                )
                _maybe_fault(fault_at, "AFTER_APPROVAL_PUBLISHED")

            # Phase 3: ANCHOR_APPROVED (before unlinking marker so intermediate state stays FailClosed!)
            self.anchor_service.commit_recovery_approval(
                recovered_path=self.persist_path,
                manifest_sha256=mf_digest,
                recovered_sha256=mf["recovered_sha256"],
                recovery_op_id=mf["recovery_op_id"],
                approval_digest=ap_dig,
            )
            write_atomic_replace(
                ap_op_p,
                canonical_bytes(
                    {
                        "schema": APPROVAL_OP_SCHEMA,
                        "manifest_sha256": mf_digest,
                        "approval_digest": ap_dig,
                        "phase": "ANCHOR_APPROVED",
                    }
                ),
            )
            _maybe_fault(fault_at, "AFTER_ANCHOR_APPROVED")

            # Phase 4: MARKER_REMOVED
            if os.path.lexists(mk_p):
                unlink_and_sync(mk_p)
            _maybe_fault(fault_at, "AFTER_MARKER_REMOVED")

            # Phase 5: Clear approval journal
            if os.path.lexists(ap_op_p):
                unlink_and_sync(ap_op_p)
            return approval

    # -----------------------------------------------------------------------
    # Phased Transaction Execution & Crash Reconciliation (H-167, H-168)
    # -----------------------------------------------------------------------

    def reconcile_in_flight_tx(self) -> dict:
        """
        H-168: Reconciles an interrupted `_run_tx()` when `.tx_intent.json` exists:
          - If event was NOT appended (disk == prev_*): rolls back unused intent safely.
          - If exact signed event WAS appended (disk == new_*): advances anchor to new_* and clears intent.
          - If anchor ALREADY advanced to new_*: clears intent.
          - If disk has partial/corrupt bytes matching neither: fails closed for quarantine recovery!
        """
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            tx_p = tx_intent_journal_path(self.persist_path)
            if not os.path.exists(tx_p):
                return {"status": "NO_IN_FLIGHT_TX"}
            with open(tx_p, "rb") as tf:
                intent = strict_json_loads_v0616(tf.read(), context="CORRUPT_TX_INTENT_JOURNAL")
            if not isinstance(intent, dict) or intent.get("schema") != TX_INTENT_SCHEMA:
                raise IntegrityError("CORRUPT_TX_INTENT_JOURNAL")

            anchor_entry = self.anchor_service.get_entry(self.persist_path)
            if anchor_entry is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")

            try:
                proj, raw_bytes = replay_v0616(self.persist_path, self.trust_store)
            except IntegrityError as exc:
                raise IntegrityError(
                    f"TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY ({exc})"
                ) from exc

            disk_sha = sha256_bytes(raw_bytes)
            disk_head = proj.head_digest()
            disk_cnt = len(proj.events)

            # Case 1: Crash happened BEFORE any bytes were appended to disk
            if (
                disk_sha == intent["prev_file_sha256"]
                and disk_head == intent["prev_head_digest"]
                and disk_cnt == intent["prev_event_count"]
                and anchor_entry["current_head_digest"] == intent["prev_head_digest"]
            ):
                unlink_and_sync(tx_p)
                return {"status": "ROLLED_BACK_UNAPPENDED_INTENT", "head_digest": disk_head}

            # Case 2 & 3: Exact intended event WAS appended cleanly
            if (
                disk_sha == intent["new_file_sha256"]
                and disk_head == intent["new_head_digest"]
                and disk_cnt == intent["new_event_count"]
            ):
                ev = intent["signed_event"]
                if proj.events[-1]["event_digest"] != ev["event_digest"]:
                    raise IntegrityError("TX_INTENT_EVENT_MISMATCH")
                self.anchor_service.commit_head_advance(
                    ledger_path=self.persist_path,
                    expected_prev_head=intent["prev_head_digest"],
                    expected_prev_count=intent["prev_event_count"],
                    expected_prev_file_sha=intent["prev_file_sha256"],
                    new_event=ev,
                    new_file_sha256=disk_sha,
                )
                unlink_and_sync(tx_p)
                return {"status": "COMMITTED_APPENDED_INTENT", "head_digest": disk_head}

            raise IntegrityError("TX_DIVERGENT_STATE_REQUIRES_QUARANTINE_RECOVERY")

    def _run_tx(
        self,
        build_fn,
        signer: PrincipalSigner,
        fault_at: str | None = None,
    ) -> dict:
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            anchor_entry, proj, raw_bytes = self._verify_writable_and_replay_unlocked()
            prev_head = proj.head_digest()
            prev_count = len(proj.events)
            prev_sha = sha256_bytes(raw_bytes)

            ev_core = build_fn(proj)
            ev = sign_and_finalize_event(ev_core, prev_head, signer)

            # Validate candidate projection semantically BEFORE writing any bytes
            cand = copy.deepcopy(proj)
            apply_event_semantic(cand, ev, prev_head, self.trust_store)

            line_bytes = (canonical_json(ev) + "\n").encode("utf-8")
            new_file_sha = sha256_bytes(raw_bytes + line_bytes)

            # Phase 1: Record TX intent
            tx_p = tx_intent_journal_path(self.persist_path)
            intent = {
                "schema": TX_INTENT_SCHEMA,
                "prev_head_digest": prev_head,
                "prev_event_count": prev_count,
                "prev_file_sha256": prev_sha,
                "new_head_digest": ev["event_digest"],
                "new_event_count": prev_count + 1,
                "new_file_sha256": new_file_sha,
                "signed_event": ev,
            }
            write_atomic_exclusive_link(tx_p, canonical_bytes(intent))
            _maybe_fault(fault_at, "AFTER_TX_INTENT")

            # Phase 2: Append to JSONL ledger
            write_append_fsync(
                self.persist_path,
                line_bytes,
                inject_partial_write=(fault_at == "DURING_APPEND_PARTIAL_WRITE"),
                inject_fsync_error=(fault_at == "DURING_APPEND_FSYNC_ERROR"),
            )
            _maybe_fault(fault_at, "AFTER_EVENT_APPENDED")

            # Phase 3: Advance monotonic head commitment in Anchor Authority
            self.anchor_service.commit_head_advance(
                ledger_path=self.persist_path,
                expected_prev_head=prev_head,
                expected_prev_count=prev_count,
                expected_prev_file_sha=prev_sha,
                new_event=ev,
                new_file_sha256=new_file_sha,
            )
            _maybe_fault(fault_at, "AFTER_ANCHOR_HEAD_UPDATED")

            # Phase 4: Clear TX intent
            unlink_and_sync(tx_p)
            return ev

    # -----------------------------------------------------------------------
    # Complete Public Operational API (H-172)
    # -----------------------------------------------------------------------

    def register_evidence(
        self,
        eid: str,
        h_id: str,
        polarity: str,
        raw_content: str,
        signer: PrincipalSigner,
        evidence_namespace: str = "EMPIRICAL_UNVERIFIED",
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(eid, "evidence_id")
        validate_identifier(h_id, "hypothesis_id")
        if not isinstance(raw_content, str):
            raise IntegrityError("RAW_CONTENT_MUST_BE_STR")
        if polarity not in POLARITY_ENUM:
            raise IntegrityError(f"INVALID_POLARITY ({polarity})")
        if evidence_namespace not in NAMESPACE_ENUM:
            raise AdjudicationError(f"UNAUTHORIZED_NAMESPACE ({evidence_namespace})")

        def build(p: ProjectionV0616) -> dict:
            rec = {
                "evidence_id": eid,
                "target_hypothesis_id": h_id,
                "polarity": polarity,
                "content_integrity": "DIGEST_MATCH",
                "qualification_status": "UNQUALIFIED",
                "adjudication_status": "PENDING",
                "superseded_by_evidence_id": None,
                "evidence_namespace": evidence_namespace,
                "content_digest": sha256_bytes(raw_content.encode("utf-8")),
                "raw_content": raw_content,
            }
            rec["state_digest"] = sha256_json(rec)
            return {
                "event_id": event_id or f"evreg-{eid}",
                "event_kind": "EVIDENCE_REGISTERED",
                "evidence_id": eid,
                "hypothesis_id": h_id,
                "evidence_record": rec,
                "state_digest": rec["state_digest"],
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)

    def adjudicate_evidence(
        self,
        event_id: str,
        eid: str,
        qualification_status: str,
        adjudication_status: str,
        signer: PrincipalSigner,
        superseded_by_evidence_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(event_id, "event_id")
        validate_identifier(eid, "evidence_id")

        def build(p: ProjectionV0616) -> dict:
            if eid not in p.evidence:
                raise IntegrityError(f"MISSING_EVIDENCE_REFERENCE ({eid})")
            rec = p.evidence[eid]
            updated = copy.deepcopy(rec)
            updated.pop("state_digest", None)
            updated["qualification_status"] = qualification_status
            updated["adjudication_status"] = adjudication_status
            updated["superseded_by_evidence_id"] = superseded_by_evidence_id
            return {
                "event_id": event_id,
                "event_kind": "EVIDENCE_ADJUDICATED",
                "evidence_id": eid,
                "hypothesis_id": rec["target_hypothesis_id"],
                "previous_state_digest": rec["state_digest"],
                "qualification_status": qualification_status,
                "adjudication_status": adjudication_status,
                "superseded_by_evidence_id": superseded_by_evidence_id,
                "new_state_digest": sha256_json(updated),
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)

    def issue_m4_receipt(
        self,
        receipt_id: str,
        h_id: str,
        signer: PrincipalSigner,
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(receipt_id, "receipt_id")
        validate_identifier(h_id, "hypothesis_id")

        def build(p: ProjectionV0616) -> dict:
            snap = p.ev_snapshot(h_id)
            rc = {
                "receipt_id": receipt_id,
                "hypothesis_id": h_id,
                "state_version_evaluated": p.latest_version.get(h_id, 0),
                "evidence_set_version": snap["evidence_set_version"],
                "evidence_set_digest": snap["evidence_set_digest"],
                "evidence_ids": snap["evidence_ids"],
                "actor_principal_id": signer.principal_id,
                "actor_role": signer.role,
                "policy_version": POLICY_VERSION,
                "all_pass": compute_m4_pass(p.evidence, snap["evidence_ids"]),
            }
            rc["receipt_digest"] = sha256_json(rc)
            return {
                "event_id": event_id or f"m4-{receipt_id}",
                "event_kind": "M4_RECEIPT_RECORDED",
                "receipt_id": receipt_id,
                "hypothesis_id": h_id,
                "receipt": rc,
                "receipt_digest": rc["receipt_digest"],
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)["receipt"]

    def register_dependency(
        self,
        event_id: str,
        depends_on_h: str,
        dependent_h: str,
        signer: PrincipalSigner,
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "DEPENDENCY_REGISTERED",
                "depends_on": depends_on_h,
                "dependent": dependent_h,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def close_dependency(
        self,
        event_id: str,
        depends_on_h: str,
        dependent_h: str,
        signer: PrincipalSigner,
        reason_code: str = "RESOLVED",
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "DEPENDENCY_CLOSED",
                "depends_on": depends_on_h,
                "dependent": dependent_h,
                "reason_code": reason_code,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def open_mandatory_inv(
        self,
        event_id: str,
        investigation_id: str,
        h_id: str,
        signer: PrincipalSigner,
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "MANDATORY_INVESTIGATION_OPENED",
                "investigation_id": investigation_id,
                "hypothesis_id": h_id,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def close_mandatory_inv(
        self,
        event_id: str,
        investigation_id: str,
        h_id: str,
        signer: PrincipalSigner,
        reason_code: str = "CONCLUDED",
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "MANDATORY_INVESTIGATION_CLOSED",
                "investigation_id": investigation_id,
                "hypothesis_id": h_id,
                "reason_code": reason_code,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def transition(
        self,
        event_id: str,
        h_id: str,
        ttype: str,
        reason_code: str,
        signer: PrincipalSigner,
        receipt_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(event_id, "event_id")
        validate_identifier(h_id, "hypothesis_id")

        def build(p: ProjectionV0616) -> dict:
            cur_ver = p.latest_version.get(h_id, 0)
            cand_ep = p.ep_counter.get(h_id, 0) + (
                1 if ttype in {"CREATE", "REACTIVATE", "REOPEN"} else 0
            )
            ep_id = f"{h_id}-ep{cand_ep}"
            if ttype == "RESOLVE":
                if receipt_id not in p.receipts:
                    raise IntegrityError("INVALID_OR_STALE_RECEIPT")
                ev_ids = list(p.receipts[receipt_id]["evidence_ids"])
                rc_dig = p.receipts[receipt_id]["receipt_digest"]
            elif ttype == "UPDATE_EVIDENCE":
                ev_ids = p.ev_snapshot(h_id)["evidence_ids"]
                rc_dig = None
            else:
                ev_ids = []
                rc_dig = None
            cur_state = p.versions[(h_id, cur_ver)]["epistemic_status"] if cur_ver > 0 else None
            prev_sd = p.versions[(h_id, cur_ver)]["state_digest"] if cur_ver > 0 else None
            sv = {
                "hypothesis_id": h_id,
                "episode_id": ep_id,
                "state_version": cur_ver + 1,
                "previous_state_digest": prev_sd,
                "epistemic_status": ALLOWED_HYP_TRANSITIONS.get((cur_state, ttype)),
                "evidence_ids": ev_ids,
                "policy_version": POLICY_VERSION,
            }
            sv["state_digest"] = sha256_json(sv)
            return {
                "event_id": event_id,
                "event_kind": "HYPOTHESIS_TRANSITION",
                "hypothesis_id": h_id,
                "episode_id": ep_id,
                "from_state_version": cur_ver,
                "to_state_version": cur_ver + 1,
                "to_state_digest": sv["state_digest"],
                "state_version_record": sv,
                "transition_type": ttype,
                "reason_code": reason_code,
                "receipt_id": receipt_id,
                "receipt_digest": rc_dig,
                "evidence_ids": ev_ids,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)
