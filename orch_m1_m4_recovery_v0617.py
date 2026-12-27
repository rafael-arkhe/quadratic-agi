#!/usr/bin/env python3
"""
AACA-EXT-ORCH-AGI-001 — M1/M4 Ledger, Lineage Continuity, Anti-Rollback & Crash Recovery
Single-File Self-Contained Homologation Candidate: LedgerV0617 (v0.6.17-draft)

Zero local external module dependencies (Python stdlib + `cryptography` Ed25519 only).
All primitives (`AuthorityTrustStore`, `PrincipalSigner`, `KernelFileLock`,
`MultiKernelFileLock`, `MonotonicEpochWitness`, `assert_safe_path_no_symlinks`,
`write_atomic_exclusive_link`, `write_atomic_replace`, `write_append_fsync`,
`unlink_and_sync`, `apply_event_semantic`, `replay_v0617`, `compute_m4_pass`,
`AnchorAuthorityService`, `quarantine_and_recover_segment`, and `LedgerV0617`)
are contained in this single file so static and dynamic auditors can verify every
contract without missing imports.

Closes all P0 and P1 findings from the v0.6.16 static audit (plus preserves H-165..H-172):
  - P0-01 (H-173): `quarantine_and_recover_segment()` verifies the source ledger against
    the Anchor Registry's current commitment (`current_file_sha256`, `current_head_digest`,
    `current_event_count`), snapshot prefix (if recovered), and full source state/sidecar
    coherence matrix BEFORE creating any recovery journal or artifact.
  - P0-02 (H-174) & P1-08 (H-181): Separate Ed25519-signed `MonotonicEpochWitness` stored
    in a disjoint witness directory (`epoch_seal_chain.jsonl`) enforces strict epoch
    monotonicity, `registry_id` continuity, and `entries_digest` non-equivocation on every
    anchor load/mutation. Implicit anchor recreation on mutation is removed; only explicit
    `initialize_empty_registry()` can create epoch 1, and witness blocks delete+reinit.
  - P0-03 (H-175) & 4.1: `AnchorAuthorityService.commit_head_advance()` trusts NOTHING from
    the caller: inside the authority boundary it independently reads and replays the ledger
    from disk (`replay_v0617`), verifies byte-prefix continuity from `current_file_sha256`
    (and `snapshot_recovered_sha256`), recomputes `event_digest`, verifies the Ed25519
    signature and role authorization against `AuthorityTrustStore`, and validates full M1/M4
    domain semantics before advancing the anchor head commitment.
  - P0-04 (H-176) & P1-07 (H-180): `resume_from_recovery()` (when `anchor.status == APPROVED`)
    verifies full-file replay, `current_file_sha256`, `current_head_digest`, and
    `current_event_count` against the anchor's current commitment before returning completion,
    and validates `.approval_op.json` with a closed schema before removal (preserving corrupt
    or mismatched residual journals on disk and failing closed).
  - P1-01 (H-178) & P1-02 (H-177): Closed 10-field validator `validate_tx_intent_v0617()`
    verifies types, SHA-256 formats, counter continuity, `event_digest`, and Ed25519 event
    signature; unappended rollback requires 6-way equality across disk, intent, and anchor
    (`head + count + file_sha256`) and preserves the journal on any mismatch.
  - P1-03 (H-179) & P1-04: True phase-verified recovery state machine validates the closed
    22-field `.recovery_op.json` jointly with the exact on-disk artifact vector, rejects
    impossible phase/artifact combinations, resumes strictly from the proven phase, and
    binds all journal properties (`source_ledger_id`, `recovered_ledger_id`, paths, hashes,
    retention policy) inside `commit_recovery_outcome()`.
  - P1-05 (H-183): Closed 3-variant schema for `QUARANTINED_SUPERSEDED` via explicit
    `superseded_from_status` (`REGISTERED_CLEAN` | `CLEAN_VERIFIED` | `APPROVED`) and
    `superseded_by_recovery_op_id`, forbidding impossible field combinations.
  - P1-06 (H-182): Separates `verify_integrity_read_only()` (audits structure, replay,
    signatures, lineage, and sidecars across ALL states including `PENDING`, `RESERVED`,
    and `QUARANTINED_SUPERSEDED` without authorizing writes) from `verify_writable_state()`.
  - Fault Injection Matrix (H-179, H-184): Systematic fault hooks across all 6 persistence
    sub-boundaries (`BEFORE_WRITE`, `DURING_WRITE`, `AFTER_WRITE_BEFORE_FSYNC`,
    `AFTER_FSYNC_BEFORE_ANCHOR`, `AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP`,
    `DURING_JOURNAL_CLEANUP`) + 4-process OS concurrency under `fsync`/write faults.

Epistemic & Deployment Scope Boundaries (Explicitly Enforced):
  - AUTHORITY_SCOPE = "ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM"
  - ANCHOR_DEPLOYMENT_SCOPE = "LOCAL_SIGNED_ANCHOR_WITH_DISJOINT_LOCAL_WITNESS_NOT_REMOTE_BFT_OR_TPM"
  - EXTERNAL_WRITER_SCOPE = "DETECTS_UNAUTHORIZED_MUTATION_FAIL_CLOSED_DOES_NOT_PREVENT_SAME_UID_RAW_DISK_DOS"
  - NOT_PREREGISTERED | NOT_INDEPENDENTLY_VERIFIED | NOT_APPROVED | NOT_FROZEN
  - C2 = NOT_AUTHORIZED | APPROVED_THRESHOLDS = 0 | AGI_FORTE = NOT_DEMONSTRATED
"""

import copy
import datetime
import hashlib
import json
import multiprocessing
import os
import platform
import re
import shutil
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple
from unittest import mock

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


# ===========================================================================
# LAYER 1: CRYPTOGRAPHY (Ed25519), PATH PROVENANCE, FAULT-HOOKED I/O & LOCKS
# ===========================================================================

POLICY_VERSION = "ocrh-policy-v0.6.17"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")

AUTHORITY_SCOPE = "ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM"
ANCHOR_DEPLOYMENT_SCOPE = "LOCAL_SIGNED_ANCHOR_WITH_DISJOINT_LOCAL_WITNESS_NOT_REMOTE_BFT_OR_TPM"
EXTERNAL_WRITER_SCOPE = "DETECTS_UNAUTHORIZED_MUTATION_FAIL_CLOSED_DOES_NOT_PREVENT_SAME_UID_RAW_DISK_DOS"
_O_BIN = getattr(os, "O_BINARY", 0)

VALID_ROLES = frozenset({
    "observer",
    "adjudicator",
    "m4_gate",
    "orchestrator",
    "operator",
    "recovery_approver",
    "anchor_authority",
    "epoch_witness",
})

OPERATION_ROLES: Dict[str, FrozenSet[str]] = {
    "REGISTER_EVIDENCE": frozenset({"observer"}),
    "ADJUDICATE_EVIDENCE": frozenset({"adjudicator"}),
    "ISSUE_RECEIPT": frozenset({"m4_gate"}),
    "TRANSITION_HYPOTHESIS": frozenset({"orchestrator", "m4_gate"}),
    "MANAGE_DEPENDENCY": frozenset({"operator", "orchestrator"}),
    "MANAGE_INVESTIGATION": frozenset({"operator", "adjudicator"}),
    "APPROVE_RECOVERY": frozenset({"recovery_approver"}),
    "SIGN_ANCHOR_REGISTRY": frozenset({"anchor_authority"}),
    "SEAL_ANCHOR_EPOCH": frozenset({"epoch_witness"}),
}

FAULT_STAGES = frozenset({
    "BEFORE_WRITE",
    "DURING_WRITE",
    "AFTER_WRITE_BEFORE_FSYNC",
    "AFTER_FSYNC_BEFORE_ANCHOR",
    "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP",
    "DURING_JOURNAL_CLEANUP",
})


class IntegrityError(Exception):
    """Raised when any structural, cryptographic, lineage, witness, or recovery invariant fails."""


class AdjudicationError(IntegrityError):
    """Raised when role authorization or evidence adjudication rules fail."""


class FaultInjectedError(RuntimeError):
    """Raised deterministically at injected persistence sub-boundaries during fault testing."""


class _FaultRule:
    def __init__(self, op_tag: str, stage: str):
        if stage not in FAULT_STAGES:
            raise ValueError(f"Unknown fault stage: {stage}")
        self.op_tag = op_tag
        self.stage = stage
        self.triggered = False


_ACTIVE_FAULT_RULE: Optional[_FaultRule] = None


@contextmanager
def inject_persistence_fault(op_tag: str, stage: str):
    """Context manager arming a one-shot deterministic persistence boundary fault."""
    global _ACTIVE_FAULT_RULE
    prev = _ACTIVE_FAULT_RULE
    rule = _FaultRule(op_tag, stage)
    _ACTIVE_FAULT_RULE = rule
    try:
        yield rule
    finally:
        _ACTIVE_FAULT_RULE = prev


def _fault_matches(op_tag: str, stage: str) -> bool:
    rule = _ACTIVE_FAULT_RULE
    if rule is None or rule.triggered:
        return False
    if rule.op_tag == op_tag and rule.stage == stage:
        rule.triggered = True
        return True
    return False


def _fault_point(op_tag: str, stage: str) -> None:
    if _fault_matches(op_tag, stage):
        raise FaultInjectedError(f"FAULT_INJECTED:{op_tag}:{stage}")


def is_nonneg_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def is_pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def is_hex64(v) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.match(v))


def validate_identifier(val: object, field_name: str = "id") -> str:
    if not isinstance(val, str) or not SAFE_ID_RE.match(val):
        raise IntegrityError(f"INVALID_IDENTIFIER ({field_name}={val!r})")
    return val


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_bytes(obj) -> bytes:
    return canonical_json(obj).encode("utf-8")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_json(obj) -> str:
    return sha256_bytes(canonical_bytes(obj))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Ed25519 Per-Principal Signer & Public-Key Trust Store (I-5)
# ---------------------------------------------------------------------------

class PrincipalSigner:
    """Holds an individual principal's Ed25519 private key (never stored in Ledger/TrustStore)."""

    def __init__(self, principal_id: str, role: str, private_key: Ed25519PrivateKey):
        validate_identifier(principal_id, "principal_id")
        if role not in VALID_ROLES:
            raise AdjudicationError(f"UNKNOWN_ROLE ({role})")
        self.principal_id = principal_id
        self.role = role
        self._sk = private_key

    @classmethod
    def generate(cls, principal_id: str, role: str) -> "PrincipalSigner":
        return cls(principal_id, role, Ed25519PrivateKey.generate())

    @classmethod
    def from_private_hex(cls, principal_id: str, role: str, priv_hex: str) -> "PrincipalSigner":
        return cls(principal_id, role, Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex)))

    def private_key_hex(self) -> str:
        return self._sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()

    def public_key_hex(self) -> str:
        return self._sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    def sign_obj(self, domain_tag: str, obj: dict) -> str:
        msg = domain_tag.encode("utf-8") + b"\x00" + canonical_bytes(obj)
        return self._sk.sign(msg).hex()


class AuthorityTrustStore:
    """
    Verifies principal signatures using Ed25519 public keys ONLY.
    Enforces closed per-operation role grants and revocation status.
    """

    def __init__(self, records: Optional[Dict[str, dict]] = None):
        self._records: Dict[str, dict] = {}
        if records:
            for pid, rec in records.items():
                self.register_principal(
                    principal_id=pid,
                    public_key_hex=rec["public_key_hex"],
                    roles=rec["roles"],
                    active=rec.get("active", True),
                )

    def register_principal(
        self,
        principal_id: str,
        public_key_hex: str,
        roles: Iterable[str],
        active: bool = True,
    ) -> None:
        validate_identifier(principal_id, "principal_id")
        if not isinstance(public_key_hex, str) or not HEX64_RE.match(public_key_hex):
            raise IntegrityError(f"INVALID_ED25519_PUBKEY_HEX ({principal_id})")
        role_set = sorted(set(roles))
        if not role_set or any(r not in VALID_ROLES for r in role_set):
            raise IntegrityError(f"INVALID_PRINCIPAL_ROLES ({principal_id}: {role_set})")
        if not isinstance(active, bool):
            raise IntegrityError("ACTIVE_FLAG_MUST_BE_BOOL")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        except Exception as exc:
            raise IntegrityError(f"INVALID_ED25519_PUBKEY_BYTES ({principal_id})") from exc
        self._records[principal_id] = {
            "principal_id": principal_id,
            "public_key_hex": public_key_hex,
            "roles": role_set,
            "active": active,
        }

    def revoke_principal(self, principal_id: str) -> None:
        if principal_id not in self._records:
            raise IntegrityError(f"UNKNOWN_PRINCIPAL ({principal_id})")
        self._records[principal_id]["active"] = False

    def to_dict(self) -> dict:
        return {
            "schema": "aaca-trust-store-v0.6.17",
            "authority_scope": AUTHORITY_SCOPE,
            "principals": {k: dict(v) for k, v in sorted(self._records.items())},
        }

    def trust_store_digest(self) -> str:
        return sha256_json(self.to_dict())

    def verify_action_signature(
        self,
        operation: str,
        principal_id: object,
        claimed_role: object,
        domain_tag: str,
        signed_payload: dict,
        signature_hex: object,
    ) -> None:
        allowed_roles = OPERATION_ROLES.get(operation)
        if not allowed_roles:
            raise AdjudicationError(f"UNKNOWN_OPERATION ({operation})")
        if not isinstance(principal_id, str) or principal_id not in self._records:
            raise AdjudicationError(f"UNKNOWN_PRINCIPAL ({principal_id!r})")
        rec = self._records[principal_id]
        if not rec["active"]:
            raise AdjudicationError(f"REVOKED_PRINCIPAL ({principal_id})")
        if not isinstance(claimed_role, str) or claimed_role not in allowed_roles or claimed_role not in rec["roles"]:
            raise AdjudicationError(
                f"UNAUTHORIZED_ROLE ({principal_id} with role={claimed_role!r} cannot {operation})"
            )
        if not isinstance(signature_hex, str) or len(signature_hex) != 128:
            raise AdjudicationError("MALFORMED_ED25519_SIGNATURE_HEX")
        try:
            sig_bytes = bytes.fromhex(signature_hex)
        except ValueError as exc:
            raise AdjudicationError("NON_HEX_ED25519_SIGNATURE") from exc
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(rec["public_key_hex"]))
        msg = domain_tag.encode("utf-8") + b"\x00" + canonical_bytes(signed_payload)
        try:
            pub.verify(sig_bytes, msg)
        except InvalidSignature as exc:
            raise AdjudicationError(f"ED25519_SIGNATURE_INVALID ({principal_id} on {operation})") from exc


# ---------------------------------------------------------------------------
# Path Provenance, Disjoint Root Check & Full Ancestor Symlink Rejection
# ---------------------------------------------------------------------------

def _iter_path_prefixes(path_abs: str) -> Iterable[str]:
    drive, tail = os.path.splitdrive(path_abs)
    parts = [p for p in tail.split(os.sep) if p]
    cur = drive + os.sep if drive else os.sep
    yield cur
    for part in parts:
        cur = os.path.join(cur, part)
        yield cur


def assert_safe_path_no_symlinks(path: object, allowed_root: Optional[str] = None, label: str = "path") -> str:
    """
    Validates that `path` is a non-empty absolute path with NO symlinks in ANY
    existing path component (including intermediate directories) and resides
    strictly inside `allowed_root` when specified.
    """
    if not isinstance(path, str) or not path or "\x00" in path:
        raise IntegrityError(f"INVALID_PATH_STRING ({label})")
    if not os.path.isabs(path):
        raise IntegrityError(f"PATH_MUST_BE_ABSOLUTE ({label}: {path})")
    norm = os.path.normpath(path)
    for prefix in _iter_path_prefixes(norm):
        if os.path.lexists(prefix) and os.path.islink(prefix):
            raise IntegrityError(f"SYMLINK_COMPONENT_REJECTED ({label}: {prefix})")
    if allowed_root is not None:
        if not isinstance(allowed_root, str) or not os.path.isabs(allowed_root):
            raise IntegrityError("ALLOWED_ROOT_MUST_BE_ABSOLUTE")
        norm_root = os.path.normpath(allowed_root)
        for rprefix in _iter_path_prefixes(norm_root):
            if os.path.lexists(rprefix) and os.path.islink(rprefix):
                raise IntegrityError(f"SYMLINK_IN_ALLOWED_ROOT ({rprefix})")
        real_root = os.path.normcase(os.path.realpath(norm_root))
        real_target = os.path.normcase(os.path.realpath(norm))
        try:
            common = os.path.commonpath([real_root, real_target])
        except ValueError as exc:
            raise IntegrityError(f"PATH_OUTSIDE_ALLOWED_ROOT ({label})") from exc
        if common != real_root:
            raise IntegrityError(f"PATH_OUTSIDE_ALLOWED_ROOT ({label}: {norm})")
    return norm


def assert_distinct_paths(paths_with_labels: Iterable[Tuple[str, str]]) -> None:
    seen: Dict[str, str] = {}
    for label, p in paths_with_labels:
        canon = os.path.normcase(os.path.realpath(os.path.normpath(p)))
        if canon in seen:
            raise IntegrityError(f"PATH_COLLISION_DETECTED ({label} collides with {seen[canon]}: {p})")
        seen[canon] = label


def assert_disjoint_directories(dir_a: str, dir_b: str, label_a: str = "dir_a", label_b: str = "dir_b") -> None:
    """Ensures witness storage is physically disjoint from the anchor/ledger root (neither contains the other)."""
    ca = os.path.normcase(os.path.realpath(assert_safe_path_no_symlinks(os.path.abspath(dir_a), label=label_a)))
    cb = os.path.normcase(os.path.realpath(assert_safe_path_no_symlinks(os.path.abspath(dir_b), label=label_b)))
    try:
        common = os.path.commonpath([ca, cb])
    except ValueError:
        return  # Different drives on Windows -> disjoint
    if common == ca or common == cb:
        raise IntegrityError(f"NON_DISJOINT_AUTHORITY_DIRECTORIES ({label_a}={dir_a} overlaps {label_b}={dir_b})")


# ---------------------------------------------------------------------------
# Atomic & Durable File Operations (Instrumented with 6-Stage Fault Hooks)
# ---------------------------------------------------------------------------

def write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        n = os.write(fd, view[sent:])
        if n <= 0:
            raise OSError("short write returned <= 0")
        sent += n


def sync_parent_dir(path: str) -> None:
    if os.name != "posix":
        return
    parent = os.path.dirname(os.path.abspath(path))
    dfd = os.open(parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_atomic_exclusive_link(path: str, data: bytes, op_tag: str = "") -> None:
    """
    Crash-atomic exclusive creation: temp file -> fsync -> os.link(tmp, path)
    -> unlink(tmp) -> sync_parent_dir. Never overwrites an existing target.
    """
    if op_tag:
        _fault_point(op_tag, "BEFORE_WRITE")
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".arkhe-excl-", suffix=".tmp", dir=parent)
    try:
        try:
            if op_tag and _fault_matches(op_tag, "DURING_WRITE"):
                half = max(1, len(data) // 2) if data else 0
                if half:
                    write_all_fd(fd, data[:half])
                raise FaultInjectedError(f"FAULT_INJECTED:{op_tag}:DURING_WRITE")
            write_all_fd(fd, data)
            if op_tag and _fault_matches(op_tag, "AFTER_WRITE_BEFORE_FSYNC"):
                raise FaultInjectedError(f"FAULT_INJECTED:{op_tag}:AFTER_WRITE_BEFORE_FSYNC")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.link(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    sync_parent_dir(path)


def write_atomic_replace(path: str, data: bytes, op_tag: str = "") -> None:
    """Crash-atomic replacement: temp file -> fsync -> os.replace -> sync_parent_dir."""
    if op_tag:
        _fault_point(op_tag, "BEFORE_WRITE")
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".arkhe-rep-", suffix=".tmp", dir=parent)
    replaced = False
    try:
        try:
            if op_tag and _fault_matches(op_tag, "DURING_WRITE"):
                half = max(1, len(data) // 2) if data else 0
                if half:
                    write_all_fd(fd, data[:half])
                raise FaultInjectedError(f"FAULT_INJECTED:{op_tag}:DURING_WRITE")
            write_all_fd(fd, data)
            if op_tag and _fault_matches(op_tag, "AFTER_WRITE_BEFORE_FSYNC"):
                raise FaultInjectedError(f"FAULT_INJECTED:{op_tag}:AFTER_WRITE_BEFORE_FSYNC")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
        replaced = True
        sync_parent_dir(path)
    finally:
        if not replaced and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def write_append_fsync(path: str, data: bytes, op_tag: str = "") -> None:
    """Appends `data` to `path` and flushes via `os.fsync`, supporting 6-stage fault injection."""
    if op_tag:
        _fault_point(op_tag, "BEFORE_WRITE")
    created = not os.path.exists(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_BIN, 0o600)
    try:
        if op_tag and _fault_matches(op_tag, "DURING_WRITE"):
            half = max(1, len(data) // 2)
            write_all_fd(fd, data[:half])
            os.fsync(fd)
            raise FaultInjectedError(f"FAULT_INJECTED:{op_tag}:DURING_WRITE")
        write_all_fd(fd, data)
        if op_tag and _fault_matches(op_tag, "AFTER_WRITE_BEFORE_FSYNC"):
            raise FaultInjectedError(f"FAULT_INJECTED:{op_tag}:AFTER_WRITE_BEFORE_FSYNC")
        os.fsync(fd)
    finally:
        os.close(fd)
    if created:
        sync_parent_dir(path)


def unlink_and_sync(path: str, op_tag: str = "") -> None:
    if op_tag:
        _fault_point(op_tag, "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP")
    if os.path.lexists(path):
        os.unlink(path)
        if op_tag:
            _fault_point(op_tag, "DURING_JOURNAL_CLEANUP")
        sync_parent_dir(path)
    elif op_tag:
        _fault_point(op_tag, "DURING_JOURNAL_CLEANUP")


# ---------------------------------------------------------------------------
# Cross-Platform OS Kernel File Locks (KernelFileLock & MultiKernelFileLock)
# ---------------------------------------------------------------------------

if os.name == "nt":
    import msvcrt

    def _os_try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def _os_unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _os_try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def _os_unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


class KernelFileLock:
    """
    OS-kernel-managed advisory file lock on a persistent `.lock` file.
    - Never unlinks `.lock`, eliminating `stat() -> unlink()` TOCTOU races.
    - Kernel automatically releases the lock on OS process termination.
    - Note on external writers (Section 4.2): advisory locks serialize compliant
      processes; unauthorized direct disk mutations bypassing locks are detected
      fail-closed by `AnchorAuthorityService` + `MonotonicEpochWitness`.
    """

    def __init__(self, lock_path: str, timeout_sec: float = 5.0):
        self.lock_path = lock_path
        self.timeout_sec = float(timeout_sec)
        self._fd: Optional[int] = None
        self._dev_ino: Optional[Tuple[int, int]] = None
        self.token: Optional[str] = None

    def __enter__(self) -> "KernelFileLock":
        assert_safe_path_no_symlinks(os.path.abspath(self.lock_path), label="lock_path")
        parent = os.path.dirname(os.path.abspath(self.lock_path))
        os.makedirs(parent, exist_ok=True)
        deadline = time.monotonic() + max(0.0, self.timeout_sec)

        while True:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | _O_BIN, 0o600)
            if _os_try_lock(fd):
                try:
                    st_fd = os.fstat(fd)
                    st_path = os.lstat(self.lock_path)
                    if os.path.islink(self.lock_path) or (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino):
                        _os_unlock(fd)
                        os.close(fd)
                        if time.monotonic() >= deadline:
                            raise IntegrityError(f"LOCK_IDENTITY_RACE ({self.lock_path})")
                        time.sleep(0.005)
                        continue
                    self._fd = fd
                    self._dev_ino = (st_fd.st_dev, st_fd.st_ino)
                    self.token = uuid.uuid4().hex
                    meta = json.dumps({"pid": os.getpid(), "token": self.token}).encode("utf-8")
                    os.lseek(fd, 16, os.SEEK_SET)
                    write_all_fd(fd, meta.ljust(96, b" "))
                    return self
                except Exception as exc:
                    try:
                        _os_unlock(fd)
                    except OSError:
                        pass
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    self._fd = None
                    raise IntegrityError(f"LOCK_ACQUIRE_FAILED ({self.lock_path})") from exc
            os.close(fd)
            if time.monotonic() >= deadline:
                raise IntegrityError(f"LOCK_BUSY ({self.lock_path})")
            time.sleep(0.005)

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fd is not None:
            fd = self._fd
            self._fd = None
            try:
                st_cur = os.lstat(self.lock_path)
                if (st_cur.st_dev, st_cur.st_ino) != self._dev_ino:
                    raise IntegrityError(f"LOCK_REPLACED_WHILE_HELD ({self.lock_path})")
            finally:
                try:
                    _os_unlock(fd)
                finally:
                    os.close(fd)


class MultiKernelFileLock:
    """
    Acquires multiple `KernelFileLock` instances in strict canonical lexicographical
    order (Level 1: ledger/source/quarantine/recovered locks) to guarantee deadlock
    freedom across multi-file recovery vs. writer operations.
    """

    def __init__(self, lock_paths: Iterable[str], timeout_sec: float = 5.0):
        by_canon: Dict[str, str] = {}
        for p in lock_paths:
            ap = os.path.abspath(p)
            ck = os.path.normcase(ap) if os.name == "nt" else ap
            by_canon[ck] = ap
        self._ordered_paths = [by_canon[k] for k in sorted(by_canon.keys())]
        self.timeout_sec = float(timeout_sec)
        self._acquired: List[KernelFileLock] = []

    def __enter__(self) -> "MultiKernelFileLock":
        self._acquired = []
        try:
            for lp in self._ordered_paths:
                lk = KernelFileLock(lp, self.timeout_sec)
                lk.__enter__()
                self._acquired.append(lk)
            return self
        except Exception:
            for lk in reversed(self._acquired):
                try:
                    lk.__exit__(None, None, None)
                except Exception:
                    pass
            self._acquired = []
            raise

    def __exit__(self, exc_type, exc, tb) -> None:
        first_err: Optional[BaseException] = None
        while self._acquired:
            lk = self._acquired.pop()
            try:
                lk.__exit__(exc_type, exc, tb)
            except BaseException as err:
                if first_err is None:
                    first_err = err
        if first_err is not None and exc is None:
            raise first_err


# ===========================================================================
# LAYER 2: DOMAIN SEMANTICS, M4 FAIL-CLOSED EVALUATOR & STRICT JSONL REPLAY
# ===========================================================================

EVENT_SIGN_DOMAIN = "AACA-LEDGER-EVENT-v0.6.17"

POLARITY_ENUM = frozenset({"SUPPORT", "CONTRADICT", "NEUTRAL"})
QUAL_ENUM = frozenset({"UNQUALIFIED", "PENDING", "QUALIFIED"})
ADJ_ENUM = frozenset({"PENDING", "ACCEPTED", "REJECTED", "SUPERSEDED"})
NAMESPACE_ENUM = frozenset({"EMPIRICAL_UNVERIFIED", "SYNTHETIC_PIPELINE_CHECK"})
REASON_CODES = frozenset({
    "INIT",
    "SNAP",
    "DONE",
    "PRUNE",
    "REACTIVATE_NEW_EVIDENCE",
    "REOPEN_CHALLENGE",
    "POST_RECOVERY",
    "CONCLUDED",
    "RESOLVED",
    "RACE",
})

KNOWN_EVENT_KINDS = frozenset({
    "EVIDENCE_REGISTERED",
    "EVIDENCE_ADJUDICATED",
    "M4_RECEIPT_RECORDED",
    "HYPOTHESIS_TRANSITION",
    "DEPENDENCY_REGISTERED",
    "DEPENDENCY_CLOSED",
    "MANDATORY_INVESTIGATION_OPENED",
    "MANDATORY_INVESTIGATION_CLOSED",
})

ALLOWED_HYP_TRANSITIONS = {
    (None, "CREATE"): "ACTIVE",
    ("ACTIVE", "UPDATE_EVIDENCE"): "ACTIVE",
    ("ACTIVE", "ARCHIVE"): "ARCHIVED",
    ("ACTIVE", "RESOLVE"): "RESOLVED",
    ("ARCHIVED", "REACTIVATE"): "ACTIVE",
    ("RESOLVED", "REOPEN"): "ACTIVE",
}

ALLOWED_ADJ_TRANSITIONS = frozenset({
    ("PENDING", "ACCEPTED"),
    ("PENDING", "REJECTED"),
    ("PENDING", "SUPERSEDED"),
    ("ACCEPTED", "SUPERSEDED"),
    ("ACCEPTED", "REJECTED"),
})

ALLOWED_QUAL_ADJ_PAIRS = frozenset({
    ("UNQUALIFIED", "PENDING"),
    ("PENDING", "PENDING"),
    ("QUALIFIED", "ACCEPTED"),
    ("QUALIFIED", "REJECTED"),
    ("QUALIFIED", "SUPERSEDED"),
})

EVENT_KIND_TO_OP = {
    "EVIDENCE_REGISTERED": "REGISTER_EVIDENCE",
    "EVIDENCE_ADJUDICATED": "ADJUDICATE_EVIDENCE",
    "M4_RECEIPT_RECORDED": "ISSUE_RECEIPT",
    "HYPOTHESIS_TRANSITION": "TRANSITION_HYPOTHESIS",
    "DEPENDENCY_REGISTERED": "MANAGE_DEPENDENCY",
    "DEPENDENCY_CLOSED": "MANAGE_DEPENDENCY",
    "MANDATORY_INVESTIGATION_OPENED": "MANAGE_INVESTIGATION",
    "MANDATORY_INVESTIGATION_CLOSED": "MANAGE_INVESTIGATION",
}


def validate_adj_transition(
    cur_adj: str,
    next_adj: object,
    next_qual: object,
    superseded_by_eid: Optional[str],
    evidence_map: dict,
    target_h_id: str,
    self_eid: str,
) -> None:
    if cur_adj not in ADJ_ENUM or next_adj not in ADJ_ENUM or next_qual not in QUAL_ENUM:
        raise AdjudicationError("INVALID_EVIDENCE_ENUM")
    if (cur_adj, next_adj) not in ALLOWED_ADJ_TRANSITIONS:
        raise AdjudicationError(f"FORBIDDEN_ADJ_TRANSITION ({cur_adj}->{next_adj})")
    if (next_qual, next_adj) not in ALLOWED_QUAL_ADJ_PAIRS:
        raise AdjudicationError(f"INCONSISTENT_QUAL_ADJ_PAIR ({next_qual}, {next_adj})")
    if next_adj == "SUPERSEDED":
        if not isinstance(superseded_by_eid, str) or superseded_by_eid == self_eid or superseded_by_eid not in evidence_map:
            raise AdjudicationError("SUPERSEDED_REQUIRES_VALID_REPLACEMENT_EVIDENCE")
        if evidence_map[superseded_by_eid].get("target_hypothesis_id") != target_h_id:
            raise AdjudicationError("SUPERSEDED_REPLACEMENT_HYPOTHESIS_MISMATCH")
    else:
        if superseded_by_eid is not None:
            raise AdjudicationError("SUPERSEDED_BY_FORBIDDEN_UNLESS_SUPERSEDED")


def compute_m4_pass(evidence_map: dict, ev_ids: list) -> bool:
    """
    Fail-closed M4 evaluator:
      - Requires duplicate-free string list `ev_ids`.
      - Recomputes `raw_content` SHA-256 directly and enforces `DIGEST_MATCH`.
      - Requires `QUALIFIED` for both SUPPORT acceptance and CONTRADICT dismissal.
    """
    if not isinstance(ev_ids, list) or any(not isinstance(x, str) for x in ev_ids):
        raise AdjudicationError("EV_IDS_MUST_BE_STRING_LIST")
    if len(set(ev_ids)) != len(ev_ids):
        raise AdjudicationError("DUPLICATE_EVIDENCE_IDS_IN_M4_LIST")
    q_sup = 0
    for e in ev_ids:
        if e not in evidence_map:
            raise AdjudicationError(f"MISSING_EVIDENCE_REFERENCE ({e})")
        rec = evidence_map[e]
        if not isinstance(rec, dict):
            raise AdjudicationError(f"MALFORMED_EVIDENCE_RECORD ({e})")
        pol = rec.get("polarity")
        q_st = rec.get("qualification_status")
        a_st = rec.get("adjudication_status")
        ns = rec.get("evidence_namespace")
        if pol not in POLARITY_ENUM or q_st not in QUAL_ENUM or a_st not in ADJ_ENUM:
            raise AdjudicationError("UNKNOWN_EVIDENCE_ENUM")
        if rec.get("content_integrity") != "DIGEST_MATCH":
            raise AdjudicationError(f"INVALID_CONTENT_INTEGRITY ({e})")
        raw = rec.get("raw_content")
        if not isinstance(raw, str) or sha256_bytes(raw.encode("utf-8")) != rec.get("content_digest"):
            raise AdjudicationError(f"RAW_CONTENT_DIGEST_VERIFICATION_FAILED ({e})")
        if (q_st, a_st) not in ALLOWED_QUAL_ADJ_PAIRS:
            raise AdjudicationError(f"INCONSISTENT_QUAL_ADJ_PAIR ({q_st}, {a_st})")
        if ns not in NAMESPACE_ENUM:
            raise AdjudicationError("UNAUTHORIZED_NAMESPACE")
        if ns == "SYNTHETIC_PIPELINE_CHECK":
            continue
        if pol == "CONTRADICT" and not (q_st == "QUALIFIED" and a_st in {"REJECTED", "SUPERSEDED"}):
            return False
        if pol == "SUPPORT" and q_st == "QUALIFIED" and a_st == "ACCEPTED":
            q_sup += 1
    return q_sup > 0


def _has_dep_path(deps: Dict[str, Set[str]], start: str, target: str) -> bool:
    stack = [start]
    visited: Set[str] = set()
    while stack:
        cur = stack.pop()
        if cur == target:
            return True
        if cur in visited:
            continue
        visited.add(cur)
        stack.extend(deps.get(cur, set()))
    return False


class ProjectionV0617:
    def __init__(self):
        self.events: List[dict] = []
        self.event_by_id: Dict[str, dict] = {}
        self.evidence: Dict[str, dict] = {}
        self.ev_by_h: Dict[str, List[str]] = {}
        self.ev_set_ver: Dict[str, int] = {}
        self.receipts: Dict[str, dict] = {}
        self.versions: Dict[Tuple[str, int], dict] = {}
        self.latest_version: Dict[str, int] = {}
        self.ep_counter: Dict[str, int] = {}
        self.dependencies: Dict[str, Set[str]] = {}
        self.open_investigations: Dict[str, str] = {}

    def head_digest(self) -> str:
        return self.events[-1]["event_digest"] if self.events else "GENESIS"

    def ev_snapshot(self, h_id: str) -> dict:
        ev_ids = sorted(self.ev_by_h.get(h_id, []))
        digs = {e: self.evidence[e]["state_digest"] for e in ev_ids}
        return {
            "evidence_set_version": self.ev_set_ver.get(h_id, 0),
            "evidence_set_digest": sha256_json(digs),
            "evidence_ids": ev_ids,
        }


def sign_and_finalize_event(ev_core: dict, prev_digest: str, signer: PrincipalSigner) -> dict:
    ev = copy.deepcopy(ev_core)
    ev["actor_principal_id"] = signer.principal_id
    ev["actor_role"] = signer.role
    ev["previous_event_digest"] = prev_digest
    ev["actor_signature_ed25519"] = signer.sign_obj(EVENT_SIGN_DOMAIN, ev)
    ev["event_digest"] = sha256_json(ev)
    return ev


def apply_event_semantic(
    proj: ProjectionV0617,
    ev: object,
    expected_prev: str,
    trust_store: AuthorityTrustStore,
) -> str:
    """Single source of truth for cryptographic, Ed25519, role, and M1/M4 semantic validation."""
    if not isinstance(ev, dict):
        raise IntegrityError("EVENT_MUST_BE_DICT")
    eid = validate_identifier(ev.get("event_id"), "event_id")
    if eid in proj.event_by_id:
        raise IntegrityError(f"DUPLICATE_EVENT_ID ({eid})")
    if ev.get("previous_event_digest") != expected_prev:
        raise IntegrityError("PREVIOUS_EVENT_DIGEST_MISMATCH")
    if ev.get("policy_version") != POLICY_VERSION:
        raise IntegrityError(f"POLICY_VERSION_MISMATCH ({ev.get('policy_version')})")

    d = copy.deepcopy(ev)
    st_dig = d.pop("event_digest", None)
    if not is_hex64(st_dig) or sha256_json(d) != st_dig:
        raise IntegrityError("BAD_EVENT_DIGEST")

    ek = ev.get("event_kind")
    if ek not in KNOWN_EVENT_KINDS:
        raise IntegrityError(f"UNHANDLED_EVENT_KIND ({ek})")

    sig_hex = d.pop("actor_signature_ed25519", None)
    trust_store.verify_action_signature(
        operation=EVENT_KIND_TO_OP[ek],
        principal_id=ev.get("actor_principal_id"),
        claimed_role=ev.get("actor_role"),
        domain_tag=EVENT_SIGN_DOMAIN,
        signed_payload=d,
        signature_hex=sig_hex,
    )

    if ek == "EVIDENCE_REGISTERED":
        ev_id = validate_identifier(ev.get("evidence_id"), "evidence_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if ev_id in proj.evidence:
            raise IntegrityError(f"DUPLICATE_EVIDENCE_ID ({ev_id})")
        rec = copy.deepcopy(ev.get("evidence_record"))
        if not isinstance(rec, dict):
            raise IntegrityError("EVIDENCE_RECORD_MUST_BE_DICT")
        if rec.get("evidence_namespace") not in NAMESPACE_ENUM:
            raise AdjudicationError("UNAUTHORIZED_NAMESPACE")
        if rec.get("evidence_id") != ev_id or rec.get("target_hypothesis_id") != h_id or rec.get("polarity") not in POLARITY_ENUM:
            raise IntegrityError("EVIDENCE_ENVELOPE_MISMATCH")
        if rec.get("qualification_status") != "UNQUALIFIED" or rec.get("adjudication_status") != "PENDING":
            raise IntegrityError("INITIAL_STATUS_MUST_BE_UNQUALIFIED_PENDING")
        if rec.get("superseded_by_evidence_id") is not None:
            raise IntegrityError("INITIAL_SUPERSEDED_BY_MUST_BE_NULL")
        raw = rec.get("raw_content")
        if not isinstance(raw, str) or sha256_bytes(raw.encode("utf-8")) != rec.get("content_digest"):
            raise IntegrityError("RAW_CONTENT_DIGEST_MISMATCH")
        if rec.get("content_integrity") != "DIGEST_MATCH":
            raise IntegrityError("INITIAL_CONTENT_INTEGRITY_INVALID")
        r_nodig = {k: v for k, v in rec.items() if k != "state_digest"}
        if sha256_json(r_nodig) != rec.get("state_digest") or rec.get("state_digest") != ev.get("state_digest"):
            raise IntegrityError("EVIDENCE_DIGEST_MISMATCH")
        proj.evidence[ev_id] = rec
        proj.ev_by_h.setdefault(h_id, []).append(ev_id)
        proj.ev_set_ver[h_id] = proj.ev_set_ver.get(h_id, 0) + 1

    elif ek == "EVIDENCE_ADJUDICATED":
        ev_id = validate_identifier(ev.get("evidence_id"), "evidence_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if ev_id not in proj.evidence:
            raise IntegrityError("MISSING_EVIDENCE_REFERENCE")
        rec = proj.evidence[ev_id]
        if h_id != rec["target_hypothesis_id"]:
            raise IntegrityError("ADJ_HYPOTHESIS_MISMATCH")
        if ev.get("previous_state_digest") != rec["state_digest"]:
            raise IntegrityError("ADJ_PREV_STATE_DIGEST_MISMATCH")
        sup_by = ev.get("superseded_by_evidence_id")
        validate_adj_transition(
            cur_adj=rec["adjudication_status"],
            next_adj=ev.get("adjudication_status"),
            next_qual=ev.get("qualification_status"),
            superseded_by_eid=sup_by,
            evidence_map=proj.evidence,
            target_h_id=h_id,
            self_eid=ev_id,
        )
        updated = copy.deepcopy(rec)
        updated.pop("state_digest", None)
        updated["qualification_status"] = ev["qualification_status"]
        updated["adjudication_status"] = ev["adjudication_status"]
        updated["superseded_by_evidence_id"] = sup_by
        new_dig = sha256_json(updated)
        if new_dig != ev.get("new_state_digest"):
            raise IntegrityError("ADJ_NEW_STATE_DIGEST_MISMATCH")
        updated["state_digest"] = new_dig
        proj.evidence[ev_id] = updated
        proj.ev_set_ver[h_id] = proj.ev_set_ver.get(h_id, 0) + 1

    elif ek == "M4_RECEIPT_RECORDED":
        rid = validate_identifier(ev.get("receipt_id"), "receipt_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if rid in proj.receipts:
            raise IntegrityError(f"DUPLICATE_RECEIPT_ID ({rid})")
        rc = copy.deepcopy(ev.get("receipt"))
        if not isinstance(rc, dict) or not isinstance(rc.get("all_pass"), bool):
            raise IntegrityError("MALFORMED_RECEIPT_OR_NON_BOOL_ALL_PASS")
        if (
            rc.get("receipt_id") != rid
            or rc.get("hypothesis_id") != h_id
            or rc.get("policy_version") != ev.get("policy_version")
            or rc.get("actor_principal_id") != ev.get("actor_principal_id")
            or rc.get("actor_role") != ev.get("actor_role")
        ):
            raise IntegrityError("RECEIPT_ENVELOPE_MISMATCH")
        cur_hv = proj.latest_version.get(h_id, 0)
        if rc.get("state_version_evaluated") != cur_hv:
            raise IntegrityError("RECEIPT_STATE_VERSION_AT_ISSUANCE_MISMATCH")
        r_nodig = {k: v for k, v in rc.items() if k != "receipt_digest"}
        if sha256_json(r_nodig) != rc.get("receipt_digest") or rc.get("receipt_digest") != ev.get("receipt_digest"):
            raise IntegrityError("RECEIPT_DIGEST_MISMATCH")
        snap = proj.ev_snapshot(h_id)
        if (
            rc.get("evidence_set_version") != snap["evidence_set_version"]
            or rc.get("evidence_set_digest") != snap["evidence_set_digest"]
            or rc.get("evidence_ids") != snap["evidence_ids"]
        ):
            raise IntegrityError("RECEIPT_SNAPSHOT_MISMATCH")
        if rc["all_pass"] != compute_m4_pass(proj.evidence, snap["evidence_ids"]):
            raise IntegrityError("RECEIPT_ALL_PASS_SEMANTIC_MISMATCH")
        proj.receipts[rid] = rc

    elif ek == "DEPENDENCY_REGISTERED":
        dep_on = validate_identifier(ev.get("depends_on"), "depends_on")
        dep_by = validate_identifier(ev.get("dependent"), "dependent")
        if dep_on == dep_by or _has_dep_path(proj.dependencies, dep_by, dep_on):
            raise IntegrityError("DEPENDENCY_CYCLE_REJECTED")
        if dep_by in proj.dependencies.get(dep_on, set()):
            raise IntegrityError("DUPLICATE_OPEN_DEPENDENCY")
        proj.dependencies.setdefault(dep_on, set()).add(dep_by)

    elif ek == "DEPENDENCY_CLOSED":
        dep_on = validate_identifier(ev.get("depends_on"), "depends_on")
        dep_by = validate_identifier(ev.get("dependent"), "dependent")
        if ev.get("reason_code") not in REASON_CODES:
            raise IntegrityError("INVALID_REASON_CODE")
        if dep_by not in proj.dependencies.get(dep_on, set()):
            raise IntegrityError("CLOSING_NONEXISTENT_DEPENDENCY")
        proj.dependencies[dep_on].discard(dep_by)
        if not proj.dependencies[dep_on]:
            del proj.dependencies[dep_on]

    elif ek == "MANDATORY_INVESTIGATION_OPENED":
        inv_id = validate_identifier(ev.get("investigation_id"), "investigation_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if inv_id in proj.open_investigations:
            raise IntegrityError(f"INVESTIGATION_ALREADY_OPEN ({inv_id})")
        proj.open_investigations[inv_id] = h_id

    elif ek == "MANDATORY_INVESTIGATION_CLOSED":
        inv_id = validate_identifier(ev.get("investigation_id"), "investigation_id")
        h_id = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        if ev.get("reason_code") not in REASON_CODES:
            raise IntegrityError("INVALID_REASON_CODE")
        if proj.open_investigations.get(inv_id) != h_id:
            raise IntegrityError("CLOSING_NONEXISTENT_OR_MISMATCHED_INVESTIGATION")
        del proj.open_investigations[inv_id]

    elif ek == "HYPOTHESIS_TRANSITION":
        hid = validate_identifier(ev.get("hypothesis_id"), "hypothesis_id")
        fv = ev.get("from_state_version")
        tv = ev.get("to_state_version")
        tt = ev.get("transition_type")
        if ev.get("reason_code") not in REASON_CODES:
            raise IntegrityError(f"INVALID_REASON_CODE ({ev.get('reason_code')!r})")
        if not is_nonneg_int(fv) or not is_nonneg_int(tv):
            raise IntegrityError("INVALID_STATE_VERSION_INT")
        sv = ev.get("state_version_record")
        if not isinstance(sv, dict):
            raise IntegrityError("STATE_VERSION_RECORD_MUST_BE_DICT")
        ev_ids = ev.get("evidence_ids")
        if not isinstance(ev_ids, list) or any(not isinstance(x, str) for x in ev_ids):
            raise IntegrityError("INVALID_TRANSITION_EVIDENCE_IDS")
        for ref_eid in ev_ids:
            if ref_eid not in proj.evidence or proj.evidence[ref_eid]["target_hypothesis_id"] != hid:
                raise IntegrityError(f"EVIDENCE_HYPOTHESIS_BINDING_VIOLATION ({ref_eid} -> {hid})")

        cur_ver = proj.latest_version.get(hid, 0)
        if fv != cur_ver or tv != fv + 1:
            raise IntegrityError("VERSION_CONTINUITY_VIOLATION")
        cur_state = proj.versions[(hid, cur_ver)]["epistemic_status"] if cur_ver > 0 else None
        if (cur_state, tt) not in ALLOWED_HYP_TRANSITIONS:
            raise IntegrityError(f"INVALID_TRANSITION ({cur_state}->{tt})")
        expected_next = ALLOWED_HYP_TRANSITIONS[(cur_state, tt)]
        if sv.get("epistemic_status") != expected_next:
            raise IntegrityError("EPISTEMIC_STATUS_MISMATCH")

        if tt == "ARCHIVE":
            if hid in proj.open_investigations.values():
                raise IntegrityError("MANDATORY_INVESTIGATION_OPEN")
            if proj.dependencies.get(hid):
                raise IntegrityError("PENDING_DEPENDENTS_BLOCK_ARCHIVE")
            if any(hid in deps for deps in proj.dependencies.values()):
                raise IntegrityError("OPEN_UPSTREAM_DEPENDENCY_BLOCKS_ARCHIVE")

        if tt == "UPDATE_EVIDENCE":
            snap_ids = proj.ev_snapshot(hid)["evidence_ids"]
            if ev_ids != snap_ids:
                raise IntegrityError("UPDATE_EVIDENCE_SNAPSHOT_MISMATCH")

        if (
            sv.get("hypothesis_id") != hid
            or sv.get("state_version") != tv
            or sv.get("episode_id") != ev.get("episode_id")
            or sv.get("policy_version") != ev.get("policy_version")
            or sv.get("evidence_ids") != ev_ids
        ):
            raise IntegrityError("EVENT_STATE_RECORD_MISMATCH")

        exp_psd = proj.versions[(hid, cur_ver)]["state_digest"] if cur_ver > 0 else None
        if sv.get("previous_state_digest") != exp_psd:
            raise IntegrityError("PREVIOUS_STATE_DIGEST_MISMATCH")

        if tt in {"CREATE", "REACTIVATE", "REOPEN"}:
            proj.ep_counter[hid] = proj.ep_counter.get(hid, 0) + 1
        if hid not in proj.ep_counter:
            raise IntegrityError("MISSING_EPISODE_COUNTER")
        exp_ep = f"{hid}-ep{proj.ep_counter[hid]}"
        if ev.get("episode_id") != exp_ep:
            raise IntegrityError("EPISODE_ID_SEQUENCE_MISMATCH")

        sv_nodig = {k: v for k, v in sv.items() if k != "state_digest"}
        if sha256_json(sv_nodig) != sv.get("state_digest") or sv.get("state_digest") != ev.get("to_state_digest"):
            raise IntegrityError("STATE_DIGEST_MISMATCH")

        if tt == "RESOLVE":
            rc = proj.receipts.get(ev.get("receipt_id"))
            snap = proj.ev_snapshot(hid)
            if (
                not rc
                or rc.get("all_pass") is not True
                or rc.get("hypothesis_id") != hid
                or rc.get("state_version_evaluated") != cur_ver
                or rc.get("receipt_digest") != ev.get("receipt_digest")
                or rc.get("evidence_ids") != ev_ids
                or rc.get("evidence_set_version") != snap["evidence_set_version"]
                or rc.get("evidence_set_digest") != snap["evidence_set_digest"]
            ):
                raise IntegrityError("INVALID_OR_STALE_RECEIPT")
        else:
            if ev.get("receipt_id") is not None or ev.get("receipt_digest") is not None:
                raise IntegrityError("UNEXPECTED_RECEIPT_ON_NON_RESOLVE")

        proj.versions[(hid, tv)] = copy.deepcopy(sv)
        proj.latest_version[hid] = tv

    proj.events.append(copy.deepcopy(ev))
    proj.event_by_id[eid] = copy.deepcopy(ev)
    return st_dig


def replay_bytes_v0617(raw_bytes: bytes, trust_store: AuthorityTrustStore) -> ProjectionV0617:
    """Strictly replays JSONL `raw_bytes` (rejects blank lines and missing trailing '\\n')."""
    proj = ProjectionV0617()
    if not raw_bytes:
        return proj
    expected_prev = "GENESIS"
    lines = raw_bytes.splitlines(keepends=True)
    for lineno, raw_line in enumerate(lines, start=1):
        if not raw_line.endswith(b"\n"):
            raise IntegrityError(f"MISSING_TRAILING_NEWLINE line={lineno}")
        try:
            s = raw_line.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise IntegrityError(f"INVALID_UTF8_ON_REPLAY line={lineno}") from exc
        if not s.strip():
            raise IntegrityError(f"EMPTY_LINE_FORBIDDEN line={lineno}")
        try:
            ev = json.loads(s)
        except json.JSONDecodeError as exc:
            raise IntegrityError(f"INVALID_JSON_ON_REPLAY line={lineno}") from exc
        expected_prev = apply_event_semantic(proj, ev, expected_prev, trust_store)
    return proj


def replay_v0617(path: str, trust_store: AuthorityTrustStore) -> Tuple[ProjectionV0617, bytes]:
    if not os.path.exists(path):
        return ProjectionV0617(), b""
    with open(path, "rb") as f:
        raw_bytes = f.read()
    return replay_bytes_v0617(raw_bytes, trust_store), raw_bytes


# ===========================================================================
# LAYER 3: ANTI-ROLLBACK WITNESS, SELF-VERIFYING ANCHOR, PHASED RECOVERY & API
# ===========================================================================

WITNESS_SEAL_SCHEMA = "aaca-epoch-witness-seal-v0.6.17"
ANCHOR_SCHEMA = "aaca-anchor-registry-v0.6.17"
ANCHOR_COMMIT_INTENT_SCHEMA = "aaca-anchor-commit-intent-v0.6.17"
MANIFEST_SCHEMA = "aaca-recovery-manifest-v0.6.17"
APPROVAL_SCHEMA = "aaca-recovery-approval-v0.6.17"
RECOVERY_OP_SCHEMA = "aaca-recovery-op-journal-v0.6.17"
APPROVAL_OP_SCHEMA = "aaca-approval-op-journal-v0.6.17"
TX_INTENT_SCHEMA = "aaca-tx-intent-journal-v0.6.17"

WITNESS_SIGN_DOMAIN = "AACA-EPOCH-WITNESS-v0.6.17"
ANCHOR_SIGN_DOMAIN = "AACA-ANCHOR-REGISTRY-v0.6.17"
APPROVAL_SIGN_DOMAIN = "AACA-RECOVERY-APPROVAL-v0.6.17"

RETENTION_ENUM = frozenset({"REQUIRED", "NOT_RETAINED"})
ANCHOR_STATUSES = frozenset({
    "RESERVED",
    "REGISTERED_CLEAN",
    "QUARANTINED_SUPERSEDED",
    "CLEAN_VERIFIED",
    "PENDING",
    "APPROVED",
})
WRITABLE_ANCHOR_STATUSES = frozenset({
    "REGISTERED_CLEAN",
    "CLEAN_VERIFIED",
    "APPROVED",
})

ALLOWED_ANCHOR_TRANSITIONS = frozenset({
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
})

WITNESS_SEAL_KEYS = frozenset({
    "schema",
    "policy_version",
    "seal_seq",
    "prev_seal_digest",
    "anchor_path_key",
    "registry_id",
    "registry_epoch",
    "prev_entries_digest",
    "entries_digest",
    "witness_principal_id",
    "witness_role",
    "witness_signature_ed25519",
    "seal_digest",
})

ANCHOR_ROOT_KEYS = frozenset({
    "schema",
    "policy_version",
    "registry_id",
    "trust_store_digest",
    "deployment_scope",
    "registry_epoch",
    "previous_entries_digest",
    "entries",
    "entries_digest",
    "authority_principal_id",
    "authority_role",
    "authority_signature_ed25519",
})

ANCHOR_ENTRY_KEYS = frozenset({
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
    "superseded_from_status",
    "superseded_by_recovery_op_id",
})

MANIFEST_KEYS = frozenset({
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
})

APPROVAL_KEYS = frozenset({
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
})

RECOVERY_OP_KEYS = frozenset({
    "schema",
    "policy_version",
    "recovery_op_id",
    "source_ledger_id",
    "recovered_ledger_id",
    "original_path",
    "original_sha256",
    "original_retention_policy",
    "retention_waiver_reason",
    "quarantine_path",
    "quarantine_sha256",
    "recovered_path",
    "recovered_sha256",
    "last_valid_event_digest",
    "valid_events_recovered",
    "corrupt_tail_bytes_len",
    "tail_integrity_failed",
    "stop_reason",
    "manifest_sha256",
    "phase",
})

RECOVERY_PHASES_TAIL_FAIL = (
    "STARTED",
    "QUARANTINE_PUBLISHED",
    "RECOVERED_PUBLISHED",
    "MANIFEST_PUBLISHED",
    "PENDING_PUBLISHED",
    "ANCHOR_COMMITTED",
)
RECOVERY_PHASES_CLEAN = (
    "STARTED",
    "QUARANTINE_PUBLISHED",
    "RECOVERED_PUBLISHED",
    "MANIFEST_PUBLISHED",
    "ANCHOR_COMMITTED",
)

APPROVAL_OP_KEYS = frozenset({
    "schema",
    "policy_version",
    "recovery_op_id",
    "manifest_sha256",
    "approval_digest",
    "phase",
})
APPROVAL_OP_PHASES = frozenset({
    "JOURNAL_RECORDED",
    "APPROVAL_PUBLISHED",
    "ANCHOR_APPROVED",
    "MARKER_REMOVED",
})

TX_INTENT_KEYS = frozenset({
    "schema",
    "policy_version",
    "ledger_id",
    "prev_head_digest",
    "prev_event_count",
    "prev_file_sha256",
    "new_head_digest",
    "new_event_count",
    "new_file_sha256",
    "signed_event",
})

ANCHOR_COMMIT_INTENT_KEYS = frozenset({
    "schema",
    "policy_version",
    "registry_id",
    "prev_epoch",
    "next_epoch",
    "prev_entries_digest",
    "new_entries_digest",
    "signed_doc",
})


def load_json_fail_closed(path: str, error_code: str = "CORRUPT_JSON_SIDECAR"):
    """Fail-closed UTF-8 JSON loader converting JSON/UTF-8/OS decode errors into `IntegrityError`."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError) as exc:
        raise IntegrityError(f"{error_code} ({path})") from exc


def read_marker_text_fail_closed(path: str, error_code: str = "H-130: CORRUPT_PENDING_MARKER") -> str:
    try:
        with open(path, "rb") as mkf:
            return mkf.read().decode("utf-8", errors="strict").strip()
    except (UnicodeDecodeError, OSError) as exc:
        raise IntegrityError(f"{error_code} ({path})") from exc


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


def all_sidecar_paths(p: str) -> Tuple[str, ...]:
    return (
        pending_marker_path(p),
        manifest_sidecar_path(p),
        approval_record_path(p),
        recovery_op_journal_path(p),
        approval_op_journal_path(p),
        tx_intent_journal_path(p),
    )


# ---------------------------------------------------------------------------
# Closed Schema Validators (Anchor, Manifest, Approval, TX Intent, Journals)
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


def _validate_recovery_fields_populated(entry: dict, ledger_key: str) -> None:
    validate_identifier(entry["recovery_op_id"], "recovery_op_id")
    if not is_hex64(entry["manifest_sha256"]) or not is_hex64(entry["snapshot_recovered_sha256"]):
        raise IntegrityError(f"H-166: INVALID_RECOVERY_HASHES ({ledger_key})")
    _validate_head_vs_count(entry["snapshot_head_digest"], entry["snapshot_event_count"], f"{ledger_key}.snapshot")
    if entry["current_event_count"] < entry["snapshot_event_count"]:
        raise IntegrityError("H-167: CURRENT_COUNT_BELOW_SNAPSHOT")
    for pk in ("expected_original_path", "expected_quarantine_path"):
        pv = entry[pk]
        if not isinstance(pv, str) or not os.path.isabs(pv) or "\x00" in pv:
            raise IntegrityError(f"H-166: INVALID_EXPECTED_PATH ({pk})")


def _validate_recovery_fields_null(entry: dict, include_approval: bool = True) -> None:
    null_fields = [
        "recovery_op_id",
        "manifest_sha256",
        "snapshot_recovered_sha256",
        "snapshot_head_digest",
        "snapshot_event_count",
        "expected_original_path",
        "expected_quarantine_path",
    ]
    if include_approval:
        null_fields.append("approval_digest")
    for nf in null_fields:
        if entry[nf] is not None:
            raise IntegrityError(f"H-165/H-183: FORBIDDEN_NON_NULL_FIELD ({nf} on {entry['status']})")


def validate_anchor_entry_v0617(entry: object, ledger_key: str = "<entry>") -> None:
    """
    H-165, H-166, & P1-05 (H-183): Closed-schema validation of every anchor entry,
    including the 3 explicit closed variants of `QUARANTINED_SUPERSEDED`.
    """
    if not isinstance(entry, dict) or set(entry.keys()) != ANCHOR_ENTRY_KEYS:
        raise IntegrityError(f"H-166: MALFORMED_ANCHOR_ENTRY_KEYS ({ledger_key})")
    validate_identifier(entry["ledger_id"], "ledger_id")
    st = entry["status"]
    if st not in ANCHOR_STATUSES:
        raise IntegrityError(f"H-166: UNKNOWN_ANCHOR_STATUS ({ledger_key}: {st})")
    if not is_pos_int(entry["entry_epoch"]):
        raise IntegrityError(f"H-166: INVALID_ENTRY_EPOCH ({ledger_key})")

    _validate_head_vs_count(entry["current_head_digest"], entry["current_event_count"], f"{ledger_key}.current")

    if st != "QUARANTINED_SUPERSEDED":
        if entry["superseded_from_status"] is not None or entry["superseded_by_recovery_op_id"] is not None:
            raise IntegrityError(f"H-183: FORBIDDEN_SUPERSEDED_METADATA_ON_STATUS ({st})")

    if st == "RESERVED":
        if entry["current_event_count"] != 0 or entry["current_file_sha256"] is not None:
            raise IntegrityError("H-166: RESERVED_MUST_HAVE_ZERO_COUNT_AND_NULL_FILE_SHA")
        _validate_recovery_fields_null(entry, include_approval=True)
        return

    if not is_hex64(entry["current_file_sha256"]):
        raise IntegrityError(f"H-166: INVALID_CURRENT_FILE_SHA256 ({ledger_key})")

    if st == "REGISTERED_CLEAN":
        _validate_recovery_fields_null(entry, include_approval=True)
        return

    if st == "QUARANTINED_SUPERSEDED":
        # P1-05 / H-183: Exactly 3 closed variants permitted!
        s_from = entry["superseded_from_status"]
        if s_from not in WRITABLE_ANCHOR_STATUSES:
            raise IntegrityError(f"H-183: INVALID_SUPERSEDED_FROM_STATUS ({s_from!r})")
        sup_op = validate_identifier(entry["superseded_by_recovery_op_id"], "superseded_by_recovery_op_id")
        if s_from == "REGISTERED_CLEAN":
            _validate_recovery_fields_null(entry, include_approval=True)
        elif s_from == "CLEAN_VERIFIED":
            _validate_recovery_fields_populated(entry, ledger_key)
            if entry["recovery_op_id"] == sup_op:
                raise IntegrityError("H-183: SUPERSEDED_BY_OP_CANNOT_EQUAL_ORIGIN_RECOVERY_OP")
            if entry["approval_digest"] is not None:
                raise IntegrityError("H-183: FORBIDDEN_APPROVAL_DIGEST_ON_QUARANTINED_FROM_CLEAN_VERIFIED")
        elif s_from == "APPROVED":
            _validate_recovery_fields_populated(entry, ledger_key)
            if entry["recovery_op_id"] == sup_op:
                raise IntegrityError("H-183: SUPERSEDED_BY_OP_CANNOT_EQUAL_ORIGIN_RECOVERY_OP")
            if not is_hex64(entry["approval_digest"]):
                raise IntegrityError("H-183: MISSING_APPROVAL_DIGEST_ON_QUARANTINED_FROM_APPROVED")
        return

    # States: CLEAN_VERIFIED, PENDING, APPROVED
    _validate_recovery_fields_populated(entry, ledger_key)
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


def validate_manifest_v0617(
    mf: object,
    expected_recovered_path: str,
    allowed_root: Optional[str] = None,
) -> str:
    """H-169: Closed 21-field manifest & path provenance validator."""
    if not isinstance(mf, dict) or set(mf.keys()) != MANIFEST_KEYS:
        raise IntegrityError("H-169: INVALID_MANIFEST_KEYS")
    if mf["schema"] != MANIFEST_SCHEMA or mf["policy_version"] != POLICY_VERSION:
        raise IntegrityError("H-169: INVALID_MANIFEST_SCHEMA_OR_POLICY")
    validate_identifier(mf["recovery_op_id"], "recovery_op_id")
    validate_identifier(mf["source_ledger_id"], "source_ledger_id")
    validate_identifier(mf["recovered_ledger_id"], "recovered_ledger_id")
    if mf["source_ledger_id"] == mf["recovered_ledger_id"]:
        raise IntegrityError("H-169: SOURCE_AND_RECOVERED_LEDGER_IDS_MUST_BE_DISTINCT")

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

    if mf["original_unchanged_during_recovery_verified"] is not True or mf["verified_by_recovery_procedure"] is not True:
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
        if mf["recovered_sha256"] != mf["original_sha256"]:
            raise IntegrityError("H-169: CLEAN_RECOVERY_MUST_MATCH_ORIGINAL_SHA256")

    orig_p = assert_safe_path_no_symlinks(mf["original_path"], allowed_root, "original_path")
    quar_p = assert_safe_path_no_symlinks(mf["quarantine_path"], allowed_root, "quarantine_path")
    rec_p = assert_safe_path_no_symlinks(mf["recovered_path"], allowed_root, "recovered_path")
    exp_rec_p = assert_safe_path_no_symlinks(os.path.abspath(expected_recovered_path), allowed_root, "expected_recovered_path")
    if os.path.normcase(rec_p) != os.path.normcase(exp_rec_p):
        raise IntegrityError("H-169: MANIFEST_RECOVERED_PATH_MISMATCH")
    assert_distinct_paths([
        ("original_path", orig_p),
        ("quarantine_path", quar_p),
        ("recovered_path", rec_p),
    ])
    return sha256_json(mf)


def validate_approval_v0617(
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
    if ap["authority_scope"] != AUTHORITY_SCOPE or ap["trust_store_digest"] != trust_store.trust_store_digest():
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


def validate_recovery_journal_v0617(
    jdoc: object,
    expected_recovered_path: str,
    allowed_root: Optional[str] = None,
) -> None:
    """P1-03 / P1-04: Closed 20-field recovery journal validator."""
    if not isinstance(jdoc, dict) or set(jdoc.keys()) != RECOVERY_OP_KEYS:
        raise IntegrityError("P1-03: INVALID_RECOVERY_JOURNAL_KEYS")
    if jdoc["schema"] != RECOVERY_OP_SCHEMA or jdoc["policy_version"] != POLICY_VERSION:
        raise IntegrityError("P1-03: INVALID_RECOVERY_JOURNAL_SCHEMA_OR_POLICY")
    validate_identifier(jdoc["recovery_op_id"], "recovery_op_id")
    validate_identifier(jdoc["source_ledger_id"], "source_ledger_id")
    validate_identifier(jdoc["recovered_ledger_id"], "recovered_ledger_id")
    if jdoc["source_ledger_id"] == jdoc["recovered_ledger_id"]:
        raise IntegrityError("P1-03: JOURNAL_LEDGER_IDS_MUST_BE_DISTINCT")
    for hk in ("original_sha256", "quarantine_sha256", "recovered_sha256", "manifest_sha256"):
        if not is_hex64(jdoc[hk]):
            raise IntegrityError(f"P1-03: INVALID_JOURNAL_HASH ({hk})")
    if jdoc["original_sha256"] != jdoc["quarantine_sha256"]:
        raise IntegrityError("P1-03: JOURNAL_ORIG_QUAR_HASH_MISMATCH")
    _validate_head_vs_count(jdoc["last_valid_event_digest"], jdoc["valid_events_recovered"], "recovery_journal")
    if not is_nonneg_int(jdoc["corrupt_tail_bytes_len"]) or not isinstance(jdoc["tail_integrity_failed"], bool):
        raise IntegrityError("P1-03: INVALID_JOURNAL_TAIL_FIELDS")
    pol = jdoc["original_retention_policy"]
    waiver = jdoc["retention_waiver_reason"]
    if pol not in RETENTION_ENUM:
        raise IntegrityError("P1-03: INVALID_JOURNAL_RETENTION_POLICY")
    if pol == "REQUIRED" and waiver is not None:
        raise IntegrityError("P1-03: JOURNAL_WAIVER_FORBIDDEN_WHEN_REQUIRED")
    if pol == "NOT_RETAINED" and (not isinstance(waiver, str) or not waiver.strip()):
        raise IntegrityError("P1-03: JOURNAL_WAIVER_REQUIRED_WHEN_NOT_RETAINED")

    allowed_phases = RECOVERY_PHASES_TAIL_FAIL if jdoc["tail_integrity_failed"] else RECOVERY_PHASES_CLEAN
    if jdoc["phase"] not in allowed_phases:
        raise IntegrityError(f"P1-03: INVALID_RECOVERY_JOURNAL_PHASE ({jdoc['phase']!r})")
    if jdoc["tail_integrity_failed"]:
        if not isinstance(jdoc["stop_reason"], str) or not jdoc["stop_reason"].strip() or jdoc["corrupt_tail_bytes_len"] <= 0:
            raise IntegrityError("P1-03: JOURNAL_TAIL_FAILURE_INCONSISTENT")
    else:
        if jdoc["stop_reason"] is not None or jdoc["corrupt_tail_bytes_len"] != 0:
            raise IntegrityError("P1-03: JOURNAL_CLEAN_TAIL_INCONSISTENT")

    orig_p = assert_safe_path_no_symlinks(jdoc["original_path"], allowed_root, "journal.original_path")
    quar_p = assert_safe_path_no_symlinks(jdoc["quarantine_path"], allowed_root, "journal.quarantine_path")
    rec_p = assert_safe_path_no_symlinks(jdoc["recovered_path"], allowed_root, "journal.recovered_path")
    exp_rec = assert_safe_path_no_symlinks(os.path.abspath(expected_recovered_path), allowed_root, "expected_rec")
    if os.path.normcase(rec_p) != os.path.normcase(exp_rec):
        raise IntegrityError("P1-03: JOURNAL_RECOVERED_PATH_MISMATCH")
    assert_distinct_paths([("orig", orig_p), ("quar", quar_p), ("rec", rec_p)])


def validate_approval_journal_v0617(
    jdoc: object,
    expected_recovery_op_id: Optional[str] = None,
    expected_manifest_sha256: Optional[str] = None,
    expected_approval_digest: Optional[str] = None,
    allowed_phases: Optional[FrozenSet[str]] = None,
) -> None:
    """P1-07 / H-180: Closed 6-field approval operation journal validator."""
    if not isinstance(jdoc, dict) or set(jdoc.keys()) != APPROVAL_OP_KEYS:
        raise IntegrityError("H-180: INVALID_APPROVAL_JOURNAL_KEYS")
    if jdoc["schema"] != APPROVAL_OP_SCHEMA or jdoc["policy_version"] != POLICY_VERSION:
        raise IntegrityError("H-180: INVALID_APPROVAL_JOURNAL_SCHEMA_OR_POLICY")
    validate_identifier(jdoc["recovery_op_id"], "recovery_op_id")
    if not is_hex64(jdoc["manifest_sha256"]) or not is_hex64(jdoc["approval_digest"]):
        raise IntegrityError("H-180: INVALID_APPROVAL_JOURNAL_HASHES")
    if jdoc["phase"] not in APPROVAL_OP_PHASES:
        raise IntegrityError(f"H-180: UNKNOWN_APPROVAL_JOURNAL_PHASE ({jdoc['phase']!r})")
    if allowed_phases is not None and jdoc["phase"] not in allowed_phases:
        raise IntegrityError(f"H-180: INCOMPATIBLE_APPROVAL_JOURNAL_PHASE ({jdoc['phase']!r})")
    if expected_recovery_op_id is not None and jdoc["recovery_op_id"] != expected_recovery_op_id:
        raise IntegrityError("H-180: APPROVAL_JOURNAL_RECOVERY_OP_MISMATCH")
    if expected_manifest_sha256 is not None and jdoc["manifest_sha256"] != expected_manifest_sha256:
        raise IntegrityError("H-180: APPROVAL_JOURNAL_MANIFEST_HASH_MISMATCH")
    if expected_approval_digest is not None and jdoc["approval_digest"] != expected_approval_digest:
        raise IntegrityError("H-180: APPROVAL_JOURNAL_DIGEST_MISMATCH")


def validate_tx_intent_v0617(intent: object, trust_store: AuthorityTrustStore) -> None:
    """
    P1-02 / H-177: Closed 10-field validator for `TX_INTENT_SCHEMA`.
    Validates keys, types, SHA-256 formats, counter continuity, `event_digest`,
    causal `previous_event_digest`, and Ed25519 signature of `signed_event`.
    """
    if not isinstance(intent, dict) or set(intent.keys()) != TX_INTENT_KEYS:
        raise IntegrityError("H-177: INVALID_TX_INTENT_KEYS")
    if intent["schema"] != TX_INTENT_SCHEMA or intent["policy_version"] != POLICY_VERSION:
        raise IntegrityError("H-177: INVALID_TX_INTENT_SCHEMA_OR_POLICY")
    validate_identifier(intent["ledger_id"], "ledger_id")
    _validate_head_vs_count(intent["prev_head_digest"], intent["prev_event_count"], "tx_intent.prev")
    if not is_pos_int(intent["new_event_count"]) or intent["new_event_count"] != intent["prev_event_count"] + 1:
        raise IntegrityError("H-177: INVALID_TX_INTENT_EVENT_COUNT_STEP")
    for hk in ("prev_file_sha256", "new_head_digest", "new_file_sha256"):
        if not is_hex64(intent[hk]):
            raise IntegrityError(f"H-177: INVALID_TX_INTENT_SHA256 ({hk})")
    if intent["prev_file_sha256"] == intent["new_file_sha256"]:
        raise IntegrityError("H-177: TX_INTENT_FILE_SHA_MUST_CHANGE")

    ev = intent["signed_event"]
    if not isinstance(ev, dict):
        raise IntegrityError("H-177: TX_INTENT_SIGNED_EVENT_MUST_BE_DICT")
    validate_identifier(ev.get("event_id"), "event_id")
    if ev.get("policy_version") != POLICY_VERSION:
        raise IntegrityError("H-177: TX_INTENT_EVENT_POLICY_MISMATCH")
    if ev.get("previous_event_digest") != intent["prev_head_digest"]:
        raise IntegrityError("H-177: TX_INTENT_EVENT_PREV_HEAD_MISMATCH")
    if ev.get("event_digest") != intent["new_head_digest"]:
        raise IntegrityError("H-177: TX_INTENT_EVENT_NEW_HEAD_MISMATCH")

    ev_copy = copy.deepcopy(ev)
    st_dig = ev_copy.pop("event_digest", None)
    if sha256_json(ev_copy) != st_dig:
        raise IntegrityError("H-177: TX_INTENT_EVENT_DIGEST_CORRUPT")
    ek = ev_copy.get("event_kind")
    if ek not in KNOWN_EVENT_KINDS:
        raise IntegrityError("H-177: TX_INTENT_UNKNOWN_EVENT_KIND")
    sig_hex = ev_copy.pop("actor_signature_ed25519", None)
    trust_store.verify_action_signature(
        operation=EVENT_KIND_TO_OP[ek],
        principal_id=ev_copy.get("actor_principal_id"),
        claimed_role=ev_copy.get("actor_role"),
        domain_tag=EVENT_SIGN_DOMAIN,
        signed_payload=ev_copy,
        signature_hex=sig_hex,
    )


# ---------------------------------------------------------------------------
# Monotonic Anti-Rollback Witness Service (P0-02 / 4.3 / H-174 / H-181)
# ---------------------------------------------------------------------------

class MonotonicEpochWitness:
    """
    Separate Ed25519-signed append-only monotonic epoch witness stored in a
    directory physically disjoint from the ledger/anchor root.
    - Records every `(anchor_path_key, registry_id, registry_epoch, entries_digest)`
      in a hash-chained JSONL seal log (`epoch_seal_chain.jsonl`).
    - Detects rollback to any older signed `anchor_registry.json`, equivocation at
      the same epoch, unwitnessed future epochs, and delete+reinit attacks (`H-174`).
    """

    def __init__(
        self,
        witness_dir: str,
        trust_store: AuthorityTrustStore,
        witness_signer: Optional[PrincipalSigner] = None,
        lock_timeout_sec: float = 5.0,
    ):
        self.witness_dir = assert_safe_path_no_symlinks(os.path.abspath(witness_dir), label="witness_dir")
        os.makedirs(self.witness_dir, exist_ok=True)
        self.chain_path = os.path.join(self.witness_dir, "epoch_seal_chain.jsonl")
        self.lock_path = self.chain_path + ".lock"
        self.trust_store = trust_store
        self.witness_signer = witness_signer
        self.lock_timeout_sec = lock_timeout_sec

    def _replay_chain_unlocked(self) -> Tuple[Dict[str, dict], int, str]:
        assert_safe_path_no_symlinks(self.chain_path, self.witness_dir, "witness_chain_path")
        tips: Dict[str, dict] = {}
        if not os.path.exists(self.chain_path):
            return tips, 0, "GENESIS"
        with open(self.chain_path, "rb") as f:
            raw = f.read()
        if not raw:
            return tips, 0, "GENESIS"

        prev_seal = "GENESIS"
        lines = raw.splitlines(keepends=True)
        for seq, raw_line in enumerate(lines, start=1):
            if not raw_line.endswith(b"\n"):
                raise IntegrityError(f"WITNESS_CHAIN_MISSING_NEWLINE line={seq}")
            s = raw_line.decode("utf-8").strip()
            if not s:
                raise IntegrityError(f"WITNESS_CHAIN_EMPTY_LINE line={seq}")
            try:
                rec = json.loads(s)
            except json.JSONDecodeError as exc:
                raise IntegrityError(f"WITNESS_CHAIN_CORRUPT_JSON line={seq}") from exc

            if not isinstance(rec, dict) or set(rec.keys()) != WITNESS_SEAL_KEYS:
                raise IntegrityError("WITNESS_SEAL_SCHEMA_KEYS_INVALID")
            if rec["schema"] != WITNESS_SEAL_SCHEMA or rec["policy_version"] != POLICY_VERSION:
                raise IntegrityError("WITNESS_SEAL_SCHEMA_OR_POLICY_MISMATCH")
            if rec["seal_seq"] != seq or rec["prev_seal_digest"] != prev_seal:
                raise IntegrityError("WITNESS_SEAL_SEQUENCE_BROKEN")
            validate_identifier(rec["registry_id"], "registry_id")
            if not is_pos_int(rec["registry_epoch"]) or not is_hex64(rec["entries_digest"]):
                raise IntegrityError("WITNESS_SEAL_EPOCH_OR_DIGEST_INVALID")
            akey = rec["anchor_path_key"]
            if not isinstance(akey, str) or not os.path.isabs(akey):
                raise IntegrityError("WITNESS_SEAL_ANCHOR_KEY_INVALID")

            d = copy.deepcopy(rec)
            s_dig = d.pop("seal_digest", None)
            if not is_hex64(s_dig) or sha256_json(d) != s_dig:
                raise IntegrityError("WITNESS_SEAL_DIGEST_MISMATCH")
            sig_hex = d.pop("witness_signature_ed25519", None)
            self.trust_store.verify_action_signature(
                operation="SEAL_ANCHOR_EPOCH",
                principal_id=rec["witness_principal_id"],
                claimed_role=rec["witness_role"],
                domain_tag=WITNESS_SIGN_DOMAIN,
                signed_payload=d,
                signature_hex=sig_hex,
            )

            cur_tip = tips.get(akey)
            if cur_tip is None:
                if rec["registry_epoch"] != 1 or rec["prev_entries_digest"] != "GENESIS":
                    raise IntegrityError("WITNESS_FIRST_SEAL_MUST_BE_EPOCH_1_GENESIS")
            else:
                if rec["registry_id"] != cur_tip["registry_id"]:
                    raise IntegrityError("H-174: WITNESS_REGISTRY_ID_CHANGE_FORBIDDEN")
                if rec["registry_epoch"] != cur_tip["registry_epoch"] + 1:
                    raise IntegrityError("H-174: WITNESS_NON_CONSECUTIVE_EPOCH")
                if rec["prev_entries_digest"] != cur_tip["entries_digest"]:
                    raise IntegrityError("H-174: WITNESS_PREV_DIGEST_CHAIN_BROKEN")

            tips[akey] = rec
            prev_seal = s_dig

        return tips, len(lines), prev_seal

    def get_tip(self, anchor_path_key: str) -> Optional[dict]:
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            tips, _, _ = self._replay_chain_unlocked()
            t = tips.get(anchor_path_key)
            return copy.deepcopy(t) if t is not None else None

    def seal_epoch(
        self,
        anchor_path_key: str,
        registry_id: str,
        registry_epoch: int,
        prev_entries_digest: str,
        entries_digest: str,
    ) -> dict:
        if self.witness_signer is None:
            raise AdjudicationError("WITNESS_SIGNER_REQUIRED_FOR_EPOCH_SEAL")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            tips, seq_count, last_seal_dig = self._replay_chain_unlocked()
            cur_tip = tips.get(anchor_path_key)
            if cur_tip is not None:
                if cur_tip["registry_id"] != registry_id:
                    raise IntegrityError("H-174: ANCHOR_REINIT_ROLLBACK_DETECTED_BY_WITNESS")
                # Idempotent check for anchor commit intent crash reconciliation
                if (
                    cur_tip["registry_epoch"] == registry_epoch
                    and cur_tip["entries_digest"] == entries_digest
                    and cur_tip["prev_entries_digest"] == prev_entries_digest
                ):
                    return copy.deepcopy(cur_tip)
                if registry_epoch != cur_tip["registry_epoch"] + 1:
                    raise IntegrityError(
                        f"H-174: WITNESS_REJECTED_NON_MONOTONIC_EPOCH ({cur_tip['registry_epoch']} -> {registry_epoch})"
                    )
                if prev_entries_digest != cur_tip["entries_digest"]:
                    raise IntegrityError("H-174: WITNESS_REJECTED_DIVERGENT_PREV_DIGEST")
            else:
                if registry_epoch != 1 or prev_entries_digest != "GENESIS":
                    raise IntegrityError("H-174: WITNESS_INITIAL_SEAL_REQUIRES_EPOCH_1_GENESIS")

            core = {
                "schema": WITNESS_SEAL_SCHEMA,
                "policy_version": POLICY_VERSION,
                "seal_seq": seq_count + 1,
                "prev_seal_digest": last_seal_dig,
                "anchor_path_key": anchor_path_key,
                "registry_id": registry_id,
                "registry_epoch": registry_epoch,
                "prev_entries_digest": prev_entries_digest,
                "entries_digest": entries_digest,
                "witness_principal_id": self.witness_signer.principal_id,
                "witness_role": self.witness_signer.role,
            }
            sig = self.witness_signer.sign_obj(WITNESS_SIGN_DOMAIN, core)
            self.trust_store.verify_action_signature(
                operation="SEAL_ANCHOR_EPOCH",
                principal_id=self.witness_signer.principal_id,
                claimed_role=self.witness_signer.role,
                domain_tag=WITNESS_SIGN_DOMAIN,
                signed_payload=core,
                signature_hex=sig,
            )
            rec = {**core, "witness_signature_ed25519": sig}
            rec["seal_digest"] = sha256_json(rec)
            write_append_fsync(self.chain_path, (canonical_json(rec) + "\n").encode("utf-8"), op_tag="witness.write")
            return rec

    def verify_anchor_freshness(
        self,
        anchor_path_key: str,
        registry_id: str,
        registry_epoch: int,
        entries_digest: str,
    ) -> dict:
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            tips, _, _ = self._replay_chain_unlocked()
            tip = tips.get(anchor_path_key)
            if tip is None:
                raise IntegrityError("H-174: ANCHOR_NOT_SEALED_IN_WITNESS")
            if tip["registry_id"] != registry_id:
                raise IntegrityError("H-174: ANCHOR_REGISTRY_ID_ROLLBACK_OR_REINIT_DETECTED")
            if registry_epoch < tip["registry_epoch"]:
                raise IntegrityError(
                    f"H-174: ANCHOR_ROLLBACK_DETECTED (anchor_epoch={registry_epoch} < witness_epoch={tip['registry_epoch']})"
                )
            if registry_epoch > tip["registry_epoch"]:
                raise IntegrityError(
                    f"H-174: UNWITNESSED_ANCHOR_EPOCH (anchor_epoch={registry_epoch} > witness_epoch={tip['registry_epoch']})"
                )
            if entries_digest != tip["entries_digest"]:
                raise IntegrityError("H-174: ANCHOR_EQUIVOCATION_DIGEST_MISMATCH")
            return copy.deepcopy(tip)


# ---------------------------------------------------------------------------
# Self-Verifying Signed Anchor Authority Service (P0-02, P0-03, P1-04, P1-08)
# ---------------------------------------------------------------------------

class AnchorAuthorityService:
    """
    Ed25519-signed Anchor Registry backed by `MonotonicEpochWitness`:
      - Every load verifies root schema, Ed25519 signature, ALL entries (H-166),
        and monotonic freshness against `MonotonicEpochWitness` (P0-02 / H-174).
      - Never implicitly creates a registry on mutation (P1-08 / H-181).
      - `commit_head_advance()` independently reads and replays the ledger from
        disk, verifying Ed25519 event signatures, digests, prefix continuity,
        and M1/M4 semantics inside the authority boundary (P0-03 / H-175).
    """

    def __init__(
        self,
        registry_path: str,
        trust_store: AuthorityTrustStore,
        epoch_witness: MonotonicEpochWitness,
        authority_signer: Optional[PrincipalSigner] = None,
        allowed_root: Optional[str] = None,
        lock_timeout_sec: float = 5.0,
    ):
        self.registry_path = assert_safe_path_no_symlinks(
            os.path.abspath(registry_path), allowed_root, "anchor_registry_path"
        )
        base_for_disjoint = allowed_root if allowed_root is not None else os.path.dirname(self.registry_path)
        assert_disjoint_directories(
            epoch_witness.witness_dir,
            base_for_disjoint,
            "witness_dir",
            "anchor_or_allowed_root",
        )
        self.lock_path = self.registry_path + ".lock"
        self.commit_intent_path = self.registry_path + ".commit_intent.json"
        self.trust_store = trust_store
        self.epoch_witness = epoch_witness
        self.authority_signer = authority_signer
        self.allowed_root = allowed_root
        self.lock_timeout_sec = lock_timeout_sec
        self._anchor_key = os.path.normcase(self.registry_path) if os.name == "nt" else self.registry_path

    def _canon_key(self, ledger_path: str) -> str:
        norm = assert_safe_path_no_symlinks(os.path.abspath(ledger_path), self.allowed_root, "ledger_path")
        return os.path.normcase(norm) if os.name == "nt" else norm

    def _sign_registry_doc(
        self,
        registry_id: str,
        registry_epoch: int,
        previous_entries_digest: str,
        entries: Dict[str, dict],
    ) -> dict:
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        core = {
            "schema": ANCHOR_SCHEMA,
            "policy_version": POLICY_VERSION,
            "registry_id": registry_id,
            "trust_store_digest": self.trust_store.trust_store_digest(),
            "deployment_scope": ANCHOR_DEPLOYMENT_SCOPE,
            "registry_epoch": registry_epoch,
            "previous_entries_digest": previous_entries_digest,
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
        self.trust_store.verify_action_signature(
            operation="SIGN_ANCHOR_REGISTRY",
            principal_id=self.authority_signer.principal_id,
            claimed_role=self.authority_signer.role,
            domain_tag=ANCHOR_SIGN_DOMAIN,
            signed_payload=signed_body,
            signature_hex=sig,
        )
        return {**signed_body, "authority_signature_ed25519": sig}

    def _verify_doc_structure_and_sig(self, doc: object) -> dict:
        if not isinstance(doc, dict) or set(doc.keys()) != ANCHOR_ROOT_KEYS:
            raise IntegrityError("H-166: ANCHOR_ROOT_SCHEMA_INVALID")
        if doc["schema"] != ANCHOR_SCHEMA or doc["policy_version"] != POLICY_VERSION:
            raise IntegrityError("H-166: ANCHOR_SCHEMA_OR_POLICY_MISMATCH")
        validate_identifier(doc["registry_id"], "registry_id")
        if doc["trust_store_digest"] != self.trust_store.trust_store_digest():
            raise IntegrityError("H-166: ANCHOR_TRUST_STORE_DIGEST_MISMATCH")
        if doc["deployment_scope"] != ANCHOR_DEPLOYMENT_SCOPE:
            raise IntegrityError("H-166: ANCHOR_DEPLOYMENT_SCOPE_MISMATCH")
        if not is_pos_int(doc["registry_epoch"]):
            raise IntegrityError("H-166: INVALID_REGISTRY_EPOCH")
        if doc["registry_epoch"] == 1:
            if doc["previous_entries_digest"] != "GENESIS":
                raise IntegrityError("ANCHOR_EPOCH_1_REQUIRES_GENESIS_PREV_DIGEST")
        elif not is_hex64(doc["previous_entries_digest"]):
            raise IntegrityError("ANCHOR_INVALID_PREVIOUS_ENTRIES_DIGEST")

        entries = doc["entries"]
        if not isinstance(entries, dict):
            raise IntegrityError("H-166: ANCHOR_ENTRIES_MUST_BE_DICT")

        core = {
            "schema": doc["schema"],
            "policy_version": doc["policy_version"],
            "registry_id": doc["registry_id"],
            "trust_store_digest": doc["trust_store_digest"],
            "deployment_scope": doc["deployment_scope"],
            "registry_epoch": doc["registry_epoch"],
            "previous_entries_digest": doc["previous_entries_digest"],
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

        for lkey, entry in entries.items():
            if not isinstance(lkey, str) or not lkey or "\x00" in lkey or not os.path.isabs(lkey):
                raise IntegrityError(f"H-166: INVALID_ANCHOR_ENTRY_PATH_KEY ({lkey!r})")
            validate_anchor_entry_v0617(entry, lkey)
        return doc

    def initialize_empty_registry(self, registry_id: Optional[str] = None) -> dict:
        """
        P1-08 / H-181: Explicit controlled provisioning of epoch 1.
        Fails closed if `registry_path` already exists OR if `MonotonicEpochWitness`
        has ever sealed an epoch for this anchor path (blocking delete+reinit rollback!).
        """
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        rid = validate_identifier(registry_id or f"anc-{uuid.uuid4().hex[:16]}", "registry_id")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if os.path.lexists(self.commit_intent_path):
                raise IntegrityError("INCOMPLETE_ANCHOR_COMMIT_INTENT_PRESENT")
            if os.path.exists(self.registry_path):
                raise IntegrityError("ANCHOR_REGISTRY_ALREADY_EXISTS")
            if self.epoch_witness.get_tip(self._anchor_key) is not None:
                raise IntegrityError("H-174: ANCHOR_REINIT_ROLLBACK_DETECTED_BY_WITNESS")

            doc = self._sign_registry_doc(
                registry_id=rid,
                registry_epoch=1,
                previous_entries_digest="GENESIS",
                entries={},
            )
            intent = {
                "schema": ANCHOR_COMMIT_INTENT_SCHEMA,
                "policy_version": POLICY_VERSION,
                "registry_id": rid,
                "prev_epoch": 0,
                "next_epoch": 1,
                "prev_entries_digest": "GENESIS",
                "new_entries_digest": doc["entries_digest"],
                "signed_doc": doc,
            }
            write_atomic_exclusive_link(self.commit_intent_path, canonical_bytes(intent), op_tag="anchor.intent")
            self.epoch_witness.seal_epoch(
                anchor_path_key=self._anchor_key,
                registry_id=rid,
                registry_epoch=1,
                prev_entries_digest="GENESIS",
                entries_digest=doc["entries_digest"],
            )
            _fault_point("anchor.flow", "AFTER_FSYNC_BEFORE_ANCHOR")
            write_atomic_exclusive_link(self.registry_path, canonical_bytes(doc), op_tag="anchor.write")
            unlink_and_sync(self.commit_intent_path, op_tag="anchor.cleanup")
            return doc

    def reconcile_in_flight_anchor_commit(self) -> dict:
        """Reconciles an interrupted anchor + witness two-step commit deterministically."""
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if not os.path.lexists(self.commit_intent_path):
                return {"status": "NO_IN_FLIGHT_ANCHOR_COMMIT"}
            intent = load_json_fail_closed(self.commit_intent_path, "CORRUPT_ANCHOR_COMMIT_INTENT_JSON")
            if not isinstance(intent, dict) or set(intent.keys()) != ANCHOR_COMMIT_INTENT_KEYS:
                raise IntegrityError("CORRUPT_ANCHOR_COMMIT_INTENT_KEYS")
            if intent["schema"] != ANCHOR_COMMIT_INTENT_SCHEMA or intent["policy_version"] != POLICY_VERSION:
                raise IntegrityError("CORRUPT_ANCHOR_COMMIT_INTENT_SCHEMA")
            new_doc = self._verify_doc_structure_and_sig(intent["signed_doc"])
            if (
                new_doc["registry_id"] != intent["registry_id"]
                or new_doc["registry_epoch"] != intent["next_epoch"]
                or new_doc["previous_entries_digest"] != intent["prev_entries_digest"]
                or new_doc["entries_digest"] != intent["new_entries_digest"]
            ):
                raise IntegrityError("ANCHOR_COMMIT_INTENT_DOC_MISMATCH")

            tip = self.epoch_witness.get_tip(self._anchor_key)
            # Case 1: Witness never sealed `next_epoch` yet -> safe rollback if disk still at `prev_epoch`
            if tip is None and intent["prev_epoch"] == 0 and not os.path.exists(self.registry_path):
                unlink_and_sync(self.commit_intent_path)
                return {"status": "ROLLED_BACK_UNSEALED_INIT_INTENT"}
            if tip is not None and tip["registry_epoch"] == intent["prev_epoch"] and tip["entries_digest"] == intent["prev_entries_digest"]:
                if os.path.exists(self.registry_path):
                    cur_doc = self._verify_doc_structure_and_sig(
                        load_json_fail_closed(self.registry_path, "H-166: ANCHOR_CORRUPT_JSON")
                    )
                    if cur_doc["registry_epoch"] == intent["prev_epoch"] and cur_doc["entries_digest"] == intent["prev_entries_digest"]:
                        unlink_and_sync(self.commit_intent_path)
                        return {"status": "ROLLED_BACK_UNSEALED_ANCHOR_INTENT", "epoch": cur_doc["registry_epoch"]}

            # Case 2: Witness HAS sealed `next_epoch` -> ensure `registry_path` has `new_doc` and clear intent
            if (
                tip is not None
                and tip["registry_id"] == intent["registry_id"]
                and tip["registry_epoch"] == intent["next_epoch"]
                and tip["entries_digest"] == intent["new_entries_digest"]
            ):
                write_atomic_replace(self.registry_path, canonical_bytes(new_doc))
                unlink_and_sync(self.commit_intent_path)
                return {"status": "COMMITTED_SEALED_ANCHOR_INTENT", "epoch": new_doc["registry_epoch"]}

            raise IntegrityError("ANCHOR_COMMIT_INTENT_DIVERGENT_FAIL_CLOSED")

    def load_verified_unlocked(self) -> dict:
        """H-166 & H-174: Validates root schema, Ed25519 signature, ALL entries, AND witness anti-rollback."""
        if os.path.lexists(self.commit_intent_path):
            raise IntegrityError("INCOMPLETE_ANCHOR_COMMIT_INTENT_FAIL_CLOSED")
        if not os.path.exists(self.registry_path):
            raise IntegrityError("H-181: ANCHOR_UNAVAILABLE_FAIL_CLOSED")
        assert_safe_path_no_symlinks(self.registry_path, self.allowed_root, "anchor_registry_path")
        raw_doc = load_json_fail_closed(self.registry_path, "H-166: ANCHOR_CORRUPT_JSON")

        doc = self._verify_doc_structure_and_sig(raw_doc)
        self.epoch_witness.verify_anchor_freshness(
            anchor_path_key=self._anchor_key,
            registry_id=doc["registry_id"],
            registry_epoch=doc["registry_epoch"],
            entries_digest=doc["entries_digest"],
        )
        return doc

    def get_entry(self, ledger_path: str) -> Optional[dict]:
        key = self._canon_key(ledger_path)
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            doc = self.load_verified_unlocked()
            ent = doc["entries"].get(key)
            return copy.deepcopy(ent) if ent is not None else None

    def _mutate_under_lock(self, mutator_fn) -> dict:
        """
        P1-08 / H-181: Never implicitly recreates an empty registry!
        Requires an existing, witness-fresh, Ed25519-verified registry.
        """
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if not os.path.exists(self.registry_path):
                raise IntegrityError("H-181: ANCHOR_REGISTRY_MISSING_NO_IMPLICIT_RECREATION")
            doc = self.load_verified_unlocked()
            prev_epoch = doc["registry_epoch"]
            next_epoch = prev_epoch + 1
            prev_dig = doc["entries_digest"]
            rid = doc["registry_id"]
            entries = copy.deepcopy(doc["entries"])

            res, mutated = mutator_fn(entries)
            if not mutated:
                return res

            for lkey, ent in entries.items():
                validate_anchor_entry_v0617(ent, lkey)
            new_doc = self._sign_registry_doc(
                registry_id=rid,
                registry_epoch=next_epoch,
                previous_entries_digest=prev_dig,
                entries=entries,
            )
            intent = {
                "schema": ANCHOR_COMMIT_INTENT_SCHEMA,
                "policy_version": POLICY_VERSION,
                "registry_id": rid,
                "prev_epoch": prev_epoch,
                "next_epoch": next_epoch,
                "prev_entries_digest": prev_dig,
                "new_entries_digest": new_doc["entries_digest"],
                "signed_doc": new_doc,
            }
            write_atomic_exclusive_link(self.commit_intent_path, canonical_bytes(intent), op_tag="anchor.intent")
            self.epoch_witness.seal_epoch(
                anchor_path_key=self._anchor_key,
                registry_id=rid,
                registry_epoch=next_epoch,
                prev_entries_digest=prev_dig,
                entries_digest=new_doc["entries_digest"],
            )
            _fault_point("anchor.flow", "AFTER_FSYNC_BEFORE_ANCHOR")
            write_atomic_replace(self.registry_path, canonical_bytes(new_doc), op_tag="anchor.write")
            unlink_and_sync(self.commit_intent_path, op_tag="anchor.cleanup")
            return res

    def reserve_ledger(self, ledger_path: str, ledger_id: Optional[str] = None) -> dict:
        key = self._canon_key(ledger_path)
        lid = validate_identifier(ledger_id or f"led-{uuid.uuid4().hex[:12]}", "ledger_id")

        def mutate(entries: Dict[str, dict]) -> Tuple[dict, bool]:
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
                "superseded_from_status": None,
                "superseded_by_recovery_op_id": None,
            }
            entries[key] = ent
            return copy.deepcopy(ent), True

        return self._mutate_under_lock(mutate)

    def activate_reserved_ledger(self, ledger_path: str, empty_file_sha256: str) -> dict:
        key = self._canon_key(ledger_path)
        if empty_file_sha256 != sha256_bytes(b""):
            raise IntegrityError("ACTIVATE_REQUIRES_EMPTY_FILE_SHA256")

        def mutate(entries: Dict[str, dict]) -> Tuple[dict, bool]:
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
            return copy.deepcopy(nxt), True

        return self._mutate_under_lock(mutate)

    def commit_recovery_outcome(
        self,
        corrupt_path: str,
        recovered_path: str,
        manifest: dict,
        manifest_sha256: str,
        recovery_journal: dict,
    ) -> dict:
        """
        P1-04: Validates full operation lineage across `recovery_journal`, `manifest`,
        `src_ent`, `existing_rec`, and on-disk artifact hashes BEFORE updating anchor.
        """
        src_abs = assert_safe_path_no_symlinks(os.path.abspath(corrupt_path), self.allowed_root, "corrupt_path")
        rec_abs = assert_safe_path_no_symlinks(os.path.abspath(recovered_path), self.allowed_root, "recovered_path")
        src_key = self._canon_key(src_abs)
        rec_key = self._canon_key(rec_abs)

        calc_mf_dig = validate_manifest_v0617(manifest, rec_abs, self.allowed_root)
        if calc_mf_dig != manifest_sha256:
            raise IntegrityError("P1-04: MANIFEST_DIGEST_MISMATCH_ON_COMMIT")
        validate_recovery_journal_v0617(recovery_journal, rec_abs, self.allowed_root)

        # Cross-bind EVERY shared field between `recovery_journal` and `manifest` (P1-04)
        shared_keys = (
            "recovery_op_id",
            "source_ledger_id",
            "recovered_ledger_id",
            "original_path",
            "original_sha256",
            "original_retention_policy",
            "retention_waiver_reason",
            "quarantine_path",
            "quarantine_sha256",
            "recovered_path",
            "recovered_sha256",
            "last_valid_event_digest",
            "valid_events_recovered",
            "corrupt_tail_bytes_len",
            "tail_integrity_failed",
            "stop_reason",
        )
        for sk in shared_keys:
            if recovery_journal[sk] != manifest[sk]:
                raise IntegrityError(f"P1-04: JOURNAL_MANIFEST_LINEAGE_MISMATCH ({sk})")
        if recovery_journal["manifest_sha256"] != manifest_sha256:
            raise IntegrityError("P1-04: JOURNAL_MANIFEST_DIGEST_MISMATCH")

        # Verify on-disk artifacts directly inside the authority boundary
        if not os.path.isfile(manifest["quarantine_path"]) or sha256_file(manifest["quarantine_path"]) != manifest["quarantine_sha256"]:
            raise IntegrityError("P1-04: QUARANTINE_ARTIFACT_HASH_MISMATCH")
        if not os.path.isfile(rec_abs) or sha256_file(rec_abs) != manifest["recovered_sha256"]:
            raise IntegrityError("P1-04: RECOVERED_ARTIFACT_HASH_MISMATCH")
        proj_rec, _ = replay_v0617(rec_abs, self.trust_store)
        if proj_rec.head_digest() != manifest["last_valid_event_digest"] or len(proj_rec.events) != manifest["valid_events_recovered"]:
            raise IntegrityError("P1-04: RECOVERED_REPLAY_MISMATCH_AT_COMMIT")

        target_status = "PENDING" if manifest["tail_integrity_failed"] else "CLEAN_VERIFIED"

        def mutate(entries: Dict[str, dict]) -> Tuple[dict, bool]:
            src_ent = entries.get(src_key)
            if src_ent is None:
                raise IntegrityError("H-161: SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR")
            if src_ent["ledger_id"] != manifest["source_ledger_id"]:
                raise IntegrityError("P1-04: SOURCE_LEDGER_ID_MISMATCH")

            existing_rec = entries.get(rec_key)
            # Idempotent re-entry check when crash occurred after ANCHOR_COMMITTED
            if (
                existing_rec is not None
                and existing_rec.get("recovery_op_id") == manifest["recovery_op_id"]
                and existing_rec.get("manifest_sha256") == manifest_sha256
                and existing_rec.get("status") == target_status
                and src_ent["status"] == "QUARANTINED_SUPERSEDED"
                and src_ent["superseded_by_recovery_op_id"] == manifest["recovery_op_id"]
            ):
                return copy.deepcopy(existing_rec), False

            if existing_rec is not None and existing_rec["status"] != "RESERVED":
                raise IntegrityError("RECOVERED_PATH_ALREADY_COMMITTED_TO_DIFFERENT_OP")
            if existing_rec is not None and existing_rec["ledger_id"] != manifest["recovered_ledger_id"]:
                raise IntegrityError("P1-04: RESERVED_RECOVERED_LEDGER_ID_MISMATCH")

            # Verify source entry commitment matches recovered valid prefix (P0-01 / H-173)
            if src_ent["status"] not in WRITABLE_ANCHOR_STATUSES:
                raise IntegrityError(f"SOURCE_CANNOT_BE_QUARANTINED_FROM ({src_ent['status']})")
            if (
                src_ent["current_file_sha256"] != manifest["recovered_sha256"]
                or src_ent["current_head_digest"] != manifest["last_valid_event_digest"]
                or src_ent["current_event_count"] != manifest["valid_events_recovered"]
            ):
                raise IntegrityError("H-173: SOURCE_COMMITMENT_MISMATCH_AT_ANCHOR_COMMIT")

            cur_rec_st = existing_rec["status"] if existing_rec else None
            if (cur_rec_st, target_status) not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(f"NON_MONOTONIC_ANCHOR_TRANSITION ({cur_rec_st}->{target_status})")

            q_src = copy.deepcopy(src_ent)
            q_src["status"] = "QUARANTINED_SUPERSEDED"
            q_src["entry_epoch"] = src_ent["entry_epoch"] + 1
            q_src["superseded_from_status"] = src_ent["status"]
            q_src["superseded_by_recovery_op_id"] = manifest["recovery_op_id"]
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
                "superseded_from_status": None,
                "superseded_by_recovery_op_id": None,
            }
            entries[rec_key] = rec_ent
            return copy.deepcopy(rec_ent), True

        return self._mutate_under_lock(mutate)

    def commit_recovery_approval(
        self,
        recovered_path: str,
        manifest: dict,
        manifest_sha256: str,
        approval_record: dict,
    ) -> dict:
        """Verifies Ed25519 approval signature and manifest binding directly inside authority boundary."""
        rec_abs = assert_safe_path_no_symlinks(os.path.abspath(recovered_path), self.allowed_root, "recovered_path")
        key = self._canon_key(rec_abs)
        calc_mf_dig = validate_manifest_v0617(manifest, rec_abs, self.allowed_root)
        if calc_mf_dig != manifest_sha256 or not manifest["tail_integrity_failed"]:
            raise IntegrityError("INVALID_MANIFEST_FOR_APPROVAL_COMMIT")
        approval_digest = validate_approval_v0617(approval_record, manifest, manifest_sha256, self.trust_store)

        def mutate(entries: Dict[str, dict]) -> Tuple[dict, bool]:
            cur = entries.get(key)
            if cur is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            cur_st = cur["status"]
            if (cur_st, "APPROVED") not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(f"NON_MONOTONIC_ANCHOR_TRANSITION ({cur_st}->APPROVED)")
            if (
                cur["manifest_sha256"] != manifest_sha256
                or cur["snapshot_recovered_sha256"] != manifest["recovered_sha256"]
                or cur["recovery_op_id"] != manifest["recovery_op_id"]
                or cur["ledger_id"] != manifest["recovered_ledger_id"]
            ):
                raise IntegrityError("H-149: ANCHOR_LINEAGE_MISMATCH_ON_APPROVAL")
            if cur_st == "APPROVED":
                if cur["approval_digest"] != approval_digest:
                    raise IntegrityError("H-165: CONFLICTING_APPROVED_ANCHOR_DIGEST")
                return copy.deepcopy(cur), False
            nxt = copy.deepcopy(cur)
            nxt["status"] = "APPROVED"
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["approval_digest"] = approval_digest
            entries[key] = nxt
            return copy.deepcopy(nxt), True

        return self._mutate_under_lock(mutate)

    def commit_head_advance(
        self,
        ledger_path: str,
        expected_prev_head: str,
        expected_prev_count: int,
        expected_prev_file_sha: str,
        new_event: object,
        new_file_sha256: str,
    ) -> dict:
        """
        P0-03 & 4.1 (H-175): Self-verifying authority commit boundary.
        Independently validates `new_event` structure, SHA-256 `event_digest`,
        Ed25519 signature, role authorization, full disk `replay_v0617`, and
        byte-prefix continuity from `current_file_sha256` (and `snapshot_recovered_sha256`)
        BEFORE advancing the anchor head commitment.
        """
        led_abs = assert_safe_path_no_symlinks(os.path.abspath(ledger_path), self.allowed_root, "ledger_path")
        key = self._canon_key(led_abs)

        if not isinstance(new_event, dict):
            raise IntegrityError("H-175: COMMIT_EVENT_MUST_BE_DICT")
        _validate_head_vs_count(expected_prev_head, expected_prev_count, "commit.expected_prev")
        if not is_hex64(expected_prev_file_sha) or not is_hex64(new_file_sha256):
            raise IntegrityError("H-175: COMMIT_INVALID_FILE_SHA_HEX")

        # 1. Independently validate `new_event` digest & Ed25519 signature upfront!
        ev_copy = copy.deepcopy(new_event)
        ev_dig = ev_copy.pop("event_digest", None)
        if not is_hex64(ev_dig) or sha256_json(ev_copy) != ev_dig:
            raise IntegrityError("H-175: COMMIT_BAD_EVENT_DIGEST")
        if ev_copy.get("previous_event_digest") != expected_prev_head:
            raise IntegrityError("H-175: COMMIT_EVENT_DOES_NOT_EXTEND_EXPECTED_HEAD")
        if ev_copy.get("policy_version") != POLICY_VERSION:
            raise IntegrityError("H-175: COMMIT_EVENT_POLICY_VERSION_MISMATCH")
        ek = ev_copy.get("event_kind")
        if ek not in KNOWN_EVENT_KINDS:
            raise IntegrityError("H-175: COMMIT_UNKNOWN_EVENT_KIND")
        sig_hex = ev_copy.pop("actor_signature_ed25519", None)
        self.trust_store.verify_action_signature(
            operation=EVENT_KIND_TO_OP[ek],
            principal_id=ev_copy.get("actor_principal_id"),
            claimed_role=ev_copy.get("actor_role"),
            domain_tag=EVENT_SIGN_DOMAIN,
            signed_payload=ev_copy,
            signature_hex=sig_hex,
        )

        # 2. Independently read & semantically replay `led_abs` from disk!
        if not os.path.isfile(led_abs):
            raise IntegrityError("H-175: COMMIT_LEDGER_FILE_MISSING")
        proj_disk, raw_bytes = replay_v0617(led_abs, self.trust_store)
        disk_sha = sha256_bytes(raw_bytes)
        lines = raw_bytes.splitlines(keepends=True)
        if disk_sha != new_file_sha256:
            raise IntegrityError("H-175: COMMIT_DISK_SHA_MISMATCH")
        if len(lines) != expected_prev_count + 1 or len(proj_disk.events) != expected_prev_count + 1:
            raise IntegrityError("H-175: COMMIT_DISK_EVENT_COUNT_MISMATCH")
        prefix_bytes = b"".join(lines[:expected_prev_count])
        if sha256_bytes(prefix_bytes) != expected_prev_file_sha:
            raise IntegrityError("H-175: COMMIT_DISK_PREFIX_SHA_MISMATCH")
        head_before = "GENESIS" if expected_prev_count == 0 else proj_disk.events[expected_prev_count - 1]["event_digest"]
        if head_before != expected_prev_head:
            raise IntegrityError("H-175: COMMIT_DISK_PREV_HEAD_MISMATCH")
        if canonical_bytes(proj_disk.events[-1]) != canonical_bytes(new_event):
            raise IntegrityError("H-175: COMMIT_DISK_TAIL_EVENT_MISMATCH")

        def mutate(entries: Dict[str, dict]) -> Tuple[dict, bool]:
            cur = entries.get(key)
            if cur is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            if cur["status"] not in WRITABLE_ANCHOR_STATUSES:
                raise IntegrityError(f"ANCHOR_STATE_NOT_WRITABLE ({cur['status']})")
            if cur["status"] in {"CLEAN_VERIFIED", "APPROVED"}:
                snap_n = cur["snapshot_event_count"]
                if len(lines) < snap_n or sha256_bytes(b"".join(lines[:snap_n])) != cur["snapshot_recovered_sha256"]:
                    raise IntegrityError("H-175: COMMIT_SNAPSHOT_PREFIX_VIOLATION")

            # Idempotent re-entry check (already verified against disk above!)
            if (
                cur["current_head_digest"] == ev_dig
                and cur["current_event_count"] == expected_prev_count + 1
                and cur["current_file_sha256"] == disk_sha
            ):
                return copy.deepcopy(cur), False

            if (
                cur["current_head_digest"] != expected_prev_head
                or cur["current_event_count"] != expected_prev_count
                or cur["current_file_sha256"] != expected_prev_file_sha
            ):
                raise IntegrityError("H-167/H-175: ANCHOR_HEAD_PRECONDITION_MISMATCH")

            nxt = copy.deepcopy(cur)
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["current_head_digest"] = ev_dig
            nxt["current_event_count"] = expected_prev_count + 1
            nxt["current_file_sha256"] = disk_sha
            entries[key] = nxt
            return copy.deepcopy(nxt), True

        return self._mutate_under_lock(mutate)


# ---------------------------------------------------------------------------
# Ledger Lifecycle Provisioning Helpers
# ---------------------------------------------------------------------------

def reserve_new_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
    ledger_id: Optional[str] = None,
) -> dict:
    norm = assert_safe_path_no_symlinks(os.path.abspath(ledger_path), anchor_service.allowed_root, "ledger_path")
    for p in (norm, *all_sidecar_paths(norm)):
        if os.path.lexists(p):
            raise IntegrityError(f"LEDGER_PATH_NOT_CLEAN ({p})")
    return anchor_service.reserve_ledger(norm, ledger_id=ledger_id)


def activate_reserved_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
) -> dict:
    norm = assert_safe_path_no_symlinks(os.path.abspath(ledger_path), anchor_service.allowed_root, "ledger_path")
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
    ledger_id: Optional[str] = None,
) -> dict:
    reserve_new_ledger(ledger_path, anchor_service, ledger_id=ledger_id)
    return activate_reserved_ledger(ledger_path, anchor_service)


# ---------------------------------------------------------------------------
# Phase-Verified Quarantine & Prefix Recovery (P0-01, P1-03, P1-04, H-173, H-179)
# ---------------------------------------------------------------------------

def _validate_source_before_fresh_recovery(
    src_abs: str,
    src_entry: dict,
    rec_bytes: bytes,
    rec_sha: str,
    expected_prev: str,
    valid_count: int,
    tail_failed: bool,
    orig_sha: str,
    anchor_service: AnchorAuthorityService,
) -> None:
    """
    P0-01 / H-173: Full source authorization, sidecar coherence, and current-anchor
    commitment check BEFORE publishing `.recovery_op.json` or any recovery artifact.
    """
    st = src_entry["status"]
    if st == "QUARANTINED_SUPERSEDED":
        raise IntegrityError("SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED")
    if st not in WRITABLE_ANCHOR_STATUSES:
        raise IntegrityError(f"H-173: SOURCE_STATE_NOT_RECOVERABLE ({st})")

    if os.path.lexists(recovery_op_journal_path(src_abs)) or os.path.lexists(approval_op_journal_path(src_abs)):
        raise IntegrityError("H-173: SOURCE_HAS_INCOMPLETE_RECOVERY_OR_APPROVAL_JOURNAL")

    tx_src = tx_intent_journal_path(src_abs)
    if os.path.lexists(tx_src):
        if not tail_failed:
            raise IntegrityError("H-173: CLEAN_SOURCE_HAS_UNRECONCILED_TX_INTENT")
        tx_doc = load_json_fail_closed(tx_src, "H-173: CORRUPT_SOURCE_TX_INTENT_JSON")
        validate_tx_intent_v0617(tx_doc, anchor_service.trust_store)
        if (
            tx_doc["ledger_id"] != src_entry["ledger_id"]
            or tx_doc["prev_file_sha256"] != src_entry["current_file_sha256"]
            or tx_doc["prev_head_digest"] != src_entry["current_head_digest"]
            or tx_doc["prev_event_count"] != src_entry["current_event_count"]
        ):
            raise IntegrityError("H-173: SOURCE_TX_INTENT_MISMATCHES_ANCHOR")

    mk_p, mf_p, ap_p = pending_marker_path(src_abs), manifest_sidecar_path(src_abs), approval_record_path(src_abs)
    mk_ex, mf_ex, ap_ex = os.path.lexists(mk_p), os.path.lexists(mf_p), os.path.lexists(ap_p)

    if st == "REGISTERED_CLEAN":
        if mk_ex or mf_ex or ap_ex:
            raise IntegrityError("H-173: SOURCE_UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN")
    elif st == "CLEAN_VERIFIED":
        if not mf_ex or mk_ex or ap_ex:
            raise IntegrityError("H-173: SOURCE_CLEAN_VERIFIED_SIDECAR_INCONSISTENT")
        mf_s = load_json_fail_closed(mf_p, "H-173: CORRUPT_SOURCE_MANIFEST_JSON")
        mf_s_dig = validate_manifest_v0617(mf_s, src_abs, anchor_service.allowed_root)
        if mf_s_dig != src_entry["manifest_sha256"] or mf_s["tail_integrity_failed"]:
            raise IntegrityError("H-173: SOURCE_CLEAN_VERIFIED_MANIFEST_MISMATCH")
    elif st == "APPROVED":
        if not mf_ex or mk_ex or not ap_ex:
            raise IntegrityError("H-173: SOURCE_APPROVED_SIDECAR_INCONSISTENT")
        mf_s = load_json_fail_closed(mf_p, "H-173: CORRUPT_SOURCE_MANIFEST_JSON")
        mf_s_dig = validate_manifest_v0617(mf_s, src_abs, anchor_service.allowed_root)
        if mf_s_dig != src_entry["manifest_sha256"] or not mf_s["tail_integrity_failed"]:
            raise IntegrityError("H-173: SOURCE_APPROVED_MANIFEST_MISMATCH")
        ap_s = load_json_fail_closed(ap_p, "H-173: CORRUPT_SOURCE_APPROVAL_JSON")
        ap_s_dig = validate_approval_v0617(ap_s, mf_s, mf_s_dig, anchor_service.trust_store)
        if ap_s_dig != src_entry["approval_digest"]:
            raise IntegrityError("H-173: SOURCE_APPROVED_DIGEST_MISMATCH")

    # Critical P0-01 / H-173 check: extracted valid prefix MUST equal source anchor's committed state!
    if (
        rec_sha != src_entry["current_file_sha256"]
        or expected_prev != src_entry["current_head_digest"]
        or valid_count != src_entry["current_event_count"]
    ):
        raise IntegrityError("H-173: SOURCE_LEDGER_DIVERGED_FROM_ANCHOR_COMMITMENT")

    if not tail_failed and orig_sha != src_entry["current_file_sha256"]:
        raise IntegrityError("H-173: CLEAN_SOURCE_SHA_MISMATCH")

    if st in {"CLEAN_VERIFIED", "APPROVED"}:
        snap_n = src_entry["snapshot_event_count"]
        rec_lines = rec_bytes.splitlines(keepends=True)
        if len(rec_lines) < snap_n or sha256_bytes(b"".join(rec_lines[:snap_n])) != src_entry["snapshot_recovered_sha256"]:
            raise IntegrityError("H-173: SOURCE_SNAPSHOT_PREFIX_CORRUPTED")


def _extract_semantic_prefix(orig_bytes: bytes, trust_store: AuthorityTrustStore) -> Tuple[bytes, str, int, Optional[str], int]:
    """
    Extracts the maximal semantically valid, `\n`-terminated prefix from `orig_bytes`.
    Any line missing trailing `\n`, blank line, invalid JSON, bad signature, or
    semantic violation terminates the valid prefix and classifies the remainder as tail failure.
    """
    proj = ProjectionV0617()
    expected_prev = "GENESIS"
    valid_lines: List[bytes] = []
    stop_reason: Optional[str] = None
    corrupt_tail_len = 0
    lines = orig_bytes.splitlines(keepends=True)
    for idx, raw_line in enumerate(lines):
        try:
            if not raw_line.endswith(b"\n"):
                raise IntegrityError(f"TRUNCATED_LINE_MISSING_NEWLINE line={idx + 1}")
            s = raw_line.decode("utf-8").strip()
            if not s:
                raise IntegrityError(f"EMPTY_LINE_IN_SOURCE line={idx + 1}")
            ev = json.loads(s)
            cand = copy.deepcopy(proj)
            expected_prev = apply_event_semantic(cand, ev, expected_prev, trust_store)
            proj = cand
            valid_lines.append(raw_line)
        except Exception as exc:
            stop_reason = f"{type(exc).__name__}: {exc}"
            tail_slice = b"".join(lines[idx:])
            corrupt_tail_len = len(tail_slice) if tail_slice else 1
            break
    rec_bytes = b"".join(valid_lines)
    return rec_bytes, expected_prev, len(valid_lines), stop_reason, corrupt_tail_len


def _determine_proven_recovery_phase_index(
    jdoc: dict,
    quar_abs: str,
    rec_abs: str,
    mf_p: str,
    mk_p: str,
    ap_p: str,
    mf_bytes_sha: str,
    anchor_service: AnchorAuthorityService,
) -> int:
    """
    P1-03 / H-179: Jointly verifies `.recovery_op.json` phase against the exact
    on-disk artifact vector and anchor state. Rejects any impossible combination
    and returns the proven completed phase index `0..len(phases)-1`.
    """
    if os.path.lexists(ap_p):
        raise IntegrityError("H-179: UNEXPECTED_APPROVAL_SIDECAR_DURING_RECOVERY")

    tail_failed = jdoc["tail_integrity_failed"]
    phases = RECOVERY_PHASES_TAIL_FAIL if tail_failed else RECOVERY_PHASES_CLEAN

    q_ex = os.path.lexists(quar_abs)
    r_ex = os.path.lexists(rec_abs)
    mf_ex = os.path.lexists(mf_p)
    mk_ex = os.path.lexists(mk_p)

    if q_ex:
        assert_safe_path_no_symlinks(quar_abs, anchor_service.allowed_root, "quarantine_path")
        if sha256_file(quar_abs) != jdoc["quarantine_sha256"]:
            raise IntegrityError("H-179: CONFLICTING_PARTIAL_QUARANTINE_FILE")
    if r_ex:
        assert_safe_path_no_symlinks(rec_abs, anchor_service.allowed_root, "recovered_path")
        if sha256_file(rec_abs) != jdoc["recovered_sha256"]:
            raise IntegrityError("H-179: CONFLICTING_PARTIAL_RECOVERED_FILE")
    if mf_ex:
        assert_safe_path_no_symlinks(mf_p, anchor_service.allowed_root, "manifest_sidecar")
        if sha256_file(mf_p) != mf_bytes_sha:
            raise IntegrityError("H-179: CONFLICTING_PARTIAL_MANIFEST_FILE")
    if mk_ex:
        if not tail_failed:
            raise IntegrityError("H-179: IMPOSSIBLE_PENDING_MARKER_ON_CLEAN_RECOVERY")
        assert_safe_path_no_symlinks(mk_p, anchor_service.allowed_root, "pending_marker")
        if read_marker_text_fail_closed(mk_p) != jdoc["manifest_sha256"]:
            raise IntegrityError("H-179: CONFLICTING_PARTIAL_MARKER_FILE")

    rec_ent = anchor_service.get_entry(rec_abs)
    src_ent = anchor_service.get_entry(jdoc["original_path"])
    if src_ent is None or src_ent["ledger_id"] != jdoc["source_ledger_id"]:
        raise IntegrityError("H-179: SOURCE_ANCHOR_MISSING_OR_ID_MISMATCH_ON_RESUME")

    exp_rec_status = "PENDING" if tail_failed else "CLEAN_VERIFIED"
    anchor_committed = (
        rec_ent is not None
        and rec_ent["status"] == exp_rec_status
        and rec_ent["recovery_op_id"] == jdoc["recovery_op_id"]
        and rec_ent["manifest_sha256"] == jdoc["manifest_sha256"]
        and src_ent["status"] == "QUARANTINED_SUPERSEDED"
        and src_ent["superseded_by_recovery_op_id"] == jdoc["recovery_op_id"]
    )
    if not anchor_committed:
        if rec_ent is not None and rec_ent["status"] != "RESERVED":
            raise IntegrityError("H-179: CONFLICTING_RECOVERED_ANCHOR_STATE")
        if src_ent["status"] == "QUARANTINED_SUPERSEDED":
            raise IntegrityError("H-179: PARTIAL_OR_FOREIGN_SOURCE_QUARANTINE_STATE")

    # Build ordered step booleans corresponding to `phases[1:]`
    steps = [q_ex, r_ex, mf_ex, mk_ex, anchor_committed] if tail_failed else [q_ex, r_ex, mf_ex, anchor_committed]

    # Enforce strict prefix-closed monotonicity: `1`s followed by `0`s with ZERO gaps!
    seen_false = False
    proven_idx = 0
    for flag in steps:
        if flag:
            if seen_false:
                raise IntegrityError(f"H-179: IMPOSSIBLE_RECOVERY_ARTIFACT_VECTOR ({steps})")
            proven_idx += 1
        else:
            seen_false = True

    declared_idx = phases.index(jdoc["phase"])
    # Declared journal phase can be `proven_idx` (normal) or `proven_idx - 1` (crash right after
    # artifact link/anchor commit and before updating `.recovery_op.json`), NEVER ahead of artifacts
    # and NEVER more than 1 step behind!
    if declared_idx > proven_idx or (proven_idx - declared_idx) > 1:
        raise IntegrityError(
            f"H-179: RECOVERY_JOURNAL_PHASE_ARTIFACT_MISMATCH (declared={jdoc['phase']}, proven={phases[proven_idx]})"
        )
    return proven_idx


def quarantine_and_recover_segment(
    corrupt_path: str,
    quarantine_path: str,
    recovered_path: str,
    anchor_service: AnchorAuthorityService,
    original_retention_policy: str = "REQUIRED",
    retention_waiver_reason: Optional[str] = None,
    recovered_ledger_id: Optional[str] = None,
) -> dict:
    """
    P0-01, P1-03, P1-04 (H-173, H-179): Phase-verified, crash-resumable forensic
    quarantine and semantic prefix recovery.
    """
    if original_retention_policy not in RETENTION_ENUM:
        raise IntegrityError("H-169: INVALID_RETENTION_POLICY")
    if original_retention_policy == "REQUIRED" and retention_waiver_reason is not None:
        raise IntegrityError("WAIVER_FORBIDDEN_WHEN_REQUIRED")
    if original_retention_policy == "NOT_RETAINED" and (not isinstance(retention_waiver_reason, str) or not retention_waiver_reason.strip()):
        raise IntegrityError("WAIVER_REQUIRED_WHEN_NOT_RETAINED")

    allowed = anchor_service.allowed_root
    src_abs = assert_safe_path_no_symlinks(os.path.abspath(corrupt_path), allowed, "corrupt_path")
    quar_abs = assert_safe_path_no_symlinks(os.path.abspath(quarantine_path), allowed, "quarantine_path")
    rec_abs = assert_safe_path_no_symlinks(os.path.abspath(recovered_path), allowed, "recovered_path")
    assert_distinct_paths([
        ("original_path", src_abs),
        ("quarantine_path", quar_abs),
        ("recovered_path", rec_abs),
    ])

    multi_lock = MultiKernelFileLock(
        [src_abs + ".lock", quar_abs + ".lock", rec_abs + ".lock"],
        anchor_service.lock_timeout_sec,
    )

    with multi_lock:
        src_entry = anchor_service.get_entry(src_abs)
        if src_entry is None:
            raise IntegrityError("H-161: SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR")
        if not os.path.isfile(src_abs):
            raise IntegrityError("SOURCE_LEDGER_FILE_MISSING")

        with open(src_abs, "rb") as f:
            orig_bytes = f.read()
        orig_sha = sha256_bytes(orig_bytes)

        rec_bytes, expected_prev, valid_count, stop_reason, corrupt_tail_len = _extract_semantic_prefix(
            orig_bytes, anchor_service.trust_store
        )
        rec_sha = sha256_bytes(rec_bytes)
        tail_failed = stop_reason is not None

        op_journal_p = recovery_op_journal_path(rec_abs)
        mf_p = manifest_sidecar_path(rec_abs)
        mk_p = pending_marker_path(rec_abs)
        ap_p = approval_record_path(rec_abs)

        if os.path.lexists(op_journal_p):
            assert_safe_path_no_symlinks(op_journal_p, allowed, "recovery_op_journal")
            jdoc = load_json_fail_closed(op_journal_p, "H-179: CORRUPT_RECOVERY_JOURNAL_JSON")
            validate_recovery_journal_v0617(jdoc, rec_abs, allowed)
            if (
                os.path.normcase(jdoc["original_path"]) != os.path.normcase(src_abs)
                or os.path.normcase(jdoc["quarantine_path"]) != os.path.normcase(quar_abs)
                or jdoc["original_sha256"] != orig_sha
                or jdoc["original_retention_policy"] != original_retention_policy
                or jdoc["retention_waiver_reason"] != retention_waiver_reason
                or jdoc["recovered_sha256"] != rec_sha
                or jdoc["last_valid_event_digest"] != expected_prev
                or jdoc["valid_events_recovered"] != valid_count
                or jdoc["tail_integrity_failed"] != tail_failed
            ):
                raise IntegrityError("H-168/H-179: CONFLICTING_RECOVERY_OPERATION_IN_PROGRESS")
            op_id = jdoc["recovery_op_id"]
            rec_lid = jdoc["recovered_ledger_id"]
        else:
            # Check idempotent completion retry ONLY if crash occurred during `DURING_JOURNAL_CLEANUP`
            # (after `op_journal_p` was unlinked) for THIS EXACT `(src_abs, quar_abs, rec_abs)` triple.
            existing_rec_ent = anchor_service.get_entry(rec_abs)
            if (
                src_entry["status"] == "QUARANTINED_SUPERSEDED"
                and existing_rec_ent is not None
                and existing_rec_ent["recovery_op_id"] == src_entry["superseded_by_recovery_op_id"]
                and existing_rec_ent["status"] == ("PENDING" if tail_failed else "CLEAN_VERIFIED")
                and os.path.isfile(mf_p)
                and os.path.isfile(quar_abs)
                and os.path.isfile(rec_abs)
                and not os.path.lexists(ap_p)
                and (os.path.isfile(mk_p) if tail_failed else not os.path.lexists(mk_p))
            ):
                done_mf = load_json_fail_closed(mf_p, "H-169: CORRUPT_MANIFEST_JSON")
                done_dig = validate_manifest_v0617(done_mf, rec_abs, allowed)
                if (
                    done_dig == existing_rec_ent["manifest_sha256"]
                    and os.path.normcase(done_mf["original_path"]) == os.path.normcase(src_abs)
                    and os.path.normcase(done_mf["quarantine_path"]) == os.path.normcase(quar_abs)
                    and done_mf["original_sha256"] == orig_sha
                    and sha256_file(quar_abs) == orig_sha
                    and sha256_file(rec_abs) == rec_sha
                ):
                    if tail_failed:
                        if read_marker_text_fail_closed(mk_p) != done_dig:
                            raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH")
                    return done_mf

            # Fresh recovery: P0-01 / H-173 source verification against anchor BEFORE any write!
            _validate_source_before_fresh_recovery(
                src_abs=src_abs,
                src_entry=src_entry,
                rec_bytes=rec_bytes,
                rec_sha=rec_sha,
                expected_prev=expected_prev,
                valid_count=valid_count,
                tail_failed=tail_failed,
                orig_sha=orig_sha,
                anchor_service=anchor_service,
            )
            for artifact in (quar_abs, rec_abs, mf_p, mk_p, ap_p):
                if os.path.lexists(artifact):
                    raise IntegrityError(f"H-168: PREEXISTING_UNTRACKED_RECOVERY_ARTIFACT ({artifact})")
            if existing_rec_ent is not None and existing_rec_ent["status"] != "RESERVED":
                raise IntegrityError("RECOVERED_PATH_ALREADY_REGISTERED_ACTIVE")
            op_id = f"recop-{uuid.uuid4().hex[:16]}"
            rec_lid = validate_identifier(
                recovered_ledger_id or (existing_rec_ent["ledger_id"] if existing_rec_ent else f"led-{uuid.uuid4().hex[:12]}"),
                "recovered_ledger_id",
            )
            if rec_lid == src_entry["ledger_id"]:
                raise IntegrityError("RECOVERED_LEDGER_ID_MUST_DIFFER_FROM_SOURCE")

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
            "valid_events_recovered": valid_count,
            "corrupt_tail_bytes_len": corrupt_tail_len if tail_failed else 0,
            "verified_by_recovery_procedure": True,
            "tail_integrity_failed": tail_failed,
            "recovery_status": "RECOVERY_PENDING_ADJUDICATION" if tail_failed else "RECOVERY_VERIFIED",
            "stop_reason": stop_reason,
        }
        mf_digest = validate_manifest_v0617(manifest, rec_abs, allowed)
        mf_bytes = canonical_bytes(manifest)
        mf_bytes_sha = sha256_bytes(mf_bytes)

        if not os.path.lexists(op_journal_p):
            jdoc = {
                "schema": RECOVERY_OP_SCHEMA,
                "policy_version": POLICY_VERSION,
                "recovery_op_id": op_id,
                "source_ledger_id": src_entry["ledger_id"],
                "recovered_ledger_id": rec_lid,
                "original_path": src_abs,
                "original_sha256": orig_sha,
                "original_retention_policy": original_retention_policy,
                "retention_waiver_reason": retention_waiver_reason,
                "quarantine_path": quar_abs,
                "quarantine_sha256": orig_sha,
                "recovered_path": rec_abs,
                "recovered_sha256": rec_sha,
                "last_valid_event_digest": expected_prev,
                "valid_events_recovered": valid_count,
                "corrupt_tail_bytes_len": corrupt_tail_len if tail_failed else 0,
                "tail_integrity_failed": tail_failed,
                "stop_reason": stop_reason,
                "manifest_sha256": mf_digest,
                "phase": "STARTED",
            }
            validate_recovery_journal_v0617(jdoc, rec_abs, allowed)
            write_atomic_exclusive_link(op_journal_p, canonical_bytes(jdoc), op_tag="rec.journal_init")
            proven_idx = 0
        else:
            if jdoc["manifest_sha256"] != mf_digest:
                raise IntegrityError("H-179: RECOVERY_JOURNAL_MANIFEST_DIGEST_MISMATCH")
            proven_idx = _determine_proven_recovery_phase_index(
                jdoc, quar_abs, rec_abs, mf_p, mk_p, ap_p, mf_bytes_sha, anchor_service
            )
            phases = RECOVERY_PHASES_TAIL_FAIL if tail_failed else RECOVERY_PHASES_CLEAN
            # Sync journal phase forward by +1 if crash occurred right after an artifact write
            if jdoc["phase"] != phases[proven_idx]:
                jdoc["phase"] = phases[proven_idx]
                write_atomic_replace(op_journal_p, canonical_bytes(jdoc), op_tag="rec.journal_sync")

        # Execute strictly from `proven_idx` forward!
        # Step 1: QUARANTINE_PUBLISHED
        if proven_idx < 1:
            write_atomic_exclusive_link(quar_abs, orig_bytes, op_tag="rec.quarantine")
            if sha256_file(quar_abs) != orig_sha:
                raise IntegrityError("QUARANTINE_HASH_MISMATCH")
            jdoc["phase"] = "QUARANTINE_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc), op_tag="rec.journal_q")

        # Step 2: RECOVERED_PUBLISHED
        if proven_idx < 2:
            write_atomic_exclusive_link(rec_abs, rec_bytes, op_tag="rec.recovered")
            if sha256_file(rec_abs) != rec_sha:
                raise IntegrityError("RECOVERED_WRITE_VERIFY_MISMATCH")
            jdoc["phase"] = "RECOVERED_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc), op_tag="rec.journal_r")

        # Re-verify original unchanged under lock
        if sha256_file(src_abs) != orig_sha:
            raise IntegrityError("ORIGINAL_MODIFIED_DURING_RECOVERY")

        # Step 3: MANIFEST_PUBLISHED
        if proven_idx < 3:
            write_atomic_exclusive_link(mf_p, mf_bytes, op_tag="rec.manifest")
            jdoc["phase"] = "MANIFEST_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc), op_tag="rec.journal_mf")

        # Step 4 (tail_failed only): PENDING_PUBLISHED
        anchor_step_idx = 4 if tail_failed else 3
        if tail_failed and proven_idx < 4:
            write_atomic_exclusive_link(mk_p, mf_digest.encode("utf-8"), op_tag="rec.pending")
            jdoc["phase"] = "PENDING_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc), op_tag="rec.journal_mk")

        # Pre-anchor fault hook (`AFTER_FSYNC_BEFORE_ANCHOR`)
        if proven_idx <= anchor_step_idx:
            _fault_point("rec.flow", "AFTER_FSYNC_BEFORE_ANCHOR")

        # Step 5: ANCHOR_COMMITTED
        if proven_idx <= anchor_step_idx:
            anchor_service.commit_recovery_outcome(src_abs, rec_abs, manifest, mf_digest, jdoc)
            jdoc["phase"] = "ANCHOR_COMMITTED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc), op_tag="rec.journal_anc")

        # Finalize: clear `.recovery_op.json`
        unlink_and_sync(op_journal_p, op_tag="rec.cleanup")
        return manifest


# ---------------------------------------------------------------------------
# LedgerV0617 — Main Operational & Audit Class
# ---------------------------------------------------------------------------

class LedgerV0617:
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

    def _load_and_check_manifest_against_anchor(self, mf_path: str, anchor_entry: dict) -> Tuple[dict, str]:
        assert_safe_path_no_symlinks(mf_path, self.allowed_root, "manifest_sidecar")
        mf = load_json_fail_closed(mf_path, "H-169: CORRUPT_MANIFEST_JSON")
        mf_digest = validate_manifest_v0617(mf, self.persist_path, self.allowed_root)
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

    # -----------------------------------------------------------------------
    # P1-06 / H-182: Independent Read-Only Integrity Audit vs Write Gate
    # -----------------------------------------------------------------------

    def _audit_integrity_unlocked(self) -> Tuple[dict, ProjectionV0617, bytes, dict]:
        """
        P1-06 / H-182: Audits full cryptographic, replay, sidecar, snapshot, and
        journal integrity across ALL 6 anchor states (`RESERVED`, `REGISTERED_CLEAN`,
        `CLEAN_VERIFIED`, `PENDING`, `APPROVED`, `QUARANTINED_SUPERSEDED`),
        returning `(anchor_entry, projection, raw_bytes, report_dict)` WITHOUT
        conflating integrity verification with write authorization!
        """
        assert_safe_path_no_symlinks(self.persist_path, self.allowed_root, "persist_path")
        anchor_entry = self.anchor_service.get_entry(self.persist_path)
        if anchor_entry is None:
            raise IntegrityError("H-145: ANCHOR_ENTRY_MISSING_FOR_LEDGER")
        st = anchor_entry["status"]

        rec_op_p = recovery_op_journal_path(self.persist_path)
        ap_op_p = approval_op_journal_path(self.persist_path)
        tx_op_p = tx_intent_journal_path(self.persist_path)
        rec_op_ex = os.path.lexists(rec_op_p)
        ap_op_ex = os.path.lexists(ap_op_p)
        tx_op_ex = os.path.lexists(tx_op_p)

        # Validate any present operation journal with its closed schema validator!
        if rec_op_ex:
            validate_recovery_journal_v0617(
                load_json_fail_closed(rec_op_p, "H-179: CORRUPT_RECOVERY_JOURNAL_JSON"),
                self.persist_path,
                self.allowed_root,
            )
        if ap_op_ex:
            validate_approval_journal_v0617(
                load_json_fail_closed(ap_op_p, "H-180: CORRUPT_APPROVAL_JOURNAL_JSON")
            )
        if tx_op_ex:
            validate_tx_intent_v0617(
                load_json_fail_closed(tx_op_p, "H-177: CORRUPT_TX_INTENT_JSON"),
                self.trust_store,
            )

        mk_p = pending_marker_path(self.persist_path)
        mf_p = manifest_sidecar_path(self.persist_path)
        ap_p = approval_record_path(self.persist_path)
        mk_ex, mf_ex, ap_ex = os.path.lexists(mk_p), os.path.lexists(mf_p), os.path.lexists(ap_p)

        in_flight_journals = [
            name for name, flag in (
                ("recovery_op", rec_op_ex),
                ("approval_op", ap_op_ex),
                ("tx_intent", tx_op_ex),
            ) if flag
        ]

        if st == "RESERVED":
            if os.path.lexists(self.persist_path) or mk_ex or mf_ex or ap_ex or ap_op_ex or tx_op_ex:
                raise IntegrityError("RESERVED_LEDGER_HAS_UNEXPECTED_FILES")
            rep = {
                "integrity_verified": True,
                "verified": True,
                "writable": False,
                "write_block_reason": "ANCHOR_RESERVED_NOT_INITIALIZED",
                "in_flight_journals": in_flight_journals,
                "ledger_id": anchor_entry["ledger_id"],
                "anchor_status": st,
                "event_count": 0,
                "head_digest": "GENESIS",
                "file_sha256": None,
            }
            return anchor_entry, ProjectionV0617(), b"", rep

        if st == "REGISTERED_CLEAN":
            if mk_ex or mf_ex or ap_ex or rec_op_ex or ap_op_ex:
                raise IntegrityError("H-157: UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN")
        elif st == "CLEAN_VERIFIED":
            if not mf_ex or mk_ex or ap_ex or ap_op_ex:
                raise IntegrityError("H-157: CLEAN_VERIFIED_SIDECAR_INCONSISTENT")
            mf, _ = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if mf["tail_integrity_failed"]:
                raise IntegrityError("H-157: CLEAN_VERIFIED_CANNOT_HAVE_TAIL_FAILURE")
        elif st == "PENDING":
            if not mf_ex or not mk_ex or tx_op_ex:
                raise IntegrityError("H-182: PENDING_SIDECAR_INCONSISTENT")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-182: PENDING_REQUIRES_TAIL_FAILURE_MANIFEST")
            assert_safe_path_no_symlinks(mk_p, self.allowed_root, "pending_marker")
            if read_marker_text_fail_closed(mk_p) != mf_digest:
                raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH")
            if ap_ex:
                if not ap_op_ex:
                    raise IntegrityError("H-157: PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL")
                ap_dig = validate_approval_v0617(
                    load_json_fail_closed(ap_p, "H-165: CORRUPT_APPROVAL_RECORD_JSON"),
                    mf, mf_digest, self.trust_store,
                )
                validate_approval_journal_v0617(
                    load_json_fail_closed(ap_op_p, "H-180: CORRUPT_APPROVAL_JOURNAL_JSON"),
                    mf["recovery_op_id"], mf_digest, ap_dig,
                    allowed_phases=frozenset({"APPROVAL_PUBLISHED"}),
                )
        elif st == "APPROVED":
            if not mf_ex or not ap_ex or (mk_ex and not ap_op_ex):
                raise IntegrityError("H-157: APPROVED_SIDECAR_INCONSISTENT")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-157: APPROVED_REQUIRES_TAIL_FAILURE_MANIFEST")
            ap = load_json_fail_closed(ap_p, "H-165: CORRUPT_APPROVAL_RECORD_JSON")
            ap_dig = validate_approval_v0617(ap, mf, mf_digest, self.trust_store)
            if anchor_entry["approval_digest"] != ap_dig:
                raise IntegrityError("H-165: ANCHOR_APPROVAL_DIGEST_MISMATCH")
            if ap_op_ex:
                validate_approval_journal_v0617(
                    load_json_fail_closed(ap_op_p, "H-180: CORRUPT_APPROVAL_JOURNAL_JSON"),
                    mf["recovery_op_id"], mf_digest, ap_dig,
                    allowed_phases=frozenset({"APPROVAL_PUBLISHED", "ANCHOR_APPROVED", "MARKER_REMOVED"}),
                )
        elif st == "QUARANTINED_SUPERSEDED":
            # Historical superseded source ledger: may have corrupt tail beyond committed prefix,
            # or may have been evacuated if `NOT_RETAINED` waiver was used.
            if not os.path.exists(self.persist_path):
                rep_evac = {
                    "integrity_verified": True,
                    "verified": True,
                    "writable": False,
                    "write_block_reason": "LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE",
                    "in_flight_journals": in_flight_journals,
                    "ledger_id": anchor_entry["ledger_id"],
                    "anchor_status": st,
                    "superseded_from_status": anchor_entry["superseded_from_status"],
                    "superseded_by_recovery_op_id": anchor_entry["superseded_by_recovery_op_id"],
                    "event_count": anchor_entry["current_event_count"],
                    "head_digest": anchor_entry["current_head_digest"],
                    "file_sha256": None,
                }
                return anchor_entry, ProjectionV0617(), b"", rep_evac
            with open(self.persist_path, "rb") as qf:
                q_raw = qf.read()
            rec_b, exp_prev, v_cnt, stop_r, _ = _extract_semantic_prefix(q_raw, self.trust_store)
            if (
                sha256_bytes(rec_b) != anchor_entry["current_file_sha256"]
                or exp_prev != anchor_entry["current_head_digest"]
                or v_cnt != anchor_entry["current_event_count"]
            ):
                raise IntegrityError("QUARANTINED_SOURCE_COMMITTED_PREFIX_TAMPERED")
            proj_q = replay_bytes_v0617(rec_b, self.trust_store)
            rep_q = {
                "integrity_verified": True,
                "verified": True,
                "writable": False,
                "write_block_reason": "LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE",
                "in_flight_journals": in_flight_journals,
                "ledger_id": anchor_entry["ledger_id"],
                "anchor_status": st,
                "superseded_from_status": anchor_entry["superseded_from_status"],
                "superseded_by_recovery_op_id": anchor_entry["superseded_by_recovery_op_id"],
                "tail_corrupted": stop_r is not None,
                "event_count": v_cnt,
                "head_digest": exp_prev,
                "file_sha256": sha256_bytes(q_raw),
            }
            return anchor_entry, proj_q, q_raw, rep_q
        else:
            raise IntegrityError(f"I-1: UNKNOWN_ANCHOR_STATE ({st})")

        if not os.path.isfile(self.persist_path):
            raise IntegrityError("LEDGER_FILE_MISSING")

        proj, raw_bytes = replay_v0617(self.persist_path, self.trust_store)
        actual_sha = sha256_bytes(raw_bytes)
        actual_head = proj.head_digest()
        actual_count = len(proj.events)

        if st in {"CLEAN_VERIFIED", "PENDING", "APPROVED"}:
            snap_n = anchor_entry["snapshot_event_count"]
            if actual_count < snap_n:
                raise IntegrityError("H-167: LEDGER_TRUNCATED_BELOW_APPROVED_SNAPSHOT")
            lines = raw_bytes.splitlines(keepends=True)
            if sha256_bytes(b"".join(lines[:snap_n])) != anchor_entry["snapshot_recovered_sha256"]:
                raise IntegrityError("H-167: SNAPSHOT_PREFIX_BYTES_DIVERGED")
            head_at_snap = "GENESIS" if snap_n == 0 else proj.events[snap_n - 1]["event_digest"]
            if head_at_snap != anchor_entry["snapshot_head_digest"]:
                raise IntegrityError("H-167: SNAPSHOT_HEAD_DIGEST_DIVERGED")

        # When `.tx_intent.json` is in flight (Case 2: event appended before anchor head advance),
        # read-only audit verifies disk matches either `prev_*` or `new_*` of the validated intent!
        if tx_op_ex:
            tx_doc = load_json_fail_closed(tx_op_p, "H-177: CORRUPT_TX_INTENT_JSON")
            matches_prev = (
                actual_sha == anchor_entry["current_file_sha256"] == tx_doc["prev_file_sha256"]
                and actual_head == anchor_entry["current_head_digest"] == tx_doc["prev_head_digest"]
                and actual_count == anchor_entry["current_event_count"] == tx_doc["prev_event_count"]
            )
            matches_new = (
                actual_sha == tx_doc["new_file_sha256"]
                and actual_head == tx_doc["new_head_digest"]
                and actual_count == tx_doc["new_event_count"]
                and anchor_entry["current_head_digest"] in {tx_doc["prev_head_digest"], tx_doc["new_head_digest"]}
            )
            if not (matches_prev or matches_new):
                raise IntegrityError("H-167: UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK")
        else:
            if (
                actual_sha != anchor_entry["current_file_sha256"]
                or actual_head != anchor_entry["current_head_digest"]
                or actual_count != anchor_entry["current_event_count"]
            ):
                raise IntegrityError("H-167: UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK")

        is_writable = (st in WRITABLE_ANCHOR_STATUSES) and (not in_flight_journals) and (not mk_ex)
        block_reason = None
        if st == "PENDING":
            block_reason = "ANCHOR_PENDING_NOT_WRITABLE"
        elif in_flight_journals:
            block_reason = f"IN_FLIGHT_JOURNALS_PRESENT:{','.join(in_flight_journals)}"
        elif mk_ex:
            block_reason = "PENDING_MARKER_STILL_PRESENT"

        rep = {
            "integrity_verified": True,
            "verified": True,
            "writable": is_writable,
            "write_block_reason": block_reason,
            "in_flight_journals": in_flight_journals,
            "ledger_id": anchor_entry["ledger_id"],
            "anchor_status": st,
            "event_count": actual_count,
            "head_digest": actual_head,
            "file_sha256": actual_sha,
        }
        return anchor_entry, proj, raw_bytes, rep

    def verify_integrity_read_only(self) -> dict:
        """
        P1-06 / H-182: Public read-only audit verifying cryptographic, replay,
        lineage, witness, and sidecar integrity INDEPENDENTLY of write authorization.
        Succeeds on intact `PENDING`, `RESERVED`, and `QUARANTINED_SUPERSEDED` ledgers
        (reporting `writable: False` + `write_block_reason`), while raising
        `IntegrityError` on any tampering or corruption.
        """
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            _, _, _, rep = self._audit_integrity_unlocked()
            return rep

    def _verify_writable_and_replay_unlocked(self) -> Tuple[dict, ProjectionV0617, bytes]:
        if os.path.lexists(recovery_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_RECOVERY_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(approval_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_APPROVAL_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(tx_intent_journal_path(self.persist_path)):
            raise IntegrityError("H-168: UNCOMMITTED_TX_INTENT_NEEDS_RECONCILE")

        ent, proj, raw_bytes, rep = self._audit_integrity_unlocked()
        st = ent["status"]
        if st == "RESERVED":
            raise IntegrityError("I-1: ANCHOR_RESERVED_NOT_INITIALIZED")
        if st == "QUARANTINED_SUPERSEDED":
            raise IntegrityError("I-1: LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE")
        if st == "PENDING":
            raise IntegrityError("I-1: ANCHOR_PENDING_NOT_WRITABLE")
        if not rep["writable"]:
            raise IntegrityError(f"I-1: LEDGER_NOT_WRITABLE ({rep['write_block_reason']})")
        return ent, proj, raw_bytes

    def verify_writable_state(self) -> dict:
        """P1-06: Verifies BOTH full ledger integrity AND active write authorization."""
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            ent, proj, raw_bytes = self._verify_writable_and_replay_unlocked()
            return {
                "integrity_verified": True,
                "verified": True,
                "writable": True,
                "ledger_id": ent["ledger_id"],
                "anchor_status": ent["status"],
                "event_count": len(proj.events),
                "head_digest": proj.head_digest(),
                "file_sha256": sha256_bytes(raw_bytes),
            }

    def verify_ledger_integrity(self) -> dict:
        """Alias for `verify_writable_state()` preserving v0.6.16 caller compatibility."""
        return self.verify_writable_state()

    # -----------------------------------------------------------------------
    # Phased Recovery Approval (P0-04, P1-07, H-176, H-180)
    # -----------------------------------------------------------------------

    def resume_from_recovery(
        self,
        approver_signer: PrincipalSigner,
        approved: bool,
    ) -> dict:
        """
        P0-04 & P1-07 (H-176, H-180): Phased Ed25519-authenticated recovery approval.
        - In `st == APPROVED`: validates full-file replay, `current_file_sha256`,
          `current_head_digest`, AND `current_event_count` against the anchor's
          current commitment BEFORE declaring completion (`H-176`), and validates
          any residual `.approval_op.json` with a closed schema before removing it
          (preserving corrupt/mismatched journals on disk and failing closed, `H-180`).
        """
        if approved is not True:
            raise IntegrityError("RECOVERY_NOT_APPROVED")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if os.path.lexists(recovery_op_journal_path(self.persist_path)):
                raise IntegrityError("CANNOT_APPROVE_INCOMPLETE_RECOVERY_OP")
            if os.path.lexists(tx_intent_journal_path(self.persist_path)):
                raise IntegrityError("CANNOT_APPROVE_WITH_IN_FLIGHT_TX_INTENT")

            anchor_entry = self.anchor_service.get_entry(self.persist_path)
            if anchor_entry is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            st = anchor_entry["status"]
            if st not in {"PENDING", "APPROVED"}:
                raise IntegrityError(f"H-161: ANCHOR_NOT_PENDING_FOR_APPROVAL ({st})")

            mf_p = manifest_sidecar_path(self.persist_path)
            if not os.path.isfile(mf_p):
                raise IntegrityError("MANIFEST_MISSING_FOR_APPROVAL")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-154: NO_PENDING_RECOVERY_TO_APPROVE")

            if not os.path.isfile(mf["quarantine_path"]) or sha256_file(mf["quarantine_path"]) != mf["quarantine_sha256"]:
                raise IntegrityError("QUARANTINE_FILE_SHA256_MISMATCH")
            if mf["original_retention_policy"] == "REQUIRED":
                if not os.path.isfile(mf["original_path"]) or sha256_file(mf["original_path"]) != mf["original_sha256"]:
                    raise IntegrityError("H-152: ORIGINAL_FILE_MISSING_OR_SHA256_MISMATCH")
            elif os.path.exists(mf["original_path"]):
                if sha256_file(mf["original_path"]) != mf["original_sha256"]:
                    raise IntegrityError("ORIGINAL_FILE_SHA256_MISMATCH")

            mk_p = pending_marker_path(self.persist_path)
            ap_p = approval_record_path(self.persist_path)
            ap_op_p = approval_op_journal_path(self.persist_path)

            if os.path.lexists(mk_p):
                assert_safe_path_no_symlinks(mk_p, self.allowed_root, "pending_marker")
                if read_marker_text_fail_closed(mk_p) != mf_digest:
                    raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH")

            # Branch A (st == APPROVED): P0-04 (H-176) & P1-07 (H-180)
            if st == "APPROVED":
                if not os.path.isfile(ap_p):
                    raise IntegrityError("P1-03: APPROVED_ANCHOR_MISSING_APPROVAL_SIDECAR")
                existing = load_json_fail_closed(ap_p, "H-165: CORRUPT_APPROVAL_RECORD_JSON")
                ap_dig = validate_approval_v0617(existing, mf, mf_digest, self.trust_store)
                if ap_dig != anchor_entry["approval_digest"]:
                    raise IntegrityError("H-165: ANCHOR_APPROVAL_DIGEST_MISMATCH")

                # P1-07 / H-180: Validate residual `.approval_op.json` BEFORE any mutation;
                # if corrupt or mismatched, PRESERVE IT untouched on disk and fail closed!
                if os.path.lexists(ap_op_p):
                    assert_safe_path_no_symlinks(ap_op_p, self.allowed_root, "approval_op_journal")
                    jdoc_ap = load_json_fail_closed(ap_op_p, "H-180: CORRUPT_APPROVAL_JOURNAL_JSON_PRESERVED")
                    validate_approval_journal_v0617(
                        jdoc_ap,
                        expected_recovery_op_id=mf["recovery_op_id"],
                        expected_manifest_sha256=mf_digest,
                        expected_approval_digest=ap_dig,
                        allowed_phases=frozenset({"APPROVAL_PUBLISHED", "ANCHOR_APPROVED", "MARKER_REMOVED"}),
                    )
                elif os.path.lexists(mk_p):
                    raise IntegrityError("H-180: PENDING_MARKER_ON_APPROVED_WITHOUT_JOURNAL")

                # P0-04 / H-176: Verify ENTIRE file, replay, snapshot prefix, AND current anchor commitment!
                if not os.path.isfile(self.persist_path):
                    raise IntegrityError("LEDGER_FILE_MISSING")
                proj, raw_bytes = replay_v0617(self.persist_path, self.trust_store)
                actual_sha = sha256_bytes(raw_bytes)
                actual_head = proj.head_digest()
                actual_count = len(proj.events)
                snap_n = anchor_entry["snapshot_event_count"]
                lines = raw_bytes.splitlines(keepends=True)
                if actual_count < snap_n or sha256_bytes(b"".join(lines[:snap_n])) != anchor_entry["snapshot_recovered_sha256"]:
                    raise IntegrityError("H-176: SNAPSHOT_PREFIX_SHA256_MISMATCH_ON_RESUME")
                head_at_snap = "GENESIS" if snap_n == 0 else proj.events[snap_n - 1]["event_digest"]
                if head_at_snap != anchor_entry["snapshot_head_digest"]:
                    raise IntegrityError("H-176: SNAPSHOT_HEAD_MISMATCH_ON_RESUME")
                if (
                    actual_sha != anchor_entry["current_file_sha256"]
                    or actual_head != anchor_entry["current_head_digest"]
                    or actual_count != anchor_entry["current_event_count"]
                ):
                    raise IntegrityError("H-176: POST_APPROVAL_LEDGER_DIVERGED_FROM_CURRENT_COMMITMENT")

                if os.path.lexists(mk_p):
                    unlink_and_sync(mk_p, op_tag="ap.marker_unlink")
                    if os.path.lexists(ap_op_p):
                        write_atomic_replace(ap_op_p, canonical_bytes({
                            "schema": APPROVAL_OP_SCHEMA,
                            "policy_version": POLICY_VERSION,
                            "recovery_op_id": mf["recovery_op_id"],
                            "manifest_sha256": mf_digest,
                            "approval_digest": ap_dig,
                            "phase": "MARKER_REMOVED",
                        }), op_tag="ap.journal_mk")
                if os.path.lexists(ap_op_p):
                    unlink_and_sync(ap_op_p, op_tag="ap.cleanup")
                return {"status": "IDEMPOTENT_RESUME_COMPLETED", "approval_digest": ap_dig}

            # Branch B (st == PENDING): marker MUST exist and ledger MUST equal snapshot
            if not os.path.isfile(mk_p):
                raise IntegrityError("H-157: PENDING_STATE_MISSING_MARKER_SIDECAR")
            if not os.path.isfile(self.persist_path) or sha256_file(self.persist_path) != mf["recovered_sha256"]:
                raise IntegrityError("RECOVERED_FILE_SHA256_MISMATCH")
            proj, _ = replay_v0617(self.persist_path, self.trust_store)
            if proj.head_digest() != mf["last_valid_event_digest"] or len(proj.events) != mf["valid_events_recovered"]:
                raise IntegrityError("REPLAY_LINEAGE_COUNT_OR_HEAD_MISMATCH")

            if os.path.isfile(ap_p):
                if not os.path.isfile(ap_op_p):
                    raise IntegrityError("H-157: PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL")
                approval = load_json_fail_closed(ap_p, "H-165: CORRUPT_APPROVAL_RECORD_JSON")
                ap_dig = validate_approval_v0617(approval, mf, mf_digest, self.trust_store)
                jdoc_ap = load_json_fail_closed(ap_op_p, "H-180: CORRUPT_APPROVAL_JOURNAL_JSON")
                validate_approval_journal_v0617(
                    jdoc_ap,
                    expected_recovery_op_id=mf["recovery_op_id"],
                    expected_manifest_sha256=mf_digest,
                    expected_approval_digest=ap_dig,
                    allowed_phases=frozenset({"JOURNAL_RECORDED", "APPROVAL_PUBLISHED"}),
                )
                if jdoc_ap["phase"] != "APPROVAL_PUBLISHED":
                    write_atomic_replace(ap_op_p, canonical_bytes({
                        "schema": APPROVAL_OP_SCHEMA,
                        "policy_version": POLICY_VERSION,
                        "recovery_op_id": mf["recovery_op_id"],
                        "manifest_sha256": mf_digest,
                        "approval_digest": ap_dig,
                        "phase": "APPROVAL_PUBLISHED",
                    }), op_tag="ap.journal_sync")
            else:
                if os.path.lexists(ap_op_p):
                    jdoc_pre = load_json_fail_closed(ap_op_p, "H-180: CORRUPT_APPROVAL_JOURNAL_JSON")
                    validate_approval_journal_v0617(
                        jdoc_pre,
                        expected_recovery_op_id=mf["recovery_op_id"],
                        expected_manifest_sha256=mf_digest,
                        allowed_phases=frozenset({"JOURNAL_RECORDED"}),
                    )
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
                validate_approval_v0617(approval, mf, mf_digest, self.trust_store)

                if not os.path.lexists(ap_op_p):
                    write_atomic_exclusive_link(ap_op_p, canonical_bytes({
                        "schema": APPROVAL_OP_SCHEMA,
                        "policy_version": POLICY_VERSION,
                        "recovery_op_id": mf["recovery_op_id"],
                        "manifest_sha256": mf_digest,
                        "approval_digest": ap_dig,
                        "phase": "JOURNAL_RECORDED",
                    }), op_tag="ap.journal")
                elif jdoc_pre["approval_digest"] != ap_dig:
                    raise IntegrityError("H-180: APPROVAL_JOURNAL_SIGNER_CONFLICT")

                write_atomic_exclusive_link(ap_p, canonical_bytes(approval), op_tag="ap.record")
                write_atomic_replace(ap_op_p, canonical_bytes({
                    "schema": APPROVAL_OP_SCHEMA,
                    "policy_version": POLICY_VERSION,
                    "recovery_op_id": mf["recovery_op_id"],
                    "manifest_sha256": mf_digest,
                    "approval_digest": ap_dig,
                    "phase": "APPROVAL_PUBLISHED",
                }), op_tag="ap.journal_pub")

            _fault_point("ap.flow", "AFTER_FSYNC_BEFORE_ANCHOR")

            self.anchor_service.commit_recovery_approval(
                recovered_path=self.persist_path,
                manifest=mf,
                manifest_sha256=mf_digest,
                approval_record=approval,
            )
            write_atomic_replace(ap_op_p, canonical_bytes({
                "schema": APPROVAL_OP_SCHEMA,
                "policy_version": POLICY_VERSION,
                "recovery_op_id": mf["recovery_op_id"],
                "manifest_sha256": mf_digest,
                "approval_digest": ap_dig,
                "phase": "ANCHOR_APPROVED",
            }), op_tag="ap.journal_anc")

            if os.path.lexists(mk_p):
                unlink_and_sync(mk_p, op_tag="ap.marker_unlink")
                write_atomic_replace(ap_op_p, canonical_bytes({
                    "schema": APPROVAL_OP_SCHEMA,
                    "policy_version": POLICY_VERSION,
                    "recovery_op_id": mf["recovery_op_id"],
                    "manifest_sha256": mf_digest,
                    "approval_digest": ap_dig,
                    "phase": "MARKER_REMOVED",
                }), op_tag="ap.journal_mk")

            unlink_and_sync(ap_op_p, op_tag="ap.cleanup")
            return approval

    # -----------------------------------------------------------------------
    # Phased Transaction Execution & Closed Reconciliation (P1-01, P1-02, H-177, H-178)
    # -----------------------------------------------------------------------

    def reconcile_in_flight_tx(self) -> dict:
        """
        P1-01 (H-178) & P1-02 (H-177): Closed-schema transaction reconciliation.
        - Validates all 10 fields, hashes, counters, and Ed25519 signature of `.tx_intent.json`.
        - Unappended rollback requires full 6-way equality across disk, intent, and anchor
          (`head + count + file_sha256`). Preserves `.tx_intent.json` on any divergence!
        """
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            tx_p = tx_intent_journal_path(self.persist_path)
            if not os.path.lexists(tx_p):
                return {"status": "NO_IN_FLIGHT_TX"}
            assert_safe_path_no_symlinks(tx_p, self.allowed_root, "tx_intent_journal")
            intent = load_json_fail_closed(tx_p, "H-177: CORRUPT_TX_INTENT_JSON")

            validate_tx_intent_v0617(intent, self.trust_store)

            anchor_entry = self.anchor_service.get_entry(self.persist_path)
            if anchor_entry is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            if anchor_entry["ledger_id"] != intent["ledger_id"]:
                raise IntegrityError("H-177: TX_INTENT_LEDGER_ID_MISMATCH")
            if anchor_entry["status"] not in WRITABLE_ANCHOR_STATUSES:
                raise IntegrityError(f"TX_RECONCILE_ANCHOR_NOT_WRITABLE ({anchor_entry['status']})")

            try:
                proj, raw_bytes = replay_v0617(self.persist_path, self.trust_store)
            except IntegrityError as exc:
                raise IntegrityError(f"TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY ({exc})") from exc

            disk_sha = sha256_bytes(raw_bytes)
            disk_head = proj.head_digest()
            disk_cnt = len(proj.events)
            ev = intent["signed_event"]
            line_bytes = (canonical_json(ev) + "\n").encode("utf-8")

            # Case 1 (P1-01 / H-178): Crash BEFORE append -> require full 6-way triple match!
            if (
                disk_sha == intent["prev_file_sha256"]
                and disk_head == intent["prev_head_digest"]
                and disk_cnt == intent["prev_event_count"]
            ):
                if (
                    anchor_entry["current_head_digest"] != intent["prev_head_digest"]
                    or anchor_entry["current_event_count"] != intent["prev_event_count"]
                    or anchor_entry["current_file_sha256"] != intent["prev_file_sha256"]
                ):
                    raise IntegrityError("H-178: ANCHOR_DISK_PRECONDITION_DIVERGENCE_ON_TX_ROLLBACK")
                if sha256_bytes(raw_bytes + line_bytes) != intent["new_file_sha256"]:
                    raise IntegrityError("H-177: TX_INTENT_PREDICTED_NEW_FILE_SHA_MISMATCH")
                apply_event_semantic(copy.deepcopy(proj), ev, disk_head, self.trust_store)
                unlink_and_sync(tx_p, op_tag="tx.reconcile_cleanup")
                return {"status": "ROLLED_BACK_UNAPPENDED_INTENT", "head_digest": disk_head}

            # Case 2 & 3: Exact intended event WAS appended cleanly
            if (
                disk_sha == intent["new_file_sha256"]
                and disk_head == intent["new_head_digest"]
                and disk_cnt == intent["new_event_count"]
            ):
                lines = raw_bytes.splitlines(keepends=True)
                if sha256_bytes(b"".join(lines[:-1])) != intent["prev_file_sha256"]:
                    raise IntegrityError("H-177: TX_INTENT_PREFIX_FILE_SHA_MISMATCH")
                if canonical_bytes(proj.events[-1]) != canonical_bytes(ev):
                    raise IntegrityError("H-177: TX_INTENT_TAIL_EVENT_MISMATCH")

                anchor_at_prev = (
                    anchor_entry["current_head_digest"] == intent["prev_head_digest"]
                    and anchor_entry["current_event_count"] == intent["prev_event_count"]
                    and anchor_entry["current_file_sha256"] == intent["prev_file_sha256"]
                )
                anchor_at_new = (
                    anchor_entry["current_head_digest"] == intent["new_head_digest"]
                    and anchor_entry["current_event_count"] == intent["new_event_count"]
                    and anchor_entry["current_file_sha256"] == intent["new_file_sha256"]
                )
                if not (anchor_at_prev or anchor_at_new):
                    raise IntegrityError("H-178: ANCHOR_COMMITMENT_MISMATCH_ON_TX_COMMIT")

                if anchor_at_prev:
                    self.anchor_service.commit_head_advance(
                        ledger_path=self.persist_path,
                        expected_prev_head=intent["prev_head_digest"],
                        expected_prev_count=intent["prev_event_count"],
                        expected_prev_file_sha=intent["prev_file_sha256"],
                        new_event=ev,
                        new_file_sha256=disk_sha,
                    )
                unlink_and_sync(tx_p, op_tag="tx.reconcile_cleanup")
                return {"status": "COMMITTED_APPENDED_INTENT", "head_digest": disk_head}

            raise IntegrityError("TX_DIVERGENT_STATE_REQUIRES_QUARANTINE_RECOVERY")

    def _run_tx(self, build_fn, signer: PrincipalSigner) -> dict:
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            anchor_entry, proj, raw_bytes = self._verify_writable_and_replay_unlocked()
            prev_head = proj.head_digest()
            prev_count = len(proj.events)
            prev_sha = sha256_bytes(raw_bytes)

            ev_core = build_fn(proj)
            ev = sign_and_finalize_event(ev_core, prev_head, signer)

            cand = copy.deepcopy(proj)
            apply_event_semantic(cand, ev, prev_head, self.trust_store)

            line_bytes = (canonical_json(ev) + "\n").encode("utf-8")
            new_file_sha = sha256_bytes(raw_bytes + line_bytes)

            tx_p = tx_intent_journal_path(self.persist_path)
            intent = {
                "schema": TX_INTENT_SCHEMA,
                "policy_version": POLICY_VERSION,
                "ledger_id": anchor_entry["ledger_id"],
                "prev_head_digest": prev_head,
                "prev_event_count": prev_count,
                "prev_file_sha256": prev_sha,
                "new_head_digest": ev["event_digest"],
                "new_event_count": prev_count + 1,
                "new_file_sha256": new_file_sha,
                "signed_event": ev,
            }
            validate_tx_intent_v0617(intent, self.trust_store)
            write_atomic_exclusive_link(tx_p, canonical_bytes(intent), op_tag="tx.intent")

            write_append_fsync(self.persist_path, line_bytes, op_tag="tx.append")
            _fault_point("tx.flow", "AFTER_FSYNC_BEFORE_ANCHOR")

            self.anchor_service.commit_head_advance(
                ledger_path=self.persist_path,
                expected_prev_head=prev_head,
                expected_prev_count=prev_count,
                expected_prev_file_sha=prev_sha,
                new_event=ev,
                new_file_sha256=new_file_sha,
            )

            unlink_and_sync(tx_p, op_tag="tx.cleanup")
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
        event_id: Optional[str] = None,
    ) -> dict:
        validate_identifier(eid, "evidence_id")
        validate_identifier(h_id, "hypothesis_id")
        if not isinstance(raw_content, str):
            raise IntegrityError("RAW_CONTENT_MUST_BE_STR")
        if polarity not in POLARITY_ENUM:
            raise IntegrityError(f"INVALID_POLARITY ({polarity})")
        if evidence_namespace not in NAMESPACE_ENUM:
            raise AdjudicationError(f"UNAUTHORIZED_NAMESPACE ({evidence_namespace})")

        def build(p: ProjectionV0617) -> dict:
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

        return self._run_tx(build, signer=signer)

    def adjudicate_evidence(
        self,
        event_id: str,
        eid: str,
        qualification_status: str,
        adjudication_status: str,
        signer: PrincipalSigner,
        superseded_by_evidence_id: Optional[str] = None,
    ) -> dict:
        validate_identifier(event_id, "event_id")
        validate_identifier(eid, "evidence_id")

        def build(p: ProjectionV0617) -> dict:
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

        return self._run_tx(build, signer=signer)

    def issue_m4_receipt(
        self,
        receipt_id: str,
        h_id: str,
        signer: PrincipalSigner,
        event_id: Optional[str] = None,
    ) -> dict:
        validate_identifier(receipt_id, "receipt_id")
        validate_identifier(h_id, "hypothesis_id")

        def build(p: ProjectionV0617) -> dict:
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

        return self._run_tx(build, signer=signer)["receipt"]

    def register_dependency(
        self,
        event_id: str,
        depends_on_h: str,
        dependent_h: str,
        signer: PrincipalSigner,
    ) -> dict:
        def build(p: ProjectionV0617) -> dict:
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
        def build(p: ProjectionV0617) -> dict:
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
        def build(p: ProjectionV0617) -> dict:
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
        def build(p: ProjectionV0617) -> dict:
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
        receipt_id: Optional[str] = None,
    ) -> dict:
        validate_identifier(event_id, "event_id")
        validate_identifier(h_id, "hypothesis_id")

        def build(p: ProjectionV0617) -> dict:
            cur_ver = p.latest_version.get(h_id, 0)
            cand_ep = p.ep_counter.get(h_id, 0) + (1 if ttype in {"CREATE", "REACTIVATE", "REOPEN"} else 0)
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

        return self._run_tx(build, signer=signer)


# ===========================================================================
# LAYER 4: ADVERSARIAL, 6-BOUNDARY FAULT MATRIX, MULTIPROCESS & HOMOLOGATION
# ===========================================================================

def make_standard_pki() -> Tuple[Dict[str, PrincipalSigner], AuthorityTrustStore]:
    """Creates distinct Ed25519 keypairs per role (including `epoch_witness`) + public-key trust store."""
    signers = {
        "witness": PrincipalSigner.generate("witness-monotonic-01", "epoch_witness"),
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
            continue
        ts.register_principal(
            principal_id=s.principal_id,
            public_key_hex=s.public_key_hex(),
            roles=[s.role],
            active=(key_name != "approver_revoked"),
        )
    return signers, ts


def make_test_env(base_td: str, signers: Dict[str, PrincipalSigner], ts: AuthorityTrustStore):
    """Creates physically disjoint `ledger_root` and `witness_root` inside `base_td`."""
    ledger_root = os.path.join(base_td, "ledger_domain")
    witness_root = os.path.join(base_td, "witness_domain")
    os.makedirs(ledger_root, exist_ok=True)
    os.makedirs(witness_root, exist_ok=True)
    wit = MonotonicEpochWitness(witness_root, ts, witness_signer=signers["witness"], lock_timeout_sec=15.0)
    anc_p = os.path.join(ledger_root, "anchor_registry.json")
    anc = AnchorAuthorityService(anc_p, ts, wit, authority_signer=signers["anchor"], allowed_root=ledger_root, lock_timeout_sec=15.0)
    anc.initialize_empty_registry()
    return ledger_root, witness_root, wit, anc_p, anc


# ---------------------------------------------------------------------------
# Multi-Process Workers (Windows `spawn` safe)
# ---------------------------------------------------------------------------

def _mp_distinct_writer_v0617(
    idx: int,
    ledger_path: str,
    anchor_path: str,
    ledger_root: str,
    witness_root: str,
    ts_records: dict,
    wit_priv_hex: str,
    anc_priv_hex: str,
    orch_priv_hex: str,
    obs_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    wit_sig = PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", wit_priv_hex)
    anc_sig = PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", anc_priv_hex)
    orch_sig = PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", orch_priv_hex)
    obs_sig = PrincipalSigner.from_private_hex("sensor-observer-01", "observer", obs_priv_hex)
    wit = MonotonicEpochWitness(witness_root, ts, witness_signer=wit_sig, lock_timeout_sec=20.0)
    anc = AnchorAuthorityService(anchor_path, ts, wit, authority_signer=anc_sig, allowed_root=ledger_root, lock_timeout_sec=20.0)
    led = LedgerV0617(ledger_path, anc, lock_timeout_sec=20.0)
    barrier.wait(timeout=20)
    try:
        hid = f"H-MP-{idx}"
        led.transition(f"ev-c-{idx}", hid, "CREATE", "INIT", signer=orch_sig)
        led.register_evidence(f"e-mp-{idx}", hid, "SUPPORT", f"payload-{idx}", signer=obs_sig)
        out_q.put(("OK", idx))
    except Exception as exc:
        out_q.put((f"ERR:{type(exc).__name__}:{exc}", idx))


def _mp_race_same_h_writer_v0617(
    idx: int,
    ledger_path: str,
    anchor_path: str,
    ledger_root: str,
    witness_root: str,
    ts_records: dict,
    wit_priv_hex: str,
    anc_priv_hex: str,
    orch_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    wit_sig = PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", wit_priv_hex)
    anc_sig = PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", anc_priv_hex)
    orch_sig = PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", orch_priv_hex)
    wit = MonotonicEpochWitness(witness_root, ts, witness_signer=wit_sig, lock_timeout_sec=20.0)
    anc = AnchorAuthorityService(anchor_path, ts, wit, authority_signer=anc_sig, allowed_root=ledger_root, lock_timeout_sec=20.0)
    led = LedgerV0617(ledger_path, anc, lock_timeout_sec=20.0)
    barrier.wait(timeout=20)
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


def _mp_fsync_fault_contender_v0617(
    idx: int,
    inject_stage: Optional[str],
    ledger_path: str,
    anchor_path: str,
    ledger_root: str,
    witness_root: str,
    ts_records: dict,
    wit_priv_hex: str,
    anc_priv_hex: str,
    orch_priv_hex: str,
    barrier,
    out_q,
):
    """
    H-184 worker: contends concurrently while selected workers inject a fault at
    `tx.append` (`AFTER_WRITE_BEFORE_FSYNC` or `BEFORE_WRITE`) and immediately
    reconcile under lock so surviving writers can proceed without fork or silent loss!
    """
    ts = AuthorityTrustStore(ts_records)
    wit_sig = PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", wit_priv_hex)
    anc_sig = PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", anc_priv_hex)
    orch_sig = PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", orch_priv_hex)
    wit = MonotonicEpochWitness(witness_root, ts, witness_signer=wit_sig, lock_timeout_sec=20.0)
    anc = AnchorAuthorityService(anchor_path, ts, wit, authority_signer=anc_sig, allowed_root=ledger_root, lock_timeout_sec=20.0)
    led = LedgerV0617(ledger_path, anc, lock_timeout_sec=20.0)
    ev_id = f"h184-ev-{idx}"
    h_id = f"H-184-{idx}"
    barrier.wait(timeout=20)
    try:
        if inject_stage is not None:
            try:
                with inject_persistence_fault("tx.append", inject_stage):
                    led.transition(ev_id, h_id, "CREATE", "INIT", signer=orch_sig)
                out_q.put(("FALSE_CONFIRMATION_BUG", idx, ev_id))
                return
            except FaultInjectedError:
                rec = led.reconcile_in_flight_tx()
                out_q.put(("FAULT_RECONCILED:" + rec["status"], idx, ev_id))
                return
        # Normal writer: if another worker left an unreconciled intent momentarily before reconciling, retry after reconcile
        for _ in range(8):
            try:
                led.transition(ev_id, h_id, "CREATE", "INIT", signer=orch_sig)
                out_q.put(("COMMITTED", idx, ev_id))
                return
            except IntegrityError as ierr:
                if "UNCOMMITTED_TX_INTENT" in str(ierr):
                    time.sleep(0.01)
                    continue
                raise
        out_q.put(("RETRY_EXHAUSTED", idx, ev_id))
    except Exception as exc:
        out_q.put((f"ERR:{type(exc).__name__}:{exc}", idx, ev_id))


# ---------------------------------------------------------------------------
# Comprehensive Suite Runner (H-165..H-184 + 6-Stage Fault Matrix)
# ---------------------------------------------------------------------------

def run_comprehensive_suite_v0617(evidence_dir: str) -> dict:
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
    h64 = "a" * 64

    # =======================================================================
    # BLOCK 1 — Authority Integrity: H-165, H-166, H-174, H-175, H-181, H-183
    # =======================================================================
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
        "superseded_from_status": None,
        "superseded_by_recovery_op_id": None,
    }
    validate_anchor_entry_v0617(base_approved_entry)

    add(
        "H-165_approved_digest_mandatory_and_forbidden_elsewhere",
        expect_err(lambda: validate_anchor_entry_v0617(dict(base_approved_entry, approval_digest=None)), substr="APPROVED_ANCHOR_MISSING_OR_INVALID_APPROVAL_DIGEST")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(base_approved_entry, status="CLEAN_VERIFIED", approval_digest=h64)), substr="FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_VERIFIED")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(base_approved_entry, status="PENDING", approval_digest=h64)), substr="FORBIDDEN_APPROVAL_DIGEST_ON_PENDING"),
    )

    # H-183 (P1-05): Closed 3-variant QUARANTINED_SUPERSEDED schema validation
    q_from_clean = {
        "ledger_id": "led-q1", "status": "QUARANTINED_SUPERSEDED", "entry_epoch": 2,
        "current_head_digest": h64, "current_event_count": 1, "current_file_sha256": h64,
        "recovery_op_id": None, "manifest_sha256": None, "snapshot_recovered_sha256": None,
        "snapshot_head_digest": None, "snapshot_event_count": None,
        "expected_original_path": None, "expected_quarantine_path": None, "approval_digest": None,
        "superseded_from_status": "REGISTERED_CLEAN", "superseded_by_recovery_op_id": "recop-sup-1",
    }
    q_from_cv = dict(
        base_approved_entry,
        status="QUARANTINED_SUPERSEDED",
        approval_digest=None,
        superseded_from_status="CLEAN_VERIFIED",
        superseded_by_recovery_op_id="recop-sup-2",
    )
    q_from_ap = dict(
        base_approved_entry,
        status="QUARANTINED_SUPERSEDED",
        superseded_from_status="APPROVED",
        superseded_by_recovery_op_id="recop-sup-3",
    )
    validate_anchor_entry_v0617(q_from_clean)
    validate_anchor_entry_v0617(q_from_cv)
    validate_anchor_entry_v0617(q_from_ap)

    h183_ok = (
        expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_clean, superseded_from_status=None)), substr="H-183")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_clean, superseded_from_status="PENDING")), substr="H-183")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_clean, superseded_from_status="RESERVED")), substr="H-183")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_clean, superseded_by_recovery_op_id=None)), substr="INVALID_IDENTIFIER")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_clean, manifest_sha256=h64)), substr="FORBIDDEN_NON_NULL_FIELD")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_clean, approval_digest=h64)), substr="FORBIDDEN_NON_NULL_FIELD")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_cv, approval_digest=h64)), substr="FORBIDDEN_APPROVAL_DIGEST_ON_QUARANTINED_FROM_CLEAN_VERIFIED")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_cv, manifest_sha256=None)), substr="INVALID_RECOVERY_HASHES")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_cv, superseded_by_recovery_op_id="recop-01")), substr="SUPERSEDED_BY_OP_CANNOT_EQUAL_ORIGIN_RECOVERY_OP")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(q_from_ap, approval_digest=None)), substr="MISSING_APPROVAL_DIGEST_ON_QUARANTINED_FROM_APPROVED")
        and expect_err(lambda: validate_anchor_entry_v0617(dict(base_approved_entry, superseded_from_status="APPROVED")), substr="FORBIDDEN_SUPERSEDED_METADATA_ON_STATUS")
    )
    add("H-183_quarantined_superseded_closed_variants_reject_impossible_combos", h183_ok)

    with tempfile.TemporaryDirectory() as td:
        l_root, w_root, wit, anc_p, anc = make_test_env(td, signers, ts)

        # H-174e: Non-disjoint witness directory inside ledger_root MUST be rejected!
        nested_w_dir = os.path.join(l_root, "bad_nested_witness")
        os.makedirs(nested_w_dir, exist_ok=True)
        bad_wit = MonotonicEpochWitness(nested_w_dir, ts, witness_signer=signers["witness"])
        add(
            "H-174e_non_disjoint_witness_directory_rejected",
            expect_err(
                lambda: AnchorAuthorityService(anc_p, ts, bad_wit, authority_signer=signers["anchor"], allowed_root=l_root),
                substr="NON_DISJOINT_AUTHORITY_DIRECTORIES",
            ),
        )

        # H-174 (P0-02): Restore older validly-signed Anchor Registry -> Rollback detected by Witness!
        rb_led_p = os.path.join(l_root, "rb_test.jsonl")
        register_new_ledger(rb_led_p, anc, ledger_id="led-rb-01")
        old_signed_anchor_bytes = open(anc_p, "rb").read()
        old_doc = json.loads(old_signed_anchor_bytes.decode("utf-8"))

        l_rb = LedgerV0617(rb_led_p, anc)
        l_rb.transition("c1", "H-RB", "CREATE", "INIT", signer=signers["orchestrator"])
        l_rb.register_evidence("e-rb", "H-RB", "SUPPORT", "obs-rb", signer=signers["observer"])
        current_signed_anchor_bytes = open(anc_p, "rb").read()
        cur_doc = json.loads(current_signed_anchor_bytes.decode("utf-8"))
        assert cur_doc["registry_epoch"] > old_doc["registry_epoch"]

        # Overwrite `anchor_registry.json` with the older validly-signed epoch bytes!
        write_atomic_replace(anc_p, old_signed_anchor_bytes)
        rollback_blocked = (
            expect_err(lambda: l_rb.verify_integrity_read_only(), substr="ANCHOR_ROLLBACK_DETECTED")
            and expect_err(lambda: l_rb.verify_writable_state(), substr="ANCHOR_ROLLBACK_DETECTED")
            and expect_err(lambda: l_rb.transition("c2", "H-RB2", "CREATE", "INIT", signer=signers["orchestrator"]), substr="ANCHOR_ROLLBACK_DETECTED")
        )

        # Equivocation at current epoch (valid Ed25519 signature by anchor_authority, same epoch, altered entries)
        forged_equiv_entries = copy.deepcopy(cur_doc["entries"])
        forged_equiv_doc = anc._sign_registry_doc(
            registry_id=cur_doc["registry_id"],
            registry_epoch=cur_doc["registry_epoch"],
            previous_entries_digest=cur_doc["previous_entries_digest"],
            entries={},  # empties entries at same epoch!
        )
        write_atomic_replace(anc_p, canonical_bytes(forged_equiv_doc))
        equiv_blocked = expect_err(lambda: l_rb.verify_integrity_read_only(), substr="ANCHOR_EQUIVOCATION_DIGEST_MISMATCH")

        # Unwitnessed future epoch (valid Ed25519 signature at cur_epoch + 1, not sealed in witness)
        unwitnessed_doc = anc._sign_registry_doc(
            registry_id=cur_doc["registry_id"],
            registry_epoch=cur_doc["registry_epoch"] + 1,
            previous_entries_digest=cur_doc["entries_digest"],
            entries=forged_equiv_entries,
        )
        write_atomic_replace(anc_p, canonical_bytes(unwitnessed_doc))
        future_blocked = expect_err(lambda: l_rb.verify_integrity_read_only(), substr="UNWITNESSED_ANCHOR_EPOCH")

        write_atomic_replace(anc_p, current_signed_anchor_bytes)
        assert l_rb.verify_writable_state()["verified"] is True
        add("H-174_signed_anchor_rollback_equivocation_and_unwitnessed_epoch_detected", rollback_blocked and equiv_blocked and future_blocked)

        # H-181 (P1-08): Delete anchor registry and attempt mutations & re-init -> Fail-closed, zero implicit recreation!
        os.unlink(anc_p)
        missing_mutations_blocked = (
            expect_err(lambda: reserve_new_ledger(os.path.join(l_root, "new_after_del.jsonl"), anc), substr="H-181")
            and not os.path.exists(anc_p)
            and expect_err(lambda: l_rb.transition("c3", "H-RB3", "CREATE", "INIT", signer=signers["orchestrator"]), substr="H-181")
            and not os.path.exists(anc_p)
            and expect_err(lambda: anc.initialize_empty_registry(), substr="ANCHOR_REINIT_ROLLBACK_DETECTED_BY_WITNESS")
            and not os.path.exists(anc_p)
        )
        write_atomic_replace(anc_p, current_signed_anchor_bytes)
        add("H-181_missing_anchor_fails_closed_no_implicit_recreation_or_reinit", missing_mutations_blocked)

        # H-166: Unsigned edit, forged Ed25519 signature, AND validly-signed sibling malformed entry ALL block anchor load!
        sib_unsigned = copy.deepcopy(cur_doc)
        sib_unsigned["entries"][anc._canon_key(os.path.join(l_root, "sib.jsonl"))] = {"status": "BOGUS"}
        sib_badsig = copy.deepcopy(cur_doc)
        sib_badsig["authority_signature_ed25519"] = "11" * 64
        sib_signed_bad_entries = copy.deepcopy(cur_doc["entries"])
        sib_signed_bad_entries[anc._canon_key(os.path.join(l_root, "sib.jsonl"))] = {"status": "BOGUS"}
        sib_signed_bad = anc._sign_registry_doc(
            registry_id=cur_doc["registry_id"],
            registry_epoch=cur_doc["registry_epoch"] + 1,
            previous_entries_digest=cur_doc["entries_digest"],
            entries=sib_signed_bad_entries,
        )
        add(
            "H-166_all_entries_and_signature_validated_on_anchor_load",
            expect_err(lambda: anc._verify_doc_structure_and_sig(sib_unsigned), substr="ANCHOR_ENTRIES_DIGEST_MISMATCH")
            and expect_err(lambda: anc._verify_doc_structure_and_sig(sib_badsig), substr="ED25519_SIGNATURE_INVALID")
            and expect_err(lambda: anc._verify_doc_structure_and_sig(sib_signed_bad), substr="MALFORMED_ANCHOR_ENTRY_KEYS"),
        )

        # H-175 (P0-03 & 4.1): Direct calls to `commit_head_advance()` with invalid/unsigned/unpersisted/semantically-bad events rejected!
        h175_p = os.path.join(l_root, "h175.jsonl")
        register_new_ledger(h175_p, anc, ledger_id="led-175")
        l_175 = LedgerV0617(h175_p, anc)
        l_175.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        ent_175 = anc.get_entry(h175_p)
        saved_175_bytes = open(h175_p, "rb").read()

        sv_valid = {
            "hypothesis_id": "H2", "episode_id": "H2-ep1", "state_version": 1,
            "previous_state_digest": None, "epistemic_status": "ACTIVE",
            "evidence_ids": [], "policy_version": POLICY_VERSION,
        }
        sv_valid["state_digest"] = sha256_json(sv_valid)
        core_valid = {
            "event_id": "c2", "event_kind": "HYPOTHESIS_TRANSITION", "hypothesis_id": "H2",
            "episode_id": "H2-ep1", "from_state_version": 0, "to_state_version": 1,
            "to_state_digest": sv_valid["state_digest"], "state_version_record": sv_valid,
            "transition_type": "CREATE", "reason_code": "INIT",
            "receipt_id": None, "receipt_digest": None, "evidence_ids": [],
            "policy_version": POLICY_VERSION,
        }
        ev_valid = sign_and_finalize_event(core_valid, ent_175["current_head_digest"], signers["orchestrator"])

        # (a) Bad Ed25519 signature (with recomputed event_digest!)
        ev_badsig = copy.deepcopy(ev_valid)
        ev_badsig["actor_signature_ed25519"] = "22" * 64
        ev_badsig.pop("event_digest", None)
        ev_badsig["event_digest"] = sha256_json(ev_badsig)
        badsig_line = (canonical_json(ev_badsig) + "\n").encode("utf-8")

        # (b) Unauthorized role (`observer` trying to sign `HYPOTHESIS_TRANSITION`)
        ev_badrole = sign_and_finalize_event(core_valid, ent_175["current_head_digest"], signers["observer"])

        # (c) Tampered `event_digest`
        ev_baddig = copy.deepcopy(ev_valid)
        ev_baddig["event_digest"] = "33" * 64

        # (d) Valid signature + valid digest + written to disk, BUT semantically illegal (`RESOLVE` without M4 receipt!)
        sv_sem = {
            "hypothesis_id": "H1", "episode_id": "H1-ep1", "state_version": 2,
            "previous_state_digest": json.loads(saved_175_bytes.decode("utf-8"))["to_state_digest"],
            "epistemic_status": "RESOLVED", "evidence_ids": [], "policy_version": POLICY_VERSION,
        }
        sv_sem["state_digest"] = sha256_json(sv_sem)
        ev_badsem = sign_and_finalize_event({
            "event_id": "bad-res", "event_kind": "HYPOTHESIS_TRANSITION", "hypothesis_id": "H1",
            "episode_id": "H1-ep1", "from_state_version": 1, "to_state_version": 2,
            "to_state_digest": sv_sem["state_digest"], "state_version_record": sv_sem,
            "transition_type": "RESOLVE", "reason_code": "DONE",
            "receipt_id": "nonexistent-rc", "receipt_digest": h64, "evidence_ids": [],
            "policy_version": POLICY_VERSION,
        }, ent_175["current_head_digest"], signers["m4_gate"])
        badsem_bytes = saved_175_bytes + (canonical_json(ev_badsem) + "\n").encode("utf-8")

        # Test all 5 direct attacks against `anc.commit_head_advance()`
        r_a = expect_err(
            lambda: anc.commit_head_advance(
                h175_p, ent_175["current_head_digest"], 1, ent_175["current_file_sha256"],
                ev_badsig, sha256_bytes(saved_175_bytes + badsig_line),
            ),
            substr="ED25519_SIGNATURE_INVALID",
        )
        r_b = expect_err(
            lambda: anc.commit_head_advance(
                h175_p, ent_175["current_head_digest"], 1, ent_175["current_file_sha256"],
                ev_badrole, h64,
            ),
            substr="UNAUTHORIZED_ROLE",
        )
        r_c = expect_err(
            lambda: anc.commit_head_advance(
                h175_p, ent_175["current_head_digest"], 1, ent_175["current_file_sha256"],
                ev_baddig, h64,
            ),
            substr="COMMIT_BAD_EVENT_DIGEST",
        )
        # (e) Valid event NOT persisted on disk yet
        r_e = expect_err(
            lambda: anc.commit_head_advance(
                h175_p, ent_175["current_head_digest"], 1, ent_175["current_file_sha256"],
                ev_valid, sha256_bytes(saved_175_bytes + (canonical_json(ev_valid) + "\n").encode("utf-8")),
            ),
            substr="COMMIT_DISK_SHA_MISMATCH",
        )
        # Write semantically illegal signed event to disk and test `commit_head_advance` rejects it via replay!
        write_atomic_replace(h175_p, badsem_bytes)
        r_d = expect_err(
            lambda: anc.commit_head_advance(
                h175_p, ent_175["current_head_digest"], 1, ent_175["current_file_sha256"],
                ev_badsem, sha256_bytes(badsem_bytes),
            ),
            substr="INVALID_OR_STALE_RECEIPT",
        )
        write_atomic_replace(h175_p, saved_175_bytes)
        assert anc.get_entry(h175_p)["current_event_count"] == 1
        add("H-175_commit_head_advance_independently_rejects_bad_sig_role_digest_unpersisted_and_bad_semantics", r_a and r_b and r_c and r_d and r_e)

        # ===================================================================
        # BLOCK 2 — Recovery Integrity: H-173, H-176, H-179, H-169, H-170
        # ===================================================================
        # H-173 (P0-01): Alter source ledger BEFORE recovery -> Recovery rejected!
        s173_p = os.path.join(l_root, "src173.jsonl")
        register_new_ledger(s173_p, anc, ledger_id="led-s173")
        l_s173 = LedgerV0617(s173_p, anc)
        l_s173.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        l_s173.register_evidence("e1", "H1", "SUPPORT", "obs-1", signer=signers["observer"])
        s173_good_bytes = open(s173_p, "rb").read()
        s173_ent = anc.get_entry(s173_p)

        # (a) Inject external valid signed 3rd event + corrupt tail -> rejected!
        ext_ev3 = sign_and_finalize_event(core_valid, s173_ent["current_head_digest"], signers["orchestrator"])
        write_atomic_replace(s173_p, s173_good_bytes + (canonical_json(ext_ev3) + "\n").encode("utf-8") + b'{"cut')
        h173_a = expect_err(
            lambda: quarantine_and_recover_segment(s173_p, s173_p + ".qa", s173_p + ".ra", anc),
            substr="H-173: SOURCE_LEDGER_DIVERGED_FROM_ANCHOR_COMMITMENT",
        ) and not os.path.exists(recovery_op_journal_path(s173_p + ".ra"))

        # (b) Rewrite source with a different valid chain -> rejected!
        alt_ev1 = sign_and_finalize_event(core_valid, "GENESIS", signers["orchestrator"])
        write_atomic_replace(s173_p, (canonical_json(alt_ev1) + "\n").encode("utf-8"))
        h173_b = expect_err(
            lambda: quarantine_and_recover_segment(s173_p, s173_p + ".qb", s173_p + ".rb", anc),
            substr="H-173: SOURCE_LEDGER_DIVERGED_FROM_ANCHOR_COMMITMENT",
        )

        # (c) Truncate/corrupt already-committed event 2 -> rejected!
        first_only = s173_good_bytes.splitlines(keepends=True)[0]
        write_atomic_replace(s173_p, first_only + b'{"corrupted_committed_event_2')
        h173_c = expect_err(
            lambda: quarantine_and_recover_segment(s173_p, s173_p + ".qc", s173_p + ".rc", anc),
            substr="H-173: SOURCE_LEDGER_DIVERGED_FROM_ANCHOR_COMMITMENT",
        )

        # (d) Unexpected sidecar on source -> rejected!
        write_atomic_replace(s173_p, s173_good_bytes + b'{"genuine_crash_tail')
        open(pending_marker_path(s173_p), "wb").write(b"bogus")
        h173_d = expect_err(
            lambda: quarantine_and_recover_segment(s173_p, s173_p + ".qd", s173_p + ".rd", anc),
            substr="SOURCE_UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN",
        )
        os.unlink(pending_marker_path(s173_p))

        # Now genuine tail crash AFTER committed prefix succeeds!
        mf_173 = quarantine_and_recover_segment(s173_p, s173_p + ".q", s173_p + ".rec", anc)
        add("H-173_altered_source_ledger_rejected_before_recovery", h173_a and h173_b and h173_c and h173_d and mf_173["valid_events_recovered"] == 2)

        # H-182 (P1-06): Audit PENDING, RESERVED, and QUARANTINED_SUPERSEDED read-only WITHOUT authorizing writes!
        l_173_rec = LedgerV0617(s173_p + ".rec", anc)
        ro_pending = l_173_rec.verify_integrity_read_only()
        wr_pending_blocked = expect_err(lambda: l_173_rec.verify_writable_state(), substr="ANCHOR_PENDING_NOT_WRITABLE")
        tx_pending_blocked = expect_err(
            lambda: l_173_rec.transition("c-blk", "H-BLK", "CREATE", "INIT", signer=signers["orchestrator"]),
            substr="ANCHOR_PENDING_NOT_WRITABLE",
        )
        # Tamper PENDING ledger -> `verify_integrity_read_only()` MUST fail closed!
        saved_pending_bytes = open(s173_p + ".rec", "rb").read()
        write_append_fsync(s173_p + ".rec", (canonical_json(ext_ev3) + "\n").encode("utf-8"))
        ro_pending_tamper_caught = expect_err(lambda: l_173_rec.verify_integrity_read_only(), substr="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK")
        write_atomic_replace(s173_p + ".rec", saved_pending_bytes)

        # Read-only audit on QUARANTINED_SUPERSEDED source and RESERVED ledger
        ro_quar = LedgerV0617(s173_p, anc).verify_integrity_read_only()
        res_only_p = os.path.join(l_root, "res_audit.jsonl")
        reserve_new_ledger(res_only_p, anc)
        ro_res = LedgerV0617(res_only_p, anc).verify_integrity_read_only()
        add(
            "H-182_read_only_integrity_audit_independent_of_write_authorization",
            ro_pending["integrity_verified"] is True
            and ro_pending["writable"] is False
            and ro_pending["anchor_status"] == "PENDING"
            and wr_pending_blocked
            and tx_pending_blocked
            and ro_pending_tamper_caught
            and ro_quar["integrity_verified"] is True
            and ro_quar["writable"] is False
            and ro_quar["superseded_from_status"] == "REGISTERED_CLEAN"
            and ro_res["integrity_verified"] is True
            and ro_res["writable"] is False,
        )

        # Approve `l_173_rec`, evolve by 2 transactions, then test H-176 & H-180 & H-170!
        l_173_rec.resume_from_recovery(signers["approver"], True)
        l_173_rec.adjudicate_evidence("adj-173", "e1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"])
        l_173_rec.issue_m4_receipt("rc-173", "H1", signer=signers["m4_gate"])
        l_173_rec.transition("res-173", "H1", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-173")
        saved_evolved_173 = open(s173_p + ".rec", "rb").read()
        ent_evolved_173 = anc.get_entry(s173_p + ".rec")

        # H-176 (P0-04): Alter ledger AFTER approval and BEFORE `resume_from_recovery` -> Completion rejected!
        # (a) Rollback to 2-event approved snapshot (prefix still matches snapshot, but diverges from current_event_count=5!)
        write_atomic_replace(s173_p + ".rec", saved_pending_bytes)
        h176_rollback_blocked = expect_err(
            lambda: l_173_rec.resume_from_recovery(signers["approver"], True),
            substr="H-176: POST_APPROVAL_LEDGER_DIVERGED_FROM_CURRENT_COMMITMENT",
        )
        # (b) Append external valid signed event beyond `current_event_count=5` -> rejected by `resume_from_recovery`!
        ext_post = sign_and_finalize_event(core_valid, ent_evolved_173["current_head_digest"], signers["orchestrator"])
        write_atomic_replace(s173_p + ".rec", saved_evolved_173 + (canonical_json(ext_post) + "\n").encode("utf-8"))
        h176_append_blocked = expect_err(
            lambda: l_173_rec.resume_from_recovery(signers["approver"], True),
            substr="H-176: POST_APPROVAL_LEDGER_DIVERGED_FROM_CURRENT_COMMITMENT",
        )
        # (c) Also test mid-approval crash (marker + journal still on disk, anchor ALREADY APPROVED) where ledger is altered before resume!
        mid176_src = os.path.join(l_root, "mid176.jsonl")
        register_new_ledger(mid176_src, anc)
        LedgerV0617(mid176_src, anc).transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        write_append_fsync(mid176_src, b'{"cut')
        quarantine_and_recover_segment(mid176_src, mid176_src + ".q", mid176_src + ".r", anc)
        l_mid176 = LedgerV0617(mid176_src + ".r", anc)
        expect_err(
            lambda: inject_persistence_fault("ap.marker_unlink", "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP").__enter__() and None,
        )
        try:
            with inject_persistence_fault("ap.marker_unlink", "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP"):
                l_mid176.resume_from_recovery(signers["approver"], True)
        except FaultInjectedError:
            pass
        assert anc.get_entry(mid176_src + ".r")["status"] == "APPROVED"
        assert os.path.exists(pending_marker_path(mid176_src + ".r"))
        saved_mid176 = open(mid176_src + ".r", "rb").read()
        mid_ent = anc.get_entry(mid176_src + ".r")
        ext_mid = sign_and_finalize_event(core_valid, mid_ent["current_head_digest"], signers["orchestrator"])
        write_append_fsync(mid176_src + ".r", (canonical_json(ext_mid) + "\n").encode("utf-8"))
        h176_mid_blocked = (
            expect_err(lambda: l_mid176.resume_from_recovery(signers["approver"], True), substr="H-176")
            and os.path.exists(pending_marker_path(mid176_src + ".r"))  # Marker NOT removed!
        )
        write_atomic_replace(mid176_src + ".r", saved_mid176)
        assert l_mid176.resume_from_recovery(signers["approver"], True)["status"] == "IDEMPOTENT_RESUME_COMPLETED"
        write_atomic_replace(s173_p + ".rec", saved_evolved_173)
        add("H-176_altered_ledger_post_approval_rejected_before_resume_completion", h176_rollback_blocked and h176_append_blocked and h176_mid_blocked)

        # H-180 (P1-07): Arbitrary/corrupt `.approval_op.json` in `APPROVED` state -> preserved on disk & fails closed!
        ap_op_173 = approval_op_journal_path(s173_p + ".rec")
        bad_journals = [
            b"not-valid-json{{{",
            canonical_bytes({"arbitrary": "file"}),
            canonical_bytes({
                "schema": APPROVAL_OP_SCHEMA,
                "policy_version": POLICY_VERSION,
                "recovery_op_id": mf_173["recovery_op_id"],
                "manifest_sha256": sha256_json(mf_173),
                "approval_digest": "f" * 64,  # Mismatched digest!
                "phase": "ANCHOR_APPROVED",
            }),
            canonical_bytes({
                "schema": APPROVAL_OP_SCHEMA,
                "policy_version": POLICY_VERSION,
                "recovery_op_id": mf_173["recovery_op_id"],
                "manifest_sha256": sha256_json(mf_173),
                "approval_digest": anc.get_entry(s173_p + ".rec")["approval_digest"],
                "phase": "JOURNAL_RECORDED",  # Impossible phase when already APPROVED!
            }),
        ]
        h180_ok = True
        for raw_bad_j in bad_journals:
            write_atomic_replace(ap_op_173, raw_bad_j)
            rej_resume = expect_err(lambda: l_173_rec.resume_from_recovery(signers["approver"], True), substr="H-180")
            preserved_after_resume = os.path.exists(ap_op_173) and open(ap_op_173, "rb").read() == raw_bad_j
            rej_ro = expect_err(lambda: l_173_rec.verify_integrity_read_only(), substr="H-180")
            if not (rej_resume and preserved_after_resume and rej_ro):
                h180_ok = False
        os.unlink(ap_op_173)
        assert l_173_rec.verify_writable_state()["verified"] is True
        add("H-180_arbitrary_approval_journal_in_approved_state_preserved_and_rejected", h180_ok)

        # ===================================================================
        # BLOCK 3 — Transaction Continuity: H-177 & H-178
        # ===================================================================
        tx177_p = os.path.join(l_root, "tx177.jsonl")
        register_new_ledger(tx177_p, anc, ledger_id="led-tx177")
        l_tx177 = LedgerV0617(tx177_p, anc)
        l_tx177.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])

        try:
            with inject_persistence_fault("tx.append", "BEFORE_WRITE"):
                l_tx177.register_evidence("e1", "H1", "SUPPORT", "obs-tx", signer=signers["observer"])
        except FaultInjectedError:
            pass

        tx_j_p = tx_intent_journal_path(tx177_p)
        valid_tx_intent_bytes = open(tx_j_p, "rb").read()
        valid_tx_intent = json.loads(valid_tx_intent_bytes.decode("utf-8"))

        # H-177 (P1-02): Corrupt EVERY ONE of the 10 fields individually (+ extra key, missing key, corrupt JSON, bad sig, bad event_digest)
        tx_corruptions = []
        tx_corruptions.append(("raw_corrupt_json", b"{corrupt"))
        tx_corruptions.append(("extra_key", canonical_bytes({**valid_tx_intent, "extra": 1})))
        minus_one = {k: v for k, v in valid_tx_intent.items() if k != "ledger_id"}
        tx_corruptions.append(("missing_key", canonical_bytes(minus_one)))
        tx_corruptions.append(("schema", canonical_bytes({**valid_tx_intent, "schema": "wrong"})))
        tx_corruptions.append(("policy_version", canonical_bytes({**valid_tx_intent, "policy_version": "ocrh-policy-v0.6.16"})))
        tx_corruptions.append(("ledger_id", canonical_bytes({**valid_tx_intent, "ledger_id": "led-other"})))
        tx_corruptions.append(("prev_head_digest", canonical_bytes({**valid_tx_intent, "prev_head_digest": "0" * 64})))
        tx_corruptions.append(("prev_event_count", canonical_bytes({**valid_tx_intent, "prev_event_count": 5})))
        tx_corruptions.append(("prev_file_sha256", canonical_bytes({**valid_tx_intent, "prev_file_sha256": "1" * 64})))
        tx_corruptions.append(("new_head_digest", canonical_bytes({**valid_tx_intent, "new_head_digest": "2" * 64})))
        tx_corruptions.append(("new_event_count", canonical_bytes({**valid_tx_intent, "new_event_count": 99})))
        tx_corruptions.append(("new_file_sha256", canonical_bytes({**valid_tx_intent, "new_file_sha256": "3" * 64})))

        bad_ev_sig = copy.deepcopy(valid_tx_intent)
        bad_ev_sig["signed_event"]["actor_signature_ed25519"] = "44" * 64
        bad_ev_sig["signed_event"].pop("event_digest", None)
        bad_ev_sig["signed_event"]["event_digest"] = sha256_json(bad_ev_sig["signed_event"])
        bad_ev_sig["new_head_digest"] = bad_ev_sig["signed_event"]["event_digest"]
        tx_corruptions.append(("signed_event_bad_ed25519_sig", canonical_bytes(bad_ev_sig)))

        bad_ev_dig = copy.deepcopy(valid_tx_intent)
        bad_ev_dig["signed_event"]["raw_tamper"] = True
        tx_corruptions.append(("signed_event_bad_digest", canonical_bytes(bad_ev_dig)))

        h177_all_rejected = True
        for label, bad_bytes in tx_corruptions:
            write_atomic_replace(tx_j_p, bad_bytes)
            rejected = expect_err(lambda: l_tx177.reconcile_in_flight_tx())
            still_preserved = os.path.exists(tx_j_p) and open(tx_j_p, "rb").read() == bad_bytes
            if not (rejected and still_preserved):
                h177_all_rejected = False
        write_atomic_replace(tx_j_p, valid_tx_intent_bytes)
        add("H-177_individual_tx_intent_field_corruptions_rejected_and_preserved", h177_all_rejected)

        # H-178 (P1-01): Diverge `current_event_count` or `current_file_sha256` on anchor while `current_head_digest` matches -> Journal NOT removed!
        tx177_key = anc._canon_key(tx177_p)
        ent_orig = anc.get_entry(tx177_p)

        # Test divergence 1: `current_file_sha256` differs while `current_head_digest` & `current_event_count` match!
        with mock.patch.object(
            anc,
            "get_entry",
            return_value={**ent_orig, "current_file_sha256": "9" * 64},
        ):
            div_sha_blocked = expect_err(lambda: l_tx177.reconcile_in_flight_tx(), substr="H-178")
            preserved_1 = os.path.exists(tx_j_p)

        # Test divergence 2: `current_event_count` differs while `current_head_digest` & `current_file_sha256` match!
        with mock.patch.object(
            anc,
            "get_entry",
            return_value={**ent_orig, "current_event_count": ent_orig["current_event_count"] + 1},
        ):
            div_cnt_blocked = expect_err(lambda: l_tx177.reconcile_in_flight_tx(), substr="H-178")
            preserved_2 = os.path.exists(tx_j_p)

        # With true matching anchor triple, rollback succeeds cleanly!
        rec_ok_178 = l_tx177.reconcile_in_flight_tx()
        add(
            "H-178_anchor_count_or_sha_divergence_blocks_tx_rollback_and_preserves_journal",
            div_sha_blocked and preserved_1 and div_cnt_blocked and preserved_2 and rec_ok_178["status"] == "ROLLED_BACK_UNAPPENDED_INTENT",
        )

        # ===================================================================
        # BLOCK 4 — 6-Stage Fault Injection Matrix (H-179) & Concurrency (H-184)
        # ===================================================================
        # H-179a: Impossible recovery phase/artifact combinations rejected!
        imp_src = os.path.join(l_root, "imp_src.jsonl")
        register_new_ledger(imp_src, anc)
        LedgerV0617(imp_src, anc).transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        write_append_fsync(imp_src, b'{"tail_cut')
        imp_q, imp_r = imp_src + ".q", imp_src + ".r"
        try:
            with inject_persistence_fault("rec.manifest", "BEFORE_WRITE"):
                quarantine_and_recover_segment(imp_src, imp_q, imp_r, anc)
        except FaultInjectedError:
            pass
        # Right now: Q and R exist, phase="RECOVERED_PUBLISHED".
        # Attack 1: Delete Q while R still exists (non-monotonic artifact gap `[False, True, False, ...]`)!
        saved_imp_q = open(imp_q, "rb").read()
        os.unlink(imp_q)
        gap_blocked = expect_err(
            lambda: quarantine_and_recover_segment(imp_src, imp_q, imp_r, anc),
            substr="H-179: IMPOSSIBLE_RECOVERY_ARTIFACT_VECTOR",
        )
        write_atomic_exclusive_link(imp_q, saved_imp_q)

        # Attack 2: Advance journal `phase` to `"PENDING_PUBLISHED"` while MF and MK do not exist!
        imp_j_p = recovery_op_journal_path(imp_r)
        saved_imp_j = open(imp_j_p, "rb").read()
        tampered_j = json.loads(saved_imp_j.decode("utf-8"))
        tampered_j["phase"] = "PENDING_PUBLISHED"
        write_atomic_replace(imp_j_p, canonical_bytes(tampered_j))
        phase_lie_blocked = expect_err(
            lambda: quarantine_and_recover_segment(imp_src, imp_q, imp_r, anc),
            substr="H-179: RECOVERY_JOURNAL_PHASE_ARTIFACT_MISMATCH",
        )
        write_atomic_replace(imp_j_p, saved_imp_j)
        # Valid resumption completes from proven phase `RECOVERED_PUBLISHED`!
        mf_imp_done = quarantine_and_recover_segment(imp_src, imp_q, imp_r, anc)
        add("H-179a_impossible_recovery_phase_and_artifact_vectors_rejected", gap_blocked and phase_lie_blocked and mf_imp_done["valid_events_recovered"] == 1)

        # H-179b: Full 6-Boundary Fault Injection Matrix across:
        #   (1) `_run_tx`
        #   (2) `quarantine_and_recover_segment`
        #   (3) `resume_from_recovery`
        #   (4) `AnchorAuthorityService` + `MonotonicEpochWitness`
        # Verifying `\forall f \in F, Recovery(f) \in {CONSISTENT, FAIL_CLOSED}` and zero false confirmations!

        # 1. `_run_tx` across all 6 persistence sub-boundaries
        tx_matrix_specs = [
            ("tx.intent", "BEFORE_WRITE"),
            ("tx.intent", "DURING_WRITE"),
            ("tx.intent", "AFTER_WRITE_BEFORE_FSYNC"),
            ("tx.append", "BEFORE_WRITE"),
            ("tx.append", "DURING_WRITE"),
            ("tx.append", "AFTER_WRITE_BEFORE_FSYNC"),
            ("tx.flow", "AFTER_FSYNC_BEFORE_ANCHOR"),
            ("tx.cleanup", "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP"),
            ("tx.cleanup", "DURING_JOURNAL_CLEANUP"),
        ]
        tx_matrix_ok = True
        for idx_m, (tag, stage) in enumerate(tx_matrix_specs):
            m_p = os.path.join(l_root, f"mtx_tx_{idx_m}.jsonl")
            register_new_ledger(m_p, anc)
            lm = LedgerV0617(m_p, anc)
            lm.transition("c0", "H0", "CREATE", "INIT", signer=signers["orchestrator"])
            got_fault = False
            try:
                with inject_persistence_fault(tag, stage):
                    lm.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
            except FaultInjectedError:
                got_fault = True
            if not got_fault:
                tx_matrix_ok = False
                continue

            if (tag, stage) == ("tx.append", "DURING_WRITE"):
                # Partial bytes written to JSONL -> reconcile MUST fail closed requiring quarantine recovery!
                fc = expect_err(lambda: lm.reconcile_in_flight_tx(), substr="TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY")
                fc_wr = expect_err(lambda: lm.verify_writable_state())
                mf_m = quarantine_and_recover_segment(m_p, m_p + ".q", m_p + ".r", anc)
                lm_r = LedgerV0617(m_p + ".r", anc)
                lm_r.resume_from_recovery(signers["approver"], True)
                if not (fc and fc_wr and mf_m["valid_events_recovered"] == 1 and lm_r.verify_writable_state()["writable"]):
                    tx_matrix_ok = False
            else:
                lm.reconcile_in_flight_tx()
                st_after = lm.verify_writable_state()
                if not (st_after["verified"] and st_after["event_count"] in (1, 2)):
                    tx_matrix_ok = False
        add("H-179b_fault_matrix_tx_all_6_sub_boundaries", tx_matrix_ok)

        # 2. `quarantine_and_recover_segment` across all 6 persistence sub-boundaries
        rec_matrix_specs = [
            ("rec.journal_init", "BEFORE_WRITE"),
            ("rec.journal_init", "DURING_WRITE"),
            ("rec.journal_init", "AFTER_WRITE_BEFORE_FSYNC"),
            ("rec.quarantine", "BEFORE_WRITE"),
            ("rec.quarantine", "DURING_WRITE"),
            ("rec.quarantine", "AFTER_WRITE_BEFORE_FSYNC"),
            ("rec.recovered", "DURING_WRITE"),
            ("rec.manifest", "AFTER_WRITE_BEFORE_FSYNC"),
            ("rec.pending", "BEFORE_WRITE"),
            ("rec.flow", "AFTER_FSYNC_BEFORE_ANCHOR"),
            ("rec.cleanup", "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP"),
            ("rec.cleanup", "DURING_JOURNAL_CLEANUP"),
        ]
        rec_matrix_ok = True
        for idx_m, (tag, stage) in enumerate(rec_matrix_specs):
            rs_p = os.path.join(l_root, f"mtx_rec_{idx_m}.jsonl")
            register_new_ledger(rs_p, anc)
            LedgerV0617(rs_p, anc).transition("c0", "H0", "CREATE", "INIT", signer=signers["orchestrator"])
            write_append_fsync(rs_p, b'{"crash_tail')
            rq_p, rr_p = rs_p + ".q", rs_p + ".r"
            got_fault = False
            try:
                with inject_persistence_fault(tag, stage):
                    quarantine_and_recover_segment(rs_p, rq_p, rr_p, anc)
            except FaultInjectedError:
                got_fault = True
            if not got_fault:
                rec_matrix_ok = False
                continue
            # Never writable mid-recovery!
            never_writable_mid = expect_err(lambda: LedgerV0617(rr_p, anc).verify_writable_state())
            mf_done = quarantine_and_recover_segment(rs_p, rq_p, rr_p, anc)
            ro_done = LedgerV0617(rr_p, anc).verify_integrity_read_only()
            if not (never_writable_mid and mf_done["valid_events_recovered"] == 1 and ro_done["integrity_verified"] and ro_done["anchor_status"] == "PENDING"):
                rec_matrix_ok = False
        add("H-179c_fault_matrix_recovery_all_6_sub_boundaries", rec_matrix_ok)

        # 3. `resume_from_recovery` across all 6 persistence sub-boundaries
        ap_matrix_specs = [
            ("ap.journal", "BEFORE_WRITE"),
            ("ap.journal", "DURING_WRITE"),
            ("ap.record", "DURING_WRITE"),
            ("ap.record", "AFTER_WRITE_BEFORE_FSYNC"),
            ("ap.flow", "AFTER_FSYNC_BEFORE_ANCHOR"),
            ("ap.marker_unlink", "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP"),
            ("ap.cleanup", "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP"),
            ("ap.cleanup", "DURING_JOURNAL_CLEANUP"),
        ]
        ap_matrix_ok = True
        for idx_m, (tag, stage) in enumerate(ap_matrix_specs):
            as_p = os.path.join(l_root, f"mtx_ap_{idx_m}.jsonl")
            register_new_ledger(as_p, anc)
            LedgerV0617(as_p, anc).transition("c0", "H0", "CREATE", "INIT", signer=signers["orchestrator"])
            write_append_fsync(as_p, b'{"crash_tail')
            aq_p, ar_p = as_p + ".q", as_p + ".r"
            quarantine_and_recover_segment(as_p, aq_p, ar_p, anc)
            got_fault = False
            try:
                with inject_persistence_fault(tag, stage):
                    LedgerV0617(ar_p, anc).resume_from_recovery(signers["approver"], True)
            except FaultInjectedError:
                got_fault = True
            if not got_fault:
                ap_matrix_ok = False
                continue
            # Unless fault was at `DURING_JOURNAL_CLEANUP` (where `.approval_op.json` was ALREADY unlinked at completion),
            # intermediate state MUST fail closed for writes!
            if not (tag == "ap.cleanup" and stage == "DURING_JOURNAL_CLEANUP"):
                if not expect_err(lambda: LedgerV0617(ar_p, anc).verify_writable_state()):
                    ap_matrix_ok = False
            LedgerV0617(ar_p, anc).resume_from_recovery(signers["approver"], True)
            if not LedgerV0617(ar_p, anc).verify_writable_state()["writable"]:
                ap_matrix_ok = False
        add("H-179d_fault_matrix_approval_all_6_sub_boundaries", ap_matrix_ok)

        # 4. `AnchorAuthorityService` + `MonotonicEpochWitness` two-step commit crash reconciliation across 6 boundaries
        anc_matrix_specs = [
            ("anchor.intent", "BEFORE_WRITE"),
            ("anchor.intent", "DURING_WRITE"),
            ("witness.write", "BEFORE_WRITE"),
            ("anchor.flow", "AFTER_FSYNC_BEFORE_ANCHOR"),
            ("anchor.write", "DURING_WRITE"),
            ("anchor.cleanup", "AFTER_ANCHOR_BEFORE_JOURNAL_CLEANUP"),
            ("anchor.cleanup", "DURING_JOURNAL_CLEANUP"),
        ]
        anc_matrix_ok = True
        for idx_m, (tag, stage) in enumerate(anc_matrix_specs):
            al_p = os.path.join(l_root, f"mtx_anc_{idx_m}.jsonl")
            got_fault = False
            try:
                with inject_persistence_fault(tag, stage):
                    reserve_new_ledger(al_p, anc, ledger_id=f"led-anc-m-{idx_m}")
            except FaultInjectedError:
                got_fault = True
            if not got_fault:
                anc_matrix_ok = False
                continue
            anc.reconcile_in_flight_anchor_commit()
            # Anchor + Witness must be 100% consistent after reconciliation!
            doc_ok = anc.load_verified_unlocked()
            if not isinstance(doc_ok["registry_epoch"], int):
                anc_matrix_ok = False
        add("H-179e_fault_matrix_anchor_and_witness_all_6_sub_boundaries", anc_matrix_ok)

        # H-184: Concurrent multi-process writers + fsync/write fault injection (no fork, no silent loss, no false confirmation)
        ts_recs = ts.to_dict()["principals"]
        wit_priv = signers["witness"].private_key_hex()
        anc_priv = signers["anchor"].private_key_hex()
        orch_priv = signers["orchestrator"].private_key_hex()
        obs_priv = signers["observer"].private_key_hex()

        # (a) 4-process barrier clean multi-writer (8 events, zero forks)
        mp_p = os.path.join(l_root, "mp_v0617.jsonl")
        register_new_ledger(mp_p, anc)
        bar4 = multiprocessing.Barrier(4)
        q4 = multiprocessing.Queue()
        procs = [
            multiprocessing.Process(
                target=_mp_distinct_writer_v0617,
                args=(i, mp_p, anc_p, l_root, w_root, ts_recs, wit_priv, anc_priv, orch_priv, obs_priv, bar4, q4),
            )
            for i in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=40)
        mp_outs = [q4.get(timeout=5) for _ in range(4)]
        mp_audit = LedgerV0617(mp_p, anc).verify_writable_state()

        # (b) 4-process barrier race on same hypothesis -> 1 WIN, 3 EXPECTED_LOSS
        race_p = os.path.join(l_root, "mp_race_v0617.jsonl")
        register_new_ledger(race_p, anc)
        bar_r = multiprocessing.Barrier(4)
        q_r = multiprocessing.Queue()
        r_procs = [
            multiprocessing.Process(
                target=_mp_race_same_h_writer_v0617,
                args=(i, race_p, anc_p, l_root, w_root, ts_recs, wit_priv, anc_priv, orch_priv, bar_r, q_r),
            )
            for i in range(4)
        ]
        for p in r_procs:
            p.start()
        for p in r_procs:
            p.join(timeout=40)
        race_outs = [q_r.get(timeout=5) for _ in range(4)]

        # (c) 4-process barrier contention where worker 0 gets `BEFORE_WRITE` fault and worker 1 gets `AFTER_WRITE_BEFORE_FSYNC` fault while workers 2 & 3 commit normally!
        fmp_p = os.path.join(l_root, "mp_fault_v0617.jsonl")
        register_new_ledger(fmp_p, anc)
        bar_f = multiprocessing.Barrier(4)
        q_f = multiprocessing.Queue()
        stages_for_workers = ["BEFORE_WRITE", "AFTER_WRITE_BEFORE_FSYNC", None, None]
        f_procs = [
            multiprocessing.Process(
                target=_mp_fsync_fault_contender_v0617,
                args=(i, stages_for_workers[i], fmp_p, anc_p, l_root, w_root, ts_recs, wit_priv, anc_priv, orch_priv, bar_f, q_f),
            )
            for i in range(4)
        ]
        for p in f_procs:
            p.start()
        for p in f_procs:
            p.join(timeout=40)
        f_outs = [q_f.get(timeout=5) for _ in range(4)]
        fmp_led = LedgerV0617(fmp_p, anc)
        fmp_led.reconcile_in_flight_tx()
        fmp_audit = fmp_led.verify_writable_state()
        proj_fmp, _ = replay_v0617(fmp_p, ts)

        # Verify: ZERO false confirmations, EVERY "COMMITTED" event_id IS in `proj_fmp.event_by_id` (zero silent loss!), and full chain verified!
        no_false_confirm = all(st != "FALSE_CONFIRMATION_BUG" for st, _, _ in f_outs)
        committed_eids = [eid for st, _, eid in f_outs if st == "COMMITTED" or st == "FAULT_RECONCILED:COMMITTED_APPENDED_INTENT"]
        rolled_back_eids = [eid for st, _, eid in f_outs if st == "FAULT_RECONCILED:ROLLED_BACK_UNAPPENDED_INTENT"]
        no_silent_loss = all(eid in proj_fmp.event_by_id for eid in committed_eids) and all(eid not in proj_fmp.event_by_id for eid in rolled_back_eids)
        expected_total_events = len(committed_eids)

        add(
            "H-184_concurrent_multiprocess_writers_and_fsync_faults_zero_fork_loss_or_false_confirm",
            all(st == "OK" for st, _ in mp_outs)
            and mp_audit["event_count"] == 8
            and race_outs.count("WIN") == 1
            and race_outs.count("EXPECTED_LOSS") == 3
            and no_false_confirm
            and no_silent_loss
            and len(committed_eids) >= 3  # workers 2, 3 + worker 1 (appended before fsync)
            and len(rolled_back_eids) == 1  # worker 0 (BEFORE_WRITE)
            and fmp_audit["event_count"] == expected_total_events
            and fmp_audit["verified"] is True,
        )

        # ===================================================================
        # BLOCK 5 — Manifest Provenance (H-169) & Full Public API Homologation (H-172)
        # ===================================================================
        valid_mf = json.load(open(manifest_sidecar_path(s173_p + ".rec"), encoding="utf-8"))
        mid_dir = os.path.join(l_root, "sym_mid")
        os.makedirs(mid_dir, exist_ok=True)
        orig_islink = os.path.islink
        with mock.patch("os.path.islink", side_effect=lambda p: True if os.path.normcase(p) == os.path.normcase(mid_dir) else orig_islink(p)):
            sym_blocked = expect_err(
                lambda: assert_safe_path_no_symlinks(os.path.join(mid_dir, "sub", "x.jsonl"), l_root),
                substr="SYMLINK_COMPONENT_REJECTED",
            )
        add(
            "H-169_closed_manifest_path_collisions_symlinks_and_retention_rules",
            sym_blocked
            and expect_err(lambda: validate_manifest_v0617(dict(valid_mf, last_valid_event_digest="GENESIS"), s173_p + ".rec", l_root), substr="NONZERO_COUNT_REQUIRES_HEX64_HEAD")
            and expect_err(lambda: validate_manifest_v0617(dict(valid_mf, quarantine_path=valid_mf["original_path"]), s173_p + ".rec", l_root), substr="PATH_COLLISION_DETECTED")
            and expect_err(lambda: validate_manifest_v0617(dict(valid_mf, original_retention_policy="NOT_RETAINED", retention_waiver_reason=None), s173_p + ".rec", l_root), substr="WAIVER_REQUIRED_WHEN_NOT_RETAINED"),
        )

        # H-172: Complete Public API & Semantic Replay Homologation
        api_p = os.path.join(l_root, "api_v0617.jsonl")
        register_new_ledger(api_p, anc)
        l_api = LedgerV0617(api_p, anc)
        l_api.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        l_api.transition("c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"])
        l_api.transition("c3", "H3", "CREATE", "INIT", signer=signers["orchestrator"])
        l_api.register_evidence("e-sup-1", "H1", "SUPPORT", "obs-1", signer=signers["observer"])
        l_api.register_evidence("e-con-1", "H1", "CONTRADICT", "glitch", signer=signers["observer"])
        l_api.register_evidence("e-h2", "H2", "SUPPORT", "obs-h2", signer=signers["observer"])
        l_api.adjudicate_evidence("adj-s1", "e-sup-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"])
        rc_blk = l_api.issue_m4_receipt("rc-blk", "H1", signer=signers["m4_gate"])
        l_api.adjudicate_evidence("adj-c1", "e-con-1", "QUALIFIED", "SUPERSEDED", signer=signers["adjudicator"], superseded_by_evidence_id="e-sup-1")
        rc_ok = l_api.issue_m4_receipt("rc-ok", "H1", signer=signers["m4_gate"])
        l_api.transition("u-stale", "H1", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])

        l_api.register_dependency("d12", "H1", "H2", signer=signers["operator"])
        l_api.register_dependency("d23", "H2", "H3", signer=signers["operator"])
        cyc_blocked = expect_err(lambda: l_api.register_dependency("d31", "H3", "H1", signer=signers["operator"]), substr="DEPENDENCY_CYCLE_REJECTED")
        arch_dep_blocked = expect_err(lambda: l_api.transition("ar1", "H1", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]), substr="PENDING_DEPENDENTS_BLOCK_ARCHIVE")
        l_api.close_dependency("cd23", "H2", "H3", signer=signers["operator"])
        l_api.close_dependency("cd12", "H1", "H2", signer=signers["operator"])

        l_api.open_mandatory_inv("io1", "INV-1", "H2", signer=signers["operator"])
        arch_inv_blocked = expect_err(lambda: l_api.transition("ar2", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]), substr="MANDATORY_INVESTIGATION_OPEN")
        l_api.close_mandatory_inv("ic1", "INV-1", "H2", signer=signers["adjudicator"])
        l_api.transition("ar2-ok", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
        l_api.transition("re2", "H2", "REACTIVATE", "REACTIVATE_NEW_EVIDENCE", signer=signers["orchestrator"])
        l_api.adjudicate_evidence("adj-h2", "e-h2", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"])
        l_api.issue_m4_receipt("rc-h2", "H2", signer=signers["m4_gate"])
        l_api.transition("res-h2", "H2", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-h2")
        reop = l_api.transition("ro-h2", "H2", "REOPEN", "REOPEN_CHALLENGE", signer=signers["orchestrator"])

        stale_blocked = expect_err(lambda: l_api.transition("res-stale", "H1", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-ok"), substr="INVALID_OR_STALE_RECEIPT")
        bl_blocked = expect_err(lambda: replay_bytes_v0617(b"\n", ts), substr="EMPTY_LINE_FORBIDDEN")
        nn_blocked = expect_err(lambda: replay_bytes_v0617(b"{}", ts), substr="MISSING_TRAILING_NEWLINE")

        add(
            "H-172_full_public_api_m4_dependencies_investigations_episodes_and_replay_negatives",
            rc_blk["all_pass"] is False
            and rc_ok["all_pass"] is True
            and stale_blocked
            and cyc_blocked
            and arch_dep_blocked
            and arch_inv_blocked
            and reop["episode_id"] == "H2-ep3"
            and bl_blocked
            and nn_blocked
            and l_api.verify_writable_state()["verified"] is True,
        )

    # =======================================================================
    # Persist Durable Sample Bundle (Disjoint Witness + Ledger Domains)
    # =======================================================================
    sample_dir = os.path.join(evidence_dir, "sample-persisted-run")
    if os.path.exists(sample_dir):
        shutil.rmtree(sample_dir)
    p_l_root, p_w_root, p_wit, p_anc_p, p_anc = make_test_env(sample_dir, signers, ts)
    with open(os.path.join(sample_dir, "trust_store_public_keys.json"), "w", encoding="utf-8") as tf:
        json.dump(ts.to_dict(), tf, indent=2, sort_keys=True)

    p_orig = os.path.join(p_l_root, "primary_ledger.jsonl")
    register_new_ledger(p_orig, p_anc, ledger_id="led-persisted-primary")
    l_p = LedgerV0617(p_orig, p_anc)
    l_p.transition("c1", "H-PERSIST", "CREATE", "INIT", signer=signers["orchestrator"])
    l_p.register_evidence("ev-p1", "H-PERSIST", "SUPPORT", "persisted-observation", signer=signers["observer"])
    write_append_fsync(p_orig, b'{"corrupted_crash_tail')

    p_quar = os.path.join(p_l_root, "primary_ledger.quarantine.jsonl")
    p_rec = os.path.join(p_l_root, "recovered_ledger.jsonl")
    quarantine_and_recover_segment(p_orig, p_quar, p_rec, p_anc, recovered_ledger_id="led-persisted-recovered")
    l_p_rec = LedgerV0617(p_rec, p_anc)
    ro_before_approve = l_p_rec.verify_integrity_read_only()
    l_p_rec.resume_from_recovery(signers["approver"], True)
    l_p_rec.adjudicate_evidence("adj-p1", "ev-p1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"])
    l_p_rec.issue_m4_receipt("rc-p1", "H-PERSIST", signer=signers["m4_gate"])
    l_p_rec.transition("res-p1", "H-PERSIST", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-p1")
    persisted_writable = l_p_rec.verify_writable_state()
    persisted_quar_ro = LedgerV0617(p_orig, p_anc).verify_integrity_read_only()
    add(
        "PERSISTED_DISJOINT_WITNESS_AND_LEDGER_END_TO_END_AUDIT",
        ro_before_approve["integrity_verified"] is True
        and ro_before_approve["writable"] is False
        and persisted_writable["writable"] is True
        and persisted_writable["event_count"] == 5
        and persisted_quar_ro["integrity_verified"] is True
        and persisted_quar_ro["writable"] is False
        and persisted_quar_ro["superseded_from_status"] == "REGISTERED_CLEAN",
    )

    passed = sum(1 for c in checks if c["status"] == "PASSED")
    report = {
        "schema": "aaca-v0617-test-execution-report",
        "policy_version": POLICY_VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "os_platform": platform.platform(),
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
        "authority_scope": AUTHORITY_SCOPE,
        "anchor_deployment_scope": ANCHOR_DEPLOYMENT_SCOPE,
        "external_writer_scope": EXTERNAL_WRITER_SCOPE,
        "epistemic_boundary": "LEDGER_INTEGRITY_VERIFIED_IN_SCOPE_ONLY | NOT_EXTERNAL_PKI_OR_REMOTE_BFT_WITNESS | NOT_PREREGISTERED | NOT_INDEPENDENTLY_VERIFIED | NOT_APPROVED | NOT_FROZEN | AGI_NOT_DEMONSTRATED",
        "persisted_sample_audit": persisted_writable,
        "persisted_quarantined_source_audit": persisted_quar_ro,
        "checks": checks,
    }
    report_path = os.path.join(evidence_dir, "test-execution-report-v0.6.17.json")
    write_atomic_replace(report_path, json.dumps(report, indent=2, sort_keys=True).encode("utf-8"))
    return report


def write_sha256_manifest(v0617_root: str) -> str:
    entries = []
    for root, _, files in os.walk(v0617_root):
        if "__pycache__" in root:
            continue
        for fn in sorted(files):
            if fn == "MANIFEST.sha256" or fn.endswith(".lock"):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, v0617_root).replace("\\", "/")
            entries.append(f"{sha256_file(full)}  {rel}")
    entries.sort(key=lambda line: line.split("  ", 1)[1])
    mf_path = os.path.join(v0617_root, "MANIFEST.sha256")
    write_atomic_replace(mf_path, ("\n".join(entries) + "\n").encode("utf-8"))
    return mf_path


if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.abspath(__file__))
    ev_dir = os.path.join(base_dir, "evidence")
    os.makedirs(ev_dir, exist_ok=True)
    rep = run_comprehensive_suite_v0617(ev_dir)
    mf_file = write_sha256_manifest(base_dir)
    print(json.dumps({
        "schema": rep["schema"],
        "policy_version": rep["policy_version"],
        "passed": rep["passed"],
        "total": rep["total"],
        "all_passed": rep["all_passed"],
        "persisted_sample_audit": rep["persisted_sample_audit"],
        "manifest_sha256_file": mf_file,
    }, indent=2))
    if not rep["all_passed"]:
        for c in rep["checks"]:
            if c["status"] != "PASSED":
                print("FAILED:", c, file=sys.stderr)
        raise SystemExit(1)
