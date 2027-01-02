#!/usr/bin/env python3
"""
v0.6.16 Primitives — Cryptography, Path Provenance, Atomic I/O & OS Kernel Locks.

Provides:
  - Asymmetric Ed25519 per-principal signing & public-key verification
    (AuthorityTrustStore holds public keys + role grants + active status only;
     private keys stay inside PrincipalSigner instances).
    Scope honesty: ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM.
  - Strict path provenance & full-ancestor symlink rejection under allowed_root.
  - Crash-atomic exclusive file publish via os.link() (no exists->replace TOCTOU)
    and atomic replace via os.replace() + parent directory fsync on POSIX.
  - Cross-platform OS kernel file lock (msvcrt.locking on Windows, fcntl.flock on
    POSIX) without unlinking lockfiles (eliminating stat->unlink TOCTOU and
    deadlocks from crashed processes).
"""

import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from collections.abc import Iterable
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from agi_core.aaca_ledger.contracts import (
    ANCHOR_DEPLOYMENT_SCOPE as ANCHOR_DEPLOYMENT_SCOPE,
)
from agi_core.aaca_ledger.contracts import (
    AUTHORITY_SCOPE,
    HEX64_ASCII_RE,
    HEX128_ASCII_RE,
    OPERATION_ROLES,
    VALID_ROLES,
    AdjudicationError,
    FaultInjectedError,
    IntegrityError,
    is_hex64,
    strict_json_loads,
    validate_hex_ascii,
)

HEX64_RE = HEX64_ASCII_RE
SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z", re.ASCII)
_O_BIN = getattr(os, "O_BINARY", 0)


def is_nonneg_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def is_pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def validate_identifier(val: object, field_name: str = "id") -> str:
    if not isinstance(val, str) or SAFE_ID_RE.fullmatch(val) is None:
        raise IntegrityError(f"INVALID_IDENTIFIER ({field_name}={val!r})")
    return val


def canonical_json(obj) -> str:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def strict_json_loads_v0616(
    raw: str | bytes | bytearray,
    *,
    context: str = "INVALID_JSON",
) -> Any:
    """Desserializa JSON estritamente fail-closed (F0.1), levantando `IntegrityError`.

    Rejeita chaves duplicadas, colisões Unicode NFC, `NaN`/`Infinity`/`-Infinity`,
    overflow numérico (`1e309`) e surrogates UTF-16.
    """
    try:
        return strict_json_loads(raw)
    except IntegrityError as exc:
        raise IntegrityError(f"{context}: {exc}") from exc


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
    """Holds an individual principal's Ed25519 private key (never stored in Ledger)."""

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
        try:
            validated_hex = validate_hex_ascii(priv_hex, expected_length=64, field_name="priv_hex")
        except IntegrityError as exc:
            raise IntegrityError(f"INVALID_ED25519_PRIVKEY_HEX: {exc}") from exc
        try:
            private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(validated_hex))
        except Exception as exc:
            raise IntegrityError(f"INVALID_ED25519_PRIVKEY_BYTES ({principal_id})") from exc
        return cls(principal_id, role, private_key)

    def private_key_hex(self) -> str:
        return self._sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()

    def public_key_hex(self) -> str:
        raw = self._sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return raw.hex()

    def sign_obj(self, domain_tag: str, obj: dict) -> str:
        msg = domain_tag.encode("utf-8") + b"\x00" + canonical_bytes(obj)
        return self._sk.sign(msg).hex()


class AuthorityTrustStore:
    """
    Verifies principal signatures using Ed25519 public keys ONLY.
    Enforces per-operation role grants and revocation status.
    """

    def __init__(self, records: dict[str, dict] | None = None):
        self._records: dict[str, dict] = {}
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
        if not is_hex64(public_key_hex):
            raise IntegrityError(f"INVALID_ED25519_PUBKEY_HEX ({principal_id})")
        role_set = sorted(set(roles))
        if not role_set or any(r not in VALID_ROLES for r in role_set):
            raise IntegrityError(f"INVALID_PRINCIPAL_ROLES ({principal_id}: {role_set})")
        if not isinstance(active, bool):
            raise IntegrityError("ACTIVE_FLAG_MUST_BE_BOOL")
        # Validate point decoding upfront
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
            "schema": "aaca-trust-store-v0.6.16",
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
        if claimed_role not in allowed_roles or claimed_role not in rec["roles"]:
            raise AdjudicationError(
                f"UNAUTHORIZED_ROLE ({principal_id} with role={claimed_role!r} cannot {operation})"
            )
        if not isinstance(signature_hex, str) or len(signature_hex) != 128:
            raise AdjudicationError("MALFORMED_ED25519_SIGNATURE_HEX")
        if HEX128_ASCII_RE.fullmatch(signature_hex) is None:
            raise AdjudicationError("NON_HEX_ED25519_SIGNATURE")
        sig_bytes = bytes.fromhex(signature_hex)
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(rec["public_key_hex"]))
        msg = domain_tag.encode("utf-8") + b"\x00" + canonical_bytes(signed_payload)
        try:
            pub.verify(sig_bytes, msg)
        except InvalidSignature as exc:
            raise AdjudicationError(
                f"ED25519_SIGNATURE_INVALID ({principal_id} on {operation})"
            ) from exc


# ---------------------------------------------------------------------------
# Path Provenance & Full Ancestor Symlink Rejection (H-160 / H-169)
# ---------------------------------------------------------------------------


def _iter_path_prefixes(path_abs: str) -> Iterable[str]:
    drive, tail = os.path.splitdrive(path_abs)
    parts = [p for p in tail.split(os.sep) if p]
    cur = drive + os.sep if drive else os.sep
    yield cur
    for part in parts:
        cur = os.path.join(cur, part)
        yield cur


def assert_safe_path_no_symlinks(
    path: str, allowed_root: str | None = None, label: str = "path"
) -> str:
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


def assert_distinct_paths(paths_with_labels: Iterable[tuple[str, str]]) -> None:
    seen: dict[str, str] = {}
    for label, p in paths_with_labels:
        canon = os.path.normcase(os.path.realpath(os.path.normpath(p)))
        if canon in seen:
            raise IntegrityError(
                f"PATH_COLLISION_DETECTED ({label} collides with {seen[canon]}: {p})"
            )
        seen[canon] = label


# ---------------------------------------------------------------------------
# Atomic & Durable File Operations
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


def write_atomic_exclusive_link(path: str, data: bytes) -> None:
    """
    Crash-atomic exclusive creation: writes temp file -> fsync -> os.link(tmp, path)
    -> unlink(tmp) -> sync_parent_dir. Never overwrites an existing target.
    """
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".arkhe-excl-", suffix=".tmp", dir=parent)
    try:
        try:
            write_all_fd(fd, data)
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


def write_atomic_replace(path: str, data: bytes) -> None:
    """Crash-atomic replacement: temp file -> fsync -> os.replace -> sync_parent_dir."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".arkhe-rep-", suffix=".tmp", dir=parent)
    replaced = False
    try:
        try:
            write_all_fd(fd, data)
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


def write_append_fsync(
    path: str,
    data: bytes,
    inject_partial_write: bool = False,
    inject_fsync_error: bool = False,
) -> None:
    created = not os.path.exists(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_BIN, 0o600)
    try:
        if inject_partial_write:
            half = max(1, len(data) // 2)
            write_all_fd(fd, data[:half])
            os.fsync(fd)
            raise FaultInjectedError("INJECTED_PARTIAL_APPEND_WRITE")
        write_all_fd(fd, data)
        if inject_fsync_error:
            raise FaultInjectedError("INJECTED_APPEND_FSYNC_ERROR")
        os.fsync(fd)
    finally:
        os.close(fd)
    if created:
        sync_parent_dir(path)


def unlink_and_sync(path: str) -> None:
    if os.path.lexists(path):
        os.unlink(path)
        sync_parent_dir(path)


# ---------------------------------------------------------------------------
# Cross-Platform OS Kernel File Lock (H-143)
# ---------------------------------------------------------------------------

if os.name == "nt":
    import msvcrt

    def _os_try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
            return True
        except OSError:
            return False

    def _os_unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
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
    OS-kernel-managed file lock on a persistent `.lock` file.
    - Never unlinks `.lock`, eliminating the stat()->unlink() TOCTOU race.
    - Kernel automatically releases the lock if the holding OS process crashes.
    - Verifies no symlinks and (st_dev, st_ino) stability after locking.
    - Byte [0, 1) is reserved exclusively for kernel locking; diagnostic owner
      metadata is written at offset >= 16 only while holding the lock.
    """

    def __init__(self, lock_path: str, timeout_sec: float = 5.0):
        self.lock_path = lock_path
        self.timeout_sec = float(timeout_sec)
        self._fd: int | None = None
        self._dev_ino: tuple[int, int] | None = None
        self.token: str | None = None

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
                    if os.path.islink(self.lock_path) or (st_fd.st_dev, st_fd.st_ino) != (
                        st_path.st_dev,
                        st_path.st_ino,
                    ):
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
    Acquires multiple `KernelFileLock` instances in strict canonical
    lexicographical path order to prevent deadlocks across multi-path
    operations (e.g., source + quarantine + destination recovery), and
    releases them in reverse order.
    """

    def __init__(self, lock_paths: Iterable[str], timeout_sec: float = 5.0):
        by_canon: dict[str, str] = {}
        for p in lock_paths:
            ap = os.path.abspath(p)
            ck = os.path.normcase(ap) if os.name == "nt" else ap
            by_canon[ck] = ap
        self._ordered_paths = [by_canon[k] for k in sorted(by_canon.keys())]
        self.timeout_sec = float(timeout_sec)
        self._acquired: list = []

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
        first_err: BaseException | None = None
        while self._acquired:
            lk = self._acquired.pop()
            try:
                lk.__exit__(exc_type, exc, tb)
            except BaseException as err:
                if first_err is None:
                    first_err = err
        if first_err is not None and exc is None:
            raise first_err
