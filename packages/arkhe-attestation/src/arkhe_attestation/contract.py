from dataclasses import dataclass, replace
import json
from typing import Optional, Sequence

from . import _native


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str = ""


@dataclass(frozen=True)
class Attestation:
    """
    Contrato base para atestações verificáveis.

    Backed by the native Rust verification kernel (`arkhe_attestation._native`)
    for RFC 8949 canonical CBOR encoding, BLAKE3 domain-separated digests,
    and Ed25519 / FIPS 204 ML-DSA-65 signature verification.
    """
    name: str
    item_count: int
    falsifier_count: int
    status: str
    artifact_hash: str
    tree_commit: str
    counterexamples_executed: int = 0
    counterexamples_survived: int = 0
    counterexamples_equivalent: int = 0
    record_hash: Optional[str] = None
    ed25519_public_key: Optional[bytes] = None
    ed25519_signature: Optional[bytes] = None
    mldsa65_public_key: Optional[bytes] = None
    mldsa65_signature: Optional[bytes] = None

    def to_rfc0002_record(self) -> dict:
        return {
            "name": self.name,
            "item_count": self.item_count,
            "falsifier_count": self.falsifier_count,
            "status": self.status,
            "artifact_hash": self.artifact_hash,
            "tree_commit": self.tree_commit,
            "counterexamples_executed": self.counterexamples_executed,
            "counterexamples_survived": self.counterexamples_survived,
            "counterexamples_equivalent": self.counterexamples_equivalent,
        }

    def canonicalize_rfc0002(self) -> tuple[bytes, str, bytes]:
        return canonicalize_rfc0002_object(
            "VerificationRecord",
            self.to_rfc0002_record(),
        )

    def sign_hybrid(
        self,
        ed25519_secret_key: bytes,
        ed25519_public_key: bytes,
        mldsa65_secret_key: bytes,
        mldsa65_public_key: bytes,
    ) -> "Attestation":
        digest = self.compute_digest()
        base = replace(self, record_hash=digest)
        ed_sig = base.sign_ed25519(ed25519_secret_key)
        pq_sig = base.sign_mldsa65(mldsa65_secret_key)
        return replace(
            base,
            ed25519_public_key=ed25519_public_key,
            ed25519_signature=ed_sig,
            mldsa65_public_key=mldsa65_public_key,
            mldsa65_signature=pq_sig,
        )

    def to_canonical_cbor(self) -> bytes:
        return _native.encode_attestation_cbor(
            self.name,
            self.item_count,
            self.falsifier_count,
            self.status,
            self.artifact_hash,
            self.tree_commit,
            self.counterexamples_executed,
            self.counterexamples_survived,
            self.counterexamples_equivalent,
            self.record_hash,
        )

    @classmethod
    def from_canonical_cbor(cls, data: bytes) -> "Attestation":
        decoded = json.loads(_native.decode_attestation_cbor(data))
        return cls(**decoded)

    def compute_digest(self) -> str:
        return _native.attestation_digest(
            self.name,
            self.item_count,
            self.falsifier_count,
            self.status,
            self.artifact_hash,
            self.tree_commit,
            self.counterexamples_executed,
            self.counterexamples_survived,
            self.counterexamples_equivalent,
            self.record_hash,
        )

    def signing_message(self) -> bytes:
        return _native.attestation_signing_message(
            self.name,
            self.item_count,
            self.falsifier_count,
            self.status,
            self.artifact_hash,
            self.tree_commit,
            self.counterexamples_executed,
            self.counterexamples_survived,
            self.counterexamples_equivalent,
            self.record_hash,
        )

    def sign_ed25519(self, secret_key: bytes) -> bytes:
        return _native.sign_ed25519(secret_key, self.signing_message())

    def verify_ed25519(
        self,
        public_key: bytes,
        signature: bytes,
        trusted_keys: Sequence[bytes],
    ) -> bool:
        return _native.verify_ed25519(
            public_key,
            self.signing_message(),
            signature,
            list(trusted_keys),
        )

    def sign_mldsa65(self, secret_key: bytes) -> bytes:
        return _native.sign_mldsa65(secret_key, self.signing_message())

    def verify_mldsa65(
        self,
        public_key: bytes,
        signature: bytes,
        trusted_keys: Sequence[bytes],
    ) -> bool:
        return _native.verify_mldsa65(
            public_key,
            self.signing_message(),
            signature,
            list(trusted_keys),
        )


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    return _native.generate_ed25519_keypair()


def generate_mldsa65_keypair() -> tuple[bytes, bytes]:
    return _native.generate_mldsa65_keypair()


def canonicalize_rfc0002_object(object_type: str, obj: dict) -> tuple[bytes, str, bytes]:
    return _native.canonicalize_rfc0002_object(object_type, json.dumps(obj))


def evaluate_rfc0002_conformance(case_input: dict) -> str:
    return _native.evaluate_rfc0002_conformance(json.dumps(case_input))
