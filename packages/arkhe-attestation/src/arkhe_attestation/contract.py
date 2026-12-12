from dataclasses import dataclass, replace
import json
from typing import Any, Optional, Sequence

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
    signature_algorithm: Optional[str] = None
    public_key: Optional[bytes] = None
    signature: Optional[bytes] = None

    def compute_record_hash(self) -> str:
        return self.compute_digest()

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

    def with_ed25519_signature(
        self,
        secret_key: bytes,
        public_key: Optional[bytes] = None,
    ) -> "Attestation":
        pk = (
            public_key
            if public_key is not None
            else _native.derive_ed25519_public_key(secret_key)
        )
        sig = self.sign_ed25519(secret_key)
        return replace(
            self,
            record_hash=self.compute_digest(),
            signature_algorithm="ed25519",
            public_key=pk,
            signature=sig,
        )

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

    def with_mldsa65_signature(
        self,
        public_key: bytes,
        secret_key: bytes,
    ) -> "Attestation":
        sig = self.sign_mldsa65(secret_key)
        return replace(
            self,
            record_hash=self.compute_digest(),
            signature_algorithm="ml-dsa-65",
            public_key=public_key,
            signature=sig,
        )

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

    def to_dict(self) -> dict[str, Any]:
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
            "record_hash": self.record_hash,
            "signature_algorithm": self.signature_algorithm,
            "public_key": self.public_key.hex() if self.public_key is not None else None,
            "signature": self.signature.hex() if self.signature is not None else None,
        }


def derive_ed25519_public_key(secret_key: bytes) -> bytes:
    return _native.derive_ed25519_public_key(secret_key)


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    return _native.generate_ed25519_keypair()


def generate_mldsa65_keypair() -> tuple[bytes, bytes]:
    return _native.generate_mldsa65_keypair()


def canonicalize_rfc0002_object(object_type: str, obj: dict) -> tuple[bytes, str, bytes]:
    return _native.canonicalize_rfc0002_object(object_type, json.dumps(obj))


def evaluate_rfc0002_conformance(case_input: dict) -> str:
    return _native.evaluate_rfc0002_conformance(json.dumps(case_input))
