from dataclasses import dataclass
import hmac
import json
from typing import Optional, Sequence

try:
    from . import _native
except ImportError:
    _native = None  # type: ignore[assignment]

SIG_ALG_MLDSA65 = "ml-dsa-65"
SIG_ALG_ED25519 = "ed25519"


def _require_native():
    if _native is None:
        raise RuntimeError("kernel nativo arkhe_attestation._native indisponível")
    return _native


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
    signer_public_key: Optional[bytes] = None
    signature: Optional[bytes] = None

    def compute_record_hash(self) -> str:
        return self.compute_digest()

    def to_canonical_cbor(self) -> bytes:
        native = _require_native()
        return native.encode_attestation_cbor(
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
            self.signature_algorithm,
            self.signer_public_key,
            self.signature,
        )

    @classmethod
    def from_canonical_cbor(cls, data: bytes) -> "Attestation":
        native = _require_native()
        decoded = json.loads(native.decode_attestation_cbor(data))
        if decoded.get("signer_public_key") is not None:
            decoded["signer_public_key"] = bytes(decoded["signer_public_key"])
        if decoded.get("signature") is not None:
            decoded["signature"] = bytes(decoded["signature"])
        att = cls(**decoded)
        if att.record_hash is not None:
            expected = att.compute_digest()
            if not hmac.compare_digest(att.record_hash, expected):
                raise ValueError("record_hash inválido no CBOR canônico")
        return att

    def compute_digest(self) -> str:
        native = _require_native()
        return native.attestation_digest(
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
            self.signature_algorithm,
            self.signer_public_key,
            self.signature,
        )

    def signing_message(self) -> bytes:
        native = _require_native()
        return native.attestation_signing_message(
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
            self.signature_algorithm,
            self.signer_public_key,
            self.signature,
        )

    def sign_ed25519(self, secret_key: bytes) -> bytes:
        native = _require_native()
        return native.sign_ed25519(secret_key, self.signing_message())

    def verify_ed25519(
        self,
        public_key: bytes,
        signature: bytes,
        trusted_keys: Sequence[bytes],
    ) -> bool:
        native = _require_native()
        return native.verify_ed25519(
            public_key,
            self.signing_message(),
            signature,
            list(trusted_keys),
        )

    def sign_mldsa65(self, secret_key: bytes) -> bytes:
        native = _require_native()
        return native.sign_mldsa65(secret_key, self.signing_message())

    def verify_mldsa65(
        self,
        public_key: bytes,
        signature: bytes,
        trusted_keys: Sequence[bytes],
    ) -> bool:
        native = _require_native()
        return native.verify_mldsa65(
            public_key,
            self.signing_message(),
            signature,
            list(trusted_keys),
        )


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    return _require_native().generate_ed25519_keypair()


def generate_mldsa65_keypair() -> tuple[bytes, bytes]:
    return _require_native().generate_mldsa65_keypair()


def canonicalize_rfc0002_object(object_type: str, obj: dict) -> tuple[bytes, str, bytes]:
    return _require_native().canonicalize_rfc0002_object(object_type, json.dumps(obj))


def evaluate_rfc0002_conformance(case_input: dict) -> str:
    return _require_native().evaluate_rfc0002_conformance(json.dumps(case_input))
