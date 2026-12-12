from dataclasses import dataclass
import hmac
import json
from typing import Any, Optional, Sequence, TypeVar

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

SUPPORTED_SIGNATURE_ALGORITHMS = ("ed25519", "mldsa65")
SIGNED_ATTESTATION_SCHEMA = "arkhe.signed_attestation.v1"

_ATTESTATION_FIELDS = (
    "name",
    "item_count",
    "falsifier_count",
    "status",
    "artifact_hash",
    "tree_commit",
    "counterexamples_executed",
    "counterexamples_survived",
    "counterexamples_equivalent",
    "record_hash",
)

_AttestationT = TypeVar("_AttestationT", bound="Attestation")

SIGNATURE_ALGORITHM_MLDSA65 = "ml-dsa-65"
SIGNATURE_ALGORITHM_ED25519 = "ed25519"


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


@dataclass(frozen=True)
class SignedAttestation:
    """
    Envelope criptograficamente assinado para uma `Attestation`.

    Vincula o payload `Attestation` ao seu digest BLAKE3 canônico (via CBOR
    nativo em Rust) e a uma assinatura Ed25519 ou FIPS 204 ML-DSA-65.
    """
    attestation: Attestation
    algorithm: str
    public_key: bytes
    signature: bytes
    digest: str

    @classmethod
    def sign(
        cls,
        attestation: Attestation,
        algorithm: str,
        public_key: bytes,
        secret_key: bytes,
    ) -> "SignedAttestation":
        if algorithm not in SUPPORTED_SIGNATURE_ALGORITHMS:
            raise ValueError(
                f"algoritmo de assinatura não suportado: {algorithm!r}. "
                f"Use um de: {', '.join(SUPPORTED_SIGNATURE_ALGORITHMS)}"
            )
        if not isinstance(public_key, bytes) or not public_key:
            raise ValueError("public_key deve ser bytes não vazio")
        if not isinstance(secret_key, bytes) or not secret_key:
            raise ValueError("secret_key deve ser bytes não vazio")

        digest = attestation.compute_digest()
        if algorithm == "ed25519":
            signature = attestation.sign_ed25519(secret_key)
        else:
            signature = attestation.sign_mldsa65(secret_key)

        return cls(
            attestation=attestation,
            algorithm=algorithm,
            public_key=public_key,
            signature=signature,
            digest=digest,
        )

    def to_dict(self) -> dict[str, Any]:
        att = self.attestation
        return {
            "schema": SIGNED_ATTESTATION_SCHEMA,
            "attestation": {
                "name": att.name,
                "item_count": att.item_count,
                "falsifier_count": att.falsifier_count,
                "status": att.status,
                "artifact_hash": att.artifact_hash,
                "tree_commit": att.tree_commit,
                "counterexamples_executed": att.counterexamples_executed,
                "counterexamples_survived": att.counterexamples_survived,
                "counterexamples_equivalent": att.counterexamples_equivalent,
                "record_hash": att.record_hash,
            },
            "algorithm": self.algorithm,
            "public_key": self.public_key.hex(),
            "signature": self.signature.hex(),
            "digest": self.digest,
        }

    @classmethod
    def from_dict(
        cls,
        data: Any,
        attestation_cls: type[_AttestationT] = Attestation,  # type: ignore[assignment]
    ) -> "SignedAttestation":
        if not isinstance(data, dict):
            raise ValueError("envelope de atestação deve ser um objeto JSON")

        envelope_required = {"attestation", "algorithm", "public_key", "signature", "digest"}
        envelope_allowed = envelope_required | {"schema"}

        if "attestation" not in data and any(k in data for k in _ATTESTATION_FIELDS):
            raise ValueError(
                "atestação legada sem assinatura rejeitada; "
                "esperado envelope SignedAttestation assinado"
            )

        missing = sorted(envelope_required - set(data.keys()))
        if missing:
            raise ValueError(
                f"campos obrigatórios ausentes no envelope assinado: {', '.join(missing)}"
            )

        extra = sorted(set(data.keys()) - envelope_allowed)
        if extra:
            raise ValueError(
                f"campos desconhecidos no envelope assinado: {', '.join(extra)}"
            )

        schema = data.get("schema")
        if schema is not None and schema != SIGNED_ATTESTATION_SCHEMA:
            raise ValueError(f"schema de envelope não suportado: {schema!r}")

        att_data = data["attestation"]
        if not isinstance(att_data, dict):
            raise ValueError("campo 'attestation' do envelope deve ser um objeto JSON")

        att_missing = [f for f in _ATTESTATION_FIELDS if f not in att_data]
        if att_missing:
            raise ValueError(
                f"campos obrigatórios ausentes na atestação: {', '.join(att_missing)}"
            )

        att_extra = sorted(set(att_data.keys()) - set(_ATTESTATION_FIELDS))
        if att_extra:
            raise ValueError(
                f"campos desconhecidos na atestação: {', '.join(att_extra)}"
            )

        algorithm = data["algorithm"]
        if not isinstance(algorithm, str) or not algorithm.strip():
            raise ValueError("campo 'algorithm' do envelope deve ser string não vazia")

        digest = data["digest"]
        if not isinstance(digest, str) or not digest.strip():
            raise ValueError("campo 'digest' do envelope deve ser string não vazia")

        public_key_hex = data["public_key"]
        signature_hex = data["signature"]
        if not isinstance(public_key_hex, str) or not public_key_hex.strip():
            raise ValueError("campo 'public_key' do envelope deve ser hex não vazio")
        if not isinstance(signature_hex, str) or not signature_hex.strip():
            raise ValueError("campo 'signature' do envelope deve ser hex não vazio")

        try:
            public_key = bytes.fromhex(public_key_hex)
        except ValueError as exc:
            raise ValueError(f"campo 'public_key' inválido (hex): {exc}") from exc

        try:
            signature = bytes.fromhex(signature_hex)
        except ValueError as exc:
            raise ValueError(f"campo 'signature' inválido (hex): {exc}") from exc

        attestation = attestation_cls(**{f: att_data[f] for f in _ATTESTATION_FIELDS})
        return cls(
            attestation=attestation,
            algorithm=algorithm,
            public_key=public_key,
            signature=signature,
            digest=digest,
        )


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    return _require_native().generate_ed25519_keypair()


def generate_mldsa65_keypair() -> tuple[bytes, bytes]:
    return _require_native().generate_mldsa65_keypair()


def canonicalize_rfc0002_object(object_type: str, obj: dict) -> tuple[bytes, str, bytes]:
    return _require_native().canonicalize_rfc0002_object(object_type, json.dumps(obj))


def evaluate_rfc0002_conformance(case_input: dict) -> str:
    return _require_native().evaluate_rfc0002_conformance(json.dumps(case_input))
