from dataclasses import dataclass, replace
import hmac
import json
from typing import Any, Optional, Sequence, TypeVar

try:
    from . import _native
except ImportError:
    _native = None  # type: ignore[assignment]

SIG_ALG_MLDSA65 = "ml-dsa-65"
SIG_ALG_ED25519 = "ed25519"
SIGNATURE_ALGORITHM_MLDSA65 = SIG_ALG_MLDSA65
SIGNATURE_ALGORITHM_ED25519 = SIG_ALG_ED25519

SUPPORTED_SIGNATURE_ALGORITHMS = ("ed25519", "mldsa65", "ml-dsa-65")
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

_HYBRID_BYTES_FIELDS = (
    "ed25519_public_key",
    "ed25519_signature",
    "mldsa65_public_key",
    "mldsa65_signature",
)

_AttestationT = TypeVar("_AttestationT", bound="Attestation")


def _require_native():
    if _native is None:
        raise RuntimeError("kernel nativo arkhe_attestation._native indisponível")
    return _native


def _normalize_algorithm(algorithm: str) -> str:
    alg = algorithm.strip().lower()
    if alg in ("mldsa65", "ml-dsa-65"):
        return SIG_ALG_MLDSA65
    if alg == "ed25519":
        return SIG_ALG_ED25519
    raise ValueError(
        f"algoritmo de assinatura não suportado: {algorithm!r}. "
        f"Use um de: {', '.join(SUPPORTED_SIGNATURE_ALGORITHMS)}"
    )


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
    ed25519_public_key: Optional[bytes] = None
    ed25519_signature: Optional[bytes] = None
    mldsa65_public_key: Optional[bytes] = None
    mldsa65_signature: Optional[bytes] = None

    @property
    def public_key(self) -> Optional[bytes]:
        return self.signer_public_key

    def compute_record_hash(self) -> str:
        return self.compute_digest()

    def to_rfc0002_record(self) -> dict[str, Any]:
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
            self.ed25519_public_key,
            self.ed25519_signature,
            self.mldsa65_public_key,
            self.mldsa65_signature,
        )

    @classmethod
    def from_canonical_cbor(cls, data: bytes) -> "Attestation":
        native = _require_native()
        decoded = json.loads(native.decode_attestation_cbor(data))
        for field_name in (
            "signer_public_key",
            "signature",
            *_HYBRID_BYTES_FIELDS,
        ):
            if decoded.get(field_name) is not None:
                decoded[field_name] = bytes(decoded[field_name])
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

    def with_ed25519_signature(
        self: _AttestationT,
        secret_key: bytes,
        public_key: Optional[bytes] = None,
    ) -> _AttestationT:
        pk = derive_ed25519_public_key(secret_key) if public_key is None else public_key
        digest = self.compute_digest()
        sig = self.sign_ed25519(secret_key)
        return replace(
            self,
            record_hash=digest,
            signature_algorithm=SIG_ALG_ED25519,
            signer_public_key=pk,
            signature=sig,
        )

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

    def with_mldsa65_signature(
        self: _AttestationT,
        public_key: bytes,
        secret_key: bytes,
    ) -> _AttestationT:
        digest = self.compute_digest()
        sig = self.sign_mldsa65(secret_key)
        return replace(
            self,
            record_hash=digest,
            signature_algorithm=SIG_ALG_MLDSA65,
            signer_public_key=public_key,
            signature=sig,
        )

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

    def sign_hybrid(
        self: _AttestationT,
        ed25519_secret_key: bytes,
        ed25519_public_key: bytes,
        mldsa65_secret_key: bytes,
        mldsa65_public_key: bytes,
    ) -> _AttestationT:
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

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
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
            "signer_public_key": (
                self.signer_public_key.hex()
                if self.signer_public_key is not None
                else None
            ),
            "signature": (
                self.signature.hex() if self.signature is not None else None
            ),
            "ed25519_public_key": (
                self.ed25519_public_key.hex()
                if self.ed25519_public_key is not None
                else None
            ),
            "ed25519_signature": (
                self.ed25519_signature.hex()
                if self.ed25519_signature is not None
                else None
            ),
            "mldsa65_public_key": (
                self.mldsa65_public_key.hex()
                if self.mldsa65_public_key is not None
                else None
            ),
            "mldsa65_signature": (
                self.mldsa65_signature.hex()
                if self.mldsa65_signature is not None
                else None
            ),
        }
        for field_name in _HYBRID_BYTES_FIELDS:
            val = getattr(self, field_name)
            if val is not None:
                data[field_name] = val.hex()
        return data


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
        norm_alg = _normalize_algorithm(algorithm)
        if not isinstance(public_key, bytes) or not public_key:
            raise ValueError("public_key deve ser bytes não vazio")
        if not isinstance(secret_key, bytes) or not secret_key:
            raise ValueError("secret_key deve ser bytes não vazio")

        digest = attestation.compute_digest()
        if norm_alg == SIG_ALG_ED25519:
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

    @classmethod
    def sign_ed25519(
        cls,
        attestation: Attestation,
        secret_key: bytes,
        public_key: Optional[bytes] = None,
    ) -> "SignedAttestation":
        pk = derive_ed25519_public_key(secret_key) if public_key is None else public_key
        return cls.sign(attestation, SIG_ALG_ED25519, pk, secret_key)

    @classmethod
    def sign_mldsa65(
        cls,
        attestation: Attestation,
        secret_key: bytes,
        public_key: bytes,
    ) -> "SignedAttestation":
        return cls.sign(attestation, SIG_ALG_MLDSA65, public_key, secret_key)

    def to_dict(self) -> dict[str, Any]:
        att = self.attestation
        att_dict: dict[str, Any] = {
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
        }
        for field_name in _HYBRID_BYTES_FIELDS:
            val = getattr(att, field_name)
            if val is not None:
                att_dict[field_name] = val.hex()
        return {
            "schema": SIGNED_ATTESTATION_SCHEMA,
            "attestation": att_dict,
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

        att_extra = sorted(
            set(att_data.keys()) - set(_ATTESTATION_FIELDS) - set(_HYBRID_BYTES_FIELDS)
        )
        if att_extra:
            raise ValueError(
                f"campos desconhecidos na atestação: {', '.join(att_extra)}"
            )

        hybrid_kwargs: dict[str, bytes] = {}
        for field_name in _HYBRID_BYTES_FIELDS:
            raw_val = att_data.get(field_name)
            if raw_val is None:
                continue
            if not isinstance(raw_val, str) or not raw_val.strip():
                raise ValueError(
                    f"campo '{field_name}' da atestação deve ser hex não vazio"
                )
            try:
                hybrid_kwargs[field_name] = bytes.fromhex(raw_val)
            except ValueError as exc:
                raise ValueError(
                    f"campo '{field_name}' inválido (hex): {exc}"
                ) from exc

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

        attestation = attestation_cls(
            **{f: att_data[f] for f in _ATTESTATION_FIELDS},
            **hybrid_kwargs,
        )
        return cls(
            attestation=attestation,
            algorithm=algorithm,
            public_key=public_key,
            signature=signature,
            digest=digest,
        )


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    return _require_native().generate_ed25519_keypair()


def derive_ed25519_public_key(secret_key: bytes) -> bytes:
    return _require_native().derive_ed25519_public_key(secret_key)


def generate_mldsa65_keypair() -> tuple[bytes, bytes]:
    return _require_native().generate_mldsa65_keypair()


def canonicalize_rfc0002_object(object_type: str, obj: dict) -> tuple[bytes, str, bytes]:
    return _require_native().canonicalize_rfc0002_object(object_type, json.dumps(obj))


def evaluate_rfc0002_conformance(
    case_input: dict,
    trusted_keys: Optional[Sequence[bytes]] = None,
) -> str:
    keys = [bytes(k) for k in trusted_keys] if trusted_keys is not None else None
    return _require_native().evaluate_rfc0002_conformance(json.dumps(case_input), keys)
