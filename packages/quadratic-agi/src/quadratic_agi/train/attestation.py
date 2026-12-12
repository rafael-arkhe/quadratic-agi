from dataclasses import dataclass
from typing import Optional, Sequence, Union

from arkhe_attestation import (
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_ALGORITHM_MLDSA65,
    Attestation,
    GateDecision,
    SignedAttestation,
    evaluate,
)


@dataclass(frozen=True)
class VerifierAttestation(Attestation):
    @classmethod
    def from_domain(
        cls,
        name,
        invariant_count,
        falsifier_count,
        status,
        verifier_hash,
        tree_commit,
        mutants_executed=0,
        mutants_survived=0,
        mutants_equivalent=0,
        record_hash: Optional[str] = None,
        signature_algorithm: Optional[str] = None,
        signer_public_key: Optional[bytes] = None,
        signature: Optional[bytes] = None,
        ed25519_public_key: Optional[bytes] = None,
        ed25519_signature: Optional[bytes] = None,
        mldsa65_public_key: Optional[bytes] = None,
        mldsa65_signature: Optional[bytes] = None,
    ):
        return cls(
            name=name,
            item_count=invariant_count,
            falsifier_count=falsifier_count,
            status=status,
            artifact_hash=verifier_hash,
            tree_commit=tree_commit,
            counterexamples_executed=mutants_executed,
            counterexamples_survived=mutants_survived,
            counterexamples_equivalent=mutants_equivalent,
            record_hash=record_hash,
            signature_algorithm=signature_algorithm,
            signer_public_key=signer_public_key,
            signature=signature,
            ed25519_public_key=ed25519_public_key,
            ed25519_signature=ed25519_signature,
            mldsa65_public_key=mldsa65_public_key,
            mldsa65_signature=mldsa65_signature,
        )

    def to_signed_mldsa65(
        self, secret_key: bytes, public_key: bytes
    ) -> SignedAttestation:
        return SignedAttestation.sign_mldsa65(self, secret_key, public_key)

    def to_signed_ed25519(
        self, secret_key: bytes, public_key: bytes
    ) -> SignedAttestation:
        return SignedAttestation.sign_ed25519(self, secret_key, public_key)


def sign_verifier_attestation(
    att: VerifierAttestation,
    secret_key: bytes,
    public_key: bytes,
    algorithm: str = SIGNATURE_ALGORITHM_MLDSA65,
) -> SignedAttestation:
    if algorithm == SIGNATURE_ALGORITHM_MLDSA65:
        return SignedAttestation.sign_mldsa65(att, secret_key, public_key)
    if algorithm == SIGNATURE_ALGORITHM_ED25519:
        return SignedAttestation.sign_ed25519(att, secret_key, public_key)
    raise ValueError(f"algoritmo de assinatura não suportado: {algorithm}")


def evaluate_verifier(
    att: Union[VerifierAttestation, SignedAttestation],
    trusted_keys: Optional[Sequence[bytes]] = None,
    *,
    trusted_ed25519_keys: Sequence[bytes] = (),
    trusted_mldsa65_keys: Sequence[bytes] = (),
    ed25519_public_key: Optional[bytes] = None,
    ed25519_signature: Optional[bytes] = None,
    mldsa65_public_key: Optional[bytes] = None,
    mldsa65_signature: Optional[bytes] = None,
) -> GateDecision:
    return evaluate(
        att,
        trusted_keys=trusted_keys,
        trusted_ed25519_keys=trusted_ed25519_keys,
        trusted_mldsa65_keys=trusted_mldsa65_keys,
        ed25519_public_key=ed25519_public_key,
        ed25519_signature=ed25519_signature,
        mldsa65_public_key=mldsa65_public_key,
        mldsa65_signature=mldsa65_signature,
    )
