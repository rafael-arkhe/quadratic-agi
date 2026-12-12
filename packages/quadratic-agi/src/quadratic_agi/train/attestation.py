from dataclasses import dataclass
from typing import Optional, Sequence, Union

from arkhe_attestation import (
    SIGNATURE_ALGORITHM_ED25519,
    SIGNATURE_ALGORITHM_MLDSA65,
    Attestation,
    GateDecision,
    SignedAttestation,
    evaluate,
    evaluate_signed,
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
    att: Union[SignedAttestation, VerifierAttestation],
    trusted_keys: Optional[Sequence[bytes]] = None,
) -> GateDecision:
    if isinstance(att, SignedAttestation):
        if trusted_keys is None:
            return GateDecision(
                False,
                "trusted_keys obrigatório para avaliar SignedAttestation",
            )
        return evaluate_signed(att, trusted_keys)
    return evaluate(att, trusted_keys=trusted_keys)
