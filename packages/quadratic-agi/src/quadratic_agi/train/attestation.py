from dataclasses import dataclass
from typing import Optional, Sequence
from arkhe_attestation import Attestation, GateDecision, evaluate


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
            ed25519_public_key=ed25519_public_key,
            ed25519_signature=ed25519_signature,
            mldsa65_public_key=mldsa65_public_key,
            mldsa65_signature=mldsa65_signature,
        )


def evaluate_verifier(
    att: VerifierAttestation,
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
        trusted_ed25519_keys=trusted_ed25519_keys,
        trusted_mldsa65_keys=trusted_mldsa65_keys,
        ed25519_public_key=ed25519_public_key,
        ed25519_signature=ed25519_signature,
        mldsa65_public_key=mldsa65_public_key,
        mldsa65_signature=mldsa65_signature,
    )
