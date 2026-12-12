"""
Contrato de atestação para suposições quânticas.

Adaptado do VerifierAttestation do quadratic-agi:
  - invariant_count → assumption_count
  - falsifier_count → falsifier_count
  - mutants → counterexamples
"""

from dataclasses import dataclass
from typing import Optional, Sequence, Union
from arkhe_attestation import Attestation, GateDecision, SignedAttestation, evaluate


@dataclass(frozen=True)
class AssumptionAttestation(Attestation):
    @classmethod
    def from_domain(
        cls,
        name,
        assumption_count,
        falsifier_count,
        status,
        model_hash,
        tree_commit,
        counterexamples_executed=0,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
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
            item_count=assumption_count,
            falsifier_count=falsifier_count,
            status=status,
            artifact_hash=model_hash,
            tree_commit=tree_commit,
            counterexamples_executed=counterexamples_executed,
            counterexamples_survived=counterexamples_survived,
            counterexamples_equivalent=counterexamples_equivalent,
            record_hash=record_hash,
            signature_algorithm=signature_algorithm,
            signer_public_key=signer_public_key,
            signature=signature,
            ed25519_public_key=ed25519_public_key,
            ed25519_signature=ed25519_signature,
            mldsa65_public_key=mldsa65_public_key,
            mldsa65_signature=mldsa65_signature,
        )


def evaluate_attestation(
    att: Union[AssumptionAttestation, SignedAttestation],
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
