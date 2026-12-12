from dataclasses import dataclass
from typing import Optional, Sequence
from arkhe_attestation import Attestation, evaluate


@dataclass(frozen=True)
class VerifierAttestation(Attestation):
    @classmethod
    def from_domain(cls, name, invariant_count, falsifier_count,
                    status, verifier_hash, tree_commit,
                    mutants_executed=0, mutants_survived=0,
                    mutants_equivalent=0,
                    record_hash: Optional[str] = None,
                    signature_algorithm: Optional[str] = None,
                    public_key: Optional[bytes] = None,
                    signature: Optional[bytes] = None):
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
            public_key=public_key,
            signature=signature,
        )


def evaluate_verifier(
    att: VerifierAttestation,
    trusted_keys: Optional[Sequence[bytes]] = None,
):
    return evaluate(att, trusted_keys=trusted_keys)
