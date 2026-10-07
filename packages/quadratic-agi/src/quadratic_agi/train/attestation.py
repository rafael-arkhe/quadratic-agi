from dataclasses import dataclass
from arkhe_attestation import Attestation, evaluate


@dataclass
class VerifierAttestation(Attestation):
    @classmethod
    def from_domain(cls, name, invariant_count, falsifier_count,
                    status, verifier_hash, tree_commit,
                    mutants_executed=0, mutants_survived=0,
                    mutants_equivalent=0):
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
        )


def evaluate_verifier(att: VerifierAttestation):
    return evaluate(att)
