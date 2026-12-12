"""
Contrato de atestação para suposições quânticas.

Adaptado do VerifierAttestation do quadratic-agi:
  - invariant_count → assumption_count
  - falsifier_count → falsifier_count
  - mutants → counterexamples
"""

from dataclasses import dataclass
from typing import Optional, Sequence

from arkhe_attestation import (
    Attestation,
    GateDecision,
    SignedAttestation,
    evaluate_signed,
)


@dataclass(frozen=True)
class AssumptionAttestation(Attestation):
    @classmethod
    def from_domain(cls, name, assumption_count, falsifier_count,
                    status, model_hash, tree_commit,
                    counterexamples_executed=0,
                    counterexamples_survived=0,
                    counterexamples_equivalent=0,
                    record_hash: Optional[str] = None):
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
        )


def evaluate_attestation(
    envelope: SignedAttestation,
    trusted_keys: Sequence[bytes],
) -> GateDecision:
    if not isinstance(envelope, SignedAttestation):
        return GateDecision(
            False,
            "atestação sem assinatura rejeitada; esperado envelope SignedAttestation",
        )
    return evaluate_signed(envelope, trusted_keys)
