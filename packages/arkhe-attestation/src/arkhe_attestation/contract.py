from dataclasses import dataclass
from typing import Optional


@dataclass
class GateDecision:
    allowed: bool
    reason: str = ""


@dataclass
class Attestation:
    """
    Contrato base para atestações verificáveis.

    Subclasses renomeiam os campos conforme o domínio:
      - VerifierAttestation: invariant_count, mutants_*
      - AssumptionAttestation: assumption_count, counterexamples_*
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
