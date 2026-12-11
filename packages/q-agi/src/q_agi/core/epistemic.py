"""
Definições epistémicas partilhadas para suposições em q-agi.

Todos os modelos (quantum_threat, exposure, mitigations) e o verificador
partilham esta única definição de VerificationStatus e Assumption.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class VerificationStatus(str, Enum):
    VERIFIED = "verified"          # todos os falsificadores executados e passaram
    PARTIAL = "partial"            # alguns falsificadores executados, outros ausentes
    CONJECTURE = "conjecture"      # nenhum falsificador executável
    FALSIFIED = "falsified"        # pelo menos um falsificador mostrou que é falso


@dataclass
class Assumption:
    """Uma suposição com estado epistémico explícito e validado."""
    name: str
    claim: str
    value: Optional[float] = None
    unit: str = ""
    status: VerificationStatus = VerificationStatus.CONJECTURE
    falsifiers: List[str] = field(default_factory=list)
    source: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.status, VerificationStatus):
            return
        if isinstance(self.status, str):
            try:
                self.status = VerificationStatus(self.status)
            except ValueError as exc:
                valid = ", ".join(s.value for s in VerificationStatus)
                raise ValueError(
                    f"Estado epistémico inválido para '{self.name}': "
                    f"{self.status!r}. Valores válidos: {valid}"
                ) from exc
            return
        raise TypeError(
            f"status deve ser VerificationStatus ou str, recebeu "
            f"{type(self.status).__name__}"
        )
