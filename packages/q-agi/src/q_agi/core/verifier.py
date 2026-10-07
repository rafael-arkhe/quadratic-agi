"""
Framework de falsificadores para suposições quânticas.

Adaptado do quadratic-agi:
  - Cada suposição tem um estado epistémico explícito.
  - Cada falsificador é um teste executável.
  - A ausência de falsificador é registada, não escondida.
"""

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class Falsifier:
    """Um teste que pode refutar uma suposição."""
    name: str
    assumption: str
    fn: Callable[[], bool]  # retorna True se a suposição SOBREVIVE
    description: str = ""


@dataclass
class VerifierResult:
    assumption: str
    survived: bool
    falsifier: str
    error: Optional[str] = None


class AssumptionVerifier:
    """
    Executa falsificadores contra suposições.

    O estado final de uma suposição é:
      - VERIFIED: todos os falsificadores executados, todos passaram.
      - PARTIAL: alguns falsificadores executados, outros ausentes.
      - CONJECTURE: nenhum falsificador executável.
      - FALSIFIED: pelo menos um falsificador mostrou que é falso.
    """

    def __init__(self):
        self.falsifiers: Dict[str, List[Falsifier]] = {}
        self.results: List[VerifierResult] = []

    def register(self, falsifier: Falsifier) -> None:
        self.falsifiers.setdefault(falsifier.assumption, []).append(falsifier)

    def run(self, assumption: str) -> List[VerifierResult]:
        results = []
        for f in self.falsifiers.get(assumption, []):
            try:
                survived = f.fn()
                results.append(VerifierResult(
                    assumption=assumption,
                    survived=survived,
                    falsifier=f.name,
                ))
            except Exception as e:
                results.append(VerifierResult(
                    assumption=assumption,
                    survived=False,
                    falsifier=f.name,
                    error=str(e),
                ))
        self.results.extend(results)
        return results

    def status(self, assumption: str) -> str:
        """Determina o estado epistémico de uma suposição."""
        fs = self.falsifiers.get(assumption, [])
        if not fs:
            return "conjecture"
        rs = [r for r in self.results if r.assumption == assumption]
        if any(not r.survived for r in rs):
            return "falsified"
        if len(rs) < len(fs):
            return "partial"
        return "verified"

    def report(self) -> dict:
        assumptions = set(self.falsifiers.keys())
        return {
            a: {
                "status": self.status(a),
                "falsifiers_registered": len(self.falsifiers.get(a, [])),
                "falsifiers_run": len(
                    [r for r in self.results if r.assumption == a]
                ),
            }
            for a in assumptions
        }
