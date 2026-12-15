"""
Framework de falsificadores para suposições quânticas.

Adaptado do quadratic-agi:
  - Cada suposição tem um estado epistémico explícito.
  - Cada falsificador é um teste executável.
  - A ausência de falsificador é registada, não escondida.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .epistemic import Assumption, VerificationStatus

__all__ = [
    "Assumption",
    "AssumptionVerifier",
    "Falsifier",
    "VerificationStatus",
    "VerifierResult",
]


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
    error: str | None = None


class AssumptionVerifier:
    """
    Executa falsificadores contra suposições.

    O estado final de uma suposição é:
      - VERIFIED: todos os falsificadores distintos declarados/registados
        executaram e o resultado mais recente de cada um passou.
      - PARTIAL: existem falsificadores executáveis registados, nenhum falhou,
        mas faltam falsificadores por executar ou implementar.
      - CONJECTURE: nenhum falsificador executável registado.
      - FALSIFIED: o resultado mais recente de pelo menos um falsificador
        mostrou que é falso.
    """

    def __init__(self):
        self.falsifiers: dict[str, list[Falsifier]] = {}
        self.declared_falsifiers: dict[str, list[str]] = {}
        self.results: list[VerifierResult] = []
        self._latest: dict[str, dict[str, VerifierResult]] = {}

    def declare_assumption(
        self,
        assumption: str,
        expected_falsifiers: Sequence[str] = (),
    ) -> None:
        """Declara uma suposição e os nomes dos seus falsificadores esperados."""
        if not assumption or not assumption.strip():
            raise ValueError("Nome da suposição não pode ser vazio")
        existing = self.declared_falsifiers.setdefault(assumption, [])
        for name in expected_falsifiers:
            if name not in existing:
                existing.append(name)

    def register_assumption(self, assumption: Assumption) -> None:
        """Declara uma Assumption no verificador com os seus falsificadores."""
        self.declare_assumption(assumption.name, assumption.falsifiers)

    def register(self, falsifier: Falsifier) -> None:
        if not falsifier.assumption or not falsifier.assumption.strip():
            raise ValueError("Nome da suposição do falsificador não pode ser vazio")
        if not falsifier.name or not falsifier.name.strip():
            raise ValueError("Nome do falsificador não pode ser vazio")
        existing = self.falsifiers.setdefault(falsifier.assumption, [])
        if any(f.name == falsifier.name for f in existing):
            raise ValueError(
                f"Falsificador duplicado '{falsifier.name}' para a suposição "
                f"'{falsifier.assumption}'"
            )
        existing.append(falsifier)
        self.declare_assumption(falsifier.assumption, [falsifier.name])

    def run(
        self,
        assumption: str,
        falsifier_name: str | None = None,
    ) -> list[VerifierResult]:
        registered = self.falsifiers.get(assumption, [])
        if falsifier_name is not None:
            targets = [f for f in registered if f.name == falsifier_name]
            if not targets:
                raise KeyError(
                    f"Falsificador '{falsifier_name}' não registado para a suposição '{assumption}'"
                )
        else:
            targets = registered

        results: list[VerifierResult] = []
        for f in targets:
            try:
                survived = bool(f.fn())
                res = VerifierResult(
                    assumption=assumption,
                    survived=survived,
                    falsifier=f.name,
                )
            except Exception as e:
                res = VerifierResult(
                    assumption=assumption,
                    survived=False,
                    falsifier=f.name,
                    error=str(e),
                )
            results.append(res)
            self._latest.setdefault(assumption, {})[f.name] = res
        self.results.extend(results)
        return results

    def run_all(self) -> dict[str, list[VerifierResult]]:
        """Executa todos os falsificadores registados para todas as suposições."""
        all_assumptions = sorted(set(self.falsifiers.keys()) | set(self.declared_falsifiers.keys()))
        return {a: self.run(a) for a in all_assumptions}

    def _expected_falsifier_names(self, assumption: str) -> set[str]:
        declared = set(self.declared_falsifiers.get(assumption, []))
        registered = {f.name for f in self.falsifiers.get(assumption, [])}
        return declared | registered

    def _latest_results_for(self, assumption: str) -> dict[str, VerifierResult]:
        registered_names = {f.name for f in self.falsifiers.get(assumption, [])}
        latest: dict[str, VerifierResult] = {}
        for r in self.results:
            if r.assumption == assumption and r.falsifier in registered_names:
                latest[r.falsifier] = r
        return latest

    def status(self, assumption: str) -> VerificationStatus:
        """Determina o estado epistémico de uma suposição."""
        registered = self.falsifiers.get(assumption, [])
        if not registered:
            return VerificationStatus.CONJECTURE

        expected = self._expected_falsifier_names(assumption)
        latest = self._latest_results_for(assumption)

        if any(not r.survived for r in latest.values()):
            return VerificationStatus.FALSIFIED
        if not expected.issubset(latest.keys()):
            return VerificationStatus.PARTIAL
        return VerificationStatus.VERIFIED

    def report(self) -> dict:
        assumptions = sorted(set(self.falsifiers.keys()) | set(self.declared_falsifiers.keys()))
        report_data = {}
        for a in assumptions:
            expected = self._expected_falsifier_names(a)
            registered = [f.name for f in self.falsifiers.get(a, [])]
            latest = self._latest_results_for(a)
            missing = sorted(expected - set(registered))
            report_data[a] = {
                "status": self.status(a).value,
                "falsifiers_declared": len(expected),
                "falsifiers_registered": len(registered),
                "falsifiers_run": len(latest),
                "falsifiers_passed": sum(1 for r in latest.values() if r.survived),
                "falsifiers_failed": sum(1 for r in latest.values() if not r.survived),
                "missing_falsifiers": missing,
            }
        return report_data
