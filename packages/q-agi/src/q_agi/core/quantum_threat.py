"""
Modelo de recursos para o algoritmo de Shor contra ECDSA.

Cada parâmetro é uma SUPOSIÇÃO. O objectivo não é prever o Q-Day,
mas declarar quais suposições foram falsificadas e quais são conjectura.

Referências:
  - Gidney & Ekerå (2019/2021): estimativas de qubits lógicos
  - Google Quantum AI (2026): revisão em baixa para <500k qubits físicos
  - ECDSA.Fail (2026): competição aberta, 1.15B logical qubit-gates
"""

from dataclasses import dataclass, field

from .epistemic import Assumption
from .epistemic import VerificationStatus as VerificationStatus
from .verifier import AssumptionVerifier, Falsifier

__all__ = [
    "Assumption",
    "ECDSA_FAIL_2026_MAX_DEPTH",
    "ECDSA_FAIL_2026_MIN_DEPTH",
    "GOOGLE_2026_MAX_LOGICAL_QUBITS",
    "ShorResourceModel",
    "VerificationStatus",
]

# Limiares alinhados às referências documentadas:
#   - Google Quantum AI (2026): <= 1,200 logical qubits para ECDLP-256
#   - ECDSA.Fail (2026): 1.15B logical qubit-gates (1.3M Toffoli × ~1,000)
GOOGLE_2026_MAX_LOGICAL_QUBITS = 1200.0
ECDSA_FAIL_2026_MIN_DEPTH = 1.15e9
ECDSA_FAIL_2026_MAX_DEPTH = 2.0e9


@dataclass
class ShorResourceModel:
    """
    Modelo de recursos para quebrar ECDSA-256 com Shor.

    Parâmetros (todos suposições):
      logical_qubits: qubits lógicos necessários
      physical_per_logical: ratio de correcção de erros
      gate_time_ns: tempo por porta lógica (ns)
      depth: profundidade do circuito (portas)

    O estado epistémico de cada suposição é derivado da execução real
    dos falsificadores registados no AssumptionVerifier.
    """

    logical_qubits: Assumption = field(
        default_factory=lambda: Assumption(
            name="logical_qubits",
            claim="Qubits lógicos necessários para ECDLP-256",
            value=1200.0,
            unit="qubits",
            falsifiers=["qiskit_simulation", "resource_estimate_comparison"],
            source="Google Quantum AI (2026): <1,200 logical qubits",
        )
    )
    physical_per_logical: Assumption = field(
        default_factory=lambda: Assumption(
            name="physical_per_logical",
            claim="Qubits físicos por qubit lógico (surface code)",
            value=3000.0,
            unit="ratio",
            falsifiers=[],
            source="Surface code estimates: 3,000–10,000",
        )
    )
    gate_time_ns: Assumption = field(
        default_factory=lambda: Assumption(
            name="gate_time_ns",
            claim="Tempo por porta lógica",
            value=100.0,
            unit="ns",
            falsifiers=[],
            source="Superconducting: ~100ns; trapped-ion: ~1ms",
        )
    )
    depth: Assumption = field(
        default_factory=lambda: Assumption(
            name="depth",
            claim="Profundidade do circuito (portas lógicas)",
            value=1.5e9,
            unit="gates",
            falsifiers=["ecdsa_fail_baseline", "ecdsa_fail_circuit_benchmark"],
            source="ECDSA.Fail (2026): 1.3M Toffoli gates × ~1,000",
        )
    )

    def __post_init__(self) -> None:
        self.verify()

    def assumptions(self) -> list[Assumption]:
        return [
            self.logical_qubits,
            self.physical_per_logical,
            self.gate_time_ns,
            self.depth,
        ]

    def build_verifier(
        self,
        verifier: AssumptionVerifier | None = None,
        prefix: str = "",
    ) -> AssumptionVerifier:
        """Regista as suposições e falsificadores executáveis do modelo Shor."""
        v = verifier if verifier is not None else AssumptionVerifier()

        def _key(name: str) -> str:
            return f"{prefix}{name}" if prefix else name

        for assumption in self.assumptions():
            v.declare_assumption(_key(assumption.name), assumption.falsifiers)

        # Falsificador executável alinhado a Google Quantum AI (2026): <= 1,200 qubits lógicos
        # Nota: qiskit_simulation permanece declarado sem falsificador local executável,
        # mantendo logical_qubits explicitamente em estado PARTIAL até haver simulação local.
        if "resource_estimate_comparison" in self.logical_qubits.falsifiers:
            v.register(
                Falsifier(
                    name="resource_estimate_comparison",
                    assumption=_key(self.logical_qubits.name),
                    fn=lambda: (
                        self.logical_qubits.value is not None
                        and 0.0 < self.logical_qubits.value <= GOOGLE_2026_MAX_LOGICAL_QUBITS
                    ),
                    description=(
                        "Google Quantum AI (2026): estimativa de qubits lógicos "
                        "para ECDLP-256 em (0, 1200]"
                    ),
                )
            )

        # Falsificador executável alinhado a ECDSA.Fail (2026): 1.15B–2.0B portas lógicas
        if "ecdsa_fail_baseline" in self.depth.falsifiers:
            v.register(
                Falsifier(
                    name="ecdsa_fail_baseline",
                    assumption=_key(self.depth.name),
                    fn=lambda: (
                        self.depth.value is not None
                        and ECDSA_FAIL_2026_MIN_DEPTH
                        <= self.depth.value
                        <= ECDSA_FAIL_2026_MAX_DEPTH
                    ),
                    description=(
                        "ECDSA.Fail (2026): profundidade compatível com 1.15B–2.0B portas lógicas"
                    ),
                )
            )

        return v

    def verify(self) -> AssumptionVerifier:
        """Executa os falsificadores registados e actualiza o estado de cada suposição."""
        v = self.build_verifier()
        v.run_all()
        for assumption in self.assumptions():
            assumption.status = v.status(assumption.name)
        return v

    def physical_qubits(self) -> float:
        return self.logical_qubits.value * self.physical_per_logical.value

    def attack_time_seconds(self) -> float:
        return self.depth.value * self.gate_time_ns.value * 1e-9

    def report(self) -> dict:
        self.verify()
        return {
            "logical_qubits": self.logical_qubits.value,
            "physical_qubits": self.physical_qubits(),
            "attack_time_seconds": self.attack_time_seconds(),
            "attack_time_hours": self.attack_time_seconds() / 3600,
            "assumptions": {
                a.name: {
                    "value": a.value,
                    "unit": a.unit,
                    "status": a.status.value,
                    "falsifiers": a.falsifiers,
                    "source": a.source,
                }
                for a in self.assumptions()
            },
        }
