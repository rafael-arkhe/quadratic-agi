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
from typing import Optional, List
from enum import Enum


class VerificationStatus(Enum):
    VERIFIED = "verified"          # falsificador executado e passou
    PARTIAL = "partial"            # alguns falsificadores faltam
    CONJECTURE = "conjecture"      # nenhum falsificador executável
    FALSIFIED = "falsified"        # falsificador mostrou que é falso


@dataclass
class Assumption:
    """Uma suposição com estado epistémico explícito."""
    name: str
    claim: str
    value: Optional[float] = None
    unit: str = ""
    status: VerificationStatus = VerificationStatus.CONJECTURE
    falsifiers: List[str] = field(default_factory=list)
    source: str = ""


@dataclass
class ShorResourceModel:
    """
    Modelo de recursos para quebrar ECDSA-256 com Shor.

    Parâmetros (todos suposições):
      logical_qubits: qubits lógicos necessários
      physical_per_logical: ratio de correcção de erros
      gate_time_ns: tempo por porta lógica (ns)
      depth: profundidade do circuito (portas)
    """
    logical_qubits: Assumption = field(default_factory=lambda: Assumption(
        name="logical_qubits",
        claim="Qubits lógicos necessários para ECDLP-256",
        value=1200.0,
        unit="qubits",
        status=VerificationStatus.PARTIAL,
        falsifiers=["qiskit_simulation", "resource_estimate_comparison"],
        source="Google Quantum AI (2026): <1,200 logical qubits",
    ))
    physical_per_logical: Assumption = field(default_factory=lambda: Assumption(
        name="physical_per_logical",
        claim="Qubits físicos por qubit lógico (surface code)",
        value=3000.0,
        unit="ratio",
        status=VerificationStatus.CONJECTURE,
        falsifiers=[],
        source="Surface code estimates: 3,000–10,000",
    ))
    gate_time_ns: Assumption = field(default_factory=lambda: Assumption(
        name="gate_time_ns",
        claim="Tempo por porta lógica",
        value=100.0,
        unit="ns",
        status=VerificationStatus.CONJECTURE,
        falsifiers=[],
        source="Superconducting: ~100ns; trapped-ion: ~1ms",
    ))
    depth: Assumption = field(default_factory=lambda: Assumption(
        name="depth",
        claim="Profundidade do circuito (portas lógicas)",
        value=1.5e9,
        unit="gates",
        status=VerificationStatus.PARTIAL,
        falsifiers=["ecdsa_fail_baseline"],
        source="ECDSA.Fail (2026): 1.3M Toffoli gates × ~1,000",
    ))

    def physical_qubits(self) -> float:
        return self.logical_qubits.value * self.physical_per_logical.value

    def attack_time_seconds(self) -> float:
        return self.depth.value * self.gate_time_ns.value * 1e-9

    def report(self) -> dict:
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
                for a in [
                    self.logical_qubits,
                    self.physical_per_logical,
                    self.gate_time_ns,
                    self.depth,
                ]
            },
        }
