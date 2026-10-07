#!/usr/bin/env python3
"""
q-agi — atestação verificável de suposições sobre a ameaça quântica.

Uso:
    q-agi threat              # modelo de recursos Shor
    q-agi exposure            # exposição Bitcoin
    q-agi verify              # estado dos falsificadores
    q-agi gate --status partial
"""
import argparse
import json
import sys

from .core.quantum_threat import ShorResourceModel
from .core.exposure import ExposureModel
from .train.attestation import AssumptionAttestation, evaluate_attestation


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="q-agi",
        description="Atestação de suposições sobre a ameaça quântica.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("threat", help="Modelo de recursos Shor para ECDSA")

    sub.add_parser("exposure", help="Exposição Bitcoin à ameaça quântica")

    p_gate = sub.add_parser("gate", help="Avaliar uma atestação")
    p_gate.add_argument("--status", default="verified")
    p_gate.add_argument("--assumptions", type=int, default=4)
    p_gate.add_argument("--falsifiers", type=int, default=4)
    p_gate.add_argument("--survived", type=int, default=0)
    p_gate.add_argument("--equivalent", type=int, default=0)

    p_verify = sub.add_parser("verify", help="Executar falsificadores")
    p_verify.add_argument("--json", action="store_true")

    p_mit = sub.add_parser(
        "mitigations",
        help="Catálogo de mitigações com estado epistémico",
    )
    p_mit.add_argument(
        "--adoptable", action="store_true",
        help="Apenas mitigações com suposições críticas verificadas",
    )

    args = parser.parse_args(argv)

    if args.command == "threat":
        model = ShorResourceModel()
        report = model.report()
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "exposure":
        model = ExposureModel()
        report = model.report()
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "gate":
        att = AssumptionAttestation.from_domain(
            name="shor_model",
            assumption_count=args.assumptions,
            falsifier_count=args.falsifiers,
            status=args.status,
            model_hash="demo",
            tree_commit="demo",
            counterexamples_executed=192,
            counterexamples_survived=args.survived,
            counterexamples_equivalent=args.equivalent,
        )
        d = evaluate_attestation(att)
        print(json.dumps(
            {"allowed": d.allowed, "reason": d.reason}, indent=2
        ))
        return 0 if d.allowed else 1

    if args.command == "verify":
        from .core.verifier import AssumptionVerifier, Falsifier
        v = AssumptionVerifier()
        # Falsificador de exemplo: qubits lógicos < 5000
        v.register(Falsifier(
            name="logical_qubits_upper_bound",
            assumption="logical_qubits",
            fn=lambda: ShorResourceModel().logical_qubits.value < 5000,
            description="Google (2026): <1,200 logical qubits",
        ))
        v.register(Falsifier(
            name="physical_qubits_upper_bound",
            assumption="physical_qubits",
            fn=lambda: ShorResourceModel().physical_qubits() < 1e7,
            description="Google: <500k physical qubits",
        ))
        for assumption in ["logical_qubits", "physical_qubits"]:
            v.run(assumption)
        report = v.report()
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "mitigations":
        from .core.mitigations import (
            all_mitigations, adoptable_mitigations, mitigation_report,
        )
        if args.adoptable:
            report = {
                name: m.report()
                for name, m in adoptable_mitigations().items()
            }
        else:
            report = mitigation_report()
        print(json.dumps(report, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
