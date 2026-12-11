#!/usr/bin/env python3
"""
q-agi — atestação verificável de suposições sobre a ameaça quântica.

Uso:
    q-agi threat                     # modelo de recursos Shor
    q-agi exposure                   # exposição Bitcoin
    q-agi verify [--model all]       # executa falsificadores reais dos modelos
    q-agi gate [--model threat]      # gera e avalia atestação real (fail-closed)
    q-agi gate --attestation a.json  # avalia ficheiro de atestação validado
    q-agi mitigations [--adoptable]  # catálogo de mitigações
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, Tuple

from .core.epistemic import VerificationStatus
from .core.exposure import ExposureModel
from .core.mitigations import (
    adoptable_mitigations,
    all_mitigations,
    mitigation_report,
    register_mitigation_falsifiers,
)
from .core.quantum_threat import ShorResourceModel
from .core.verifier import AssumptionVerifier
from .train.attestation import AssumptionAttestation, evaluate_attestation


def _compute_model_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _resolve_git_commit() -> str:
    """Resolve o commit real do repositório git actual; falha fechado ('') se indisponível."""
    search_dirs = [Path.cwd(), Path(__file__).resolve().parent]
    for directory in search_dirs:
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(directory),
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            commit = proc.stdout.strip()
            if proc.returncode == 0 and commit:
                return commit
        except (OSError, subprocess.SubprocessError):
            continue
    return ""


def _aggregate_status(report: Dict[str, Dict[str, Any]]) -> VerificationStatus:
    if not report:
        return VerificationStatus.CONJECTURE
    statuses = [VerificationStatus(entry["status"]) for entry in report.values()]
    if any(s == VerificationStatus.FALSIFIED for s in statuses):
        return VerificationStatus.FALSIFIED
    if all(s == VerificationStatus.VERIFIED for s in statuses):
        return VerificationStatus.VERIFIED
    if all(s == VerificationStatus.CONJECTURE for s in statuses):
        return VerificationStatus.CONJECTURE
    return VerificationStatus.PARTIAL


def run_verification(target: str = "all") -> Tuple[AssumptionVerifier, Dict[str, Any]]:
    """Constroi e executa o verificador real para o alvo especificado."""
    v = AssumptionVerifier()
    model_payload: Dict[str, Any] = {}

    if target in ("all", "threat"):
        threat = ShorResourceModel()
        prefix = "threat." if target == "all" else ""
        threat.build_verifier(v, prefix=prefix)
        model_payload["threat"] = threat.report()

    if target in ("all", "exposure"):
        exposure = ExposureModel()
        prefix = "exposure." if target == "all" else ""
        exposure.build_verifier(v, prefix=prefix)
        model_payload["exposure"] = exposure.report()

    if target in ("all", "mitigations"):
        mits = all_mitigations()
        for key, mitigation in mits.items():
            prefix = f"mitigations.{key}." if target == "all" else f"{key}."
            register_mitigation_falsifiers(mitigation, v, prefix=prefix)
        model_payload["mitigations"] = {k: m.report() for k, m in mits.items()}

    v.run_all()
    return v, model_payload


def build_attestation_from_verification(target: str = "threat") -> AssumptionAttestation:
    """Executa a verificação real e monta uma AssumptionAttestation sem valores fabricados."""
    v, model_payload = run_verification(target)
    report = v.report()
    assumption_count = len(report)
    falsifier_count = sum(entry["falsifiers_registered"] for entry in report.values())
    counterexamples_executed = sum(entry["falsifiers_run"] for entry in report.values())
    counterexamples_survived = sum(entry["falsifiers_failed"] for entry in report.values())
    aggregate = _aggregate_status(report)

    return AssumptionAttestation.from_domain(
        name=f"q_agi:{target}",
        assumption_count=assumption_count,
        falsifier_count=falsifier_count,
        status=aggregate.value,
        model_hash=_compute_model_hash(model_payload),
        tree_commit=_resolve_git_commit(),
        counterexamples_executed=counterexamples_executed,
        counterexamples_survived=counterexamples_survived,
        counterexamples_equivalent=0,
    )


def load_attestation_file(path: str) -> AssumptionAttestation:
    """Carrega e valida um ficheiro JSON de atestação."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Ficheiro de atestação deve conter um objecto JSON")

    name = raw.get("name")
    assumption_count = raw.get("assumption_count", raw.get("item_count"))
    falsifier_count = raw.get("falsifier_count")
    status = raw.get("status")
    model_hash = raw.get("model_hash", raw.get("artifact_hash"))
    tree_commit = raw.get("tree_commit")
    counterexamples_executed = raw.get("counterexamples_executed")
    counterexamples_survived = raw.get("counterexamples_survived", 0)
    counterexamples_equivalent = raw.get("counterexamples_equivalent", 0)

    required = {
        "name": name,
        "assumption_count/item_count": assumption_count,
        "falsifier_count": falsifier_count,
        "status": status,
        "model_hash/artifact_hash": model_hash,
        "tree_commit": tree_commit,
        "counterexamples_executed": counterexamples_executed,
    }
    missing = [k for k, val in required.items() if val is None]
    if missing:
        raise ValueError(f"Campos obrigatórios em falta na atestação: {', '.join(missing)}")

    int_fields = (
        assumption_count,
        falsifier_count,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
    )
    if any(isinstance(val, bool) or not isinstance(val, int) for val in int_fields):
        raise ValueError("Contadores da atestação devem ser inteiros")
    if not all(isinstance(val, str) for val in (name, status, model_hash, tree_commit)):
        raise ValueError("Campos textuais da atestação devem ser strings")

    return AssumptionAttestation.from_domain(
        name=name,
        assumption_count=assumption_count,
        falsifier_count=falsifier_count,
        status=status,
        model_hash=model_hash,
        tree_commit=tree_commit,
        counterexamples_executed=counterexamples_executed,
        counterexamples_survived=counterexamples_survived,
        counterexamples_equivalent=counterexamples_equivalent,
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="q-agi",
        description="Atestação de suposições sobre a ameaça quântica.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("threat", help="Modelo de recursos Shor para ECDSA")

    sub.add_parser("exposure", help="Exposição Bitcoin à ameaça quântica")

    p_gate = sub.add_parser("gate", help="Avaliar uma atestação real ou de ficheiro")
    p_gate.add_argument(
        "--model",
        choices=("threat", "exposure", "mitigations", "all"),
        default="threat",
        help="Modelo a verificar quando --attestation não é fornecido",
    )
    p_gate.add_argument(
        "--attestation",
        default=None,
        help="Caminho para um ficheiro JSON de atestação validado",
    )

    p_verify = sub.add_parser("verify", help="Executar falsificadores registados")
    p_verify.add_argument(
        "--model",
        choices=("all", "threat", "exposure", "mitigations"),
        default="all",
        help="Escopo de modelos a verificar",
    )
    p_verify.add_argument("--json", action="store_true")

    p_mit = sub.add_parser(
        "mitigations",
        help="Catálogo de mitigações com estado epistémico",
    )
    p_mit.add_argument(
        "--adoptable", action="store_true",
        help="Apenas mitigações com todas as suposições verificadas",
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
        if args.attestation is not None:
            try:
                att = load_attestation_file(args.attestation)
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                print(json.dumps(
                    {"allowed": False, "reason": f"atestação inválida: {exc}"},
                    indent=2,
                ))
                return 1
        else:
            att = build_attestation_from_verification(args.model)

        d = evaluate_attestation(att)
        print(json.dumps(
            {
                "allowed": d.allowed,
                "reason": d.reason,
                "attestation": {
                    "name": att.name,
                    "item_count": att.item_count,
                    "falsifier_count": att.falsifier_count,
                    "status": att.status,
                    "artifact_hash": att.artifact_hash,
                    "tree_commit": att.tree_commit,
                    "counterexamples_executed": att.counterexamples_executed,
                    "counterexamples_survived": att.counterexamples_survived,
                    "counterexamples_equivalent": att.counterexamples_equivalent,
                },
            },
            indent=2,
        ))
        return 0 if d.allowed else 1

    if args.command == "verify":
        v, _ = run_verification(args.model)
        report = v.report()
        print(json.dumps(report, indent=2))
        return 0

    if args.command == "mitigations":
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
