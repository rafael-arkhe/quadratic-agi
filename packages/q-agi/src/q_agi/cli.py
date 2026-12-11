#!/usr/bin/env python3
"""
q-agi — atestação verificável de suposições sobre a ameaça quântica.

Uso:
    q-agi threat                                  # modelo de recursos Shor
    q-agi exposure                                # exposição Bitcoin
    q-agi verify [--model all] [--attestation-out att.json]
    q-agi gate [--model threat | --attestation-file att.json]
    q-agi mitigations [--adoptable]               # catálogo de mitigações
"""
import argparse
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, Optional, Tuple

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

_ATTESTATION_FIELDS = (
    "name",
    "item_count",
    "falsifier_count",
    "status",
    "artifact_hash",
    "tree_commit",
    "counterexamples_executed",
    "counterexamples_survived",
    "counterexamples_equivalent",
    "record_hash",
)


def _compute_model_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _resolve_git_commit() -> str:
    """Resolve o commit real do repositório git actual; falha fechado ('') se indisponível."""
    search_dirs = (Path.cwd(), Path(__file__).resolve().parent)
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
    """Constrói e executa o verificador real para o alvo especificado."""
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


def _build_signed_attestation(
    target: str,
    model_payload: Dict[str, Any],
    report: Dict[str, Dict[str, Any]],
    tree_commit: str,
) -> AssumptionAttestation:
    assumption_count = len(report)
    falsifier_count = sum(entry["falsifiers_registered"] for entry in report.values())
    counterexamples_executed = sum(entry["falsifiers_run"] for entry in report.values())
    counterexamples_survived = sum(entry["falsifiers_failed"] for entry in report.values())
    aggregate = _aggregate_status(report)

    artifact_hash = _compute_model_hash(
        {"model": model_payload, "verification": report}
    )
    base_att = AssumptionAttestation.from_domain(
        name=f"q_agi:{target}",
        assumption_count=assumption_count,
        falsifier_count=falsifier_count,
        status=aggregate.value,
        model_hash=artifact_hash,
        tree_commit=tree_commit,
        counterexamples_executed=counterexamples_executed,
        counterexamples_survived=counterexamples_survived,
        counterexamples_equivalent=0,
    )
    return replace(base_att, record_hash=base_att.compute_record_hash())


def build_attestation_from_verification(target: str = "threat") -> AssumptionAttestation:
    """Executa a verificação real e monta uma AssumptionAttestation assinada sem valores fabricados."""
    v, model_payload = run_verification(target)
    report = v.report()
    return _build_signed_attestation(
        target=target,
        model_payload=model_payload,
        report=report,
        tree_commit=_resolve_git_commit(),
    )


def _load_attestation_file(path: str) -> Tuple[Optional[AssumptionAttestation], str]:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"erro ao ler ficheiro de atestação: {exc}"

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"JSON inválido no ficheiro de atestação: {exc.msg}"

    if not isinstance(data, dict):
        return None, "payload de atestação deve ser um objecto JSON"

    missing = [f for f in _ATTESTATION_FIELDS if f not in data]
    if missing:
        return None, f"campos obrigatórios ausentes: {', '.join(missing)}"

    extra = sorted(set(data.keys()) - set(_ATTESTATION_FIELDS))
    if extra:
        return None, f"campos desconhecidos na atestação: {', '.join(extra)}"

    att = AssumptionAttestation(**{f: data[f] for f in _ATTESTATION_FIELDS})
    return att, ""


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="q-agi",
        description="Atestação de suposições sobre a ameaça quântica.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("threat", help="Modelo de recursos Shor para ECDSA")

    sub.add_parser("exposure", help="Exposição Bitcoin à ameaça quântica")

    p_gate = sub.add_parser("gate", help="Avaliar uma atestação real ou serializada")
    p_gate.add_argument(
        "--model",
        choices=("threat", "exposure", "mitigations", "all"),
        default="threat",
        help="Modelo a verificar quando --attestation-file não é fornecido",
    )
    p_gate.add_argument(
        "--attestation-file",
        "--attestation",
        dest="attestation_file",
        default=None,
        help="Caminho para o ficheiro JSON de atestação verificada",
    )

    p_verify = sub.add_parser("verify", help="Executar falsificadores registados")
    p_verify.add_argument(
        "--model",
        choices=("all", "threat", "exposure", "mitigations"),
        default="all",
        help="Escopo de modelos a verificar",
    )
    p_verify.add_argument("--json", action="store_true")
    p_verify.add_argument(
        "--attestation-out",
        metavar="PATH",
        help="Emitir atestação verificável com record_hash para PATH (ou '-' para stdout)",
    )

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
        if args.attestation_file is not None:
            att, err = _load_attestation_file(args.attestation_file)
            if att is None:
                print(json.dumps({"allowed": False, "reason": err}, indent=2))
                return 1
        else:
            att = build_attestation_from_verification(args.model)

        d = evaluate_attestation(att)
        print(json.dumps(
            {
                "allowed": d.allowed,
                "reason": d.reason,
                "attestation": asdict(att),
            },
            indent=2,
        ))
        return 0 if d.allowed else 1

    if args.command == "verify":
        v, model_payload = run_verification(args.model)
        report = v.report()

        if args.attestation_out:
            tree_commit = _resolve_git_commit()
            if not tree_commit:
                print(json.dumps(
                    {"error": "não foi possível resolver o commit git HEAD"},
                    indent=2,
                ))
                return 1
            signed_att = _build_signed_attestation(
                target=args.model,
                model_payload=model_payload,
                report=report,
                tree_commit=tree_commit,
            )
            payload = json.dumps(asdict(signed_att), indent=2, sort_keys=True)
            if args.attestation_out == "-":
                print(payload)
                return 0
            Path(args.attestation_out).write_text(
                payload + "\n", encoding="utf-8"
            )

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
