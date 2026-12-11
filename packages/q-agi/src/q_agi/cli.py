#!/usr/bin/env python3
"""
q-agi — atestação verificável de suposições sobre a ameaça quântica.

Uso:
    q-agi threat                                  # modelo de recursos Shor
    q-agi exposure                                # exposição Bitcoin
    q-agi verify --attestation-out att.json       # executar falsificadores e emitir atestação
    q-agi gate --attestation-file att.json        # avaliar atestação serializada
"""
import argparse
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from .core.quantum_threat import ShorResourceModel
from .core.exposure import ExposureModel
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


def _resolve_git_commit() -> str:
    for cwd in (Path.cwd(), Path(__file__).resolve().parent):
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            continue
        commit = proc.stdout.strip()
        if proc.returncode == 0 and commit:
            return commit
    raise RuntimeError("não foi possível resolver o commit git HEAD")


def _compute_artifact_hash(model_report: dict, verifier_report: dict) -> str:
    payload = {
        "model": model_report,
        "verification": verifier_report,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _aggregate_verifier_status(verifier) -> str:
    assumptions = sorted(verifier.falsifiers.keys())
    if not assumptions:
        return "conjecture"
    statuses = [verifier.status(a) for a in assumptions]
    if any(s == "falsified" for s in statuses):
        return "falsified"
    if all(s == "verified" for s in statuses):
        return "verified"
    if any(s in ("verified", "partial") for s in statuses):
        return "partial"
    return "conjecture"


def _load_attestation_file(path: str) -> tuple[AssumptionAttestation | None, str]:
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

    p_gate = sub.add_parser("gate", help="Avaliar uma atestação serializada")
    p_gate.add_argument(
        "--attestation-file",
        required=True,
        help="Caminho para o ficheiro JSON de atestação verificada",
    )

    p_verify = sub.add_parser("verify", help="Executar falsificadores")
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
        att, err = _load_attestation_file(args.attestation_file)
        if att is None:
            print(json.dumps({"allowed": False, "reason": err}, indent=2))
            return 1
        d = evaluate_attestation(att)
        print(json.dumps(
            {"allowed": d.allowed, "reason": d.reason}, indent=2
        ))
        return 0 if d.allowed else 1

    if args.command == "verify":
        from .core.verifier import AssumptionVerifier, Falsifier
        model = ShorResourceModel()
        v = AssumptionVerifier()
        # Falsificador de exemplo: qubits lógicos < 5000
        v.register(Falsifier(
            name="logical_qubits_upper_bound",
            assumption="logical_qubits",
            fn=lambda: model.logical_qubits.value < 5000,
            description="Google (2026): <1,200 logical qubits",
        ))
        v.register(Falsifier(
            name="physical_qubits_upper_bound",
            assumption="physical_qubits",
            fn=lambda: model.physical_qubits() < 1e7,
            description="Google: <500k physical qubits",
        ))
        for assumption in ["logical_qubits", "physical_qubits"]:
            v.run(assumption)
        report = v.report()

        if args.attestation_out:
            try:
                tree_commit = _resolve_git_commit()
            except RuntimeError as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 1
            artifact_hash = _compute_artifact_hash(model.report(), report)
            base_att = AssumptionAttestation.from_domain(
                name="shor_model",
                assumption_count=len(v.falsifiers),
                falsifier_count=sum(len(fs) for fs in v.falsifiers.values()),
                status=_aggregate_verifier_status(v),
                model_hash=artifact_hash,
                tree_commit=tree_commit,
                counterexamples_executed=len(v.results),
                counterexamples_survived=sum(
                    1 for r in v.results if not r.survived
                ),
                counterexamples_equivalent=0,
            )
            signed_att = replace(
                base_att, record_hash=base_att.compute_record_hash()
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
