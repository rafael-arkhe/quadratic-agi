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
from typing import Any, Dict, Tuple

from arkhe_attestation import (
    SIG_ALG_ED25519,
    SIG_ALG_MLDSA65,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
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
_OPTIONAL_SIGNATURE_FIELDS = (
    "signature_algorithm",
    "signer_public_key",
    "signature",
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

    allowed_keys = set(_ATTESTATION_FIELDS) | set(_OPTIONAL_SIGNATURE_FIELDS)
    extra = sorted(set(data.keys()) - allowed_keys)
    if extra:
        return None, f"campos desconhecidos na atestação: {', '.join(extra)}"

    sig_alg = data.get("signature_algorithm")
    signer_pk_raw = data.get("signer_public_key")
    signature_raw = data.get("signature")
    try:
        signer_pk = (
            bytes.fromhex(signer_pk_raw)
            if isinstance(signer_pk_raw, str)
            else signer_pk_raw
        )
        signature = (
            bytes.fromhex(signature_raw)
            if isinstance(signature_raw, str)
            else signature_raw
        )
    except ValueError as exc:
        return None, f"campo hexadecimal de assinatura inválido: {exc}"

    att = AssumptionAttestation(
        **{f: data[f] for f in _ATTESTATION_FIELDS},
        signature_algorithm=sig_alg,
        signer_public_key=signer_pk,
        signature=signature,
    )
    return att, ""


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

    p_gate = sub.add_parser("gate", help="Avaliar uma atestação serializada")
    p_gate.add_argument(
        "--attestation-file",
        required=True,
        help="Caminho para o arquivo JSON de atestação verificada",
    )
    p_gate.add_argument(
        "--trusted-key-hex",
        action="append",
        default=[],
        help="Chave pública confiável em hexadecimal (pode ser repetida)",
    )

    p_verify = sub.add_parser("verify", help="Executar falsificadores registrados")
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
        help="Emitir atestação verificável assinada para PATH (ou '-' para stdout)",
    )
    p_verify.add_argument(
        "--signing-algorithm",
        choices=(SIG_ALG_MLDSA65, SIG_ALG_ED25519),
        default=SIG_ALG_ED25519,
        help="Algoritmo de assinatura da atestação",
    )
    p_verify.add_argument(
        "--signing-key-hex",
        help="Chave privada em hexadecimal para assinar a atestação",
    )
    p_verify.add_argument(
        "--public-key-hex",
        help="Chave pública em hexadecimal correspondente à chave privada",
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
        att, err = _load_attestation_file(args.attestation_file)
        if att is None:
            print(json.dumps({"allowed": False, "reason": err}, indent=2))
            return 1
        try:
            trusted_keys = [bytes.fromhex(k) for k in args.trusted_key_hex]
        except ValueError as exc:
            print(json.dumps({"allowed": False, "reason": f"trusted_key inválido: {exc}"}, indent=2))
            return 1
        d = evaluate_attestation(att, trusted_keys=trusted_keys)
        print(json.dumps(
            {
                "allowed": d.allowed,
                "reason": d.reason,
            },
            indent=2,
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
            alg = args.signing_algorithm
            if args.signing_key_hex and args.public_key_hex:
                sk = bytes.fromhex(args.signing_key_hex)
                pk = bytes.fromhex(args.public_key_hex)
            elif alg == SIG_ALG_MLDSA65:
                pk, sk = generate_mldsa65_keypair()
            else:
                pk, sk = generate_ed25519_keypair()

            sig = (
                base_att.sign_mldsa65(sk)
                if alg == SIG_ALG_MLDSA65
                else base_att.sign_ed25519(sk)
            )
            signed_att = replace(
                base_att,
                record_hash=base_att.compute_record_hash(),
                signature_algorithm=alg,
                signer_public_key=pk,
                signature=sig,
            )
            serialized = asdict(signed_att)
            serialized["signer_public_key"] = pk.hex()
            serialized["signature"] = sig.hex()
            payload = json.dumps(serialized, indent=2, sort_keys=True)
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
