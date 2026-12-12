#!/usr/bin/env python3
"""
q-agi — atestação verificável de suposições sobre a ameaça quântica.

Uso:
    q-agi threat                                                            # modelo de recursos Shor
    q-agi exposure                                                          # exposição Bitcoin
    q-agi verify --model all --attestation-out att.json --signing-key k.json  # executar falsificadores e assinar envelope
    q-agi gate --attestation-file att.json --trusted-keys keys.json         # avaliar envelope assinado
"""
import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, List, Tuple

from arkhe_attestation import SUPPORTED_SIGNATURE_ALGORITHMS, SignedAttestation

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
    """Resolve o commit git HEAD real; falha fechado levantando RuntimeError."""
    for cwd in (Path.cwd(), Path(__file__).resolve().parent):
        try:
            proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        commit = proc.stdout.strip()
        if proc.returncode == 0 and commit:
            return commit
    raise RuntimeError("não foi possível resolver o commit git HEAD")


def _compute_model_hash(payload: Dict[str, Any]) -> str:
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


def build_attestation_from_verification(target: str = "threat") -> AssumptionAttestation:
    """Executa a verificação real e monta uma AssumptionAttestation sem valores fabricados."""
    v, model_payload = run_verification(target)
    report = v.report()
    assumption_count = len(report)
    falsifier_count = sum(entry["falsifiers_registered"] for entry in report.values())
    counterexamples_executed = sum(entry["falsifiers_run"] for entry in report.values())
    counterexamples_survived = sum(entry["falsifiers_failed"] for entry in report.values())
    aggregate = _aggregate_status(report)

    base = AssumptionAttestation.from_domain(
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
    return replace(base, record_hash=base.compute_record_hash())


def _infer_algorithm(public_key: bytes, secret_key: bytes) -> str:
    if len(public_key) == 32 and len(secret_key) == 32:
        return "ed25519"
    if len(public_key) == 1952 and len(secret_key) == 4032:
        return "mldsa65"
    raise ValueError(
        "não foi possível inferir o algoritmo pelo tamanho das chaves; "
        "informe 'algorithm' ('ed25519' ou 'mldsa65')"
    )


def _load_signing_key(
    path: str,
    algorithm_override: str | None = None,
) -> tuple[str, bytes, bytes]:
    """Carrega chave de assinatura JSON com public_key e secret_key em hex."""
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"erro ao ler arquivo de chave de assinatura: {exc}") from exc

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"JSON inválido no arquivo de chave de assinatura: {exc.msg}"
        ) from exc

    if not isinstance(data, dict):
        raise ValueError("arquivo de chave de assinatura deve conter um objeto JSON")

    pk_hex = data.get("public_key")
    sk_hex = data.get("secret_key")
    if not isinstance(pk_hex, str) or not pk_hex.strip():
        raise ValueError("campo 'public_key' ausente ou inválido na chave de assinatura")
    if not isinstance(sk_hex, str) or not sk_hex.strip():
        raise ValueError("campo 'secret_key' ausente ou inválido na chave de assinatura")

    try:
        public_key = bytes.fromhex(pk_hex.strip())
        secret_key = bytes.fromhex(sk_hex.strip())
    except ValueError as exc:
        raise ValueError(f"chave em hex inválida: {exc}") from exc

    file_algo = data.get("algorithm")
    if file_algo is not None:
        if not isinstance(file_algo, str) or file_algo not in SUPPORTED_SIGNATURE_ALGORITHMS:
            raise ValueError(f"algoritmo não suportado na chave: {file_algo!r}")
        if algorithm_override is not None and algorithm_override != file_algo:
            raise ValueError(
                f"conflito de algoritmo: CLI={algorithm_override!r} vs chave={file_algo!r}"
            )
        algorithm = file_algo
    elif algorithm_override is not None:
        if algorithm_override not in SUPPORTED_SIGNATURE_ALGORITHMS:
            raise ValueError(f"algoritmo não suportado: {algorithm_override!r}")
        algorithm = algorithm_override
    else:
        algorithm = _infer_algorithm(public_key, secret_key)

    return algorithm, public_key, secret_key


def _parse_hex_key(raw_hex: Any) -> bytes:
    if not isinstance(raw_hex, str) or not raw_hex.strip():
        raise ValueError("chave pública confiável deve ser string hex não vazia")
    try:
        key = bytes.fromhex(raw_hex.strip())
    except ValueError as exc:
        raise ValueError(f"chave pública confiável inválida (hex): {exc}") from exc
    if not key:
        raise ValueError("chave pública confiável vazia")
    return key


def _load_trusted_keys(source: str) -> tuple[List[bytes] | None, str]:
    """Carrega chaves públicas confiáveis de arquivo JSON, arquivo texto ou hex inline."""
    if not source or not source.strip():
        return None, "trusted_keys vazio"

    candidate = Path(source)
    try:
        is_file = candidate.exists()
    except OSError:
        is_file = False

    if is_file:
        try:
            raw = candidate.read_text(encoding="utf-8").strip()
        except OSError as exc:
            return None, f"erro ao ler arquivo de chaves confiáveis: {exc}"
        if not raw:
            return None, "arquivo de chaves confiáveis vazio"

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            keys: List[bytes] = []
            for line in raw.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                try:
                    keys.append(_parse_hex_key(stripped))
                except ValueError as exc:
                    return None, str(exc)
            if not keys:
                return None, "nenhuma chave pública confiável encontrada"
            return keys, ""

        entries: List[Any]
        if isinstance(parsed, list):
            entries = parsed
        elif isinstance(parsed, dict):
            if "trusted_keys" in parsed and isinstance(parsed["trusted_keys"], list):
                entries = parsed["trusted_keys"]
            elif "keys" in parsed and isinstance(parsed["keys"], list):
                entries = parsed["keys"]
            elif "public_key" in parsed:
                entries = [parsed["public_key"]]
            else:
                return None, "formato JSON de chaves confiáveis inválido"
        else:
            return None, "formato JSON de chaves confiáveis inválido"

        keys = []
        for entry in entries:
            try:
                if isinstance(entry, dict):
                    keys.append(_parse_hex_key(entry.get("public_key")))
                else:
                    keys.append(_parse_hex_key(entry))
            except ValueError as exc:
                return None, str(exc)
        if not keys:
            return None, "nenhuma chave pública confiável encontrada"
        return keys, ""

    # Fallback: lista separada por vírgula de chaves públicas em hex
    parts = [p.strip() for p in source.split(",") if p.strip()]
    if not parts:
        return None, "trusted_keys vazio"
    keys = []
    for part in parts:
        try:
            keys.append(_parse_hex_key(part))
        except ValueError:
            return None, f"arquivo de chaves confiáveis não encontrado ou hex inválido: {source}"
    return keys, ""


def _load_signed_attestation_file(path: str) -> tuple[SignedAttestation | None, str]:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"erro ao ler arquivo de atestação: {exc}"

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"JSON inválido no arquivo de atestação: {exc.msg}"

    try:
        envelope = SignedAttestation.from_dict(
            data,
            attestation_cls=AssumptionAttestation,
        )
    except ValueError as exc:
        return None, str(exc)

    return envelope, ""


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="q-agi",
        description="Atestação de suposições sobre a ameaça quântica.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("threat", help="Modelo de recursos Shor para ECDSA")

    sub.add_parser("exposure", help="Exposição Bitcoin à ameaça quântica")

    p_gate = sub.add_parser("gate", help="Avaliar um envelope SignedAttestation")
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
        help="Catálogo de mitigações com estado epistêmico",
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
        envelope, err = _load_signed_attestation_file(args.attestation_file)
        if envelope is None:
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
        v, _ = run_verification(args.model)
        report = v.report()

        if args.attestation_out:
            if not args.signing_key:
                print(json.dumps(
                    {
                        "error": (
                            "--signing-key é obrigatório ao emitir atestação com "
                            "--attestation-out"
                        )
                    },
                    indent=2,
                ))
                return 1
            try:
                algorithm, public_key, secret_key = _load_signing_key(
                    args.signing_key,
                    algorithm_override=args.algorithm,
                )
                att = build_attestation_from_verification(args.model)
                envelope = SignedAttestation.sign(
                    att,
                    algorithm=algorithm,
                    public_key=public_key,
                    secret_key=secret_key,
                )
            except (RuntimeError, ValueError) as exc:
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
