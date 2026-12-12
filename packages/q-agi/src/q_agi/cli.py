#!/usr/bin/env python3
"""
q-agi — atestação verificável de suposições sobre a ameaça quântica.

Uso:
    q-agi threat                                                         # modelo de recursos Shor
    q-agi exposure                                                       # exposição Bitcoin
    q-agi verify --model threat --attestation-out att.json --signing-key key.bin
    q-agi gate --attestation-file att.json --trusted-keys keys.json      # avaliar atestação assinada
"""
import argparse
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, Optional, Tuple

from arkhe_attestation import derive_ed25519_public_key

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

_CORE_ATTESTATION_FIELDS = (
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
    "public_key",
    "signature",
)

_ALL_ATTESTATION_FIELDS = _CORE_ATTESTATION_FIELDS + _OPTIONAL_SIGNATURE_FIELDS


def _resolve_git_commit() -> str:
    """Resolve o commit real do repositório git atual; falha fechado se indisponível."""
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


def _decode_optional_hex(value: Any, field_name: str) -> tuple[Optional[bytes], str]:
    if value is None:
        return None, ""
    if not isinstance(value, str) or not value.strip():
        return None, f"campo {field_name} deve ser string hexadecimal"
    try:
        return bytes.fromhex(value.strip()), ""
    except ValueError:
        return None, f"hexadecimal inválido em {field_name}"


def _load_attestation_file(path: str) -> tuple[AssumptionAttestation | None, str]:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"erro ao ler arquivo de atestação: {exc}"

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"JSON inválido no arquivo de atestação: {exc.msg}"

    if not isinstance(data, dict):
        return None, "payload de atestação deve ser um objeto JSON"

    missing = [f for f in _CORE_ATTESTATION_FIELDS if f not in data]
    if missing:
        return None, f"campos obrigatórios ausentes: {', '.join(missing)}"

    extra = sorted(set(data.keys()) - set(_ALL_ATTESTATION_FIELDS))
    if extra:
        return None, f"campos desconhecidos na atestação: {', '.join(extra)}"

    sig_alg = data.get("signature_algorithm")
    if sig_alg is not None and not isinstance(sig_alg, str):
        return None, "campo signature_algorithm deve ser string"

    raw_pk = data.get("signer_public_key")
    pk_field = "signer_public_key"
    if raw_pk is None and "public_key" in data:
        raw_pk = data.get("public_key")
        pk_field = "public_key"
    public_key, pk_err = _decode_optional_hex(raw_pk, pk_field)
    if pk_err:
        return None, pk_err

    signature, sig_err = _decode_optional_hex(data.get("signature"), "signature")
    if sig_err:
        return None, sig_err

    kwargs = {f: data[f] for f in _CORE_ATTESTATION_FIELDS}
    kwargs["signature_algorithm"] = sig_alg
    kwargs["signer_public_key"] = public_key
    kwargs["signature"] = signature
    return AssumptionAttestation(**kwargs), ""


def _load_key_bytes(path: str) -> bytes:
    raw = Path(path).read_bytes()
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return raw
    if text and len(text) % 2 == 0:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    return raw


def _load_signing_key(
    signing_key_path: str,
    public_key_path: Optional[str] = None,
    algorithm: Optional[str] = None,
) -> tuple[str, bytes, bytes]:
    raw = Path(signing_key_path).read_bytes()
    explicit_pk = _load_key_bytes(public_key_path) if public_key_path else None

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        parsed = None

    if isinstance(parsed, dict):
        sk_hex = parsed.get("secret_key")
        if not isinstance(sk_hex, str) or not sk_hex.strip():
            raise ValueError("arquivo JSON de chave deve conter secret_key hexadecimal")
        secret_key = bytes.fromhex(sk_hex.strip())
        alg = (algorithm or parsed.get("algorithm") or "").strip().lower()
        if not alg:
            if len(secret_key) == 32:
                alg = "ed25519"
            elif len(secret_key) == 4032:
                alg = "ml-dsa-65"
            else:
                raise ValueError("não foi possível inferir o algoritmo da chave de assinatura")
        pk_hex = parsed.get("public_key")
        if explicit_pk is not None:
            public_key = explicit_pk
        elif isinstance(pk_hex, str) and pk_hex.strip():
            public_key = bytes.fromhex(pk_hex.strip())
        elif alg == "ed25519":
            public_key = derive_ed25519_public_key(secret_key)
        else:
            raise ValueError("public_key obrigatório para chaves ML-DSA-65")
        return alg, public_key, secret_key

    key_bytes = _load_key_bytes(signing_key_path)
    alg = (algorithm or "").strip().lower()

    if not alg:
        if len(key_bytes) in (32, 64):
            alg = "ed25519"
        elif len(key_bytes) == 4032:
            alg = "ml-dsa-65"
        else:
            raise ValueError(
                f"tamanho de chave de assinatura não suportado: {len(key_bytes)} bytes"
            )

    if alg == "ed25519":
        if len(key_bytes) == 64:
            secret_key = key_bytes[:32]
            public_key = explicit_pk if explicit_pk is not None else key_bytes[32:]
        elif len(key_bytes) == 32:
            secret_key = key_bytes
            public_key = (
                explicit_pk
                if explicit_pk is not None
                else derive_ed25519_public_key(secret_key)
            )
        else:
            raise ValueError(
                f"chave secreta Ed25519 inválida: esperado 32 ou 64 bytes, recebido {len(key_bytes)}"
            )
        return "ed25519", public_key, secret_key

    if alg in ("ml-dsa-65", "mldsa65"):
        if len(key_bytes) != 4032:
            raise ValueError(
                f"chave secreta ML-DSA-65 inválida: esperado 4032 bytes, recebido {len(key_bytes)}"
            )
        if explicit_pk is None:
            raise ValueError(
                "chave pública (--public-key ou arquivo JSON) obrigatória para ML-DSA-65"
            )
        return "ml-dsa-65", explicit_pk, key_bytes

    raise ValueError(f"algoritmo de assinatura não suportado: {alg}")


def _load_trusted_keys(path: str) -> tuple[list[bytes] | None, str]:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        return None, f"erro ao ler arquivo de chaves confiáveis: {exc}"

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        if len(raw) in (32, 1952):
            return [raw], ""
        return None, "JSON inválido no arquivo de chaves confiáveis"

    if isinstance(parsed, dict):
        entries = parsed.get("trusted_keys", parsed.get("keys"))
    elif isinstance(parsed, list):
        entries = parsed
    else:
        return None, "arquivo de chaves confiáveis deve ser uma lista ou objeto JSON"

    if not isinstance(entries, list):
        return None, "trusted_keys deve ser uma lista de chaves hexadecimais"

    keys: list[bytes] = []
    for entry in entries:
        if not isinstance(entry, str) or not entry.strip():
            return None, "cada chave confiável deve ser uma string hexadecimal não vazia"
        try:
            keys.append(bytes.fromhex(entry.strip()))
        except ValueError:
            return None, "hexadecimal inválido em trusted_keys"
    return keys, ""


def _compute_model_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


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
    return replace(base, record_hash=base.compute_digest())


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
        "--trusted-keys",
        metavar="PATH",
        help="Caminho para o arquivo de chaves públicas confiáveis (JSON ou binário)",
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
        help="Emitir atestação verificável com digest nativo para PATH (ou '-' para stdout)",
    )
    p_verify.add_argument(
        "--signing-key",
        metavar="PATH",
        help="Caminho para a chave secreta Ed25519 ou ML-DSA-65 (binário ou JSON)",
    )
    p_verify.add_argument(
        "--public-key",
        metavar="PATH",
        help="Caminho opcional para a chave pública correspondente à --signing-key",
    )
    p_verify.add_argument(
        "--signature-algorithm",
        choices=("ed25519", "ml-dsa-65"),
        help="Algoritmo de assinatura (inferido automaticamente se omitido)",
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
        att, err = _load_attestation_file(args.attestation_file)
        if att is None:
            print(json.dumps({"allowed": False, "reason": err}, indent=2))
            return 1

        trusted_keys: list[bytes] = []
        if args.trusted_keys:
            loaded_keys, key_err = _load_trusted_keys(args.trusted_keys)
            if loaded_keys is None:
                print(json.dumps({"allowed": False, "reason": key_err}, indent=2))
                return 1
            trusted_keys = loaded_keys

        d = evaluate_attestation(att, trusted_keys=trusted_keys)
        print(json.dumps(
            {
                "allowed": d.allowed,
                "reason": d.reason,
                "attestation": att.to_dict(),
            },
            indent=2,
        ))
        return 0 if d.allowed else 1

    if args.command == "verify":
        v, _ = run_verification(args.model)
        report = v.report()

        if args.attestation_out:
            try:
                att = build_attestation_from_verification(args.model)
            except RuntimeError as exc:
                print(json.dumps({"error": str(exc)}, indent=2))
                return 1

            if args.signing_key:
                try:
                    alg, pk, sk = _load_signing_key(
                        args.signing_key,
                        public_key_path=args.public_key,
                        algorithm=args.signature_algorithm,
                    )
                    if alg == "ed25519":
                        att = att.with_ed25519_signature(sk, public_key=pk)
                    elif alg in ("ml-dsa-65", "mldsa65"):
                        att = att.with_mldsa65_signature(pk, sk)
                    else:
                        raise ValueError(f"algoritmo não suportado: {alg}")
                except (OSError, ValueError) as exc:
                    print(json.dumps({"error": str(exc)}, indent=2))
                    return 1

            payload = json.dumps(att.to_dict(), indent=2, sort_keys=True)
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
