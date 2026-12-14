#!/usr/bin/env python3
"""
q-agi — atestação verificável de suposições sobre a ameaça quântica.

Uso:
    q-agi threat                                  # modelo de recursos Shor
    q-agi exposure                                # exposição Bitcoin
    q-agi verify --attestation-out att.json       # executar falsificadores e emitir atestação
    q-agi gate --attestation-file att.json --trusted-keys-file keys.json
"""
import argparse
from dataclasses import replace
import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Dict, Optional, Sequence, Tuple

from arkhe_attestation import (
    derive_ed25519_public_key,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)

from .core.epistemic import VerificationStatus
from .core.exposure import ExposureModel
from .core.mitigations import (
    FalsifierRunner,
    FixtureFalsifierRunner,
    adoptable_mitigations,
    all_mitigations,
    mitigation_report,
    register_mitigation_falsifiers,
)
from .core.quantum_threat import ShorResourceModel
from .core.verifier import AssumptionVerifier
from .train.attestation import AssumptionAttestation, evaluate_attestation

_ATTESTATION_CORE_FIELDS = (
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

_ATTESTATION_HEX_FIELDS = (
    "ed25519_public_key_hex",
    "ed25519_signature_hex",
    "mldsa65_public_key_hex",
    "mldsa65_signature_hex",
)

_ATTESTATION_RFC0002_FIELDS = (
    "canonical_cbor_hex",
    "rfc0002_digest",
)

_OPTIONAL_SIGNATURE_FIELDS = (
    "signature_algorithm",
    "signer_public_key",
    "public_key",
    "signature",
    "ed25519_public_key",
    "ed25519_signature",
    "mldsa65_public_key",
    "mldsa65_signature",
)

_ALL_ATTESTATION_FIELDS = (
    set(_ATTESTATION_CORE_FIELDS)
    | set(_ATTESTATION_HEX_FIELDS)
    | set(_ATTESTATION_RFC0002_FIELDS)
    | set(_OPTIONAL_SIGNATURE_FIELDS)
)


def _resolve_git_commit() -> str:
    """Resolve o commit real do repositório git atual; falha fechado ('') se indisponível."""
    for directory in (Path.cwd(), Path(__file__).resolve().parent):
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


def _compute_model_hash(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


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
) -> Tuple[str, bytes, bytes]:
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


def _load_single_trusted_keys(path: str) -> Tuple[Optional[list[bytes]], str]:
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


def run_verification(
    target: str = "all",
    runner: Optional[FalsifierRunner] = None,
) -> Tuple[AssumptionVerifier, Dict[str, Any]]:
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
        mits = all_mitigations(runner=runner)
        for key, mitigation in mits.items():
            prefix = f"mitigations.{key}." if target == "all" else f"{key}."
            register_mitigation_falsifiers(
                mitigation, v, prefix=prefix, runner=runner
            )
        model_payload["mitigations"] = {k: m.report() for k, m in mits.items()}

    v.run_all()
    return v, model_payload


def build_attestation_from_verification(
    target: str = "threat",
    runner: Optional[FalsifierRunner] = None,
    verification: Optional[Tuple[AssumptionVerifier, Dict[str, Any]]] = None,
) -> AssumptionAttestation:
    """Executa a verificação real e monta uma AssumptionAttestation sem valores fabricados."""
    if verification is None:
        v, model_payload = run_verification(target, runner=runner)
    else:
        v, model_payload = verification
    report = v.report()
    assumption_count = len(report)
    falsifier_count = sum(
        entry["falsifiers_registered"] for entry in report.values()
    )
    counterexamples_executed = sum(
        entry["falsifiers_run"] for entry in report.values()
    )
    counterexamples_survived = sum(
        entry["falsifiers_failed"] for entry in report.values()
    )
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


def serialize_attestation_bundle(att: AssumptionAttestation) -> Dict[str, Any]:
    """Serializa uma atestação assinada com CBOR canônico RFC-0002 e assinaturas híbridas."""
    cbor_bytes, rfc0002_digest, _ = att.canonicalize_rfc0002()
    payload: Dict[str, Any] = {
        "name": att.name,
        "item_count": att.item_count,
        "falsifier_count": att.falsifier_count,
        "status": att.status,
        "artifact_hash": att.artifact_hash,
        "tree_commit": att.tree_commit,
        "counterexamples_executed": att.counterexamples_executed,
        "counterexamples_survived": att.counterexamples_survived,
        "counterexamples_equivalent": att.counterexamples_equivalent,
        "record_hash": att.record_hash,
        "canonical_cbor_hex": cbor_bytes.hex(),
        "rfc0002_digest": rfc0002_digest,
    }
    if att.ed25519_public_key is not None:
        payload["ed25519_public_key_hex"] = att.ed25519_public_key.hex()
    if att.ed25519_signature is not None:
        payload["ed25519_signature_hex"] = att.ed25519_signature.hex()
    if att.mldsa65_public_key is not None:
        payload["mldsa65_public_key_hex"] = att.mldsa65_public_key.hex()
    if att.mldsa65_signature is not None:
        payload["mldsa65_signature_hex"] = att.mldsa65_signature.hex()
    return payload


def _decode_optional_hex(data: Dict[str, Any], key: str) -> Tuple[Optional[bytes], str]:
    val = data.get(key)
    if val is None:
        return None, ""
    if not isinstance(val, str) or not val.strip():
        return None, f"campo hexadecimal inválido: {key}"
    try:
        return bytes.fromhex(val.strip()), ""
    except ValueError:
        return None, f"hexadecimal malformado em {key}"


def _load_attestation_file(path: str) -> Tuple[Optional[AssumptionAttestation], str]:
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

    missing = [f for f in _ATTESTATION_CORE_FIELDS if f not in data]
    if missing:
        return None, f"campos obrigatórios ausentes: {', '.join(missing)}"

    extra = sorted(set(data.keys()) - _ALL_ATTESTATION_FIELDS)
    if extra:
        return None, f"campos desconhecidos na atestação: {', '.join(extra)}"

    decoded_hex: Dict[str, Optional[bytes]] = {}
    for base_key, hex_key in (
        ("ed25519_public_key", "ed25519_public_key_hex"),
        ("ed25519_signature", "ed25519_signature_hex"),
        ("mldsa65_public_key", "mldsa65_public_key_hex"),
        ("mldsa65_signature", "mldsa65_signature_hex"),
    ):
        selected_key = hex_key if data.get(hex_key) is not None else base_key
        decoded, err = _decode_optional_hex(data, selected_key)
        if err:
            return None, err
        decoded_hex[hex_key] = decoded

    sig_alg = data.get("signature_algorithm")
    if sig_alg is not None and not isinstance(sig_alg, str):
        return None, "campo signature_algorithm deve ser string"

    pk_key = "signer_public_key" if data.get("signer_public_key") is not None else "public_key"
    single_pk, pk_err = _decode_optional_hex(data, pk_key)
    if pk_err:
        return None, pk_err
    single_sig, sig_err = _decode_optional_hex(data, "signature")
    if sig_err:
        return None, sig_err

    att = AssumptionAttestation(
        name=data["name"],
        item_count=data["item_count"],
        falsifier_count=data["falsifier_count"],
        status=data["status"],
        artifact_hash=data["artifact_hash"],
        tree_commit=data["tree_commit"],
        counterexamples_executed=data["counterexamples_executed"],
        counterexamples_survived=data["counterexamples_survived"],
        counterexamples_equivalent=data["counterexamples_equivalent"],
        record_hash=data["record_hash"],
        signature_algorithm=sig_alg,
        signer_public_key=single_pk,
        signature=single_sig,
        ed25519_public_key=decoded_hex["ed25519_public_key_hex"],
        ed25519_signature=decoded_hex["ed25519_signature_hex"],
        mldsa65_public_key=decoded_hex["mldsa65_public_key_hex"],
        mldsa65_signature=decoded_hex["mldsa65_signature_hex"],
    )

    if "canonical_cbor_hex" in data or "rfc0002_digest" in data:
        try:
            expected_cbor, expected_rfc0002_digest, _ = att.canonicalize_rfc0002()
        except (ValueError, TypeError, OverflowError) as exc:
            return None, f"falha na canonicalização RFC-0002: {exc}"
        if "canonical_cbor_hex" in data:
            cbor_hex = data["canonical_cbor_hex"]
            if not isinstance(cbor_hex, str) or not hmac.compare_digest(
                cbor_hex, expected_cbor.hex()
            ):
                return None, "canonical_cbor_hex divergente do payload RFC-0002"
        if "rfc0002_digest" in data:
            digest_val = data["rfc0002_digest"]
            if not isinstance(digest_val, str) or not hmac.compare_digest(
                digest_val, expected_rfc0002_digest
            ):
                return None, "rfc0002_digest divergente do payload RFC-0002"

    return att, ""


def _load_signing_keys(path: str) -> Tuple[bytes, bytes, bytes, bytes]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Arquivo de chaves de assinatura deve ser um objeto JSON")
    ed_pk = bytes.fromhex(raw["ed25519_public_key_hex"])
    ed_sk = bytes.fromhex(raw["ed25519_secret_key_hex"])
    pq_pk = bytes.fromhex(raw["mldsa65_public_key_hex"])
    pq_sk = bytes.fromhex(raw["mldsa65_secret_key_hex"])
    return ed_pk, ed_sk, pq_pk, pq_sk


def _load_trusted_keys(
    path: Optional[str],
) -> Tuple[Sequence[bytes], Sequence[bytes], str]:
    if not path:
        return (), (), ""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return (), (), f"erro ao carregar arquivo de chaves confiáveis: {exc}"
    if not isinstance(raw, dict):
        return (), (), "arquivo de chaves confiáveis deve ser um objeto JSON"
    try:
        ed_keys = [
            bytes.fromhex(k) for k in raw.get("ed25519_public_keys", [])
        ]
        pq_keys = [
            bytes.fromhex(k) for k in raw.get("mldsa65_public_keys", [])
        ]
    except (TypeError, ValueError) as exc:
        return (), (), f"chave pública hexadecimal inválida: {exc}"
    return ed_keys, pq_keys, ""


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
        "--trusted-keys-file",
        metavar="PATH",
        help="Caminho para o arquivo JSON com chaves públicas confiáveis Ed25519 e ML-DSA-65",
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
        "--fixtures-dir",
        metavar="PATH",
        help="Caminho para diretório ou arquivo JSON de fixtures empíricos para falsificadores externos",
    )
    p_verify.add_argument(
        "--signing-keys-file",
        metavar="PATH",
        help="Caminho para arquivo JSON com chaves de assinatura híbrida Ed25519 + ML-DSA-65",
    )
    p_verify.add_argument(
        "--attestation-out",
        metavar="PATH",
        help="Emitir atestação RFC-0002 assinada (Ed25519 + ML-DSA-65) para PATH (ou '-' para stdout)",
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
    p_verify.add_argument(
        "--allow-ephemeral-keys",
        action="store_true",
        help="Permitir geração de chaves efêmeras descartáveis quando nenhuma chave de assinatura for informada",
    )

    p_mit = sub.add_parser(
        "mitigations",
        help="Catálogo de mitigações com estado epistêmico",
    )
    p_mit.add_argument(
        "--adoptable",
        action="store_true",
        help="Apenas mitigações com todas as suposições verificadas",
    )
    p_mit.add_argument(
        "--fixtures-dir",
        metavar="PATH",
        help="Caminho para diretório ou arquivo JSON de fixtures empíricos",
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
        if args.trusted_keys_file:
            trusted_ed, trusted_pq, key_err = _load_trusted_keys(
                args.trusted_keys_file
            )
            if key_err:
                print(json.dumps({"allowed": False, "reason": key_err}, indent=2))
                return 1
            d = evaluate_attestation(
                att,
                trusted_ed25519_keys=trusted_ed,
                trusted_mldsa65_keys=trusted_pq,
            )
        elif args.trusted_keys:
            loaded_keys, key_err = _load_single_trusted_keys(args.trusted_keys)
            if loaded_keys is None:
                print(json.dumps({"allowed": False, "reason": key_err}, indent=2))
                return 1
            d = evaluate_attestation(att, trusted_keys=loaded_keys)
        else:
            d = evaluate_attestation(att)

        print(
            json.dumps(
                {
                    "allowed": d.allowed,
                    "reason": d.reason,
                    "attestation": att.to_dict(),
                },
                indent=2,
            )
        )
        return 0 if d.allowed else 1

    if args.command == "verify":
        runner: Optional[FalsifierRunner] = None
        if args.fixtures_dir:
            try:
                runner = FixtureFalsifierRunner.from_path(args.fixtures_dir)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                print(json.dumps({"error": f"erro ao carregar fixtures: {exc}"}, indent=2))
                return 1

        v, model_payload = run_verification(args.model, runner=runner)
        report = v.report()
        has_falsified = any(
            isinstance(entry, dict)
            and entry.get("status") == VerificationStatus.FALSIFIED.value
            for entry in report.values()
        )
        exit_code = 1 if has_falsified else 0

        if args.attestation_out:
            base_att = build_attestation_from_verification(
                args.model, runner=runner, verification=(v, model_payload)
            )
            if not base_att.tree_commit:
                print(
                    json.dumps(
                        {"error": "não foi possível resolver o commit git HEAD"},
                        indent=2,
                    )
                )
                return 1

            if args.signing_key and not args.signing_keys_file:
                try:
                    alg, pk, sk = _load_signing_key(
                        args.signing_key,
                        public_key_path=args.public_key,
                        algorithm=args.signature_algorithm,
                    )
                    if alg == "ed25519":
                        signed_single = base_att.with_ed25519_signature(sk, public_key=pk)
                    elif alg in ("ml-dsa-65", "mldsa65"):
                        signed_single = base_att.with_mldsa65_signature(pk, sk)
                    else:
                        raise ValueError(f"algoritmo não suportado: {alg}")
                except (OSError, ValueError) as exc:
                    print(json.dumps({"error": str(exc)}, indent=2))
                    return 1
                payload = json.dumps(signed_single.to_dict(), indent=2, sort_keys=True)
            else:
                try:
                    if args.signing_keys_file:
                        ed_pk, ed_sk, pq_pk, pq_sk = _load_signing_keys(
                            args.signing_keys_file
                        )
                    elif args.allow_ephemeral_keys:
                        print(
                            "AVISO: gerando chaves efêmeras descartáveis para assinatura da atestação (--allow-ephemeral-keys).",
                            file=sys.stderr,
                        )
                        ed_pk, ed_sk = generate_ed25519_keypair()
                        pq_pk, pq_sk = generate_mldsa65_keypair()
                    else:
                        print(
                            json.dumps(
                                {
                                    "error": (
                                        "nenhuma chave de assinatura informada; "
                                        "forneça --signing-keys-file ou --signing-key, "
                                        "ou use --allow-ephemeral-keys explicitamente"
                                    )
                                },
                                indent=2,
                            )
                        )
                        return 1
                except (OSError, KeyError, ValueError, json.JSONDecodeError) as exc:
                    print(
                        json.dumps(
                            {"error": f"erro ao carregar chaves de assinatura: {exc}"},
                            indent=2,
                        )
                    )
                    return 1

                signed_att = base_att.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
                payload = json.dumps(
                    serialize_attestation_bundle(signed_att),
                    indent=2,
                    sort_keys=True,
                )
            if args.attestation_out == "-":
                print(payload)
                return exit_code
            Path(args.attestation_out).write_text(
                payload + "\n", encoding="utf-8"
            )

        print(json.dumps(report, indent=2))
        return exit_code

    if args.command == "mitigations":
        runner = (
            FixtureFalsifierRunner.from_path(args.fixtures_dir)
            if args.fixtures_dir
            else None
        )
        if args.adoptable:
            report = {
                name: m.report()
                for name, m in adoptable_mitigations(runner=runner).items()
            }
        else:
            report = mitigation_report(runner=runner)
        print(json.dumps(report, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
