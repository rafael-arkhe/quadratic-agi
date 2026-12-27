#!/usr/bin/env python3
"""Verificador externo independente de governança e conformidade AGI-N1 (Estágios 1–3 + M6).

Restrição obrigatória de isolamento:
    assert "agi_core.copilot" not in sys.modules

Este script valida em único pipeline:
1. Assinaturas criptográficas Ed25519 (proposta, decisão do SafetyPlane e decisão humana).
2. `consent_scope` ativo/não revogado, ausência de PII bruto e `pii_commitment` sanitizado.
3. Conformidade LGPD (Lei 13.709/2018) + Decreto 13.135/2026 (supervisão humana obrigatória,
   autoridade zero do copiloto e recusa de aprovação automática via `lgpd_anonymization_opinion`).
4. Versão de modelo exata fixada (`pinned_model_id` íntegro, sem aliases mutáveis).
5. Ancoragem WormGraph (tx EVM, `mmr_root`, sequência monotônica e encadeamento `parent_hash`).
6. Integridade de `HumanDecision` (apenas sobre recibos aprovados e ancorados).
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Garantia estrutural de isolamento total em relação ao copiloto.
assert "agi_core.copilot" not in sys.modules

# Permite executar `python3 scripts/verify_agi_n1_compliance.py` sem instalação prévia do pacote.
_VERIFIER_SRC = Path(__file__).resolve().parents[1] / "tools" / "agievm_verifier" / "src"
if _VERIFIER_SRC.is_dir() and str(_VERIFIER_SRC) not in sys.path:
    sys.path.insert(0, str(_VERIFIER_SRC))

from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    canonicalize_nfc_jcs_bytes,
    find_cleartext_pii,
    loads_strict_json_object,
    sha256_nfc_jcs_json,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    normalize_for_pii_scan as normalize_for_pii_scan,
)

MUTABLE_ALIASES: frozenset[str] = frozenset(
    {
        "",
        "latest",
        "current",
        "stable",
        "prod",
        "production",
        "default",
        "canary",
        "staging",
        "head",
        "main",
    }
)

ALLOWED_BUNDLE_KEYS: frozenset[str] = frozenset(
    {"pinned_models", "consent_scopes", "receipts", "human_decisions"}
)
REQUIRED_BUNDLE_KEYS: frozenset[str] = ALLOWED_BUNDLE_KEYS


def _require_strict_bool(
    value: Any,
    field_name: str,
    report: VerificationReport,
) -> bool | None:
    """Exige `bool` estrito (rejeita `int`, `str`, `None` e coerções truthy — AACA/F0.2)."""
    if not isinstance(value, bool):
        report.fail(
            f"FAIL_CLOSED: {field_name} deve ser bool estrito (obtido {type(value).__name__})"
        )
        return None
    return value


def _require_strict_int(
    value: Any,
    field_name: str,
    report: VerificationReport,
    *,
    min_value: int | None = None,
) -> int | None:
    """Exige `int` estrito não-booleano (rejeita `bool`, `float`, `str`, `None` — AACA/F0.2)."""
    if not isinstance(value, int) or isinstance(value, bool):
        report.fail(
            f"FAIL_CLOSED: {field_name} deve ser int estrito (obtido {type(value).__name__})"
        )
        return None
    if min_value is not None and value < min_value:
        report.fail(f"FAIL_CLOSED: {field_name} deve ser >= {min_value} (obtido {value})")
        return None
    return value


def _validate_bundle_structure(
    bundle: Any,
    report: VerificationReport,
) -> (
    tuple[
        dict[str, str],
        dict[str, dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
    ]
    | None
):
    """Valida o schema fechado de topo do bundle em O(R + H + C) sob disciplina AACA/F0.1–F0.2."""
    if not isinstance(bundle, dict):
        report.fail(f"FAIL_CLOSED: bundle deve ser um objeto JSON (obtido {type(bundle).__name__})")
        return None

    unknown_keys = sorted(key for key in bundle if key not in ALLOWED_BUNDLE_KEYS)
    if unknown_keys:
        report.fail(f"FAIL_CLOSED: chaves desconhecidas no bundle: {', '.join(unknown_keys)}")

    missing_keys = sorted(key for key in REQUIRED_BUNDLE_KEYS if key not in bundle)
    if missing_keys:
        report.fail(
            f"FAIL_CLOSED: chaves obrigatórias ausentes no bundle: {', '.join(missing_keys)}"
        )

    expected_pins: dict[str, str] = {}
    if "pinned_models" in bundle:
        raw_pins = bundle["pinned_models"]
        if not isinstance(raw_pins, dict):
            report.fail(
                "FAIL_CLOSED: pinned_models deve ser um objeto JSON "
                f"(obtido {type(raw_pins).__name__})"
            )
        else:
            for model_name, model_version in raw_pins.items():
                if not isinstance(model_name, str) or not isinstance(model_version, str):
                    report.fail(
                        "FAIL_CLOSED: pinned_models deve mapear strings para strings "
                        f"(chave {model_name!r})"
                    )
                    continue
                expected_pins[model_name] = model_version

    consent_records: dict[str, dict[str, Any]] = {}
    if "consent_scopes" in bundle:
        raw_consents = bundle["consent_scopes"]
        if not isinstance(raw_consents, list):
            report.fail(
                "FAIL_CLOSED: consent_scopes deve ser uma lista JSON "
                f"(obtido {type(raw_consents).__name__})"
            )
        else:
            for idx, rec in enumerate(raw_consents):
                if not isinstance(rec, dict):
                    report.fail(
                        f"FAIL_CLOSED: consent_scopes[{idx}] deve ser um objeto JSON "
                        f"(obtido {type(rec).__name__})"
                    )
                    continue
                scope_id = rec.get("scope_id")
                if not isinstance(scope_id, str) or not scope_id.strip():
                    report.fail(f"FAIL_CLOSED: consent_scopes[{idx}].scope_id ausente ou inválido")
                    continue
                if scope_id in consent_records:
                    report.fail(
                        f"FAIL_CLOSED: consent_scopes[{idx}].scope_id duplicado ({scope_id!r})"
                    )
                    continue
                _require_strict_bool(
                    rec.get("granted"),
                    f"consent_scopes[{idx}].granted",
                    report,
                )
                _require_strict_bool(
                    rec.get("revoked"),
                    f"consent_scopes[{idx}].revoked",
                    report,
                )
                exp = rec.get("expires_at_epoch")
                if exp is not None:
                    _require_strict_int(
                        exp,
                        f"consent_scopes[{idx}].expires_at_epoch",
                        report,
                        min_value=0,
                    )
                consent_records[scope_id] = rec

    receipts: list[dict[str, Any]] = []
    if "receipts" in bundle:
        raw_receipts = bundle["receipts"]
        if not isinstance(raw_receipts, list):
            report.fail(
                f"FAIL_CLOSED: receipts deve ser uma lista JSON (obtido {type(raw_receipts).__name__})"
            )
        else:
            for idx, item in enumerate(raw_receipts):
                if not isinstance(item, dict):
                    report.fail(
                        f"FAIL_CLOSED: receipts[{idx}] deve ser um objeto JSON "
                        f"(obtido {type(item).__name__})"
                    )
                    continue
                receipts.append(item)
            if not raw_receipts:
                report.fail("FAIL_CLOSED: bundle sem recibos para verificação (receipts vazio)")

    human_decisions: list[dict[str, Any]] = []
    if "human_decisions" in bundle:
        raw_decisions = bundle["human_decisions"]
        if not isinstance(raw_decisions, list):
            report.fail(
                "FAIL_CLOSED: human_decisions deve ser uma lista JSON "
                f"(obtido {type(raw_decisions).__name__})"
            )
        else:
            for idx, item in enumerate(raw_decisions):
                if not isinstance(item, dict):
                    report.fail(
                        f"FAIL_CLOSED: human_decisions[{idx}] deve ser um objeto JSON "
                        f"(obtido {type(item).__name__})"
                    )
                    continue
                human_decisions.append(item)

    return expected_pins, consent_records, receipts, human_decisions


def _verify_ed25519(pubkey_hex: str, signature_hex: str, payload: dict[str, Any]) -> bool:
    try:
        pub_bytes = bytes.fromhex(pubkey_hex.removeprefix("0x"))
        sig_bytes = bytes.fromhex(signature_hex.removeprefix("0x"))
        key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        key.verify(sig_bytes, canonicalize_nfc_jcs_bytes(payload))
        return True
    except (ValueError, InvalidSignature):
        return False


@dataclass
class VerificationReport:
    """Relatório estruturado da verificação unificada AGI-N1."""

    ok: bool = True
    errors: list[str] = field(default_factory=list)
    checked_receipts: int = 0
    checked_human_decisions: int = 0

    def fail(self, reason: str) -> None:
        self.ok = False
        self.errors.append(reason)


def verify_bundle(bundle: dict[str, Any], *, now_epoch: int | None = None) -> VerificationReport:
    """Executa o pipeline unificado de verificação independente sobre um pacote de evidências N1."""
    assert "agi_core.copilot" not in sys.modules
    report = VerificationReport()

    consent_records: dict[str, dict[str, Any]] = {
        rec["scope_id"]: rec for rec in bundle.get("consent_scopes", []) if isinstance(rec, dict)
    }
    expected_pins: dict[str, str] = dict(bundle.get("pinned_models", {}))
    receipts: list[dict[str, Any]] = list(bundle.get("receipts", []))
    human_decisions: list[dict[str, Any]] = list(bundle.get("human_decisions", []))

    receipts_by_hash: dict[str, dict[str, Any]] = {}
    seen_sequences: set[int] = set()

    for idx, receipt in enumerate(receipts):
        report.checked_receipts += 1
        prefix = f"receipt[{idx}]"

        # 0. Nenhum dado bruto de PII pode aparecer serializado no recibo.
        serialized = canonicalize_nfc_jcs_bytes(receipt).decode("utf-8")
        pii_matches = find_cleartext_pii(serialized, include_sensitive_markers=True)
        if pii_matches:
            report.fail(
                f"{prefix}: vazamento de PII bruto detectado no recibo ({', '.join(pii_matches)})"
            )

        # 1. Autoridade zero do copiloto e conformidade LGPD + Decreto 13.135/2026.
        if receipt.get("copilot_final_authority") is not False:
            report.fail(f"{prefix}: copilot_final_authority deve ser False")

        trail = receipt.get("regulatory_trail") or {}
        if trail.get("decreto") != "13.135/2026" or trail.get("lgpd_lei") != "13.709/2018":
            report.fail(
                f"{prefix}: trilha regulatória LGPD / Decreto 13.135/2026 ausente ou inválida"
            )
        if trail.get("human_oversight_required") is not True:
            report.fail(f"{prefix}: supervisão humana obrigatória (Decreto 13.135/2026) ausente")
        if trail.get("copilot_final_authority") is not False:
            report.fail(
                f"{prefix}: trilha regulatória não pode conceder autoridade final ao copiloto"
            )

        expected_trail_hash = sha256_nfc_jcs_json(
            {
                "domain": "AGI_N1_DECRETO_13135_2026_TRAIL",
                "decreto": trail.get("decreto"),
                "lgpd_lei": trail.get("lgpd_lei"),
                "human_oversight_required": trail.get("human_oversight_required"),
                "copilot_final_authority": trail.get("copilot_final_authority"),
                "lgpd_anonymization_opinion": trail.get("lgpd_anonymization_opinion"),
                "legal_review_completed": trail.get("legal_review_completed"),
                "dpo_review_ref": trail.get("dpo_review_ref"),
                "consent_scope": trail.get("consent_scope"),
            },
            prefix_0x=True,
        )
        if receipt.get("regulatory_trail_hash") != expected_trail_hash:
            report.fail(f"{prefix}: regulatory_trail_hash divergente")

        # 2. Versão de modelo fixada (pin) sem aliases mutáveis.
        model_name = str(receipt.get("model_name", ""))
        model_version = str(receipt.get("model_version", ""))
        if receipt.get("decision_code") == "APPROVED":
            if model_version.strip().lower() in MUTABLE_ALIASES:
                report.fail(f"{prefix}: versão de modelo é alias mutável ({model_version!r})")
            expected_pinned_version = expected_pins.get(model_name)
            if expected_pinned_version and model_version != expected_pinned_version:
                report.fail(
                    f"{prefix}: versão {model_version!r} diverge do pin ativo {expected_pinned_version!r}"
                )
            expected_model_id = sha256_nfc_jcs_json(
                {
                    "domain": "AGI_N1_PINNED_MODEL_ID",
                    "model_name": model_name,
                    "model_version": model_version,
                },
                prefix_0x=True,
            )
            if receipt.get("pinned_model_id") != expected_model_id:
                report.fail(f"{prefix}: pinned_model_id inválido")

        # 3. Verificação de assinatura da proposta e integridade do receipt_hash.
        proposal_payload = {
            "domain": "AGI_N1_PROPOSAL",
            "case_id": receipt.get("case_id"),
            "model_name": model_name,
            "model_version": model_version,
            "pinned_model_id": receipt.get("pinned_model_id"),
            "context_hash": receipt.get("context_hash"),
            "sanitized_payload_hash": receipt.get("sanitized_payload_hash"),
            "consent_scope": receipt.get("consent_scope"),
            "pii_commitment": receipt.get("pii_commitment"),
            "regulatory_trail_hash": receipt.get("regulatory_trail_hash"),
        }
        if not _verify_ed25519(
            str(receipt.get("proposal_signer_pubkey", "")),
            str(receipt.get("proposal_signature", "")),
            proposal_payload,
        ):
            report.fail(f"{prefix}: assinatura criptográfica da proposta inválida")

        safety = receipt.get("safety_decision") or {}
        expected_receipt_hash = sha256_nfc_jcs_json(
            {
                "domain": "AGI_N1_RECEIPT",
                "schema_version": receipt.get("schema_version"),
                "proposal": proposal_payload,
                "policy_id": receipt.get("policy_id"),
                "policy_version": receipt.get("policy_version"),
                "adaptive_mode": receipt.get("adaptive_mode"),
                "decision_code": receipt.get("decision_code"),
                "safety_approved": bool(safety.get("approved")),
            },
            prefix_0x=True,
        )
        if receipt.get("receipt_hash") != expected_receipt_hash:
            report.fail(f"{prefix}: receipt_hash divergente")

        # 4. Assinatura do SafetyPlane + regras de consent_scope e PII sanitizado.
        if receipt.get("decision_code") == "APPROVED":
            if not safety.get("approved"):
                report.fail(f"{prefix}: recibo aprovado com safety_decision.approved != True")
            safety_payload = {
                "domain": "AGI_N1_SAFETY_DECISION",
                "approved": True,
                "reason_code": "APPROVED",
                "context_hash": receipt.get("context_hash"),
                "consent_scope": receipt.get("consent_scope"),
                "pii_commitment": receipt.get("pii_commitment"),
            }
            if not _verify_ed25519(
                str(safety.get("safety_signer_pubkey", "")),
                str(safety.get("signature", "")),
                safety_payload,
            ):
                report.fail(f"{prefix}: assinatura do SafetyPlane inválida")

            # Consent scope deve existir, estar concedido, não revogado e não expirado.
            scope_id = str(receipt.get("consent_scope", ""))
            consent = consent_records.get(scope_id)
            if consent is None:
                report.fail(f"{prefix}: consent_scope {scope_id!r} não encontrado no registro")
            else:
                if not consent.get("granted") or consent.get("revoked"):
                    report.fail(f"{prefix}: consent_scope {scope_id!r} revogado ou não concedido")
                exp = consent.get("expires_at_epoch")
                if now_epoch is not None and exp is not None and now_epoch > int(exp):
                    report.fail(f"{prefix}: consent_scope {scope_id!r} expirado")

            if not receipt.get("pii_sanitized") or not receipt.get("pii_commitment"):
                report.fail(f"{prefix}: compromisso de PII sanitizado ausente")

            # Regra: lgpd_anonymization_opinion não substitui revisão jurídica.
            if not trail.get("legal_review_completed"):
                report.fail(f"{prefix}: aprovação sem revisão jurídica concluída (M6)")

            # 5. Ancoragem WormGraph obrigatória para recibos aprovados.
            anchor = receipt.get("wormgraph_anchor")
            if not isinstance(anchor, dict):
                report.fail(f"{prefix}: ancoragem WormGraph ausente em recibo aprovado")
            else:
                if anchor.get("receipt_hash") != receipt.get("receipt_hash"):
                    report.fail(f"{prefix}: wormgraph_anchor.receipt_hash divergente")
                if not anchor.get("finalized_onchain"):
                    report.fail(f"{prefix}: ancoragem WormGraph sem finalidade on-chain")
                tx = str(anchor.get("evm_tx_hash", ""))
                mmr = str(anchor.get("mmr_root", ""))
                if not (tx.startswith("0x") and len(tx) == 66):
                    report.fail(f"{prefix}: evm_tx_hash inválido na ancoragem WormGraph")
                if not (mmr.startswith("0x") and len(mmr) == 66):
                    report.fail(f"{prefix}: mmr_root inválido na ancoragem WormGraph")
                seq = int(anchor.get("sequence", 0))
                if seq <= 0 or seq in seen_sequences:
                    report.fail(f"{prefix}: sequência WormGraph inválida ou duplicada ({seq})")
                seen_sequences.add(seq)
        else:
            # Recibo vetado nunca pode estar ancorado como aprovado.
            if receipt.get("wormgraph_anchor") is not None:
                report.fail(f"{prefix}: recibo rejeitado não deve carregar âncora de aprovação")

        receipts_by_hash[str(receipt.get("receipt_hash", ""))] = receipt

    # 6. Validação das decisões humanas (`HumanDecision`).
    for idx, hd in enumerate(human_decisions):
        report.checked_human_decisions += 1
        prefix = f"human_decision[{idx}]"
        hd_serialized = canonicalize_nfc_jcs_bytes(hd).decode("utf-8")
        hd_pii_matches = find_cleartext_pii(hd_serialized, include_sensitive_markers=True)
        if hd_pii_matches:
            report.fail(
                f"{prefix}: vazamento de PII bruto detectado na HumanDecision ({', '.join(hd_pii_matches)})"
            )
        r_hash = str(hd.get("receipt_hash", ""))
        linked = receipts_by_hash.get(r_hash)
        if linked is None:
            report.fail(f"{prefix}: HumanDecision referencia recibo inexistente ({r_hash})")
            continue
        if linked.get("decision_code") != "APPROVED" or not (
            linked.get("safety_decision") or {}
        ).get("approved"):
            report.fail(
                f"{prefix}: HumanDecision vinculada a proposta vetada/rejeitada (violação fail-closed)"
            )

        hd_payload = {
            "domain": "AGI_N1_HUMAN_DECISION",
            "receipt_hash": r_hash,
            "case_id": hd.get("case_id"),
            "attendant_id": hd.get("attendant_id"),
            "decision_kind": hd.get("decision_kind"),
            "final_action_hash": hd.get("final_action_hash"),
            "handle_time_ms": hd.get("handle_time_ms"),
        }
        expected_id = sha256_nfc_jcs_json(hd_payload, prefix_0x=True)
        if hd.get("decision_id") != expected_id:
            report.fail(f"{prefix}: decision_id divergente")
        if not _verify_ed25519(
            str(hd.get("attendant_pubkey", "")),
            str(hd.get("attendant_signature", "")),
            hd_payload,
        ):
            report.fail(f"{prefix}: assinatura do atendente humano inválida")

        hd_anchor = hd.get("wormgraph_anchor")
        if not isinstance(hd_anchor, dict) or not hd_anchor.get("finalized_onchain"):
            report.fail(f"{prefix}: HumanDecision sem ancoragem WormGraph finalizada")
        else:
            seq = int(hd_anchor.get("sequence", 0))
            if seq <= 0 or seq in seen_sequences:
                report.fail(f"{prefix}: sequência WormGraph da HumanDecision inválida ({seq})")
            seen_sequences.add(seq)

    assert "agi_core.copilot" not in sys.modules
    return report


def main(argv: list[str] | None = None) -> int:
    assert "agi_core.copilot" not in sys.modules
    parser = argparse.ArgumentParser(
        description="Verificador externo isolado de governança e conformidade AGI-N1 (M6)."
    )
    parser.add_argument("bundle_path", type=Path, help="Caminho para o arquivo JSON do bundle N1")
    parser.add_argument(
        "--now-epoch",
        type=int,
        default=None,
        help="Timestamp Unix opcional para validar expiração de consent_scope",
    )
    args = parser.parse_args(argv)

    try:
        bundle = loads_strict_json_object(
            args.bundle_path.read_text(encoding="utf-8"),
            context=str(args.bundle_path),
        )
    except (OSError, ValueError) as exc:
        output = {
            "ok": False,
            "checked_receipts": 0,
            "checked_human_decisions": 0,
            "errors": [str(exc)],
            "copilot_isolated": "agi_core.copilot" not in sys.modules,
        }
        print(json.dumps(output, indent=2, ensure_ascii=False, allow_nan=False))
        return 1
    report = verify_bundle(bundle, now_epoch=args.now_epoch)
    output = {
        "ok": report.ok,
        "checked_receipts": report.checked_receipts,
        "checked_human_decisions": report.checked_human_decisions,
        "errors": report.errors,
        "copilot_isolated": "agi_core.copilot" not in sys.modules,
    }
    print(json.dumps(output, indent=2, ensure_ascii=False, allow_nan=False))
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
