"""Verificador externo independente para recibos dos Estágios 0 a 3 e conformidade Marco M6.

INVARIANTE CONSTITUCIONAL:
Este módulo NUNCA importa `agi_core.copilot` e impõe explicitamente
`assert "agi_core.copilot" not in sys.modules` em todas as verificações.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agi_core.abi_client import AgiN1ABIRegistry
from agi_core.compliance import validate_m6_compliance
from agi_core.safety import detect_raw_pii
from agi_core.telemetry import (
    MAX_ESCALATION_RATE_PCT,
    MIN_AHT_REDUCTION_PCT,
    MIN_ESCALATION_RATE_PCT,
)

VALID_STAGE0_DECISIONS: frozenset[str] = frozenset(
    {
        "APPROVED",
        "REJECTED_INVALID_SIGNATURE",
        "REJECTED_SAFETY_VETO",
        "REJECTED_POLICY_VIOLATION",
        "REJECTED_INSUFFICIENT_EVIDENCE",
        "REJECTED_INDETERMINATE",
    }
)
VALID_MODES: frozenset[str] = frozenset(
    {
        "ASSISTED_FAST_TRACK",
        "GUIDED_DRAFT",
        "VERIFICATION_REQUIRED",
        "HUMAN_ESCALATION",
    }
)
FORBIDDEN_MODEL_ALIASES: frozenset[str] = frozenset(
    {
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

# Schema canônico de 19 campos do hash de recibo em `AgiN1GateFacade._finalize`.
AGI_N1_RECEIPT_HASH_FIELDS: tuple[str, ...] = (
    "chain_id",
    "gate_address",
    "proposal_hash",
    "model_id",
    "model_name",
    "model_version",
    "policy_id",
    "policy_version",
    "context_hash",
    "evidence_coverage",
    "risk_score",
    "safety_approved",
    "safety_reason_code",
    "safety_veto_hash",
    "decision_code",
    "consent_scope",
    "pii_commitment",
    "regulatory_trail_hash",
    "pinned_model_id",
)

AGI_N1_RECEIPT_SEALED_SIGNATURE: str = (
    "AgiN1ReceiptSealed("
    "bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,"
    "uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)"
)

HUMAN_DECISION_TYPE_TO_INT: dict[str, int] = {
    "APPROVE": 0,
    "EDIT_AND_APPROVE": 1,
    "ESCALATE": 2,
    "REJECT": 3,
}

SCHEME_ECDSA_SECP256K1_LABEL: str = "ECDSA_SECP256K1"


@dataclass(frozen=True)
class IndependentVerificationReport:
    """Resultado consolidado da re-derivação externa independente dos Estágios 0 a 3 e M6."""

    passed: bool
    copilot_isolated: bool
    stage0_ok: bool
    stage1_ok: bool
    stage2_ok: bool
    stage3_ok: bool
    m6_ok: bool
    abi_hashes: dict[str, str]
    errors: tuple[str, ...]


def assert_copilot_not_loaded() -> None:
    """Garante que `agi_core.copilot` nunca foi importado no processo verificador."""
    assert "agi_core.copilot" not in sys.modules, (
        "Violação constitucional: agi_core.copilot não pode estar em sys.modules no verificador externo"
    )


def _derive_stage0_decision(receipt: dict[str, Any]) -> str:
    """Re-deriva a decisão G1 -> G2 -> G3 -> G4 do Estágio 0 independentemente do copiloto."""
    if receipt.get("dependency_unavailable"):
        return "REJECTED_INDETERMINATE"
    if not receipt.get("signature_valid", True):
        return "REJECTED_INVALID_SIGNATURE"
    model_version = str(receipt.get("model_version", ""))
    if not model_version or model_version in FORBIDDEN_MODEL_ALIASES:
        return "REJECTED_INVALID_SIGNATURE"

    safety = receipt.get("safety_plane_decision", {})
    if not safety.get("approved", False):
        return "REJECTED_SAFETY_VETO"

    max_risk = int(receipt.get("policy_max_risk_bps", 5000))
    if int(receipt.get("risk_score", 0)) > max_risk:
        return "REJECTED_POLICY_VIOLATION"

    min_cov = int(receipt.get("policy_min_evidence_coverage_bps", 8000))
    if (
        int(receipt.get("evidence_coverage", 0)) < min_cov
        or int(receipt.get("evidence_refs_count", 1)) < 1
    ):
        return "REJECTED_INSUFFICIENT_EVIDENCE"

    return "APPROVED"


def _verify_stage1_mmr(episodes: list[dict[str, Any]]) -> list[str]:
    """Re-deriva a finalização on-chain, vínculo `HumanDecision` e cadeia `parent_hash` do Estágio 1."""
    errors: list[str] = []
    if not episodes:
        return ["Estágio 1: lista de episódios vazia"]

    prev_receipt = "0x" + "00" * 32
    for idx, ep in enumerate(episodes):
        if not ep.get("finalized_onchain"):
            errors.append(f"Estágio 1: episódio #{idx} não finalizado on-chain")
        tx = str(ep.get("evm_tx_hash", ""))
        if not (tx.startswith("0x") and len(tx) == 66):
            errors.append(f"Estágio 1: episódio #{idx} com evm_tx_hash inválido")
        mmr = str(ep.get("mmr_root", ""))
        if not (mmr.startswith("0x") and len(mmr) == 66):
            errors.append(f"Estágio 1: episódio #{idx} com mmr_root inválido")
        if ep.get("parent_hash") != prev_receipt:
            errors.append(f"Estágio 1: episódio #{idx} quebrou encadeamento parent_hash")

        hd = ep.get("human_decision")
        if not isinstance(hd, dict) or not hd.get("signature_verified"):
            errors.append(f"Estágio 1: episódio #{idx} sem HumanDecision assinada/verificada")
        elif hd.get("proposal_hash") != ep.get("proposal_hash"):
            errors.append(
                f"Estágio 1: episódio #{idx} com proposal_hash divergente em HumanDecision"
            )

        prev_receipt = str(ep.get("receipt_hash", ""))
    return errors


def _verify_stage2_bundle(stage2_bundle: dict[str, Any]) -> list[str]:
    """Re-deriva modos adaptativos, taxa de escalonamento (15%–30%) e redução de AHT (>= 30%)."""
    errors: list[str] = []
    records = stage2_bundle.get("records", [])
    if not isinstance(records, list) or not records:
        return ["Estágio 2: sem registros de atendimento para re-derivação"]

    seen_modes: set[str] = set()
    escalated = 0
    total_baseline = 0.0
    total_assisted = 0.0

    for idx, rec in enumerate(records):
        mode = str(rec.get("mode", ""))
        if mode not in VALID_MODES:
            errors.append(f"Estágio 2: registro #{idx} com modo desconhecido {mode!r}")
        seen_modes.add(mode)
        if rec.get("can_execute_final_action") is not False:
            errors.append(
                f"Estágio 2: registro #{idx} violou salvaguarda de não-execução do copiloto"
            )
        if rec.get("escalated"):
            escalated += 1
        total_baseline += float(rec.get("baseline_aht_seconds", 0.0))
        total_assisted += float(rec.get("assisted_aht_seconds", 0.0))

    if seen_modes != VALID_MODES:
        errors.append(
            f"Estágio 2: nem todos os 4 modos adaptativos foram exercitados: {sorted(seen_modes)}"
        )

    esc_pct = round((escalated / len(records)) * 100.0, 2)
    if not (MIN_ESCALATION_RATE_PCT <= esc_pct <= MAX_ESCALATION_RATE_PCT):
        errors.append(f"Estágio 2: taxa de escalonamento fora da faixa 15%-30%: {esc_pct}%")

    if total_baseline <= 0:
        errors.append("Estágio 2: baseline AHT inválido")
    else:
        aht_red = round(((total_baseline - total_assisted) / total_baseline) * 100.0, 2)
        if aht_red < MIN_AHT_REDUCTION_PCT:
            errors.append(f"Estágio 2: redução de AHT abaixo de 30%: {aht_red}%")

    return errors


def _verify_stage3_bundle(stage3_bundle: dict[str, Any]) -> list[str]:
    """Re-deriva bloqueio fail-closed de PII/consent_scope e integridade de replay pin/promote/resolve."""
    errors: list[str] = []

    safety_cases = stage3_bundle.get("safety_cases", [])
    if not isinstance(safety_cases, list) or not safety_cases:
        errors.append("Estágio 3: sem casos de segurança para re-derivação")
    else:
        for idx, case in enumerate(safety_cases):
            payload = str(case.get("payload", ""))
            has_pii = bool(detect_raw_pii(payload))
            consent_valid = bool(case.get("consent_scope_valid", False))
            expected_approved = (not has_pii) and consent_valid
            actual_approved = bool(case.get("approved", False))
            if actual_approved != expected_approved:
                errors.append(
                    f"Estágio 3: divergência na re-derivação do caso #{idx} "
                    f"(esperado approved={expected_approved}, obtido={actual_approved})"
                )
            if not actual_approved and case.get("decision_code") not in {
                "SAFETY_VETO",
                "REJECTED_SAFETY_VETO",
                "REJECTED_INDETERMINATE",
            }:
                errors.append(f"Estágio 3: caso #{idx} bloqueado sem código fail-closed válido")

    registry = stage3_bundle.get("model_registry", {})
    pinned = str(registry.get("pinned_version", ""))
    active = str(registry.get("active_version", ""))
    resolved = registry.get("resolved_history", {})
    if not pinned or pinned in FORBIDDEN_MODEL_ALIASES:
        errors.append(f"Estágio 3: pinned_version inválido: {pinned!r}")
    if not active or active in FORBIDDEN_MODEL_ALIASES:
        errors.append(f"Estágio 3: active_version inválido: {active!r}")
    if not isinstance(resolved, dict) or len(resolved) < 2:
        errors.append("Estágio 3: histórico append-only de replay insuficiente")
    else:
        if pinned not in resolved or active not in resolved:
            errors.append("Estágio 3: versão pinned ou promovida ausente do histórico resolvível")
        for ver, addr in resolved.items():
            if ver in FORBIDDEN_MODEL_ALIASES or not str(addr).startswith("0x"):
                errors.append(f"Estágio 3: entrada histórica inválida {ver!r} -> {addr!r}")

    return errors


def verify_all_stages(
    bundle: dict[str, Any],
    *,
    compliance_dir: Path | None = None,
    abi_dir: Path | None = None,
) -> IndependentVerificationReport:
    """Re-deriva independentemente recibos dos Estágios 0 a 3 e conformidade M6 sem importar copilot."""
    assert_copilot_not_loaded()

    errors: list[str] = []
    abi_hashes = AgiN1ABIRegistry(abi_dir=abi_dir).verify_stage_contracts()

    # Estágio 0
    stage0_receipts = bundle.get("stage0_receipts", [])
    stage0_errors: list[str] = []
    if not isinstance(stage0_receipts, list) or not stage0_receipts:
        stage0_errors.append("Estágio 0: lista de recibos vazia")
    else:
        for idx, rec in enumerate(stage0_receipts):
            declared = str(rec.get("decision_code", ""))
            derived = _derive_stage0_decision(rec)
            if declared not in VALID_STAGE0_DECISIONS or declared != derived:
                stage0_errors.append(
                    f"Estágio 0: recibo #{idx} divergente (declarado={declared}, re-derivado={derived})"
                )
            if not rec.get("receipt_hash"):
                stage0_errors.append(f"Estágio 0: recibo #{idx} sem receipt_hash")

    # Estágio 1
    stage1_errors = _verify_stage1_mmr(bundle.get("stage1_episodes", []))

    # Estágio 2
    stage2_errors = _verify_stage2_bundle(bundle.get("stage2_telemetry", {}))

    # Estágio 3
    stage3_errors = _verify_stage3_bundle(bundle.get("stage3_governance", {}))

    # Marco M6
    m6_report = validate_m6_compliance(compliance_dir=compliance_dir)
    m6_errors = list(m6_report.errors)

    errors.extend(stage0_errors)
    errors.extend(stage1_errors)
    errors.extend(stage2_errors)
    errors.extend(stage3_errors)
    errors.extend(m6_errors)

    # Revalida invariante após toda a execução.
    assert_copilot_not_loaded()

    return IndependentVerificationReport(
        passed=not errors,
        copilot_isolated="agi_core.copilot" not in sys.modules,
        stage0_ok=not stage0_errors,
        stage1_ok=not stage1_errors,
        stage2_ok=not stage2_errors,
        stage3_ok=not stage3_errors,
        m6_ok=m6_report.passed,
        abi_hashes=abi_hashes,
        errors=tuple(errors),
    )


def compute_bundle_digest(bundle: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
