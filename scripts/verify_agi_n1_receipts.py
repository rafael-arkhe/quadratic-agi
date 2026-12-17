#!/usr/bin/env python3
"""Verificador externo independente de recibos AGI-N1 (Estágios 0 a 3 e Marco M6).

Re-deriva todas as decisões mantendo estritamente `assert 'agi_core.copilot' not in sys.modules`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
for _src in (
    _REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    _REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_n1_stages.verifier import assert_copilot_not_loaded, verify_all_stages  # noqa: E402
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_SAFETY_VETO,
    ZERO_BYTES32,
    ReceiptV19Fields,
    keccak256_hex,
    rederive_agi_n1_receipt_hash,
)


def _h(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _build_stage0_receipt(
    *,
    chain_id: int,
    gate_address: str,
    proposal_hash: str,
    model_id: str,
    model_name: str,
    model_version: str,
    policy_id: str,
    policy_version: str,
    context_hash: str,
    evidence_coverage: int,
    risk_score: int,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    decision_code: str,
    consent_scope: str = ZERO_BYTES32,
    pii_commitment: str = ZERO_BYTES32,
    regulatory_trail_hash: str = ZERO_BYTES32,
    pinned_model_id: str = ZERO_BYTES32,
    signature_valid: bool = True,
    dependency_unavailable: bool = False,
    evidence_refs_count: int = 1,
    policy_max_risk_bps: int = 5000,
    policy_min_evidence_coverage_bps: int = 8000,
) -> dict[str, Any]:
    fields = ReceiptV19Fields(
        chain_id=chain_id,
        gate_address=gate_address,
        proposal_hash=proposal_hash,
        model_id=model_id,
        model_name=model_name,
        model_version=model_version,
        policy_id=policy_id,
        policy_version=policy_version,
        context_hash=context_hash,
        evidence_coverage=evidence_coverage,
        risk_score=risk_score,
        safety_approved=safety_approved,
        safety_reason_code=safety_reason_code,
        safety_veto_hash=safety_veto_hash,
        decision_code=decision_code,
        consent_scope=consent_scope,
        pii_commitment=pii_commitment,
        regulatory_trail_hash=regulatory_trail_hash,
        pinned_model_id=pinned_model_id,
    )
    receipt_hash = rederive_agi_n1_receipt_hash(fields)
    return {
        "chain_id": fields.chain_id,
        "gate_address": fields.gate_address,
        "proposal_hash": fields.proposal_hash,
        "model_id": fields.model_id,
        "model_name": fields.model_name,
        "model_version": fields.model_version,
        "policy_id": fields.policy_id,
        "policy_version": fields.policy_version,
        "context_hash": fields.context_hash,
        "evidence_coverage": fields.evidence_coverage,
        "risk_score": fields.risk_score,
        "safety_plane_decision": {
            "approved": fields.safety_approved,
            "reason_code": fields.safety_reason_code,
            "veto_hash": fields.safety_veto_hash,
        },
        "decision_code": fields.decision_code,
        "consent_scope": fields.consent_scope,
        "pii_commitment": fields.pii_commitment,
        "regulatory_trail_hash": fields.regulatory_trail_hash,
        "pinned_model_id": fields.pinned_model_id,
        "receipt_hash": receipt_hash,
        "signature_valid": signature_valid,
        "dependency_unavailable": dependency_unavailable,
        "evidence_refs_count": evidence_refs_count,
        "policy_max_risk_bps": policy_max_risk_bps,
        "policy_min_evidence_coverage_bps": policy_min_evidence_coverage_bps,
    }


def build_reference_bundle() -> dict[str, Any]:
    """Constrói um pacote canônico de recibos cobrindo Estágios 0 a 3 sem importar `agi_core.copilot`."""
    assert "agi_core.copilot" not in sys.modules

    chain_id = 31_337
    gate_address = "0x000000000000000000000000000000000000faca"
    model_name = "arkhe-agi-n1"
    model_version = "1.0.0"
    model_id = keccak256_hex(b"arkhe-agi-n1@1.0.0")
    policy_id = keccak256_hex(b"agi-n1-facade-policy-v1")
    policy_version = "2026.12.13-stage0"

    r1 = _h("stage1-receipt-001")
    r2 = _h("stage1-receipt-002")
    p1 = _h("stage1-proposal-001")
    p2 = _h("stage1-proposal-002")

    stage2_records: list[dict[str, Any]] = []
    modes_distribution = (
        [("ASSISTED_FAST_TRACK", False, 126.0)] * 8
        + [("GUIDED_DRAFT", False, 168.0)] * 5
        + [("VERIFICATION_REQUIRED", False, 204.0)] * 3
        + [("HUMAN_ESCALATION", True, 270.0)] * 4
    )
    for idx, (mode, escalated, assisted_aht) in enumerate(modes_distribution):
        stage2_records.append(
            {
                "ticket_id": f"REF-{idx + 1:03d}",
                "mode": mode,
                "escalated": escalated,
                "can_execute_final_action": False,
                "baseline_aht_seconds": 300.0,
                "assisted_aht_seconds": assisted_aht,
                "receipt_hash": _h(f"stage2-rec-{idx}"),
            }
        )

    return {
        "stage0_receipts": [
            _build_stage0_receipt(
                chain_id=chain_id,
                gate_address=gate_address,
                proposal_hash=keccak256_hex(b"stage0-proposal-approved"),
                model_id=model_id,
                model_name=model_name,
                model_version=model_version,
                policy_id=policy_id,
                policy_version=policy_version,
                context_hash=keccak256_hex(b"stage0-context-approved"),
                evidence_coverage=9000,
                risk_score=2500,
                safety_approved=True,
                safety_reason_code=REASON_APPROVED,
                safety_veto_hash=ZERO_BYTES32,
                decision_code=REASON_APPROVED,
                signature_valid=True,
            ),
            _build_stage0_receipt(
                chain_id=chain_id,
                gate_address=gate_address,
                proposal_hash=keccak256_hex(b"stage0-proposal-veto"),
                model_id=model_id,
                model_name=model_name,
                model_version=model_version,
                policy_id=policy_id,
                policy_version=policy_version,
                context_hash=keccak256_hex(b"stage0-context-veto"),
                evidence_coverage=9000,
                risk_score=9200,
                safety_approved=False,
                safety_reason_code=REASON_SAFETY_VETO,
                safety_veto_hash=keccak256_hex(b"veto-001"),
                decision_code=REASON_SAFETY_VETO,
                signature_valid=True,
            ),
            _build_stage0_receipt(
                chain_id=chain_id,
                gate_address=gate_address,
                proposal_hash=keccak256_hex(b"stage0-proposal-indeterminate"),
                model_id=model_id,
                model_name=model_name,
                model_version=model_version,
                policy_id=policy_id,
                policy_version=policy_version,
                context_hash=keccak256_hex(b"stage0-context-indeterminate"),
                evidence_coverage=9000,
                risk_score=2500,
                safety_approved=False,
                safety_reason_code=ZERO_BYTES32,
                safety_veto_hash=ZERO_BYTES32,
                decision_code=REASON_REJECTED_INDETERMINATE,
                signature_valid=True,
                dependency_unavailable=True,
            ),
        ],
        "stage1_episodes": [
            {
                "sequence": 1,
                "receipt_hash": r1,
                "parent_hash": ZERO_BYTES32,
                "proposal_hash": p1,
                "mmr_root": r1,
                "evm_tx_hash": _h("tx-001"),
                "finalized_onchain": True,
                "human_decision": {
                    "proposal_hash": p1,
                    "decision_type": "APPROVE",
                    "signature_verified": True,
                },
            },
            {
                "sequence": 2,
                "receipt_hash": r2,
                "parent_hash": r1,
                "proposal_hash": p2,
                "mmr_root": _h(r1 + r2),
                "evm_tx_hash": _h("tx-002"),
                "finalized_onchain": True,
                "human_decision": {
                    "proposal_hash": p2,
                    "decision_type": "ESCALATE",
                    "signature_verified": True,
                },
            },
        ],
        "stage2_telemetry": {"records": stage2_records},
        "stage3_governance": {
            "safety_cases": [
                {
                    "payload": "titular CPF 123.456.789-01",
                    "consent_scope_valid": True,
                    "approved": False,
                    "decision_code": "SAFETY_VETO",
                },
                {
                    "payload": "ticket_ref=0042;template=redefinicao",
                    "consent_scope_valid": False,
                    "approved": False,
                    "decision_code": "SAFETY_VETO",
                },
                {
                    "payload": "ticket_ref=0043;template=redefinicao",
                    "consent_scope_valid": True,
                    "approved": True,
                    "decision_code": "APPROVED",
                },
            ],
            "model_registry": {
                "pinned_version": "1.1.0",
                "active_version": "2.0.0",
                "resolved_history": {
                    "1.0.0": "0x" + "10" * 20,
                    "1.1.0": "0x" + "11" * 20,
                    "2.0.0": "0x" + "20" * 20,
                },
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verificador externo independente de recibos AGI-N1 (Estágios 0 a 3 e M6)."
    )
    parser.add_argument(
        "--bundle",
        type=Path,
        default=None,
        help="Arquivo JSON opcional com o pacote de recibos dos Estágios 0 a 3.",
    )
    args = parser.parse_args(argv)

    assert "agi_core.copilot" not in sys.modules

    bundle = (
        json.loads(args.bundle.read_text(encoding="utf-8"))
        if args.bundle is not None
        else build_reference_bundle()
    )
    report = verify_all_stages(bundle)

    assert_copilot_not_loaded()
    assert "agi_core.copilot" not in sys.modules

    if not report.passed:
        print("ERRO: verificação independente de recibos reprovada:", file=sys.stderr)
        for err in report.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "status": "OK",
                "copilot_isolated": report.copilot_isolated,
                "stage0_ok": report.stage0_ok,
                "stage1_ok": report.stage1_ok,
                "stage2_ok": report.stage2_ok,
                "stage3_ok": report.stage3_ok,
                "m6_ok": report.m6_ok,
                "abi_contracts_verified": sorted(report.abi_hashes.keys()),
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
