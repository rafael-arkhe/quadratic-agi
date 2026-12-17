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

from agi_n1_stages.verifier import (
    assert_copilot_not_loaded,
    derive_stage0_receipt_hash,
    verify_all_stages,
)


def _h(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _build_stage0_receipt(
    *,
    seed: str,
    decision_code: str,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    risk_score: int,
    evidence_coverage: int,
    dependency_unavailable: bool = False,
) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "chain_id": 31337,
        "gate_address": "0x" + "11" * 20,
        "proposal_hash": _h(f"proposal-{seed}"),
        "model_id": _h("model-arkhe-agi-n1-1.0.0"),
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": _h("policy-agi-n1-stage0-v1"),
        "policy_version": "2026.01-stage0",
        "context_hash": _h(f"context-{seed}"),
        "evidence_coverage": evidence_coverage,
        "evidence_refs_count": 1,
        "risk_score": risk_score,
        "signature_valid": True,
        "safety_plane_decision": {
            "approved": safety_approved,
            "reason_code": safety_reason_code,
            "veto_hash": safety_veto_hash,
        },
        "decision_code": decision_code,
        "consent_scope": _h("consent-n1-atendimento-v1"),
        "pii_commitment": _h(f"pii-{seed}"),
        "regulatory_trail_hash": _h(f"trail-{seed}"),
        "pinned_model_id": _h("pinned-arkhe-agi-n1-1.0.0"),
    }
    if dependency_unavailable:
        receipt["dependency_unavailable"] = True
    receipt["receipt_hash"] = derive_stage0_receipt_hash(receipt)
    return receipt


def build_reference_bundle() -> dict[str, Any]:
    """Constrói um pacote canônico de recibos cobrindo Estágios 0 a 3 sem importar `agi_core.copilot`."""
    assert "agi_core.copilot" not in sys.modules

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
                seed="stage0-approved",
                decision_code="APPROVED",
                safety_approved=True,
                safety_reason_code=_h("safety-approved"),
                safety_veto_hash="0x" + "00" * 32,
                risk_score=2500,
                evidence_coverage=9000,
            ),
            _build_stage0_receipt(
                seed="stage0-veto",
                decision_code="REJECTED_SAFETY_VETO",
                safety_approved=False,
                safety_reason_code=_h("safety-veto"),
                safety_veto_hash=_h("veto-001"),
                risk_score=9200,
                evidence_coverage=9000,
            ),
            _build_stage0_receipt(
                seed="stage0-indeterminate",
                decision_code="REJECTED_INDETERMINATE",
                safety_approved=False,
                safety_reason_code=_h("safety-indeterminate"),
                safety_veto_hash="0x" + "00" * 32,
                risk_score=2500,
                evidence_coverage=9000,
                dependency_unavailable=True,
            ),
        ],
        "stage1_episodes": [
            {
                "sequence": 1,
                "receipt_hash": r1,
                "parent_hash": "0x" + "00" * 32,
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
