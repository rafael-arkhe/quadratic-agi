#!/usr/bin/env python3
"""Portão automatizado de conformidade do Marco M6 (LGPD + Decreto nº 13.135/2026)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
AGI_CORE_PATH = REPO_ROOT / "packages" / "agi-core"
if str(AGI_CORE_PATH) not in sys.path:
    sys.path.insert(0, str(AGI_CORE_PATH))

from agi_core.compliance import (  # noqa: E402
    export_independent_audit_trail,
    validate_m6_compliance,
)


def _default_stage0_receipt() -> dict[str, object]:
    receipt_hash = "0x" + hashlib.sha256(b"agi-n1-stage0-canonical-receipt-m6").hexdigest()
    return {
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": "0x" + hashlib.sha256(b"agi-n1-policy-stage0").hexdigest(),
        "policy_version": "0.1.0",
        "context_hash": "0x" + hashlib.sha256(b"context-stage0-001").hexdigest(),
        "evidence_coverage": 9000,
        "risk_score": 2500,
        "safety_plane_decision": {
            "approved": True,
            "reason_code": "APPROVED",
            "veto_hash": "0x" + "00" * 32,
        },
        "decision_code": "APPROVED",
        "receipt_hash": receipt_hash,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida 100% de cobertura do Marco M6 (LGPD + Decreto 13.135/2026) e exporta trilha de auditoria."
    )
    parser.add_argument(
        "--export-audit-trail",
        type=Path,
        default=None,
        help="Caminho opcional para salvar a trilha de auditoria JSON exportada.",
    )
    args = parser.parse_args(argv)

    assert "agi_core.copilot" not in sys.modules

    report = validate_m6_compliance()
    if not report.passed:
        print("ERRO: conformidade do Marco M6 reprovada:", file=sys.stderr)
        for err in report.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    trail = export_independent_audit_trail(
        stage0_receipts=[_default_stage0_receipt()],
        output_path=args.export_audit_trail,
    )

    assert "agi_core.copilot" not in sys.modules
    print(
        json.dumps(
            {
                "status": "OK",
                "milestone": "M6",
                "coverage_pct": report.coverage_pct,
                "total_controls": report.total_controls,
                "lgpd_controls": report.lgpd_controls,
                "decreto_13135_controls": report.decreto_13135_controls,
                "audit_trail_sha256": trail["audit_trail_sha256"],
            },
            ensure_ascii=False,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
