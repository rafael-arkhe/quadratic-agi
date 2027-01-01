#!/usr/bin/env python3
"""Portão automatizado de conformidade do Marco M6 (LGPD + Decreto nº 13.135/2026)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

# Permite executar `python3 -O scripts/verify_m6_compliance.py` sem instalação prévia dos pacotes.
_REPO_ROOT = Path(__file__).resolve().parents[1]
_VERIFIER_SRC = _REPO_ROOT / "tools" / "agievm_verifier" / "src"
_STAGES_SRC = _REPO_ROOT / "packages" / "agi-n1-stages" / "src"
for _src in (_VERIFIER_SRC, _STAGES_SRC):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agievm_verifier.agi_n1_receipt_canon import assert_tcb_isolated  # noqa: E402

# Garantia estrutural fail-closed de isolamento TCB (não removida por `python3 -O`).
assert_tcb_isolated()

from agi_n1_stages.compliance import (  # noqa: E402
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
    parser.add_argument(
        "--export-usf-p7-bundle",
        type=Path,
        default=None,
        help="Caminho opcional para salvar o bundle combinado M6 + snapshot USF P7 com digest SHA-256 JCS.",
    )
    parser.add_argument(
        "--ac-matrix-telemetry",
        type=Path,
        default=None,
        help="Caminho opcional do snapshot JSON UsfAcMatrixTelemetryV1 (usf.telemetry.ac-matrix.v1).",
    )
    parser.add_argument(
        "--now-utc",
        type=str,
        default=None,
        help="Timestamp ISO-8601 UTC opcional para avaliação determinística de TTL da telemetria.",
    )
    args = parser.parse_args(argv)

    assert_tcb_isolated()

    report = validate_m6_compliance()
    if not report.passed:
        print("ERRO: conformidade do Marco M6 reprovada:", file=sys.stderr)
        for err in report.errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    stage0_receipts = [_default_stage0_receipt()]
    trail = export_independent_audit_trail(
        stage0_receipts=stage0_receipts,
        output_path=args.export_audit_trail,
    )

    assert_tcb_isolated()

    output_payload: dict[str, object] = {
        "status": "OK",
        "milestone": "M6",
        "coverage_pct": report.coverage_pct,
        "total_controls": report.total_controls,
        "lgpd_controls": report.lgpd_controls,
        "decreto_13135_controls": report.decreto_13135_controls,
        "audit_trail_sha256": trail["audit_trail_sha256"],
    }
    if args.export_usf_p7_bundle is not None:
        core_src = _REPO_ROOT / "packages" / "agi-core" / "src"
        if core_src.is_dir() and str(core_src) not in sys.path:
            sys.path.insert(0, str(core_src))
        try:
            from agi_core.usf_p7_studio import export_usf_p7_compliance_bundle
        except ImportError as exc:
            raise RuntimeError(
                "FAIL_CLOSED: núcleo agi_core.usf_p7_studio indisponível para exportar bundle USF P7."
            ) from exc

        usf_bundle = export_usf_p7_compliance_bundle(
            stage0_receipts=stage0_receipts,
            output_path=args.export_usf_p7_bundle,
            ac_matrix_telemetry_source=args.ac_matrix_telemetry,
            now_utc=args.now_utc,
            export_independent_audit_trail=export_independent_audit_trail,
        )
        telemetry_summary = usf_bundle["ac_matrix_telemetry"]
        output_payload["usf_p7"] = {
            "bundle_sha256": usf_bundle["bundle_sha256"],
            "canonicalization": usf_bundle["canonicalization"],
            "freeze_gate_status": usf_bundle["freeze_gate_status"],
            "ui_security_authority": usf_bundle["ui_security_authority"],
            "policy_authority": usf_bundle["policy_authority"],
            "original_rc4_source_127ed848": usf_bundle["original_rc4_source_127ed848"],
            "snapshot_sha256": usf_bundle["usf_p7_snapshot"]["snapshot_sha256"],
            "ac_matrix_telemetry_status": telemetry_summary["status"],
            "ac_matrix_passed_count": telemetry_summary["passed_ac_count"],
            "ac_matrix_implemented_lab_count": telemetry_summary["implemented_lab_count"],
            "ac_matrix_telemetry_reason_pt_br": telemetry_summary["reason_pt_br"],
        }
    else:
        assert_tcb_isolated()

    if "agi_core.copilot" in sys.modules:
        raise AssertionError(
            "[TCB_ISOLATION_VIOLATION] Violação de fronteira TCB: agi_core.copilot carregado em verify_m6_compliance."
        )
    print(json.dumps(output_payload, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
