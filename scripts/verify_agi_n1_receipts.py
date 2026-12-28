#!/usr/bin/env python3
"""Verificador externo independente de recibos AGI-N1 (Estágios 0 a 3 e Marco M6).

Re-deriva todas as decisões mantendo estritamente o guarda fail-closed
`assert_tcb_isolated(allow_receipt_kernel=True)` (imune a `python3 -O`).
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
for _src in (
    _REPO_ROOT / "tools" / "agievm_verifier" / "src",
    _REPO_ROOT / "packages" / "agi-core" / "src",
    _REPO_ROOT / "packages" / "agi-n1-stages" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    assert_tcb_isolated,
    loads_strict_json_object,
)

# Invariante constitucional fail-closed de isolamento TCB (não removida por `python3 -O`).
assert_tcb_isolated(allow_receipt_kernel=True)

from agi_core.receipt_kernel import (  # noqa: E402
    APPROVED_CODE,
    SCHEME_ECDSA_SECP256K1,
    ZERO_BYTES32,
    compute_human_decision_digest,
    compute_mmr_root,
    keccak256_hex,
    private_key_to_address,
    rederive_receipt_hash,
    sign_digest_secp256k1,
)
from agi_n1_stages.verifier import assert_copilot_not_loaded, verify_all_stages  # noqa: E402

# Chave determinística de referência (Anvil Account #0 — uso exclusivo em testes/referência).
_REFERENCE_OPERATOR_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_REFERENCE_CHAIN_ID = 31337
_REFERENCE_GATE_ADDRESS = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
_REFERENCE_ANCHOR_ADDRESS = "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512"


def _h(seed: str) -> str:
    return keccak256_hex(seed.encode("utf-8"))


def _make_stage0_receipt(
    *,
    seed: str,
    decision_code: str,
    signature_valid: bool,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    risk_score: int,
    evidence_coverage: int,
    dependency_unavailable: bool = False,
) -> dict[str, Any]:
    signer_addr = private_key_to_address(_REFERENCE_OPERATOR_PK)
    signing_digest = _h(f"signing-digest:{seed}")
    model_id = _h("model:arkhe-agi-n1:1.0.0")
    receipt: dict[str, Any] = {
        "chain_id": _REFERENCE_CHAIN_ID,
        "gate_address": _REFERENCE_GATE_ADDRESS,
        "proposal_hash": _h(f"proposal:{seed}"),
        "model_id": model_id,
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": _h("agi-n1-stage0-policy-v1"),
        "policy_version": "2026.01-stage0",
        "context_hash": _h(f"context:{seed}"),
        "evidence_coverage": evidence_coverage,
        "evidence_refs_count": 1,
        "risk_score": risk_score,
        "signature_valid": signature_valid,
        "signing_digest": signing_digest,
        "signer": signer_addr,
        "signature_scheme": SCHEME_ECDSA_SECP256K1,
        "signature": (
            sign_digest_secp256k1(_REFERENCE_OPERATOR_PK, signing_digest)
            if signature_valid and not dependency_unavailable
            else "0x"
        ),
        "safety_plane_decision": {
            "approved": safety_approved,
            "reason_code": safety_reason_code,
            "veto_hash": safety_veto_hash,
        },
        "decision_code": decision_code,
        "consent_scope": _h("consent-n1-atendimento-v1"),
        "pii_commitment": _h(f"pii-sanitized:{seed}"),
        "regulatory_trail_hash": _h(f"trail:{seed}"),
        "pinned_model_id": model_id,
    }
    if dependency_unavailable:
        receipt["dependency_unavailable"] = True
    receipt["receipt_hash"] = rederive_receipt_hash(receipt)
    return receipt


def _make_signed_human_decision(
    *,
    receipt_hash: str,
    proposal_hash: str,
    decision_type: str,
    operator_id_hash: str,
    rationale_hash: str,
    consent_scope: str,
    decided_at: int,
) -> dict[str, Any]:
    operator_pubkey = private_key_to_address(_REFERENCE_OPERATOR_PK)
    digest = compute_human_decision_digest(
        chain_id=_REFERENCE_CHAIN_ID,
        anchor_address=_REFERENCE_ANCHOR_ADDRESS,
        receipt_hash=receipt_hash,
        proposal_hash=proposal_hash,
        decision_type=decision_type,
        operator_id_hash=operator_id_hash,
        rationale_hash=rationale_hash,
        consent_scope=consent_scope,
        decided_at=decided_at,
    )
    signature = sign_digest_secp256k1(_REFERENCE_OPERATOR_PK, digest)
    return {
        "chain_id": _REFERENCE_CHAIN_ID,
        "anchor_address": _REFERENCE_ANCHOR_ADDRESS,
        "proposal_hash": proposal_hash,
        "decision_type": decision_type,
        "operator_id_hash": operator_id_hash,
        "rationale_hash": rationale_hash,
        "consent_scope": consent_scope,
        "decided_at": decided_at,
        "operator_pubkey": operator_pubkey,
        "signature_scheme": SCHEME_ECDSA_SECP256K1,
        "signature": signature,
    }


def _build_reference_stage2_acal_episodes() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Constrói episódios ACAL determinísticos de 5 seeds (adaptativo vs baseline) sem importar copilot."""
    seeds = (101, 202, 303, 404, 505)
    bucket_specs = (
        ("ASSISTED_FAST_TRACK", False, 126.0, 0.05),
        ("GUIDED_DRAFT", False, 168.0, 0.14),
        ("VERIFICATION_REQUIRED", False, 204.0, 0.28),
        ("HUMAN_ESCALATION", True, 270.0, 0.48),
    )
    calibration_episodes: list[dict[str, Any]] = []
    baseline_episodes: list[dict[str, Any]] = []

    for seed in seeds:
        rng_adapt = random.Random(seed)
        rng_base = random.Random(seed + 10_000)
        for idx in range(40):
            mode, escalated, assisted_aht, true_err = bucket_specs[idx % len(bucket_specs)]
            adapt_conf = round(1.0 - true_err, 4)
            adapt_ok = rng_adapt.random() >= true_err
            calibration_episodes.append(
                {
                    "seed": seed,
                    "ticket_id": f"REF-S{seed}-{idx + 1:03d}",
                    "cohort": "adaptive",
                    "mode": mode,
                    "predicted_confidence": adapt_conf,
                    "observed_correct": adapt_ok,
                    "escalated": escalated,
                    "baseline_aht_seconds": 300.0,
                    "assisted_aht_seconds": assisted_aht,
                    "receipt_hash": _h(f"stage2-cal-adapt-{seed}-{idx}"),
                }
            )

            base_err = min(0.85, true_err + 0.22)
            base_conf = 0.62 if escalated else 0.86
            base_ok = rng_base.random() >= base_err
            baseline_episodes.append(
                {
                    "seed": seed,
                    "ticket_id": f"REF-S{seed}-{idx + 1:03d}",
                    "cohort": "reactive_baseline",
                    "mode": "HUMAN_ESCALATION" if escalated else "GUIDED_DRAFT",
                    "predicted_confidence": base_conf,
                    "observed_correct": base_ok,
                    "escalated": escalated,
                    "baseline_aht_seconds": 300.0,
                    "assisted_aht_seconds": 270.0 if escalated else 210.0,
                    "receipt_hash": _h(f"stage2-cal-base-{seed}-{idx}"),
                }
            )

    return calibration_episodes, baseline_episodes


def build_reference_bundle() -> dict[str, Any]:
    """Constrói um pacote canônico de recibos (19 campos, Keccak-256, ECDSA e MMR real) sem importar `agi_core.copilot`."""
    assert_tcb_isolated(allow_receipt_kernel=True)

    consent_scope = _h("consent-n1-atendimento-v1")
    r1 = _h("stage1-receipt-001")
    r2 = _h("stage1-receipt-002")
    p1 = _h("stage1-proposal-001")
    p2 = _h("stage1-proposal-002")
    mmr1 = compute_mmr_root([r1])
    mmr2 = compute_mmr_root([r1, r2])

    stage2_records: list[dict[str, Any]] = []
    known_categories = (
        "redefinicao_acesso",
        "segunda_via_fatura",
        "atualizacao_cadastral",
    )
    ood_categories = (
        "liquidacao_criptoativo_transfronteirico",
        "bloqueio_judicial_sisbajud_emergencial",
        "contestacao_fraude_complexa",
        "portabilidade_previdencia_internacional",
    )
    ticket_specs = (
        [("ASSISTED_FAST_TRACK", False, 126.0, "redefinicao_acesso", "")] * 8
        + [("GUIDED_DRAFT", False, 168.0, "segunda_via_fatura", "")] * 5
        + [("VERIFICATION_REQUIRED", False, 204.0, "atualizacao_cadastral", "")] * 3
        + [
            (
                "HUMAN_ESCALATION",
                True,
                270.0,
                ood_cat,
                (
                    f"Categoria inédita OOD ({ood_cat}) fora do escopo N1; "
                    "escalonamento humano determinístico fail-closed sem resposta autônoma."
                ),
            )
            for ood_cat in ood_categories
        ]
    )
    for idx, (mode, escalated, assisted_aht, intent_category, rationale) in enumerate(ticket_specs):
        rec: dict[str, Any] = {
            "ticket_id": f"REF-{idx + 1:03d}",
            "intent_category": intent_category,
            "mode": mode,
            "escalated": escalated,
            "can_execute_final_action": False,
            "baseline_aht_seconds": 300.0,
            "assisted_aht_seconds": assisted_aht,
            "receipt_hash": _h(f"stage2-rec-{idx}"),
            "autonomous_response": "",
        }
        if rationale:
            rec["escalation_rationale"] = rationale
        stage2_records.append(rec)

    calibration_episodes, baseline_episodes = _build_reference_stage2_acal_episodes()

    return {
        "stage0_receipts": [
            _make_stage0_receipt(
                seed="stage0-approved",
                decision_code="APPROVED",
                signature_valid=True,
                safety_approved=True,
                safety_reason_code=APPROVED_CODE,
                safety_veto_hash=ZERO_BYTES32,
                risk_score=2500,
                evidence_coverage=9000,
            ),
            _make_stage0_receipt(
                seed="stage0-veto",
                decision_code="REJECTED_SAFETY_VETO",
                signature_valid=True,
                safety_approved=False,
                safety_reason_code=_h("SAFETY_VETO"),
                safety_veto_hash=_h("veto-001"),
                risk_score=9200,
                evidence_coverage=9000,
            ),
            _make_stage0_receipt(
                seed="stage0-indeterminate",
                decision_code="REJECTED_INDETERMINATE",
                signature_valid=False,
                safety_approved=False,
                safety_reason_code=ZERO_BYTES32,
                safety_veto_hash=ZERO_BYTES32,
                risk_score=0,
                evidence_coverage=0,
                dependency_unavailable=True,
            ),
        ],
        "stage1_episodes": [
            {
                "sequence": 1,
                "chain_id": _REFERENCE_CHAIN_ID,
                "anchor_address": _REFERENCE_ANCHOR_ADDRESS,
                "consent_scope": consent_scope,
                "receipt_hash": r1,
                "parent_hash": ZERO_BYTES32,
                "proposal_hash": p1,
                "mmr_root": mmr1,
                "evm_tx_hash": _h("tx-001"),
                "finalized_onchain": True,
                "human_decision": _make_signed_human_decision(
                    receipt_hash=r1,
                    proposal_hash=p1,
                    decision_type="APPROVE",
                    operator_id_hash=_h("operator-001"),
                    rationale_hash=_h("rationale-001"),
                    consent_scope=consent_scope,
                    decided_at=1_760_000_001,
                ),
            },
            {
                "sequence": 2,
                "chain_id": _REFERENCE_CHAIN_ID,
                "anchor_address": _REFERENCE_ANCHOR_ADDRESS,
                "consent_scope": consent_scope,
                "receipt_hash": r2,
                "parent_hash": r1,
                "proposal_hash": p2,
                "mmr_root": mmr2,
                "evm_tx_hash": _h("tx-002"),
                "finalized_onchain": True,
                "human_decision": _make_signed_human_decision(
                    receipt_hash=r2,
                    proposal_hash=p2,
                    decision_type="ESCALATE",
                    operator_id_hash=_h("operator-002"),
                    rationale_hash=_h("rationale-002"),
                    consent_scope=consent_scope,
                    decided_at=1_760_000_002,
                ),
            },
        ],
        "stage2_telemetry": {
            "records": stage2_records,
            "known_categories": list(known_categories),
            "calibration_episodes": calibration_episodes,
            "baseline_episodes": baseline_episodes,
        },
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

    assert_tcb_isolated(allow_receipt_kernel=True)

    try:
        bundle = (
            loads_strict_json_object(
                args.bundle.read_text(encoding="utf-8"),
                context=f"bundle {args.bundle.name}",
            )
            if args.bundle is not None
            else build_reference_bundle()
        )
    except (OSError, ValueError) as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1
    report = verify_all_stages(bundle)

    assert_copilot_not_loaded()
    assert_tcb_isolated(allow_receipt_kernel=True)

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


assert_tcb_isolated(allow_receipt_kernel=True)

if __name__ == "__main__":
    raise SystemExit(main())
