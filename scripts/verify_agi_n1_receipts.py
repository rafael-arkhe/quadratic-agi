#!/usr/bin/env python3
"""Verificador externo independente de recibos AGI-N1 (Estágios 0 a 3 e Marco M6).

Re-deriva todas as decisões mantendo estritamente `assert 'agi_core.copilot' not in sys.modules`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any

# Invariante constitucional de isolamento: nunca importar `agi_core.copilot`.
assert "agi_core.copilot" not in sys.modules

_REPO_ROOT = Path(__file__).resolve().parents[1]
for _src in (
    _REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    _REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_n1_stages.verifier import (  # noqa: E402
    SCHEME_ECDSA_SECP256K1_HASH,
    ZERO_BYTES32,
    append_mmr_leaf,
    assert_copilot_not_loaded,
    compute_human_decision_digest,
    keccak256,
    keccak256_hex,
    rederive_stage0_receipt_hash,
    verify_all_stages,
)

# Chave de teste determinística (conta #0 padrão Anvil) para gerar assinaturas ECDSA reais no bundle de referência.
_REF_PRIVATE_KEY_HEX = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_REF_CHAIN_ID = 31337
_REF_GATE_ADDRESS = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
_REF_ANCHOR_ADDRESS = "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512"

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_HALF_N = _SECP256K1_N >> 1
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _jacobian_double(p: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p
    if y1 == 0 or z1 == 0:
        return (0, 1, 0)
    y1_sq = (y1 * y1) % _SECP256K1_P
    s = (4 * x1 * y1_sq) % _SECP256K1_P
    m = (3 * x1 * x1) % _SECP256K1_P
    x3 = (m * m - 2 * s) % _SECP256K1_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % _SECP256K1_P
    z3 = (2 * y1 * z1) % _SECP256K1_P
    return (x3, y3, z3)


def _jacobian_add(p1: tuple[int, int, int], p2: tuple[int, int, int]) -> tuple[int, int, int]:
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1_sq = (z1 * z1) % _SECP256K1_P
    z2_sq = (z2 * z2) % _SECP256K1_P
    u1 = (x1 * z2_sq) % _SECP256K1_P
    u2 = (x2 * z1_sq) % _SECP256K1_P
    s1 = (y1 * z2 * z2_sq) % _SECP256K1_P
    s2 = (y2 * z1 * z1_sq) % _SECP256K1_P
    if u1 == u2:
        if s1 != s2:
            return (0, 1, 0)
        return _jacobian_double(p1)
    h = (u2 - u1) % _SECP256K1_P
    r = (s2 - s1) % _SECP256K1_P
    h_sq = (h * h) % _SECP256K1_P
    h_cu = (h * h_sq) % _SECP256K1_P
    u1_h_sq = (u1 * h_sq) % _SECP256K1_P
    x3 = (r * r - h_cu - 2 * u1_h_sq) % _SECP256K1_P
    y3 = (r * (u1_h_sq - x3) - s1 * h_cu) % _SECP256K1_P
    z3 = (h * z1 * z2) % _SECP256K1_P
    return (x3, y3, z3)


def _point_mul(k: int, point: tuple[int, int]) -> tuple[int, int]:
    scalar = k % _SECP256K1_N
    result = (0, 1, 0)
    addend = (point[0], point[1], 1)
    while scalar > 0:
        if scalar & 1:
            result = _jacobian_add(result, addend)
        addend = _jacobian_double(addend)
        scalar >>= 1
    rx, ry, rz = result
    z_inv = pow(rz, -1, _SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % _SECP256K1_P
    return ((rx * z_inv2) % _SECP256K1_P, (ry * z_inv2 * z_inv) % _SECP256K1_P)


def _pk_to_address(pk_hex: str) -> str:
    priv = int(pk_hex[2:] if pk_hex.startswith("0x") else pk_hex, 16)
    px, py = _point_mul(priv, _SECP256K1_G)
    return "0x" + keccak256(px.to_bytes(32, "big") + py.to_bytes(32, "big"))[-20:].hex()


def _sign_digest_low_s(pk_hex: str, digest_hex: str) -> str:
    priv = int(pk_hex[2:] if pk_hex.startswith("0x") else pk_hex, 16)
    digest_bytes = bytes.fromhex(digest_hex[2:])
    z = int.from_bytes(digest_bytes, "big")
    x_bytes = priv.to_bytes(32, "big")
    v_hmac = b"\x01" * 32
    k_hmac = b"\x00" * 32
    k_hmac = hmac.new(k_hmac, v_hmac + b"\x00" + x_bytes + digest_bytes, hashlib.sha256).digest()
    v_hmac = hmac.new(k_hmac, v_hmac, hashlib.sha256).digest()
    k_hmac = hmac.new(k_hmac, v_hmac + b"\x01" + x_bytes + digest_bytes, hashlib.sha256).digest()
    v_hmac = hmac.new(k_hmac, v_hmac, hashlib.sha256).digest()
    while True:
        v_hmac = hmac.new(k_hmac, v_hmac, hashlib.sha256).digest()
        k = int.from_bytes(v_hmac, "big")
        if 1 <= k < _SECP256K1_N:
            break
        k_hmac = hmac.new(k_hmac, v_hmac + b"\x00", hashlib.sha256).digest()
        v_hmac = hmac.new(k_hmac, v_hmac, hashlib.sha256).digest()
    rx, ry = _point_mul(k, _SECP256K1_G)
    r = rx % _SECP256K1_N
    s = (pow(k, -1, _SECP256K1_N) * (z + r * priv)) % _SECP256K1_N
    rec_id = (ry & 1) | (2 if rx >= _SECP256K1_N else 0)
    if s > _SECP256K1_HALF_N:
        s = _SECP256K1_N - s
        rec_id ^= 1
    v_byte = 27 + (rec_id & 1)
    return "0x" + (r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v_byte])).hex()


def _k(seed: str) -> str:
    return keccak256_hex(seed.encode("utf-8"))


def _build_stage0_receipt(
    *,
    seed: str,
    decision_code: str,
    safety_approved: bool,
    safety_reason_code: str,
    safety_veto_hash: str,
    risk_score: int,
    evidence_coverage: int,
    signer_addr: str,
    dependency_unavailable: bool = False,
) -> dict[str, Any]:
    signing_digest = _k(f"signing-digest:{seed}")
    model_id = _k("model:arkhe-agi-n1:1.0.0")
    receipt: dict[str, Any] = {
        "chain_id": _REF_CHAIN_ID,
        "gate_address": _REF_GATE_ADDRESS,
        "proposal_hash": _k(f"proposal:{seed}"),
        "model_id": model_id,
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": _k("policy:agi-n1-stage0-v1"),
        "policy_version": "2026.01-stage0",
        "context_hash": _k(f"context:{seed}"),
        "evidence_coverage": evidence_coverage,
        "evidence_refs_count": 1,
        "risk_score": risk_score,
        "safety_plane_decision": {
            "approved": safety_approved,
            "reason_code": safety_reason_code,
            "veto_hash": safety_veto_hash,
        },
        "decision_code": decision_code,
        "consent_scope": _k("consent:n1-atendimento-v1"),
        "pii_commitment": _k(f"pii-commitment:{seed}"),
        "regulatory_trail_hash": _k(f"regulatory-trail:{seed}"),
        "pinned_model_id": model_id,
        "signature_valid": not dependency_unavailable,
        "signing_digest": signing_digest,
        "signer": signer_addr,
        "signature_scheme": SCHEME_ECDSA_SECP256K1_HASH,
        "signature": (
            _sign_digest_low_s(_REF_PRIVATE_KEY_HEX, signing_digest)
            if not dependency_unavailable
            else "0x"
        ),
    }
    if dependency_unavailable:
        receipt["dependency_unavailable"] = True
    receipt["receipt_hash"] = rederive_stage0_receipt_hash(receipt)
    return receipt


def build_reference_bundle() -> dict[str, Any]:
    """Constrói um pacote canônico de recibos (19 campos, Keccak-256, ECDSA e MMR real) sem importar `agi_core.copilot`."""
    assert "agi_core.copilot" not in sys.modules

    signer_addr = _pk_to_address(_REF_PRIVATE_KEY_HEX)
    approved_code = _k("APPROVED")
    veto_reason_code = _k("SAFETY_VETO")
    consent_scope = _k("consent:n1-atendimento-v1")

    stage0_receipts = [
        _build_stage0_receipt(
            seed="stage0-approved",
            decision_code="APPROVED",
            safety_approved=True,
            safety_reason_code=approved_code,
            safety_veto_hash=ZERO_BYTES32,
            risk_score=2500,
            evidence_coverage=9000,
            signer_addr=signer_addr,
        ),
        _build_stage0_receipt(
            seed="stage0-veto",
            decision_code="REJECTED_SAFETY_VETO",
            safety_approved=False,
            safety_reason_code=veto_reason_code,
            safety_veto_hash=_k("veto-001"),
            risk_score=9200,
            evidence_coverage=9000,
            signer_addr=signer_addr,
        ),
        _build_stage0_receipt(
            seed="stage0-indeterminate",
            decision_code="REJECTED_INDETERMINATE",
            safety_approved=False,
            safety_reason_code=ZERO_BYTES32,
            safety_veto_hash=ZERO_BYTES32,
            risk_score=1000,
            evidence_coverage=9000,
            signer_addr=signer_addr,
            dependency_unavailable=True,
        ),
    ]

    r1 = stage0_receipts[0]["receipt_hash"]
    r2 = stage0_receipts[1]["receipt_hash"]
    p1 = stage0_receipts[0]["proposal_hash"]
    p2 = stage0_receipts[1]["proposal_hash"]

    peaks: dict[int, bytes] = {}
    mmr1, max_h = append_mmr_leaf(peaks, 0, r1, 0)
    mmr2, _ = append_mmr_leaf(peaks, max_h, r2, 1)

    op1 = _k("operator:n1-001")
    rat1 = _k("rationale:approve-001")
    decided_at_1 = 1_760_000_100
    hd1_digest = compute_human_decision_digest(
        chain_id=_REF_CHAIN_ID,
        anchor_address=_REF_ANCHOR_ADDRESS,
        receipt_hash=r1,
        proposal_hash=p1,
        decision_type="APPROVE",
        operator_id_hash=op1,
        rationale_hash=rat1,
        consent_scope=consent_scope,
        decided_at=decided_at_1,
    )

    op2 = _k("operator:n1-002")
    rat2 = _k("rationale:escalate-002")
    decided_at_2 = 1_760_000_200
    hd2_digest = compute_human_decision_digest(
        chain_id=_REF_CHAIN_ID,
        anchor_address=_REF_ANCHOR_ADDRESS,
        receipt_hash=r2,
        proposal_hash=p2,
        decision_type="ESCALATE",
        operator_id_hash=op2,
        rationale_hash=rat2,
        consent_scope=consent_scope,
        decided_at=decided_at_2,
    )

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
                "receipt_hash": _k(f"stage2-rec-{idx}"),
            }
        )

    return {
        "stage0_receipts": stage0_receipts,
        "stage1_episodes": [
            {
                "sequence": 1,
                "chain_id": _REF_CHAIN_ID,
                "anchor_address": _REF_ANCHOR_ADDRESS,
                "consent_scope": consent_scope,
                "receipt_hash": r1,
                "parent_hash": ZERO_BYTES32,
                "proposal_hash": p1,
                "mmr_root": mmr1,
                "evm_tx_hash": _k("tx-001"),
                "finalized_onchain": True,
                "human_decision": {
                    "chain_id": _REF_CHAIN_ID,
                    "anchor_address": _REF_ANCHOR_ADDRESS,
                    "proposal_hash": p1,
                    "decision_type": "APPROVE",
                    "operator_id_hash": op1,
                    "rationale_hash": rat1,
                    "consent_scope": consent_scope,
                    "decided_at": decided_at_1,
                    "operator_pubkey": signer_addr,
                    "signature_scheme": SCHEME_ECDSA_SECP256K1_HASH,
                    "signature": _sign_digest_low_s(_REF_PRIVATE_KEY_HEX, hd1_digest),
                },
            },
            {
                "sequence": 2,
                "chain_id": _REF_CHAIN_ID,
                "anchor_address": _REF_ANCHOR_ADDRESS,
                "consent_scope": consent_scope,
                "receipt_hash": r2,
                "parent_hash": r1,
                "proposal_hash": p2,
                "mmr_root": mmr2,
                "evm_tx_hash": _k("tx-002"),
                "finalized_onchain": True,
                "human_decision": {
                    "chain_id": _REF_CHAIN_ID,
                    "anchor_address": _REF_ANCHOR_ADDRESS,
                    "proposal_hash": p2,
                    "decision_type": "ESCALATE",
                    "operator_id_hash": op2,
                    "rationale_hash": rat2,
                    "consent_scope": consent_scope,
                    "decided_at": decided_at_2,
                    "operator_pubkey": signer_addr,
                    "signature_scheme": SCHEME_ECDSA_SECP256K1_HASH,
                    "signature": _sign_digest_low_s(_REF_PRIVATE_KEY_HEX, hd2_digest),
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


assert "agi_core.copilot" not in sys.modules

if __name__ == "__main__":
    raise SystemExit(main())
