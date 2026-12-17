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

from agi_n1_stages.abi_client import AgiN1ABIRegistry
from agi_n1_stages.compliance import validate_m6_compliance
from agi_n1_stages.safety import detect_raw_pii
from agi_n1_stages.telemetry import (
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


_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _rotl64(value: int, shift: int) -> int:
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(state[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                )
        state[0] ^= rc


def _keccak256(data: bytes) -> bytes:
    """Calcula Ethereum Keccak-256 (padding 0x01) em Python puro sem importar `agi_core.copilot`."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : (lane + 1) * 8], "little")
        _keccak_f1600(state)

    out = bytearray()
    for lane in range(4):
        out.extend(state[lane].to_bytes(8, "little"))
    return bytes(out)


def _keccak256_hex(data: bytes) -> str:
    return "0x" + _keccak256(data).hex()


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _encode_uint256(value: int) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"uint256 inválido: {value!r}")
    return value.to_bytes(32, "big")


def _encode_bool(value: bool) -> bytes:
    if not isinstance(value, bool):
        raise ValueError(f"booleano inválido: {value!r}")
    return _encode_uint256(1 if value else 0)


def _norm_hex32(value: Any, field_name: str = "bytes32") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} inválido: esperado string hexadecimal")
    clean = value.lower().removeprefix("0x")
    if len(clean) != 64:
        raise ValueError(f"{field_name} inválido: {value!r}")
    bytes.fromhex(clean)
    return "0x" + clean


def _norm_address(value: Any, field_name: str = "address") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} inválido: esperado string hexadecimal")
    clean = value.lower().removeprefix("0x")
    if len(clean) != 40:
        raise ValueError(f"{field_name} inválido: {value!r}")
    bytes.fromhex(clean)
    return "0x" + clean


def _encode_bytes32(hex_value: str, field_name: str = "bytes32") -> bytes:
    return bytes.fromhex(_norm_hex32(hex_value, field_name).removeprefix("0x"))


def _encode_address(address_hex: str, field_name: str = "address") -> bytes:
    return (b"\x00" * 12) + bytes.fromhex(_norm_address(address_hex, field_name).removeprefix("0x"))


def _encode_string(value: Any, field_name: str = "string") -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{field_name} inválido: esperado string")
    raw = value.encode("utf-8")
    return _encode_uint256(len(raw)) + _pad32(raw)


def _abi_encode_fields(fields: list[tuple[bool, bytes]]) -> bytes:
    head_size = 32 * len(fields)
    head: list[bytes] = []
    tail: list[bytes] = []
    tail_offset = head_size
    for is_dynamic, encoded in fields:
        if is_dynamic:
            head.append(_encode_uint256(tail_offset))
            tail.append(encoded)
            tail_offset += len(encoded)
        else:
            head.append(encoded)
    return b"".join(head) + b"".join(tail)


def _resolve_decision_code_bytes32(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"decision_code inválido: {value!r}")
    if value in VALID_STAGE0_DECISIONS:
        return _keccak256_hex(value.encode("utf-8"))
    return _norm_hex32(value, "decision_code")


def derive_stage0_receipt_hash(receipt: dict[str, Any]) -> str:
    """Re-deriva o `receiptHash` canônico de 19 campos conforme `AgiN1GateFacade._finalize`."""
    assert_copilot_not_loaded()
    safety = receipt.get("safety_plane_decision")
    if isinstance(safety, dict):
        safety_approved = safety.get("approved")
        safety_reason_code = safety.get("reason_code")
        safety_veto_hash = safety.get("veto_hash")
    else:
        safety_approved = receipt.get("safety_approved")
        safety_reason_code = receipt.get("safety_reason_code")
        safety_veto_hash = receipt.get("safety_veto_hash")

    if not isinstance(safety_approved, bool):
        raise ValueError("safety_approved ausente ou não booleano")

    evidence_coverage = receipt.get("evidence_coverage")
    risk_score = receipt.get("risk_score")
    if isinstance(evidence_coverage, bool) or not isinstance(evidence_coverage, int):
        raise ValueError(f"evidence_coverage inválido: {evidence_coverage!r}")
    if not (0 <= evidence_coverage <= 10_000):
        raise ValueError(f"evidence_coverage fora da faixa uint16 bps: {evidence_coverage!r}")
    if isinstance(risk_score, bool) or not isinstance(risk_score, int):
        raise ValueError(f"risk_score inválido: {risk_score!r}")
    if not (0 <= risk_score <= 10_000):
        raise ValueError(f"risk_score fora da faixa uint16 bps: {risk_score!r}")

    encoded = _abi_encode_fields(
        [
            (False, _encode_uint256(receipt.get("chain_id"))),  # type: ignore[arg-type]
            (False, _encode_address(receipt.get("gate_address"), "gate_address")),  # type: ignore[arg-type]
            (False, _encode_bytes32(receipt.get("proposal_hash"), "proposal_hash")),  # type: ignore[arg-type]
            (False, _encode_bytes32(receipt.get("model_id"), "model_id")),  # type: ignore[arg-type]
            (True, _encode_string(receipt.get("model_name"), "model_name")),
            (True, _encode_string(receipt.get("model_version"), "model_version")),
            (False, _encode_bytes32(receipt.get("policy_id"), "policy_id")),  # type: ignore[arg-type]
            (True, _encode_string(receipt.get("policy_version"), "policy_version")),
            (False, _encode_bytes32(receipt.get("context_hash"), "context_hash")),  # type: ignore[arg-type]
            (False, _encode_uint256(evidence_coverage)),
            (False, _encode_uint256(risk_score)),
            (False, _encode_bool(safety_approved)),
            (False, _encode_bytes32(safety_reason_code, "safety_reason_code")),  # type: ignore[arg-type]
            (False, _encode_bytes32(safety_veto_hash, "safety_veto_hash")),  # type: ignore[arg-type]
            (
                False,
                _encode_bytes32(
                    _resolve_decision_code_bytes32(receipt.get("decision_code")),
                    "decision_code",
                ),
            ),
            (False, _encode_bytes32(receipt.get("consent_scope"), "consent_scope")),  # type: ignore[arg-type]
            (False, _encode_bytes32(receipt.get("pii_commitment"), "pii_commitment")),  # type: ignore[arg-type]
            (
                False,
                _encode_bytes32(receipt.get("regulatory_trail_hash"), "regulatory_trail_hash"),  # type: ignore[arg-type]
            ),
            (False, _encode_bytes32(receipt.get("pinned_model_id"), "pinned_model_id")),  # type: ignore[arg-type]
        ]
    )
    return _keccak256_hex(encoded)


def _verify_stage0_receipt_hash(receipt: dict[str, Any], idx: int) -> str | None:
    """Valida em modo fail-closed o `receipt_hash` de 19 campos de um recibo do Estágio 0."""
    raw_hash = receipt.get("receipt_hash")
    if not isinstance(raw_hash, str) or not raw_hash:
        return f"Estágio 0: recibo #{idx} sem receipt_hash"
    try:
        declared_hash = _norm_hex32(raw_hash, "receipt_hash")
    except ValueError:
        return f"Estágio 0: recibo #{idx} com receipt_hash malformado: {raw_hash!r}"

    try:
        recomputed_hash = derive_stage0_receipt_hash(receipt)
    except (ValueError, TypeError, KeyError) as exc:
        return f"Estágio 0: recibo #{idx} inválido para re-derivação de receipt_hash ({exc})"

    if recomputed_hash != declared_hash:
        return (
            f"Estágio 0: recibo #{idx} com receipt_hash divergente "
            f"(declarado={declared_hash}, recomputado={recomputed_hash})"
        )
    return None


def _derive_stage0_decision(receipt: dict[str, Any]) -> str:
    """Re-deriva a decisão G1 -> G2 -> G3 -> G4 do Estágio 0 independentemente do copiloto."""
    if receipt.get("dependency_unavailable"):
        return "REJECTED_INDETERMINATE"
    if receipt.get("signature_valid") is not True:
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
            hash_error = _verify_stage0_receipt_hash(rec, idx)
            if hash_error is not None:
                stage0_errors.append(hash_error)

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
