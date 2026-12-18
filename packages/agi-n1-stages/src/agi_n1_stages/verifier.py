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

# Invariante constitucional no carregamento do módulo: `agi_core.copilot` nunca pode estar carregado.
assert "agi_core.copilot" not in sys.modules, (
    "Violação constitucional: agi_core.copilot não pode estar em sys.modules no verificador externo"
)

# Resolve o núcleo puro `agi_core.receipt_kernel` e `agievm_verifier` sem importar `agi_core.copilot`.
_REPO_ROOT = Path(__file__).resolve().parents[4]
for _src in (
    _REPO_ROOT / "packages" / "agi-core" / "src",
    _REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))

from agi_core.receipt_kernel import (  # noqa: E402
    FORBIDDEN_MODEL_ALIASES,
    SCHEME_ECDSA_SECP256K1,
    ZERO_ADDRESS,
    ZERO_BYTES32,
    compute_human_decision_digest,  # noqa: F401
    compute_mmr_root,
    ecrecover_secp256k1,
    keccak256,  # noqa: F401
    keccak256_hex,  # noqa: F401
    normalize_address,
    normalize_bytes32,
    rederive_receipt_hash,
    verify_human_decision_signature,
)
from agievm_verifier.agi_n1_receipt_canon import (  # noqa: E402
    derive_stage0_decision_fail_closed,
    normalize_stage0_decision_label,
)

from agi_n1_stages.abi_client import AgiN1ABIRegistry  # noqa: E402
from agi_n1_stages.compliance import validate_m6_compliance  # noqa: E402
from agi_n1_stages.safety import detect_raw_pii  # noqa: E402
from agi_n1_stages.telemetry import (  # noqa: E402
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

SCHEME_ECDSA_SECP256K1_LABEL: str = "ECDSA_SECP256K1"
SCHEME_ECDSA_SECP256K1_HASH: str = SCHEME_ECDSA_SECP256K1


def verify_ecdsa_secp256k1(
    digest_hex: str,
    signature_hex: str,
    expected_signer: str,
    signature_scheme: str | None = None,
) -> bool:
    """Verifica assinatura ECDSA secp256k1 low-s delegando ao núcleo puro `receipt_kernel`."""
    if signature_scheme is not None:
        scheme_str = str(signature_scheme)
        if (
            scheme_str != SCHEME_ECDSA_SECP256K1_LABEL
            and scheme_str.lower() != SCHEME_ECDSA_SECP256K1_HASH
        ):
            return False
    try:
        signer = normalize_address(expected_signer, "expected_signer")
    except ValueError:
        return False
    if signer == ZERO_ADDRESS:
        return False
    recovered = ecrecover_secp256k1(digest_hex, signature_hex)
    return recovered is not None and recovered == signer


def rederive_stage0_receipt_hash(receipt: dict[str, Any]) -> str:
    """Alias compatível para `rederive_receipt_hash` do núcleo puro `receipt_kernel`."""
    return rederive_receipt_hash(receipt)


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


def _verify_stage0_signature(receipt: dict[str, Any]) -> bool:
    """Verifica criptograficamente a assinatura ECDSA secp256k1 low-s do recibo do Estágio 0."""
    signing_digest = receipt.get("signing_digest")
    signature = receipt.get("signature")
    signer = receipt.get("signer") or receipt.get("pubkey")
    scheme = receipt.get("signature_scheme", SCHEME_ECDSA_SECP256K1_LABEL)
    if not signing_digest or not signature or not signer:
        return False
    return verify_ecdsa_secp256k1(
        str(signing_digest),
        str(signature),
        str(signer),
        signature_scheme=str(scheme),
    )


def derive_stage0_receipt_hash(receipt: dict[str, Any]) -> str:
    """Re-deriva o `receiptHash` canônico de 19 campos conforme `AgiN1GateFacade._finalize`."""
    assert_copilot_not_loaded()
    return rederive_receipt_hash(receipt)


def _derive_stage0_decision(receipt: dict[str, Any]) -> str:
    """Re-deriva a decisão G1 -> G2 -> G3 -> G4 do Estágio 0 em modo estritamente fail-closed."""
    if receipt.get("dependency_unavailable") is True:
        return "REJECTED_INDETERMINATE"
    if receipt.get("signature_valid") is not True:
        return "REJECTED_INVALID_SIGNATURE"
    if not _verify_stage0_signature(receipt):
        return "REJECTED_INVALID_SIGNATURE"
    return derive_stage0_decision_fail_closed(receipt)


def _verify_stage1_mmr(episodes: list[dict[str, Any]]) -> list[str]:
    """Re-deriva finalização on-chain, MMR (`_appendMmrLeaf`), assinatura `HumanDecision` e cadeia `parent_hash`."""
    errors: list[str] = []
    if not episodes:
        return ["Estágio 1: lista de episódios vazia"]

    prev_receipt = ZERO_BYTES32
    seen_leaves: list[str] = []
    for idx, ep in enumerate(episodes):
        if ep.get("finalized_onchain") is not True:
            errors.append(f"Estágio 1: episódio #{idx} não finalizado on-chain")
        try:
            normalize_bytes32(str(ep.get("evm_tx_hash", "")), "evm_tx_hash")
        except ValueError:
            errors.append(f"Estágio 1: episódio #{idx} com evm_tx_hash inválido")

        try:
            receipt_hash = normalize_bytes32(str(ep.get("receipt_hash", "")), "receipt_hash")
        except ValueError:
            errors.append(f"Estágio 1: episódio #{idx} com receipt_hash inválido")
            receipt_hash = ""

        try:
            parent_hash = normalize_bytes32(str(ep.get("parent_hash", "")), "parent_hash")
        except ValueError:
            parent_hash = str(ep.get("parent_hash", ""))
        if parent_hash != prev_receipt:
            errors.append(f"Estágio 1: episódio #{idx} quebrou encadeamento parent_hash")

        if receipt_hash:
            seen_leaves.append(receipt_hash)
            expected_mmr = compute_mmr_root(seen_leaves)
            try:
                declared_mmr = normalize_bytes32(str(ep.get("mmr_root", "")), "mmr_root")
            except ValueError:
                errors.append(f"Estágio 1: episódio #{idx} com mmr_root inválido")
            else:
                if declared_mmr != expected_mmr:
                    errors.append(
                        f"Estágio 1: episódio #{idx} com mmr_root divergente "
                        f"(declarado={declared_mmr}, esperado={expected_mmr})"
                    )
        else:
            errors.append(f"Estágio 1: episódio #{idx} sem receipt_hash para recomputar MMR")

        hd = ep.get("human_decision")
        if not isinstance(hd, dict):
            errors.append(f"Estágio 1: episódio #{idx} sem HumanDecision assinada/verificada")
        elif hd.get("proposal_hash") != ep.get("proposal_hash"):
            errors.append(
                f"Estágio 1: episódio #{idx} com proposal_hash divergente em HumanDecision"
            )
        else:
            required_hd_fields = (
                "chain_id",
                "anchor_address",
                "decision_type",
                "operator_id_hash",
                "rationale_hash",
                "consent_scope",
                "decided_at",
                "operator_pubkey",
                "signature",
            )
            missing_hd = [field for field in required_hd_fields if field not in hd]
            if missing_hd or not receipt_hash:
                errors.append(
                    f"Estágio 1: episódio #{idx} sem prova criptográfica completa de HumanDecision "
                    f"(ausentes={missing_hd})"
                )
            else:
                sig_ok = verify_human_decision_signature(
                    chain_id=int(hd["chain_id"]),
                    anchor_address=str(hd["anchor_address"]),
                    receipt_hash=receipt_hash,
                    proposal_hash=str(hd["proposal_hash"]),
                    decision_type=hd["decision_type"],
                    operator_id_hash=str(hd["operator_id_hash"]),
                    rationale_hash=str(hd["rationale_hash"]),
                    consent_scope=str(hd["consent_scope"]),
                    decided_at=int(hd["decided_at"]),
                    operator_pubkey=str(hd["operator_pubkey"]),
                    signature=str(hd["signature"]),
                    signature_scheme=str(hd.get("signature_scheme", SCHEME_ECDSA_SECP256K1)),
                )
                if not sig_ok:
                    errors.append(
                        f"Estágio 1: episódio #{idx} com assinatura criptográfica de HumanDecision inválida"
                    )

        prev_receipt = receipt_hash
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


def _is_hex_commitment(value: str) -> bool:
    if not value.startswith("0x") or len(value) < 42 or len(value) % 2 != 0:
        return False
    try:
        bytes.fromhex(value[2:])
        return True
    except ValueError:
        return False


def _contains_receipt_pii(obj: Any) -> bool:
    """Detecta PII em texto claro em campos textuais do recibo, ignorando hashes/assinaturas hex."""
    if isinstance(obj, str):
        if _is_hex_commitment(obj):
            return False
        return bool(detect_raw_pii(obj))
    if isinstance(obj, dict):
        return any(_contains_receipt_pii(k) or _contains_receipt_pii(v) for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return any(_contains_receipt_pii(item) for item in obj)
    return False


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
            if not isinstance(rec, dict):
                stage0_errors.append(f"Estágio 0: recibo #{idx} inválido (esperado dict)")
                continue

            if _contains_receipt_pii(rec):
                stage0_errors.append(
                    f"Estágio 0: recibo #{idx} contém dados pessoais em texto claro (violação LGPD)"
                )

            if not rec.get("dependency_unavailable"):
                if not isinstance(rec.get("signature_valid"), bool):
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} sem campo explícito signature_valid (fail-closed)"
                    )
                elif rec.get("signature_valid") is True and not _verify_stage0_signature(rec):
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} com assinatura criptográfica ausente ou inválida"
                    )

            declared_raw = str(rec.get("decision_code", ""))
            declared = normalize_stage0_decision_label(declared_raw)
            derived = _derive_stage0_decision(rec)
            if declared not in VALID_STAGE0_DECISIONS or declared != derived:
                stage0_errors.append(
                    f"Estágio 0: recibo #{idx} divergente (declarado={declared_raw}, re-derivado={derived})"
                )
            raw_hash = rec.get("receipt_hash")
            if not isinstance(raw_hash, str) or not raw_hash:
                stage0_errors.append(f"Estágio 0: recibo #{idx} sem receipt_hash")
            else:
                try:
                    declared_hash = normalize_bytes32(raw_hash, "receipt_hash")
                    expected_hash = rederive_receipt_hash(rec)
                except (KeyError, TypeError, ValueError) as exc:
                    stage0_errors.append(
                        f"Estágio 0: recibo #{idx} incompleto ou inválido para re-derivação de 19 campos: {exc}"
                    )
                else:
                    if declared_hash != expected_hash:
                        stage0_errors.append(
                            f"Estágio 0: recibo #{idx} com receipt_hash adulterado "
                            f"(declarado={declared_hash}, re-derivado={expected_hash})"
                        )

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


assert "agi_core.copilot" not in sys.modules
