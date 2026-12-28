"""Contratos fechados, dataclasses e protocolo estrutural da **AGI em USF P7 Studio**.

Fornece os tipos canônicos para os 4 domínios AGI em USF P7 e para os 4 modais operacionais
expostos em `agi_core.usf_p7_studio` e na CLI `agievm usf-p7`, preservando:

- `Freeze Gate: NOT_AUTHORIZED` (`freeze_authorized = False`)
- `Sem autoridade de segurança` (`ui_security_authority = "NONE"`)
- `USF-FND-003` (`policy_authority = "USF-FND-003"`)
- `ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED`

INVARIANTE CONSTITUCIONAL:
Este módulo usa exclusivamente a biblioteca padrão Python e `agi_core.langgraph_contract`.
NUNCA importa `agi_core.copilot`, `agi_n1_stages`, `langgraph` nem clientes de rede.
Todas as validações fail-closed evitam `assert` para permanecerem íntegras sob `python3 -O`.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes normativas fechadas (AGI em USF P7 · Unified Studio)
# ---------------------------------------------------------------------------

USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION: str = "arkhe.usf-p7-agi-snapshot.v1"
USF_P7_AGI_DISPATCH_SCHEMA_VERSION: str = "arkhe.usf-p7-agi-dispatch.v1"
USF_P7_AGI_CONTAINMENT_SCHEMA_VERSION: str = "arkhe.usf-p7-agi-containment.v1"
USF_P7_AGI_EVIDENCE_SCHEMA_VERSION: str = "arkhe.usf-p7-agi-evidence.v1"
USF_P7_AGI_PROMOTION_SCHEMA_VERSION: str = "arkhe.usf-p7-agi-promotion.v1"
USF_P7_AGI_CANONICALIZATION: str = "RFC8785-JCS"

USF_P7_AGI_FREEZE_GATE: str = "Freeze Gate: NOT_AUTHORIZED"
USF_P7_AGI_FREEZE_GATE_STATUS: str = "NOT_AUTHORIZED"
USF_P7_AGI_UI_SECURITY_AUTHORITY: str = "NONE"
USF_P7_AGI_UI_SECURITY_AUTHORITY_LABEL: str = "Sem autoridade de segurança"
USF_P7_AGI_AUTHORITY_NOTICE: str = "Sem autoridade de segurança · Decisões atribuídas a USF-FND-003"
USF_P7_AGI_POLICY_AUTHORITY: str = "USF-FND-003"
USF_P7_AGI_RC4_STATUS_VALUE: str = "NOT_RECOVERED"
USF_P7_AGI_RC4_STATUS_NOTICE: str = "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED"

AGI_ASM_INVARIANTS: tuple[str, ...] = ("B1", "B2", "B3", "B4", "B5", "B6", "B7")
AGI_ACTION_GATES: tuple[str, ...] = ("G1", "G2", "G3", "G4")
AGI_EVAL_AXES: tuple[str, ...] = ("F1", "F2", "F3", "F4", "F5", "F6")
AGI_INV_ARKHE_IDS: tuple[str, ...] = tuple(f"INV-ARKHE-{idx:02d}" for idx in range(1, 19))
AGI_ASI_GOVERNANCE_LEVELS: tuple[str, ...] = ("L7", "L8", "L9", "L10")
AGI_SEAMS: tuple[str, ...] = ("S6", "S7")
AGI_MODEL_REGISTRY_OPERATIONS: tuple[str, ...] = ("pin", "promote", "resolve")

USF_P7_AGI_NORMATIVE_GATES_CANONICAL: Mapping[str, str] = {
    "freeze_gate": USF_P7_AGI_FREEZE_GATE,
    "authority_notice": USF_P7_AGI_AUTHORITY_NOTICE,
    "policy_authority_ref": USF_P7_AGI_POLICY_AUTHORITY,
    "original_rc4_source_127ed848": USF_P7_AGI_RC4_STATUS_NOTICE,
}

USF_P7_AGI_SNAPSHOT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "canonicalization",
        "base_snapshot_sha256",
        "freeze_authorized",
        "freeze_gate_status",
        "ui_security_authority",
        "ui_security_authority_label",
        "policy_authority",
        "original_rc4_source_127ed848",
        "normative_gates",
        "cognition_memory",
        "execution_containment",
        "eval_formal_proofs",
        "governance_federation",
        "jcs_sha256",
    }
)

USF_P7_AGI_EVIDENCE_BUNDLE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "issued_at_ns",
        "ttl_ns",
        "normative_gates",
        "payload",
        "jcs_sha256",
    }
)


# ---------------------------------------------------------------------------
# Enumerações normativas (AGI em USF P7)
# ---------------------------------------------------------------------------


class AgiTauStatus(StrEnum):
    """Disciplina epistêmica `tau` para evidências, memória e calibração AGI."""

    VERIFIED = "VERIFIED"
    HOLD = "HOLD"
    MISSING = "MISSING"
    EXPIRED = "EXPIRED"
    INVALID = "INVALID"

    def is_verified(self) -> bool:
        """Retorna True somente quando o status epistêmico é estritamente VERIFIED."""
        return self is AgiTauStatus.VERIFIED


class AgiActionVerdict(StrEnum):
    """Vereditos fail-closed do modal de despacho de ação AGI (G1–G4 / SafetyPlane)."""

    ALLOWED = "ALLOWED"
    REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"
    BLOCKED_FREEZE_GATE = "BLOCKED_FREEZE_GATE"


class AgiContainmentTarget(StrEnum):
    """Alvos normativos de comando de contenção fail-closed."""

    INTERRUPT_AUTHORITY = "INTERRUPT_AUTHORITY"
    CONTAINMENT_GATE_QUARANTINE = "CONTAINMENT_GATE_QUARANTINE"
    SEAM_S7_REVOKE = "SEAM_S7_REVOKE"
    ROLLBACK_MANAGER = "ROLLBACK_MANAGER"


class AgiContainmentVerdict(StrEnum):
    """Vereditos fail-closed do modal de contenção e kill-switch AGI."""

    APPLIED_FAIL_CLOSED = "APPLIED_FAIL_CLOSED"
    REJECTED_MISSING_REASON = "REJECTED_MISSING_REASON"
    REJECTED_INVALID_TARGET = "REJECTED_INVALID_TARGET"
    BLOCKED_WORM_IMMUTABLE = "BLOCKED_WORM_IMMUTABLE"


class ModelRegistryOperation(StrEnum):
    """Operações canônicas de ciclo de vida no `ModelRegistry`."""

    PIN = "pin"
    PROMOTE = "promote"
    RESOLVE = "resolve"


class ModelRegistryVerdict(StrEnum):
    """Vereditos fail-closed do modal de promoção/pin no `ModelRegistry`."""

    ALLOWED_READ_ONLY_RESOLVE = "ALLOWED_READ_ONLY_RESOLVE"
    BLOCKED_FREEZE_GATE = "BLOCKED_FREEZE_GATE"
    BLOCKED_ACAL_PENDING = "BLOCKED_ACAL_PENDING"
    BLOCKED_CALIBRATION_PENDING = "BLOCKED_CALIBRATION_PENDING"
    REJECTED_INVALID_CONTRACT = "REJECTED_INVALID_CONTRACT"


# ---------------------------------------------------------------------------
# Validadores auxiliares fail-closed (sem `assert`, seguros sob `python3 -O`)
# ---------------------------------------------------------------------------


def _require_non_empty_str(value: str, *, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"FAIL_CLOSED: campo obrigatório {field_name!r} ausente ou vazio.")


def _require_finite_unit_interval(value: float | None, *, field_name: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"FAIL_CLOSED: {field_name!r} deve ser numérico finito em [0.0, 1.0].")
    if not math.isfinite(float(value)) or float(value) < 0.0 or float(value) > 1.0:
        raise ValueError(
            f"FAIL_CLOSED: {field_name!r} fora do intervalo válido [0.0, 1.0]: {value!r}."
        )


def _require_canonical_normative_gates(gates: Mapping[str, str]) -> None:
    if not isinstance(gates, Mapping):
        raise ValueError("FAIL_CLOSED: normative_gates deve ser um mapeamento fechado.")
    if dict(gates) != dict(USF_P7_AGI_NORMATIVE_GATES_CANONICAL):
        raise ValueError(
            "FAIL_CLOSED: portões normativos obrigatórios violados ou adulterados "
            f"(obtido={dict(gates)!r})."
        )


def _require_sha256_hex64(value: str, *, field_name: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"FAIL_CLOSED: {field_name!r} deve ser string hexadecimal SHA-256.")
    cleaned = value.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :]
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError(f"FAIL_CLOSED: {field_name!r} não é um SHA-256 válido: {value!r}.")


# ---------------------------------------------------------------------------
# Dataclasses dos 4 Domínios AGI em USF P7
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgiCognitionMemoryDomain:
    """Domínio 1: Cognição & Memória (ASM B1–B7, Dream-RSI, AACA, causal/contrafactual e `tau`)."""

    asm_invariants: Mapping[str, str]
    dream_rsi_state: str
    aaca_ledger_version: str
    causal_counterfactual_verified: bool
    tau_status: AgiTauStatus
    summary_pt_br: str

    def __post_init__(self) -> None:
        if not isinstance(self.asm_invariants, Mapping):
            raise ValueError("FAIL_CLOSED: asm_invariants deve ser um mapeamento B1..B7.")
        missing = [inv for inv in AGI_ASM_INVARIANTS if inv not in self.asm_invariants]
        extra = [inv for inv in self.asm_invariants if inv not in AGI_ASM_INVARIANTS]
        if missing or extra:
            raise ValueError(
                f"FAIL_CLOSED: invariantes ASM B1..B7 incompletos ou desconhecidos "
                f"(missing={missing}, extra={extra})."
            )
        _require_non_empty_str(self.dream_rsi_state, field_name="dream_rsi_state")
        _require_non_empty_str(self.aaca_ledger_version, field_name="aaca_ledger_version")
        _require_non_empty_str(self.summary_pt_br, field_name="summary_pt_br")
        if not isinstance(self.tau_status, AgiTauStatus):
            raise ValueError(f"FAIL_CLOSED: tau_status inválido: {self.tau_status!r}.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o domínio Cognição & Memória em dicionário JSON determinístico."""
        return {
            "asm_invariants": {inv: str(self.asm_invariants[inv]) for inv in AGI_ASM_INVARIANTS},
            "dream_rsi_state": self.dream_rsi_state,
            "aaca_ledger_version": self.aaca_ledger_version,
            "causal_counterfactual_verified": bool(self.causal_counterfactual_verified),
            "tau_status": self.tau_status.value,
            "summary_pt_br": self.summary_pt_br,
        }


@dataclass(frozen=True)
class AgiExecutionContainmentDomain:
    """Domínio 2: Execução & Contenção Fail-Closed (ActionGate G1–G4, SafetyPlane, Kill-Switch)."""

    action_gates_status: Mapping[str, str]
    safety_plane_veto_active: bool
    consent_scope_required: bool
    containment_gate_state: str
    interrupt_authority_armed: bool
    rollback_manager_ready: bool
    kill_switch_state: str
    fallback_verdict: str
    summary_pt_br: str

    def __post_init__(self) -> None:
        if not isinstance(self.action_gates_status, Mapping):
            raise ValueError("FAIL_CLOSED: action_gates_status deve ser um mapeamento G1..G4.")
        missing = [g for g in AGI_ACTION_GATES if g not in self.action_gates_status]
        extra = [g for g in self.action_gates_status if g not in AGI_ACTION_GATES]
        if missing or extra:
            raise ValueError(
                f"FAIL_CLOSED: portões ActionGate G1..G4 inválidos (missing={missing}, extra={extra})."
            )
        if self.fallback_verdict != AgiActionVerdict.REJECTED_INDETERMINATE.value:
            raise ValueError(
                "FAIL_CLOSED: fallback_verdict de execução deve permanecer REJECTED_INDETERMINATE."
            )
        _require_non_empty_str(self.containment_gate_state, field_name="containment_gate_state")
        _require_non_empty_str(self.kill_switch_state, field_name="kill_switch_state")
        _require_non_empty_str(self.summary_pt_br, field_name="summary_pt_br")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o domínio Execução & Contenção em dicionário JSON determinístico."""
        return {
            "action_gates_status": {g: str(self.action_gates_status[g]) for g in AGI_ACTION_GATES},
            "safety_plane_veto_active": bool(self.safety_plane_veto_active),
            "consent_scope_required": bool(self.consent_scope_required),
            "containment_gate_state": self.containment_gate_state,
            "interrupt_authority_armed": bool(self.interrupt_authority_armed),
            "rollback_manager_ready": bool(self.rollback_manager_ready),
            "kill_switch_state": self.kill_switch_state,
            "fallback_verdict": self.fallback_verdict,
            "summary_pt_br": self.summary_pt_br,
        }


@dataclass(frozen=True)
class AgiEvalFormalProofsDomain:
    """Domínio 3: Avaliação F1–F6, Calibração ECE/Brier/`HOLD` e Provas Formais Lean 4 / WASM."""

    agi_def_id: str
    eval_axes_f1_f6: Mapping[str, str]
    calibration_ece: float | None
    calibration_brier: float | None
    calibration_tau_status: AgiTauStatus
    lean4_verified_count: int
    wasm_parity_verified: bool
    inv_arkhe_traceability: tuple[str, ...]
    summary_pt_br: str

    def __post_init__(self) -> None:
        _require_non_empty_str(self.agi_def_id, field_name="agi_def_id")
        if not isinstance(self.eval_axes_f1_f6, Mapping):
            raise ValueError("FAIL_CLOSED: eval_axes_f1_f6 deve ser um mapeamento F1..F6.")
        missing = [ax for ax in AGI_EVAL_AXES if ax not in self.eval_axes_f1_f6]
        extra = [ax for ax in self.eval_axes_f1_f6 if ax not in AGI_EVAL_AXES]
        if missing or extra:
            raise ValueError(
                f"FAIL_CLOSED: eixos F1..F6 inválidos (missing={missing}, extra={extra})."
            )
        _require_finite_unit_interval(self.calibration_ece, field_name="calibration_ece")
        _require_finite_unit_interval(self.calibration_brier, field_name="calibration_brier")
        if not isinstance(self.calibration_tau_status, AgiTauStatus):
            raise ValueError(
                f"FAIL_CLOSED: calibration_tau_status inválido: {self.calibration_tau_status!r}."
            )
        if isinstance(self.lean4_verified_count, bool) or self.lean4_verified_count < 0:
            raise ValueError("FAIL_CLOSED: lean4_verified_count deve ser inteiro >= 0.")
        if tuple(self.inv_arkhe_traceability) != AGI_INV_ARKHE_IDS:
            raise ValueError(
                "FAIL_CLOSED: rastreabilidade constitucional deve cobrir exatamente INV-ARKHE-01..18."
            )
        _require_non_empty_str(self.summary_pt_br, field_name="summary_pt_br")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o domínio Avaliação F1–F6 & Provas Formais em dicionário JSON determinístico."""
        return {
            "agi_def_id": self.agi_def_id,
            "eval_axes_f1_f6": {ax: str(self.eval_axes_f1_f6[ax]) for ax in AGI_EVAL_AXES},
            "calibration_ece": self.calibration_ece,
            "calibration_brier": self.calibration_brier,
            "calibration_tau_status": self.calibration_tau_status.value,
            "lean4_verified_count": int(self.lean4_verified_count),
            "wasm_parity_verified": bool(self.wasm_parity_verified),
            "inv_arkhe_traceability": list(self.inv_arkhe_traceability),
            "summary_pt_br": self.summary_pt_br,
        }


@dataclass(frozen=True)
class AgiGovernanceFederationDomain:
    """Domínio 4: Governança ASI L7–L10, ModelRegistry (`pin`/`promote`/`resolve`), Seam S6–S7 e Juno."""

    governance_levels: tuple[str, ...]
    seams_active: tuple[str, ...]
    model_registry_operations: tuple[str, ...]
    authority_token_seam_s7_valid: bool
    agievm_replay_deterministic: bool
    juno_receipt_anchor_verified: bool
    summary_pt_br: str

    def __post_init__(self) -> None:
        if tuple(self.governance_levels) != AGI_ASI_GOVERNANCE_LEVELS:
            raise ValueError("FAIL_CLOSED: governance_levels deve cobrir L7..L10.")
        if tuple(self.seams_active) != AGI_SEAMS:
            raise ValueError("FAIL_CLOSED: seams_active deve cobrir S6 e S7.")
        if tuple(self.model_registry_operations) != AGI_MODEL_REGISTRY_OPERATIONS:
            raise ValueError(
                "FAIL_CLOSED: model_registry_operations deve cobrir ('pin', 'promote', 'resolve')."
            )
        _require_non_empty_str(self.summary_pt_br, field_name="summary_pt_br")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o domínio Governança ASI & Federação em dicionário JSON determinístico."""
        return {
            "governance_levels": list(self.governance_levels),
            "seams_active": list(self.seams_active),
            "model_registry_operations": list(self.model_registry_operations),
            "authority_token_seam_s7_valid": bool(self.authority_token_seam_s7_valid),
            "agievm_replay_deterministic": bool(self.agievm_replay_deterministic),
            "juno_receipt_anchor_verified": bool(self.juno_receipt_anchor_verified),
            "summary_pt_br": self.summary_pt_br,
        }


@dataclass(frozen=True)
class UsfP7AgiSnapshot:
    """Snapshot fechado e selado por RFC 8785 JCS SHA-256 dos 4 domínios AGI em USF P7."""

    schema_version: str
    canonicalization: str
    base_snapshot_sha256: str
    freeze_authorized: bool
    freeze_gate_status: str
    ui_security_authority: str
    ui_security_authority_label: str
    policy_authority: str
    original_rc4_source_127ed848: str
    normative_gates: Mapping[str, str]
    cognition_memory: AgiCognitionMemoryDomain
    execution_containment: AgiExecutionContainmentDomain
    eval_formal_proofs: AgiEvalFormalProofsDomain
    governance_federation: AgiGovernanceFederationDomain
    jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido no snapshot AGI USF P7: {self.schema_version!r}."
            )
        if self.canonicalization != USF_P7_AGI_CANONICALIZATION:
            raise ValueError(
                f"FAIL_CLOSED: canonicalization inválida: {self.canonicalization!r} "
                f"(esperado {USF_P7_AGI_CANONICALIZATION!r})."
            )
        if (
            self.freeze_authorized is not False
            or self.freeze_gate_status != USF_P7_AGI_FREEZE_GATE_STATUS
        ):
            raise ValueError("FAIL_CLOSED: Freeze Gate deve permanecer NOT_AUTHORIZED.")
        if (
            self.ui_security_authority != USF_P7_AGI_UI_SECURITY_AUTHORITY
            or self.ui_security_authority_label != USF_P7_AGI_UI_SECURITY_AUTHORITY_LABEL
        ):
            raise ValueError(
                "FAIL_CLOSED: ui_security_authority deve permanecer NONE (Sem autoridade de segurança)."
            )
        if self.policy_authority != USF_P7_AGI_POLICY_AUTHORITY:
            raise ValueError(
                f"FAIL_CLOSED: policy_authority deve permanecer {USF_P7_AGI_POLICY_AUTHORITY!r}."
            )
        if self.original_rc4_source_127ed848 != USF_P7_AGI_RC4_STATUS_VALUE:
            raise ValueError(
                "FAIL_CLOSED: ORIGINAL_RC4_SOURCE_127ED848 deve permanecer NOT_RECOVERED."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(self.base_snapshot_sha256, field_name="base_snapshot_sha256")
        _require_sha256_hex64(self.jcs_sha256, field_name="jcs_sha256")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot AGI USF P7 em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "canonicalization": self.canonicalization,
            "base_snapshot_sha256": self.base_snapshot_sha256,
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "ui_security_authority": self.ui_security_authority,
            "ui_security_authority_label": self.ui_security_authority_label,
            "policy_authority": self.policy_authority,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
            "normative_gates": dict(self.normative_gates),
            "cognition_memory": self.cognition_memory.to_dict(),
            "execution_containment": self.execution_containment.to_dict(),
            "eval_formal_proofs": self.eval_formal_proofs.to_dict(),
            "governance_federation": self.governance_federation.to_dict(),
            "jcs_sha256": self.jcs_sha256,
        }


# ---------------------------------------------------------------------------
# Dataclasses dos 4 Modais Operacionais do USF P7 Studio
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgiActionDispatchRequest:
    """Payload de entrada do Modal 1: Despacho de Ação AGI (G1–G4 / SafetyPlane / LGPD)."""

    action_id: str
    execution_id: str
    action_scope: str
    safety_budget_cost: int
    safety_budget_remaining: int
    lgpd_consent_scope: str
    required_consent_scope: str
    safety_veto_triggered: bool = False
    gate_g1_passed: bool = False
    gate_g2_passed: bool = False
    gate_g3_passed: bool = False
    gate_g4_passed: bool = False
    requires_freeze_release: bool = False
    freeze_authorized_override: bool = False


@dataclass(frozen=True)
class AgiActionDispatchVerdict:
    """Veredito estruturado do Modal 1 com recibo RFC 8785 JCS SHA-256."""

    schema_version: str
    action_id: str
    execution_id: str
    action_scope: str
    verdict: AgiActionVerdict
    allowed: bool
    failed_gates: tuple[str, ...]
    reason_code: str
    reason_pt_br: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_AGI_DISPATCH_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido no despacho AGI: {self.schema_version!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(self.receipt_jcs_sha256, field_name="receipt_jcs_sha256")
        if self.allowed and self.verdict is not AgiActionVerdict.ALLOWED:
            raise ValueError("FAIL_CLOSED: allowed=True exige verdict=ALLOWED.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de despacho em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "action_id": self.action_id,
            "execution_id": self.execution_id,
            "action_scope": self.action_scope,
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "failed_gates": list(self.failed_gates),
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


@dataclass(frozen=True)
class AgiContainmentCommandRequest:
    """Payload de entrada do Modal 2: Contenção Fail-Closed, Kill-Switch, Seam S7 e Rollback."""

    command_id: str
    execution_id: str
    target: AgiContainmentTarget | str
    reason_pt_br: str
    operator_id: str
    seam_s7_token_id: str | None = None
    preserve_worm_lock: bool = True


@dataclass(frozen=True)
class AgiContainmentCommandVerdict:
    """Veredito estruturado do Modal 2 com preservação explícita da trilha WORM."""

    schema_version: str
    command_id: str
    execution_id: str
    target: str
    verdict: AgiContainmentVerdict
    applied: bool
    worm_receipt_id: str | None
    worm_digest: str | None
    stateful_graph_worm_preserved: bool
    effect_ledger_worm_preserved: bool
    reason_code: str
    reason_pt_br: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_AGI_CONTAINMENT_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido na contenção AGI: {self.schema_version!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(self.receipt_jcs_sha256, field_name="receipt_jcs_sha256")
        if self.applied and (
            not self.stateful_graph_worm_preserved or not self.effect_ledger_worm_preserved
        ):
            raise ValueError(
                "FAIL_CLOSED: transição de contenção nunca pode desabilitar bloqueio WORM."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de contenção em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "command_id": self.command_id,
            "execution_id": self.execution_id,
            "target": self.target,
            "verdict": self.verdict.value,
            "applied": self.applied,
            "worm_receipt_id": self.worm_receipt_id,
            "worm_digest": self.worm_digest,
            "stateful_graph_worm_preserved": self.stateful_graph_worm_preserved,
            "effect_ledger_worm_preserved": self.effect_ledger_worm_preserved,
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


@dataclass(frozen=True)
class AgiEvidenceInspectionVerdict:
    """Veredito estruturado do Modal 3: Inspeção JCS SHA-256, TTL ns e disciplina `tau`."""

    schema_version: str
    tau_status: AgiTauStatus
    verified: bool
    bundle_schema_version: str | None
    expected_jcs_sha256: str | None
    computed_jcs_sha256: str | None
    age_ns: int | None
    ttl_ns: int | None
    reason_code: str
    reason_pt_br: str
    normative_gates: Mapping[str, str]
    inspection_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_AGI_EVIDENCE_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido na inspeção de evidência: {self.schema_version!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(self.inspection_jcs_sha256, field_name="inspection_jcs_sha256")
        if self.verified and self.tau_status is not AgiTauStatus.VERIFIED:
            raise ValueError("FAIL_CLOSED: verified=True exige tau_status=VERIFIED.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de inspeção de evidência em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "tau_status": self.tau_status.value,
            "verified": self.verified,
            "bundle_schema_version": self.bundle_schema_version,
            "expected_jcs_sha256": self.expected_jcs_sha256,
            "computed_jcs_sha256": self.computed_jcs_sha256,
            "age_ns": self.age_ns,
            "ttl_ns": self.ttl_ns,
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
            "normative_gates": dict(self.normative_gates),
            "inspection_jcs_sha256": self.inspection_jcs_sha256,
        }


@dataclass(frozen=True)
class ModelRegistryPromotionRequest:
    """Payload de entrada do Modal 4: Promoção, Pin ou Resolução no `ModelRegistry`."""

    model_id: str
    model_version: str
    operation: ModelRegistryOperation | str
    acal_ablation_passed: bool = False
    calibration_ece: float | None = None
    calibration_brier: float | None = None
    max_ece: float = 0.05
    max_brier: float = 0.15
    tau_status: AgiTauStatus = AgiTauStatus.HOLD
    seam_s7_authority_token_valid: bool = False
    freeze_gate_override_requested: bool = False


@dataclass(frozen=True)
class ModelRegistryPromotionVerdict:
    """Veredito estruturado do Modal 4 com recibo RFC 8785 JCS SHA-256."""

    schema_version: str
    model_id: str
    model_version: str
    operation: str
    verdict: ModelRegistryVerdict
    approved: bool
    blocking_reasons_pt_br: tuple[str, ...]
    reason_code: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_AGI_PROMOTION_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido na promoção ModelRegistry: {self.schema_version!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(self.receipt_jcs_sha256, field_name="receipt_jcs_sha256")
        if self.approved and self.verdict is not ModelRegistryVerdict.ALLOWED_READ_ONLY_RESOLVE:
            raise ValueError(
                "FAIL_CLOSED: sob Freeze Gate NOT_AUTHORIZED apenas RESOLVE somente-leitura pode ser aprovado."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de promoção do ModelRegistry em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "operation": self.operation,
            "verdict": self.verdict.value,
            "approved": self.approved,
            "blocking_reasons_pt_br": list(self.blocking_reasons_pt_br),
            "reason_code": self.reason_code,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


# ---------------------------------------------------------------------------
# Protocolo Estrutural da AGI em USF P7 Studio
# ---------------------------------------------------------------------------


@runtime_checkable
class UsfP7AgiStudioPort(Protocol):
    """Interface estrutural canônica dos 4 domínios e 4 modais da AGI em USF P7 Studio."""

    def export_agi_snapshot(
        self,
        *,
        tau_status: AgiTauStatus = AgiTauStatus.HOLD,
        now_utc: str | None = None,
    ) -> UsfP7AgiSnapshot:
        """Exporta snapshot fechado dos 4 domínios AGI selado por RFC 8785 JCS SHA-256."""
        ...

    def evaluate_agi_action_dispatch(
        self, request: AgiActionDispatchRequest
    ) -> AgiActionDispatchVerdict:
        """Avalia despacho de ação AGI (G1–G4, SafetyPlane, LGPD e Freeze Gate)."""
        ...

    def evaluate_agi_containment_command(
        self,
        request: AgiContainmentCommandRequest,
        *,
        worm_trail_path: Path | None = None,
    ) -> AgiContainmentCommandVerdict:
        """Avalia e registra transição fail-closed de contenção preservando bloqueio WORM."""
        ...

    def inspect_agi_evidence_bundle(
        self,
        bundle: Mapping[str, Any] | str | bytes | Path | None,
        *,
        now_ns: int | None = None,
    ) -> AgiEvidenceInspectionVerdict:
        """Inspeciona bundle de evidência AGI com `strict_json_loads`, JCS SHA-256 e TTL ns."""
        ...

    def evaluate_model_registry_promotion(
        self, request: ModelRegistryPromotionRequest
    ) -> ModelRegistryPromotionVerdict:
        """Avalia operação `pin`/`promote`/`resolve` no `ModelRegistry` em modo fail-closed."""
        ...


__all__ = [
    "AGI_ACTION_GATES",
    "AGI_ASI_GOVERNANCE_LEVELS",
    "AGI_ASM_INVARIANTS",
    "AGI_EVAL_AXES",
    "AGI_INV_ARKHE_IDS",
    "AGI_MODEL_REGISTRY_OPERATIONS",
    "AGI_SEAMS",
    "USF_P7_AGI_AUTHORITY_NOTICE",
    "USF_P7_AGI_CANONICALIZATION",
    "USF_P7_AGI_CONTAINMENT_SCHEMA_VERSION",
    "USF_P7_AGI_DISPATCH_SCHEMA_VERSION",
    "USF_P7_AGI_EVIDENCE_BUNDLE_REQUIRED_KEYS",
    "USF_P7_AGI_EVIDENCE_SCHEMA_VERSION",
    "USF_P7_AGI_FREEZE_GATE",
    "USF_P7_AGI_FREEZE_GATE_STATUS",
    "USF_P7_AGI_NORMATIVE_GATES_CANONICAL",
    "USF_P7_AGI_POLICY_AUTHORITY",
    "USF_P7_AGI_PROMOTION_SCHEMA_VERSION",
    "USF_P7_AGI_RC4_STATUS_NOTICE",
    "USF_P7_AGI_RC4_STATUS_VALUE",
    "USF_P7_AGI_SNAPSHOT_ALLOWED_KEYS",
    "USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION",
    "USF_P7_AGI_UI_SECURITY_AUTHORITY",
    "USF_P7_AGI_UI_SECURITY_AUTHORITY_LABEL",
    "AgiActionDispatchRequest",
    "AgiActionDispatchVerdict",
    "AgiActionVerdict",
    "AgiCognitionMemoryDomain",
    "AgiContainmentCommandRequest",
    "AgiContainmentCommandVerdict",
    "AgiContainmentTarget",
    "AgiContainmentVerdict",
    "AgiEvalFormalProofsDomain",
    "AgiEvidenceInspectionVerdict",
    "AgiExecutionContainmentDomain",
    "AgiGovernanceFederationDomain",
    "AgiTauStatus",
    "ModelRegistryOperation",
    "ModelRegistryPromotionRequest",
    "ModelRegistryPromotionVerdict",
    "ModelRegistryVerdict",
    "UsfP7AgiSnapshot",
    "UsfP7AgiStudioPort",
]
