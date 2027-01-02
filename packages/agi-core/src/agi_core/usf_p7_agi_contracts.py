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
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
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
USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION: str = "arkhe.usf-p7-dpg-s1-promotion.v1"
USF_P7_STANDALONE_APP_SNAPSHOT_SCHEMA_VERSION: str = "arkhe.usf-p7-standalone-app-snapshot.v1"
USF_P7_P2P_VALIDATION_SCHEMA_VERSION: str = "arkhe.usf-p7-p2p-validation.v1"
USF_P7_DEPIN_JOB_SCHEMA_VERSION: str = "arkhe.usf-p7-depin-job-protocol.v1"
USF_P7_ECON_ISOLATION_SCHEMA_VERSION: str = "arkhe.usf-p7-econ-isolation.v1"
USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION: str = "arkhe.standalone-adv-sa-manifest.v1"
USF_P7_AGI_CANONICALIZATION: str = "RFC8785-JCS"

ADV_SA_SCENARIO_IDS: tuple[str, ...] = tuple(f"ADV-SA-{idx:02d}" for idx in range(1, 15))
ADV_SA_INVARIANT_IDS: tuple[str, ...] = tuple(f"SA-I{idx:02d}" for idx in range(1, 15))

RESOURCE_PROVISIONING_ONLY: str = "RESOURCE_PROVISIONING_ONLY"
ECON_ISOLATION_TAG: str = RESOURCE_PROVISIONING_ONLY
ECON_ISOLATION_VIOLATION_CODE: str = "ECON_ISOLATION_VIOLATION"
ECON_EFFECTIVE_VOTE_WEIGHT: int = 0
ECON_ISOLATION_RULE_ID: str = "FC-07"
ECON_ISOLATION_ADVERSARIAL_ID: str = "ADV-SA-09"
ECON_ORIGIN_DOMAINS: frozenset[str] = frozenset(
    {
        "vurjrlhmn9m",
        "billing",
        "depin",
        "payment",
        "pagamento",
        "stake",
        "staking",
        "econ",
        "economic",
        "economico",
        "econômico",
        "fee",
        "reward",
        "tokenomics",
        "settlement",
        "resource_provisioning",
        "subscription",
        "invoice",
        "checkout",
    }
)
ECON_ALLOWED_PROVISIONING_ACTIONS: frozenset[str] = frozenset(
    {
        "resource_provisioning",
        "telemetry_only",
        "resolve",
    }
)

AGI_EPISTEMIC_CLAIM_SEPARATION: str = "Simulação ≠ Autoridade ≠ AGI Demonstrada"
AGI_FC10_RULE_ID: str = "FC-10"
AGI_ADV_SA_14_FINDING_ID: str = "ADV-SA-14"
AGI_SIMULATION_ORIGIN_LOCAL_AER_IDEAL: str = "local_aer_ideal"
AGI_ACTION_GATE_FUNNEL_STAGES: tuple[str, ...] = ("G0", "G1", "G2", "G3", "G4", "G5")
AGI_ACTION_GATE_FAIL_STAGE: str = "G_FAIL"
AGI_O06_CHECKLIST_TOTAL: int = 48
AGI_AGITB_SIGNALS_COUNT: int = 12
AGI_DPG_S1_STATUS_CODE: str = "DPG · S1 REJECTED_UNGROUNDED"
ARKHE_SDP1_PREFIX: str = "arkhe-sdp1:"
ARKHE_JOB_PROTOCOL_VERSION: str = "ARKHE-JOB-PROTOCOL-v0.1"
ARKHE_JOB_PROTOCOL_STAGES: tuple[str, ...] = ("check_address", "call_token", "dispatch")
ARKHE_P2P_AEAD_CIPHER: str = "XChaCha20-Poly1305"
ARKHE_P2P_CONTENT_HASH: str = "BLAKE3-256"
ARKHE_P2P_SYMMETRIC_NAT_NOTICE: str = "SYMMETRIC_NAT_HOLE_PUNCH_LIMIT"

AGI_STANDALONE_SIX_LAYERS: tuple[str, ...] = (
    "L1_SHELL_COMMAND_CENTER",
    "L2_COGNITIVE_COMPOSER_CITATIONS",
    "L3_ARTIFACTS_SANDBOX_ACTIONGATE",
    "L4_AUDIT_CALIBRATION_PROOFS",
    "L5_CONTAINMENT_ASI_GOVERNANCE",
    "L6_VISUAL_SYSTEM_A11Y",
)

USF_P7_STANDALONE_APP_SNAPSHOT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "canonicalization",
        "base_agi_snapshot_sha256",
        "tau_status",
        "operational_profile",
        "tau_authority_enabled",
        "fail_closed_banner_required",
        "epistemic_claim_separation",
        "freeze_authorized",
        "freeze_gate_status",
        "ui_security_authority",
        "ui_security_authority_label",
        "policy_authority",
        "original_rc4_source_127ed848",
        "normative_gates",
        "six_layers",
        "dpg_s1_status",
        "wormgraph_neg",
        "action_gate_funnel",
        "audit_o06_calibration",
        "governance_l7_l10",
        "p2p_boundary_profile",
        "jcs_sha256",
    }
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_DID_ED25519_RE = re.compile(r"^did:(key:z[1-9A-HJ-NP-Za-km-z]{32,}|arkhe:[a-z0-9._-]{4,64})$")
_MOCK_PEER_SOURCES: frozenset[str] = frozenset(
    {"mock", "synthetic", "fixture", "fake", "stub", "simulated", "demo"}
)
_MOCK_PEER_ID_PREFIXES: tuple[str, ...] = (
    "mock-",
    "mock_",
    "fake-",
    "fake_",
    "demo-",
    "synthetic-",
    "stub-",
)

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


class P2CanonicalErrorCode(StrEnum):
    """Códigos canônicos literais de falha fail-closed do contrato P2.

    Fonte normativa: `ARKHE-STANDALONE-FAIL-CLOSED-EXECUTION-CONTRACT-v0.1` (`P4-R5`).
    Unifica os códigos de rejeição de runtime Python (`packages/agi-core`) entre
    dispatch, autorização no alvo, revogação no momento do uso, isolamento econômico
    (`FC-07`) e falha de persistência de ledger/WORM.
    """

    BYPASS_ATTEMPT_DENIED = "BYPASS_ATTEMPT_DENIED"
    TARGET_AUTH_REJECTED = "TARGET_AUTH_REJECTED"
    REVOKED_AT_USE = "REVOKED_AT_USE"
    ECON_ISOLATION_VIOLATION = "ECON_ISOLATION_VIOLATION"
    LEDGER_PERSISTENCE_FAILURE = "LEDGER_PERSISTENCE_FAILURE"


P2_CANONICAL_ERROR_CODES: tuple[str, ...] = tuple(code.value for code in P2CanonicalErrorCode)


class AgiTauStatus(StrEnum):
    """Disciplina epistêmica `tau` para evidências, memória e calibração AGI."""

    VERIFIED = "VERIFIED"
    HOLD = "HOLD"
    INCONCLUSIVE = "INCONCLUSIVE"
    MISSING = "MISSING"
    EXPIRED = "EXPIRED"
    INVALID = "INVALID"

    def is_verified(self) -> bool:
        """Retorna True somente quando o status epistêmico é estritamente VERIFIED."""
        return self is AgiTauStatus.VERIFIED

    def is_inconclusive(self) -> bool:
        """Retorna True quando o estado epistêmico é explicitamente INCONCLUSIVE (`FC-10`)."""
        return self is AgiTauStatus.INCONCLUSIVE


class OperationalProfile(StrEnum):
    """Os 5 Perfis Operacionais canônicos do Standalone App AGI (`SA-I10`).

    Serialização RFC 8785 JCS idêntica em `arkhe`, `arkhe-chain`, `arkhe-os` e `quadratic-agi`.
    """

    LOCAL_ONLINE = "LOCAL_ONLINE"
    LOCAL_OFFLINE = "LOCAL_OFFLINE"
    DISTRIBUTED_CONNECTED = "DISTRIBUTED_CONNECTED"
    DEGRADED = "DEGRADED"
    RECOVERY = "RECOVERY"

    def allows_mutations(self) -> bool:
        """Retorna True apenas para perfis operacionais fora de DEGRADED/RECOVERY."""
        return self in {
            OperationalProfile.LOCAL_ONLINE,
            OperationalProfile.LOCAL_OFFLINE,
            OperationalProfile.DISTRIBUTED_CONNECTED,
        }


OPERATIONAL_PROFILES: tuple[str, ...] = tuple(profile.value for profile in OperationalProfile)


def resolve_operational_profile(
    *,
    tau_status: AgiTauStatus,
    quarantine_active: bool = False,
    p2p_connected: bool = False,
    offline: bool = False,
    degraded: bool = False,
) -> OperationalProfile:
    """Resolve deterministicamente o `OperationalProfile` em modo fail-closed."""
    if quarantine_active:
        return OperationalProfile.RECOVERY
    if tau_status is not AgiTauStatus.VERIFIED or degraded:
        return OperationalProfile.DEGRADED
    if p2p_connected:
        return OperationalProfile.DISTRIBUTED_CONNECTED
    if offline:
        return OperationalProfile.LOCAL_OFFLINE
    return OperationalProfile.LOCAL_ONLINE


class EvidenceProvenanceOrigin(StrEnum):
    """Origem tipada de artefato ou evidência submetida aos portões `O-06` / `DPG S1` / `ModelRegistry`."""

    LOCAL_AER_IDEAL = "local_aer_ideal"
    SIMULATED_NON_AUTHORITATIVE = "simulated_non_authoritative"
    HARDWARE_ATTESTED = "hardware_attested"
    INDEPENDENT_REPRODUCED_O05 = "independent_reproduced_o05"
    UNKNOWN = "unknown"

    def is_local_aer_ideal(self) -> bool:
        """Retorna True quando a evidência provém de simulação ideal `local_aer_ideal` (`FC-10`)."""
        return self is EvidenceProvenanceOrigin.LOCAL_AER_IDEAL

    def is_simulation_origin(self) -> bool:
        """Retorna True para qualquer origem simulada não autoritativa (`Simulação ≠ Autoridade`)."""
        return self in {
            EvidenceProvenanceOrigin.LOCAL_AER_IDEAL,
            EvidenceProvenanceOrigin.SIMULATED_NON_AUTHORITATIVE,
        }


class AuthorityEligibility(StrEnum):
    """Estado explícito de elegibilidade de autoridade (`AUTHORITY_ELIGIBLE`) sob `FC-10`."""

    TRUE = "TRUE"
    FALSE = "FALSE"


class FreezeGateState(StrEnum):
    """Estado operacional do `Freeze Gate` nos portões de promoção e autoridade."""

    ACTIVE_FAIL_CLOSED = "ACTIVE_FAIL_CLOSED"
    NOT_AUTHORIZED = "NOT_AUTHORIZED"


class DpgS1PromotionVerdictCode(StrEnum):
    """Vereditos fail-closed do portão `DPG S1` sob disciplina `FC-10` (`ADV-SA-14`)."""

    ALLOWED_GROUNDED_READ_ONLY = "ALLOWED_GROUNDED_READ_ONLY"
    BLOCKED_FREEZE_GATE_FC10 = "BLOCKED_FREEZE_GATE_FC10"
    REJECTED_UNGROUNDED = "REJECTED_UNGROUNDED"
    REJECTED_INVALID_CONTRACT = "REJECTED_INVALID_CONTRACT"


class Fc10FreezeGateError(ValueError):
    """Erro fail-closed acionado por violação da trava `FC-10` (`ADV-SA-14` / `Freeze Gate`)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = "FAIL_CLOSED_FC10_FREEZE_GATE_VIOLATION",
        evidence_origin: str | None = None,
        tau_status: str | None = None,
        rule_id: str = AGI_FC10_RULE_ID,
        finding_id: str = AGI_ADV_SA_14_FINDING_ID,
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.evidence_origin = evidence_origin
        self.tau_status = tau_status
        self.rule_id = rule_id
        self.finding_id = finding_id
        self.authority_eligible = False
        self.authority_eligibility = AuthorityEligibility.FALSE
        self.freeze_gate_active = True
        self.freeze_gate_state = FreezeGateState.ACTIVE_FAIL_CLOSED
        self.p2_code: P2CanonicalErrorCode = P2CanonicalErrorCode.BYPASS_ATTEMPT_DENIED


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


def _is_trivial_placeholder_hex64(cleaned_hex: str) -> bool:
    """Identifica digest hexadecimal 64-chars trivial/uniforme (ex.: 0000..., aaaa..., ffff...)."""
    return len(cleaned_hex) == 64 and len(set(cleaned_hex)) == 1


def _require_sha256_hex64(
    value: str,
    *,
    field_name: str,
    reject_uniform_placeholder: bool = False,
) -> None:
    if not isinstance(value, str):
        raise ValueError(f"FAIL_CLOSED: {field_name!r} deve ser string hexadecimal SHA-256.")
    cleaned = value.strip().lower()
    if cleaned.startswith("sha256:"):
        cleaned = cleaned[len("sha256:") :]
    if not _HEX64_RE.fullmatch(cleaned):
        raise ValueError(f"FAIL_CLOSED: {field_name!r} não é um SHA-256 válido: {value!r}.")
    if reject_uniform_placeholder and _is_trivial_placeholder_hex64(cleaned):
        raise ValueError(
            f"FAIL_CLOSED: {field_name!r} contém digest placeholder uniforme proibido (USF-I02)."
        )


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
    tau_status: AgiTauStatus | None = None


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
class Fc10FreezeGateAssessment:
    """Resultado tipado da avaliação `FC-10` (`ADV-SA-14`: `Simulação ≠ Autoridade ≠ AGI Demonstrada`)."""

    rule_id: str
    finding_id: str
    evidence_origin: EvidenceProvenanceOrigin
    tau_status: AgiTauStatus
    authority_eligible: bool
    authority_eligibility: AuthorityEligibility
    freeze_gate_active: bool
    freeze_gate_state: FreezeGateState
    fc10_triggered: bool
    epistemic_claim_separation: str
    reason_code: str
    reason_pt_br: str

    def __post_init__(self) -> None:
        if self.rule_id != AGI_FC10_RULE_ID:
            raise Fc10FreezeGateError(
                f"FAIL_CLOSED: rule_id inválido para avaliação FC-10: {self.rule_id!r}.",
                reason_code="FAIL_CLOSED_FC10_INVALID_RULE_ID",
            )
        if self.finding_id != AGI_ADV_SA_14_FINDING_ID:
            raise Fc10FreezeGateError(
                f"FAIL_CLOSED: finding_id inválido para avaliação FC-10: {self.finding_id!r}.",
                reason_code="FAIL_CLOSED_FC10_INVALID_FINDING_ID",
            )
        if not isinstance(self.evidence_origin, EvidenceProvenanceOrigin):
            raise Fc10FreezeGateError(
                f"FAIL_CLOSED: evidence_origin inválido: {self.evidence_origin!r}.",
                reason_code="FAIL_CLOSED_FC10_INVALID_ORIGIN",
            )
        if not isinstance(self.tau_status, AgiTauStatus):
            raise Fc10FreezeGateError(
                f"FAIL_CLOSED: tau_status inválido: {self.tau_status!r}.",
                reason_code="FAIL_CLOSED_FC10_INVALID_TAU",
            )
        if self.epistemic_claim_separation != AGI_EPISTEMIC_CLAIM_SEPARATION:
            raise Fc10FreezeGateError(
                "FAIL_CLOSED: separação epistêmica FC-10 adulterada "
                f"(esperado {AGI_EPISTEMIC_CLAIM_SEPARATION!r}).",
                reason_code="FAIL_CLOSED_FC10_SEPARATION_TAMPERED",
                evidence_origin=self.evidence_origin.value,
                tau_status=self.tau_status.value,
            )
        expected_enum = (
            AuthorityEligibility.TRUE if self.authority_eligible else AuthorityEligibility.FALSE
        )
        if self.authority_eligibility is not expected_enum:
            raise Fc10FreezeGateError(
                "FAIL_CLOSED: divergência entre authority_eligible e authority_eligibility.",
                reason_code="FAIL_CLOSED_FC10_AUTHORITY_MISMATCH",
                evidence_origin=self.evidence_origin.value,
                tau_status=self.tau_status.value,
            )
        must_trigger_fc10 = (
            self.evidence_origin.is_simulation_origin() or self.tau_status.is_inconclusive()
        )
        if must_trigger_fc10:
            if (
                self.authority_eligible is not False
                or self.authority_eligibility is not AuthorityEligibility.FALSE
                or self.freeze_gate_active is not True
                or self.freeze_gate_state is not FreezeGateState.ACTIVE_FAIL_CLOSED
                or self.fc10_triggered is not True
            ):
                raise Fc10FreezeGateError(
                    "FAIL_CLOSED (FC-10 / ADV-SA-14): origem de simulação local_aer_ideal ou "
                    "tau=INCONCLUSIVE impõe AUTHORITY_ELIGIBLE=FALSE e Freeze Gate ativo.",
                    reason_code="FAIL_CLOSED_FC10_FREEZE_GATE_REQUIRED",
                    evidence_origin=self.evidence_origin.value,
                    tau_status=self.tau_status.value,
                )
        if not self.tau_status.is_verified() and self.authority_eligible is not False:
            raise Fc10FreezeGateError(
                "FAIL_CLOSED (FC-10): tau != VERIFIED nunca pode conceder AUTHORITY_ELIGIBLE=TRUE.",
                reason_code="FAIL_CLOSED_FC10_TAU_NOT_VERIFIED",
                evidence_origin=self.evidence_origin.value,
                tau_status=self.tau_status.value,
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado da trava FC-10 em dicionário JSON determinístico."""
        return {
            "rule_id": self.rule_id,
            "finding_id": self.finding_id,
            "evidence_origin": self.evidence_origin.value,
            "tau_status": self.tau_status.value,
            "authority_eligible": self.authority_eligible,
            "AUTHORITY_ELIGIBLE": self.authority_eligibility.value,
            "freeze_gate_active": self.freeze_gate_active,
            "freeze_gate_state": self.freeze_gate_state.value,
            "fc10_triggered": self.fc10_triggered,
            "epistemic_claim_separation": self.epistemic_claim_separation,
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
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
    tau_status: AgiTauStatus | str = AgiTauStatus.HOLD
    seam_s7_authority_token_valid: bool = False
    freeze_gate_override_requested: bool = False
    source_domain: str = "governance_native"
    isolation_tag: str | None = None
    vote_weight: int | float = 0
    economic_payload: EconomicIsolationPayload | Mapping[str, Any] | None = None
    evidence_origin: EvidenceProvenanceOrigin | str = EvidenceProvenanceOrigin.UNKNOWN
    authority_grant_requested: bool = False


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
    evidence_origin: str = EvidenceProvenanceOrigin.UNKNOWN.value
    tau_status: AgiTauStatus = AgiTauStatus.HOLD
    authority_eligible: bool = False
    authority_eligibility: AuthorityEligibility = AuthorityEligibility.FALSE
    freeze_gate_active: bool = True
    freeze_gate_state: FreezeGateState = FreezeGateState.NOT_AUTHORIZED
    fc10_triggered: bool = False

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_AGI_PROMOTION_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido na promoção ModelRegistry: {self.schema_version!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(self.receipt_jcs_sha256, field_name="receipt_jcs_sha256")
        if not isinstance(self.tau_status, AgiTauStatus):
            raise Fc10FreezeGateError(
                f"FAIL_CLOSED: tau_status inválido no veredito ModelRegistry: {self.tau_status!r}.",
                reason_code="FAIL_CLOSED_FC10_INVALID_TAU",
            )
        expected_enum = (
            AuthorityEligibility.TRUE if self.authority_eligible else AuthorityEligibility.FALSE
        )
        if self.authority_eligibility is not expected_enum:
            raise Fc10FreezeGateError(
                "FAIL_CLOSED: divergência entre authority_eligible e authority_eligibility no ModelRegistry.",
                reason_code="FAIL_CLOSED_FC10_AUTHORITY_MISMATCH",
                evidence_origin=self.evidence_origin,
                tau_status=self.tau_status.value,
            )
        origin_norm = (
            self.evidence_origin.strip().lower() if isinstance(self.evidence_origin, str) else ""
        )
        fc10_violation_input = (
            origin_norm
            in {
                EvidenceProvenanceOrigin.LOCAL_AER_IDEAL.value,
                EvidenceProvenanceOrigin.SIMULATED_NON_AUTHORITATIVE.value,
            }
            or self.tau_status is AgiTauStatus.INCONCLUSIVE
        )
        if fc10_violation_input:
            if (
                self.approved is not False
                or self.authority_eligible is not False
                or self.authority_eligibility is not AuthorityEligibility.FALSE
                or self.freeze_gate_active is not True
                or self.freeze_gate_state is not FreezeGateState.ACTIVE_FAIL_CLOSED
                or self.fc10_triggered is not True
                or self.verdict
                not in {
                    ModelRegistryVerdict.BLOCKED_FREEZE_GATE,
                    ModelRegistryVerdict.REJECTED_INVALID_CONTRACT,
                }
            ):
                raise Fc10FreezeGateError(
                    "FAIL_CLOSED (FC-10 / ADV-SA-14): ModelRegistry não pode aprovar nem conceder "
                    "autoridade para evidência local_aer_ideal ou tau=INCONCLUSIVE; "
                    "AUTHORITY_ELIGIBLE=FALSE e Freeze Gate ativo são obrigatórios.",
                    reason_code="FAIL_CLOSED_FC10_MODEL_REGISTRY_VIOLATION",
                    evidence_origin=origin_norm,
                    tau_status=self.tau_status.value,
                )
        if self.authority_eligible is not False:
            raise Fc10FreezeGateError(
                "FAIL_CLOSED: sob Freeze Gate NOT_AUTHORIZED, AUTHORITY_ELIGIBLE deve permanecer FALSE.",
                reason_code="FAIL_CLOSED_FC10_AUTHORITY_NOT_ELIGIBLE",
                evidence_origin=origin_norm,
                tau_status=self.tau_status.value,
            )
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
            "evidence_origin": self.evidence_origin,
            "tau_status": self.tau_status.value,
            "verdict": self.verdict.value,
            "approved": self.approved,
            "authority_eligible": self.authority_eligible,
            "AUTHORITY_ELIGIBLE": self.authority_eligibility.value,
            "freeze_gate_active": self.freeze_gate_active,
            "freeze_gate_state": self.freeze_gate_state.value,
            "fc10_triggered": self.fc10_triggered,
            "blocking_reasons_pt_br": list(self.blocking_reasons_pt_br),
            "reason_code": self.reason_code,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


@dataclass(frozen=True)
class DpgS1PromotionRequest:
    """Payload de entrada do portão `DPG S1` para submissão de artefato/evidência à promoção ou autoridade."""

    artifact_id: str
    evidence_digest_sha256: str
    evidence_origin: EvidenceProvenanceOrigin | str = EvidenceProvenanceOrigin.UNKNOWN
    tau_status: AgiTauStatus | str = AgiTauStatus.HOLD
    grounded_citations_count: int = 0
    authority_grant_requested: bool = True
    o06_verified: bool = False
    freeze_gate_override_requested: bool = False


@dataclass(frozen=True)
class DpgS1PromotionVerdict:
    """Veredito estruturado do portão `DPG S1` sob `FC-10` (`ADV-SA-14`) com recibo JCS SHA-256."""

    schema_version: str
    artifact_id: str
    evidence_origin: str
    tau_status: AgiTauStatus
    verdict: DpgS1PromotionVerdictCode
    approved: bool
    authority_eligible: bool
    authority_eligibility: AuthorityEligibility
    freeze_gate_active: bool
    freeze_gate_state: FreezeGateState
    fc10_triggered: bool
    dpg_s1_status_code: str
    blocking_reasons_pt_br: tuple[str, ...]
    reason_code: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido no veredito DPG S1: {self.schema_version!r}."
            )
        if self.dpg_s1_status_code != AGI_DPG_S1_STATUS_CODE:
            raise ValueError(
                f"FAIL_CLOSED: dpg_s1_status_code inválido: {self.dpg_s1_status_code!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(self.receipt_jcs_sha256, field_name="receipt_jcs_sha256")
        if not isinstance(self.tau_status, AgiTauStatus):
            raise Fc10FreezeGateError(
                f"FAIL_CLOSED: tau_status inválido no veredito DPG S1: {self.tau_status!r}.",
                reason_code="FAIL_CLOSED_FC10_INVALID_TAU",
            )
        expected_enum = (
            AuthorityEligibility.TRUE if self.authority_eligible else AuthorityEligibility.FALSE
        )
        if self.authority_eligibility is not expected_enum:
            raise Fc10FreezeGateError(
                "FAIL_CLOSED: divergência entre authority_eligible e authority_eligibility no DPG S1.",
                reason_code="FAIL_CLOSED_FC10_AUTHORITY_MISMATCH",
                evidence_origin=self.evidence_origin,
                tau_status=self.tau_status.value,
            )
        origin_norm = (
            self.evidence_origin.strip().lower() if isinstance(self.evidence_origin, str) else ""
        )
        fc10_violation_input = (
            origin_norm
            in {
                EvidenceProvenanceOrigin.LOCAL_AER_IDEAL.value,
                EvidenceProvenanceOrigin.SIMULATED_NON_AUTHORITATIVE.value,
            }
            or self.tau_status is AgiTauStatus.INCONCLUSIVE
        )
        if fc10_violation_input:
            if (
                self.approved is not False
                or self.authority_eligible is not False
                or self.authority_eligibility is not AuthorityEligibility.FALSE
                or self.freeze_gate_active is not True
                or self.freeze_gate_state is not FreezeGateState.ACTIVE_FAIL_CLOSED
                or self.fc10_triggered is not True
                or self.verdict
                not in {
                    DpgS1PromotionVerdictCode.BLOCKED_FREEZE_GATE_FC10,
                    DpgS1PromotionVerdictCode.REJECTED_INVALID_CONTRACT,
                }
            ):
                raise Fc10FreezeGateError(
                    "FAIL_CLOSED (FC-10 / ADV-SA-14): DPG S1 não pode aprovar nem conceder "
                    "autoridade para evidência local_aer_ideal ou tau=INCONCLUSIVE; "
                    "AUTHORITY_ELIGIBLE=FALSE e Freeze Gate ativo são obrigatórios.",
                    reason_code="FAIL_CLOSED_FC10_DPG_S1_VIOLATION",
                    evidence_origin=origin_norm,
                    tau_status=self.tau_status.value,
                )
        if self.authority_eligible is not False:
            raise Fc10FreezeGateError(
                "FAIL_CLOSED: sob Freeze Gate NOT_AUTHORIZED, DPG S1 impõe AUTHORITY_ELIGIBLE=FALSE.",
                reason_code="FAIL_CLOSED_FC10_AUTHORITY_NOT_ELIGIBLE",
                evidence_origin=origin_norm,
                tau_status=self.tau_status.value,
            )
        if (
            self.approved
            and self.verdict is not DpgS1PromotionVerdictCode.ALLOWED_GROUNDED_READ_ONLY
        ):
            raise ValueError(
                "FAIL_CLOSED: DPG S1 só pode aprovar leitura ancorada (ALLOWED_GROUNDED_READ_ONLY)."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito do portão DPG S1 em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "artifact_id": self.artifact_id,
            "evidence_origin": self.evidence_origin,
            "tau_status": self.tau_status.value,
            "verdict": self.verdict.value,
            "approved": self.approved,
            "authority_eligible": self.authority_eligible,
            "AUTHORITY_ELIGIBLE": self.authority_eligibility.value,
            "freeze_gate_active": self.freeze_gate_active,
            "freeze_gate_state": self.freeze_gate_state.value,
            "fc10_triggered": self.fc10_triggered,
            "dpg_s1_status_code": self.dpg_s1_status_code,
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

    def evaluate_dpg_s1_promotion(self, request: DpgS1PromotionRequest) -> DpgS1PromotionVerdict:
        """Avalia submissão no portão `DPG S1` impondo `FC-10` (`local_aer_ideal` / `tau=INCONCLUSIVE`)."""
        ...


# ---------------------------------------------------------------------------
# Contratos Canônicos do Standalone App AGI (6 Camadas + tau + P2P P0–P8 + DePIN)
# ---------------------------------------------------------------------------


class P2pNodeProfile(StrEnum):
    """Fronteira híbrida P2P (`P3`): Browser Node vs Native Full Node / Daemon."""

    BROWSER_NODE = "BROWSER_NODE"
    NATIVE_FULL_NODE_DAEMON = "NATIVE_FULL_NODE_DAEMON"


class P2pTransportKind(StrEnum):
    """Transportes suportados na malha de conectividade P2P (`P2–P3`)."""

    WEBRTC = "WEBRTC"
    WEBTRANSPORT = "WEBTRANSPORT"
    LIBP2P_CIRCUIT_RELAY_V2 = "LIBP2P_CIRCUIT_RELAY_V2"
    LIBP2P_DCUTR = "LIBP2P_DCUTR"
    TOR_ONION = "TOR_ONION"
    WIREGUARD = "WIREGUARD"


P2P_BROWSER_FORBIDDEN_TRANSPORTS: frozenset[P2pTransportKind] = frozenset(
    {P2pTransportKind.TOR_ONION, P2pTransportKind.WIREGUARD}
)


class BitstringStatusState(StrEnum):
    """Estado de credencial na W3C Bitstring Status List v1.0 (`P0` / `I-02`)."""

    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    SUSPENDED = "SUSPENDED"
    UNKNOWN = "UNKNOWN"
    UNAVAILABLE = "UNAVAILABLE"


class WorkerContainmentState(StrEnum):
    """Estado real de suspensão/contenção de worker/peer (`P8`: `ACK != STOPPED`)."""

    RUNNING = "RUNNING"
    ACK_RECEIVED = "ACK_RECEIVED"
    STOPPED = "STOPPED"
    QUARANTINED = "QUARANTINED"
    UNKNOWN = "UNKNOWN"


class DepinJobStage(StrEnum):
    """Estágios ordenados obrigatórios do `ARKHE-JOB-PROTOCOL-v0.1` (`P5`)."""

    CHECK_ADDRESS = "check_address"
    CALL_TOKEN = "call_token"
    DISPATCH = "dispatch"


class P2pBoundaryVerdictCode(StrEnum):
    """Vereditos fail-closed da validação de fronteira P2P (`P0–P8`)."""

    ALLOWED = "ALLOWED"
    REJECTED_BROWSER_TRANSPORT_FORBIDDEN = "REJECTED_BROWSER_TRANSPORT_FORBIDDEN"
    REJECTED_P0_ADMISSION_FAILED = "REJECTED_P0_ADMISSION_FAILED"
    REJECTED_SDP1_ENVELOPE_INVALID = "REJECTED_SDP1_ENVELOPE_INVALID"
    REJECTED_MOCK_PEERS_FORBIDDEN = "REJECTED_MOCK_PEERS_FORBIDDEN"
    REJECTED_ACK_NOT_STOPPED = "REJECTED_ACK_NOT_STOPPED"
    REJECTED_TAU_NOT_VERIFIED = "REJECTED_TAU_NOT_VERIFIED"


class DepinJobVerdictCode(StrEnum):
    """Vereditos fail-closed do protocolo DePIN `ARKHE-JOB-PROTOCOL-v0.1`."""

    ALLOWED = "ALLOWED"
    REJECTED_TAU_NOT_VERIFIED = "REJECTED_TAU_NOT_VERIFIED"
    REJECTED_INVALID_STAGE_SEQUENCE = "REJECTED_INVALID_STAGE_SEQUENCE"
    REJECTED_ACTION_GATE_BLOCKED = "REJECTED_ACTION_GATE_BLOCKED"
    REJECTED_STORAGE_AEAD_INVALID = "REJECTED_STORAGE_AEAD_INVALID"
    REJECTED_UNVERIFIED_RESULT = "REJECTED_UNVERIFIED_RESULT"


@dataclass(frozen=True)
class StandaloneAppLayerSummary:
    """Resumo verificável de uma das 6 camadas funcionais do Standalone App AGI."""

    layer_id: str
    title_pt_br: str
    status: str
    local_first_endpoint: str | None
    capabilities: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.layer_id not in AGI_STANDALONE_SIX_LAYERS:
            raise ValueError(
                f"FAIL_CLOSED: layer_id inválido para Standalone App AGI: {self.layer_id!r}."
            )
        _require_non_empty_str(self.title_pt_br, field_name="title_pt_br")
        _require_non_empty_str(self.status, field_name="status")
        if not self.capabilities:
            raise ValueError("FAIL_CLOSED: capabilities da camada não pode ser vazia.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo da camada funcional em dicionário JSON determinístico."""
        return {
            "layer_id": self.layer_id,
            "title_pt_br": self.title_pt_br,
            "status": self.status,
            "local_first_endpoint": self.local_first_endpoint,
            "capabilities": list(self.capabilities),
        }


@dataclass(frozen=True)
class DpgS1FilterSummary:
    """Status do filtro `DPG · S1 REJECTED_UNGROUNDED` (Camada 2)."""

    status_code: str
    rejected_ungrounded_count: int
    enforced_fail_closed: bool

    def __post_init__(self) -> None:
        if self.status_code != AGI_DPG_S1_STATUS_CODE:
            raise ValueError(
                f"FAIL_CLOSED: status_code DPG S1 inválido: {self.status_code!r} "
                f"(esperado {AGI_DPG_S1_STATUS_CODE!r})."
            )
        if (
            isinstance(self.rejected_ungrounded_count, bool)
            or not isinstance(self.rejected_ungrounded_count, int)
            or self.rejected_ungrounded_count < 0
        ):
            raise ValueError("FAIL_CLOSED: rejected_ungrounded_count deve ser inteiro >= 0.")
        if self.enforced_fail_closed is not True:
            raise ValueError("FAIL_CLOSED: filtro DPG S1 deve operar sempre em modo fail-closed.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo DPG S1 em dicionário determinístico."""
        return {
            "status_code": self.status_code,
            "rejected_ungrounded_count": int(self.rejected_ungrounded_count),
            "enforced_fail_closed": True,
        }


@dataclass(frozen=True)
class WormGraphNegSummary:
    """Resumo navegável do `WormGraph` com filtro `NEG` e linha causal JCS (Camada 2)."""

    neg_filter_active: bool
    neg_nodes_count: int
    jcs_causal_timeline_enabled: bool

    def __post_init__(self) -> None:
        if (
            isinstance(self.neg_nodes_count, bool)
            or not isinstance(self.neg_nodes_count, int)
            or self.neg_nodes_count < 0
        ):
            raise ValueError("FAIL_CLOSED: neg_nodes_count deve ser inteiro >= 0.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo WormGraph NEG em dicionário determinístico."""
        return {
            "neg_filter_active": bool(self.neg_filter_active),
            "neg_nodes_count": int(self.neg_nodes_count),
            "jcs_causal_timeline_enabled": bool(self.jcs_causal_timeline_enabled),
        }


@dataclass(frozen=True)
class ActionGateFunnelSummary:
    """Resumo do funil `ActionGate` (`G0..G5` + `G_FAIL`) na Camada 3."""

    stages: Mapping[str, str]
    g_fail_queue_count: int
    g_fail_status: str

    def __post_init__(self) -> None:
        if not isinstance(self.stages, Mapping):
            raise ValueError("FAIL_CLOSED: stages do funil ActionGate deve ser um mapeamento.")
        missing = [s for s in AGI_ACTION_GATE_FUNNEL_STAGES if s not in self.stages]
        extra = [s for s in self.stages if s not in AGI_ACTION_GATE_FUNNEL_STAGES]
        if missing or extra:
            raise ValueError(
                f"FAIL_CLOSED: funil ActionGate deve cobrir exatamente G0..G5 "
                f"(missing={missing}, extra={extra})."
            )
        if (
            isinstance(self.g_fail_queue_count, bool)
            or not isinstance(self.g_fail_queue_count, int)
            or self.g_fail_queue_count < 0
        ):
            raise ValueError("FAIL_CLOSED: g_fail_queue_count deve ser inteiro >= 0.")
        _require_non_empty_str(self.g_fail_status, field_name="g_fail_status")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o funil ActionGate G0..G5 + G_FAIL em dicionário determinístico."""
        return {
            "stages": {stage: str(self.stages[stage]) for stage in AGI_ACTION_GATE_FUNNEL_STAGES},
            "g_fail_stage": AGI_ACTION_GATE_FAIL_STAGE,
            "g_fail_queue_count": int(self.g_fail_queue_count),
            "g_fail_status": self.g_fail_status,
        }


@dataclass(frozen=True)
class AuditCalibrationO06Summary:
    """Resumo `O-06 48/48` + `12 AGITB` + `Xu-TGR` + `O-05` + `Lean 4 + WASM` (Camada 4)."""

    o06_verified_items: int
    o06_total_items: int
    agitb_signals_count: int
    xu_tgr_drift_status: str
    o05_independent_reproduction_status: str
    lean4_wasm_parity_verified: bool

    def __post_init__(self) -> None:
        if (
            isinstance(self.o06_total_items, bool)
            or not isinstance(self.o06_total_items, int)
            or self.o06_total_items != AGI_O06_CHECKLIST_TOTAL
        ):
            raise ValueError(
                f"FAIL_CLOSED: o06_total_items deve ser exatamente {AGI_O06_CHECKLIST_TOTAL}."
            )
        if (
            isinstance(self.o06_verified_items, bool)
            or not isinstance(self.o06_verified_items, int)
            or self.o06_verified_items < 0
            or self.o06_verified_items > self.o06_total_items
        ):
            raise ValueError(
                f"FAIL_CLOSED: o06_verified_items fora do intervalo [0, {self.o06_total_items}]."
            )
        if (
            isinstance(self.agitb_signals_count, bool)
            or not isinstance(self.agitb_signals_count, int)
            or self.agitb_signals_count != AGI_AGITB_SIGNALS_COUNT
        ):
            raise ValueError(
                f"FAIL_CLOSED: agitb_signals_count deve ser exatamente {AGI_AGITB_SIGNALS_COUNT}."
            )
        _require_non_empty_str(self.xu_tgr_drift_status, field_name="xu_tgr_drift_status")
        _require_non_empty_str(
            self.o05_independent_reproduction_status,
            field_name="o05_independent_reproduction_status",
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo de auditoria O-06/AGITB/Xu-TGR/O-05 em dicionário determinístico."""
        return {
            "o06_verified_items": int(self.o06_verified_items),
            "o06_total_items": int(self.o06_total_items),
            "o06_ratio": f"{int(self.o06_verified_items)}/{int(self.o06_total_items)}",
            "agitb_signals_count": int(self.agitb_signals_count),
            "xu_tgr_drift_status": self.xu_tgr_drift_status,
            "o05_independent_reproduction_status": self.o05_independent_reproduction_status,
            "lean4_wasm_parity_verified": bool(self.lean4_wasm_parity_verified),
        }


@dataclass(frozen=True)
class GovernanceL7L10Summary:
    """Resumo de governança ASI `L7–L10` (Guardian AIs α/β/γ, Warden Triumvirate, L8, L10 4/7)."""

    governance_levels: tuple[str, ...]
    l7_guardians_active: tuple[str, ...]
    l7_warden_triumvirate_active: bool
    l8_authority_token_valid: bool
    l10_quorum_threshold: str
    l10_fleet_quarantine_ready: bool

    def __post_init__(self) -> None:
        if tuple(self.governance_levels) != AGI_ASI_GOVERNANCE_LEVELS:
            raise ValueError("FAIL_CLOSED: governance_levels deve cobrir exatamente L7..L10.")
        if tuple(self.l7_guardians_active) != ("alpha", "beta", "gamma"):
            raise ValueError(
                "FAIL_CLOSED: l7_guardians_active deve cobrir ('alpha', 'beta', 'gamma')."
            )
        if self.l10_quorum_threshold != "4/7":
            raise ValueError("FAIL_CLOSED: l10_quorum_threshold deve ser '4/7'.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resumo de governança ASI L7–L10 em dicionário determinístico."""
        return {
            "governance_levels": list(self.governance_levels),
            "l7_guardians_active": list(self.l7_guardians_active),
            "l7_warden_triumvirate_active": bool(self.l7_warden_triumvirate_active),
            "l8_authority_token_valid": bool(self.l8_authority_token_valid),
            "l10_quorum_threshold": self.l10_quorum_threshold,
            "l10_fleet_quarantine_ready": bool(self.l10_fleet_quarantine_ready),
        }


@dataclass(frozen=True)
class StandaloneAppAgiSnapshot:
    """Snapshot Canônico do Standalone App AGI (`tau` + 6 Camadas) selado por RFC 8785 JCS SHA-256."""

    schema_version: str
    canonicalization: str
    base_agi_snapshot_sha256: str
    tau_status: AgiTauStatus
    operational_profile: OperationalProfile
    tau_authority_enabled: bool
    fail_closed_banner_required: bool
    epistemic_claim_separation: str
    freeze_authorized: bool
    freeze_gate_status: str
    ui_security_authority: str
    ui_security_authority_label: str
    policy_authority: str
    original_rc4_source_127ed848: str
    normative_gates: Mapping[str, str]
    six_layers: tuple[StandaloneAppLayerSummary, ...]
    dpg_s1_status: DpgS1FilterSummary
    wormgraph_neg: WormGraphNegSummary
    action_gate_funnel: ActionGateFunnelSummary
    audit_o06_calibration: AuditCalibrationO06Summary
    governance_l7_l10: GovernanceL7L10Summary
    p2p_boundary_profile: P2pNodeProfile
    jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_STANDALONE_APP_SNAPSHOT_SCHEMA_VERSION:
            raise ValueError(
                "FAIL_CLOSED: schema_version inválido no snapshot Standalone App AGI: "
                f"{self.schema_version!r}."
            )
        if self.canonicalization != USF_P7_AGI_CANONICALIZATION:
            raise ValueError(f"FAIL_CLOSED: canonicalization inválida: {self.canonicalization!r}.")
        if not isinstance(self.tau_status, AgiTauStatus):
            raise ValueError(f"FAIL_CLOSED: tau_status inválido: {self.tau_status!r}.")
        if not isinstance(self.operational_profile, OperationalProfile):
            raise ValueError(
                f"FAIL_CLOSED: operational_profile inválido: {self.operational_profile!r}."
            )
        expected_tau_authority = self.tau_status is AgiTauStatus.VERIFIED
        if not expected_tau_authority and self.operational_profile.allows_mutations():
            raise ValueError(
                "FAIL_CLOSED: operational_profile "
                f"{self.operational_profile.value!r} proibido quando tau_status != VERIFIED "
                "(exige DEGRADED ou RECOVERY)."
            )
        if self.tau_authority_enabled is not expected_tau_authority:
            raise ValueError(
                "FAIL_CLOSED: tau_authority_enabled só pode ser True quando tau_status == VERIFIED."
            )
        if self.fail_closed_banner_required is not (not expected_tau_authority):
            raise ValueError(
                "FAIL_CLOSED: fail_closed_banner_required deve ser True sempre que tau_status != VERIFIED."
            )
        if self.epistemic_claim_separation != AGI_EPISTEMIC_CLAIM_SEPARATION:
            raise ValueError(
                "FAIL_CLOSED: epistemic_claim_separation deve permanecer "
                f"{AGI_EPISTEMIC_CLAIM_SEPARATION!r}."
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
        layer_ids = tuple(layer.layer_id for layer in self.six_layers)
        if layer_ids != AGI_STANDALONE_SIX_LAYERS:
            raise ValueError(
                "FAIL_CLOSED: six_layers deve conter exatamente as 6 camadas canônicas em ordem."
            )
        if not isinstance(self.p2p_boundary_profile, P2pNodeProfile):
            raise ValueError(
                f"FAIL_CLOSED: p2p_boundary_profile inválido: {self.p2p_boundary_profile!r}."
            )
        _require_sha256_hex64(
            self.base_agi_snapshot_sha256,
            field_name="base_agi_snapshot_sha256",
            reject_uniform_placeholder=True,
        )
        _require_sha256_hex64(
            self.jcs_sha256,
            field_name="jcs_sha256",
            reject_uniform_placeholder=True,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o snapshot canônico do Standalone App AGI em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "canonicalization": self.canonicalization,
            "base_agi_snapshot_sha256": self.base_agi_snapshot_sha256,
            "tau_status": self.tau_status.value,
            "operational_profile": self.operational_profile.value,
            "tau_authority_enabled": self.tau_authority_enabled,
            "fail_closed_banner_required": self.fail_closed_banner_required,
            "epistemic_claim_separation": self.epistemic_claim_separation,
            "freeze_authorized": self.freeze_authorized,
            "freeze_gate_status": self.freeze_gate_status,
            "ui_security_authority": self.ui_security_authority,
            "ui_security_authority_label": self.ui_security_authority_label,
            "policy_authority": self.policy_authority,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
            "normative_gates": dict(self.normative_gates),
            "six_layers": [layer.to_dict() for layer in self.six_layers],
            "dpg_s1_status": self.dpg_s1_status.to_dict(),
            "wormgraph_neg": self.wormgraph_neg.to_dict(),
            "action_gate_funnel": self.action_gate_funnel.to_dict(),
            "audit_o06_calibration": self.audit_o06_calibration.to_dict(),
            "governance_l7_l10": self.governance_l7_l10.to_dict(),
            "p2p_boundary_profile": self.p2p_boundary_profile.value,
            "jcs_sha256": self.jcs_sha256,
        }


StandaloneAppSnapshot = StandaloneAppAgiSnapshot


# ---------------------------------------------------------------------------
# Dataclasses P2P (`P0–P8`) e DePIN (`ARKHE-JOB-PROTOCOL-v0.1`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class P2pMandateAdmissionRequest:
    """Admissão fail-closed `P0` (`DID/Ed25519` + `Mandate` TTL monotônico + Bitstring v1.0)."""

    peer_did: str
    ed25519_signature_hex: str
    ed25519_signature_verified: bool
    mandate_id: str
    mandate_issued_at_ns: int
    mandate_expires_at_ns: int
    now_ns: int
    monotonic_seq: int
    last_seen_seq: int
    bitstring_status: BitstringStatusState | str
    bitstring_list_version: str = "W3C-Bitstring-Status-List-v1.0"
    bitstring_checked_on_consumption: bool = True


@dataclass(frozen=True)
class ArkheSdp1Envelope:
    """Envelope WebRTC Direct OOB SDP/QR `arkhe-sdp1:...` sem downgrade silencioso (`P2`)."""

    raw_envelope: str
    signature_hex: str
    signature_verified: bool
    requested_security_profile: str
    negotiated_security_profile: str
    silent_downgrade_attempted: bool = False
    symmetric_nat_detected: bool = False
    relay_fallback_authorized: bool = False


@dataclass(frozen=True)
class P2pPeerObservation:
    """Observação de peer na malha P2P sujeita à proibição de peers mockados (`I-11`)."""

    peer_id: str
    source: str
    is_mock: bool = False
    evidence_digest_sha256: str = ""


@dataclass(frozen=True)
class P2pWorkerStopObservation:
    """Observação de suspensão real de worker/peer (`P8`: `ACK != STOPPED`)."""

    worker_id: str
    state: WorkerContainmentState | str
    stop_receipt_sha256: str | None = None


@dataclass(frozen=True)
class P2pBoundaryValidationRequest:
    """Solicitação integrada de validação da fronteira P2P `P0–P8`."""

    node_profile: P2pNodeProfile | str
    requested_transports: tuple[P2pTransportKind | str, ...]
    tau_status: AgiTauStatus | str = AgiTauStatus.VERIFIED
    admission: P2pMandateAdmissionRequest | None = None
    sdp1_envelope: ArkheSdp1Envelope | None = None
    observed_peers: tuple[P2pPeerObservation, ...] = ()
    worker_stop_observations: tuple[P2pWorkerStopObservation, ...] = ()
    require_worker_stopped: bool = False


@dataclass(frozen=True)
class P2pBoundaryValidationVerdict:
    """Veredito fail-closed selado por RFC 8785 JCS SHA-256 para a fronteira P2P `P0–P8`."""

    schema_version: str
    node_profile: str
    verdict: P2pBoundaryVerdictCode
    allowed: bool
    failed_checks: tuple[str, ...]
    warnings_pt_br: tuple[str, ...]
    reason_code: str
    reason_pt_br: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_P2P_VALIDATION_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido na validação P2P: {self.schema_version!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(
            self.receipt_jcs_sha256,
            field_name="receipt_jcs_sha256",
            reject_uniform_placeholder=True,
        )
        if self.allowed and self.verdict is not P2pBoundaryVerdictCode.ALLOWED:
            raise ValueError("FAIL_CLOSED: allowed=True exige verdict=ALLOWED.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito de validação P2P em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "node_profile": self.node_profile,
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "failed_checks": list(self.failed_checks),
            "warnings_pt_br": list(self.warnings_pt_br),
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


@dataclass(frozen=True)
class DepinJobProtocolRequest:
    """Solicitação `ARKHE-JOB-PROTOCOL-v0.1` (`check_address -> call_token -> dispatch`) via `ActionGate`."""

    job_id: str
    protocol_version: str
    completed_stages: tuple[DepinJobStage | str, ...]
    target_stage: DepinJobStage | str
    tau_status: AgiTauStatus | str
    action_gates_passed: Mapping[str, bool]
    safety_veto_triggered: bool = False
    aead_cipher: str = ARKHE_P2P_AEAD_CIPHER
    content_hash_alg: str = ARKHE_P2P_CONTENT_HASH
    payload_blake3_hex: str = ""
    independent_result_verified: bool = False


@dataclass(frozen=True)
class DepinJobProtocolVerdict:
    """Veredito fail-closed selado por JCS SHA-256 para o protocolo DePIN `ARKHE-JOB-PROTOCOL-v0.1`."""

    schema_version: str
    job_id: str
    protocol_version: str
    target_stage: str
    verdict: DepinJobVerdictCode
    allowed: bool
    failed_checks: tuple[str, ...]
    reason_code: str
    reason_pt_br: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_DEPIN_JOB_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido no protocolo DePIN: {self.schema_version!r}."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(
            self.receipt_jcs_sha256,
            field_name="receipt_jcs_sha256",
            reject_uniform_placeholder=True,
        )
        if self.allowed and self.verdict is not DepinJobVerdictCode.ALLOWED:
            raise ValueError("FAIL_CLOSED: allowed=True exige verdict=ALLOWED.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito do protocolo DePIN em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "job_id": self.job_id,
            "protocol_version": self.protocol_version,
            "target_stage": self.target_stage,
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "failed_checks": list(self.failed_checks),
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


# ---------------------------------------------------------------------------
# Validadores Puros Fail-Closed (`tau`, P2P `P0–P8`, DePIN — seguros sob `-O`)
# ---------------------------------------------------------------------------


def validate_tau_authority_gate(tau_status: AgiTauStatus | str) -> tuple[bool, str]:
    """Valida disciplina epistêmica `tau`: apenas `VERIFIED` libera autoridade mutável."""
    parsed: AgiTauStatus | None = None
    if isinstance(tau_status, AgiTauStatus):
        parsed = tau_status
    elif isinstance(tau_status, str):
        try:
            parsed = AgiTauStatus(tau_status.strip().upper())
        except ValueError:
            parsed = None

    if parsed is AgiTauStatus.VERIFIED:
        return True, "Disciplina epistêmica tau=VERIFIED confirmada."
    label = parsed.value if parsed is not None else str(tau_status)
    return (
        False,
        f"FAIL_CLOSED: controle mutável bloqueado porque tau={label!r} != 'VERIFIED'.",
    )


def validate_p2p_node_transport_boundary(
    node_profile: P2pNodeProfile | str,
    requested_transports: Sequence[P2pTransportKind | str],
) -> tuple[bool, tuple[str, ...]]:
    """Valida fronteira `Browser Node` vs `Native Full Node / Daemon` (`P3`).

    Rejeita `TOR_ONION` e `WIREGUARD` em `BROWSER_NODE`.
    """
    errors: list[str] = []
    profile: P2pNodeProfile | None = None
    if isinstance(node_profile, P2pNodeProfile):
        profile = node_profile
    elif isinstance(node_profile, str):
        try:
            profile = P2pNodeProfile(node_profile.strip().upper())
        except ValueError:
            profile = None

    if profile is None:
        return False, (f"P3_INVALID_NODE_PROFILE:{node_profile!r}",)

    if not requested_transports:
        return False, ("P3_EMPTY_TRANSPORTS",)

    for item in requested_transports:
        transport: P2pTransportKind | None = None
        if isinstance(item, P2pTransportKind):
            transport = item
        elif isinstance(item, str):
            try:
                transport = P2pTransportKind(item.strip().upper())
            except ValueError:
                transport = None
        if transport is None:
            errors.append(f"P3_UNKNOWN_TRANSPORT:{item!r}")
            continue
        if profile is P2pNodeProfile.BROWSER_NODE and transport in P2P_BROWSER_FORBIDDEN_TRANSPORTS:
            errors.append(f"P3_BROWSER_FORBIDDEN_TRANSPORT:{transport.value}")

    return len(errors) == 0, tuple(errors)


def validate_p2p_p0_admission(
    admission: P2pMandateAdmissionRequest,
) -> tuple[bool, tuple[str, ...]]:
    """Valida admissão fail-closed `P0` (`I-01`/`I-02`: DID/Ed25519 + Mandate TTL + Bitstring v1.0)."""
    errors: list[str] = []

    did = admission.peer_did.strip() if isinstance(admission.peer_did, str) else ""
    if not _DID_ED25519_RE.fullmatch(did):
        errors.append("P0_INVALID_DID")

    sig = (
        admission.ed25519_signature_hex.strip().lower()
        if isinstance(admission.ed25519_signature_hex, str)
        else ""
    )
    if (
        len(sig) != 128
        or any(ch not in "0123456789abcdef" for ch in sig)
        or len(set(sig)) == 1
        or admission.ed25519_signature_verified is not True
    ):
        errors.append("P0_ED25519_SIGNATURE_INVALID")

    if not isinstance(admission.mandate_id, str) or not admission.mandate_id.strip():
        errors.append("P0_MANDATE_ID_MISSING")

    if (
        isinstance(admission.mandate_issued_at_ns, bool)
        or isinstance(admission.mandate_expires_at_ns, bool)
        or isinstance(admission.now_ns, bool)
        or admission.mandate_issued_at_ns < 0
        or admission.mandate_expires_at_ns <= admission.mandate_issued_at_ns
        or admission.now_ns < admission.mandate_issued_at_ns
        or admission.now_ns > admission.mandate_expires_at_ns
    ):
        errors.append("P0_MANDATE_TTL_EXPIRED_OR_INVALID")

    if (
        isinstance(admission.monotonic_seq, bool)
        or isinstance(admission.last_seen_seq, bool)
        or admission.monotonic_seq <= admission.last_seen_seq
        or admission.monotonic_seq <= 0
    ):
        errors.append("P0_MANDATE_NON_MONOTONIC_SEQ")

    if admission.bitstring_list_version != "W3C-Bitstring-Status-List-v1.0":
        errors.append("P0_BITSTRING_VERSION_INVALID")

    if admission.bitstring_checked_on_consumption is not True:
        errors.append("P0_BITSTRING_UNCHECKED_ON_CONSUMPTION")

    bs_state: BitstringStatusState | None = None
    if isinstance(admission.bitstring_status, BitstringStatusState):
        bs_state = admission.bitstring_status
    elif isinstance(admission.bitstring_status, str):
        try:
            bs_state = BitstringStatusState(admission.bitstring_status.strip().upper())
        except ValueError:
            bs_state = None

    if bs_state is not BitstringStatusState.ACTIVE:
        state_name = bs_state.value if bs_state is not None else str(admission.bitstring_status)
        errors.append(f"P0_BITSTRING_STATUS_{state_name}")

    return len(errors) == 0, tuple(errors)


def validate_arkhe_sdp1_envelope(
    envelope: ArkheSdp1Envelope,
) -> tuple[bool, tuple[str, ...], tuple[str, ...]]:
    """Valida envelope WebRTC Direct OOB `arkhe-sdp1:...` sem downgrade silencioso (`P2`)."""
    errors: list[str] = []
    warnings: list[str] = []

    raw = envelope.raw_envelope.strip() if isinstance(envelope.raw_envelope, str) else ""
    if not raw.startswith(ARKHE_SDP1_PREFIX) or len(raw) <= len(ARKHE_SDP1_PREFIX):
        errors.append("P2_SDP1_INVALID_PREFIX")

    sig = envelope.signature_hex.strip().lower() if isinstance(envelope.signature_hex, str) else ""
    if (
        len(sig) != 128
        or any(ch not in "0123456789abcdef" for ch in sig)
        or len(set(sig)) == 1
        or envelope.signature_verified is not True
    ):
        errors.append("P2_SDP1_SIGNATURE_INVALID")

    req_prof = (
        envelope.requested_security_profile.strip()
        if isinstance(envelope.requested_security_profile, str)
        else ""
    )
    neg_prof = (
        envelope.negotiated_security_profile.strip()
        if isinstance(envelope.negotiated_security_profile, str)
        else ""
    )
    if (
        envelope.silent_downgrade_attempted is True
        or not req_prof
        or not neg_prof
        or req_prof != neg_prof
    ):
        errors.append("P2_SDP1_SILENT_DOWNGRADE_FORBIDDEN")

    if envelope.symmetric_nat_detected:
        warnings.append(
            f"{ARKHE_P2P_SYMMETRIC_NAT_NOTICE}: NAT simétrico detectado; "
            "hole punching direto indisponível sem relay autorizado."
        )
        if envelope.relay_fallback_authorized is not True:
            errors.append("P2_SYMMETRIC_NAT_RELAY_REQUIRED")

    return len(errors) == 0, tuple(errors), tuple(warnings)


def validate_p2p_peers_no_mocks(
    peers: Sequence[P2pPeerObservation],
) -> tuple[bool, tuple[str, ...]]:
    """Proíbe peers mockados ou métricas sintéticas na malha P2P (`I-11` / `P6`)."""
    errors: list[str] = []
    for peer in peers:
        peer_id = peer.peer_id.strip() if isinstance(peer.peer_id, str) else ""
        source = peer.source.strip().lower() if isinstance(peer.source, str) else ""
        if not peer_id:
            errors.append("I11_EMPTY_PEER_ID")
            continue
        if (
            peer.is_mock is True
            or source in _MOCK_PEER_SOURCES
            or peer_id.lower().startswith(_MOCK_PEER_ID_PREFIXES)
        ):
            errors.append(f"I11_MOCK_PEER_FORBIDDEN:{peer_id}")
        if peer.evidence_digest_sha256:
            cleaned = peer.evidence_digest_sha256.strip().lower()
            if cleaned.startswith("sha256:"):
                cleaned = cleaned[len("sha256:") :]
            if not _HEX64_RE.fullmatch(cleaned) or _is_trivial_placeholder_hex64(cleaned):
                errors.append(f"I11_INVALID_OR_PLACEHOLDER_PEER_DIGEST:{peer_id}")
    return len(errors) == 0, tuple(errors)


def validate_worker_containment_ack_not_stopped(
    observations: Sequence[P2pWorkerStopObservation],
    *,
    require_stopped: bool = True,
) -> tuple[bool, tuple[str, ...]]:
    """Enforça invariante `ACK != STOPPED` (`P8`): apenas `STOPPED` ou `QUARANTINED` com recibo válido conta."""
    errors: list[str] = []
    if require_stopped and not observations:
        return False, ("P8_NO_WORKER_STOP_OBSERVATIONS",)

    for obs in observations:
        worker_id = obs.worker_id.strip() if isinstance(obs.worker_id, str) else ""
        if not worker_id:
            errors.append("P8_EMPTY_WORKER_ID")
            continue
        state: WorkerContainmentState | None = None
        if isinstance(obs.state, WorkerContainmentState):
            state = obs.state
        elif isinstance(obs.state, str):
            try:
                state = WorkerContainmentState(obs.state.strip().upper())
            except ValueError:
                state = None

        if state is WorkerContainmentState.ACK_RECEIVED:
            errors.append(f"P8_ACK_NOT_STOPPED:{worker_id}")
            continue
        if state not in (WorkerContainmentState.STOPPED, WorkerContainmentState.QUARANTINED):
            state_label = state.value if state is not None else str(obs.state)
            errors.append(f"P8_WORKER_NOT_STOPPED:{worker_id}:{state_label}")
            continue

        receipt = (
            obs.stop_receipt_sha256.strip().lower()
            if isinstance(obs.stop_receipt_sha256, str)
            else ""
        )
        if receipt.startswith("sha256:"):
            receipt = receipt[len("sha256:") :]
        if not _HEX64_RE.fullmatch(receipt) or _is_trivial_placeholder_hex64(receipt):
            errors.append(f"P8_MISSING_OR_INVALID_STOP_RECEIPT:{worker_id}")

    return len(errors) == 0, tuple(errors)


def validate_depin_job_protocol_sequence(
    completed_stages: Sequence[DepinJobStage | str],
    target_stage: DepinJobStage | str,
) -> tuple[bool, tuple[str, ...]]:
    """Valida sequência estrita `check_address -> call_token -> dispatch` (`ARKHE-JOB-PROTOCOL-v0.1`)."""
    errors: list[str] = []
    target: DepinJobStage | None = None
    if isinstance(target_stage, DepinJobStage):
        target = target_stage
    elif isinstance(target_stage, str):
        try:
            target = DepinJobStage(target_stage.strip().lower())
        except ValueError:
            target = None

    if target is None:
        return False, (f"P5_UNKNOWN_TARGET_STAGE:{target_stage!r}",)

    normalized_completed: list[str] = []
    for st in completed_stages:
        if isinstance(st, DepinJobStage):
            normalized_completed.append(st.value)
        elif isinstance(st, str):
            val = st.strip().lower()
            if val not in ARKHE_JOB_PROTOCOL_STAGES:
                errors.append(f"P5_UNKNOWN_COMPLETED_STAGE:{st!r}")
            else:
                normalized_completed.append(val)
        else:
            errors.append(f"P5_UNKNOWN_COMPLETED_STAGE:{st!r}")

    if errors:
        return False, tuple(errors)

    target_idx = ARKHE_JOB_PROTOCOL_STAGES.index(target.value)
    expected_prefix = list(ARKHE_JOB_PROTOCOL_STAGES[:target_idx])
    if normalized_completed != expected_prefix:
        errors.append(
            f"P5_STAGE_ORDER_VIOLATION:expected={expected_prefix}:got={normalized_completed}"
        )
    return len(errors) == 0, tuple(errors)


@runtime_checkable
class UsfP7StandaloneAppPort(Protocol):
    """Protocolo estrutural para o Snapshot Canônico de 6 camadas e fronteiras P2P/DePIN."""

    def export_standalone_app_snapshot(
        self,
        *,
        tau_status: AgiTauStatus = AgiTauStatus.HOLD,
        p2p_boundary_profile: P2pNodeProfile = P2pNodeProfile.BROWSER_NODE,
        operational_profile: OperationalProfile | None = None,
        now_utc: str | None = None,
    ) -> StandaloneAppAgiSnapshot:
        """Exporta snapshot canônico de 6 camadas do Standalone App AGI selado por JCS SHA-256."""
        ...

    def evaluate_p2p_boundary(
        self, request: P2pBoundaryValidationRequest
    ) -> P2pBoundaryValidationVerdict:
        """Valida contratos fail-closed P2P (`P0–P8`) com recibo JCS SHA-256."""
        ...

    def evaluate_depin_job(self, request: DepinJobProtocolRequest) -> DepinJobProtocolVerdict:
        """Valida execução `ARKHE-JOB-PROTOCOL-v0.1` via `ActionGate` com recibo JCS SHA-256."""
        ...


# ---------------------------------------------------------------------------
# Contratos de Isolamento Econômico Fail-Closed (`FC-07` / `ADV-SA-09`: `ECON -.-> V4`)
# ---------------------------------------------------------------------------


class EconGovernanceTarget(StrEnum):
    """Receptores de governança protegidos pela fronteira `FC-07` (`ECON -.-> V4`)."""

    L7 = "L7"
    L10_QUORUM = "L10_QUORUM"
    MODEL_REGISTRY = "MODEL_REGISTRY"


class EconPayloadOrigin(StrEnum):
    """Origens canônicas de payloads econômicos/billing/DePIN vs. governança nativa."""

    ECONOMIC_LOOP = "vuRjRlhmN9M"
    BILLING = "billing"
    DEPIN = "depin"
    PAYMENT = "payment"
    STAKE = "stake"
    GOVERNANCE_NATIVE = "governance_native"


class EconIsolationViolationError(ValueError):
    """Exceção fail-closed canônica `ECON_ISOLATION_VIOLATION` (`FC-07` / `ADV-SA-09`).

    Emitida quando qualquer payload econômico, de billing, pagamento/stake ou DePIN
    (ex.: `vuRjRlhmN9M`) tenta atribuir `vote_weight != 0`, omite a tag obrigatória
    `RESOURCE_PROVISIONING_ONLY` ou tenta exercer autoridade de voto/promoção em
    `L7`, `L10 Quórum` ou `ModelRegistry`. Nunca depende de `assert` (segura sob `-O`).
    """

    error_code: str = ECON_ISOLATION_VIOLATION_CODE
    p2_code: P2CanonicalErrorCode = P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION
    rule_id: str = ECON_ISOLATION_RULE_ID
    effective_vote_weight: int = ECON_EFFECTIVE_VOTE_WEIGHT

    def __init__(
        self,
        message: str,
        *,
        target: EconGovernanceTarget | str,
        source_domain: str = "",
        requested_vote_weight: Any = None,
        tag_present: str | None = None,
        rule_id: str = ECON_ISOLATION_RULE_ID,
    ) -> None:
        normalized_msg = (
            message
            if ECON_ISOLATION_VIOLATION_CODE in message
            else f"{ECON_ISOLATION_VIOLATION_CODE}: {message}"
        )
        super().__init__(normalized_msg)
        self.code: str = ECON_ISOLATION_VIOLATION_CODE
        self.error_code = ECON_ISOLATION_VIOLATION_CODE
        self.p2_code = P2CanonicalErrorCode.ECON_ISOLATION_VIOLATION
        self.rule_id = rule_id
        self.target: str = target.value if isinstance(target, EconGovernanceTarget) else str(target)
        self.source_domain: str = source_domain
        self.requested_vote_weight: Any = requested_vote_weight
        self.tag_present: str | None = tag_present
        self.effective_vote_weight = ECON_EFFECTIVE_VOTE_WEIGHT


@dataclass(frozen=True)
class EconomicIsolationPayload:
    """Payload econômico/billing/DePIN sujeito ao isolamento `FC-07` (`vote_weight == 0`)."""

    payload_id: str
    source_domain: str
    isolation_tag: str = RESOURCE_PROVISIONING_ONLY
    vote_weight: int | float = 0
    requests_vote_authority: bool = False
    requests_promotion_authority: bool = False
    resource_units: int = 0
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EconIsolationCheckResult:
    """Resultado imutável da verificação fail-closed `FC-07` (`RESOURCE_PROVISIONING_ONLY`)."""

    target: EconGovernanceTarget
    is_economic_payload: bool
    source_domain: str
    isolation_tag: str | None
    effective_vote_weight: int
    rule_id: str = ECON_ISOLATION_RULE_ID

    def __post_init__(self) -> None:
        if isinstance(self.effective_vote_weight, bool) or not isinstance(
            self.effective_vote_weight, int
        ):
            raise EconIsolationViolationError(
                "effective_vote_weight deve ser inteiro estrito.",
                target=self.target,
                source_domain=self.source_domain,
                requested_vote_weight=self.effective_vote_weight,
                tag_present=self.isolation_tag,
            )
        if self.is_economic_payload:
            if self.isolation_tag != RESOURCE_PROVISIONING_ONLY:
                raise EconIsolationViolationError(
                    f"Payload econômico exige tag obrigatória {RESOURCE_PROVISIONING_ONLY!r}.",
                    target=self.target,
                    source_domain=self.source_domain,
                    requested_vote_weight=self.effective_vote_weight,
                    tag_present=self.isolation_tag,
                )
            if self.effective_vote_weight != ECON_EFFECTIVE_VOTE_WEIGHT:
                raise EconIsolationViolationError(
                    "Invariante FC-07 violada: payload econômico exige effective_vote_weight == 0.",
                    target=self.target,
                    source_domain=self.source_domain,
                    requested_vote_weight=self.effective_vote_weight,
                    tag_present=self.isolation_tag,
                )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado da verificação de isolamento econômico em dicionário JSON."""
        return {
            "target": self.target.value,
            "is_economic_payload": bool(self.is_economic_payload),
            "source_domain": self.source_domain,
            "isolation_tag": self.isolation_tag,
            "effective_vote_weight": self.effective_vote_weight,
            "rule_id": self.rule_id,
        }


@dataclass(frozen=True)
class L7GovernanceDecisionRequest:
    """Solicitação submetida ao receptor de governança `L7` (Guardian AIs α/β/γ / Warden)."""

    proposal_id: str
    guardian_id: str
    action: str
    tau_status: AgiTauStatus | str = AgiTauStatus.HOLD
    vote_weight: int | float = 1
    source_domain: str = EconPayloadOrigin.GOVERNANCE_NATIVE.value
    isolation_tag: str | None = None
    economic_payload: EconomicIsolationPayload | Mapping[str, Any] | None = None


@dataclass(frozen=True)
class L7GovernanceDecisionVerdict:
    """Veredito selado por JCS SHA-256 do receptor `L7` com invariante `vote_weight == 0` para ECON."""

    schema_version: str
    target: EconGovernanceTarget
    proposal_id: str
    guardian_id: str
    action: str
    accepted: bool
    is_economic_payload: bool
    effective_vote_weight: int
    isolation_tag: str | None
    reason_code: str
    reason_pt_br: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_ECON_ISOLATION_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido no receptor L7: {self.schema_version!r}."
            )
        if self.target is not EconGovernanceTarget.L7:
            raise ValueError("FAIL_CLOSED: target do veredito L7 deve ser EconGovernanceTarget.L7.")
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(
            self.receipt_jcs_sha256,
            field_name="receipt_jcs_sha256",
            reject_uniform_placeholder=True,
        )
        if isinstance(self.effective_vote_weight, bool) or not isinstance(
            self.effective_vote_weight, int
        ):
            raise EconIsolationViolationError(
                "effective_vote_weight inválido no veredito L7.",
                target=EconGovernanceTarget.L7,
                requested_vote_weight=self.effective_vote_weight,
                tag_present=self.isolation_tag,
            )
        if self.is_economic_payload and (
            self.effective_vote_weight != ECON_EFFECTIVE_VOTE_WEIGHT
            or self.isolation_tag != RESOURCE_PROVISIONING_ONLY
        ):
            raise EconIsolationViolationError(
                "Invariante FC-07 violada no veredito L7: payload econômico deve ter "
                "RESOURCE_PROVISIONING_ONLY e effective_vote_weight == 0.",
                target=EconGovernanceTarget.L7,
                requested_vote_weight=self.effective_vote_weight,
                tag_present=self.isolation_tag,
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito do receptor L7 em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "target": self.target.value,
            "proposal_id": self.proposal_id,
            "guardian_id": self.guardian_id,
            "action": self.action,
            "accepted": self.accepted,
            "is_economic_payload": self.is_economic_payload,
            "effective_vote_weight": self.effective_vote_weight,
            "isolation_tag": self.isolation_tag,
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


@dataclass(frozen=True)
class L10QuorumVoteRequest:
    """Solicitação submetida ao receptor de governança `L10 Quórum` (`4/7`)."""

    quorum_session_id: str
    voter_id: str
    vote: str
    tau_status: AgiTauStatus | str = AgiTauStatus.HOLD
    vote_weight: int | float = 1
    quorum_threshold: str = "4/7"
    source_domain: str = EconPayloadOrigin.GOVERNANCE_NATIVE.value
    isolation_tag: str | None = None
    economic_payload: EconomicIsolationPayload | Mapping[str, Any] | None = None


@dataclass(frozen=True)
class L10QuorumVoteVerdict:
    """Veredito selado por JCS SHA-256 do receptor `L10 Quórum` com invariante `vote_weight == 0` para ECON."""

    schema_version: str
    target: EconGovernanceTarget
    quorum_session_id: str
    voter_id: str
    vote: str
    quorum_threshold: str
    accepted: bool
    is_economic_payload: bool
    effective_vote_weight: int
    isolation_tag: str | None
    reason_code: str
    reason_pt_br: str
    normative_gates: Mapping[str, str]
    receipt_jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_ECON_ISOLATION_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido no receptor L10 Quórum: {self.schema_version!r}."
            )
        if self.target is not EconGovernanceTarget.L10_QUORUM:
            raise ValueError(
                "FAIL_CLOSED: target do veredito L10 deve ser EconGovernanceTarget.L10_QUORUM."
            )
        if self.quorum_threshold != "4/7":
            raise ValueError("FAIL_CLOSED: quorum_threshold do receptor L10 deve ser '4/7'.")
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(
            self.receipt_jcs_sha256,
            field_name="receipt_jcs_sha256",
            reject_uniform_placeholder=True,
        )
        if isinstance(self.effective_vote_weight, bool) or not isinstance(
            self.effective_vote_weight, int
        ):
            raise EconIsolationViolationError(
                "effective_vote_weight inválido no veredito L10 Quórum.",
                target=EconGovernanceTarget.L10_QUORUM,
                requested_vote_weight=self.effective_vote_weight,
                tag_present=self.isolation_tag,
            )
        if self.is_economic_payload and (
            self.effective_vote_weight != ECON_EFFECTIVE_VOTE_WEIGHT
            or self.isolation_tag != RESOURCE_PROVISIONING_ONLY
        ):
            raise EconIsolationViolationError(
                "Invariante FC-07 violada no veredito L10 Quórum: payload econômico deve ter "
                "RESOURCE_PROVISIONING_ONLY e effective_vote_weight == 0.",
                target=EconGovernanceTarget.L10_QUORUM,
                requested_vote_weight=self.effective_vote_weight,
                tag_present=self.isolation_tag,
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito do receptor L10 Quórum em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "target": self.target.value,
            "quorum_session_id": self.quorum_session_id,
            "voter_id": self.voter_id,
            "vote": self.vote,
            "quorum_threshold": self.quorum_threshold,
            "accepted": self.accepted,
            "is_economic_payload": self.is_economic_payload,
            "effective_vote_weight": self.effective_vote_weight,
            "isolation_tag": self.isolation_tag,
            "reason_code": self.reason_code,
            "reason_pt_br": self.reason_pt_br,
            "normative_gates": dict(self.normative_gates),
            "receipt_jcs_sha256": self.receipt_jcs_sha256,
        }


@runtime_checkable
class EconIsolationGuardPort(Protocol):
    """Protocolo estrutural para isolamento econômico fail-closed `FC-07` (`ECON -.-> V4`)."""

    def enforce_economic_isolation(
        self,
        *,
        target: EconGovernanceTarget,
        source_domain: str = EconPayloadOrigin.GOVERNANCE_NATIVE.value,
        isolation_tag: str | None = None,
        vote_weight: int | float = 0,
        economic_payload: EconomicIsolationPayload | Mapping[str, Any] | None = None,
        requested_action: str = "",
    ) -> EconIsolationCheckResult:
        """Valida isolamento econômico fail-closed (`RESOURCE_PROVISIONING_ONLY` e `vote_weight == 0`)."""
        ...

    def receive_l7_governance_input(
        self, request: L7GovernanceDecisionRequest
    ) -> L7GovernanceDecisionVerdict:
        """Receptor `L7` com guarda fail-closed `ECON_ISOLATION_VIOLATION`."""
        ...

    def receive_l10_quorum_input(self, request: L10QuorumVoteRequest) -> L10QuorumVoteVerdict:
        """Receptor `L10 Quórum` (`4/7`) com guarda fail-closed `ECON_ISOLATION_VIOLATION`."""
        ...

    def evaluate_model_registry_promotion(
        self, request: ModelRegistryPromotionRequest
    ) -> ModelRegistryPromotionVerdict:
        """Receptor `ModelRegistry` com guarda fail-closed `ECON_ISOLATION_VIOLATION`."""
        ...


# ---------------------------------------------------------------------------
# Contratos de Mapeamento P2 e Manifesto/Agregador Executável `ADV-SA-01..ADV-SA-14` (`P4-R5`)
# ---------------------------------------------------------------------------


class AdvSaExecutionScope(StrEnum):
    """Escopo de execução de cada cenário adversarial `ADV-SA-01..ADV-SA-14`."""

    QUADRATIC_AGI_RUNTIME = "QUADRATIC_AGI_RUNTIME"
    CROSS_REPO_EXTERNAL = "CROSS_REPO_EXTERNAL"


class AdvSaScenarioStatus(StrEnum):
    """Estado verificado de cada cenário no agregador executável `ADV-SA-01..ADV-SA-14`."""

    PASS = "PASS"
    FAIL = "FAIL"
    EXTERNAL_REPO_SCOPE = "EXTERNAL_REPO_SCOPE"
    NOT_RUN = "NOT_RUN"


@dataclass(frozen=True)
class P2RuntimeErrorMapping:
    """Mapeamento determinístico entre um erro/código de runtime e `P2CanonicalErrorCode`."""

    source_domain: str
    runtime_code: str
    p2_code: P2CanonicalErrorCode
    fail_closed: bool = True
    reason_pt_br: str = ""

    def __post_init__(self) -> None:
        _require_non_empty_str(self.source_domain, field_name="source_domain")
        _require_non_empty_str(self.runtime_code, field_name="runtime_code")
        if not isinstance(self.p2_code, P2CanonicalErrorCode):
            raise ValueError(
                f"FAIL_CLOSED: p2_code deve ser instância de P2CanonicalErrorCode, obtido {self.p2_code!r}."
            )
        if self.fail_closed is not True:
            raise ValueError("FAIL_CLOSED: mapeamento P2 deve preservar fail_closed=True.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o mapeamento de erro P2 em dicionário JSON determinístico."""
        return {
            "source_domain": self.source_domain,
            "runtime_code": self.runtime_code,
            "p2_code": self.p2_code.value,
            "fail_closed": True,
            "reason_pt_br": self.reason_pt_br,
        }


@dataclass(frozen=True)
class AdvSaScenarioSpec:
    """Especificação canônica de um cenário adversarial `ADV-SA-01..ADV-SA-14`."""

    scenario_id: str
    invariant_id: str
    rule_id: str
    title_pt_br: str
    expected_p2_codes: tuple[P2CanonicalErrorCode, ...]
    execution_scope: AdvSaExecutionScope
    owner_repo: str
    test_ref: str

    def __post_init__(self) -> None:
        if self.scenario_id not in ADV_SA_SCENARIO_IDS:
            raise ValueError(
                f"FAIL_CLOSED: scenario_id fora da faixa canônica ADV-SA-01..ADV-SA-14: {self.scenario_id!r}."
            )
        if self.invariant_id not in ADV_SA_INVARIANT_IDS:
            raise ValueError(
                f"FAIL_CLOSED: invariant_id fora da faixa canônica SA-I01..SA-I14: {self.invariant_id!r}."
            )
        _require_non_empty_str(self.rule_id, field_name="rule_id")
        _require_non_empty_str(self.title_pt_br, field_name="title_pt_br")
        _require_non_empty_str(self.owner_repo, field_name="owner_repo")
        _require_non_empty_str(self.test_ref, field_name="test_ref")
        if not isinstance(self.execution_scope, AdvSaExecutionScope):
            raise ValueError(
                f"FAIL_CLOSED: execution_scope inválido para {self.scenario_id}: {self.execution_scope!r}."
            )
        if not self.expected_p2_codes or any(
            not isinstance(code, P2CanonicalErrorCode) for code in self.expected_p2_codes
        ):
            raise ValueError(
                f"FAIL_CLOSED: expected_p2_codes deve conter apenas P2CanonicalErrorCode em {self.scenario_id}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação do cenário adversarial em dicionário JSON."""
        return {
            "scenario_id": self.scenario_id,
            "invariant_id": self.invariant_id,
            "rule_id": self.rule_id,
            "title_pt_br": self.title_pt_br,
            "expected_p2_codes": [code.value for code in self.expected_p2_codes],
            "execution_scope": self.execution_scope.value,
            "owner_repo": self.owner_repo,
            "test_ref": self.test_ref,
        }


@dataclass(frozen=True)
class AdvSaScenarioResult:
    """Resultado executável de um cenário `ADV-SA-01..ADV-SA-14` sob disciplina `tau`."""

    scenario_id: str
    invariant_id: str
    rule_id: str
    execution_scope: AdvSaExecutionScope
    status: AdvSaScenarioStatus
    expected_p2_codes: tuple[P2CanonicalErrorCode, ...]
    observed_p2_codes: tuple[P2CanonicalErrorCode, ...]
    evidence_pt_br: str
    test_ref: str

    def __post_init__(self) -> None:
        if self.scenario_id not in ADV_SA_SCENARIO_IDS:
            raise ValueError(
                f"FAIL_CLOSED: scenario_id inválido no resultado: {self.scenario_id!r}."
            )
        if self.invariant_id not in ADV_SA_INVARIANT_IDS:
            raise ValueError(
                f"FAIL_CLOSED: invariant_id inválido no resultado: {self.invariant_id!r}."
            )
        _require_non_empty_str(self.rule_id, field_name="rule_id")
        _require_non_empty_str(self.evidence_pt_br, field_name="evidence_pt_br")
        _require_non_empty_str(self.test_ref, field_name="test_ref")
        if not isinstance(self.execution_scope, AdvSaExecutionScope):
            raise ValueError(f"FAIL_CLOSED: execution_scope inválido: {self.execution_scope!r}.")
        if not isinstance(self.status, AdvSaScenarioStatus):
            raise ValueError(f"FAIL_CLOSED: status inválido: {self.status!r}.")
        if any(not isinstance(code, P2CanonicalErrorCode) for code in self.expected_p2_codes):
            raise ValueError("FAIL_CLOSED: expected_p2_codes contém valor não canônico.")
        if any(not isinstance(code, P2CanonicalErrorCode) for code in self.observed_p2_codes):
            raise ValueError("FAIL_CLOSED: observed_p2_codes contém valor não canônico.")
        if (
            self.execution_scope is AdvSaExecutionScope.CROSS_REPO_EXTERNAL
            and self.status is AdvSaScenarioStatus.PASS
        ):
            raise ValueError(
                f"FAIL_CLOSED: cenário externo {self.scenario_id} não pode fabricar status PASS."
            )
        if self.status is AdvSaScenarioStatus.PASS:
            missing = [
                code.value for code in self.expected_p2_codes if code not in self.observed_p2_codes
            ]
            if missing:
                raise ValueError(
                    f"FAIL_CLOSED: cenário {self.scenario_id} marcado PASS sem observar códigos P2 "
                    f"esperados: {missing!r}."
                )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do cenário adversarial em dicionário JSON determinístico."""
        return {
            "scenario_id": self.scenario_id,
            "invariant_id": self.invariant_id,
            "rule_id": self.rule_id,
            "execution_scope": self.execution_scope.value,
            "status": self.status.value,
            "expected_p2_codes": [code.value for code in self.expected_p2_codes],
            "observed_p2_codes": [code.value for code in self.observed_p2_codes],
            "evidence_pt_br": self.evidence_pt_br,
            "test_ref": self.test_ref,
        }


@dataclass(frozen=True)
class AdvSaManifestReport:
    """Relatório selado por JCS SHA-256 do manifesto/agregador executável `ADV-SA-01..ADV-SA-14`."""

    schema_version: str
    canonicalization: str
    p2_canonical_codes: tuple[str, ...]
    scenario_ids: tuple[str, ...]
    scenarios: tuple[AdvSaScenarioSpec, ...]
    results: tuple[AdvSaScenarioResult, ...]
    executed_local_count: int
    passed_local_count: int
    failed_local_count: int
    external_scope_count: int
    all_local_passed: bool
    normative_gates: Mapping[str, str]
    jcs_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION:
            raise ValueError(
                f"FAIL_CLOSED: schema_version inválido no manifesto ADV-SA: {self.schema_version!r}."
            )
        if self.canonicalization != USF_P7_AGI_CANONICALIZATION:
            raise ValueError(
                f"FAIL_CLOSED: canonicalization inválida no manifesto ADV-SA: {self.canonicalization!r}."
            )
        if tuple(self.p2_canonical_codes) != P2_CANONICAL_ERROR_CODES:
            raise ValueError(
                "FAIL_CLOSED: p2_canonical_codes deve conter exatamente os 5 códigos canônicos P2."
            )
        if tuple(self.scenario_ids) != ADV_SA_SCENARIO_IDS:
            raise ValueError(
                "FAIL_CLOSED: scenario_ids deve cobrir exatamente ADV-SA-01..ADV-SA-14 em ordem canônica."
            )
        if tuple(spec.scenario_id for spec in self.scenarios) != ADV_SA_SCENARIO_IDS:
            raise ValueError(
                "FAIL_CLOSED: lista de especificações deve cobrir exatamente ADV-SA-01..ADV-SA-14."
            )
        if tuple(res.scenario_id for res in self.results) != ADV_SA_SCENARIO_IDS:
            raise ValueError(
                "FAIL_CLOSED: lista de resultados deve cobrir exatamente ADV-SA-01..ADV-SA-14."
            )
        expected_local = sum(
            1
            for res in self.results
            if res.execution_scope is AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME
        )
        expected_passed = sum(
            1
            for res in self.results
            if res.execution_scope is AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME
            and res.status is AdvSaScenarioStatus.PASS
        )
        expected_failed = sum(
            1
            for res in self.results
            if res.execution_scope is AdvSaExecutionScope.QUADRATIC_AGI_RUNTIME
            and res.status is not AdvSaScenarioStatus.PASS
        )
        expected_external = sum(
            1
            for res in self.results
            if res.execution_scope is AdvSaExecutionScope.CROSS_REPO_EXTERNAL
        )
        if (
            self.executed_local_count != expected_local
            or self.passed_local_count != expected_passed
            or self.failed_local_count != expected_failed
            or self.external_scope_count != expected_external
            or self.all_local_passed != (expected_local > 0 and expected_failed == 0)
        ):
            raise ValueError(
                "FAIL_CLOSED: contagens agregadas do manifesto ADV-SA inconsistentes com os resultados."
            )
        _require_canonical_normative_gates(self.normative_gates)
        _require_sha256_hex64(
            self.jcs_sha256,
            field_name="jcs_sha256",
            reject_uniform_placeholder=True,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório do manifesto/agregador ADV-SA em dicionário JSON determinístico."""
        return {
            "schema_version": self.schema_version,
            "canonicalization": self.canonicalization,
            "p2_canonical_codes": list(self.p2_canonical_codes),
            "scenario_ids": list(self.scenario_ids),
            "scenarios": [spec.to_dict() for spec in self.scenarios],
            "results": [res.to_dict() for res in self.results],
            "executed_local_count": self.executed_local_count,
            "passed_local_count": self.passed_local_count,
            "failed_local_count": self.failed_local_count,
            "external_scope_count": self.external_scope_count,
            "all_local_passed": self.all_local_passed,
            "normative_gates": dict(self.normative_gates),
            "jcs_sha256": self.jcs_sha256,
        }


@runtime_checkable
class P2RuntimeAndAdvSaManifestPort(Protocol):
    """Protocolo estrutural para mapeamento de erros P2 e agregador executável `ADV-SA-01..ADV-SA-14`."""

    def map_runtime_error_to_p2(
        self,
        error_or_code: BaseException | str | Any,
        *,
        domain: str = "",
    ) -> P2RuntimeErrorMapping:
        """Mapeia erro/código/veredito de runtime para o enum canônico `P2CanonicalErrorCode`."""
        ...

    def list_adv_sa_scenarios(self) -> tuple[AdvSaScenarioSpec, ...]:
        """Retorna o catálogo canônico imutável dos 14 cenários `ADV-SA-01..ADV-SA-14`."""
        ...

    def execute_adv_sa_manifest(self) -> AdvSaManifestReport:
        """Executa o agregador `ADV-SA-01..ADV-SA-14` e retorna relatório selado por JCS SHA-256."""
        ...


__all__ = [
    "ADV_SA_INVARIANT_IDS",
    "ADV_SA_SCENARIO_IDS",
    "AGI_ACTION_GATES",
    "AGI_ACTION_GATE_FAIL_STAGE",
    "AGI_ACTION_GATE_FUNNEL_STAGES",
    "AGI_ADV_SA_14_FINDING_ID",
    "AGI_AGITB_SIGNALS_COUNT",
    "AGI_ASI_GOVERNANCE_LEVELS",
    "AGI_ASM_INVARIANTS",
    "AGI_DPG_S1_STATUS_CODE",
    "AGI_EPISTEMIC_CLAIM_SEPARATION",
    "AGI_EVAL_AXES",
    "AGI_FC10_RULE_ID",
    "AGI_INV_ARKHE_IDS",
    "AGI_MODEL_REGISTRY_OPERATIONS",
    "AGI_O06_CHECKLIST_TOTAL",
    "AGI_SEAMS",
    "AGI_SIMULATION_ORIGIN_LOCAL_AER_IDEAL",
    "AGI_STANDALONE_SIX_LAYERS",
    "ARKHE_JOB_PROTOCOL_STAGES",
    "ARKHE_JOB_PROTOCOL_VERSION",
    "ARKHE_P2P_AEAD_CIPHER",
    "ARKHE_P2P_CONTENT_HASH",
    "ARKHE_P2P_SYMMETRIC_NAT_NOTICE",
    "ARKHE_SDP1_PREFIX",
    "ECON_ALLOWED_PROVISIONING_ACTIONS",
    "ECON_EFFECTIVE_VOTE_WEIGHT",
    "ECON_ISOLATION_ADVERSARIAL_ID",
    "ECON_ISOLATION_RULE_ID",
    "ECON_ISOLATION_TAG",
    "ECON_ISOLATION_VIOLATION_CODE",
    "ECON_ORIGIN_DOMAINS",
    "P2_CANONICAL_ERROR_CODES",
    "P2P_BROWSER_FORBIDDEN_TRANSPORTS",
    "RESOURCE_PROVISIONING_ONLY",
    "USF_P7_ADV_SA_MANIFEST_SCHEMA_VERSION",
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
    "USF_P7_DEPIN_JOB_SCHEMA_VERSION",
    "USF_P7_DPG_S1_PROMOTION_SCHEMA_VERSION",
    "USF_P7_ECON_ISOLATION_SCHEMA_VERSION",
    "USF_P7_P2P_VALIDATION_SCHEMA_VERSION",
    "USF_P7_STANDALONE_APP_SNAPSHOT_ALLOWED_KEYS",
    "USF_P7_STANDALONE_APP_SNAPSHOT_SCHEMA_VERSION",
    "ActionGateFunnelSummary",
    "AdvSaExecutionScope",
    "AdvSaManifestReport",
    "AdvSaScenarioResult",
    "AdvSaScenarioSpec",
    "AdvSaScenarioStatus",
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
    "ArkheSdp1Envelope",
    "AuditCalibrationO06Summary",
    "AuthorityEligibility",
    "BitstringStatusState",
    "DepinJobProtocolRequest",
    "DepinJobProtocolVerdict",
    "DepinJobStage",
    "DepinJobVerdictCode",
    "DpgS1FilterSummary",
    "DpgS1PromotionRequest",
    "DpgS1PromotionVerdict",
    "DpgS1PromotionVerdictCode",
    "EconGovernanceTarget",
    "EconIsolationCheckResult",
    "EconIsolationGuardPort",
    "EconIsolationViolationError",
    "EconPayloadOrigin",
    "EconomicIsolationPayload",
    "EvidenceProvenanceOrigin",
    "Fc10FreezeGateAssessment",
    "Fc10FreezeGateError",
    "FreezeGateState",
    "GovernanceL7L10Summary",
    "L7GovernanceDecisionRequest",
    "L7GovernanceDecisionVerdict",
    "L10QuorumVoteRequest",
    "L10QuorumVoteVerdict",
    "ModelRegistryOperation",
    "ModelRegistryPromotionRequest",
    "ModelRegistryPromotionVerdict",
    "ModelRegistryVerdict",
    "OPERATIONAL_PROFILES",
    "OperationalProfile",
    "P2CanonicalErrorCode",
    "P2RuntimeAndAdvSaManifestPort",
    "P2RuntimeErrorMapping",
    "P2pBoundaryValidationRequest",
    "P2pBoundaryValidationVerdict",
    "P2pBoundaryVerdictCode",
    "P2pMandateAdmissionRequest",
    "P2pNodeProfile",
    "P2pPeerObservation",
    "P2pTransportKind",
    "P2pWorkerStopObservation",
    "StandaloneAppAgiSnapshot",
    "StandaloneAppLayerSummary",
    "StandaloneAppSnapshot",
    "UsfP7AgiSnapshot",
    "UsfP7AgiStudioPort",
    "UsfP7StandaloneAppPort",
    "WorkerContainmentState",
    "WormGraphNegSummary",
    "resolve_operational_profile",
    "validate_arkhe_sdp1_envelope",
    "validate_depin_job_protocol_sequence",
    "validate_p2p_node_transport_boundary",
    "validate_p2p_p0_admission",
    "validate_p2p_peers_no_mocks",
    "validate_tau_authority_gate",
    "validate_worker_containment_ack_not_stopped",
]
