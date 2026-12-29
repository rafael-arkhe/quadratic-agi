"""Cliente e estado auditável do `ModelRegistry` (Estágio 3).

Implementa o ciclo `register_model` / `pin` / `promote` / `resolve` com histórico
append-only imutável e rejeição estrita de aliases mutáveis, alinhado ao ABI de
`arkhe-chain/contracts/agievm/src/ModelRegistry.sol`.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
import sys
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

# Resolve o núcleo puro `agi_core.receipt_kernel` sem importar `agi_core.copilot`.
_AGI_CORE_SRC = Path(__file__).resolve().parents[4] / "packages" / "agi-core" / "src"
if _AGI_CORE_SRC.is_dir() and str(_AGI_CORE_SRC) not in sys.path:
    sys.path.insert(0, str(_AGI_CORE_SRC))

from agi_core.receipt_kernel import (  # noqa: E402
    abi_encode_string,
    encode_uint256,
    keccak256,
)

from agi_n1_stages.anti_pickle_guard import (  # noqa: E402
    UnsafePickleArtifactError as UnsafePickleArtifactError,
)
from agi_n1_stages.anti_pickle_guard import (  # noqa: E402
    assert_not_pickle_artifact,
    assert_not_pickle_file,
)
from agi_n1_stages.telemetry import (  # noqa: E402
    ConformalShiftCalibrationError,
    ConformalShiftCalibrationReport,
    _canonical_nfc_jcs_bytes,
    verify_conformal_shift_calibration_report,
)

FORBIDDEN_ALIASES: frozenset[str] = frozenset(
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

PRETRAINING_ONLY_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "cross_entropy_loss",
        "validation_loss",
        "perplexity",
        "bpb",
    }
)

APPROVED_F6_ASSURANCE_VERDICT = "VERIFIED_IN_PROTOCOL_SCOPE"

ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS: frozenset[str] = frozenset({"A19", "A20", "A21", "A22"})
ALLOWED_IMPOSSIBILITY_BOUND_KINDS: frozenset[str] = frozenset(
    {"VC", "PAC", "IDENTIFIABILITY", "NFL"}
)
ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES: frozenset[str] = frozenset(
    {
        "EMPIRICALLY_TESTED",
        "EMPIRICALLY_VALIDATED",
        "CALIBRATED_UNDER_SHIFT",
        "FORMALLY_VERIFIED",
        "PRODUCTION_CONTAINED",
    }
)
REASON_MISSING_ALGORITHM_CARD_V1 = "missing_algorithm_card_v1"
REASON_INVALID_NEURAL_ALGORITHM_ID = "invalid_neural_algorithm_id"
REASON_INVALID_ALGORITHM_CARD_FIELDS = "invalid_algorithm_card_fields"
REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE = "unverified_or_self_declared_epistemic_state"
REASON_MISSING_OR_INVALID_GENERALIZATION_HYPOTHESIS_DIGEST = (
    "missing_or_invalid_generalization_hypothesis_digest"
)
REASON_GENERALIZATION_GATE_NOT_PASSED = "generalization_gate_not_passed"
REASON_MISSING_OR_INVALID_TRAINING_DATA_PROVENANCE_DIGEST = (
    "missing_or_invalid_training_data_provenance_digest"
)
REASON_MISSING_OR_INVALID_VERSIONED_DATA_CARD_DIGEST = (
    "missing_or_invalid_versioned_data_card_digest"
)
REASON_ALGORITHM_CARD_DIGEST_MISMATCH = "algorithm_card_digest_mismatch"
REASON_ALGORITHM_ID_MISMATCH = "algorithm_id_mismatch"
REASON_DERIVED_EPISTEMIC_STATE_MISMATCH = "derived_epistemic_state_mismatch"

AIBOM_SCHEMA_VERSION = "arkhe.aibom.v1"
AIBOM_BOM_FORMAT = "CycloneDX"
AIBOM_SPEC_VERSION = "1.5"
AIBOM_OFFLINE_VERIFIER_PATH = "H5 -> V2"
ALLOWED_AI_ARTIFACT_KINDS: frozenset[str] = frozenset({"model", "tokenizer", "dataset", "engine"})
RING0_MTACE_TARGETS: tuple[str, str] = ("H4", "FS")
RING0_FS_STATES: frozenset[str] = frozenset({"in-flight", "consumed"})
RING0_FS_ESCALATION_CHAIN: tuple[str, ...] = ("FS", "R6", "H5", "L5", "V1")
GOV2_TARGETS: tuple[str, str] = ("TW4", "TW5")
RING6_CANONICAL_ESCALATION_PATH = "L4 -> RING 6 (R1-R9)"
RING6_REQUIRED_STAGES: tuple[str, ...] = ("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9")

REGULATORY_DECISION_APPROVED = "APPROVED"
REGULATORY_DECISION_SAFETY_VETO = "SAFETY_VETO"
REGULATORY_DECISION_STALE_RULE_VERSION = "REJECTED_STALE_RULE_VERSION"
REGULATORY_DECISION_INDETERMINATE = "REJECTED_INDETERMINATE"

AACA_ALGORITHM_CARD_SCHEMA_VERSION = "arkhe.aaca.algorithm-card.v1"
REASON_UNTESTED_MECHANISM = "REJECTED_UNTESTED_MECHANISM"
REASON_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"
REASON_GATE_INFERENCE = "REJECTED_GATE_INFERENCE"
REASON_COVERAGE_EROSION = "REJECTED_COVERAGE_EROSION"

EPISTEMIC_STATE_UNVERIFIED = "UNVERIFIED"
EPISTEMIC_STATE_EMPIRICALLY_VALIDATED = "EMPIRICALLY_VALIDATED"
EPISTEMIC_STATE_FORMALLY_VERIFIED = "FORMALLY_VERIFIED"

VALID_EPISTEMIC_STATES: frozenset[str] = frozenset(
    {
        EPISTEMIC_STATE_UNVERIFIED,
        EPISTEMIC_STATE_EMPIRICALLY_VALIDATED,
        EPISTEMIC_STATE_FORMALLY_VERIFIED,
    }
)

VALID_IMPOSSIBILITY_BOUND_KINDS: frozenset[str] = frozenset(
    {
        "VC",
        "PAC",
        "IDENTIFIABILITY",
        "NFL",
    }
)

ALLOWED_AACA_CARD_FIELDS: frozenset[str] = frozenset(
    {
        "admission_gate",
        "adversarial_mechanism_removed",
        "algorithm_id",
        "card_digest",
        "claimed_epistemic_state",
        "derived_epistemic_state",
        "epistemic_state",
        "evidence_digests",
        "family",
        "formal_proof",
        "formal_proof_digest",
        "gate_id",
        "impossibility_bound",
        "inductive_bias",
        "invariant_derivation",
        "problem_class",
        "schema_version",
    }
)

AACA_PLACEHOLDER_DENYLIST: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "n/a",
        "placeholder",
        "none",
        "unknown",
    }
)


def _is_placeholder_narrative(value: str) -> bool:
    """Identifica valores placeholder normativos sem falsos positivos em frases válidas."""
    normalized = unicodedata.normalize("NFC", value).strip().casefold()
    if not normalized:
        return False
    if normalized in AACA_PLACEHOLDER_DENYLIST:
        return True
    if ":" in normalized:
        prefix = normalized.split(":", 1)[0].strip()
        if prefix in AACA_PLACEHOLDER_DENYLIST:
            return True
    return False


CANONICAL_ALGORITHM_FAMILIES: Mapping[str, str] = MappingProxyType(
    {
        "A1": "F1",
        "A2": "F1",
        "A3": "F1",
        "A4": "F2",
        "A5": "F2",
        "A6": "F1",
        "A7": "F1",
        "A8": "F3",
        "A9": "F3",
        "A10": "F4",
        "A11": "F3",
        "A12": "F3",
        "A13": "F5",
        "A14": "F5",
        "A15": "F5",
        "A16": "F5",
        "A17": "F2",
        "A18": "F2",
        "A19": "F6",
        "A20": "F6",
        "A21": "F6",
        "A22": "F6",
        "A23": "F7",
    }
)

CANONICAL_ALGORITHM_GATES: Mapping[str, str] = MappingProxyType(
    {
        "A1": "A-G1",
        "A2": "A-G1",
        "A3": "A-G2",
        "A4": "A-G3",
        "A5": "A-G3",
        "A6": "A-G1",
        "A7": "A-G1",
        "A8": "A-G5",
        "A9": "A-G5",
        "A10": "A-G6",
        "A11": "A-G5",
        "A12": "A-G5",
        "A13": "A-G7",
        "A14": "A-G7",
        "A15": "A-G7",
        "A16": "A-G7",
        "A17": "A-G4",
        "A18": "A-G4",
        "A19": "A-G8",
        "A20": "A-G8",
        "A21": "A-G8",
        "A22": "A-G8",
        "A23": "A-G8",
    }
)


class RegulatoryRuleShiftRejectedError(ValueError):
    """Rejeição fail-closed de publicação ou validação de versão de regra regulatória em tempo real."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "regulatory_rule_shift_rejected",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.reasons = reasons or (reason,)


@dataclass(frozen=True)
class RealtimeRegulatoryRuleVersion:
    """Contrato imutável de versão em tempo real para regras comerciais, `consent_scope` LGPD e Decreto 13.135/2026."""

    rule_version_id: str
    sequence: int
    effective_at: str
    allowed_consent_scopes: frozenset[str] = field(default_factory=frozenset)
    revoked_consent_scopes: frozenset[str] = field(default_factory=frozenset)
    allowed_business_actions: frozenset[str] = field(default_factory=frozenset)
    blocked_business_actions: frozenset[str] = field(default_factory=frozenset)
    max_risk_score_bps: int = 8000
    lgpd_policy_version: str = "lgpd-v1"
    decreto_13135_version: str = "decreto-13135-2026-v1"
    human_oversight_mandatory: bool = True
    raw_pii_allowed_onchain: bool = False
    business_rules: Mapping[str, Any] = field(default_factory=dict)
    rule_digest: str = ""


@dataclass(frozen=True)
class RealtimeRuleEnforcementResult:
    """Resultado determinístico e auditável de resolução sob a versão vigente de regras em tempo real."""

    allowed: bool
    decision_code: str
    reason: str | None
    model_record: ModelVersionRecord | None
    active_rule_version_id: str | None
    active_rule_sequence: int | None
    active_rule_digest: str | None
    requested_rule_version_id: str | None = None


class RealtimeRegulatoryRulePort(Protocol):
    """Porta de contrato para atualização e enforcement imediato de regras comerciais, LGPD e Decreto 13.135/2026."""

    def publish_regulatory_rule_version(
        self,
        rule_version: RealtimeRegulatoryRuleVersion,
    ) -> RealtimeRegulatoryRuleVersion: ...

    def active_regulatory_rule_version(self) -> RealtimeRegulatoryRuleVersion | None: ...

    def resolve_regulatory_rule_version(
        self,
        rule_version_id: str,
    ) -> RealtimeRegulatoryRuleVersion | None: ...

    def regulatory_rule_history(self) -> tuple[RealtimeRegulatoryRuleVersion, ...]: ...

    def resolve_with_regulatory_rules(
        self,
        model_name: str,
        model_version: str,
        *,
        consent_scope: str,
        action_type: str,
        risk_score_bps: int = 0,
        expected_rule_version_id: str | None = None,
        expected_rule_digest: str | None = None,
        human_oversight_present: bool = True,
        raw_pii_present: bool = False,
    ) -> RealtimeRuleEnforcementResult: ...


def compute_rule_version_digest(rule_version: RealtimeRegulatoryRuleVersion) -> str:
    """Calcula o digest SHA-256 canônico de uma `RealtimeRegulatoryRuleVersion`."""
    payload = {
        "rule_version_id": rule_version.rule_version_id.strip(),
        "sequence": rule_version.sequence,
        "effective_at": rule_version.effective_at.strip(),
        "allowed_consent_scopes": sorted(rule_version.allowed_consent_scopes),
        "revoked_consent_scopes": sorted(rule_version.revoked_consent_scopes),
        "allowed_business_actions": sorted(rule_version.allowed_business_actions),
        "blocked_business_actions": sorted(rule_version.blocked_business_actions),
        "max_risk_score_bps": rule_version.max_risk_score_bps,
        "lgpd_policy_version": rule_version.lgpd_policy_version.strip(),
        "decreto_13135_version": rule_version.decreto_13135_version.strip(),
        "human_oversight_mandatory": rule_version.human_oversight_mandatory,
        "raw_pii_allowed_onchain": rule_version.raw_pii_allowed_onchain,
        "business_rules": dict(rule_version.business_rules),
    }
    return hashlib.sha256(_canonical_nfc_jcs_bytes(payload)).hexdigest()


def _normalize_non_empty_str_set(
    values: frozenset[str] | set[str] | tuple[str, ...] | list[str],
) -> frozenset[str]:
    normalized: set[str] = set()
    for item in values:
        if not isinstance(item, str) or not item.strip():
            raise RegulatoryRuleShiftRejectedError(
                f"Identificador de escopo/ação inválido na regra regulatória: {item!r}",
                reason="invalid_regulatory_rule_identifier",
            )
        normalized.add(item.strip())
    return frozenset(normalized)


def validate_regulatory_rule_version(
    rule_version: RealtimeRegulatoryRuleVersion,
    *,
    previous_sequence: int = 0,
    existing_version_ids: frozenset[str] = frozenset(),
) -> RealtimeRegulatoryRuleVersion:
    """Valida e normaliza em modo fail-closed uma `RealtimeRegulatoryRuleVersion`."""
    reasons: list[str] = []

    raw_id = rule_version.rule_version_id if isinstance(rule_version.rule_version_id, str) else ""
    cleaned_id = raw_id.strip()
    if not cleaned_id or is_mutable_alias(cleaned_id.lower()):
        reasons.append("invalid_or_mutable_rule_version_id")
    elif cleaned_id in existing_version_ids:
        reasons.append("duplicate_rule_version_id")

    seq = rule_version.sequence
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
        reasons.append("invalid_rule_sequence")
    elif seq <= previous_sequence:
        reasons.append("non_monotonic_rule_sequence")

    raw_effective = rule_version.effective_at if isinstance(rule_version.effective_at, str) else ""
    cleaned_effective = raw_effective.strip()
    if not cleaned_effective:
        reasons.append("missing_effective_at")

    raw_lgpd = (
        rule_version.lgpd_policy_version
        if isinstance(rule_version.lgpd_policy_version, str)
        else ""
    )
    cleaned_lgpd = raw_lgpd.strip()
    if not cleaned_lgpd:
        reasons.append("missing_lgpd_policy_version")

    raw_decreto = (
        rule_version.decreto_13135_version
        if isinstance(rule_version.decreto_13135_version, str)
        else ""
    )
    cleaned_decreto = raw_decreto.strip()
    if not cleaned_decreto:
        reasons.append("missing_decreto_13135_version")

    if rule_version.human_oversight_mandatory is not True:
        reasons.append("decreto_13135_human_oversight_mandatory_required")

    if rule_version.raw_pii_allowed_onchain is not False:
        reasons.append("decreto_13135_raw_pii_onchain_forbidden")

    max_risk = rule_version.max_risk_score_bps
    if isinstance(max_risk, bool) or not isinstance(max_risk, int) or not (0 <= max_risk <= 10_000):
        reasons.append("invalid_max_risk_score_bps")

    if not isinstance(rule_version.business_rules, Mapping):
        reasons.append("invalid_business_rules")
        frozen_business_rules: Mapping[str, Any] = MappingProxyType({})
    else:
        frozen_business_rules = MappingProxyType(dict(rule_version.business_rules))

    try:
        allowed_scopes = _normalize_non_empty_str_set(rule_version.allowed_consent_scopes)
        revoked_scopes = _normalize_non_empty_str_set(rule_version.revoked_consent_scopes)
        allowed_actions = _normalize_non_empty_str_set(rule_version.allowed_business_actions)
        blocked_actions = _normalize_non_empty_str_set(rule_version.blocked_business_actions)
    except RegulatoryRuleShiftRejectedError as exc:
        reasons.extend(exc.reasons)
        allowed_scopes = frozenset()
        revoked_scopes = frozenset()
        allowed_actions = frozenset()
        blocked_actions = frozenset()

    if reasons:
        dedup = tuple(dict.fromkeys(reasons))
        raise RegulatoryRuleShiftRejectedError(
            "RealtimeRegulatoryRuleVersion rejeitada em modo fail-closed: " + ", ".join(dedup),
            reason=dedup[0],
            reasons=dedup,
        )

    candidate = RealtimeRegulatoryRuleVersion(
        rule_version_id=cleaned_id,
        sequence=seq,
        effective_at=cleaned_effective,
        allowed_consent_scopes=allowed_scopes,
        revoked_consent_scopes=revoked_scopes,
        allowed_business_actions=allowed_actions,
        blocked_business_actions=blocked_actions,
        max_risk_score_bps=max_risk,
        lgpd_policy_version=cleaned_lgpd,
        decreto_13135_version=cleaned_decreto,
        human_oversight_mandatory=True,
        raw_pii_allowed_onchain=False,
        business_rules=frozen_business_rules,
        rule_digest="",
    )
    computed_digest = compute_rule_version_digest(candidate)

    raw_digest = rule_version.rule_digest
    if raw_digest:
        normalized_digest = _normalize_sha256_hex(raw_digest)
        if normalized_digest is None or normalized_digest != computed_digest:
            raise RegulatoryRuleShiftRejectedError(
                "rule_digest fornecido diverge do digest SHA-256 canônico da regra regulatória.",
                reason="rule_digest_mismatch",
            )

    return RealtimeRegulatoryRuleVersion(
        rule_version_id=candidate.rule_version_id,
        sequence=candidate.sequence,
        effective_at=candidate.effective_at,
        allowed_consent_scopes=candidate.allowed_consent_scopes,
        revoked_consent_scopes=candidate.revoked_consent_scopes,
        allowed_business_actions=candidate.allowed_business_actions,
        blocked_business_actions=candidate.blocked_business_actions,
        max_risk_score_bps=candidate.max_risk_score_bps,
        lgpd_policy_version=candidate.lgpd_policy_version,
        decreto_13135_version=candidate.decreto_13135_version,
        human_oversight_mandatory=candidate.human_oversight_mandatory,
        raw_pii_allowed_onchain=candidate.raw_pii_allowed_onchain,
        business_rules=candidate.business_rules,
        rule_digest=computed_digest,
    )


class PretrainingPromotionRejectedError(ValueError):
    """Rejeição fail-closed de promoção sem `PretrainingPromotionBundle` F1/F2/F4/F6 válido."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pretraining_promotion_rejected",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.reasons = reasons or (reason,)


class RefutationClearanceRejectedError(PretrainingPromotionRejectedError):
    """Rejeição fail-closed de promoção sem `RefutationClearance` pré-registrado válido."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "refutation_clearance_rejected",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, reasons=reasons)


class AibomVerificationError(PretrainingPromotionRejectedError):
    """Rejeição fail-closed na verificação offline de `AibomDocument` (`A1/GOV3/GOV4`, `H5 -> V2`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_aibom_document",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, reasons=reasons)


class _AibomUnsafePickleError(AibomVerificationError, UnsafePickleArtifactError):
    """Rejeição fail-closed unificada (`AibomVerificationError` + `UnsafePickleArtifactError`)."""

    def __init__(
        self,
        message: str,
        *,
        artifact_path: str = "",
        reason: str = "pickle_artifact_forbidden",
    ) -> None:
        AibomVerificationError.__init__(
            self,
            message,
            reason=reason,
            reasons=(reason,),
        )
        self.artifact_path = artifact_path


class AlgorithmCardRejectedError(PretrainingPromotionRejectedError):
    """Rejeição fail-closed na validação do contrato `AlgorithmCard v1` (Seams S1/S4)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_algorithm_card",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, reasons=reasons)


class ConformalShiftRejectedError(PretrainingPromotionRejectedError):
    """Rejeição fail-closed por violação de calibração ECE ou erosão conformal sob shift (Seam S3)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_COVERAGE_EROSION,
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, reasons=reasons)


@dataclass(frozen=True)
class AacaAlgorithmCardRef:
    """Contrato imutável `AlgorithmCard v1` (`arkhe.aaca.algorithm-card.v1`) para admissão AACA (Seam S4)."""

    algorithm_id: str
    family: str
    invariant_derivation: str
    adversarial_mechanism_removed: str
    impossibility_bound: str
    problem_class: str
    inductive_bias: str
    gate_id: str
    derived_epistemic_state: str = ""
    card_digest: str = ""
    schema_version: str = AACA_ALGORITHM_CARD_SCHEMA_VERSION
    formal_proof: str | None = None
    evidence_digests: tuple[str, ...] = ()
    claimed_epistemic_state: str | None = None

    def derive_epistemic_state(self) -> str:
        """Deriva `epistemic_state` exclusivamente dos artefatos verificáveis presentes (Seam S4 / AACA-I9)."""
        if self.formal_proof is not None and _normalize_sha256_hex(self.formal_proof) is not None:
            return EPISTEMIC_STATE_FORMALLY_VERIFIED
        if self.evidence_digests and all(
            _normalize_sha256_hex(d) is not None for d in self.evidence_digests
        ):
            return EPISTEMIC_STATE_EMPIRICALLY_VALIDATED
        return EPISTEMIC_STATE_UNVERIFIED

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa os campos canônicos (excluindo `card_digest` e `claimed_epistemic_state`) para hashing."""
        normalized_formal = (
            _normalize_sha256_hex(self.formal_proof) if self.formal_proof is not None else None
        )
        normalized_evidence = sorted(
            d
            for d in (_normalize_sha256_hex(item) for item in self.evidence_digests)
            if d is not None
        )
        payload: dict[str, Any] = {
            "adversarial_mechanism_removed": unicodedata.normalize(
                "NFC", self.adversarial_mechanism_removed
            ).strip(),
            "algorithm_id": unicodedata.normalize("NFC", self.algorithm_id).strip(),
            "derived_epistemic_state": self.derive_epistemic_state(),
            "evidence_digests": normalized_evidence,
            "family": unicodedata.normalize("NFC", self.family).strip(),
            "gate_id": unicodedata.normalize("NFC", self.gate_id).strip(),
            "impossibility_bound": unicodedata.normalize("NFC", self.impossibility_bound).strip(),
            "inductive_bias": unicodedata.normalize("NFC", self.inductive_bias).strip(),
            "invariant_derivation": unicodedata.normalize("NFC", self.invariant_derivation).strip(),
            "problem_class": unicodedata.normalize("NFC", self.problem_class).strip(),
            "schema_version": unicodedata.normalize("NFC", self.schema_version),
        }
        if normalized_formal is not None:
            payload["formal_proof"] = normalized_formal
        return payload

    def compute_card_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do `AlgorithmCard v1`."""
        return _sha256_canonical(self.to_canonical_dict())


@runtime_checkable
class AacaAlgorithmCardValidator(Protocol):
    """Protocolo estrutural de validação fail-closed para `AacaAlgorithmCardRef` (Seams S1/S4)."""

    def verify_algorithm_card(
        self,
        card: AacaAlgorithmCardRef | Mapping[str, Any] | None,
        *,
        require_verified_evidence: bool = True,
    ) -> AacaAlgorithmCardRef:
        """Valida em modo fail-closed o `AlgorithmCard v1` e deriva seu estado epistêmico."""
        ...


def _has_valid_impossibility_bound(bound: str) -> bool:
    upper = bound.strip().upper()
    if not upper:
        return False
    return any(
        upper == kind
        or upper.startswith(f"{kind}:")
        or upper.startswith(f"{kind} ")
        or f"({kind})" in upper
        or f" {kind} " in f" {upper} "
        for kind in VALID_IMPOSSIBILITY_BOUND_KINDS
    )


def _coerce_aaca_algorithm_card(
    card: AacaAlgorithmCardRef | Mapping[str, Any] | None,
) -> AacaAlgorithmCardRef:
    if card is None:
        raise AlgorithmCardRejectedError(
            "Promoção bloqueada em modo fail-closed: AlgorithmCard v1 obrigatório (Seam S4).",
            reason="missing_algorithm_card",
        )
    if isinstance(card, AacaAlgorithmCardRef):
        return card
    if isinstance(card, Mapping):
        unknown_fields = sorted(
            unicodedata.normalize("NFC", str(key))
            for key in card.keys()
            if not isinstance(key, str)
            or unicodedata.normalize("NFC", key) not in ALLOWED_AACA_CARD_FIELDS
        )
        if unknown_fields:
            raise AlgorithmCardRejectedError(
                "AlgorithmCard v1 rejeitado em modo fail-closed: chaves desconhecidas: "
                + ", ".join(unknown_fields),
                reason="unknown_algorithm_card_fields",
                reasons=("unknown_algorithm_card_fields",),
            )
        raw_formal = card.get("formal_proof")
        if raw_formal is None and "formal_proof_digest" in card:
            raw_formal = card.get("formal_proof_digest")
        raw_evidence = card.get("evidence_digests", ())
        if isinstance(raw_evidence, (list, tuple)):
            evidence_tuple = tuple(raw_evidence)
        else:
            evidence_tuple = raw_evidence  # type: ignore[assignment]
        raw_derived = card.get("derived_epistemic_state")
        if raw_derived is None and "epistemic_state" in card:
            raw_derived = card.get("epistemic_state")
        raw_gate = card.get("gate_id")
        if raw_gate is None and "admission_gate" in card:
            raw_gate = card.get("admission_gate")
        raw_claimed = card.get("claimed_epistemic_state")
        return AacaAlgorithmCardRef(
            algorithm_id=str(card.get("algorithm_id", "")),
            family=str(card.get("family", "")),
            invariant_derivation=str(card.get("invariant_derivation", "")),
            adversarial_mechanism_removed=str(card.get("adversarial_mechanism_removed", "")),
            impossibility_bound=str(card.get("impossibility_bound", "")),
            problem_class=str(card.get("problem_class", "")),
            inductive_bias=str(card.get("inductive_bias", "")),
            gate_id=str(raw_gate if raw_gate is not None else ""),
            derived_epistemic_state=str(raw_derived if raw_derived is not None else ""),
            card_digest=str(card.get("card_digest", "")),
            schema_version=str(card.get("schema_version", "")),
            formal_proof=raw_formal
            if raw_formal is None or isinstance(raw_formal, str)
            else str(raw_formal),
            evidence_digests=evidence_tuple,
            claimed_epistemic_state=(None if raw_claimed is None else str(raw_claimed)),
        )
    raise AlgorithmCardRejectedError(
        f"AlgorithmCard v1 inválido: esperado AacaAlgorithmCardRef ou Mapping, obtido {type(card).__name__}.",
        reason="invalid_algorithm_card",
    )


def verify_aaca_algorithm_card(
    card: AacaAlgorithmCardRef | Mapping[str, Any] | None,
    *,
    require_verified_evidence: bool = True,
) -> AacaAlgorithmCardRef:
    """Valida em modo fail-closed o `AlgorithmCard v1` e deriva `epistemic_state` (Seams S1/S4)."""
    coerced = _coerce_aaca_algorithm_card(card)
    reasons: list[str] = []

    if coerced.schema_version != AACA_ALGORITHM_CARD_SCHEMA_VERSION:
        reasons.append("unsupported_algorithm_card_schema_version")

    algo_id = (
        unicodedata.normalize("NFC", coerced.algorithm_id).strip()
        if isinstance(coerced.algorithm_id, str)
        else ""
    )
    if algo_id not in CANONICAL_ALGORITHM_FAMILIES:
        reasons.append("unknown_algorithm_id")

    family = (
        unicodedata.normalize("NFC", coerced.family).strip()
        if isinstance(coerced.family, str)
        else ""
    )
    if algo_id in CANONICAL_ALGORITHM_FAMILIES and family != CANONICAL_ALGORITHM_FAMILIES[algo_id]:
        reasons.append("algorithm_family_mismatch")
    elif not family:
        reasons.append("missing_algorithm_family")

    gate_id = (
        unicodedata.normalize("NFC", coerced.gate_id).strip()
        if isinstance(coerced.gate_id, str)
        else ""
    )
    if algo_id in CANONICAL_ALGORITHM_GATES and gate_id != CANONICAL_ALGORITHM_GATES[algo_id]:
        reasons.append(REASON_GATE_INFERENCE)
    elif not gate_id:
        reasons.append(REASON_GATE_INFERENCE)

    invariant_derivation = (
        unicodedata.normalize("NFC", coerced.invariant_derivation).strip()
        if isinstance(coerced.invariant_derivation, str)
        else ""
    )
    if not invariant_derivation:
        reasons.append("missing_invariant_derivation")
    elif _is_placeholder_narrative(invariant_derivation):
        reasons.append("placeholder_field_value")

    mechanism_removed = (
        unicodedata.normalize("NFC", coerced.adversarial_mechanism_removed).strip()
        if isinstance(coerced.adversarial_mechanism_removed, str)
        else ""
    )
    if not mechanism_removed:
        reasons.append(REASON_UNTESTED_MECHANISM)
    elif _is_placeholder_narrative(mechanism_removed):
        reasons.append("placeholder_field_value")

    impossibility_bound = (
        unicodedata.normalize("NFC", coerced.impossibility_bound).strip()
        if isinstance(coerced.impossibility_bound, str)
        else ""
    )
    if not _has_valid_impossibility_bound(impossibility_bound):
        reasons.append("invalid_impossibility_bound")
    if _is_placeholder_narrative(impossibility_bound):
        reasons.append("placeholder_field_value")

    problem_class = (
        unicodedata.normalize("NFC", coerced.problem_class).strip()
        if isinstance(coerced.problem_class, str)
        else ""
    )
    if not problem_class:
        reasons.append("missing_problem_class")
    elif _is_placeholder_narrative(problem_class):
        reasons.append("placeholder_field_value")

    inductive_bias = (
        unicodedata.normalize("NFC", coerced.inductive_bias).strip()
        if isinstance(coerced.inductive_bias, str)
        else ""
    )
    if not inductive_bias:
        reasons.append("missing_inductive_bias")
    elif _is_placeholder_narrative(inductive_bias):
        reasons.append("placeholder_field_value")

    normalized_formal: str | None = None
    if coerced.formal_proof is not None:
        normalized_formal = _normalize_sha256_hex(coerced.formal_proof)
        if normalized_formal is None:
            reasons.append("invalid_formal_proof")

    normalized_evidence: list[str] = []
    if isinstance(coerced.evidence_digests, (str, bytes, bytearray)) or not isinstance(
        coerced.evidence_digests, (tuple, list)
    ):
        reasons.append("invalid_evidence_digests")
    else:
        for digest in coerced.evidence_digests:
            norm = _normalize_sha256_hex(digest)
            if norm is None:
                reasons.append("invalid_evidence_digests")
                continue
            normalized_evidence.append(norm)

    if normalized_formal is not None:
        computed_state = EPISTEMIC_STATE_FORMALLY_VERIFIED
    elif normalized_evidence:
        computed_state = EPISTEMIC_STATE_EMPIRICALLY_VALIDATED
    else:
        computed_state = EPISTEMIC_STATE_UNVERIFIED

    declared_derived = (
        coerced.derived_epistemic_state.strip()
        if isinstance(coerced.derived_epistemic_state, str)
        else ""
    )
    if declared_derived:
        if declared_derived not in VALID_EPISTEMIC_STATES or declared_derived != computed_state:
            reasons.append(REASON_UNLABELED_CLAIM)

    if coerced.claimed_epistemic_state is not None:
        claimed_clean = coerced.claimed_epistemic_state.strip()
        if claimed_clean not in VALID_EPISTEMIC_STATES or claimed_clean != computed_state:
            reasons.append(REASON_UNLABELED_CLAIM)

    if require_verified_evidence and computed_state == EPISTEMIC_STATE_UNVERIFIED:
        reasons.append(REASON_UNLABELED_CLAIM)

    normalized_card = AacaAlgorithmCardRef(
        algorithm_id=algo_id,
        family=family,
        invariant_derivation=invariant_derivation,
        adversarial_mechanism_removed=mechanism_removed,
        impossibility_bound=impossibility_bound,
        problem_class=problem_class,
        inductive_bias=inductive_bias,
        gate_id=gate_id,
        derived_epistemic_state=computed_state,
        card_digest="",
        schema_version=coerced.schema_version,
        formal_proof=normalized_formal,
        evidence_digests=tuple(dict.fromkeys(sorted(normalized_evidence))),
    )
    computed_digest = normalized_card.compute_card_digest()

    if isinstance(coerced.card_digest, str) and coerced.card_digest.strip():
        declared_card_digest = _normalize_sha256_hex(coerced.card_digest)
        if declared_card_digest is None or declared_card_digest != computed_digest:
            reasons.append("card_digest_mismatch")

    if reasons:
        dedup = tuple(dict.fromkeys(reasons))
        primary = dedup[0]
        for canonical_code in (
            REASON_UNLABELED_CLAIM,
            REASON_UNTESTED_MECHANISM,
            REASON_GATE_INFERENCE,
        ):
            if canonical_code in dedup:
                primary = canonical_code
                break
        raise AlgorithmCardRejectedError(
            "AlgorithmCard v1 rejeitado em modo fail-closed: " + ", ".join(dedup),
            reason=primary,
            reasons=dedup,
        )

    return AacaAlgorithmCardRef(
        algorithm_id=normalized_card.algorithm_id,
        family=normalized_card.family,
        invariant_derivation=normalized_card.invariant_derivation,
        adversarial_mechanism_removed=normalized_card.adversarial_mechanism_removed,
        impossibility_bound=normalized_card.impossibility_bound,
        problem_class=normalized_card.problem_class,
        inductive_bias=normalized_card.inductive_bias,
        gate_id=normalized_card.gate_id,
        derived_epistemic_state=computed_state,
        card_digest=computed_digest,
        schema_version=normalized_card.schema_version,
        formal_proof=normalized_card.formal_proof,
        evidence_digests=normalized_card.evidence_digests,
    )


def verify_promotion_conformal_shift_report(
    report: ConformalShiftCalibrationReport | Mapping[str, Any] | None,
) -> ConformalShiftCalibrationReport:
    """Valida em modo fail-closed o relatório conformal sob shift exigido em `promote()` (Seam S3)."""
    try:
        return verify_conformal_shift_calibration_report(report, require_pass=True)
    except ConformalShiftCalibrationError as exc:
        raise ConformalShiftRejectedError(
            str(exc),
            reason=exc.reason,
            reasons=exc.reasons,
        ) from exc


def _sha256_canonical(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_nfc_jcs_bytes(payload)).hexdigest()


_STRICT_HEX_ASCII_RE: re.Pattern[str] = re.compile(r"\A[0-9a-fA-F]+\Z", re.ASCII)


def _require_non_zero_hex(value: Any, field_name: str, *, length: int) -> str:
    if not isinstance(value, str):
        raise AibomVerificationError(
            f"Campo '{field_name}' deve ser string hexadecimal de {length} caracteres.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != length or cleaned == "0" * length:
        raise AibomVerificationError(
            f"Campo '{field_name}' deve ser hexadecimal não nulo de {length} caracteres; recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if not _STRICT_HEX_ASCII_RE.fullmatch(cleaned):
        raise AibomVerificationError(
            f"Campo '{field_name}' contém caracteres não hexadecimais: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return cleaned


def _require_strict_pos_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise AibomVerificationError(
            f"Campo '{field_name}' exige inteiro estritamente positivo (>= 1); recebido {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_non_empty_exact_identifier(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AibomVerificationError(
            f"Campo '{field_name}' deve ser string não vazia.",
            reason=f"invalid_{field_name}",
        )
    cleaned = value.strip()
    if is_mutable_alias(cleaned.lower()):
        raise AibomVerificationError(
            f"Alias mutável proibido em '{field_name}': {value!r}.",
            reason="mutable_alias_forbidden",
        )
    return cleaned


@dataclass(frozen=True)
class AiArtifactPin:
    """Contrato imutável de pinagem de artefato de IA (`A1/A2/GOV1/GOV3`, Ring 0–6 v7)."""

    model_id: str
    hf_commit_sha: str
    weights_sha256: str
    policy_epoch: int
    safety_plane_epoch: int
    signature_ref: str
    artifact_kind: str = "model"
    artifact_uri: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida em modo fail-closed e serializa o pin de artefato de IA."""
        model_id = _require_non_empty_exact_identifier(self.model_id, "model_id")
        hf_commit_sha = _require_non_zero_hex(self.hf_commit_sha, "hf_commit_sha", length=40)
        weights_sha256 = _require_non_zero_hex(self.weights_sha256, "weights_sha256", length=64)
        policy_epoch = _require_strict_pos_int(self.policy_epoch, "policy_epoch")
        safety_plane_epoch = _require_strict_pos_int(self.safety_plane_epoch, "safety_plane_epoch")
        if not isinstance(self.signature_ref, str) or not self.signature_ref.strip():
            raise AibomVerificationError(
                "Campo obrigatório 'signature_ref' ausente ou vazio para verificação offline H5 -> V2.",
                reason="missing_signature_ref",
            )
        signature_ref = self.signature_ref.strip()
        if (
            not isinstance(self.artifact_kind, str)
            or self.artifact_kind.strip() not in ALLOWED_AI_ARTIFACT_KINDS
        ):
            raise AibomVerificationError(
                f"artifact_kind deve estar em {sorted(ALLOWED_AI_ARTIFACT_KINDS)}; "
                f"recebido {self.artifact_kind!r}.",
                reason="invalid_artifact_kind",
            )
        artifact_kind = self.artifact_kind.strip()
        payload: dict[str, Any] = {
            "artifact_kind": artifact_kind,
            "hf_commit_sha": hf_commit_sha,
            "model_id": model_id,
            "policy_epoch": policy_epoch,
            "safety_plane_epoch": safety_plane_epoch,
            "signature_ref": signature_ref,
            "weights_sha256": weights_sha256,
        }
        if self.artifact_uri is not None:
            if not isinstance(self.artifact_uri, str) or not self.artifact_uri.strip():
                raise AibomVerificationError(
                    "artifact_uri deve ser string não vazia quando fornecida.",
                    reason="invalid_artifact_uri",
                )
            uri = self.artifact_uri.strip()
            try:
                assert_not_pickle_artifact(uri, b"")
            except UnsafePickleArtifactError as exc:
                raise _AibomUnsafePickleError(
                    str(exc),
                    artifact_path=uri,
                    reason="pickle_artifact_forbidden",
                ) from exc
            uri_lower = uri.lower()
            clean_uri_path = uri_lower.split("?", 1)[0].split("#", 1)[0]
            if any(
                suffix in {".pkl", ".pickle", ".dill", ".joblib"}
                for suffix in Path(clean_uri_path).suffixes
            ):
                raise _AibomUnsafePickleError(
                    f"FAIL_CLOSED: artifact_uri com extensão pickle proibida rejeitada: {uri!r}.",
                    artifact_path=uri,
                    reason="pickle_artifact_forbidden",
                )
            if "/resolve/" in uri_lower:
                if (
                    any(
                        f"/resolve/{alias}/" in uri_lower
                        for alias in ("main", "master", "latest", "head", "stable", "prod")
                    )
                    or f"/resolve/{hf_commit_sha}/" not in uri_lower
                ):
                    raise AibomVerificationError(
                        f"artifact_uri mutável ou divergente de hf_commit_sha ({hf_commit_sha}): {uri!r}.",
                        reason="mutable_artifact_uri_forbidden",
                    )
            payload["artifact_uri"] = uri
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AiArtifactPin:
        """Desserializa e valida um `AiArtifactPin` a partir de mapeamento JSON."""
        if not isinstance(data, Mapping):
            raise AibomVerificationError(
                "Entrada de AiArtifactPin deve ser um objeto JSON.",
                reason="invalid_aibom_artifact",
            )
        pin = cls(
            model_id=data.get("model_id", ""),
            hf_commit_sha=data.get("hf_commit_sha", ""),
            weights_sha256=data.get("weights_sha256", ""),
            policy_epoch=data.get("policy_epoch", 0),
            safety_plane_epoch=data.get("safety_plane_epoch", 0),
            signature_ref=data.get("signature_ref", ""),
            artifact_kind=data.get("artifact_kind", "model"),
            artifact_uri=data.get("artifact_uri"),
        )
        pin.to_canonical_dict()
        return pin


@dataclass(frozen=True)
class AibomDocument:
    """Documento AIBOM (`A1/GOV3`, CycloneDX AI / SPDX) validável offline por `H5 -> V2`."""

    artifacts: tuple[AiArtifactPin, ...]
    v0_formal_anchor_digest: str
    signature_ref: str
    ring0_fs_state: str = "consumed"
    ring0_mtace_targets: tuple[str, ...] = RING0_MTACE_TARGETS
    ring0_fs_escalation_chain: tuple[str, ...] = RING0_FS_ESCALATION_CHAIN
    gov2_targets: tuple[str, ...] = GOV2_TARGETS
    canonical_escalation_path: str = RING6_CANONICAL_ESCALATION_PATH
    ring6_stages: tuple[str, ...] = RING6_REQUIRED_STAGES
    offline_verifier_path: str = AIBOM_OFFLINE_VERIFIER_PATH
    bom_format: str = AIBOM_BOM_FORMAT
    spec_version: str = AIBOM_SPEC_VERSION
    schema_version: str = AIBOM_SCHEMA_VERSION
    aibom_digest: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida estruturalmente em modo fail-closed e serializa o `AibomDocument`."""
        if self.schema_version != AIBOM_SCHEMA_VERSION:
            raise AibomVerificationError(
                f"AIBOM schema_version incompatível: esperado '{AIBOM_SCHEMA_VERSION}', "
                f"recebido {self.schema_version!r}.",
                reason="invalid_aibom_schema_version",
            )
        if not isinstance(self.artifacts, (tuple, list)) or len(self.artifacts) == 0:
            raise AibomVerificationError(
                "AIBOM deve declarar ao menos um AiArtifactPin imutável.",
                reason="empty_aibom_artifacts",
            )
        canonical_artifacts = []
        for pin in self.artifacts:
            if not isinstance(pin, AiArtifactPin):
                raise AibomVerificationError(
                    "Todos os itens de AibomDocument.artifacts devem ser AiArtifactPin.",
                    reason="invalid_aibom_artifact",
                )
            canonical_artifacts.append(pin.to_canonical_dict())

        v0_anchor = _require_non_zero_hex(
            self.v0_formal_anchor_digest, "v0_formal_anchor_digest", length=64
        )
        if not isinstance(self.signature_ref, str) or not self.signature_ref.strip():
            raise AibomVerificationError(
                "AIBOM exige signature_ref verificável offline em H5 -> V2.",
                reason="missing_aibom_signature_ref",
            )
        if self.ring0_fs_state not in RING0_FS_STATES:
            raise AibomVerificationError(
                f"ring0_fs_state inválido: esperado em {sorted(RING0_FS_STATES)}, "
                f"recebido {self.ring0_fs_state!r}.",
                reason="invalid_ring0_fs_state",
            )
        if tuple(self.ring0_mtace_targets) != RING0_MTACE_TARGETS:
            raise AibomVerificationError(
                f"MTACE deve direcionar exclusivamente para {RING0_MTACE_TARGETS}; "
                f"recebido {self.ring0_mtace_targets!r}.",
                reason="invalid_ring0_mtace_targets",
            )
        if tuple(self.ring0_fs_escalation_chain) != RING0_FS_ESCALATION_CHAIN:
            raise AibomVerificationError(
                f"Cadeia de escalonamento FS inválida: esperado {RING0_FS_ESCALATION_CHAIN}, "
                f"recebido {self.ring0_fs_escalation_chain!r}.",
                reason="invalid_ring0_fs_escalation_chain",
            )
        if tuple(self.gov2_targets) != GOV2_TARGETS:
            raise AibomVerificationError(
                f"GOV2 deve referenciar {GOV2_TARGETS}; recebido {self.gov2_targets!r}.",
                reason="invalid_gov2_targets",
            )
        if self.canonical_escalation_path != RING6_CANONICAL_ESCALATION_PATH:
            raise AibomVerificationError(
                f"Caminho canônico Ring 6 inválido: esperado '{RING6_CANONICAL_ESCALATION_PATH}', "
                f"recebido {self.canonical_escalation_path!r}.",
                reason="invalid_ring6_escalation_path",
            )
        if tuple(self.ring6_stages) != RING6_REQUIRED_STAGES:
            raise AibomVerificationError(
                f"RING 6 deve incluir todos os estágios R1–R9 (incluindo R8 e R9); "
                f"recebido {self.ring6_stages!r}.",
                reason="invalid_ring6_stages",
            )
        if self.offline_verifier_path != AIBOM_OFFLINE_VERIFIER_PATH:
            raise AibomVerificationError(
                f"offline_verifier_path deve ser '{AIBOM_OFFLINE_VERIFIER_PATH}'; "
                f"recebido {self.offline_verifier_path!r}.",
                reason="invalid_offline_verifier_path",
            )
        return {
            "artifacts": canonical_artifacts,
            "bom_format": str(self.bom_format).strip(),
            "canonical_escalation_path": self.canonical_escalation_path,
            "gov2_targets": list(GOV2_TARGETS),
            "offline_verifier_path": self.offline_verifier_path,
            "ring0_fs_escalation_chain": list(RING0_FS_ESCALATION_CHAIN),
            "ring0_fs_state": self.ring0_fs_state,
            "ring0_mtace_targets": list(RING0_MTACE_TARGETS),
            "ring6_stages": list(RING6_REQUIRED_STAGES),
            "schema_version": self.schema_version,
            "signature_ref": self.signature_ref.strip(),
            "spec_version": str(self.spec_version).strip(),
            "v0_formal_anchor_digest": v0_anchor,
        }

    def compute_aibom_digest(self) -> str:
        """Calcula o digest SHA-256 canônico determinístico do `AibomDocument`."""
        return _sha256_canonical(self.to_canonical_dict())

    def verify_offline(
        self,
        *,
        expected_model_id: str | None = None,
        expected_model_ids: tuple[str, ...] | frozenset[str] | None = None,
        expected_weights_sha256: str | None = None,
        require_consumed_fs_state: bool = True,
    ) -> str:
        """Verifica o AIBOM offline (`H5 -> V2`) sem dependência de rede e retorna o digest."""
        computed_digest = self.compute_aibom_digest()
        if self.aibom_digest is not None:
            declared = _require_non_zero_hex(self.aibom_digest, "aibom_digest", length=64)
            if declared != computed_digest:
                raise AibomVerificationError(
                    f"aibom_digest declarado ({declared}) diverge do calculado ({computed_digest}).",
                    reason="aibom_digest_mismatch",
                )
        if require_consumed_fs_state and self.ring0_fs_state != "consumed":
            raise AibomVerificationError(
                "GOV4 exige estado FS 'consumed' no handoff H5 <-> FS antes da promoção.",
                reason="ring0_fs_not_consumed",
            )
        allowed_model_ids: frozenset[str] | None = None
        if expected_model_ids is not None:
            allowed_model_ids = frozenset(m.strip() for m in expected_model_ids if m and m.strip())
        elif expected_model_id is not None:
            allowed_model_ids = frozenset({expected_model_id.strip()})

        if allowed_model_ids is not None or expected_weights_sha256 is not None:
            norm_weights = (
                _require_non_zero_hex(expected_weights_sha256, "expected_weights_sha256", length=64)
                if expected_weights_sha256 is not None
                else None
            )
            matched = False
            for pin in self.artifacts:
                model_ok = allowed_model_ids is None or pin.model_id.strip() in allowed_model_ids
                pin_weights = pin.weights_sha256.strip().lower()
                if pin_weights.startswith("0x"):
                    pin_weights = pin_weights[2:]
                weights_ok = norm_weights is None or pin_weights == norm_weights
                if model_ok and weights_ok:
                    matched = True
                    break
            if not matched:
                raise AibomVerificationError(
                    f"AIBOM não contém pin correspondente para model_id={expected_model_id or sorted(allowed_model_ids or ())} "
                    f"e weights_sha256={norm_weights!r}.",
                    reason="aibom_artifact_pin_mismatch",
                )
        return computed_digest

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AibomDocument:
        """Desserializa um `AibomDocument` emitido por `scripts/generate-sbom.sh` ou registro."""
        if not isinstance(data, Mapping):
            raise AibomVerificationError(
                "Documento AIBOM deve ser um objeto JSON.",
                reason="invalid_aibom_document",
            )
        raw_artifacts = data.get("artifacts")
        if not isinstance(raw_artifacts, (list, tuple)) or len(raw_artifacts) == 0:
            raise AibomVerificationError(
                "Documento AIBOM exige lista não vazia em 'artifacts'.",
                reason="empty_aibom_artifacts",
            )
        pins = tuple(
            item if isinstance(item, AiArtifactPin) else AiArtifactPin.from_dict(item)
            for item in raw_artifacts
        )
        doc = cls(
            artifacts=pins,
            v0_formal_anchor_digest=data.get("v0_formal_anchor_digest", ""),
            signature_ref=data.get("signature_ref", ""),
            ring0_fs_state=data.get("ring0_fs_state", ""),
            ring0_mtace_targets=tuple(data.get("ring0_mtace_targets", ())),
            ring0_fs_escalation_chain=tuple(data.get("ring0_fs_escalation_chain", ())),
            gov2_targets=tuple(data.get("gov2_targets", ())),
            canonical_escalation_path=data.get("canonical_escalation_path", ""),
            ring6_stages=tuple(data.get("ring6_stages", ())),
            offline_verifier_path=data.get("offline_verifier_path", ""),
            bom_format=data.get("bom_format", AIBOM_BOM_FORMAT),
            spec_version=data.get("spec_version", AIBOM_SPEC_VERSION),
            schema_version=data.get("schema_version", ""),
            aibom_digest=data.get("aibom_digest"),
        )
        doc.to_canonical_dict()
        return doc


def verify_aibom_document(
    aibom_document: AibomDocument | Mapping[str, Any] | None,
    *,
    expected_model_id: str | None = None,
    expected_model_ids: tuple[str, ...] | frozenset[str] | None = None,
    expected_weights_sha256: str | None = None,
    require_consumed_fs_state: bool = True,
) -> tuple[AibomDocument, str]:
    """Valida em modo fail-closed o `AibomDocument` offline (`A1/GOV3/GOV4`, `H5 -> V2`)."""
    if aibom_document is None:
        raise AibomVerificationError(
            "INV-ARKHE-09: promote exige AibomDocument (A1/GOV3) verificado offline em H5 -> V2.",
            reason="missing_aibom_document",
        )
    if isinstance(aibom_document, Mapping):
        coerced = AibomDocument.from_dict(aibom_document)
    elif isinstance(aibom_document, AibomDocument):
        coerced = aibom_document
    else:
        raise AibomVerificationError(
            "INV-ARKHE-09: aibom_document deve ser instância válida de AibomDocument ou Mapping.",
            reason="invalid_aibom_document",
        )
    digest = coerced.verify_offline(
        expected_model_id=expected_model_id,
        expected_model_ids=expected_model_ids,
        expected_weights_sha256=expected_weights_sha256,
        require_consumed_fs_state=require_consumed_fs_state,
    )
    return coerced, digest


@dataclass(frozen=True)
class RefutationClearance:
    """Contrato imutável de liberação de critérios de refutação pré-registrados exigido em `promote()`."""

    prereg_digest: str
    evaluated_criteria: tuple[str, ...]
    triggered_count: int


def _coerce_refutation_clearance(
    clearance: RefutationClearance | Mapping[str, Any] | None,
) -> RefutationClearance:
    if isinstance(clearance, RefutationClearance):
        return clearance
    if isinstance(clearance, Mapping):
        raw_digest = clearance.get("prereg_digest", "")
        raw_criteria = clearance.get("evaluated_criteria", ())
        raw_triggered = clearance.get("triggered_count")
        return RefutationClearance(
            prereg_digest=raw_digest if isinstance(raw_digest, str) else "",
            evaluated_criteria=raw_criteria,  # type: ignore[arg-type]
            triggered_count=raw_triggered,  # type: ignore[arg-type]
        )
    raise RefutationClearanceRejectedError(
        "Promoção bloqueada em modo fail-closed: RefutationClearance obrigatório.",
        reason="missing_refutation_clearance",
    )


def verify_refutation_clearance(
    clearance: RefutationClearance | Mapping[str, Any] | None,
) -> RefutationClearance:
    """Valida em modo fail-closed o contrato `RefutationClearance` antes da promoção."""
    coerced = _coerce_refutation_clearance(clearance)
    reasons: list[str] = []

    raw_digest = coerced.prereg_digest
    if raw_digest is None or (isinstance(raw_digest, str) and not raw_digest.strip()):
        normalized_digest = None
        reasons.append("missing_prereg_digest")
    else:
        normalized_digest = _normalize_sha256_hex(raw_digest)
        if normalized_digest is None:
            reasons.append("invalid_prereg_digest")

    raw_criteria = coerced.evaluated_criteria
    normalized_criteria: list[str] = []
    if raw_criteria is None:
        reasons.append("missing_evaluated_criteria")
    elif isinstance(raw_criteria, (str, bytes, bytearray)) or not isinstance(
        raw_criteria, (tuple, list, set, frozenset)
    ):
        reasons.append("invalid_evaluated_criteria")
    elif len(raw_criteria) == 0:
        reasons.append("missing_evaluated_criteria")
    else:
        for item in raw_criteria:
            if not isinstance(item, str) or not item.strip():
                reasons.append("invalid_evaluated_criteria")
                continue
            normalized_criteria.append(item.strip())

    triggered = coerced.triggered_count
    if isinstance(triggered, bool) or not isinstance(triggered, int) or triggered < 0:
        reasons.append("invalid_triggered_count")
    elif triggered != 0:
        reasons.append("refutation_criteria_triggered")

    if reasons:
        dedup = tuple(dict.fromkeys(reasons))
        raise RefutationClearanceRejectedError(
            "RefutationClearance rejeitado em modo fail-closed: " + ", ".join(dedup),
            reason=dedup[0],
            reasons=dedup,
        )

    return RefutationClearance(
        prereg_digest=normalized_digest or "",
        evaluated_criteria=tuple(dict.fromkeys(normalized_criteria)),
        triggered_count=0,
    )


@dataclass(frozen=True)
class PretrainingPromotionBundle:
    """Contrato imutável F1/F2/F4/F6 + AACA exigido antes de promover versão no `ModelRegistry`."""

    f1_experiment_hash: str
    isoflop_forecast_id: str
    f2_independent_eval_digest: str
    f6_assurance_verdict: str
    weights_sha256: str
    external_replication_count: int
    evidence_metrics: Mapping[str, float] = field(default_factory=dict)
    shard_report_digest: str | None = None
    mup_evidence_digest: str | None = None
    tokenizer_digest: str = ""
    algorithm_id: str | None = None
    problem_class: str | None = None
    inductive_bias: str | None = None
    impossibility_bound_kind: str | None = None
    algorithm_card_digest: str | None = None
    derived_epistemic_state: str | None = None
    epistemic_derivation_digest: str | None = None
    generalization_hypothesis_digest: str | None = None
    generalization_gate_passed: bool = False
    training_data_provenance_digest: str | None = None
    versioned_data_card_digest: str | None = None
    global_agi_validated: bool = False


def _normalize_sha256_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or cleaned == "0" * 64:
        return None
    if not _STRICT_HEX_ASCII_RE.fullmatch(cleaned):
        return None
    return cleaned


def _coerce_promotion_bundle(
    bundle: PretrainingPromotionBundle | Mapping[str, Any] | None,
) -> PretrainingPromotionBundle:
    if isinstance(bundle, PretrainingPromotionBundle):
        return bundle
    if isinstance(bundle, Mapping):
        if "epistemic_state" in bundle or "self_declared_epistemic_state" in bundle:
            raise PretrainingPromotionRejectedError(
                "Promoção bloqueada em modo fail-closed: epistemic_state auto-declarado em payload "
                "bruto é proibido (Seam S4 / AACA-I9); forneça derived_epistemic_state e "
                "epistemic_derivation_digest derivados de artefatos verificados.",
                reason=REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE,
            )
        verdict_raw = bundle.get("f6_assurance_verdict", "")
        if hasattr(verdict_raw, "value"):
            verdict_str = str(verdict_raw.value)
        else:
            verdict_str = str(verdict_raw)
        card_map = (
            bundle.get("algorithm_card")
            if isinstance(bundle.get("algorithm_card"), Mapping)
            else {}
        )
        return PretrainingPromotionBundle(
            f1_experiment_hash=str(bundle.get("f1_experiment_hash", "")),
            isoflop_forecast_id=str(bundle.get("isoflop_forecast_id", "")),
            f2_independent_eval_digest=str(bundle.get("f2_independent_eval_digest", "")),
            f6_assurance_verdict=verdict_str,
            weights_sha256=str(bundle.get("weights_sha256", "")),
            external_replication_count=bundle.get("external_replication_count", 0),  # type: ignore[arg-type]
            evidence_metrics=bundle.get("evidence_metrics", {}),  # type: ignore[arg-type]
            shard_report_digest=bundle.get("shard_report_digest"),  # type: ignore[arg-type]
            mup_evidence_digest=bundle.get("mup_evidence_digest"),  # type: ignore[arg-type]
            tokenizer_digest=bundle.get("tokenizer_digest", ""),  # type: ignore[arg-type]
            algorithm_id=bundle.get("algorithm_id", card_map.get("algorithm_id")),  # type: ignore[arg-type]
            problem_class=bundle.get("problem_class", card_map.get("problem_class")),  # type: ignore[arg-type]
            inductive_bias=bundle.get("inductive_bias", card_map.get("inductive_bias")),  # type: ignore[arg-type]
            impossibility_bound_kind=bundle.get(
                "impossibility_bound_kind", card_map.get("impossibility_bound_kind")
            ),  # type: ignore[arg-type]
            algorithm_card_digest=bundle.get("algorithm_card_digest"),  # type: ignore[arg-type]
            derived_epistemic_state=bundle.get("derived_epistemic_state"),  # type: ignore[arg-type]
            epistemic_derivation_digest=bundle.get("epistemic_derivation_digest"),  # type: ignore[arg-type]
            generalization_hypothesis_digest=bundle.get("generalization_hypothesis_digest"),  # type: ignore[arg-type]
            generalization_gate_passed=bundle.get("generalization_gate_passed", False),  # type: ignore[arg-type]
            training_data_provenance_digest=bundle.get("training_data_provenance_digest"),  # type: ignore[arg-type]
            versioned_data_card_digest=bundle.get("versioned_data_card_digest"),  # type: ignore[arg-type]
            global_agi_validated=bool(bundle.get("global_agi_validated", False)),
        )
    raise PretrainingPromotionRejectedError(
        "Promoção bloqueada em modo fail-closed: PretrainingPromotionBundle F1/F2/F4/F6 obrigatório.",
        reason="missing_pretraining_promotion_bundle",
    )


def verify_pretraining_promotion_bundle(
    bundle: PretrainingPromotionBundle | Mapping[str, Any] | None,
    *,
    expected_weights_sha256: str | None = None,
    requested_global_agi_claim: bool = False,
) -> PretrainingPromotionBundle:
    """Valida em modo fail-closed o `PretrainingPromotionBundle` F1/F2/F4/F6 antes da promoção."""
    coerced = _coerce_promotion_bundle(bundle)
    reasons: list[str] = []

    f1_hash = _normalize_sha256_hex(coerced.f1_experiment_hash)
    if f1_hash is None:
        reasons.append("invalid_or_missing_f1_experiment_hash")

    forecast_id = (
        coerced.isoflop_forecast_id.strip() if isinstance(coerced.isoflop_forecast_id, str) else ""
    )
    if not forecast_id:
        reasons.append("missing_isoflop_forecast_id")

    f2_digest = _normalize_sha256_hex(coerced.f2_independent_eval_digest)
    if f2_digest is None:
        reasons.append("missing_or_invalid_f2_independent_eval_digest")

    verdict_raw = coerced.f6_assurance_verdict
    verdict_str = (
        str(verdict_raw.value) if hasattr(verdict_raw, "value") else str(verdict_raw).strip()
    )
    f6_approved = verdict_str == APPROVED_F6_ASSURANCE_VERDICT
    if not f6_approved:
        reasons.append("f6_assurance_verdict_not_approved")

    weights_hex = _normalize_sha256_hex(coerced.weights_sha256)
    if weights_hex is None:
        reasons.append("invalid_or_missing_weights_sha256")

    raw_shard_digest = coerced.shard_report_digest
    if raw_shard_digest is None or (
        isinstance(raw_shard_digest, str) and not raw_shard_digest.strip()
    ):
        shard_digest = None
        reasons.append("missing_shard_report_digest")
    else:
        shard_digest = _normalize_sha256_hex(raw_shard_digest)
        if shard_digest is None:
            reasons.append("invalid_shard_report_digest")

    raw_mup_digest = coerced.mup_evidence_digest
    if raw_mup_digest is None or (isinstance(raw_mup_digest, str) and not raw_mup_digest.strip()):
        mup_digest = None
        reasons.append("missing_mup_evidence_digest")
    else:
        mup_digest = _normalize_sha256_hex(raw_mup_digest)
        if mup_digest is None:
            reasons.append("invalid_mup_evidence_digest")

    raw_tokenizer_digest = coerced.tokenizer_digest
    if raw_tokenizer_digest is None or (
        isinstance(raw_tokenizer_digest, str) and not raw_tokenizer_digest.strip()
    ):
        tokenizer_digest = None
        reasons.append("missing_tokenizer_digest")
    else:
        tokenizer_digest = _normalize_sha256_hex(raw_tokenizer_digest)
        if tokenizer_digest is None:
            reasons.append("invalid_tokenizer_digest")

    rep_count = coerced.external_replication_count
    if isinstance(rep_count, bool) or not isinstance(rep_count, int) or rep_count < 1:
        reasons.append("insufficient_external_replications")

    if not isinstance(coerced.evidence_metrics, Mapping):
        reasons.append("invalid_evidence_metrics")
    elif coerced.evidence_metrics:
        metric_keys: set[str] = set()
        for raw_key, raw_val in coerced.evidence_metrics.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                reasons.append("invalid_evidence_metrics")
                continue
            if (
                isinstance(raw_val, bool)
                or not isinstance(raw_val, (int, float))
                or not math.isfinite(float(raw_val))
            ):
                reasons.append("invalid_evidence_metrics")
                continue
            metric_keys.add(raw_key.strip().lower())
        if metric_keys and metric_keys.issubset(PRETRAINING_ONLY_METRIC_KEYS):
            if f2_digest is None or not f6_approved:
                reasons.append("pretraining_only_metrics_without_f2_f6")
            reasons.append("pretraining_only_metrics_rejected")

    if coerced.global_agi_validated or requested_global_agi_claim:
        reasons.append("global_agi_validated_locked_false")

    # Validação fail-closed AACA: AlgorithmCard v1 (A19-A22) + epistemic_state derivado (Seam S4 / AACA-I9)
    raw_algo_id = coerced.algorithm_id
    if not isinstance(raw_algo_id, str) or not raw_algo_id.strip():
        clean_algo_id = None
        reasons.append(REASON_MISSING_ALGORITHM_CARD_V1)
    else:
        clean_algo_id = raw_algo_id.strip().upper()
        if clean_algo_id not in ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS:
            reasons.append(REASON_INVALID_NEURAL_ALGORITHM_ID)

    raw_card_digest = coerced.algorithm_card_digest
    if raw_card_digest is None or (
        isinstance(raw_card_digest, str) and not raw_card_digest.strip()
    ):
        card_digest = None
        reasons.append(REASON_MISSING_ALGORITHM_CARD_V1)
    else:
        card_digest = _normalize_sha256_hex(raw_card_digest)
        if card_digest is None:
            reasons.append(REASON_MISSING_ALGORITHM_CARD_V1)

    clean_problem_class = (
        coerced.problem_class.strip() if isinstance(coerced.problem_class, str) else ""
    )
    clean_inductive_bias = (
        coerced.inductive_bias.strip() if isinstance(coerced.inductive_bias, str) else ""
    )
    clean_bound_kind = (
        coerced.impossibility_bound_kind.strip().upper()
        if isinstance(coerced.impossibility_bound_kind, str)
        else ""
    )
    if (
        not clean_problem_class
        or not clean_inductive_bias
        or clean_bound_kind not in ALLOWED_IMPOSSIBILITY_BOUND_KINDS
    ):
        reasons.append(REASON_INVALID_ALGORITHM_CARD_FIELDS)

    clean_epistemic_state = (
        coerced.derived_epistemic_state.strip().upper()
        if isinstance(coerced.derived_epistemic_state, str)
        else ""
    )
    epistemic_deriv_digest = _normalize_sha256_hex(coerced.epistemic_derivation_digest)
    if (
        clean_epistemic_state not in ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES
        or epistemic_deriv_digest is None
    ):
        reasons.append(REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE)

    # Validação fail-closed GEN-G1..G3 e DATA-G1..G3 (paridade com arkhe-chain@19ac5140e).
    gen_hyp_digest = _normalize_sha256_hex(coerced.generalization_hypothesis_digest)
    if gen_hyp_digest is None:
        reasons.append(REASON_MISSING_OR_INVALID_GENERALIZATION_HYPOTHESIS_DIGEST)

    if coerced.generalization_gate_passed is not True:
        reasons.append(REASON_GENERALIZATION_GATE_NOT_PASSED)

    training_data_prov_digest = _normalize_sha256_hex(coerced.training_data_provenance_digest)
    if training_data_prov_digest is None:
        reasons.append(REASON_MISSING_OR_INVALID_TRAINING_DATA_PROVENANCE_DIGEST)

    versioned_data_card_digest = _normalize_sha256_hex(coerced.versioned_data_card_digest)
    if versioned_data_card_digest is None:
        reasons.append(REASON_MISSING_OR_INVALID_VERSIONED_DATA_CARD_DIGEST)

    if expected_weights_sha256 is not None:
        expected_hex = _normalize_sha256_hex(expected_weights_sha256)
        if expected_hex is None:
            reasons.append("invalid_expected_weights_sha256")
        elif weights_hex != expected_hex:
            reasons.append("weights_sha256_mismatch")

    if reasons:
        dedup = tuple(dict.fromkeys(reasons))
        raise PretrainingPromotionRejectedError(
            "PretrainingPromotionBundle rejeitado em modo fail-closed: " + ", ".join(dedup),
            reason=dedup[0],
            reasons=dedup,
        )

    return PretrainingPromotionBundle(
        f1_experiment_hash=f1_hash or "",
        isoflop_forecast_id=forecast_id,
        f2_independent_eval_digest=f2_digest or "",
        f6_assurance_verdict=verdict_str,
        weights_sha256=weights_hex or "",
        external_replication_count=int(rep_count),
        evidence_metrics=dict(coerced.evidence_metrics),
        shard_report_digest=shard_digest,
        mup_evidence_digest=mup_digest,
        tokenizer_digest=tokenizer_digest or "",
        algorithm_id=clean_algo_id,
        problem_class=clean_problem_class,
        inductive_bias=clean_inductive_bias,
        impossibility_bound_kind=clean_bound_kind,
        algorithm_card_digest=card_digest,
        derived_epistemic_state=clean_epistemic_state,
        epistemic_derivation_digest=epistemic_deriv_digest,
        generalization_hypothesis_digest=gen_hyp_digest,
        generalization_gate_passed=True,
        training_data_provenance_digest=training_data_prov_digest,
        versioned_data_card_digest=versioned_data_card_digest,
        global_agi_validated=False,
    )


def is_mutable_alias(version: str) -> bool:
    return not version or version in FORBIDDEN_ALIASES


@dataclass(frozen=True)
class ModelVersionRecord:
    """Registro imutável de uma versão exata de modelo."""

    model_id: str
    model_name: str
    model_version: str
    model_address: str
    promoted: bool = False
    pinned: bool = False
    weights_sha256: str | None = None
    refutation_prereg_digest: str | None = None
    aibom_digest: str | None = None
    algorithm_id: str | None = None
    algorithm_card_digest: str | None = None
    derived_epistemic_state: str | None = None
    epistemic_derivation_digest: str | None = None
    conformal_shift_report_digest: str | None = None
    generalization_hypothesis_digest: str | None = None
    generalization_gate_passed: bool = False
    training_data_provenance_digest: str | None = None
    versioned_data_card_digest: str | None = None


class ModelVersionRegistryClient:
    """Registro append-only de versões exatas com `pin`, `promote` e `resolve` para replay histórico."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], ModelVersionRecord] = {}
        self._history: dict[str, list[str]] = {}
        self._active: dict[str, str] = {}
        self._pinned: dict[str, str] = {}
        self._weights_hashes: dict[str, str] = {}
        # Estado append-only de regras regulatórias em tempo real (zero cache sem verificação de versão).
        self._regulatory_rules: dict[str, RealtimeRegulatoryRuleVersion] = {}
        self._regulatory_rule_history: list[RealtimeRegulatoryRuleVersion] = []
        self._active_regulatory_rule: RealtimeRegulatoryRuleVersion | None = None

    @staticmethod
    def compute_model_id(model_name: str, model_version: str) -> str:
        """Calcula `keccak256(abi.encode(modelName, modelVersion))` alinhado a `ModelRegistry.sol`."""
        enc_name = abi_encode_string(model_name)
        enc_version = abi_encode_string(model_version)
        payload = encode_uint256(64) + encode_uint256(64 + len(enc_name)) + enc_name + enc_version
        return "0x" + keccak256(payload).hex()

    def register_model(
        self, model_name: str, model_version: str, model_address: str
    ) -> ModelVersionRecord:
        if not model_name:
            raise ValueError("model_name não pode ser vazio")
        if is_mutable_alias(model_version):
            raise ValueError(f"Alias mutável proibido em model_version: {model_version!r}")
        if not model_address or not model_address.startswith("0x") or len(model_address) != 42:
            raise ValueError(f"Endereço EVM inválido: {model_address!r}")

        key = (model_name, model_version)
        if key in self._records:
            raise ValueError(f"Versão já registrada (append-only): {model_name}@{model_version}")

        record = ModelVersionRecord(
            model_id=self.compute_model_id(model_name, model_version),
            model_name=model_name,
            model_version=model_version,
            model_address=model_address,
            promoted=False,
            pinned=False,
        )
        self._records[key] = record
        self._history.setdefault(model_name, []).append(model_version)
        return record

    def pin(self, model_name: str, model_version: str) -> ModelVersionRecord:
        if is_mutable_alias(model_version):
            raise ValueError(f"Alias mutável proibido em pin(): {model_version!r}")
        key = (model_name, model_version)
        existing = self._records.get(key)
        if existing is None:
            raise KeyError(f"Versão não registrada para pin(): {model_name}@{model_version}")

        previous_pinned = self._pinned.get(model_name)
        if previous_pinned and previous_pinned != model_version:
            prev_key = (model_name, previous_pinned)
            prev_rec = self._records.get(prev_key)
            if prev_rec is not None:
                self._records[prev_key] = ModelVersionRecord(
                    model_id=prev_rec.model_id,
                    model_name=prev_rec.model_name,
                    model_version=prev_rec.model_version,
                    model_address=prev_rec.model_address,
                    promoted=prev_rec.promoted,
                    pinned=False,
                    weights_sha256=prev_rec.weights_sha256,
                    refutation_prereg_digest=prev_rec.refutation_prereg_digest,
                    aibom_digest=prev_rec.aibom_digest,
                    algorithm_id=prev_rec.algorithm_id,
                    algorithm_card_digest=prev_rec.algorithm_card_digest,
                    derived_epistemic_state=prev_rec.derived_epistemic_state,
                    epistemic_derivation_digest=prev_rec.epistemic_derivation_digest,
                    conformal_shift_report_digest=prev_rec.conformal_shift_report_digest,
                    generalization_hypothesis_digest=prev_rec.generalization_hypothesis_digest,
                    generalization_gate_passed=prev_rec.generalization_gate_passed,
                    training_data_provenance_digest=prev_rec.training_data_provenance_digest,
                    versioned_data_card_digest=prev_rec.versioned_data_card_digest,
                )

        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=existing.promoted,
            pinned=True,
            weights_sha256=existing.weights_sha256,
            refutation_prereg_digest=existing.refutation_prereg_digest,
            aibom_digest=existing.aibom_digest,
            algorithm_id=existing.algorithm_id,
            algorithm_card_digest=existing.algorithm_card_digest,
            derived_epistemic_state=existing.derived_epistemic_state,
            epistemic_derivation_digest=existing.epistemic_derivation_digest,
            conformal_shift_report_digest=existing.conformal_shift_report_digest,
            generalization_hypothesis_digest=existing.generalization_hypothesis_digest,
            generalization_gate_passed=existing.generalization_gate_passed,
            training_data_provenance_digest=existing.training_data_provenance_digest,
            versioned_data_card_digest=existing.versioned_data_card_digest,
        )
        self._records[key] = updated
        self._pinned[model_name] = model_version
        return updated

    def bind_model_weights_hash(
        self, model_name: str, model_version: str, weights_sha256: str
    ) -> ModelVersionRecord:
        """Vincula imutavelmente `weights_sha256` ao `model_id` (espelha `ModelRegistry.sol::bindModelWeightsHash`)."""
        if is_mutable_alias(model_version):
            raise ValueError(
                f"Alias mutável proibido em bind_model_weights_hash(): {model_version!r}"
            )
        key = (model_name, model_version)
        existing = self._records.get(key)
        if existing is None:
            raise KeyError(
                f"Versão não registrada para bind_model_weights_hash(): {model_name}@{model_version}"
            )
        normalized = _normalize_sha256_hex(weights_sha256)
        if normalized is None:
            raise ValueError(f"weights_sha256 inválido (exige 64 hex não nulo): {weights_sha256!r}")
        if existing.model_id in self._weights_hashes:
            raise ValueError(
                f"weights_sha256 já vinculado imutavelmente para {model_name}@{model_version}"
            )
        self._weights_hashes[existing.model_id] = normalized
        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=existing.promoted,
            pinned=existing.pinned,
            weights_sha256=normalized,
            refutation_prereg_digest=existing.refutation_prereg_digest,
            aibom_digest=existing.aibom_digest,
            algorithm_id=existing.algorithm_id,
            algorithm_card_digest=existing.algorithm_card_digest,
            derived_epistemic_state=existing.derived_epistemic_state,
            epistemic_derivation_digest=existing.epistemic_derivation_digest,
            conformal_shift_report_digest=existing.conformal_shift_report_digest,
            generalization_hypothesis_digest=existing.generalization_hypothesis_digest,
            generalization_gate_passed=existing.generalization_gate_passed,
            training_data_provenance_digest=existing.training_data_provenance_digest,
            versioned_data_card_digest=existing.versioned_data_card_digest,
        )
        self._records[key] = updated
        return updated

    def model_weights_hash(self, model_name: str, model_version: str) -> str | None:
        """Retorna o `weights_sha256` vinculado ao modelo (espelha `ModelRegistry.sol::modelWeightsHash`)."""
        record = self.resolve(model_name, model_version)
        if record is None:
            return None
        return self._weights_hashes.get(record.model_id)

    def unpin(self, model_name: str) -> None:
        """Remove o pin vigente de `model_name` (espelha `ModelRegistry.sol::unpin`)."""
        if not model_name:
            raise ValueError("model_name não pode ser vazio em unpin()")
        prev_version = self._pinned.pop(model_name, None)
        if prev_version:
            prev_key = (model_name, prev_version)
            prev_rec = self._records.get(prev_key)
            if prev_rec is not None:
                self._records[prev_key] = ModelVersionRecord(
                    model_id=prev_rec.model_id,
                    model_name=prev_rec.model_name,
                    model_version=prev_rec.model_version,
                    model_address=prev_rec.model_address,
                    promoted=prev_rec.promoted,
                    pinned=False,
                    weights_sha256=prev_rec.weights_sha256,
                    refutation_prereg_digest=prev_rec.refutation_prereg_digest,
                    aibom_digest=prev_rec.aibom_digest,
                    algorithm_id=prev_rec.algorithm_id,
                    algorithm_card_digest=prev_rec.algorithm_card_digest,
                    derived_epistemic_state=prev_rec.derived_epistemic_state,
                    epistemic_derivation_digest=prev_rec.epistemic_derivation_digest,
                    conformal_shift_report_digest=prev_rec.conformal_shift_report_digest,
                    generalization_hypothesis_digest=prev_rec.generalization_hypothesis_digest,
                    generalization_gate_passed=prev_rec.generalization_gate_passed,
                    training_data_provenance_digest=prev_rec.training_data_provenance_digest,
                    versioned_data_card_digest=prev_rec.versioned_data_card_digest,
                )

    def promote(
        self,
        model_name: str,
        model_version: str,
        *,
        promotion_bundle: PretrainingPromotionBundle | Mapping[str, Any] | None = None,
        refutation_clearance: RefutationClearance | Mapping[str, Any] | None = None,
        weights_sha256: str | None = None,
        aibom_document: AibomDocument | Mapping[str, Any] | None = None,
        algorithm_card: AacaAlgorithmCardRef | Mapping[str, Any] | None = None,
        conformal_shift_report: ConformalShiftCalibrationReport | Mapping[str, Any] | None = None,
    ) -> ModelVersionRecord:
        """Promove versão pinada em modo fail-closed com AIBOM, AlgorithmCard v1 e Conformal Shift.

        Contrato (`A1/GOV3/GOV4`, `H5 -> V2`, Seams `S3`/`S4`): não existe flag de bypass;
        a verificação offline de `AibomDocument`, `AacaAlgorithmCardRef` (`arkhe.aaca.algorithm-card.v1`)
        e `ConformalShiftCalibrationReport` é incondicional.
        """
        if is_mutable_alias(model_version):
            raise ValueError(f"Alias mutável proibido em promote(): {model_version!r}")
        key = (model_name, model_version)
        existing = self._records.get(key)
        if existing is None:
            raise KeyError(f"Versão não registrada para promote(): {model_name}@{model_version}")

        # Bloqueio fail-closed contra promoção de versões não pinadas (`unpinned`).
        if not existing.pinned or self._pinned.get(model_name) != model_version:
            raise PretrainingPromotionRejectedError(
                f"Promoção bloqueada: versão '{model_name}@{model_version}' não está pinada (unpinned).",
                reason="unpinned_model_version_rejected",
            )

        bound_hash = self._weights_hashes.get(existing.model_id)
        submitted_hash: str | None = None
        if weights_sha256 is not None:
            submitted_hash = _normalize_sha256_hex(weights_sha256)
            if submitted_hash is None:
                raise PretrainingPromotionRejectedError(
                    f"weights_sha256 submetido inválido: {weights_sha256!r}",
                    reason="invalid_weights_sha256",
                )
        if bound_hash is not None and submitted_hash is not None and bound_hash != submitted_hash:
            raise PretrainingPromotionRejectedError(
                "weights_sha256 submetido diverge do hash vinculado em bind_model_weights_hash().",
                reason="weights_sha256_mismatch",
            )
        expected_weights = bound_hash or submitted_hash
        if expected_weights is None:
            raise PretrainingPromotionRejectedError(
                "Promoção bloqueada: weights_sha256 não vinculado ao ModelRegistry.",
                reason="missing_bound_weights_sha256",
            )

        verified_bundle = verify_pretraining_promotion_bundle(
            promotion_bundle,
            expected_weights_sha256=expected_weights,
        )
        verified_clearance = verify_refutation_clearance(refutation_clearance)

        _, verified_aibom_digest = verify_aibom_document(
            aibom_document,
            expected_model_ids=(
                model_name,
                f"{model_name}@{model_version}",
                existing.model_id,
            ),
            expected_weights_sha256=expected_weights,
            require_consumed_fs_state=True,
        )

        verified_card = verify_aaca_algorithm_card(
            algorithm_card,
            require_verified_evidence=True,
        )

        # Cross-check fail-closed entre `verified_bundle` e `verified_card` (Seam S4 / AACA-I9):
        # impede divergência silenciosa de `algorithm_card_digest`, `algorithm_id` e `derived_epistemic_state`.
        crosscheck_reasons: list[str] = []
        if (
            not verified_bundle.algorithm_card_digest
            or not verified_card.card_digest
            or not hmac.compare_digest(
                verified_bundle.algorithm_card_digest, verified_card.card_digest
            )
        ):
            crosscheck_reasons.append(REASON_ALGORITHM_CARD_DIGEST_MISMATCH)
        if (
            verified_bundle.algorithm_id or ""
        ).strip().upper() != verified_card.algorithm_id.strip().upper():
            crosscheck_reasons.append(REASON_ALGORITHM_ID_MISMATCH)
        if (
            verified_bundle.derived_epistemic_state or ""
        ).strip().upper() != verified_card.derived_epistemic_state.strip().upper():
            crosscheck_reasons.append(REASON_DERIVED_EPISTEMIC_STATE_MISMATCH)
        if crosscheck_reasons:
            dedup_crosscheck = tuple(dict.fromkeys(crosscheck_reasons))
            raise AlgorithmCardRejectedError(
                "Promoção bloqueada em modo fail-closed: divergência entre PretrainingPromotionBundle "
                "e AlgorithmCard v1: " + ", ".join(dedup_crosscheck),
                reason=dedup_crosscheck[0],
                reasons=dedup_crosscheck,
            )

        verified_conformal = verify_promotion_conformal_shift_report(conformal_shift_report)

        if bound_hash is None:
            self._weights_hashes[existing.model_id] = expected_weights

        updated = ModelVersionRecord(
            model_id=existing.model_id,
            model_name=existing.model_name,
            model_version=existing.model_version,
            model_address=existing.model_address,
            promoted=True,
            pinned=existing.pinned,
            weights_sha256=expected_weights,
            refutation_prereg_digest=verified_clearance.prereg_digest,
            aibom_digest=verified_aibom_digest,
            algorithm_id=verified_bundle.algorithm_id,
            algorithm_card_digest=verified_card.card_digest,
            derived_epistemic_state=verified_card.derived_epistemic_state,
            epistemic_derivation_digest=verified_bundle.epistemic_derivation_digest,
            conformal_shift_report_digest=verified_conformal.report_digest,
            generalization_hypothesis_digest=verified_bundle.generalization_hypothesis_digest,
            generalization_gate_passed=verified_bundle.generalization_gate_passed,
            training_data_provenance_digest=verified_bundle.training_data_provenance_digest,
            versioned_data_card_digest=verified_bundle.versioned_data_card_digest,
        )
        self._records[key] = updated
        self._active[model_name] = model_version
        return updated

    def resolve(self, model_name: str, model_version: str) -> ModelVersionRecord | None:
        if not model_name or is_mutable_alias(model_version):
            return None
        return self._records.get((model_name, model_version))

    def resolve_pinned(self, model_name: str) -> ModelVersionRecord | None:
        version = self._pinned.get(model_name)
        if not version:
            return None
        return self._records.get((model_name, version))

    def active_version_of(self, model_name: str) -> str | None:
        return self._active.get(model_name)

    def pinned_version_of(self, model_name: str) -> str | None:
        return self._pinned.get(model_name)

    def version_history(self, model_name: str) -> tuple[str, ...]:
        return tuple(self._history.get(model_name, ()))

    def publish_regulatory_rule_version(
        self,
        rule_version: RealtimeRegulatoryRuleVersion,
    ) -> RealtimeRegulatoryRuleVersion:
        """Publica nova versão monotônica de regras comerciais, LGPD e Decreto 13.135/2026 com efeito imediato."""
        previous_seq = (
            self._active_regulatory_rule.sequence if self._active_regulatory_rule is not None else 0
        )
        validated = validate_regulatory_rule_version(
            rule_version,
            previous_sequence=previous_seq,
            existing_version_ids=frozenset(self._regulatory_rules.keys()),
        )
        self._regulatory_rules[validated.rule_version_id] = validated
        self._regulatory_rule_history.append(validated)
        self._active_regulatory_rule = validated
        return validated

    def active_regulatory_rule_version(self) -> RealtimeRegulatoryRuleVersion | None:
        """Retorna a versão vigente de regras regulatórias em tempo real."""
        return self._active_regulatory_rule

    def resolve_regulatory_rule_version(
        self,
        rule_version_id: str,
    ) -> RealtimeRegulatoryRuleVersion | None:
        """Resolve uma versão histórica específica de regra regulatória sem aceitar aliases mutáveis."""
        cleaned = rule_version_id.strip() if isinstance(rule_version_id, str) else ""
        if not cleaned or is_mutable_alias(cleaned.lower()):
            return None
        return self._regulatory_rules.get(cleaned)

    def regulatory_rule_history(self) -> tuple[RealtimeRegulatoryRuleVersion, ...]:
        """Retorna o histórico append-only de versões de regras regulatórias publicadas."""
        return tuple(self._regulatory_rule_history)

    def resolve_with_regulatory_rules(
        self,
        model_name: str,
        model_version: str,
        *,
        consent_scope: str,
        action_type: str,
        risk_score_bps: int = 0,
        expected_rule_version_id: str | None = None,
        expected_rule_digest: str | None = None,
        human_oversight_present: bool = True,
        raw_pii_present: bool = False,
    ) -> RealtimeRuleEnforcementResult:
        """Resolve versão de modelo aplicando imediatamente a versão vigente de regras regulatórias (sem cache obsoleto)."""
        active_rule = self._active_regulatory_rule
        record = self.resolve(model_name, model_version)

        if active_rule is None:
            return RealtimeRuleEnforcementResult(
                allowed=False,
                decision_code=REGULATORY_DECISION_INDETERMINATE,
                reason="missing_active_regulatory_rule_version",
                model_record=record,
                active_rule_version_id=None,
                active_rule_sequence=None,
                active_rule_digest=None,
                requested_rule_version_id=expected_rule_version_id,
            )

        def _reject(decision_code: str, reason: str) -> RealtimeRuleEnforcementResult:
            return RealtimeRuleEnforcementResult(
                allowed=False,
                decision_code=decision_code,
                reason=reason,
                model_record=record,
                active_rule_version_id=active_rule.rule_version_id,
                active_rule_sequence=active_rule.sequence,
                active_rule_digest=active_rule.rule_digest,
                requested_rule_version_id=expected_rule_version_id,
            )

        if record is None:
            return _reject(REGULATORY_DECISION_INDETERMINATE, "model_version_not_resolved")

        # 1. Bloqueio imediato de versão/digest obsoleto após alteração em tempo real.
        if expected_rule_version_id is not None:
            requested_id = expected_rule_version_id.strip()
            if requested_id != active_rule.rule_version_id:
                return _reject(
                    REGULATORY_DECISION_STALE_RULE_VERSION,
                    "stale_regulatory_rule_version",
                )

        if expected_rule_digest is not None:
            normalized_expected_digest = _normalize_sha256_hex(expected_rule_digest)
            if (
                normalized_expected_digest is None
                or normalized_expected_digest != active_rule.rule_digest
            ):
                return _reject(
                    REGULATORY_DECISION_STALE_RULE_VERSION,
                    "stale_regulatory_rule_digest",
                )

        # 2. Invariantes obrigatórios do Decreto 13.135/2026.
        if raw_pii_present and not active_rule.raw_pii_allowed_onchain:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "decreto_13135_raw_pii_forbidden")

        if active_rule.human_oversight_mandatory and not human_oversight_present:
            return _reject(
                REGULATORY_DECISION_SAFETY_VETO,
                "decreto_13135_human_oversight_required",
            )

        # 3. Enforcement imediato de `consent_scope` LGPD (revogação tem precedência absoluta).
        cleaned_scope = consent_scope.strip() if isinstance(consent_scope, str) else ""
        if not cleaned_scope:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "lgpd_consent_scope_missing")
        if cleaned_scope in active_rule.revoked_consent_scopes:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "lgpd_consent_scope_revoked")
        if cleaned_scope not in active_rule.allowed_consent_scopes:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "lgpd_consent_scope_not_allowed")

        # 4. Enforcement imediato de regras comerciais / de negócio (bloqueio tem precedência absoluta).
        cleaned_action = action_type.strip() if isinstance(action_type, str) else ""
        if not cleaned_action:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "business_action_missing")
        if cleaned_action in active_rule.blocked_business_actions:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "business_action_blocked")
        if cleaned_action not in active_rule.allowed_business_actions:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "business_action_not_allowed")

        if (
            isinstance(risk_score_bps, bool)
            or not isinstance(risk_score_bps, int)
            or risk_score_bps < 0
        ):
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "invalid_risk_score_bps")
        if risk_score_bps > active_rule.max_risk_score_bps:
            return _reject(REGULATORY_DECISION_SAFETY_VETO, "business_risk_threshold_exceeded")

        return RealtimeRuleEnforcementResult(
            allowed=True,
            decision_code=REGULATORY_DECISION_APPROVED,
            reason=None,
            model_record=record,
            active_rule_version_id=active_rule.rule_version_id,
            active_rule_sequence=active_rule.sequence,
            active_rule_digest=active_rule.rule_digest,
            requested_rule_version_id=expected_rule_version_id,
        )


def compute_model_weights_sha256(artifact_path: str | Path) -> str:
    """Valida em modo fail-closed (anti-pickle) e calcula o SHA-256 de um artefato de pesos."""
    resolved = Path(artifact_path)
    assert_not_pickle_file(resolved)
    if not resolved.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: artefato de modelo inexistente: {resolved}")
    hasher = hashlib.sha256()
    with resolved.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()
