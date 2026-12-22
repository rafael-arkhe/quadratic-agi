"""Cliente e estado auditável do `ModelRegistry` (Estágio 3).

Implementa o ciclo `register_model` / `pin` / `promote` / `resolve` com histórico
append-only imutável e rejeição estrita de aliases mutáveis, alinhado ao ABI de
`arkhe-chain/contracts/agievm/src/ModelRegistry.sol`.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol

# Resolve o núcleo puro `agi_core.receipt_kernel` sem importar `agi_core.copilot`.
_AGI_CORE_SRC = Path(__file__).resolve().parents[4] / "packages" / "agi-core" / "src"
if _AGI_CORE_SRC.is_dir() and str(_AGI_CORE_SRC) not in sys.path:
    sys.path.insert(0, str(_AGI_CORE_SRC))

from agi_core.receipt_kernel import (  # noqa: E402
    abi_encode_string,
    encode_uint256,
    keccak256,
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

REGULATORY_DECISION_APPROVED = "APPROVED"
REGULATORY_DECISION_SAFETY_VETO = "SAFETY_VETO"
REGULATORY_DECISION_STALE_RULE_VERSION = "REJECTED_STALE_RULE_VERSION"
REGULATORY_DECISION_INDETERMINATE = "REJECTED_INDETERMINATE"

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
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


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
    """Rejeição fail-closed de promoção sem `AibomDocument` (`A1/GOV3/GOV4`) verificado offline (`H5 -> V2`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "aibom_verification_failed",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, reasons=reasons)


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
        raise NotImplementedError("Implementado na etapa de verificação offline A1/GOV3/GOV4.")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AiArtifactPin:
        """Desserializa e valida um `AiArtifactPin` a partir de mapeamento JSON."""
        raise NotImplementedError("Implementado na etapa de verificação offline A1/GOV3/GOV4.")


@dataclass(frozen=True)
class AibomDocument:
    """Contrato imutável de documento AIBOM (`A1/GOV3/GOV4`) verificável offline por `H5 -> V2`."""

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
        raise NotImplementedError("Implementado na etapa de verificação offline A1/GOV3/GOV4.")

    def compute_aibom_digest(self) -> str:
        """Calcula o digest SHA-256 canônico determinístico do `AibomDocument`."""
        raise NotImplementedError("Implementado na etapa de verificação offline A1/GOV3/GOV4.")

    def verify_offline(
        self,
        *,
        expected_model_id: str | None = None,
        expected_weights_sha256: str | None = None,
        require_consumed_fs_state: bool = True,
    ) -> str:
        """Verifica o AIBOM offline (`H5 -> V2`) sem rede e retorna o digest canônico."""
        raise NotImplementedError("Implementado na etapa de verificação offline A1/GOV3/GOV4.")

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AibomDocument:
        """Desserializa e valida um `AibomDocument` a partir de mapeamento JSON."""
        raise NotImplementedError("Implementado na etapa de verificação offline A1/GOV3/GOV4.")


def verify_aibom_document(
    aibom_document: AibomDocument | Mapping[str, Any] | None,
    *,
    expected_model_id: str | None = None,
    expected_weights_sha256: str | None = None,
    require_consumed_fs_state: bool = True,
) -> tuple[AibomDocument, str]:
    """Contrato de verificação offline (`H5 -> V2`) do `AibomDocument` (`A1/GOV3/GOV4`)."""
    raise NotImplementedError("Implementado na etapa de verificação offline A1/GOV3/GOV4.")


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
    """Contrato imutável F1/F2/F4/F6 exigido antes de promover versão no `ModelRegistry`."""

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
    global_agi_validated: bool = False


def _normalize_sha256_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if len(cleaned) != 64 or cleaned == "0" * 64:
        return None
    try:
        bytes.fromhex(cleaned)
    except ValueError:
        return None
    return cleaned


def _coerce_promotion_bundle(
    bundle: PretrainingPromotionBundle | Mapping[str, Any] | None,
) -> PretrainingPromotionBundle:
    if isinstance(bundle, PretrainingPromotionBundle):
        return bundle
    if isinstance(bundle, Mapping):
        verdict_raw = bundle.get("f6_assurance_verdict", "")
        if hasattr(verdict_raw, "value"):
            verdict_str = str(verdict_raw.value)
        else:
            verdict_str = str(verdict_raw)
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
        require_aibom: bool = True,
    ) -> ModelVersionRecord:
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

        verify_pretraining_promotion_bundle(
            promotion_bundle,
            expected_weights_sha256=expected_weights,
        )
        verified_clearance = verify_refutation_clearance(refutation_clearance)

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
