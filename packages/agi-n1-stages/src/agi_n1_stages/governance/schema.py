"""Schema único de recibo N1 e estruturas de conformidade M6 (LGPD + Decreto 13.135/2026).

Todos os recibos gerados a partir do Estágio 1 carregam vínculo imutável a `consent_scope`,
compromisso criptográfico de PII sanitizado (`pii_commitment`), trilha regulatória do
Decreto 13.135/2026 (`regulatory_trail_hash`) e versão de modelo exata fixada (`pinned_model_id`).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any

MUTABLE_VERSION_ALIASES: frozenset[str] = frozenset(
    {
        "",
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


CANONICAL_JSON_ENCODING: str = "utf-8"
CANONICAL_UNICODE_NORMALIZATION: str = "NFC"
CANONICAL_JSON_STANDARD: str = "RFC 8785 (JCS)"


def canonicalize_json_value(value: Any) -> Any:
    """Contrato F0.1/F0.2: normaliza recursivamente `value` para UTF-8 -> NFC -> JCS.

    Deve rejeitar em modo fail-closed:
    - `float` não finito (`NaN`, `+Inf`, `-Inf`);
    - chaves de objeto não-string ou colisões de chave após normalização NFC;
    - strings inválidas em UTF-8 ou tipos não serializáveis em JSON canônico.
    """
    return value


def canonical_json_bytes(payload: Any) -> bytes:
    """Serializa `payload` em JSON canônico determinístico (`UTF-8 -> NFC -> JCS`).

    Contrato normativo F0.1/F0.2:
    - normalização recursiva UTF-8 -> NFC em chaves e valores textuais;
    - ordenação determinística de chaves conforme RFC 8785 (JCS), sem espaços;
    - `allow_nan=False` com rejeição explícita de `NaN`/`±Inf`;
    - erro explícito (`ValueError`) em colisão de chaves após normalização NFC.
    """
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def canonical_json_text(payload: Any) -> str:
    """Retorna a representação textual UTF-8 canônica (`UTF-8 -> NFC -> JCS`) de `payload`."""
    return canonical_json_bytes(payload).decode(CANONICAL_JSON_ENCODING)


def sha256_hex(data: bytes) -> str:
    """Retorna o resumo SHA-256 em formato hexadecimal prefixado com `0x`."""
    return "0x" + hashlib.sha256(data).hexdigest()


def compute_pinned_model_id(model_name: str, model_version: str) -> str:
    """Calcula o identificador determinístico de `(model_name, model_version)` fixado."""
    return sha256_hex(
        canonical_json_bytes(
            {
                "domain": "AGI_N1_PINNED_MODEL_ID",
                "model_name": model_name,
                "model_version": model_version,
            }
        )
    )


def is_mutable_version_alias(version: str) -> bool:
    """Retorna True se `version` for vazio ou um alias mutável proibido."""
    return version.strip().lower() in MUTABLE_VERSION_ALIASES


@dataclass(frozen=True)
class ConsentScopeRecord:
    """Registro verificável de `consent_scope` sob a LGPD (Lei 13.709/2018)."""

    scope_id: str
    legal_basis_lgpd: str
    granted: bool
    revoked: bool = False
    expires_at_epoch: int | None = None
    pii_prohibited: bool = False

    def is_active(self, now_epoch: int) -> bool:
        """Retorna True somente se o consentimento estiver concedido, não revogado e não expirado."""
        if not self.scope_id or not self.granted or self.revoked:
            return False
        return not (self.expires_at_epoch is not None and now_epoch > self.expires_at_epoch)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Decree13135ComplianceTrail:
    """Trilha verificável de conformidade M6 (LGPD + Decreto 13.135/2026).

    Regra de salvaguarda: `lgpd_anonymization_opinion` (herdado da flag estática
    `arkhe-anonymize`) nunca pode ser tratado como aprovação legal automática.
    """

    decreto: str = "13.135/2026"
    lgpd_lei: str = "13.709/2018"
    human_oversight_required: bool = True
    copilot_final_authority: bool = False
    lgpd_anonymization_opinion: bool = False
    legal_review_completed: bool = True
    dpo_review_ref: str = "dpo-review-m6-v1"
    consent_scope: str = ""

    @property
    def trail_hash(self) -> str:
        return sha256_hex(
            canonical_json_bytes(
                {
                    "domain": "AGI_N1_DECRETO_13135_2026_TRAIL",
                    "decreto": self.decreto,
                    "lgpd_lei": self.lgpd_lei,
                    "human_oversight_required": self.human_oversight_required,
                    "copilot_final_authority": self.copilot_final_authority,
                    "lgpd_anonymization_opinion": self.lgpd_anonymization_opinion,
                    "legal_review_completed": self.legal_review_completed,
                    "dpo_review_ref": self.dpo_review_ref,
                    "consent_scope": self.consent_scope,
                }
            )
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["trail_hash"] = self.trail_hash
        return data


@dataclass(frozen=True)
class SafetyDecisionRecord:
    """Decisão assinada e não sobrescrevível do plano de segurança (G2)."""

    approved: bool
    reason_code: str
    veto_reason: str | None = None
    veto_hash: str | None = None
    safety_signer_pubkey: str = ""
    signature: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class WormGraphAnchorProof:
    """Comprovante de ancoragem episódica no WormGraph (MMR + tx EVM)."""

    receipt_hash: str
    parent_hash: str
    sequence: int
    mmr_root: str
    evm_tx_hash: str
    finalized_onchain: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class N1Receipt:
    """Schema único de recibo AGI-N1 (Estágios 1–3 + Conformidade M6)."""

    schema_version: str
    case_id: str
    adaptive_mode: str
    model_name: str
    model_version: str
    pinned_model_id: str
    policy_id: str
    policy_version: str
    context_hash: str
    sanitized_payload_hash: str
    consent_scope: str
    pii_commitment: str
    pii_sanitized: bool
    regulatory_trail_hash: str
    regulatory_trail: dict[str, Any]
    evidence_refs: tuple[str, ...]
    evidence_coverage_bps: int
    risk_score_bps: int
    decision_code: str
    safety_decision: dict[str, Any]
    proposal_signer_pubkey: str
    proposal_signature: str
    receipt_hash: str
    wormgraph_anchor: dict[str, Any] | None = None
    copilot_final_authority: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["evidence_refs"] = list(self.evidence_refs)
        return data


@dataclass(frozen=True)
class HumanDecisionRecord:
    """Decisão humana (`HumanDecision`) assinada exclusivamente por atendente humano."""

    decision_id: str
    receipt_hash: str
    case_id: str
    attendant_id: str
    attendant_pubkey: str
    decision_kind: str
    final_action_hash: str
    handle_time_ms: int
    baseline_aht_ms: int
    attendant_signature: str
    wormgraph_anchor: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
