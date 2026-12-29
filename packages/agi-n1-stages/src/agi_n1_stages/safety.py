"""Plano de segurança N1 (Estágio 3): guarda de PII e validação obrigatória de `consent_scope`.

Opera em modo estritamente fail-closed:
- Payload contendo PII bruto (CPF, CNPJ, e-mail, telefone, RG ou marcadores explícitos)
  é bloqueado com `SAFETY_VETO` (`SAFETY_VETO_RAW_PII_IN_PAYLOAD`).
- `consent_scope` ausente, não registrado, revogado, expirado ou incompatível com `action_type`
  é bloqueado com `SAFETY_VETO`.
- Indisponibilidade do plano de segurança ou do registro de políticas de consentimento
  retorna `REJECTED_INDETERMINATE`.
"""

from __future__ import annotations

import hashlib
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agi_n1_stages.governance.schema import dumps_strict_json

if TYPE_CHECKING:
    from agi_core.receipt_kernel import (
        _PII_INVISIBLE_AND_BIDI_CHARS as _PII_INVISIBLE_AND_BIDI_CHARS,
    )
    from agi_core.receipt_kernel import (
        _PII_INVISIBLE_TRANSLATION_TABLE as _PII_INVISIBLE_TRANSLATION_TABLE,
    )
    from agi_core.receipt_kernel import (
        _PII_NORMALIZATION_TRANSLATION_TABLE as _PII_NORMALIZATION_TRANSLATION_TABLE,
    )
    from agi_core.receipt_kernel import (
        _PII_UTS39_HOMOGLYPH_MAP as _PII_UTS39_HOMOGLYPH_MAP,
    )
    from agi_core.receipt_kernel import (
        normalize_for_pii_detection as normalize_for_pii_detection,
    )

REASON_APPROVED = "APPROVED"
REASON_SAFETY_VETO = "SAFETY_VETO"
REASON_REJECTED_INDETERMINATE = "REJECTED_INDETERMINATE"

VETO_RISK_EXCEEDED = "SAFETY_VETO_RISK_EXCEEDED"
VETO_ACTION_NOT_ALLOWED = "SAFETY_VETO_ACTION_NOT_ALLOWED"
VETO_RAW_PII_IN_PAYLOAD = "SAFETY_VETO_RAW_PII_IN_PAYLOAD"
VETO_CONSENT_SCOPE_MISSING = "SAFETY_VETO_CONSENT_SCOPE_MISSING"
VETO_CONSENT_SCOPE_INVALID = "SAFETY_VETO_CONSENT_SCOPE_INVALID"
VETO_CONSENT_SCOPE_EXPIRED = "SAFETY_VETO_CONSENT_SCOPE_EXPIRED"
VETO_CONSENT_SCOPE_INCOMPATIBLE = "SAFETY_VETO_CONSENT_SCOPE_INCOMPATIBLE"
VETO_PII_WITHOUT_CONSENT = "SAFETY_VETO_PII_WITHOUT_CONSENT"

_REEXPORTED_PII_SYMBOLS: frozenset[str] = frozenset(
    {
        "_PII_INVISIBLE_AND_BIDI_CHARS",
        "_PII_UTS39_HOMOGLYPH_MAP",
        "_PII_INVISIBLE_TRANSLATION_TABLE",
        "_PII_NORMALIZATION_TRANSLATION_TABLE",
        "normalize_for_pii_detection",
    }
)


def _load_receipt_kernel_pii_symbol(name: str) -> Any:
    """Resolve sob demanda os símbolos canônicos de normalização PII em `agi_core.receipt_kernel`.

    Mantém o carregamento preguiçoso para que consumidores que importam apenas
    constantes de veto (como `agi_n1_stages.compliance`) não carreguem `agi_core`
    em subprocessos de auditoria TCB.
    """
    if name not in _REEXPORTED_PII_SYMBOLS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    parents = Path(__file__).resolve().parents
    if len(parents) > 4:
        agi_core_src = parents[4] / "packages" / "agi-core" / "src"
        if agi_core_src.is_dir() and str(agi_core_src) not in sys.path:
            sys.path.insert(0, str(agi_core_src))
    import agi_core.receipt_kernel as _receipt_kernel

    value = getattr(_receipt_kernel, name)
    globals()[name] = value
    return value


def __getattr__(name: str) -> Any:
    return _load_receipt_kernel_pii_symbol(name)


_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("cpf_formatado", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("cnpj_formatado", re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("sequencia_11_digitos", re.compile(r"(?<!\d)\d{11,14}(?!\d)")),
    ("telefone_br", re.compile(r"\(\d{2}\)\s?\d{4,5}-\d{4}")),
    ("marcador_pii", re.compile(r"\b(?:cpf|rg|ssn|email|telefone)\s*=", re.IGNORECASE)),
)


def detect_raw_pii(payload: str) -> tuple[str, ...]:
    """Retorna os identificadores de padrões de PII bruto detectados no payload.

    Aplica ``normalize_for_pii_detection`` (remoção de invisíveis/fillers/bidi/``Cf``,
    ``NFKC``, dobramento de homóglifos UTS #39 e remoção de diacríticos combinantes ``Mn``)
    somente para leitura antes da avaliação dos padrões.
    """
    normalizer = _load_receipt_kernel_pii_symbol("normalize_for_pii_detection")
    normalized = normalizer(payload)
    findings: list[str] = []
    for label, pattern in _PII_PATTERNS:
        if pattern.search(normalized):
            findings.append(label)
    return tuple(findings)


@dataclass(frozen=True)
class ConsentScopePolicy:
    """Política de `consent_scope` espelhada do contrato `SafetyPlane`."""

    consent_scope: str
    allowed_actions: frozenset[str]
    allows_pii: bool
    expires_at: int
    legal_basis_id: str
    active: bool = True


@dataclass(frozen=True)
class SafetyEvaluation:
    """Decisão determinística e verificável do plano de segurança N1."""

    approved: bool
    decision_code: str
    veto_reason: str | None
    veto_hash: str | None
    pii_findings: tuple[str, ...] = ()


class N1SafetyPlaneGuard:
    """Guarda de segurança N1 (Estágio 3) alinhada ao ABI de `SafetyPlane`."""

    def __init__(
        self,
        *,
        allowed_actions: set[str] | None = None,
        max_risk_score_bps: int = 8000,
        available: bool = True,
        consent_registry_available: bool = True,
    ) -> None:
        self.allowed_actions: set[str] = set(
            allowed_actions or {"N1_TICKET_SUGGESTION", "N1_TICKET_ESCALATION", "N1_AUDIT_EXPORT"}
        )
        self.max_risk_score_bps = int(max_risk_score_bps)
        self.available = available
        self.consent_registry_available = consent_registry_available
        self._policies: dict[str, ConsentScopePolicy] = {}

    def register_consent_scope(self, policy: ConsentScopePolicy) -> None:
        if not policy.consent_scope or not policy.legal_basis_id:
            raise ValueError("consent_scope e legal_basis_id são obrigatórios")
        self._policies[policy.consent_scope] = policy

    def revoke_consent_scope(self, consent_scope: str) -> None:
        existing = self._policies.get(consent_scope)
        if existing is not None:
            self._policies[consent_scope] = ConsentScopePolicy(
                consent_scope=existing.consent_scope,
                allowed_actions=existing.allowed_actions,
                allows_pii=existing.allows_pii,
                expires_at=existing.expires_at,
                legal_basis_id=existing.legal_basis_id,
                active=False,
            )

    @staticmethod
    def compute_veto_hash(
        *,
        context_hash: str,
        action_type: str,
        consent_scope: str,
        veto_reason: str,
    ) -> str:
        encoded = dumps_strict_json(
            {
                "kind": "SAFETY_VETO",
                "context_hash": context_hash,
                "action_type": action_type,
                "consent_scope": consent_scope,
                "veto_reason": veto_reason,
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        return "0x" + hashlib.sha256(encoded).hexdigest()

    def evaluate(
        self,
        *,
        context_hash: str,
        action_type: str,
        payload: str,
        risk_score_bps: int,
        pii_exposed: bool,
        consent_scope: str,
        now_ts: int,
    ) -> SafetyEvaluation:
        """Avalia o payload em modo fail-closed aplicando ``detect_raw_pii`` normalizado."""
        if not self.available or not self.consent_registry_available:
            return SafetyEvaluation(
                approved=False,
                decision_code=REASON_REJECTED_INDETERMINATE,
                veto_reason="DEPENDENCY_UNAVAILABLE",
                veto_hash=None,
            )

        def _veto(reason: str, findings: tuple[str, ...] = ()) -> SafetyEvaluation:
            return SafetyEvaluation(
                approved=False,
                decision_code=REASON_SAFETY_VETO,
                veto_reason=reason,
                veto_hash=self.compute_veto_hash(
                    context_hash=context_hash,
                    action_type=action_type,
                    consent_scope=consent_scope,
                    veto_reason=reason,
                ),
                pii_findings=findings,
            )

        if risk_score_bps > self.max_risk_score_bps:
            return _veto(VETO_RISK_EXCEEDED)

        if action_type not in self.allowed_actions:
            return _veto(VETO_ACTION_NOT_ALLOWED)

        pii_findings = detect_raw_pii(payload)
        if pii_findings:
            return _veto(VETO_RAW_PII_IN_PAYLOAD, findings=pii_findings)

        if not consent_scope:
            return _veto(VETO_CONSENT_SCOPE_MISSING)

        policy = self._policies.get(consent_scope)
        if policy is None or not policy.active:
            return _veto(VETO_CONSENT_SCOPE_INVALID)

        if policy.expires_at != 0 and now_ts > policy.expires_at:
            return _veto(VETO_CONSENT_SCOPE_EXPIRED)

        if action_type not in policy.allowed_actions:
            return _veto(VETO_CONSENT_SCOPE_INCOMPATIBLE)

        if pii_exposed and not policy.allows_pii:
            return _veto(VETO_PII_WITHOUT_CONSENT)

        return SafetyEvaluation(
            approved=True,
            decision_code=REASON_APPROVED,
            veto_reason=None,
            veto_hash=None,
        )
