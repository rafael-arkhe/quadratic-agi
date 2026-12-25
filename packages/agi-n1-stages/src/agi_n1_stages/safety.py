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
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass

from agi_n1_stages.governance.schema import dumps_strict_json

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

_PII_INVISIBLE_AND_BIDI_CHARS: frozenset[str] = frozenset(
    {
        "\u00ad",  # SOFT HYPHEN
        "\u034f",  # COMBINING GRAPHEME JOINER
        "\u061c",  # ARABIC LETTER MARK
        "\u115f",  # HANGUL CHOSEONG FILLER
        "\u1160",  # HANGUL JUNGSEONG FILLER
        "\u17b4",  # KHMER VOWEL INHERENT AQ
        "\u17b5",  # KHMER VOWEL INHERENT AA
        "\u180e",  # MONGOLIAN VOWEL SEPARATOR
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2060",  # WORD JOINER
        "\u2061",  # FUNCTION APPLICATION
        "\u2062",  # INVISIBLE TIMES
        "\u2063",  # INVISIBLE SEPARATOR
        "\u2064",  # INVISIBLE PLUS
        "\u2065",  # UNASSIGNED INVISIBLE FORMAT
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\u206a",  # INHIBIT SYMMETRIC SWAPPING
        "\u206b",  # ACTIVATE SYMMETRIC SWAPPING
        "\u206c",  # INHIBIT ARABIC FORM SHAPING
        "\u206d",  # ACTIVATE ARABIC FORM SHAPING
        "\u206e",  # NATIONAL DIGIT SHAPES
        "\u206f",  # NOMINAL DIGIT SHAPES
        "\u2800",  # BRAILLE PATTERN BLANK
        "\u3164",  # HANGUL FILLER
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE / BOM
        "\uffa0",  # HALFWIDTH HANGUL FILLER
        *(chr(cp) for cp in range(0xFE00, 0xFE10)),  # VARIATION SELECTORS
        *(chr(cp) for cp in range(0xE0000, 0xE0080)),  # TAGS
        *(chr(cp) for cp in range(0xE0100, 0xE01F0)),  # VARIATION SELECTORS SUPPLEMENT
    }
)

# Tabela determinística de folding de homóglifos UTS #39 (cirílico, grego e pontuação confusável -> ASCII).
_PII_UTS39_HOMOGLYPH_MAP: Mapping[str, str] = {
    # Cirílico maiúsculo
    "\u0410": "A",
    "\u0412": "B",
    "\u0421": "C",
    "\u0415": "E",
    "\u041d": "H",
    "\u0406": "I",
    "\u0407": "I",
    "\u04c0": "I",
    "\u0408": "J",
    "\u041a": "K",
    "\u041c": "M",
    "\u041e": "O",
    "\u0420": "P",
    "\u051a": "Q",
    "\u0405": "S",
    "\u0422": "T",
    "\u0474": "V",
    "\u051c": "W",
    "\u0425": "X",
    "\u0423": "Y",
    "\u04ae": "Y",
    # Cirílico minúsculo
    "\u0430": "a",
    "\u0432": "b",
    "\u0441": "c",
    "\u0501": "d",
    "\u0435": "e",
    "\u04bd": "e",
    "\u043d": "h",
    "\u04bb": "h",
    "\u0456": "i",
    "\u0457": "i",
    "\u0458": "j",
    "\u043a": "k",
    "\u04cf": "l",
    "\u043c": "m",
    "\u043e": "o",
    "\u0440": "p",
    "\u051b": "q",
    "\u0455": "s",
    "\u0442": "t",
    "\u0475": "v",
    "\u051d": "w",
    "\u0445": "x",
    "\u0443": "y",
    "\u04af": "y",
    # Grego maiúsculo
    "\u0391": "A",
    "\u0392": "B",
    "\u03f9": "C",
    "\u0395": "E",
    "\u0397": "H",
    "\u0399": "I",
    "\u037f": "J",
    "\u039a": "K",
    "\u039c": "M",
    "\u039d": "N",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a5": "Y",
    "\u03a7": "X",
    "\u0396": "Z",
    # Grego minúsculo
    "\u03b1": "a",
    "\u03b2": "b",
    "\u03c2": "c",
    "\u03f2": "c",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03f3": "j",
    "\u03ba": "k",
    "\u03bc": "m",
    "\u03b7": "n",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u03c5": "u",
    "\u03bd": "v",
    "\u03c7": "x",
    "\u03b6": "z",
    # Pontuação confusável (UTS #39 -> ASCII)
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2212": "-",
    "\u2024": ".",
    "\u3002": ".",
    "\u2044": "/",
    "\u2215": "/",
}

_PII_INVISIBLE_TRANSLATION_TABLE: dict[int, None] = {
    ord(ch): None for ch in _PII_INVISIBLE_AND_BIDI_CHARS
}

_PII_NORMALIZATION_TRANSLATION_TABLE: dict[int, str | None] = {
    **_PII_INVISIBLE_TRANSLATION_TABLE,
    **{ord(src): dst for src, dst in _PII_UTS39_HOMOGLYPH_MAP.items()},
}


def normalize_for_pii_detection(text: str) -> str:
    """Normaliza texto somente para leitura na detecção de PII (invisíveis/fillers/bidi/Cf + NFKC + UTS #39 + strip `Mn`)."""
    cleaned = text.translate(_PII_INVISIBLE_TRANSLATION_TABLE)
    folded = unicodedata.normalize("NFKC", cleaned).translate(_PII_NORMALIZATION_TRANSLATION_TABLE)
    nfd = unicodedata.normalize("NFD", folded)
    return "".join(ch for ch in nfd if unicodedata.category(ch) not in ("Mn", "Cf"))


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
    normalized = normalize_for_pii_detection(payload)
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
