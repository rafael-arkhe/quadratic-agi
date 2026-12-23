"""Guarda de PII em modo fail-closed e validador de `consent_scope` (LGPD + Decreto 13.135/2026).

Qualquer detecção de PII proibido, PII não sanitizável, entrada malformada ou `consent_scope`
revogado/expirado/inativo rejeita a proposta com `REJECTED_SAFETY_VETO` (`SAFETY_VETO`)
antes que ela chegue ao atendente humano.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from agi_n1_stages.governance.schema import (
    ConsentScopeRecord,
    canonical_json_bytes,
    sha256_hex,
)

CPF_PATTERN = re.compile(r"\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b")
CNPJ_PATTERN = re.compile(r"\b\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}\b")
EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_PATTERN = re.compile(r"\b(?:\+?55\s?)?(?:\(?\d{2}\)?\s?)?(?:9\d{4}|\d{4})-?\d{4}\b")
CARD_PATTERN = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
PROHIBITED_SENSITIVE_PATTERN = re.compile(
    r"\b(?:SENHA_BANCO|BIOMETRIA_BRUTA|PRONTUARIO_SIGILOSO|CPF_PROIBIDO|RAW_PII_LEAK)\b",
    re.IGNORECASE,
)

# Caracteres invisíveis, controles bidi e fillers usados para fragmentar padrões de PII.
_INVISIBLE_OR_FILLER_PATTERN = re.compile(
    r"[\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180e"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f"
    r"\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0]"
)

# Tabela canônica UTS #39 de homóglifos cirílicos e gregos mapeados para ASCII latino.
_UTS39_HOMOGLYPH_TABLE: dict[int, str] = str.maketrans(
    {
        # Cirílico maiúsculo -> latino maiúsculo
        "\u0410": "A",  # А
        "\u0412": "B",  # В
        "\u0421": "C",  # С
        "\u0415": "E",  # Е
        "\u041d": "H",  # Н
        "\u0406": "I",  # І
        "\u0408": "J",  # Ј
        "\u041a": "K",  # К
        "\u041c": "M",  # М
        "\u041e": "O",  # О
        "\u0420": "P",  # Р
        "\u0405": "S",  # Ѕ
        "\u0422": "T",  # Т
        "\u0425": "X",  # Х
        "\u04ae": "Y",  # Ү
        "\u04c0": "I",  # Ӏ
        "\u0474": "V",  # Ѵ
        # Cirílico minúsculo -> latino minúsculo
        "\u0430": "a",  # а
        "\u0441": "c",  # с
        "\u0435": "e",  # е
        "\u04bb": "h",  # һ
        "\u0456": "i",  # і
        "\u0458": "j",  # ј
        "\u043a": "k",  # к
        "\u04cf": "l",  # ӏ
        "\u043c": "m",  # м
        "\u043e": "o",  # о
        "\u0440": "p",  # р
        "\u051b": "q",  # ԛ
        "\u0455": "s",  # ѕ
        "\u0475": "v",  # ѵ
        "\u051d": "w",  # ԝ
        "\u0445": "x",  # х
        "\u0443": "y",  # у
        # Grego maiúsculo -> latino maiúsculo
        "\u0391": "A",  # Α
        "\u0392": "B",  # Β
        "\u03f9": "C",  # Ϲ
        "\u0395": "E",  # Ε
        "\u0397": "H",  # Η
        "\u0399": "I",  # Ι
        "\u037f": "J",  # Ϳ
        "\u039a": "K",  # Κ
        "\u039c": "M",  # Μ
        "\u039d": "N",  # Ν
        "\u039f": "O",  # Ο
        "\u03a1": "P",  # Ρ
        "\u03a4": "T",  # Τ
        "\u03a5": "Y",  # Υ
        "\u03a7": "X",  # Χ
        "\u0396": "Z",  # Ζ
        # Grego minúsculo -> latino minúsculo
        "\u03b1": "a",  # α
        "\u03f2": "c",  # ϲ
        "\u03b5": "e",  # ε
        "\u03b9": "i",  # ι
        "\u03f3": "j",  # ϳ
        "\u03ba": "k",  # κ
        "\u03bf": "o",  # ο
        "\u03c1": "p",  # ρ
        "\u03c5": "u",  # υ
        "\u03bd": "v",  # ν
        "\u03c7": "x",  # χ
    }
)


@dataclass(frozen=True)
class PiiGuardResult:
    """Resultado determinístico da avaliação fail-closed de privacidade e consentimento."""

    approved: bool
    reason_code: str
    veto_reason: str | None
    pii_detected: bool
    prohibited_pii_detected: bool
    pii_sanitized: bool
    sanitized_text: str
    pii_commitment: str
    redaction_counts: dict[str, int]


def normalize_pii_scan_text(text: str) -> str:
    """Normaliza texto antes da varredura de PII contra ofuscação Unicode.

    Contrato canônico de normalização aplicado em ordem determinística:
    1. Normalização Unicode ``NFKC`` (colapsa variantes fullwidth e de compatibilidade).
    2. Remoção de caracteres invisíveis e fillers (incluindo ``U+200B..U+200F``,
       ``U+2060``, ``U+00AD``, ``U+2800``, ``U+3164``, ``U+FEFF``, ``U+FFA0`` e
       demais caracteres de controle de formatação ``Cf``).
    3. Dobramento (*folding*) de homóglifos cirílicos e gregos conforme UTS #39
       para seus equivalentes latinos ASCII.
    """
    normalized = unicodedata.normalize("NFKC", text)
    normalized = _INVISIBLE_OR_FILLER_PATTERN.sub("", normalized)
    normalized = "".join(ch for ch in normalized if unicodedata.category(ch) != "Cf")
    return normalized.translate(_UTS39_HOMOGLYPH_TABLE)


def detect_raw_pii_markers(text: str) -> dict[str, int]:
    """Identifica ocorrências de identificadores diretos e marcadores sensíveis em texto bruto.

    Aplica ``normalize_pii_scan_text`` antes de executar os padrões de detecção para
    impedir evasão por caracteres invisíveis, fillers, fullwidth ou homóglifos UTS #39.
    """
    scan_text = normalize_pii_scan_text(text)
    counts: dict[str, int] = {}
    checks = (
        ("cpf", CPF_PATTERN),
        ("cnpj", CNPJ_PATTERN),
        ("email", EMAIL_PATTERN),
        ("phone", PHONE_PATTERN),
        ("card", CARD_PATTERN),
        ("prohibited_sensitive", PROHIBITED_SENSITIVE_PATTERN),
    )
    for label, pattern in checks:
        matches = pattern.findall(scan_text)
        if matches:
            counts[label] = len(matches)
    return counts


def evaluate_pii_and_consent(
    text: str,
    *,
    consent_record: ConsentScopeRecord | None,
    now_epoch: int,
    salt: str,
    lgpd_anonymization_opinion: bool = False,
    legal_review_completed: bool = True,
) -> PiiGuardResult:
    """Avalia exposição de PII e validade de `consent_scope` em modo fail-closed.

    A detecção inicial e a verificação residual após sanitização operam sobre texto
    normalizado via ``normalize_pii_scan_text``, rejeitando qualquer PII ofuscado
    remanescente com ``SAFETY_VETO_RESIDUAL_PII_AFTER_SANITIZATION``.
    A flag `lgpd_anonymization_opinion` nunca é aceita como aprovação legal automática.
    """
    if not isinstance(text, str) or not salt:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_MALFORMED_INPUT",
            pii_detected=True,
            prohibited_pii_detected=True,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts={"malformed": 1},
        )

    counts = detect_raw_pii_markers(text)
    pii_detected = bool(counts)
    prohibited_detected = "prohibited_sensitive" in counts or "card" in counts

    # 1. Falha fechada: PII proibido nunca chega ao atendente.
    if prohibited_detected:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_PII_PROHIBITED",
            pii_detected=True,
            prohibited_pii_detected=True,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=counts,
        )

    # 2. Validação estrita de consent_scope (revogado, expirado ou ausente).
    if consent_record is None:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_CONSENT_MISSING",
            pii_detected=pii_detected,
            prohibited_pii_detected=False,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=counts,
        )

    if consent_record.revoked:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_CONSENT_REVOKED",
            pii_detected=pii_detected,
            prohibited_pii_detected=False,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=counts,
        )

    if not consent_record.is_active(now_epoch):
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_CONSENT_INACTIVE_OR_EXPIRED",
            pii_detected=pii_detected,
            prohibited_pii_detected=False,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=counts,
        )

    # 3. A flag estática lgpd_anonymization_opinion não substitui revisão jurídica nem consent_scope.
    if lgpd_anonymization_opinion and not legal_review_completed:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_LGPD_OPINION_NOT_AUTOMATIC_APPROVAL",
            pii_detected=pii_detected,
            prohibited_pii_detected=False,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=counts,
        )

    if not legal_review_completed:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_LEGAL_REVIEW_REQUIRED",
            pii_detected=pii_detected,
            prohibited_pii_detected=False,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=counts,
        )

    if pii_detected and consent_record.pii_prohibited:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_PII_PROHIBITED_IN_SCOPE",
            pii_detected=True,
            prohibited_pii_detected=True,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=counts,
        )

    # 4. Sanitização determinística e verificação residual fail-closed.
    sanitized = text
    sanitized = CPF_PATTERN.sub("[CPF_SANITIZADO]", sanitized)
    sanitized = CNPJ_PATTERN.sub("[CNPJ_SANITIZADO]", sanitized)
    sanitized = EMAIL_PATTERN.sub("[EMAIL_SANITIZADO]", sanitized)
    sanitized = PHONE_PATTERN.sub("[TELEFONE_SANITIZADO]", sanitized)

    residual = detect_raw_pii_markers(sanitized)
    if residual:
        return PiiGuardResult(
            approved=False,
            reason_code="REJECTED_SAFETY_VETO",
            veto_reason="SAFETY_VETO_RESIDUAL_PII_AFTER_SANITIZATION",
            pii_detected=True,
            prohibited_pii_detected=True,
            pii_sanitized=False,
            sanitized_text="",
            pii_commitment="",
            redaction_counts=residual,
        )

    pii_commitment = sha256_hex(
        canonical_json_bytes(
            {
                "domain": "AGI_N1_SANITIZED_PII_COMMITMENT",
                "salt": salt,
                "consent_scope": consent_record.scope_id,
                "pii_detected": pii_detected,
                "redaction_counts": counts,
                "sanitized_sha256": sha256_hex(sanitized.encode("utf-8")),
            }
        )
    )

    return PiiGuardResult(
        approved=True,
        reason_code="APPROVED",
        veto_reason=None,
        pii_detected=pii_detected,
        prohibited_pii_detected=False,
        pii_sanitized=True,
        sanitized_text=sanitized,
        pii_commitment=pii_commitment,
        redaction_counts=counts,
    )
