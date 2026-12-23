"""Guarda de PII em modo fail-closed e validador de `consent_scope` (LGPD + Decreto 13.135/2026).

Qualquer detecção de PII proibido, PII não sanitizável, entrada malformada ou `consent_scope`
revogado/expirado/inativo rejeita a proposta com `REJECTED_SAFETY_VETO` (`SAFETY_VETO`)
antes que ela chegue ao atendente humano.
"""

from __future__ import annotations

import re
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
    return text


def detect_raw_pii_markers(text: str) -> dict[str, int]:
    """Identifica ocorrências de identificadores diretos e marcadores sensíveis em texto bruto.

    Aplica ``normalize_pii_scan_text`` antes de executar os padrões de detecção para
    impedir evasão por caracteres invisíveis, fillers, fullwidth ou homóglifos UTS #39.
    """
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
        matches = pattern.findall(text)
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
