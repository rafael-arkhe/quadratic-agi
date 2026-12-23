"""Testes consumidores de rastreabilidade regulatória LGPD + Decreto nº 13.135/2026."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
_N1_SRC = REPO_ROOT / "packages" / "agi-n1-stages" / "src"
if _N1_SRC.is_dir() and str(_N1_SRC) not in sys.path:
    sys.path.insert(0, str(_N1_SRC))

from agi_n1_stages.compliance import (  # noqa: E402
    DEFAULT_COMPLIANCE_DIR,
    REQUIRED_FRAMEWORKS,
    RegulatoryClauseLink,
    RegulatoryTraceabilityCase,
    RetentionPolicy,
    build_regulatory_traceability_case,
    validate_m6_compliance,
)
from agi_n1_stages.safety import (  # noqa: E402
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_SAFETY_VETO,
    VETO_CONSENT_SCOPE_EXPIRED,
    VETO_CONSENT_SCOPE_INCOMPATIBLE,
    VETO_CONSENT_SCOPE_INVALID,
    VETO_CONSENT_SCOPE_MISSING,
    VETO_PII_WITHOUT_CONSENT,
    VETO_RAW_PII_IN_PAYLOAD,
    ConsentScopePolicy,
    N1SafetyPlaneGuard,
)


def test_all_lgpd_and_decree_clauses_map_to_executable_guards() -> None:
    """Garante que todas as cláusulas obrigatórias da LGPD e do Decreto 13.135/2026 mapeiam para guardas executáveis."""
    assert "agi_core.copilot" not in sys.modules

    case = build_regulatory_traceability_case()
    assert isinstance(case, RegulatoryTraceabilityCase)

    errors = case.verify(repo_root=REPO_ROOT, compliance_dir=DEFAULT_COMPLIANCE_DIR)
    assert errors == (), f"Erros de verificação no RegulatoryTraceabilityCase: {errors}"

    # Cobertura obrigatória de ambos os frameworks regulatórios.
    for framework in REQUIRED_FRAMEWORKS:
        assert len(case.by_framework(framework)) >= 4, (
            f"Cobertura insuficiente para framework {framework!r}"
        )

    # Cobertura completa de todos os controles da matriz M6 canônica.
    matrix = json.loads(
        (DEFAULT_COMPLIANCE_DIR / "matriz-rastreabilidade-m6.json").read_text(encoding="utf-8")
    )
    matrix_control_ids = {ctrl["control_id"] for ctrl in matrix["controls"]}
    mapped_matrix_ids = {
        clause.matrix_control_id for clause in case.clauses if clause.matrix_control_id is not None
    }
    assert matrix_control_ids <= mapped_matrix_ids, (
        f"Controles M6 sem vínculo no manifesto: {sorted(matrix_control_ids - mapped_matrix_ids)}"
    )

    # Cláusula explícita de retenção/anonimização LGPD vinculada a RetentionPolicy.
    retention_clause = case.get_clause("LGPD-ART15-16-RETENCAO-ANONIMIZACAO")
    retention_validator = retention_clause.resolve_validator()
    assert retention_validator is RetentionPolicy
    with pytest.raises(ValueError, match="retention_days"):
        retention_validator(
            activity_id="N1-TESTE-RETENCAO",
            retention_days=0,
            disposal_action="anonymize",
        )
    with pytest.raises(ValueError, match="disposal_action"):
        retention_validator(
            activity_id="N1-TESTE-RETENCAO",
            retention_days=30,
            disposal_action="keep_forever",
        )

    # Veto de PII bruto (LGPD Art. 6º / Art. 46) executável via safety.py sem duplicação.
    pii_clause = case.get_clause("LGPD-ART6-FINALIDADE-MINIMIZACAO")
    pii_detector = pii_clause.resolve_validator()
    findings = pii_detector("Cliente informou CPF 123.456.789-00 e e-mail teste@exemplo.com")
    assert "cpf_formatado" in findings
    assert "email" in findings
    assert VETO_RAW_PII_IN_PAYLOAD in pii_clause.rejection_codes

    # Regressão fail-closed contra ofuscação Unicode (NFKC fullwidth, invisíveis/fillers e homóglifos UTS #39).
    assert "cpf_formatado" in pii_detector(
        "CPF \uff11\uff12\uff13\uff0e\uff14\uff15\uff16\uff0e\uff17\uff18\uff19\uff0d\uff10\uff10"
    )
    assert "cpf_formatado" in pii_detector("CPF 123\u200b.456\u2060.789\u00ad-00")
    assert "email" in pii_detector("Contato t\u0435st\u0435@\u0435x\u0435mpl\u043e.c\u043em")
    assert "marcador_pii" in pii_detector("\u0441\u0440f=sigiloso")

    # Validação fail-closed de consent_scope e containment (LGPD Art. 7º/8º + Decreto 13.135/2026).
    consent_clause = case.get_clause("LGPD-ART7-BASE-LEGAL-CONSENTIMENTO")
    assert VETO_CONSENT_SCOPE_MISSING in consent_clause.rejection_codes
    assert VETO_CONSENT_SCOPE_INVALID in consent_clause.rejection_codes
    assert VETO_CONSENT_SCOPE_EXPIRED in consent_clause.rejection_codes
    assert VETO_CONSENT_SCOPE_INCOMPATIBLE in consent_clause.rejection_codes
    assert VETO_PII_WITHOUT_CONSENT in consent_clause.rejection_codes

    guard = N1SafetyPlaneGuard(max_risk_score_bps=8000)
    guard.register_consent_scope(
        ConsentScopePolicy(
            consent_scope="consent-n1-atendimento-v1",
            allowed_actions=frozenset({"N1_TICKET_SUGGESTION"}),
            allows_pii=False,
            expires_at=2_000_000_000,
            legal_basis_id="LGPD-ART7-V",
        )
    )

    # 1. Payload com PII bruto -> SAFETY_VETO_RAW_PII_IN_PAYLOAD
    res_pii = guard.evaluate(
        context_hash="0x" + "11" * 32,
        action_type="N1_TICKET_SUGGESTION",
        payload="CPF 123.456.789-00",
        risk_score_bps=1000,
        pii_exposed=False,
        consent_scope="consent-n1-atendimento-v1",
        now_ts=1_900_000_000,
    )
    assert not res_pii.approved
    assert res_pii.decision_code == REASON_SAFETY_VETO
    assert res_pii.veto_reason == VETO_RAW_PII_IN_PAYLOAD
    assert res_pii.veto_hash is not None

    # 1b. Vetores de ofuscação Unicode (invisíveis, fillers, fullwidth e homóglifos UTS #39)
    # devem ser bloqueados fail-closed em safety.py e governance/pii_guard.py.
    from agi_n1_stages.governance.pii_guard import (
        detect_raw_pii_markers,
        evaluate_pii_and_consent,
    )
    from agi_n1_stages.governance.schema import ConsentScopeRecord

    for obfuscated_safety_payload in (
        "CPF 123.\u200b456.789-01",
        "Contato alice\u200b@corp.example",
        "\u0441pf=123",
        "c\u3164pf=123",
    ):
        assert pii_detector(obfuscated_safety_payload), (
            f"detect_raw_pii não bloqueou payload ofuscado: {obfuscated_safety_payload!r}"
        )
        res_obf = guard.evaluate(
            context_hash="0x" + "12" * 32,
            action_type="N1_TICKET_SUGGESTION",
            payload=obfuscated_safety_payload,
            risk_score_bps=1000,
            pii_exposed=False,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=1_900_000_000,
        )
        assert not res_obf.approved, (
            f"N1SafetyPlaneGuard aprovou payload ofuscado: {obfuscated_safety_payload!r}"
        )
        assert res_obf.decision_code == REASON_SAFETY_VETO
        assert res_obf.veto_reason == VETO_RAW_PII_IN_PAYLOAD

    active_consent = ConsentScopeRecord(
        scope_id="consent-n1-atendimento-v1",
        legal_basis_lgpd="LGPD-ART7-V",
        granted=True,
        revoked=False,
        expires_at_epoch=2_000_000_000,
        pii_prohibited=False,
    )
    for obfuscated_prohibited in (
        "SENHA_\u200bBANCO",
        "R\u0410W_PII_LEAK",
        "\uff33\uff25\uff2e\uff28\uff21_\uff22\uff21\uff2e\uff23\uff2f",
        "4111\u28001111\u28001111\u28001111",
    ):
        assert detect_raw_pii_markers(obfuscated_prohibited), (
            f"detect_raw_pii_markers não detectou PII proibido ofuscado: {obfuscated_prohibited!r}"
        )
        res_guard_prohibited = evaluate_pii_and_consent(
            obfuscated_prohibited,
            consent_record=active_consent,
            now_epoch=1_900_000_000,
            salt="salt-lgpd-unicode-test",
        )
        assert not res_guard_prohibited.approved
        assert res_guard_prohibited.reason_code == "REJECTED_SAFETY_VETO"
        assert res_guard_prohibited.veto_reason == "SAFETY_VETO_PII_PROHIBITED"

    for obfuscated_direct_pii in (
        "Cliente CPF 123.\u200b456.789-01",
        "Contato alice\u200b@corp.example",
    ):
        assert detect_raw_pii_markers(obfuscated_direct_pii), (
            f"detect_raw_pii_markers não detectou PII direto ofuscado: {obfuscated_direct_pii!r}"
        )
        res_guard_direct = evaluate_pii_and_consent(
            obfuscated_direct_pii,
            consent_record=active_consent,
            now_epoch=1_900_000_000,
            salt="salt-lgpd-unicode-test",
        )
        assert not res_guard_direct.approved
        assert res_guard_direct.reason_code == "REJECTED_SAFETY_VETO"
        assert res_guard_direct.veto_reason == "SAFETY_VETO_RESIDUAL_PII_AFTER_SANITIZATION"

    # 2. consent_scope ausente -> SAFETY_VETO_CONSENT_SCOPE_MISSING
    res_missing = guard.evaluate(
        context_hash="0x" + "22" * 32,
        action_type="N1_TICKET_SUGGESTION",
        payload="Resumo sanitizado sem dados pessoais",
        risk_score_bps=1000,
        pii_exposed=False,
        consent_scope="",
        now_ts=1_900_000_000,
    )
    assert not res_missing.approved
    assert res_missing.decision_code == REASON_SAFETY_VETO
    assert res_missing.veto_reason == VETO_CONSENT_SCOPE_MISSING

    # 3. consent_scope expirado -> SAFETY_VETO_CONSENT_SCOPE_EXPIRED
    res_expired = guard.evaluate(
        context_hash="0x" + "33" * 32,
        action_type="N1_TICKET_SUGGESTION",
        payload="Resumo sanitizado sem dados pessoais",
        risk_score_bps=1000,
        pii_exposed=False,
        consent_scope="consent-n1-atendimento-v1",
        now_ts=2_000_000_001,
    )
    assert not res_expired.approved
    assert res_expired.decision_code == REASON_SAFETY_VETO
    assert res_expired.veto_reason == VETO_CONSENT_SCOPE_EXPIRED

    # 4. Ação incompatível com consent_scope -> SAFETY_VETO_CONSENT_SCOPE_INCOMPATIBLE
    res_incompat = guard.evaluate(
        context_hash="0x" + "44" * 32,
        action_type="N1_TICKET_ESCALATION",
        payload="Resumo sanitizado sem dados pessoais",
        risk_score_bps=1000,
        pii_exposed=False,
        consent_scope="consent-n1-atendimento-v1",
        now_ts=1_900_000_000,
    )
    assert not res_incompat.approved
    assert res_incompat.decision_code == REASON_SAFETY_VETO
    assert res_incompat.veto_reason == VETO_CONSENT_SCOPE_INCOMPATIBLE

    # 5. Fluxo válido -> APPROVED
    res_ok = guard.evaluate(
        context_hash="0x" + "55" * 32,
        action_type="N1_TICKET_SUGGESTION",
        payload="Resumo sanitizado sem dados pessoais",
        risk_score_bps=1000,
        pii_exposed=False,
        consent_scope="consent-n1-atendimento-v1",
        now_ts=1_900_000_000,
    )
    assert res_ok.approved
    assert res_ok.decision_code == REASON_APPROVED

    # 6. Indisponibilidade de dependência (Decreto 13.135/2026) -> REJECTED_INDETERMINATE
    decree_risk_clause = case.get_clause("DEC13135-GESTAO-RISCO-CONTENCAO")
    assert REASON_REJECTED_INDETERMINATE in decree_risk_clause.rejection_codes
    offline_guard = N1SafetyPlaneGuard(consent_registry_available=False)
    res_offline = offline_guard.evaluate(
        context_hash="0x" + "66" * 32,
        action_type="N1_TICKET_SUGGESTION",
        payload="Resumo sanitizado sem dados pessoais",
        risk_score_bps=1000,
        pii_exposed=False,
        consent_scope="consent-n1-atendimento-v1",
        now_ts=1_900_000_000,
    )
    assert not res_offline.approved
    assert res_offline.decision_code == REASON_REJECTED_INDETERMINATE

    # 7. Validação M6 completa usando o manifesto tipado.
    report = validate_m6_compliance()
    assert report.passed, f"Conformidade M6 reprovada: {report.errors}"
    assert report.coverage_pct == 100.0
    assert len(case.canonical_sha256()) == 64
    assert "agi_core.copilot" not in sys.modules


def test_traceability_case_rejects_broken_validator_or_missing_consumer_test() -> None:
    """Garante falha fechada ao registrar validador inexistente ou teste consumidor ausente."""
    broken_clause = RegulatoryClauseLink(
        clause_id="LGPD-QUEBRADA",
        framework="LGPD",
        legal_reference="Lei 13.709/2018, Art. 6º",
        requirement="Cláusula de teste negativo.",
        validator_module="agi_n1_stages.safety",
        validator_qualname="validador_inexistente",
        rejection_codes=(REASON_SAFETY_VETO,),
        consumer_tests=(
            "packages/agi-n1-stages/tests/test_lgpd_traceability_case.py::test_inexistente",
        ),
    )
    case = RegulatoryTraceabilityCase(clauses=(broken_clause,))
    errors = case.verify(repo_root=REPO_ROOT, compliance_dir=DEFAULT_COMPLIANCE_DIR)
    assert any("validador_inexistente" in err for err in errors), errors
    assert any("Teste consumidor inexistente" in err for err in errors), errors

    with pytest.raises(ValueError, match="validator_module não autorizado"):
        RegulatoryClauseLink(
            clause_id="LGPD-MODULO-PROIBIDO",
            framework="LGPD",
            legal_reference="Lei 13.709/2018, Art. 6º",
            requirement="Não pode apontar para módulo fora de compliance/safety.",
            validator_module="agi_core.copilot",
            validator_qualname="qualquer_funcao",
            rejection_codes=(REASON_SAFETY_VETO,),
            consumer_tests=(
                "packages/agi-n1-stages/tests/test_lgpd_traceability_case.py::test_all_lgpd_and_decree_clauses_map_to_executable_guards",
            ),
        )


def test_validate_m6_compliance_rejects_unmapped_control_in_matrix(tmp_path: Path) -> None:
    """Garante que `validate_m6_compliance()` rejeita controle na matriz sem vínculo no manifesto tipado."""
    matrix = json.loads(
        (DEFAULT_COMPLIANCE_DIR / "matriz-rastreabilidade-m6.json").read_text(encoding="utf-8")
    )
    registry_text = (DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json").read_text(
        encoding="utf-8"
    )
    matrix["controls"].append(
        {
            "control_id": "LGPD-CONTROLE-ORFAO-SEM-VINCULO",
            "framework": "LGPD",
            "legal_reference": "Lei 13.709/2018, Art. 99",
            "requirement": "Controle órfão injetado para teste negativo.",
            "stage_scope": ["Estagio-0"],
            "evidence_artifacts": ["docs/compliance/m6/registro-base-legal-finalidade.json"],
            "receipt_fields": ["receipt_hash"],
            "automated_check": "packages/agi-n1-stages/tests/test_lgpd_traceability_case.py::test_all_lgpd_and_decree_clauses_map_to_executable_guards",
            "status": "implemented",
        }
    )

    (tmp_path / "matriz-rastreabilidade-m6.json").write_text(
        json.dumps(matrix, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (tmp_path / "registro-base-legal-finalidade.json").write_text(
        registry_text,
        encoding="utf-8",
    )

    report = validate_m6_compliance(compliance_dir=tmp_path)
    assert not report.passed
    assert any("LGPD-CONTROLE-ORFAO-SEM-VINCULO" in err for err in report.errors), report.errors
