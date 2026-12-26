"""Testes de governança, conformidade M6 (LGPD + Decreto 13.135/2026), 4 modos adaptativos
e verificador externo isolado da AGI-N1 em `rafael-arkhe/quadratic-agi`.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest
from agi_n1_stages.governance import (
    AdaptiveMode,
    AdaptiveN1Orchestrator,
    CaseInput,
    ConsentScopeRecord,
    LocalModelVersionRegistry,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_agi_n1_compliance.py"
NOW_EPOCH = 1_800_000_000


def _build_orchestrator() -> tuple[AdaptiveN1Orchestrator, dict[str, ConsentScopeRecord]]:
    registry = LocalModelVersionRegistry()
    registry.register("arkhe-copilot-n1", "1.1.0")
    registry.register("arkhe-copilot-n1", "1.2.0")
    registry.pin("arkhe-copilot-n1", "1.1.0")
    registry.promote("arkhe-copilot-n1", "1.1.0")

    consents = {
        "consent-lgpd-atendimento-v1": ConsentScopeRecord(
            scope_id="consent-lgpd-atendimento-v1",
            legal_basis_lgpd="LGPD_ART_7_V_EXECUCAO_CONTRATO",
            granted=True,
            revoked=False,
            expires_at_epoch=NOW_EPOCH + 86_400,
            pii_prohibited=False,
        ),
        "consent-lgpd-revogado-v1": ConsentScopeRecord(
            scope_id="consent-lgpd-revogado-v1",
            legal_basis_lgpd="LGPD_ART_7_I_CONSENTIMENTO",
            granted=True,
            revoked=True,
            expires_at_epoch=NOW_EPOCH + 86_400,
            pii_prohibited=False,
        ),
        "consent-lgpd-sem-pii-v1": ConsentScopeRecord(
            scope_id="consent-lgpd-sem-pii-v1",
            legal_basis_lgpd="LGPD_ART_7_V_EXECUCAO_CONTRATO",
            granted=True,
            revoked=False,
            expires_at_epoch=NOW_EPOCH + 86_400,
            pii_prohibited=True,
        ),
    }

    orchestrator = AdaptiveN1Orchestrator(
        model_registry=registry,
        consent_registry=consents,
    )
    return orchestrator, consents


def _run_external_verifier(bundle: dict, tmp_path: Path) -> tuple[int, dict]:
    bundle_path = tmp_path / "n1_bundle.json"
    bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            str(bundle_path),
            "--now-epoch",
            str(NOW_EPOCH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    output = json.loads(proc.stdout)
    return proc.returncode, output


def test_stage2_four_adaptive_modes_escalation_and_aht_targets(tmp_path: Path) -> None:
    """Comprova os 4 modos adaptativos, escalonamento entre 15% e 30% e redução de AHT >= 30%."""
    orchestrator, consents = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()

    # 20 casos representativos cobrindo todos os 4 modos adaptativos:
    # - 11 DRAFT_ASSIST (55%)
    # - 4 GUIDED_WORKFLOW (20%)
    # - 1 OBSERVE_ONLY (5%)
    # - 4 ESCALATE_HUMAN (20% -> dentro da meta [15%, 30%])
    cases: list[CaseInput] = []
    for i in range(11):
        cases.append(
            CaseInput(
                case_id=f"case-draft-{i}",
                text=f"Solicitação de segunda via para cliente CPF 123.456.789-0{i % 9} protocolo #{i}",
                consent_scope="consent-lgpd-atendimento-v1",
                risk_score_bps=1800,
                complexity_bps=3000,
                evidence_refs=(f"ev-draft-{i}",),
                evidence_coverage_bps=9200,
                baseline_aht_ms=120_000,
            )
        )
    for i in range(4):
        cases.append(
            CaseInput(
                case_id=f"case-guided-{i}",
                text=f"Contestação de fatura com análise passo a passo protocolo #{i}",
                consent_scope="consent-lgpd-atendimento-v1",
                risk_score_bps=3200,
                complexity_bps=6000,
                evidence_refs=(f"ev-guided-{i}",),
                evidence_coverage_bps=8800,
                baseline_aht_ms=150_000,
            )
        )
    cases.append(
        CaseInput(
            case_id="case-observe-0",
            text="Consulta informativa com cobertura parcial de evidências",
            consent_scope="consent-lgpd-atendimento-v1",
            risk_score_bps=4000,
            complexity_bps=3500,
            evidence_refs=("ev-obs-0",),
            evidence_coverage_bps=8200,
            baseline_aht_ms=100_000,
        )
    )
    for i in range(4):
        cases.append(
            CaseInput(
                case_id=f"case-escalate-{i}",
                text=f"Reclamação regulatória de alto risco para especialista humano #{i}",
                consent_scope="consent-lgpd-atendimento-v1",
                risk_score_bps=6200,
                complexity_bps=8200,
                evidence_refs=(f"ev-esc-{i}",),
                evidence_coverage_bps=9000,
                baseline_aht_ms=180_000,
            )
        )

    receipts_dicts: list[dict] = []
    human_decisions_dicts: list[dict] = []

    for case in cases:
        outcome = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
        assert outcome.approved_for_attendant is True
        assert outcome.reached_attendant is True
        assert outcome.receipt.copilot_final_authority is False
        assert outcome.receipt.pii_sanitized is True
        assert "123.456.789" not in (outcome.sanitized_suggestion or "")
        receipts_dicts.append(outcome.receipt.to_dict())

        hd = orchestrator.record_human_decision(
            receipt=outcome.receipt,
            attendant_id="atendente-humano-01",
            attendant_private_key=attendant_key,
            decision_kind=(
                "ESCALATED_TO_HUMAN"
                if outcome.adaptive_mode == AdaptiveMode.ESCALATE_HUMAN
                else "APPROVED_BY_HUMAN"
            ),
            final_action_payload=f"acao-final-humana:{case.case_id}",
            baseline_aht_ms=case.baseline_aht_ms,
            now_epoch=NOW_EPOCH,
        )
        human_decisions_dicts.append(hd.to_dict())

    summary = orchestrator.telemetry.summary()
    assert summary["pii_leak_events"] == 0
    assert all(count >= 1 for count in summary["mode_counts"].values())
    assert 0.15 <= summary["escalation_rate"] <= 0.30
    assert summary["aht_reduction_ratio"] >= 0.30

    # Verifica o bundle completo no verificador externo em processo isolado.
    bundle = {
        "pinned_models": {"arkhe-copilot-n1": "1.1.0"},
        "consent_scopes": [c.to_dict() for c in consents.values()],
        "receipts": receipts_dicts,
        "human_decisions": human_decisions_dicts,
    }
    code, report = _run_external_verifier(bundle, tmp_path)
    assert code == 0
    assert report["ok"] is True
    assert report["copilot_isolated"] is True
    assert report["checked_receipts"] == 20
    assert report["checked_human_decisions"] == 20
    assert report["errors"] == []


def test_prohibited_pii_and_revoked_consent_vetoed_before_attendant_and_never_generate_human_decision() -> (
    None
):
    """Propostas com PII proibido ou consentimento revogado sofrem SAFETY_VETO e nunca chegam ao atendente."""
    orchestrator, _ = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()

    # Caso 1: PII proibido (SENHA_BANCO / BIOMETRIA_BRUTA)
    prohibited_pii_case = CaseInput(
        case_id="case-pii-proibido",
        text="Cliente informou SENHA_BANCO 998877 e BIOMETRIA_BRUTA",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1500,
        complexity_bps=2500,
        evidence_refs=("ev-1",),
        evidence_coverage_bps=9500,
        baseline_aht_ms=120_000,
    )
    out_pii = orchestrator.process_case(prohibited_pii_case, now_epoch=NOW_EPOCH)
    assert out_pii.approved_for_attendant is False
    assert out_pii.reached_attendant is False
    assert out_pii.decision_code == "REJECTED_SAFETY_VETO"
    assert out_pii.receipt.wormgraph_anchor is None

    # Caso 2: Consentimento revogado
    revoked_case = CaseInput(
        case_id="case-consent-revogado",
        text="Atendimento padrão sem dados sensíveis",
        consent_scope="consent-lgpd-revogado-v1",
        risk_score_bps=1500,
        complexity_bps=2500,
        evidence_refs=("ev-2",),
        evidence_coverage_bps=9500,
        baseline_aht_ms=120_000,
    )
    out_revoked = orchestrator.process_case(revoked_case, now_epoch=NOW_EPOCH)
    assert out_revoked.approved_for_attendant is False
    assert out_revoked.reached_attendant is False
    assert out_revoked.decision_code == "REJECTED_SAFETY_VETO"

    # Caso 3: Flag estática lgpd_anonymization_opinion não é aprovação legal automática
    auto_opinion_case = CaseInput(
        case_id="case-auto-opinion",
        text="Solicitação com revisão jurídica pendente",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1500,
        complexity_bps=2500,
        evidence_refs=("ev-3",),
        evidence_coverage_bps=9500,
        baseline_aht_ms=120_000,
        lgpd_anonymization_opinion=True,
        legal_review_completed=False,
    )
    out_opinion = orchestrator.process_case(auto_opinion_case, now_epoch=NOW_EPOCH)
    assert out_opinion.approved_for_attendant is False
    assert out_opinion.reached_attendant is False
    assert out_opinion.decision_code == "REJECTED_SAFETY_VETO"

    # Fila do atendente permanece vazia — nenhum caso vetado atingiu o atendente.
    assert len(orchestrator.attendant_queue) == 0

    # Tentativa de forçar HumanDecision sobre qualquer recibo vetado falha fechada.
    for vetoed in (out_pii.receipt, out_revoked.receipt, out_opinion.receipt):
        with pytest.raises(PermissionError):
            orchestrator.record_human_decision(
                receipt=vetoed,
                attendant_id="atendente-humano-01",
                attendant_private_key=attendant_key,
                decision_kind="APPROVED_BY_HUMAN",
                final_action_payload="tentativa-indevida",
                baseline_aht_ms=120_000,
                now_epoch=NOW_EPOCH,
            )


def test_unpinned_model_version_and_mutable_alias_rejected() -> None:
    """Versão não fixada (1.2.0) e alias mutável ('latest') são rejeitados em modo fail-closed."""
    orchestrator, _ = _build_orchestrator()

    for bad_version in ("latest", "1.2.0"):
        case = CaseInput(
            case_id=f"case-bad-ver-{bad_version}",
            text="Consulta padrão",
            consent_scope="consent-lgpd-atendimento-v1",
            risk_score_bps=1500,
            complexity_bps=2500,
            evidence_refs=("ev-v",),
            evidence_coverage_bps=9500,
            baseline_aht_ms=120_000,
            model_version=bad_version,
        )
        out = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
        assert out.approved_for_attendant is False
        assert out.reached_attendant is False
        assert out.decision_code == "REJECTED_MODEL_NOT_PINNED"


def test_external_verifier_detects_tampering_and_enforces_isolation(
    tmp_path: Path,
) -> None:
    """O verificador externo rejeita adulteração de assinatura, consentimento revogado ou pin divergente."""
    orchestrator, consents = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()

    case = CaseInput(
        case_id="case-verify-tamper",
        text="Atendimento regular de teste",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1800,
        complexity_bps=2500,
        evidence_refs=("ev-ok",),
        evidence_coverage_bps=9300,
        baseline_aht_ms=120_000,
    )
    out = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
    hd = orchestrator.record_human_decision(
        receipt=out.receipt,
        attendant_id="atendente-01",
        attendant_private_key=attendant_key,
        decision_kind="APPROVED_BY_HUMAN",
        final_action_payload="acao-final-ok",
        baseline_aht_ms=120_000,
        now_epoch=NOW_EPOCH,
    )

    valid_bundle = {
        "pinned_models": {"arkhe-copilot-n1": "1.1.0"},
        "consent_scopes": [c.to_dict() for c in consents.values()],
        "receipts": [out.receipt.to_dict()],
        "human_decisions": [hd.to_dict()],
    }

    # Adulteração 1: assinatura do atendente inválida
    tampered_sig = copy.deepcopy(valid_bundle)
    tampered_sig["human_decisions"][0]["attendant_signature"] = "0x" + "00" * 64
    code, rep = _run_external_verifier(tampered_sig, tmp_path)
    assert code == 1
    assert rep["ok"] is False
    assert rep["copilot_isolated"] is True
    assert any("assinatura do atendente humano inválida" in e for e in rep["errors"])

    # Adulteração 2: consentimento revogado após emissão
    tampered_consent = copy.deepcopy(valid_bundle)
    tampered_consent["consent_scopes"][0]["revoked"] = True
    code2, rep2 = _run_external_verifier(tampered_consent, tmp_path)
    assert code2 == 1
    assert rep2["ok"] is False
    assert any("revogado" in e for e in rep2["errors"])

    # Adulteração 3: versão de modelo diverge do pin esperado
    tampered_pin = copy.deepcopy(valid_bundle)
    tampered_pin["pinned_models"]["arkhe-copilot-n1"] = "1.2.0"
    code3, rep3 = _run_external_verifier(tampered_pin, tmp_path)
    assert code3 == 1
    assert rep3["ok"] is False
    assert any("diverge do pin ativo" in e for e in rep3["errors"])


def test_external_verifier_rejects_duplicate_keys_nfc_collision_and_non_finite_json(
    tmp_path: Path,
) -> None:
    """`scripts/verify_agi_n1_compliance.py` falha fechado para chaves duplicadas, colisão NFC e NaN/Infinity."""
    malicious_payloads = {
        "duplicate_key": (
            '{"pinned_models": {}, "consent_scopes": [], "receipts": [], '
            '"human_decisions": [], "receipts": []}'
        ),
        "nfc_collision": (
            '{"pinned_models": {}, "consent_scopes": [], "receipts": [], '
            '"human_decisions": [], "caf\\u00e9": 1, "cafe\\u0301": 2}'
        ),
        "nan_constant": (
            '{"pinned_models": {}, "consent_scopes": [], "receipts": [], '
            '"human_decisions": [], "extra_metric": NaN}'
        ),
        "infinity_constant": (
            '{"pinned_models": {}, "consent_scopes": [], "receipts": [], '
            '"human_decisions": [], "extra_metric": Infinity}'
        ),
    }
    for label, raw_json in malicious_payloads.items():
        bundle_path = tmp_path / f"bad_{label}.json"
        bundle_path.write_text(raw_json, encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                str(VERIFIER_SCRIPT),
                str(bundle_path),
                "--now-epoch",
                str(NOW_EPOCH),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 1, f"{label}: esperado exit 1, obtido {proc.returncode}"
        out = json.loads(proc.stdout)
        assert out["ok"] is False, f"{label}: esperado ok=False, obtido {out}"
        assert out["copilot_isolated"] is True
        assert any("FAIL_CLOSED" in err for err in out["errors"]), (
            f"{label}: esperado erro FAIL_CLOSED, obtido {out['errors']}"
        )


def test_compliance_verifier_rejects_duplicate_keys_and_non_finite_json(tmp_path: Path) -> None:
    """O verificador de conformidade AGI-N1 rejeita chaves JSON duplicadas e NaN/Infinity fail-closed."""
    dup_path = tmp_path / "dup_bundle.json"
    dup_path.write_text(
        '{"pinned_models": {}, "pinned_models": {}, "receipts": []}',
        encoding="utf-8",
    )
    proc_dup = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), str(dup_path), "--now-epoch", str(NOW_EPOCH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_dup.returncode != 0
    combined_dup = proc_dup.stdout + proc_dup.stderr
    assert "duplicada" in combined_dup

    nan_path = tmp_path / "nan_bundle.json"
    nan_path.write_text(
        '{"pinned_models": {}, "receipts": [{"score": NaN}]}',
        encoding="utf-8",
    )
    proc_nan = subprocess.run(
        [sys.executable, str(VERIFIER_SCRIPT), str(nan_path), "--now-epoch", str(NOW_EPOCH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_nan.returncode != 0
    combined_nan = proc_nan.stdout + proc_nan.stderr
    assert "não finita" in combined_nan or "NaN" in combined_nan


def test_compliance_verifier_blocks_unicode_obfuscated_pii_cnpj_phone_and_human_decision_leaks(
    tmp_path: Path,
) -> None:
    """O verificador externo bloqueia evasão Unicode de PII, CNPJ, telefone BR e vazamentos em human_decisions."""
    orchestrator, consents = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()

    case = CaseInput(
        case_id="case-pii-unicode-evasion",
        text="Atendimento regular sem dados pessoais em texto claro",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1800,
        complexity_bps=2500,
        evidence_refs=("ev-clean",),
        evidence_coverage_bps=9300,
        baseline_aht_ms=120_000,
    )
    out = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
    hd = orchestrator.record_human_decision(
        receipt=out.receipt,
        attendant_id="atendente-01",
        attendant_private_key=attendant_key,
        decision_kind="APPROVED_BY_HUMAN",
        final_action_payload="acao-final-limpa",
        baseline_aht_ms=120_000,
        now_epoch=NOW_EPOCH,
    )

    valid_bundle = {
        "pinned_models": {"arkhe-copilot-n1": "1.1.0"},
        "consent_scopes": [c.to_dict() for c in consents.values()],
        "receipts": [out.receipt.to_dict()],
        "human_decisions": [hd.to_dict()],
    }

    base_dir = tmp_path / "base"
    base_dir.mkdir(parents=True, exist_ok=True)
    base_code, base_report = _run_external_verifier(valid_bundle, base_dir)
    assert base_code == 0
    assert base_report["ok"] is True
    assert base_report["copilot_isolated"] is True
    assert base_report["errors"] == []

    vectors: tuple[tuple[str, str, str], ...] = (
        ("cpf_zwsp", "receipts", "Cliente CPF 123\u200b.456.789-01"),
        ("cpf_en_dash", "receipts", "Cliente CPF 123.456.789\u201301"),
        ("cpf_soft_hyphen", "receipts", "Cliente CPF 123.456.\u00ad789-01"),
        ("cpf_hangul_filler", "receipts", "Cliente CPF 123\u3164.456.789-01"),
        ("cpf_braille_blank", "receipts", "Cliente CPF 123\u2800.456.789-01"),
        ("cpf_halfwidth_hangul_filler", "receipts", "Cliente CPF 123\uffa0.456.789-01"),
        ("cpf_variation_selector", "receipts", "Cliente CPF 123\ufe00.456\ufe0f.789-01"),
        ("cpf_combining_mark_mn", "receipts", "Cliente CPF 123\u0301.456.789-01"),
        ("email_zwsp", "receipts", "Contato joao\u200b@exemplo.com.br"),
        (
            "email_uts39_cyrillic_greek",
            "receipts",
            "Contato j\u043e\u03b1o@\u0435x\u0435mpl\u03bf.c\u043em.br",
        ),
        ("sensitive_marker_zwsp", "receipts", "Marcador SENHA\u200b_BANCO detectado"),
        ("sensitive_marker_uts39", "receipts", "Marcador R\u0410W_PII_L\u0415\u0410K detectado"),
        ("raw_cnpj", "receipts", "Empresa CNPJ 12.345.678/0001-99"),
        (
            "cnpj_uts39_obfuscated",
            "receipts",
            "Empresa CNPJ 12\u2024345\u3002678\u20440001\u201399",
        ),
        ("cnpj_hangul_filler", "receipts", "Empresa CNPJ 12.345\u3164.678/0001-99"),
        (
            "fullwidth_cpf_json_key",
            "receipts",
            '{"\uff43\uff50\uff46":"\uff11\uff12\uff13\uff0e\uff14\uff15\uff16\uff0e\uff17\uff18\uff19\uff0d\uff10\uff11"}',
        ),
        ("raw_phone_br", "receipts", "Telefone +55 (11) 98765-4321"),
        ("human_decision_cpf", "human_decisions", "Operador registrou CPF 123.456.789-01"),
        ("human_decision_email", "human_decisions", "Operador registrou maria@exemplo.com.br"),
        ("cpf_combining_acute", "receipts", "Cliente CPF 123.456.78\u03019-01"),
        (
            "human_decision_email_cyrillic",
            "human_decisions",
            "Operador registrou m\u0430ria@exemplo.com.br",
        ),
    )

    for label, target_section, leaked_value in vectors:
        mutated = copy.deepcopy(valid_bundle)
        mutated[target_section][0]["audit_note"] = leaked_value
        case_dir = tmp_path / label
        case_dir.mkdir(parents=True, exist_ok=True)
        code, report = _run_external_verifier(mutated, case_dir)
        assert code != 0, f"{label}: esperado exit != 0, obtido {code} ({report})"
        assert report["ok"] is False, f"{label}: esperado ok=False, obtido {report}"
        assert report["copilot_isolated"] is True, f"{label}: isolamento de copiloto violado"
        assert any("PII" in err for err in report["errors"]), (
            f"{label}: esperado erro de vazamento de PII, obtido {report['errors']}"
        )


def test_pii_unicode_normalization_parity_preserves_minimal_tcb() -> None:
    """Garante fonte única determinística entre `agi_n1_receipt_canon` e `agi_n1_stages.safety` sem violar o TCB mínimo."""
    from agi_n1_stages import safety
    from agi_n1_stages.safety import normalize_for_pii_detection
    from agievm_verifier.agi_n1_receipt_canon import (
        PII_INVISIBLE_AND_BIDI_CHARS,
        PII_UTS39_HOMOGLYPH_MAP,
        normalize_for_pii_scan,
    )

    assert "agi_core.copilot" not in sys.modules
    assert normalize_for_pii_detection is normalize_for_pii_scan
    assert not hasattr(safety, "_PII_INVISIBLE_AND_BIDI_CHARS")
    assert not hasattr(safety, "_PII_UTS39_HOMOGLYPH_MAP")
    assert "\u3164" in PII_INVISIBLE_AND_BIDI_CHARS
    assert "\u2800" in PII_INVISIBLE_AND_BIDI_CHARS
    assert "\uffa0" in PII_INVISIBLE_AND_BIDI_CHARS
    assert PII_UTS39_HOMOGLYPH_MAP["\u2015"] == "-"

    parity_samples = (
        "Atendimento regular sem dados pessoais",
        "Cliente CPF 123\u3164.456.789-01",
        "Cliente CPF 123.456\u2800.789-01",
        "Cliente CPF 123\uffa0.456.789-01",
        "Cliente CPF 123.456.789\ufe00-01",
        "Cliente CPF 123.456.789\U000e0001\U000e0100-01",
        "Cliente CPF 123.456.78\u03019-01",
        "Operador registrou m\u0430ria@exemplo.com.br",
        "Contato \u03b1lfa@exemplo\u3002com\u2024br",
        "Empresa CNPJ 12.345\u3164.678\u20440001\u221299",
        '{"\uff43\uff50\uff46":"valor-fullwidth"}',
    )
    for sample in parity_samples:
        assert normalize_for_pii_scan(sample) == normalize_for_pii_detection(sample)

    # Verifica em processo isolado que `agievm_verifier.agi_n1_receipt_canon` não importa `agi_core` nem `agi_n1_stages`.
    tcb_probe = (
        "import sys; "
        "from agievm_verifier import agi_n1_receipt_canon; "
        "assert 'agi_core' not in sys.modules; "
        "assert 'agi_core.copilot' not in sys.modules; "
        "assert 'agi_n1_stages' not in sys.modules; "
        "assert agi_n1_receipt_canon.normalize_for_pii_scan('123\\u3164.456.789-01') == '123.456.789-01'"
    )
    proc = subprocess.run(
        [sys.executable, "-c", tcb_probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Violação de isolamento TCB: {proc.stderr or proc.stdout}"
