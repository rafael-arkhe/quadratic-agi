"""Testes de governança, conformidade M6 (LGPD + Decreto 13.135/2026), 4 modos adaptativos
e verificador externo isolado da AGI-N1 em `rafael-arkhe/quadratic-agi`.
"""

from __future__ import annotations

import ast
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
M6_VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_m6_compliance.py"
RECEIPTS_VERIFIER_SCRIPT = REPO_ROOT / "scripts" / "verify_agi_n1_receipts.py"
EXTERNAL_VERIFIER_SCRIPTS: tuple[Path, ...] = (
    VERIFIER_SCRIPT,
    M6_VERIFIER_SCRIPT,
    RECEIPTS_VERIFIER_SCRIPT,
)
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
    serialized = json.dumps(bundle, ensure_ascii=False)
    try:
        serialized.encode("utf-8")
    except UnicodeEncodeError:
        serialized = json.dumps(bundle, ensure_ascii=True)
    bundle_path.write_text(serialized, encoding="utf-8")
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


def test_compliance_verifier_enforces_f01_f02_closed_schema_strict_types_and_surrogate_fail_closed(
    tmp_path: Path,
) -> None:
    """Enforça contrato fechado AACA/F0.1–F0.2, tipos estritos e rejeição fail-closed de surrogates UTF-16."""
    orchestrator, consents = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()

    case = CaseInput(
        case_id="case-f01-f02-hardening",
        text="Atendimento regular sem dados pessoais em texto claro",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1800,
        complexity_bps=2500,
        evidence_refs=("ev-f01-f02",),
        evidence_coverage_bps=9300,
        baseline_aht_ms=120_000,
    )
    out = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
    hd = orchestrator.record_human_decision(
        receipt=out.receipt,
        attendant_id="atendente-01",
        attendant_private_key=attendant_key,
        decision_kind="APPROVED_BY_HUMAN",
        final_action_payload="acao-final-f01-f02",
        baseline_aht_ms=120_000,
        now_epoch=NOW_EPOCH,
    )

    valid_bundle = {
        "pinned_models": {"arkhe-copilot-n1": "1.1.0"},
        "consent_scopes": [c.to_dict() for c in consents.values()],
        "receipts": [out.receipt.to_dict()],
        "human_decisions": [hd.to_dict()],
    }

    base_dir = tmp_path / "base_valid"
    base_dir.mkdir(parents=True, exist_ok=True)
    base_code, base_report = _run_external_verifier(valid_bundle, base_dir)
    assert base_code == 0
    assert base_report["ok"] is True
    assert base_report["copilot_isolated"] is True
    assert base_report["errors"] == []

    def _mutated(mutator) -> dict:
        candidate = copy.deepcopy(valid_bundle)
        mutator(candidate)
        return candidate

    def _set_unknown_key(b: dict) -> None:
        b["rogue_untyped_field"] = {"unexpected": True}

    def _set_empty_receipts(b: dict) -> None:
        b["receipts"] = []
        b["human_decisions"] = []

    def _set_receipt_sequence_bool(b: dict) -> None:
        b["receipts"][0]["wormgraph_anchor"]["sequence"] = True

    def _set_hd_sequence_bool(b: dict) -> None:
        b["human_decisions"][0]["wormgraph_anchor"]["sequence"] = True

    def _set_expires_bool(b: dict) -> None:
        b["consent_scopes"][0]["expires_at_epoch"] = True

    def _set_approved_int(b: dict) -> None:
        b["receipts"][0]["safety_decision"]["approved"] = 1

    def _set_finalized_str(b: dict) -> None:
        b["receipts"][0]["wormgraph_anchor"]["finalized_onchain"] = "yes"

    def _set_hd_finalized_str(b: dict) -> None:
        b["human_decisions"][0]["wormgraph_anchor"]["finalized_onchain"] = "yes"

    def _set_pii_sanitized_str(b: dict) -> None:
        b["receipts"][0]["pii_sanitized"] = "str"

    def _set_granted_str(b: dict) -> None:
        b["consent_scopes"][0]["granted"] = "yes"

    def _set_revoked_int(b: dict) -> None:
        b["consent_scopes"][0]["revoked"] = 0

    def _set_receipt_surrogate(b: dict) -> None:
        b["receipts"][0]["audit_note"] = "surrogate-\ud800-receipt"

    def _set_hd_surrogate(b: dict) -> None:
        b["human_decisions"][0]["audit_note"] = "surrogate-\ud800-hd"

    def _set_receipts_str(b: dict) -> None:
        b["receipts"] = "abc"

    def _set_pinned_models_null(b: dict) -> None:
        b["pinned_models"] = None

    def _set_consent_scopes_empty_obj(b: dict) -> None:
        b["consent_scopes"] = [{}]

    invalid_cases: list[tuple[str, dict]] = [
        ("empty_bundle", {}),
        ("empty_receipts_and_decisions", _mutated(_set_empty_receipts)),
        ("unknown_bundle_key", _mutated(_set_unknown_key)),
        ("receipt_sequence_bool", _mutated(_set_receipt_sequence_bool)),
        ("hd_sequence_bool", _mutated(_set_hd_sequence_bool)),
        ("expires_at_epoch_bool", _mutated(_set_expires_bool)),
        ("safety_approved_int", _mutated(_set_approved_int)),
        ("receipt_finalized_onchain_str", _mutated(_set_finalized_str)),
        ("hd_finalized_onchain_str", _mutated(_set_hd_finalized_str)),
        ("pii_sanitized_str", _mutated(_set_pii_sanitized_str)),
        ("consent_granted_str", _mutated(_set_granted_str)),
        ("consent_revoked_int", _mutated(_set_revoked_int)),
        ("receipt_surrogate_utf16", _mutated(_set_receipt_surrogate)),
        ("hd_surrogate_utf16", _mutated(_set_hd_surrogate)),
        ("receipts_malformed_str", _mutated(_set_receipts_str)),
        ("pinned_models_null", _mutated(_set_pinned_models_null)),
        ("consent_scopes_empty_dict", _mutated(_set_consent_scopes_empty_obj)),
    ]

    for label, bad_bundle in invalid_cases:
        case_dir = tmp_path / label
        case_dir.mkdir(parents=True, exist_ok=True)
        rc, report = _run_external_verifier(bad_bundle, case_dir)
        assert rc == 1, f"{label}: esperado rc=1, obtido {rc} ({report})"
        assert report["ok"] is False, f"{label}: esperado ok=False, obtido {report}"
        assert report["copilot_isolated"] is True, f"{label}: isolamento do copiloto violado"
        assert report["errors"], (
            f"{label}: esperado ao menos um erro estruturado em report['errors']"
        )


def test_external_verifiers_enforce_tcb_isolation_under_python_dash_O(tmp_path: Path) -> None:
    """Verificadores externos impõem isolamento TCB fail-closed sob `python3 -O` contra módulos produtores."""
    orchestrator, consents = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()

    case = CaseInput(
        case_id="case-tcb-dash-o",
        text="Atendimento regular sem dados pessoais em texto claro",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1800,
        complexity_bps=2500,
        evidence_refs=("ev-tcb-dash-o",),
        evidence_coverage_bps=9300,
        baseline_aht_ms=120_000,
    )
    out = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
    hd = orchestrator.record_human_decision(
        receipt=out.receipt,
        attendant_id="atendente-01",
        attendant_private_key=attendant_key,
        decision_kind="APPROVED_BY_HUMAN",
        final_action_payload="acao-final-tcb-dash-o",
        baseline_aht_ms=120_000,
        now_epoch=NOW_EPOCH,
    )

    valid_bundle = {
        "pinned_models": {"arkhe-copilot-n1": "1.1.0"},
        "consent_scopes": [c.to_dict() for c in consents.values()],
        "receipts": [out.receipt.to_dict()],
        "human_decisions": [hd.to_dict()],
    }
    bundle_path = tmp_path / "valid_bundle_dash_o.json"
    bundle_path.write_text(json.dumps(valid_bundle, ensure_ascii=False), encoding="utf-8")

    harness = (
        "import runpy, sys, types; "
        "mod_name = sys.argv[1]; "
        "script_path = sys.argv[2]; "
        "script_args = sys.argv[3:]; "
        "sys.modules[mod_name] = types.ModuleType(mod_name); "
        "sys.argv = [script_path, *script_args]; "
        "runpy.run_path(script_path, run_name='__main__')"
    )

    verifier_invocations: tuple[tuple[Path, list[str]], ...] = (
        (VERIFIER_SCRIPT, [str(bundle_path), "--now-epoch", str(NOW_EPOCH)]),
        (M6_VERIFIER_SCRIPT, []),
        (RECEIPTS_VERIFIER_SCRIPT, []),
    )

    for forbidden_module in ("agi_core.copilot", "arkhe_runtime"):
        for script_path, script_args in verifier_invocations:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-O",
                    "-c",
                    harness,
                    forbidden_module,
                    str(script_path),
                    *script_args,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            combined = f"{proc.stdout}\n{proc.stderr}"
            assert proc.returncode != 0, (
                f"{script_path.name} com {forbidden_module!r} sob python -O "
                f"retornou 0 indevidamente (stdout={proc.stdout!r}, stderr={proc.stderr!r})"
            )
            assert "[TCB_ISOLATION_VIOLATION]" in combined, (
                f"{script_path.name} com {forbidden_module!r} sob python -O "
                f"não emitiu [TCB_ISOLATION_VIOLATION]: {combined!r}"
            )
            assert forbidden_module in combined, (
                f"{script_path.name} com {forbidden_module!r} sob python -O "
                f"não identificou {forbidden_module!r}: {combined!r}"
            )

    # Em ambiente limpo sob `python3 -O`, os verificadores de conformidade e M6 devem concluir com sucesso.
    clean_compliance = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT),
            str(bundle_path),
            "--now-epoch",
            str(NOW_EPOCH),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_compliance.returncode == 0, (
        f"verify_agi_n1_compliance.py falhou em execução limpa sob -O: "
        f"rc={clean_compliance.returncode}, stderr={clean_compliance.stderr}"
    )
    assert json.loads(clean_compliance.stdout)["ok"] is True

    clean_m6 = subprocess.run(
        [sys.executable, "-O", str(M6_VERIFIER_SCRIPT)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean_m6.returncode == 0, (
        f"verify_m6_compliance.py limpo sob python -O falhou: {clean_m6.stderr or clean_m6.stdout}"
    )
    clean_payload = json.loads(clean_m6.stdout)
    assert clean_payload["status"] == "OK"


def test_external_verifiers_ast_forbids_assert_statements() -> None:
    """Guarda AST: verificadores externos não podem usar `ast.Assert` (removido sob `python3 -O`)."""
    for script_path in EXTERNAL_VERIFIER_SCRIPTS:
        source = script_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(script_path))
        assert_lines = sorted(
            node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)
        )
        assert not assert_lines, (
            f"{script_path.name} contém instruções `assert` nas linhas {assert_lines}; "
            "use `assert_tcb_isolated(...)` de `agievm_verifier.agi_n1_receipt_canon`"
        )
        tcb_calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "assert_tcb_isolated"
        ]
        assert tcb_calls, (
            f"{script_path.name} deve invocar explicitamente `assert_tcb_isolated(...)`"
        )


@pytest.mark.parametrize(
    "bad_leaf_hex",
    [
        "aa" + (" " * 60) + "bb",
        "0x" + "aa" + (" " * 60) + "bb",
        "aa" + (" " * 36) + "bb",
        "0x" + "aa" + (" " * 36) + "bb",
        "0x" + "aa" + ("\t" * 60) + "bb",
        "0x" + "aa" + ("\n" * 60) + "bb",
        "0x" + "aa" + ("\r\n" * 30) + "bb",
    ],
)
def test_local_wormgraph_ledger_append_mmr_rejects_whitespace_and_truncated_hex(
    bad_leaf_hex: str,
) -> None:
    """Falha fechada: `LocalWormGraphLedger._append_mmr` rejeita whitespace e hex truncado."""
    from agi_n1_stages.governance.orchestrator import LocalWormGraphLedger

    ledger = LocalWormGraphLedger()
    with pytest.raises(ValueError):
        ledger._append_mmr(bad_leaf_hex)
    assert ledger._sequence == 0
    assert ledger._peaks == {}


@pytest.mark.parametrize(
    ("target_field", "mutator_kind", "whitespace"),
    [
        ("proposal_signer_pubkey", "inject", " "),
        ("proposal_signer_pubkey", "inject", "\t"),
        ("proposal_signer_pubkey", "inject", "\n"),
        ("proposal_signer_pubkey", "inject", "\r\n"),
        ("proposal_signature", "inject", " "),
        ("proposal_signature", "inject", "\t"),
        ("proposal_signature", "inject", "\n"),
        ("proposal_signature", "inject", "\r\n"),
        ("proposal_signer_pubkey", "two_byte_64", " "),
        ("proposal_signer_pubkey", "two_byte_40", " "),
    ],
)
def test_external_verifier_rejects_whitespace_in_ed25519_hex_fields(
    tmp_path: Path,
    target_field: str,
    mutator_kind: str,
    whitespace: str,
) -> None:
    """Falha fechada em subprocesso isolado: `_verify_ed25519` rejeita whitespace ASCII em hex."""
    orchestrator, consents = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()
    case = CaseInput(
        case_id="case-hex-strict-01",
        text="Consulta de fatura sem PII sensível para validação Ed25519.",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1500,
        complexity_bps=2500,
        evidence_refs=("ev-hex-strict-01",),
        evidence_coverage_bps=9500,
        baseline_aht_ms=180_000,
    )
    outcome = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
    hd = orchestrator.record_human_decision(
        receipt=outcome.receipt,
        attendant_id="attendant-hex-01",
        attendant_private_key=attendant_key,
        decision_kind="APPROVED_BY_HUMAN",
        final_action_payload="acao-final-humana:case-hex-strict-01",
        baseline_aht_ms=case.baseline_aht_ms,
        now_epoch=NOW_EPOCH,
    )
    bundle = copy.deepcopy(
        {
            "pinned_models": {"arkhe-copilot-n1": "1.1.0"},
            "consent_scopes": [c.to_dict() for c in consents.values()],
            "receipts": [outcome.receipt.to_dict()],
            "human_decisions": [hd.to_dict()],
        }
    )
    original_value = bundle["receipts"][0][target_field]
    if mutator_kind == "inject":
        mutated = original_value[:4] + whitespace + original_value[4:]
    elif mutator_kind == "two_byte_64":
        mutated = "aa" + (" " * 60) + "bb"
    else:
        mutated = "aa" + (" " * 36) + "bb"
    bundle["receipts"][0][target_field] = mutated

    rc, output = _run_external_verifier(bundle, tmp_path)
    assert rc != 0, (
        f"verify_agi_n1_compliance.py aceitou {target_field} com {mutator_kind}/{whitespace!r}: {output}"
    )
    assert output["ok"] is False


def test_external_verifier_rejects_whitespace_smuggled_ed25519_hex(tmp_path: Path) -> None:
    """Teste consumidor fail-first: `_verify_ed25519` deve rejeitar whitespace ASCII em hex.

    Se `bytes.fromhex()` voltar a ser usado sem validação hexadecimal estrita
    (`parse_strict_hex_bytes`), qualquer espaço/quebra de linha/tab embutido nas chaves ou
    assinaturas Ed25519 passa silenciosamente e este teste falha imediatamente.
    """
    orchestrator, consents = _build_orchestrator()
    attendant_key = Ed25519PrivateKey.generate()

    case = CaseInput(
        case_id="case-hex-whitespace-01",
        text="Solicitação regular sem PII bruto para auditoria de hex estrito",
        consent_scope="consent-lgpd-atendimento-v1",
        risk_score_bps=1500,
        complexity_bps=2500,
        evidence_refs=("ev-hex-ws-01",),
        evidence_coverage_bps=9400,
        baseline_aht_ms=120_000,
    )
    out = orchestrator.process_case(case, now_epoch=NOW_EPOCH)
    hd = orchestrator.record_human_decision(
        receipt=out.receipt,
        attendant_id="atendente-01",
        attendant_private_key=attendant_key,
        decision_kind="APPROVED_BY_HUMAN",
        final_action_payload="acao-final-hex-estrito",
        baseline_aht_ms=120_000,
        now_epoch=NOW_EPOCH,
    )

    valid_bundle = {
        "pinned_models": {"arkhe-copilot-n1": "1.1.0"},
        "consent_scopes": [c.to_dict() for c in consents.values()],
        "receipts": [out.receipt.to_dict()],
        "human_decisions": [hd.to_dict()],
    }

    rc_valid, out_valid = _run_external_verifier(valid_bundle, tmp_path)
    assert rc_valid == 0, f"Bundle canônico deveria passar: {out_valid}"
    assert out_valid["ok"] is True

    def _inject_internal_ws(hex_val: str, sep: str) -> str:
        prefix = "0x" if hex_val.startswith("0x") else ""
        body = hex_val[len(prefix) :]
        return f"{prefix}{body[:12]}{sep}{body[12:]}"

    mutations: list[tuple[str, str, str]] = [
        (
            "proposal_signer_pubkey",
            "assinatura criptográfica da proposta inválida",
            "0x " + valid_bundle["receipts"][0]["proposal_signer_pubkey"].removeprefix("0x"),
        ),
        (
            "proposal_signature",
            "assinatura criptográfica da proposta inválida",
            _inject_internal_ws(valid_bundle["receipts"][0]["proposal_signature"], "\n"),
        ),
        (
            "safety_signer_pubkey",
            "assinatura do SafetyPlane inválida",
            _inject_internal_ws(
                valid_bundle["receipts"][0]["safety_decision"]["safety_signer_pubkey"],
                " ",
            ),
        ),
        (
            "safety_signature",
            "assinatura do SafetyPlane inválida",
            " " + valid_bundle["receipts"][0]["safety_decision"]["signature"] + "\t",
        ),
        (
            "attendant_pubkey",
            "assinatura do atendente humano inválida",
            _inject_internal_ws(valid_bundle["human_decisions"][0]["attendant_pubkey"], "\t"),
        ),
        (
            "attendant_signature",
            "assinatura do atendente humano inválida",
            valid_bundle["human_decisions"][0]["attendant_signature"] + "\r\n",
        ),
    ]

    for field_tag, expected_err, mutated_hex in mutations:
        mutated = copy.deepcopy(valid_bundle)
        if field_tag in ("proposal_signer_pubkey", "proposal_signature"):
            mutated["receipts"][0][field_tag] = mutated_hex
        elif field_tag == "safety_signer_pubkey":
            mutated["receipts"][0]["safety_decision"]["safety_signer_pubkey"] = mutated_hex
        elif field_tag == "safety_signature":
            mutated["receipts"][0]["safety_decision"]["signature"] = mutated_hex
        else:
            mutated["human_decisions"][0][field_tag] = mutated_hex

        rc, output = _run_external_verifier(mutated, tmp_path)
        assert rc != 0, (
            f"Campo {field_tag} com whitespace embutido foi aceito indevidamente: {output}"
        )
        assert output["ok"] is False
        assert any(expected_err in err for err in output["errors"]), (
            f"Erro esperado {expected_err!r} ausente para {field_tag}: {output['errors']}"
        )
