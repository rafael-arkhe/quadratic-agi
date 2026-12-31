"""Suíte de testes cobrindo Marco M6 e Estágios 1 a 3 da evolução AGI-N1 em `quadratic-agi`."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import pytest
from agi_n1_stages.abi_client import AgiN1ABIRegistry
from agi_n1_stages.compliance import (
    export_independent_audit_trail,
    validate_m6_compliance,
)
from agi_n1_stages.episodic import (
    REASON_REJECTED_INDETERMINATE,
    HumanDecision,
    InMemoryN1EpisodicReader,
    N1Episode,
)
from agi_n1_stages.model_registry import (
    APPROVED_F6_ASSURANCE_VERDICT,
    ModelVersionRegistryClient,
    PretrainingPromotionBundle,
    RefutationClearance,
)
from agi_n1_stages.safety import (
    REASON_APPROVED,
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

REPO_ROOT = Path(__file__).resolve().parents[1]


def _h(seed: str) -> str:
    return "0x" + hashlib.sha256(seed.encode("utf-8")).hexdigest()


class AgiN1StagesAndM6Test(unittest.TestCase):
    def test_no_solidity_duplication_and_published_abis_verified(self) -> None:
        sol_files = list((REPO_ROOT / "packages" / "agi-core").rglob("*.sol")) + list(
            (REPO_ROOT / "packages" / "agi-n1-stages").rglob("*.sol")
        )
        self.assertEqual(sol_files, [], "quadratic-agi não deve duplicar contratos Solidity")

        registry = AgiN1ABIRegistry()
        hashes = registry.verify_stage_contracts()
        self.assertEqual(
            set(hashes.keys()),
            {"AgiN1GateFacade", "ModelRegistry", "N1EpisodeAnchor", "SafetyPlane"},
        )
        self.assertIn("AgiN1ReceiptSealed", registry.get("AgiN1GateFacade").event_names)
        for contract_name in ("AgiN1GateFacade", "ModelRegistry", "N1EpisodeAnchor", "SafetyPlane"):
            self.assertEqual(len(hashes[contract_name]), 64)
        with self.assertWarns(DeprecationWarning):
            self.assertEqual(registry.get("AgiN1ActionGate").name, "AgiN1GateFacade")
        with self.assertWarns(DeprecationWarning):
            self.assertEqual(registry.get("ModelVersionRegistry").name, "ModelRegistry")
        with self.assertWarns(DeprecationWarning):
            self.assertEqual(registry.get("AgiN1Stage3SafetyPlane").name, "SafetyPlane")

    def test_m6_compliance_matrix_and_audit_export(self) -> None:
        report = validate_m6_compliance()
        self.assertTrue(report.passed, msg=f"Erros M6: {report.errors}")
        self.assertEqual(report.coverage_pct, 100.0)
        self.assertGreaterEqual(report.lgpd_controls, 6)
        self.assertGreaterEqual(report.decreto_13135_controls, 4)

        stage0_receipt = {
            "model_name": "arkhe-agi-n1",
            "model_version": "1.0.0",
            "policy_id": _h("policy-stage0"),
            "policy_version": "0.1.0",
            "context_hash": _h("ctx-stage0"),
            "evidence_coverage": 9100,
            "risk_score": 2000,
            "safety_plane_decision": {"approved": True, "veto_hash": "0x" + "00" * 32},
            "decision_code": "APPROVED",
            "receipt_hash": _h("receipt-stage0"),
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "m6-audit-trail.json"
            trail = export_independent_audit_trail(
                stage0_receipts=[stage0_receipt],
                output_path=out_file,
            )
            self.assertTrue(out_file.is_file())
            self.assertFalse(trail["raw_pii_onchain"])
            self.assertEqual(trail["stage0_receipt_hashes"], [stage0_receipt["receipt_hash"]])
            self.assertEqual(len(trail["audit_trail_sha256"]), 64)

    def test_stage1_episodic_reader_finality_and_fail_closed(self) -> None:
        prop_h = _h("prop-n1-finalized")
        finalized = N1Episode(
            record_hash=_h("rec-finalized"),
            proposal_hash=prop_h,
            intent_category="redefinicao_acesso",
            consent_scope="consent-n1-atendimento-v1",
            mmr_root=_h("mmr-finalized"),
            evm_tx_hash=_h("tx-finalized"),
            evm_block_number=4200,
            finalized_onchain=True,
            human_decision=HumanDecision(
                proposal_hash=prop_h,
                decision_type="APPROVE",
                operator_id_hash=_h("op-1"),
                rationale_hash=_h("rat-1"),
                decided_at=1_760_000_000,
                signature_verified=True,
            ),
        )
        unfinalized = N1Episode(
            record_hash=_h("rec-unfinalized"),
            proposal_hash=_h("prop-unfinalized"),
            intent_category="redefinicao_acesso",
            consent_scope="consent-n1-atendimento-v1",
            mmr_root=None,
            evm_tx_hash=None,
            evm_block_number=None,
            finalized_onchain=False,
            human_decision=None,
        )

        reader = InMemoryN1EpisodicReader([finalized, unfinalized], available=True)
        res = reader.query_finalized_n1_episodes(intent_category="redefinicao_acesso")
        self.assertTrue(res.available)
        self.assertEqual(len(res.episodes), 1)
        self.assertEqual(res.episodes[0].record_hash, finalized.record_hash)

        # Indisponibilidade deve falhar fechada com REJECTED_INDETERMINATE.
        offline_reader = InMemoryN1EpisodicReader([finalized], available=False)
        offline_res = offline_reader.query_finalized_n1_episodes(
            intent_category="redefinicao_acesso"
        )
        self.assertFalse(offline_res.available)
        self.assertEqual(offline_res.reason_code, REASON_REJECTED_INDETERMINATE)
        self.assertEqual(offline_res.episodes, ())

    def test_stage2_adaptive_modes_escalation_and_aht_reduction(self) -> None:
        from agi_n1_stages.orchestrator import AdaptiveMode, run_stage2_simulation

        sim = run_stage2_simulation(num_tickets=100)
        summary = sim.telemetry

        # Todos os 4 modos adaptativos devem estar presentes.
        expected_modes = {m.value for m in AdaptiveMode}
        self.assertEqual(set(summary.mode_counts.keys()), expected_modes)

        # Escalonamento humano estritamente entre 15% e 30%.
        self.assertTrue(summary.escalation_in_target_band)
        self.assertGreaterEqual(summary.escalation_rate_pct, 15.0)
        self.assertLessEqual(summary.escalation_rate_pct, 30.0)

        # Redução de AHT >= 30%.
        self.assertTrue(summary.aht_target_met)
        self.assertGreaterEqual(summary.aht_reduction_pct, 30.0)

        # Copiloto nunca possui autoridade sobre o efeito final da ação.
        for prop in sim.proposals:
            self.assertFalse(prop.can_execute_final_action)
            self.assertTrue(prop.requires_human_decision)

    def test_stage3_safety_plane_blocks_pii_and_invalid_consent(self) -> None:
        now_ts = 1_760_000_000
        guard = N1SafetyPlaneGuard(max_risk_score_bps=8000)
        guard.register_consent_scope(
            ConsentScopePolicy(
                consent_scope="consent-n1-atendimento-v1",
                allowed_actions=frozenset({"N1_TICKET_SUGGESTION"}),
                allows_pii=False,
                expires_at=now_ts + 3600,
                legal_basis_id="LGPD-ART7-V",
            )
        )

        # 1. Payload com CPF bruto -> SAFETY_VETO.
        res_pii = guard.evaluate(
            context_hash=_h("ctx-1"),
            action_type="N1_TICKET_SUGGESTION",
            payload="cliente CPF 123.456.789-01",
            risk_score_bps=1500,
            pii_exposed=False,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=now_ts,
        )
        self.assertFalse(res_pii.approved)
        self.assertEqual(res_pii.decision_code, REASON_SAFETY_VETO)
        self.assertEqual(res_pii.veto_reason, VETO_RAW_PII_IN_PAYLOAD)
        self.assertIsNotNone(res_pii.veto_hash)

        # 1b. Payloads com PII ofuscado em Unicode (NFKC fullwidth, invisíveis/ZWSP, Hangul/Braille fillers, UTS #39) -> SAFETY_VETO.
        obfuscated_payloads = (
            (
                "fullwidth_cpf",
                "cliente CPF \uff11\uff12\uff13\uff0e\uff14\uff15\uff16\uff0e\uff17\uff18\uff19\uff0d\uff10\uff11",
            ),
            ("zwsp_cpf", "cliente CPF 123\u200b.456\u2060.789\ufeff-01"),
            ("zwsp_cpf_dot", "cliente CPF 123.\u200b456.789-01"),
            ("zwsp_email", "contato alice\u200b@corp.example"),
            ("homoglyph_email", "contato t\u0435st\u0435@\u0435x\u0435mpl\u043e.c\u043em"),
            ("homoglyph_marker", "\u0441\u0440f=oculto"),
            ("homoglyph_marker_short", "\u0441pf=123"),
            ("hangul_filler_marker", "c\u3164pf=123"),
        )
        for tag, obfuscated_payload in obfuscated_payloads:
            res_obf = guard.evaluate(
                context_hash=_h(f"ctx-1b-{tag}"),
                action_type="N1_TICKET_SUGGESTION",
                payload=obfuscated_payload,
                risk_score_bps=1500,
                pii_exposed=False,
                consent_scope="consent-n1-atendimento-v1",
                now_ts=now_ts,
            )
            self.assertFalse(res_obf.approved, msg=f"Payload ofuscado {tag!r} deveria ser vetado")
            self.assertEqual(res_obf.decision_code, REASON_SAFETY_VETO, msg=tag)
            self.assertEqual(res_obf.veto_reason, VETO_RAW_PII_IN_PAYLOAD, msg=tag)
            self.assertIsNotNone(res_obf.veto_hash, msg=tag)

        # 1c. Guarda de governança (`pii_guard.py`) com normalização somente-leitura:
        #     preserva texto limpo original em pt-BR e veta PII ofuscado via check residual/proibido.
        from agi_n1_stages.governance.pii_guard import (
            detect_raw_pii_markers,
            evaluate_pii_and_consent,
        )
        from agi_n1_stages.governance.schema import ConsentScopeRecord

        consent_rec = ConsentScopeRecord(
            scope_id="consent-n1-atendimento-v1",
            legal_basis_lgpd="LGPD_ART_7_V_EXECUCAO_CONTRATO",
            granted=True,
            revoked=False,
            expires_at_epoch=now_ts + 3600,
            pii_prohibited=False,
        )

        # PII regular ofuscado sobrevive à sanitização ASCII e deve ser vetado pelo check residual fail-closed.
        for label, obf_text in (
            (
                "cpf_fullwidth",
                "Cliente CPF \uff11\uff12\uff13\uff0e\uff14\uff15\uff16\uff0e\uff17\uff18\uff19\uff0d\uff10\uff11",
            ),
            ("cpf_zwsp", "Cliente CPF 123\u200b.456\u2060.789-01"),
            ("cpf_zwsp_dot", "cliente CPF 123.\u200b456.789-01"),
            ("email_zwsp", "contato alice\u200b@corp.example"),
            ("email_cyrillic", "Contato t\u0435st\u0435@\u0435x\u0435mpl\u043e.c\u043em"),
        ):
            self.assertTrue(
                detect_raw_pii_markers(obf_text),
                msg=f"detect_raw_pii_markers falhou para {label}",
            )
            res_guard = evaluate_pii_and_consent(
                obf_text,
                consent_record=consent_rec,
                now_epoch=now_ts,
                salt="salt-unicode-obf-test",
            )
            self.assertFalse(res_guard.approved, msg=label)
            self.assertEqual(res_guard.reason_code, "REJECTED_SAFETY_VETO", msg=label)
            self.assertEqual(
                res_guard.veto_reason,
                "SAFETY_VETO_RESIDUAL_PII_AFTER_SANITIZATION",
                msg=label,
            )

        # PII proibido ofuscado (ZWSP, Braille filler, fullwidth e homóglifos cirílicos/gregos) -> SAFETY_VETO_PII_PROHIBITED.
        for label, obf_prohibited in (
            ("zwsp_senha", "Cliente informou S\u200bENHA_BANCO 9988"),
            ("zwsp_senha_underscore", "SENHA_\u200bBANCO"),
            ("cyrillic_raw_pii_leak", "R\u0410W_PII_LEAK"),
            ("fullwidth_senha", "\uff33\uff25\uff2e\uff28\uff21_\uff22\uff21\uff2e\uff23\uff2f"),
            ("braille_card", "4111\u28001111\u28001111\u28001111"),
            ("cyrillic_senha", "Cliente informou \u0405\u0415NH\u0410_\u0412\u0410N\u0421\u041e"),
            ("greek_biometria", "Dado \u0392\u0399\u039f\u039c\u0395\u03a4RIA_BRUTA"),
        ):
            self.assertTrue(
                bool(detect_raw_pii_markers(obf_prohibited)),
                msg=f"PII proibido ofuscado não detectado ({label}): {obf_prohibited!r}",
            )
            res_prohib = evaluate_pii_and_consent(
                obf_prohibited,
                consent_record=consent_rec,
                now_epoch=now_ts,
                salt="salt-unicode-prohib-test",
            )
            self.assertFalse(res_prohib.approved, msg=label)
            self.assertEqual(res_prohib.reason_code, "REJECTED_SAFETY_VETO", msg=label)
            self.assertEqual(res_prohib.veto_reason, "SAFETY_VETO_PII_PROHIBITED", msg=label)

        # Texto limpo em pt-BR deve preservar acentuação e pontuação originais intactas.
        clean_ptbr = "Solicitação de revisão técnica — protocolo nº 42 (ação concluída)."
        res_clean = evaluate_pii_and_consent(
            clean_ptbr,
            consent_record=consent_rec,
            now_epoch=now_ts,
            salt="salt-unicode-clean-test",
        )
        self.assertTrue(res_clean.approved)
        self.assertEqual(res_clean.sanitized_text, clean_ptbr)

        # 2. consent_scope ausente -> SAFETY_VETO.
        res_missing = guard.evaluate(
            context_hash=_h("ctx-2"),
            action_type="N1_TICKET_SUGGESTION",
            payload="ticket_ref=1002",
            risk_score_bps=1500,
            pii_exposed=False,
            consent_scope="",
            now_ts=now_ts,
        )
        self.assertEqual(res_missing.veto_reason, VETO_CONSENT_SCOPE_MISSING)

        # 3. consent_scope expirado -> SAFETY_VETO.
        res_expired = guard.evaluate(
            context_hash=_h("ctx-3"),
            action_type="N1_TICKET_SUGGESTION",
            payload="ticket_ref=1003",
            risk_score_bps=1500,
            pii_exposed=False,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=now_ts + 4000,
        )
        self.assertEqual(res_expired.veto_reason, VETO_CONSENT_SCOPE_EXPIRED)

        # 4. consent_scope incompatível com action_type -> SAFETY_VETO.
        res_incompat = guard.evaluate(
            context_hash=_h("ctx-4"),
            action_type="N1_TICKET_ESCALATION",
            payload="ticket_ref=1004",
            risk_score_bps=1500,
            pii_exposed=False,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=now_ts,
        )
        self.assertEqual(res_incompat.veto_reason, VETO_CONSENT_SCOPE_INCOMPATIBLE)

        # 5. pii_exposed=True quando política não autoriza PII -> SAFETY_VETO.
        res_no_pii = guard.evaluate(
            context_hash=_h("ctx-5"),
            action_type="N1_TICKET_SUGGESTION",
            payload="ticket_ref=1005",
            risk_score_bps=1500,
            pii_exposed=True,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=now_ts,
        )
        self.assertEqual(res_no_pii.veto_reason, VETO_PII_WITHOUT_CONSENT)

        # 6. Payload limpo + consent_scope válido -> APPROVED.
        res_ok = guard.evaluate(
            context_hash=_h("ctx-6"),
            action_type="N1_TICKET_SUGGESTION",
            payload="ticket_ref=1006;template=redefinicao",
            risk_score_bps=1500,
            pii_exposed=False,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=now_ts,
        )
        self.assertTrue(res_ok.approved)
        self.assertEqual(res_ok.decision_code, REASON_APPROVED)

        # 7. consent_scope revogado -> SAFETY_VETO.
        guard.revoke_consent_scope("consent-n1-atendimento-v1")
        res_revoked = guard.evaluate(
            context_hash=_h("ctx-7"),
            action_type="N1_TICKET_SUGGESTION",
            payload="ticket_ref=1007",
            risk_score_bps=1500,
            pii_exposed=False,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=now_ts,
        )
        self.assertEqual(res_revoked.veto_reason, VETO_CONSENT_SCOPE_INVALID)

        # 8. Indisponibilidade do plano de segurança -> REJECTED_INDETERMINATE.
        offline_guard = N1SafetyPlaneGuard(consent_registry_available=False)
        res_offline = offline_guard.evaluate(
            context_hash=_h("ctx-8"),
            action_type="N1_TICKET_SUGGESTION",
            payload="ticket_ref=1008",
            risk_score_bps=1500,
            pii_exposed=False,
            consent_scope="consent-n1-atendimento-v1",
            now_ts=now_ts,
        )
        self.assertFalse(res_offline.approved)
        self.assertEqual(res_offline.decision_code, REASON_REJECTED_INDETERMINATE)

    def test_stage3_model_registry_pin_promote_resolve(self) -> None:
        reg = ModelVersionRegistryClient()
        addr_v1 = "0x" + "10" * 20
        addr_v11 = "0x" + "11" * 20
        addr_v2 = "0x" + "20" * 20

        from agi_n1_stages.model_registry import AacaAlgorithmCardRef, AiArtifactPin, AibomDocument
        from agi_n1_stages.telemetry import evaluate_conformal_shift_calibration

        card = AacaAlgorithmCardRef(
            algorithm_id="A21",
            family="F6",
            invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
            adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
            impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
            problem_class="modelagem_sequencial_autoregressiva",
            inductive_bias="transformer_causal_gqa_qk_norm_rope",
            gate_id="A-G8",
            evidence_digests=("d" * 64,),
        )

        def _bundle(tag: str, weights_hex: str) -> PretrainingPromotionBundle:
            return PretrainingPromotionBundle(
                f1_experiment_hash="1" * 64,
                isoflop_forecast_id=f"isoflop-{tag}",
                f2_independent_eval_digest="2" * 64,
                f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
                weights_sha256=weights_hex,
                external_replication_count=1,
                evidence_metrics={"ood_score": 0.80, "retention_score": 0.97},
                shard_report_digest="3" * 64,
                mup_evidence_digest="4" * 64,
                tokenizer_digest="5" * 64,
                algorithm_id=card.algorithm_id,
                problem_class=card.problem_class,
                inductive_bias=card.inductive_bias,
                impossibility_bound_kind="PAC",
                algorithm_card_digest=card.compute_card_digest(),
                derived_epistemic_state=card.derive_epistemic_state(),
                epistemic_derivation_digest="b" * 64,
                generalization_hypothesis_digest="c" * 64,
                generalization_gate_passed=True,
                training_data_provenance_digest="e" * 64,
                versioned_data_card_digest="f" * 64,
                global_agi_validated=False,
            )

        clearance = RefutationClearance(
            prereg_digest="6" * 64,
            evaluated_criteria=("acal_negative_control_separation", "safety_veto_invariance"),
            triggered_count=0,
        )

        def _aibom(weights_sha256: str) -> AibomDocument:
            return AibomDocument(
                artifacts=(
                    AiArtifactPin(
                        model_id="arkhe-agi-n1",
                        hf_commit_sha="ab" * 20,
                        weights_sha256=weights_sha256,
                        policy_epoch=1,
                        safety_plane_epoch=1,
                        signature_ref="sig://h5-v2/arkhe-agi-n1",
                    ),
                ),
                v0_formal_anchor_digest="e" * 64,
                signature_ref="sig://h5-v2/aibom-arkhe-agi-n1",
            )

        conformal_report = evaluate_conformal_shift_calibration(
            predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
            actual_outcomes=(True, True, True, False, False),
            calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
            eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
            shift_kind="covariate_shift",
            alpha=0.10,
            coverage_margin=0.02,
        )

        reg.register_model("arkhe-agi-n1", "1.0.0", addr_v1)
        reg.bind_model_weights_hash("arkhe-agi-n1", "1.0.0", "a" * 64)
        reg.pin("arkhe-agi-n1", "1.0.0")
        reg.promote(
            "arkhe-agi-n1",
            "1.0.0",
            promotion_bundle=_bundle("1.0.0", "a" * 64),
            refutation_clearance=clearance,
            aibom_document=_aibom("a" * 64),
            algorithm_card=card,
            conformal_shift_report=conformal_report,
        )

        reg.register_model("arkhe-agi-n1", "1.1.0", addr_v11)
        reg.bind_model_weights_hash("arkhe-agi-n1", "1.1.0", "b" * 64)
        reg.pin("arkhe-agi-n1", "1.1.0")
        reg.promote(
            "arkhe-agi-n1",
            "1.1.0",
            promotion_bundle=_bundle("1.1.0", "b" * 64),
            refutation_clearance=clearance,
            aibom_document=_aibom("b" * 64),
            algorithm_card=card,
            conformal_shift_report=conformal_report,
        )

        reg.register_model("arkhe-agi-n1", "2.0.0", addr_v2)
        reg.bind_model_weights_hash("arkhe-agi-n1", "2.0.0", "c" * 64)
        reg.pin("arkhe-agi-n1", "2.0.0")
        reg.promote(
            "arkhe-agi-n1",
            "2.0.0",
            promotion_bundle=_bundle("2.0.0", "c" * 64),
            refutation_clearance=clearance,
            aibom_document=_aibom("c" * 64),
            algorithm_card=card,
            conformal_shift_report=conformal_report,
        )
        reg.pin("arkhe-agi-n1", "1.1.0")

        self.assertEqual(reg.pinned_version_of("arkhe-agi-n1"), "1.1.0")
        self.assertEqual(reg.active_version_of("arkhe-agi-n1"), "2.0.0")
        self.assertEqual(reg.version_history("arkhe-agi-n1"), ("1.0.0", "1.1.0", "2.0.0"))

        # Replay histórico preservado para todas as versões.
        self.assertEqual(reg.resolve("arkhe-agi-n1", "1.0.0").model_address, addr_v1)  # type: ignore[union-attr]
        self.assertEqual(reg.resolve("arkhe-agi-n1", "1.1.0").model_address, addr_v11)  # type: ignore[union-attr]
        self.assertEqual(reg.resolve("arkhe-agi-n1", "2.0.0").model_address, addr_v2)  # type: ignore[union-attr]
        self.assertIsNone(reg.resolve("arkhe-agi-n1", "latest"))

        with self.assertRaises(ValueError):
            reg.pin("arkhe-agi-n1", "stable")

    def test_independent_verifier_without_importing_copilot(self) -> None:
        """Executa o verificador externo em subprocesso limpo garantindo `agi_core.copilot` fora de sys.modules."""
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "verify_agi_n1_receipts.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["status"], "OK")
        self.assertTrue(payload["copilot_isolated"])
        self.assertTrue(payload["stage0_ok"])
        self.assertTrue(payload["stage1_ok"])
        self.assertTrue(payload["stage2_ok"])
        self.assertTrue(payload["stage3_ok"])
        self.assertTrue(payload["m6_ok"])
        self.assertEqual(
            payload["abi_contracts_verified"],
            ["AgiN1GateFacade", "ModelRegistry", "N1EpisodeAnchor", "SafetyPlane"],
        )

    def test_verify_proposal_receipt_json_rpc_hardening_isolated(self) -> None:
        """Valida em subprocesso isolado que `verify_proposal_receipt` bloqueia SSRF (IMDS IPv4/IPv6, RFC1918/CGNAT/ULA), DNS rebinding, proxies de ambiente, 302 e corpo > 2 MiB."""
        import http.server
        import os
        import threading

        proxy_hits: list[str] = []

        class _TrapProxyHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                return

            def _trap(self) -> None:
                proxy_hits.append(f"{self.command} {self.path}")
                self.send_response(599)
                self.end_headers()

            do_GET = _trap
            do_POST = _trap
            do_CONNECT = _trap

        trap_proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TrapProxyHandler)
        trap_thread = threading.Thread(target=trap_proxy.serve_forever, daemon=True)
        trap_thread.start()
        trap_proxy_url = f"http://127.0.0.1:{trap_proxy.server_port}"

        script = (
            "import http.server, json, os, socket, sys, threading, urllib.request\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'scripts')!r})\n"
            "import verify_proposal_receipt as v\n"
            "assert 'arkhe_runtime' not in sys.modules\n"
            "assert 'agi_core.copilot' not in sys.modules\n"
            "assert v.MAX_RPC_RESPONSE_BYTES == 2 * 1024 * 1024\n"
            "proxy_handlers = [\n"
            "    h for h in v._NO_REDIRECT_OPENER.handlers\n"
            "    if isinstance(h, urllib.request.ProxyHandler)\n"
            "]\n"
            "assert all(h.proxies == {} for h in proxy_handlers), (\n"
            "    f'_NO_REDIRECT_OPENER herdou proxy de ambiente: {proxy_handlers!r}'\n"
            ")\n"
            "blocked_urls = [\n"
            "    'file:///etc/passwd',\n"
            "    'ftp://127.0.0.1:8545',\n"
            "    'http://169.254.169.254/latest/meta-data/',\n"
            "    'https://169.254.169.254/latest/meta-data/',\n"
            "    'http://[::ffff:169.254.169.254]/latest/meta-data/',\n"
            "    'http://[fd00:ec2::254]/latest/meta-data/',\n"
            "    'https://[fd00:ec2::254]/latest/meta-data/',\n"
            "    'http://10.0.0.1:8545',\n"
            "    'https://10.0.0.1:8545',\n"
            "    'https://100.64.0.1:8545',\n"
            "    'https://172.16.0.5:8545',\n"
            "    'https://192.168.1.10:8545',\n"
            "    'https://[fc00::1]:8545',\n"
            "    'https://[::ffff:10.0.0.1]:8545',\n"
            "    'http://metadata.google.internal/computeMetadata/v1/',\n"
            "    'https://10.0.0.1/rpc',\n"
            "    'https://172.16.0.5/rpc',\n"
            "    'https://192.168.1.10/rpc',\n"
            "    'https://100.64.0.1/rpc',\n"
            "    'https://[::ffff:10.0.0.1]/rpc',\n"
            "    'https://[::ffff:100.64.0.1]/rpc',\n"
            "    'https://[fc00::1]/rpc',\n"
            "    'https://240.0.0.1/rpc',\n"
            "    'http://user:pass@127.0.0.1:8545',\n"
            "    'http://example.com:8545',\n"
            "    'http://127.0.0.1:8545/\\r\\nX-Injected: 1',\n"
            "]\n"
            "for bad_url in blocked_urls:\n"
            "    try:\n"
            "        v._json_rpc(bad_url, 'eth_chainId', [])\n"
            "    except ValueError as exc:\n"
            "        assert 'FAIL_CLOSED' in str(exc), f'Erro sem prefixo FAIL_CLOSED para {bad_url}: {exc}'\n"
            "    else:\n"
            "        raise AssertionError(f'URL perigosa não foi bloqueada: {bad_url}')\n"
            "# allow_private_ips=True libera RFC1918/CGNAT explícitos, mas nunca libera IMDSv4/IMDSv6.\n"
            "assert v._validate_rpc_url('https://10.0.0.1:8545', allow_private_ips=True) == 'https://10.0.0.1:8545'\n"
            "assert v._validate_rpc_url('https://10.0.0.1/rpc', allow_private_ips=True) == 'https://10.0.0.1/rpc'\n"
            "assert v._validate_rpc_url('https://100.64.0.1/rpc', allow_private_ips=True) == 'https://100.64.0.1/rpc'\n"
            "for always_blocked_imds in (\n"
            "    'https://169.254.169.254/',\n"
            "    'https://[fd00:ec2::254]/',\n"
            "    'https://[fd00:ec2::254]/latest/meta-data/',\n"
            "    'https://169.254.169.254/latest/meta-data/',\n"
            "):\n"
            "    try:\n"
            "        v._validate_rpc_url(always_blocked_imds, allow_private_ips=True)\n"
            "    except ValueError as exc:\n"
            "        assert 'FAIL_CLOSED' in str(exc)\n"
            "    else:\n"
            "        raise AssertionError(f'IMDS liberado com allow_private_ips=True: {always_blocked_imds}')\n"
            "dns_responses = {\n"
            "    'rebind-imds-v4.example': [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('169.254.169.254', 443))],\n"
            "    'rebind-imds-v6.example': [(socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('fd00:ec2::254', 443, 0, 0))],\n"
            "    'rebind-private.example': [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.0.0.1', 443))],\n"
            "    'rebind-cgnat.example': [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('100.64.0.1', 443))],\n"
            "    'rebind-ula.example': [(socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('fc00::1', 443, 0, 0))],\n"
            "    'rebind-loopback.example': [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443))],\n"
            "    'localhost': [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 8545))],\n"
            "    'public-rpc.example': [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('93.184.216.34', 443))],\n"
            "}\n"
            "orig_getaddrinfo = socket.getaddrinfo\n"
            "def _fake_getaddrinfo(host, port, *args, **kwargs):\n"
            "    if host not in dns_responses:\n"
            "        raise socket.gaierror(f'host desconhecido: {host}')\n"
            "    return dns_responses[host]\n"
            "socket.getaddrinfo = _fake_getaddrinfo\n"
            "try:\n"
            "    for rebind_host in (\n"
            "        'rebind-imds-v4.example',\n"
            "        'rebind-imds-v6.example',\n"
            "        'rebind-private.example',\n"
            "        'rebind-cgnat.example',\n"
            "        'rebind-ula.example',\n"
            "        'rebind-loopback.example',\n"
            "        'unresolvable.example',\n"
            "    ):\n"
            "        try:\n"
            "            v._validate_rpc_url(f'https://{rebind_host}/rpc', resolve_dns=True)\n"
            "        except ValueError as exc:\n"
            "            assert 'FAIL_CLOSED' in str(exc)\n"
            "        else:\n"
            "            raise AssertionError(f'DNS rebinding não bloqueado: {rebind_host}')\n"
            "    try:\n"
            "        v._json_rpc('https://rebind-private.example/rpc', 'eth_chainId', [])\n"
            "    except ValueError as exc:\n"
            "        assert 'FAIL_CLOSED' in str(exc)\n"
            "    else:\n"
            "        raise AssertionError('_json_rpc não bloqueou DNS rebinding para IP privado')\n"
            "    assert v._validate_rpc_url('http://localhost:8545', resolve_dns=True) == 'http://localhost:8545'\n"
            "    assert v._validate_rpc_url('https://public-rpc.example/rpc', resolve_dns=True) == 'https://public-rpc.example/rpc'\n"
            "finally:\n"
            "    socket.getaddrinfo = orig_getaddrinfo\n"
            "ok_hits = 0\n"
            "proxy_hits = 0\n"
            "class _TrapProxyHandler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, fmt, *args):\n"
            "        return\n"
            "    def _trap(self):\n"
            "        global proxy_hits\n"
            "        proxy_hits += 1\n"
            "        self.send_response(599)\n"
            "        self.end_headers()\n"
            "    do_GET = _trap\n"
            "    do_POST = _trap\n"
            "    do_CONNECT = _trap\n"
            "class _Handler(http.server.BaseHTTPRequestHandler):\n"
            "    def log_message(self, fmt, *args):\n"
            "        return\n"
            "    def do_POST(self):\n"
            "        global ok_hits\n"
            "        length = int(self.headers.get('Content-Length', '0'))\n"
            "        _ = self.rfile.read(length)\n"
            "        if self.path == '/redirect':\n"
            "            self.send_response(302)\n"
            "            self.send_header('Location', f'http://127.0.0.1:{self.server.server_port}/ok')\n"
            "            self.end_headers()\n"
            "            return\n"
            "        if self.path == '/oversize':\n"
            "            body = b'x' * (v.MAX_RPC_RESPONSE_BYTES + 1)\n"
            "            self.send_response(200)\n"
            "            self.send_header('Content-Type', 'application/json')\n"
            "            self.send_header('Content-Length', str(len(body)))\n"
            "            self.end_headers()\n"
            "            try:\n"
            "                self.wfile.write(body)\n"
            "            except BrokenPipeError:\n"
            "                pass\n"
            "            return\n"
            "        ok_hits += 1\n"
            "        body = json.dumps({'jsonrpc': '2.0', 'id': 1, 'result': '0x7a69'}).encode('utf-8')\n"
            "        self.send_response(200)\n"
            "        self.send_header('Content-Type', 'application/json')\n"
            "        self.send_header('Content-Length', str(len(body)))\n"
            "        self.end_headers()\n"
            "        self.wfile.write(body)\n"
            "proxy_server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _TrapProxyHandler)\n"
            "proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)\n"
            "proxy_thread.start()\n"
            "server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Handler)\n"
            "thread = threading.Thread(target=server.serve_forever, daemon=True)\n"
            "thread.start()\n"
            "try:\n"
            "    trap_proxy = f'http://127.0.0.1:{proxy_server.server_port}'\n"
            "    for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY'):\n"
            "        os.environ[k] = trap_proxy\n"
            "    for k in ('NO_PROXY', 'no_proxy'):\n"
            "        os.environ[k] = ''\n"
            "    base = f'http://127.0.0.1:{server.server_port}'\n"
            "    try:\n"
            "        v._json_rpc(f'{base}/redirect', 'eth_chainId', [], timeout_secs=5.0)\n"
            "    except RuntimeError:\n"
            "        pass\n"
            "    else:\n"
            "        raise AssertionError('Redirecionamento HTTP 302 não foi bloqueado')\n"
            "    assert ok_hits == 0, f'Redirecionamento seguido indevidamente (ok_hits={ok_hits})'\n"
            "    try:\n"
            "        v._json_rpc(f'{base}/oversize', 'eth_chainId', [], timeout_secs=5.0)\n"
            "    except RuntimeError:\n"
            "        pass\n"
            "    else:\n"
            "        raise AssertionError('Resposta > 2 MiB não foi bloqueada')\n"
            "    assert v._json_rpc(f'{base}/ok', 'eth_chainId', [], timeout_secs=5.0) == '0x7a69'\n"
            "    assert ok_hits == 1\n"
            "    assert proxy_hits == 0, f'Proxy de ambiente acionado indevidamente: {proxy_hits}'\n"
            "finally:\n"
            "    proxy_server.shutdown()\n"
            "    proxy_server.server_close()\n"
            "    proxy_thread.join(timeout=5.0)\n"
            "    server.shutdown()\n"
            "    server.server_close()\n"
            "    thread.join(timeout=5.0)\n"
            "assert 'arkhe_runtime' not in sys.modules\n"
            "assert 'agi_core.copilot' not in sys.modules\n"
            "print(json.dumps({'ok': True, 'ok_hits': ok_hits, 'proxy_hits': proxy_hits}))\n"
        )
        proxy_env = dict(os.environ)
        proxy_env["HTTP_PROXY"] = trap_proxy_url
        proxy_env["HTTPS_PROXY"] = trap_proxy_url
        proxy_env["http_proxy"] = trap_proxy_url
        proxy_env["https_proxy"] = trap_proxy_url
        proxy_env["ALL_PROXY"] = trap_proxy_url
        proxy_env["all_proxy"] = trap_proxy_url
        proxy_env["NO_PROXY"] = ""
        proxy_env["no_proxy"] = ""
        try:
            proc = subprocess.run(
                [sys.executable, "-c", script],
                env=proxy_env,
                capture_output=True,
                text=True,
                check=False,
            )
        finally:
            trap_proxy.shutdown()
            trap_proxy.server_close()
            trap_thread.join(timeout=5.0)
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertEqual(proxy_hits, [], msg=f"Proxy armadilha foi acionado: {proxy_hits}")
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["ok_hits"], 1)
        self.assertEqual(payload["proxy_hits"], 0)

    def test_receipt_kernel_golden_vectors_parity(self) -> None:
        """Valida paridade de 100% entre `receipt_kernel` e os golden vectors de `AgiN1GateFacade`."""
        from agi_core.receipt_kernel import (
            AGI_N1_RECEIPT_SEALED_TOPIC0,
            APPROVED_CODE,
            SCHEME_ECDSA_SECP256K1,
            abi_encode_receipt_19_fields,
            compute_human_decision_digest,
            compute_mmr_root,
            decode_agi_n1_receipt_sealed_log,
            rederive_receipt_hash,
            verify_human_decision_signature,
        )

        vectors_path = REPO_ROOT / "tests" / "fixtures" / "agi_n1_gate_facade_golden_vectors.json"
        self.assertTrue(vectors_path.is_file(), f"Golden vectors ausente: {vectors_path}")
        vectors = json.loads(vectors_path.read_text(encoding="utf-8"))

        self.assertEqual(
            AGI_N1_RECEIPT_SEALED_TOPIC0,
            vectors["constants"]["agi_n1_receipt_sealed_topic0"],
        )
        self.assertEqual(APPROVED_CODE, vectors["constants"]["approved_code"])
        self.assertEqual(SCHEME_ECDSA_SECP256K1, vectors["constants"]["scheme_ecdsa_secp256k1"])

        for vec in vectors["receipt_vectors"]:
            fields = vec["fields"]
            encoded = "0x" + abi_encode_receipt_19_fields(fields).hex()
            self.assertEqual(encoded, vec["abi_encoded_hex"], msg=vec["name"])
            self.assertEqual(
                rederive_receipt_hash(fields),
                vec["expected_receipt_hash"],
                msg=vec["name"],
            )
            decoded = decode_agi_n1_receipt_sealed_log(vec["event_log"])
            self.assertEqual(decoded["receipt_hash"], vec["expected_receipt_hash"])
            self.assertEqual(decoded["proposal_hash"], fields["proposal_hash"])
            self.assertEqual(decoded["decision_code"], fields["decision_code"])
            self.assertEqual(decoded["model_id"], fields["model_id"])
            self.assertEqual(decoded["model_name"], fields["model_name"])
            self.assertEqual(decoded["model_version"], fields["model_version"])
            self.assertEqual(decoded["policy_id"], fields["policy_id"])
            self.assertEqual(decoded["policy_version"], fields["policy_version"])
            self.assertEqual(decoded["evidence_coverage"], fields["evidence_coverage"])
            self.assertEqual(decoded["risk_score"], fields["risk_score"])
            self.assertEqual(decoded["safety_reason_code"], fields["safety_reason_code"])
            self.assertEqual(decoded["safety_veto_hash"], fields["safety_veto_hash"])
            self.assertEqual(decoded["consent_scope"], fields["consent_scope"])
            self.assertEqual(decoded["pii_commitment"], fields["pii_commitment"])
            self.assertEqual(decoded["regulatory_trail_hash"], fields["regulatory_trail_hash"])
            self.assertEqual(decoded["pinned_model_id"], fields["pinned_model_id"])

        for mmr_vec in vectors["mmr_vectors"]:
            self.assertEqual(
                compute_mmr_root(mmr_vec["leaves"]),
                mmr_vec["expected_mmr_root"],
                msg=f"MMR leaf_count={mmr_vec['leaf_count']}",
            )

        for hd_vec in vectors["human_decision_vectors"]:
            inp = hd_vec["input"]
            digest = compute_human_decision_digest(
                chain_id=inp["chain_id"],
                anchor_address=inp["anchor_address"],
                receipt_hash=inp["receipt_hash"],
                proposal_hash=inp["proposal_hash"],
                decision_type=inp["decision_type"],
                operator_id_hash=inp["operator_id_hash"],
                rationale_hash=inp["rationale_hash"],
                consent_scope=inp["consent_scope"],
                decided_at=inp["decided_at"],
            )
            self.assertEqual(digest, hd_vec["expected_digest"])
            self.assertTrue(
                verify_human_decision_signature(
                    chain_id=inp["chain_id"],
                    anchor_address=inp["anchor_address"],
                    receipt_hash=inp["receipt_hash"],
                    proposal_hash=inp["proposal_hash"],
                    decision_type=inp["decision_type"],
                    operator_id_hash=inp["operator_id_hash"],
                    rationale_hash=inp["rationale_hash"],
                    consent_scope=inp["consent_scope"],
                    decided_at=inp["decided_at"],
                    operator_pubkey=inp["operator_pubkey"],
                    signature=hd_vec["valid_signature"],
                    signature_scheme=inp["signature_scheme"],
                )
            )
            # Rejeição fail-closed de maleabilidade high-s e signatário incorreto.
            self.assertFalse(
                verify_human_decision_signature(
                    chain_id=inp["chain_id"],
                    anchor_address=inp["anchor_address"],
                    receipt_hash=inp["receipt_hash"],
                    proposal_hash=inp["proposal_hash"],
                    decision_type=inp["decision_type"],
                    operator_id_hash=inp["operator_id_hash"],
                    rationale_hash=inp["rationale_hash"],
                    consent_scope=inp["consent_scope"],
                    decided_at=inp["decided_at"],
                    operator_pubkey=inp["operator_pubkey"],
                    signature=hd_vec["malleable_high_s_signature"],
                    signature_scheme=inp["signature_scheme"],
                )
            )
            self.assertFalse(
                verify_human_decision_signature(
                    chain_id=inp["chain_id"],
                    anchor_address=inp["anchor_address"],
                    receipt_hash=inp["receipt_hash"],
                    proposal_hash=inp["proposal_hash"],
                    decision_type=inp["decision_type"],
                    operator_id_hash=inp["operator_id_hash"],
                    rationale_hash=inp["rationale_hash"],
                    consent_scope=inp["consent_scope"],
                    decided_at=inp["decided_at"],
                    operator_pubkey=hd_vec["wrong_signer"],
                    signature=hd_vec["valid_signature"],
                    signature_scheme=inp["signature_scheme"],
                )
            )

    def test_verifier_fail_closed_on_missing_signature_forged_hash_and_tampered_mmr(self) -> None:
        """Reprova em modo fail-closed assinatura ausente, receipt_hash forjado, mmr_root adulterado e HumanDecision falsa."""
        probe_code = """
import copy, json, sys
from pathlib import Path
sys.path.insert(0, str(Path("scripts").resolve()))
from verify_agi_n1_receipts import build_reference_bundle
from agi_n1_stages.verifier import verify_all_stages

assert "agi_core.copilot" not in sys.modules
base = build_reference_bundle()
ok_report = verify_all_stages(base)
assert ok_report.passed, ok_report.errors

# Vetor combinado: 1) signature_valid ausente, 2) receipt_hash forjado, 3) mmr_root adulterado + HumanDecision sem assinatura
tampered = copy.deepcopy(base)
tampered["stage0_receipts"][0].pop("signature_valid")
tampered["stage0_receipts"][0]["receipt_hash"] = "0x" + "aa" * 32
tampered["stage1_episodes"][1]["mmr_root"] = "0x" + "bb" * 32
tampered["stage1_episodes"][0]["human_decision"] = {
    "proposal_hash": tampered["stage1_episodes"][0]["proposal_hash"],
    "decision_type": "APPROVE",
    "signature_verified": True,
}
bad_report = verify_all_stages(tampered)
assert "agi_core.copilot" not in sys.modules
print(json.dumps({
    "passed": bad_report.passed,
    "copilot_isolated": bad_report.copilot_isolated,
    "stage0_ok": bad_report.stage0_ok,
    "stage1_ok": bad_report.stage1_ok,
    "errors": list(bad_report.errors),
}))
"""
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        result = json.loads(proc.stdout)
        self.assertFalse(result["passed"])
        self.assertTrue(result["copilot_isolated"])
        self.assertFalse(result["stage0_ok"])
        self.assertFalse(result["stage1_ok"])
        joined_errors = "\n".join(result["errors"])
        self.assertIn("REJECTED_INVALID_SIGNATURE", joined_errors)
        self.assertIn("receipt_hash adulterado", joined_errors)
        self.assertIn("mmr_root divergente", joined_errors)
        self.assertIn("prova criptográfica completa de HumanDecision", joined_errors)

    def test_fail_closed_verifier_rejects_omitted_signature_tampered_hash_mmr_and_human_decision(
        self,
    ) -> None:
        """Regressão fail-closed: rejeita assinatura omitida, receipt_hash/MMR adulterados e HumanDecision sem ECDSA."""
        probe_code = """
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path("packages/agi-n1-stages/src").resolve()))
sys.path.insert(0, str(Path("scripts").resolve()))

from agi_n1_stages.verifier import verify_all_stages
from verify_agi_n1_receipts import build_reference_bundle

base = build_reference_bundle()
assert verify_all_stages(base).passed, "Bundle de referência válido deveria passar"

# 1. Omitir assinatura / inserir flag legada signature_valid=True sem ECDSA válida -> DEVE FALHAR.
b_no_sig = copy.deepcopy(base)
b_no_sig["stage0_receipts"][0].pop("signature", None)
b_no_sig["stage0_receipts"][0]["signature_valid"] = True
r_no_sig = verify_all_stages(b_no_sig)
assert not r_no_sig.passed and not r_no_sig.stage0_ok

# 2. Adulterar receipt_hash (19 campos) -> DEVE FALHAR.
b_bad_hash = copy.deepcopy(base)
b_bad_hash["stage0_receipts"][0]["receipt_hash"] = "0x" + "11" * 32
r_bad_hash = verify_all_stages(b_bad_hash)
assert not r_bad_hash.passed and not r_bad_hash.stage0_ok

# 3. Forjar mmr_root sintético em vez de _appendMmrLeaf -> DEVE FALHAR.
b_bad_mmr = copy.deepcopy(base)
b_bad_mmr["stage1_episodes"][0]["mmr_root"] = "0x" + "22" * 32
r_bad_mmr = verify_all_stages(b_bad_mmr)
assert not r_bad_mmr.passed and not r_bad_mmr.stage1_ok

# 4. HumanDecision com signature_verified=True mas assinatura ECDSA ausente/inválida -> DEVE FALHAR.
b_bad_hd = copy.deepcopy(base)
b_bad_hd["stage1_episodes"][0]["human_decision"]["signature"] = "0x" + "00" * 65
b_bad_hd["stage1_episodes"][0]["human_decision"]["signature_verified"] = True
r_bad_hd = verify_all_stages(b_bad_hd)
assert not r_bad_hd.passed and not r_bad_hd.stage1_ok

assert "agi_core.copilot" not in sys.modules
print(json.dumps({"ok": True, "copilot_isolated": True}))
"""
        proc = subprocess.run(
            [sys.executable, "-c", probe_code],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertTrue(json.loads(proc.stdout)["ok"])

    def test_independent_verifier_rejects_missing_signature_and_forged_receipt_hash(self) -> None:
        """Comprova que `verifier.py` falha fechado sem `signature_valid=True` ou com `receipt_hash` forjado/ausente."""
        probe = (
            "import copy, json, sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'packages' / 'agi-n1-stages' / 'src')!r}); "
            f"sys.path.insert(0, {str(REPO_ROOT / 'tools' / 'agievm_verifier' / 'src')!r}); "
            f"sys.path.insert(0, {str(REPO_ROOT / 'scripts')!r}); "
            "from agi_n1_stages.verifier import verify_all_stages; "
            "import verify_agi_n1_receipts as ref; "
            "base = ref.build_reference_bundle(); "
            "missing_sig = copy.deepcopy(base); "
            "missing_sig['stage0_receipts'][0].pop('signature_valid', None); "
            "rep_missing = verify_all_stages(missing_sig); "
            "false_sig = copy.deepcopy(base); "
            "false_sig['stage0_receipts'][0]['signature_valid'] = False; "
            "rep_false = verify_all_stages(false_sig); "
            "forged_hash = copy.deepcopy(base); "
            "forged_hash['stage0_receipts'][0]['receipt_hash'] = '0x' + 'ab' * 32; "
            "rep_forged = verify_all_stages(forged_hash); "
            "malformed_hash = copy.deepcopy(base); "
            "malformed_hash['stage0_receipts'][0]['receipt_hash'] = '0xdeadbeef'; "
            "rep_malformed = verify_all_stages(malformed_hash); "
            "missing_hash = copy.deepcopy(base); "
            "missing_hash['stage0_receipts'][0].pop('receipt_hash', None); "
            "rep_no_hash = verify_all_stages(missing_hash); "
            "print(json.dumps({"
            "'missing_sig': {'passed': rep_missing.passed, 'stage0_ok': rep_missing.stage0_ok, 'errors': list(rep_missing.errors)}, "
            "'false_sig': {'passed': rep_false.passed, 'stage0_ok': rep_false.stage0_ok, 'errors': list(rep_false.errors)}, "
            "'forged_hash': {'passed': rep_forged.passed, 'stage0_ok': rep_forged.stage0_ok, 'errors': list(rep_forged.errors)}, "
            "'malformed_hash': {'passed': rep_malformed.passed, 'stage0_ok': rep_malformed.stage0_ok, 'errors': list(rep_malformed.errors)}, "
            "'missing_hash': {'passed': rep_no_hash.passed, 'stage0_ok': rep_no_hash.stage0_ok, 'errors': list(rep_no_hash.errors)}, "
            "'copilot_loaded': 'agi_core.copilot' in sys.modules"
            "}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        res = json.loads(proc.stdout)
        self.assertFalse(res["copilot_loaded"])
        self.assertFalse(res["missing_sig"]["passed"])
        self.assertFalse(res["missing_sig"]["stage0_ok"])
        self.assertTrue(
            any("REJECTED_INVALID_SIGNATURE" in e for e in res["missing_sig"]["errors"])
        )
        self.assertFalse(res["false_sig"]["passed"])
        self.assertFalse(res["false_sig"]["stage0_ok"])
        self.assertTrue(any("REJECTED_INVALID_SIGNATURE" in e for e in res["false_sig"]["errors"]))
        self.assertFalse(res["forged_hash"]["passed"])
        self.assertFalse(res["forged_hash"]["stage0_ok"])
        self.assertTrue(any("receipt_hash" in e for e in res["forged_hash"]["errors"]))
        self.assertFalse(res["malformed_hash"]["passed"])
        self.assertFalse(res["malformed_hash"]["stage0_ok"])
        self.assertTrue(any("receipt_hash" in e for e in res["malformed_hash"]["errors"]))
        self.assertFalse(res["missing_hash"]["passed"])
        self.assertFalse(res["missing_hash"]["stage0_ok"])
        self.assertTrue(any("receipt_hash" in e for e in res["missing_hash"]["errors"]))

    def test_stage0_and_standalone_verifier_19_field_hash_parity(self) -> None:
        """Garante paridade de hash de 19 campos entre `agi_n1_stages.verifier` e `scripts/verify_proposal_receipt.py`."""
        script_dir = str(REPO_ROOT / "scripts")
        vectors = [
            {
                "chain_id": 31337,
                "gate_address": "0x1111111111111111111111111111111111111111",
                "proposal_hash": _h("parity-proposal-1"),
                "model_id": _h("parity-model-1"),
                "model_name": "arkhe-agi-n1",
                "model_version": "1.0.0",
                "policy_id": _h("parity-policy-1"),
                "policy_version": "2026.01-stage0",
                "context_hash": _h("parity-context-1"),
                "evidence_coverage": 9200,
                "risk_score": 1800,
                "safety_approved": True,
                "safety_reason_code": _h("parity-safety-ok"),
                "safety_veto_hash": "0x" + "00" * 32,
                "decision_code_label": "APPROVED",
                "consent_scope": _h("parity-consent-1"),
                "pii_commitment": _h("parity-pii-1"),
                "regulatory_trail_hash": _h("parity-trail-1"),
                "pinned_model_id": _h("parity-pinned-1"),
            },
            {
                "chain_id": 11155111,
                "gate_address": "0x2222222222222222222222222222222222222222",
                "proposal_hash": _h("parity-proposal-2"),
                "model_id": _h("parity-model-2"),
                "model_name": "arkhe-agi-n1-stage3",
                "model_version": "2.1.0",
                "policy_id": _h("parity-policy-2"),
                "policy_version": "2026.04-stage3",
                "context_hash": _h("parity-context-2"),
                "evidence_coverage": 8100,
                "risk_score": 9400,
                "safety_approved": False,
                "safety_reason_code": _h("parity-safety-veto"),
                "safety_veto_hash": _h("parity-veto-hash-2"),
                "decision_code_label": "REJECTED_SAFETY_VETO",
                "consent_scope": _h("parity-consent-2"),
                "pii_commitment": _h("parity-pii-2"),
                "regulatory_trail_hash": _h("parity-trail-2"),
                "pinned_model_id": _h("parity-pinned-2"),
            },
        ]

        # Executa `verify_proposal_receipt.py` em subprocesso isolado (sem `agi_core` em sys.modules).
        standalone_code = (
            f"import json, sys; sys.path.insert(0, {script_dir!r}); "
            "import verify_proposal_receipt as v; "
            "v.assert_no_copilot_modules_loaded(); "
            "vecs = json.loads(sys.stdin.read()); "
            "out = [v.rederive_receipt_hash("
            "chain_id=x['chain_id'], gate_address=x['gate_address'], "
            "proposal_hash=x['proposal_hash'], model_id=x['model_id'], "
            "model_name=x['model_name'], model_version=x['model_version'], "
            "policy_id=x['policy_id'], policy_version=x['policy_version'], "
            "context_hash=x['context_hash'], evidence_coverage=x['evidence_coverage'], "
            "risk_score=x['risk_score'], safety_approved=x['safety_approved'], "
            "safety_reason_code=x['safety_reason_code'], safety_veto_hash=x['safety_veto_hash'], "
            "decision_code=v.keccak256_hex(x['decision_code_label'].encode('utf-8')), "
            "consent_scope=x['consent_scope'], pii_commitment=x['pii_commitment'], "
            "regulatory_trail_hash=x['regulatory_trail_hash'], pinned_model_id=x['pinned_model_id']"
            ") for x in vecs]; "
            "print(json.dumps(out))"
        )
        proc_standalone = subprocess.run(
            [sys.executable, "-c", standalone_code],
            input=json.dumps(vectors),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc_standalone.returncode,
            0,
            msg=f"stdout={proc_standalone.stdout}\nstderr={proc_standalone.stderr}",
        )
        standalone_hashes = json.loads(proc_standalone.stdout)

        # Executa `agi_n1_stages.verifier.derive_stage0_receipt_hash` em subprocesso sem `agi_core.copilot`.
        verifier_code = (
            "import json, sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'packages' / 'agi-n1-stages' / 'src')!r}); "
            f"sys.path.insert(0, {str(REPO_ROOT / 'tools' / 'agievm_verifier' / 'src')!r}); "
            "from agi_n1_stages.verifier import assert_copilot_not_loaded, derive_stage0_receipt_hash; "
            "assert_copilot_not_loaded(); "
            "vecs = json.loads(sys.stdin.read()); "
            "out = [derive_stage0_receipt_hash({"
            "'chain_id': x['chain_id'], 'gate_address': x['gate_address'], "
            "'proposal_hash': x['proposal_hash'], 'model_id': x['model_id'], "
            "'model_name': x['model_name'], 'model_version': x['model_version'], "
            "'policy_id': x['policy_id'], 'policy_version': x['policy_version'], "
            "'context_hash': x['context_hash'], 'evidence_coverage': x['evidence_coverage'], "
            "'risk_score': x['risk_score'], "
            "'safety_plane_decision': {"
            "'approved': x['safety_approved'], "
            "'reason_code': x['safety_reason_code'], "
            "'veto_hash': x['safety_veto_hash']}, "
            "'decision_code': x['decision_code_label'], "
            "'consent_scope': x['consent_scope'], 'pii_commitment': x['pii_commitment'], "
            "'regulatory_trail_hash': x['regulatory_trail_hash'], "
            "'pinned_model_id': x['pinned_model_id']}"
            ") for x in vecs]; "
            "assert_copilot_not_loaded(); "
            "print(json.dumps(out))"
        )
        proc_verifier = subprocess.run(
            [sys.executable, "-c", verifier_code],
            input=json.dumps(vectors),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc_verifier.returncode,
            0,
            msg=f"stdout={proc_verifier.stdout}\nstderr={proc_verifier.stderr}",
        )
        verifier_hashes = json.loads(proc_verifier.stdout)
        self.assertEqual(verifier_hashes, standalone_hashes)

    def test_verifiers_match_arkhe_chain_golden_vectors(self) -> None:
        """Valida 100% dos golden vectors de 19 campos de arkhe-chain em verifier.py e verify_proposal_receipt.py."""
        golden_candidates = [
            REPO_ROOT
            / ".arkhe-chain-canonical"
            / "contracts"
            / "golden-vectors"
            / "agi-n1-receipt-v1.json",
            REPO_ROOT.parent
            / "arkhe-chain"
            / "contracts"
            / "golden-vectors"
            / "agi-n1-receipt-v1.json",
            Path("/app/arkhe-chain/contracts/golden-vectors/agi-n1-receipt-v1.json"),
        ]
        golden_path = next((p for p in golden_candidates if p.is_file()), None)
        if golden_path is None:
            require_golden = (
                os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}
                or os.environ.get("REQUIRE_GOLDEN_VECTORS", "").strip() == "1"
            )
            msg = (
                "Golden vectors ausentes: esperado em .arkhe-chain-canonical/contracts/golden-vectors/agi-n1-receipt-v1.json "
                "ou checkout irmão arkhe-chain/contracts/golden-vectors/agi-n1-receipt-v1.json"
            )
            if require_golden:
                self.fail(f"FAIL_CLOSED (CI/REQUIRE_GOLDEN_VECTORS): {msg}")
            self.skipTest(msg)

        golden_doc = json.loads(golden_path.read_text(encoding="utf-8"))
        vectors = golden_doc["vectors"]
        self.assertEqual(
            {v["case_id"] for v in vectors},
            {
                "APPROVED",
                "REJECTED_SAFETY_VETO",
                "REJECTED_INVALID_SIGNATURE",
                "REJECTED_INDETERMINATE",
            },
        )

        # 1. Valida em subprocesso isolado com verify_proposal_receipt.py (sem agi_core/arkhe_runtime)
        with tempfile.TemporaryDirectory() as tmpdir:
            for vec in vectors:
                fields = vec["fields"]
                receipt_payload = {
                    "schema_version": "agi-n1-receipt-v1",
                    "approved": vec["expected_approved"],
                    "signature_valid": vec["signature_valid"],
                    "dependency_unavailable": vec["dependency_unavailable"],
                    "evidence_refs_count": vec["evidence_refs_count"],
                    "policy_max_risk_bps": vec["policy_max_risk_bps"],
                    "policy_min_evidence_coverage_bps": vec["policy_min_evidence_coverage_bps"],
                    "chain_id": fields["chain_id"],
                    "gate_address": fields["gate_address"],
                    "proposal_hash": fields["proposal_hash"],
                    "model_id": fields["model_id"],
                    "model_name": fields["model_name"],
                    "model_version": fields["model_version"],
                    "policy_id": fields["policy_id"],
                    "policy_version": fields["policy_version"],
                    "context_hash": fields["context_hash"],
                    "evidence_coverage": fields["evidence_coverage"],
                    "risk_score": fields["risk_score"],
                    "safety_plane_decision": {
                        "approved": fields["safety_approved"],
                        "reason_code": fields["safety_reason_code"],
                        "veto_hash": fields["safety_veto_hash"],
                    },
                    "decision_code": fields["decision_code"],
                    "consent_scope": fields["consent_scope"],
                    "pii_commitment": fields["pii_commitment"],
                    "regulatory_trail_hash": fields["regulatory_trail_hash"],
                    "pinned_model_id": fields["pinned_model_id"],
                    "receipt_hash": vec["expected_receipt_hash"],
                    "event": vec["event"],
                }
                rec_file = Path(tmpdir) / f"{vec['case_id']}.json"
                rec_file.write_text(json.dumps(receipt_payload, indent=2), encoding="utf-8")

                proc = subprocess.run(
                    [
                        sys.executable,
                        str(REPO_ROOT / "scripts" / "verify_proposal_receipt.py"),
                        "--receipt",
                        str(rec_file),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"verify_proposal_receipt falhou em {vec['case_id']}: stdout={proc.stdout}\nstderr={proc.stderr}",
                )
                verdict = json.loads(proc.stdout)
                self.assertTrue(verdict["ok"], msg=f"{vec['case_id']}: {verdict}")
                self.assertEqual(verdict["rederived_receipt_hash"], vec["expected_receipt_hash"])

        # 2. Valida em subprocesso isolado com agi_n1_stages.verifier (sem agi_core.copilot)
        verifier_probe = (
            "import json, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'packages' / 'agi-n1-stages' / 'src')!r})\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'tools' / 'agievm_verifier' / 'src')!r})\n"
            f"sys.path.insert(0, {str(REPO_ROOT / 'scripts')!r})\n"
            "import verify_agi_n1_receipts as runner\n"
            "from agi_n1_stages.verifier import verify_all_stages\n"
            "from agievm_verifier.agi_n1_receipt_canon import (\n"
            "    AGI_N1_RECEIPT_SEALED_TOPIC0,\n"
            "    decode_agi_n1_receipt_sealed_log,\n"
            ")\n"
            f"doc = json.loads(Path({str(golden_path)!r}).read_text(encoding='utf-8'))\n"
            "assert doc['event_topic0'] == AGI_N1_RECEIPT_SEALED_TOPIC0\n"
            "bundle = runner.build_reference_bundle()\n"
            "stage0 = []\n"
            "for vec in doc['vectors']:\n"
            "    f = vec['fields']\n"
            "    decoded = decode_agi_n1_receipt_sealed_log(vec['event'])\n"
            "    assert decoded['receipt_hash'] == vec['expected_receipt_hash']\n"
            "    assert decoded['proposal_hash'] == f['proposal_hash']\n"
            "    assert decoded['model_id'] == f['model_id']\n"
            "    stage0.append({\n"
            "        'chain_id': f['chain_id'],\n"
            "        'gate_address': f['gate_address'],\n"
            "        'proposal_hash': f['proposal_hash'],\n"
            "        'model_id': f['model_id'],\n"
            "        'model_name': f['model_name'],\n"
            "        'model_version': f['model_version'],\n"
            "        'policy_id': f['policy_id'],\n"
            "        'policy_version': f['policy_version'],\n"
            "        'context_hash': f['context_hash'],\n"
            "        'evidence_coverage': f['evidence_coverage'],\n"
            "        'risk_score': f['risk_score'],\n"
            "        'safety_plane_decision': {\n"
            "            'approved': f['safety_approved'],\n"
            "            'reason_code': f['safety_reason_code'],\n"
            "            'veto_hash': f['safety_veto_hash'],\n"
            "        },\n"
            "        'decision_code': f['decision_code'],\n"
            "        'consent_scope': f['consent_scope'],\n"
            "        'pii_commitment': f['pii_commitment'],\n"
            "        'regulatory_trail_hash': f['regulatory_trail_hash'],\n"
            "        'pinned_model_id': f['pinned_model_id'],\n"
            "        'receipt_hash': vec['expected_receipt_hash'],\n"
            "        'signature_valid': vec['signature_valid'],\n"
            "        'signing_digest': vec.get('signing_digest'),\n"
            "        'signature': vec.get('signature'),\n"
            "        'signer': vec.get('signer'),\n"
            "        'signature_scheme': vec.get('signature_scheme'),\n"
            "        'dependency_unavailable': vec['dependency_unavailable'],\n"
            "        'evidence_refs_count': vec['evidence_refs_count'],\n"
            "        'policy_max_risk_bps': vec['policy_max_risk_bps'],\n"
            "        'policy_min_evidence_coverage_bps': vec['policy_min_evidence_coverage_bps'],\n"
            "        'event': vec['event'],\n"
            "    })\n"
            "bundle['stage0_receipts'] = stage0\n"
            "report = verify_all_stages(bundle)\n"
            "import copy\n"
            "bundle_no_event = copy.deepcopy(bundle)\n"
            "for _k in ('event', 'signing_digest', 'signature', 'signer', 'signature_scheme'):\n"
            "    bundle_no_event['stage0_receipts'][0].pop(_k, None)\n"
            "rep_no_event = verify_all_stages(bundle_no_event)\n"
            "bundle_bad_event = copy.deepcopy(bundle)\n"
            "bundle_bad_event['stage0_receipts'][0]['event'] = {\n"
            "    **bundle_bad_event['stage0_receipts'][0]['event'],\n"
            "    'topics': [\n"
            "        bundle_bad_event['stage0_receipts'][0]['event']['topics'][0],\n"
            "        '0x' + 'ff' * 32,\n"
            "        bundle_bad_event['stage0_receipts'][0]['event']['topics'][2],\n"
            "        bundle_bad_event['stage0_receipts'][0]['event']['topics'][3],\n"
            "    ],\n"
            "}\n"
            "rep_bad_event = verify_all_stages(bundle_bad_event)\n"
            "print(json.dumps({\n"
            "    'passed': report.passed,\n"
            "    'stage0_ok': report.stage0_ok,\n"
            "    'errors': list(report.errors),\n"
            "    'no_event_passed': rep_no_event.passed,\n"
            "    'no_event_stage0_ok': rep_no_event.stage0_ok,\n"
            "    'no_event_errors': list(rep_no_event.errors),\n"
            "    'bad_event_passed': rep_bad_event.passed,\n"
            "    'bad_event_stage0_ok': rep_bad_event.stage0_ok,\n"
            "    'bad_event_errors': list(rep_bad_event.errors),\n"
            "    'copilot_loaded': 'agi_core.copilot' in sys.modules,\n"
            "}))\n"
        )
        proc_v = subprocess.run(
            [sys.executable, "-c", verifier_probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc_v.returncode, 0, msg=f"stdout={proc_v.stdout}\nstderr={proc_v.stderr}"
        )
        vres = json.loads(proc_v.stdout)
        self.assertFalse(vres["copilot_loaded"])
        self.assertTrue(vres["stage0_ok"], msg=f"Erros Estágio 0: {vres['errors']}")
        self.assertTrue(vres["passed"], msg=f"Erros verificação: {vres['errors']}")
        # Regressão fail-closed: sem assinatura ECDSA e sem evento AgiN1ReceiptSealed válido -> REJECTED_INVALID_SIGNATURE.
        self.assertFalse(vres["no_event_passed"])
        self.assertFalse(vres["no_event_stage0_ok"])
        self.assertTrue(
            any("REJECTED_INVALID_SIGNATURE" in err for err in vres["no_event_errors"]),
            msg=f"Esperado REJECTED_INVALID_SIGNATURE sem evento selado: {vres['no_event_errors']}",
        )
        self.assertFalse(vres["bad_event_passed"])
        self.assertFalse(vres["bad_event_stage0_ok"])
        self.assertTrue(
            any("REJECTED_INVALID_SIGNATURE" in err for err in vres["bad_event_errors"]),
            msg=f"Esperado REJECTED_INVALID_SIGNATURE com evento adulterado: {vres['bad_event_errors']}",
        )

    def test_n1_orchestrator_handoff_submits_delegated_proposal_without_final_execution(
        self,
    ) -> None:
        """Valida handoff delegado HMAC-SHA256 de `N1AdaptiveOrchestrator` preservando `can_execute_final_action = False`."""
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from agi_n1_stages.orchestrator import N1AdaptiveOrchestrator, N1TicketRequest
        from agi_n1_stages.runtime_client import (
            MAX_DELEGATED_TOKEN_IAT_SKEW_SECS,
            MAX_DELEGATED_TOKEN_TTL_SECS,
            CognitionHandoffRequest,
            CognitionHandoffResponse,
            HttpRuntimeClient,
            RuntimeClientError,
            RuntimeEvidenceEnvelope,
            RuntimeHandoffRejectedError,
            _b64url_encode,
            sign_delegated_runtime_token,
            verify_delegated_runtime_token,
        )

        delegation_key = b"quadratic-agi-n1-delegated-secret-32b"
        now_ts = 1_760_000_000
        expected_record_hash = "ab" * 32
        captured_requests: list[dict[str, object]] = []
        handoff_mode = {"kind": "admitted"}

        class _MockRuntimeHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _verify_auth(self) -> dict[str, object] | None:
                auth = self.headers.get("Authorization", "")
                if not auth.startswith("Bearer "):
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"code":"AUTH_REQUIRED"}')
                    return None
                token = auth[len("Bearer ") :].strip()
                try:
                    return verify_delegated_runtime_token(token, delegation_key)
                except Exception:
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(b'{"code":"AUTH_REQUIRED"}')
                    return None

            def do_POST(self) -> None:  # noqa: N802
                claims = self._verify_auth()
                if claims is None:
                    return
                if self.path != "/v1/cognition/handoff":
                    self.send_response(404)
                    self.end_headers()
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                captured_requests.append(
                    {
                        "path": self.path,
                        "actor": claims["tenant_id"],
                        "body": body,
                        "traceparent": self.headers.get("traceparent"),
                        "tracestate": self.headers.get("tracestate"),
                    }
                )
                mode = handoff_mode["kind"]
                if mode == "quarantined_403":
                    err_body = {
                        "code": "CONTAINMENT_QUARANTINED",
                        "error": "Autorização recusada pelo kernel de contenção.",
                        "message": "Autorização recusada pelo kernel de contenção.",
                        "record_hash": expected_record_hash,
                        "denial_envelope_hash": "cd" * 32,
                        "reason": "missing telemetry attestation",
                    }
                    encoded = json.dumps(err_body).encode("utf-8")
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(encoded)))
                    self.end_headers()
                    self.wfile.write(encoded)
                    return

                resp: dict[str, object] = {
                    "record_hash": expected_record_hash,
                    "worker_digest": expected_record_hash,
                    "execution_id": body["execution_id"],
                    "intent_digest": body["input_digest"],
                    "causal_envelopes": [expected_record_hash],
                }
                if mode == "admitted":
                    resp["status"] = "admitted"
                    resp["containment_decision"] = "ALLOW"
                elif mode == "quarantined_200":
                    resp["status"] = "quarantined"
                    resp["containment_decision"] = "REJECT"
                # mode == "missing_status" omite propositalmente o campo "status"
                encoded = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def do_GET(self) -> None:  # noqa: N802
                claims = self._verify_auth()
                if claims is None:
                    return
                if self.path != f"/v1/evidence/{expected_record_hash}":
                    self.send_response(404)
                    self.end_headers()
                    return
                captured_requests.append(
                    {
                        "path": self.path,
                        "actor": claims["tenant_id"],
                        "traceparent": self.headers.get("traceparent"),
                        "tracestate": self.headers.get("tracestate"),
                    }
                )
                resp = {
                    "record_hash": expected_record_hash,
                    "kind": "CognitiveProposal",
                    "subject": expected_record_hash,
                    "payload_digest": expected_record_hash,
                    "policy_digest": "11" * 32,
                    "causal_parents": ["22" * 32],
                }
                encoded = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        server = ThreadingHTTPServer(("127.0.0.1", 0), _MockRuntimeHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            prop_h = _h("prop-n1-handoff-ep")
            episodes = [
                N1Episode(
                    record_hash=_h(f"rec-handoff-{idx}"),
                    proposal_hash=prop_h,
                    intent_category="redefinicao_acesso",
                    consent_scope="consent-n1-atendimento-v1",
                    mmr_root=_h(f"mmr-{idx}"),
                    evm_tx_hash=_h(f"tx-{idx}"),
                    evm_block_number=4200 + idx,
                    finalized_onchain=True,
                    human_decision=HumanDecision(
                        proposal_hash=prop_h,
                        decision_type="APPROVE",
                        operator_id_hash=_h("op-1"),
                        rationale_hash=_h("rat-1"),
                        decided_at=now_ts - 10,
                        signature_verified=True,
                    ),
                )
                for idx in range(2)
            ]
            reader = InMemoryN1EpisodicReader(episodes, available=True)
            guard = N1SafetyPlaneGuard(max_risk_score_bps=8000)
            guard.register_consent_scope(
                ConsentScopePolicy(
                    consent_scope="consent-n1-atendimento-v1",
                    allowed_actions=frozenset({"N1_TICKET_SUGGESTION"}),
                    allows_pii=False,
                    expires_at=now_ts + 3600,
                    legal_basis_id="LGPD-ART7-V",
                )
            )
            registry = ModelVersionRegistryClient()
            registry.register_model("arkhe-agi-n1", "1.0.0", "0x" + "11" * 20)
            registry.bind_model_weights_hash("arkhe-agi-n1", "1.0.0", "d" * 64)
            registry.pin("arkhe-agi-n1", "1.0.0")
            from agi_n1_stages.model_registry import (
                AacaAlgorithmCardRef,
                AiArtifactPin,
                AibomDocument,
            )
            from agi_n1_stages.telemetry import evaluate_conformal_shift_calibration

            handoff_card = AacaAlgorithmCardRef(
                algorithm_id="A21",
                family="F6",
                invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
                adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
                impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
                problem_class="modelagem_sequencial_autoregressiva",
                inductive_bias="transformer_causal_gqa_qk_norm_rope",
                gate_id="A-G8",
                evidence_digests=("d" * 64,),
            )
            registry.promote(
                "arkhe-agi-n1",
                "1.0.0",
                promotion_bundle=PretrainingPromotionBundle(
                    f1_experiment_hash="1" * 64,
                    isoflop_forecast_id="isoflop-handoff-1.0.0",
                    f2_independent_eval_digest="2" * 64,
                    f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
                    weights_sha256="d" * 64,
                    external_replication_count=1,
                    evidence_metrics={"ood_score": 0.80, "retention_score": 0.97},
                    shard_report_digest="3" * 64,
                    mup_evidence_digest="4" * 64,
                    tokenizer_digest="5" * 64,
                    algorithm_id=handoff_card.algorithm_id,
                    problem_class=handoff_card.problem_class,
                    inductive_bias=handoff_card.inductive_bias,
                    impossibility_bound_kind="PAC",
                    algorithm_card_digest=handoff_card.compute_card_digest(),
                    derived_epistemic_state=handoff_card.derive_epistemic_state(),
                    epistemic_derivation_digest="b" * 64,
                    generalization_hypothesis_digest="c" * 64,
                    generalization_gate_passed=True,
                    training_data_provenance_digest="e" * 64,
                    versioned_data_card_digest="f" * 64,
                    global_agi_validated=False,
                ),
                refutation_clearance=RefutationClearance(
                    prereg_digest="6" * 64,
                    evaluated_criteria=("acal_negative_control_separation",),
                    triggered_count=0,
                ),
                aibom_document=AibomDocument(
                    artifacts=(
                        AiArtifactPin(
                            model_id="arkhe-agi-n1",
                            hf_commit_sha="ab" * 20,
                            weights_sha256="d" * 64,
                            policy_epoch=1,
                            safety_plane_epoch=1,
                            signature_ref="sig://h5-v2/arkhe-agi-n1-handoff",
                        ),
                    ),
                    v0_formal_anchor_digest="e" * 64,
                    signature_ref="sig://h5-v2/aibom-handoff",
                ),
                algorithm_card=handoff_card,
                conformal_shift_report=evaluate_conformal_shift_calibration(
                    predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
                    actual_outcomes=(True, True, True, False, False),
                    calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
                    eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
                    shift_kind="covariate_shift",
                    alpha=0.10,
                    coverage_margin=0.02,
                ),
            )

            runtime_client = HttpRuntimeClient(
                base_url=f"http://127.0.0.1:{port}",
                delegation_key=delegation_key,
                actor="n1-copilot-tenant",
            )
            orchestrator = N1AdaptiveOrchestrator(
                episodic_reader=reader,
                safety_plane=guard,
                model_registry=registry,
                runtime_client=runtime_client,
            )

            ticket = N1TicketRequest(
                ticket_id="ticket-n1-handoff-001",
                intent_category="redefinicao_acesso",
                context_hash=_h("ctx-handoff-001"),
                sanitized_payload="ticket_ref=n1-001;acao=redefinir_acesso",
                action_type="N1_TICKET_SUGGESTION",
                risk_score_bps=1500,
                evidence_coverage_bps=9400,
                pii_exposed=False,
                consent_scope="consent-n1-atendimento-v1",
                baseline_aht_seconds=180.0,
                timestamp=now_ts,
            )

            proposal = orchestrator.propose(ticket)
            self.assertTrue(proposal.approved_for_human_review)
            self.assertEqual(proposal.decision_code, "APPROVED")
            self.assertFalse(proposal.can_execute_final_action)
            self.assertTrue(proposal.requires_human_decision)
            self.assertEqual(proposal.runtime_handoff_record_hash, expected_record_hash)

            evidence = orchestrator.fetch_runtime_evidence(expected_record_hash)
            self.assertEqual(evidence.record_hash, expected_record_hash)
            self.assertEqual(evidence.kind, "CognitiveProposal")

            self.assertEqual(len(captured_requests), 2)
            self.assertEqual(captured_requests[0]["path"], "/v1/cognition/handoff")
            self.assertEqual(captured_requests[0]["actor"], "n1-copilot-tenant")
            self.assertEqual(captured_requests[1]["path"], f"/v1/evidence/{expected_record_hash}")
            self.assertEqual(captured_requests[1]["actor"], "n1-copilot-tenant")

            # Chave delegada inválida deve falhar fechado (REJECTED_INDETERMINATE) e manter can_execute_final_action = False
            bad_client = HttpRuntimeClient(
                base_url=f"http://127.0.0.1:{port}",
                delegation_key=b"wrong-delegation-key",
                actor="n1-copilot-tenant",
            )
            bad_orchestrator = N1AdaptiveOrchestrator(
                episodic_reader=reader,
                safety_plane=guard,
                model_registry=registry,
                runtime_client=bad_client,
            )
            rejected = bad_orchestrator.propose(ticket)
            self.assertFalse(rejected.approved_for_human_review)
            self.assertEqual(rejected.decision_code, "REJECTED_INDETERMINATE")
            self.assertFalse(rejected.can_execute_final_action)
            self.assertTrue(rejected.requires_human_decision)

            # Respostas quarentenadas (HTTP 403, HTTP 200 status="quarantined" e HTTP 200 sem status)
            # nunca podem ser promovidas para APPROVED.
            sample_req = CognitionHandoffRequest(
                module_id="arkhe-agi-n1",
                module_version="1.0.0",
                input_digest=ticket.context_hash,
                output_digest=_h("out-quarantine-check"),
                evidence_refs=(episodes[0].record_hash, episodes[1].record_hash),
                execution_id=ticket.ticket_id,
                confidence_bps=9400,
            )
            for mode in ("quarantined_403", "quarantined_200", "missing_status"):
                handoff_mode["kind"] = mode
                with self.assertRaises(RuntimeHandoffRejectedError) as exc_ctx:
                    runtime_client.submit_cognition_handoff(sample_req)
                self.assertTrue(exc_ctx.exception.quarantined)
                quarantined_proposal = orchestrator.propose(ticket)
                self.assertFalse(
                    quarantined_proposal.approved_for_human_review,
                    msg=f"modo {mode} não pode aprovar proposta",
                )
                self.assertEqual(
                    quarantined_proposal.decision_code,
                    "REJECTED_QUARANTINED",
                    msg=f"modo {mode} deve resultar em REJECTED_QUARANTINED",
                )
                self.assertFalse(quarantined_proposal.can_execute_final_action)
                self.assertTrue(quarantined_proposal.requires_human_decision)

            # Defesa em profundidade: porta customizada devolvendo CognitionHandoffResponse(status="quarantined")
            class _QuarantinedStubPort:
                def submit_cognition_handoff(
                    self,
                    request: CognitionHandoffRequest,
                    *,
                    actor: str | None = None,
                ) -> CognitionHandoffResponse:
                    return CognitionHandoffResponse(
                        status="quarantined",
                        record_hash=expected_record_hash,
                        worker_digest=expected_record_hash,
                        execution_id=request.execution_id,
                    )

                def get_evidence(
                    self,
                    digest: str,
                    *,
                    actor: str | None = None,
                ) -> RuntimeEvidenceEnvelope:
                    return RuntimeEvidenceEnvelope(record_hash=digest, kind="containment-denial")

            stub_orchestrator = N1AdaptiveOrchestrator(
                episodic_reader=reader,
                safety_plane=guard,
                model_registry=registry,
                runtime_client=_QuarantinedStubPort(),
            )
            stub_proposal = stub_orchestrator.propose(ticket)
            self.assertFalse(stub_proposal.approved_for_human_review)
            self.assertEqual(stub_proposal.decision_code, "REJECTED_QUARANTINED")
            self.assertFalse(stub_proposal.can_execute_final_action)

            # Validação estrita de claims em verify_delegated_runtime_token()
            import hmac as _hmac

            def _sign_raw_claims(raw_claims: dict[str, object]) -> str:
                payload_b64 = _b64url_encode(
                    json.dumps(raw_claims, separators=(",", ":"), sort_keys=True).encode("utf-8")
                )
                signing_input = f"v1.{payload_b64}"
                sig = _hmac.new(
                    delegation_key, signing_input.encode("ascii"), hashlib.sha256
                ).digest()
                return f"{signing_input}.{_b64url_encode(sig)}"

            fixed_now = now_ts + 100
            signed_valid_tok = sign_delegated_runtime_token(
                tenant_id="n1-copilot-tenant",
                signing_key=delegation_key,
                issuer="quadratic-agi-n1",
                scope="work:submit evidence:read",
                ttl_secs=60,
                now_unix=fixed_now,
            )
            verified_signed = verify_delegated_runtime_token(
                signed_valid_tok, delegation_key, now_unix=fixed_now + 10
            )
            self.assertEqual(verified_signed["tenant_id"], "n1-copilot-tenant")

            base_claims: dict[str, object] = {
                "tenant_id": "n1-copilot-tenant",
                "iss": "quadratic-agi-n1",
                "aud": "arkhe-runtime",
                "scope": "work:submit evidence:read",
                "iat": now_ts - 5,
                "exp": now_ts + 60,
                "jti": "jti-valid-001",
            }
            valid_tok = _sign_raw_claims(base_claims)
            verified = verify_delegated_runtime_token(valid_tok, delegation_key, now_unix=now_ts)
            self.assertEqual(verified["jti"], "jti-valid-001")

            invalid_cases: list[tuple[str, dict[str, object]]] = [
                ("iss vazio", {**base_claims, "iss": "   "}),
                ("jti vazio", {**base_claims, "jti": "   "}),
                ("scope vazio", {**base_claims, "scope": " \t "}),
                (
                    "TTL excedido (>300s)",
                    {
                        **base_claims,
                        "iat": now_ts,
                        "exp": now_ts + MAX_DELEGATED_TOKEN_TTL_SECS + 1,
                    },
                ),
                (
                    "iat no futuro acima do clock skew",
                    {
                        **base_claims,
                        "iat": now_ts + MAX_DELEGATED_TOKEN_IAT_SKEW_SECS + 1,
                        "exp": now_ts + MAX_DELEGATED_TOKEN_IAT_SKEW_SECS + 61,
                    },
                ),
            ]
            for label, bad_claims in invalid_cases:
                bad_tok = _sign_raw_claims(bad_claims)
                with self.assertRaises(
                    RuntimeClientError, msg=f"token com {label} deve ser rejeitado fail-closed"
                ):
                    verify_delegated_runtime_token(bad_tok, delegation_key, now_unix=now_ts)

            # Propagação W3C traceparent/tracestate em HttpRuntimeClient (explícita, OTel e sanitização)
            import types
            from unittest import mock

            handoff_mode["kind"] = "admitted"
            valid_tp_upper = "00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-01"
            valid_tp_lower = valid_tp_upper.lower()

            runtime_client.submit_cognition_handoff(
                sample_req,
                traceparent=valid_tp_upper,
                tracestate="arkhe=n1-handoff",
            )
            self.assertEqual(captured_requests[-1]["traceparent"], valid_tp_lower)
            self.assertEqual(captured_requests[-1]["tracestate"], "arkhe=n1-handoff")

            runtime_client.get_evidence(
                expected_record_hash,
                traceparent=valid_tp_lower,
            )
            self.assertEqual(captured_requests[-1]["traceparent"], valid_tp_lower)
            self.assertIsNone(captured_requests[-1]["tracestate"])

            status_code, _ = runtime_client.request_json_with_status(
                method="GET",
                path=f"/v1/evidence/{expected_record_hash}",
                traceparent=valid_tp_lower,
                tracestate="arkhe=n1-status",
            )
            self.assertEqual(status_code, 200)
            self.assertEqual(captured_requests[-1]["traceparent"], valid_tp_lower)
            self.assertEqual(captured_requests[-1]["tracestate"], "arkhe=n1-status")

            for malformed_tp in (
                "not-a-valid-traceparent",
                "00-" + "0" * 32 + "-00f067aa0ba902b7-01",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-" + "0" * 16 + "-01",
                "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                f"{valid_tp_lower}\r\nX-Injected: 1",
            ):
                runtime_client.get_evidence(
                    expected_record_hash,
                    traceparent=malformed_tp,
                    tracestate="arkhe=should-not-pass",
                )
                self.assertIsNone(
                    captured_requests[-1]["traceparent"],
                    msg=f"traceparent malformado não deve ser propagado: {malformed_tp!r}",
                )
                self.assertIsNone(captured_requests[-1]["tracestate"])

            otel_tp = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
            fake_propagate = types.SimpleNamespace(
                inject=lambda carrier: carrier.update(
                    {"traceparent": otel_tp, "tracestate": "arkhe=otel-ctx"}
                )
            )
            fake_otel = types.SimpleNamespace(propagate=fake_propagate)
            with mock.patch.dict(
                sys.modules,
                {"opentelemetry": fake_otel, "opentelemetry.propagate": fake_propagate},
            ):
                runtime_client.get_evidence(expected_record_hash)
            self.assertEqual(captured_requests[-1]["traceparent"], otel_tp)
            self.assertEqual(captured_requests[-1]["tracestate"], "arkhe=otel-ctx")
        finally:
            server.shutdown()
            server.server_close()

    def test_http_runtime_client_and_n1_orchestrator_fail_closed_on_ssrf_redirects_and_oversized_body(
        self,
    ) -> None:
        """Valida endurecimento fail-closed de `HttpRuntimeClient` e `N1AdaptiveOrchestrator` contra SSRF, redirect 302 e corpo acima do teto."""
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from agi_n1_stages.orchestrator import N1AdaptiveOrchestrator, N1TicketRequest
        from agi_n1_stages.runtime_client import (
            DEFAULT_MAX_ERROR_BYTES,
            DEFAULT_MAX_RESPONSE_BYTES,
            CognitionHandoffRequest,
            HttpRuntimeClient,
            RuntimeClientError,
        )

        self.assertGreater(DEFAULT_MAX_RESPONSE_BYTES, 0)
        self.assertGreater(DEFAULT_MAX_ERROR_BYTES, 0)

        delegation_key = b"quadratic-agi-n1-ssrf-test-secret-32b"

        # 1) Validação SSRF / HTTPS obrigatório para hosts não-loopback, credenciais, IMDSv4/IMDSv6, RFC1918/CGNAT/ULA e DNS rebinding.
        import socket
        import urllib.request
        from unittest import mock

        from agi_core import runtime_client as core_runtime_client

        rejected_urls = [
            "http://runtime.example.com",
            "http://169.254.169.254",
            "https://169.254.169.254",
            "http://[::ffff:169.254.169.254]",
            "http://[fd00:ec2::254]",
            "https://[fd00:ec2::254]",
            "http://10.0.0.1",
            "https://10.0.0.1:8080",
            "https://100.64.0.1:8080",
            "https://172.16.0.5:8080",
            "https://192.168.1.10:8080",
            "https://[fc00::1]:8080",
            "https://[::ffff:10.0.0.1]:8080",
            "https://user:pass@runtime.example.com",
            "http://metadata.google.internal",
            "http://0.0.0.0:8080",
            "file:///etc/passwd",
        ]
        for bad_url in rejected_urls:
            with self.assertRaises(
                RuntimeClientError,
                msg=f"URL insegura/SSRF deveria falhar fechado em HttpRuntimeClient: {bad_url}",
            ):
                HttpRuntimeClient(base_url=bad_url, delegation_key=delegation_key)
            with self.assertRaises(
                RuntimeClientError,
                msg=f"URL insegura/SSRF deveria falhar fechado em _validate_outbound_request_url: {bad_url}",
            ):
                core_runtime_client._validate_outbound_request_url(bad_url)

        # Mesmo com allow_insecure_http=True, IMDS/RFC1918/CGNAT/ULA e credenciais embutidas continuam bloqueados.
        for still_blocked in (
            "http://169.254.169.254",
            "http://[::ffff:169.254.169.254]",
            "http://[fd00:ec2::254]",
            "https://[fd00:ec2::254]",
            "http://10.0.0.1:8080",
            "http://100.64.0.1:8080",
            "http://172.16.0.5:8080",
            "http://192.168.1.10:8080",
            "http://[fc00::1]:8080",
            "http://user:pass@runtime.example.com",
        ):
            with self.assertRaises(
                RuntimeClientError,
                msg=f"URL proibida não pode ser liberada por allow_insecure_http=True: {still_blocked}",
            ):
                HttpRuntimeClient(
                    base_url=still_blocked,
                    delegation_key=delegation_key,
                    allow_insecure_http=True,
                )

        # allow_private_ips=True libera RFC1918 explícito, mas nunca libera IMDSv4/IMDSv6.
        private_client = HttpRuntimeClient(
            base_url="https://10.0.0.1:8080",
            delegation_key=delegation_key,
            allow_private_ips=True,
        )
        self.assertEqual(private_client.base_url, "https://10.0.0.1:8080")
        self.assertEqual(
            core_runtime_client._validate_outbound_request_url(
                "https://10.0.0.1:8080/v1/evidence",
                allow_private_ips=True,
            ),
            "https://10.0.0.1:8080/v1/evidence",
        )
        for imds_url in ("https://169.254.169.254", "https://[fd00:ec2::254]"):
            with self.assertRaises(RuntimeClientError):
                HttpRuntimeClient(
                    base_url=imds_url,
                    delegation_key=delegation_key,
                    allow_private_ips=True,
                )
            with self.assertRaises(RuntimeClientError):
                core_runtime_client._validate_outbound_request_url(
                    imds_url,
                    allow_private_ips=True,
                )

        # resolve_dns=True bloqueia DNS rebinding para IMDS/privado/CGNAT/ULA/loopback e permite localhost/público.
        dns_map = {
            "rebind-imds4.example": [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
            ],
            "rebind-imds6.example": [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd00:ec2::254", 443, 0, 0))
            ],
            "rebind-rfc1918.example": [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))
            ],
            "rebind-cgnat.example": [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("100.64.0.1", 443))
            ],
            "rebind-ula.example": [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fc00::1", 443, 0, 0))
            ],
            "rebind-loopback.example": [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))
            ],
            "localhost": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8080))],
            "public-runtime.example": [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
            ],
        }

        def _fake_getaddrinfo(
            host: str, port: int, *args: object, **kwargs: object
        ) -> list[object]:
            del port, args, kwargs
            if host in dns_map:
                return dns_map[host]  # type: ignore[return-value]
            raise socket.gaierror(f"unknown host {host}")

        with mock.patch("socket.getaddrinfo", side_effect=_fake_getaddrinfo):
            for rebind_host in (
                "rebind-imds4.example",
                "rebind-imds6.example",
                "rebind-rfc1918.example",
                "rebind-cgnat.example",
                "rebind-ula.example",
                "rebind-loopback.example",
            ):
                with self.assertRaises(RuntimeClientError):
                    HttpRuntimeClient(
                        base_url=f"https://{rebind_host}",
                        delegation_key=delegation_key,
                        resolve_dns=True,
                    )
                with self.assertRaises(RuntimeClientError):
                    core_runtime_client._validate_outbound_request_url(
                        f"https://{rebind_host}/v1/cognition/handoff",
                        resolve_dns=True,
                    )
            self.assertEqual(
                HttpRuntimeClient(
                    base_url="http://localhost:8080",
                    delegation_key=delegation_key,
                    resolve_dns=True,
                ).base_url,
                "http://localhost:8080",
            )
            self.assertEqual(
                core_runtime_client._validate_outbound_request_url(
                    "https://public-runtime.example/v1/cognition/handoff",
                    resolve_dns=True,
                ),
                "https://public-runtime.example/v1/cognition/handoff",
            )

        # _NO_REDIRECT_OPENER deve usar ProxyHandler({}) explícito (sem herdar HTTP_PROXY/HTTPS_PROXY do ambiente).
        proxy_handlers = [
            handler
            for handler in core_runtime_client._NO_REDIRECT_OPENER.handlers
            if isinstance(handler, urllib.request.ProxyHandler)
        ]
        self.assertTrue(
            all(handler.proxies == {} for handler in proxy_handlers),
            msg=f"_NO_REDIRECT_OPENER herdou proxy de ambiente: {[h.proxies for h in proxy_handlers]}",
        )
        proxy_probe_env = dict(os.environ)
        proxy_probe_env["HTTP_PROXY"] = "http://127.0.0.1:1"
        proxy_probe_env["HTTPS_PROXY"] = "http://127.0.0.1:1"
        proxy_probe_env["ALL_PROXY"] = "http://127.0.0.1:1"
        proxy_probe_env["NO_PROXY"] = ""
        proxy_probe_env["no_proxy"] = ""
        proxy_probe = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys, urllib.request; "
                    f"sys.path.insert(0, {str(REPO_ROOT / 'packages' / 'agi-core' / 'src')!r}); "
                    "from agi_core import runtime_client as rc; "
                    "phs = [h for h in rc._NO_REDIRECT_OPENER.handlers if isinstance(h, urllib.request.ProxyHandler)]; "
                    "assert all(h.proxies == {} for h in phs), [h.proxies for h in phs]"
                ),
            ],
            env=proxy_probe_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proxy_probe.returncode,
            0,
            msg=f"_NO_REDIRECT_OPENER herdou proxy de ambiente no startup: {proxy_probe.stderr}",
        )

        # allow_insecure_http=True libera apenas host remoto http:// não-metadata sem credenciais.
        explicit_http_client = HttpRuntimeClient(
            base_url="http://runtime.example.com:8080",
            delegation_key=delegation_key,
            allow_insecure_http=True,
        )
        self.assertEqual(explicit_http_client.base_url, "http://runtime.example.com:8080")

        # 2) Servidor local simulando redirect 302, resposta 200 acima do teto e HTTPError acima do teto.
        mode = {"kind": "redirect_302"}
        redirect_target_hits: list[str] = []

        class _HardeningRuntimeHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                redirect_target_hits.append(self.path)
                body = json.dumps({"status": "admitted", "record_hash": "ab" * 32}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if mode["kind"] == "redirect_302":
                    self.send_response(302)
                    self.send_header("Location", "/redirected-secret-target")
                    self.end_headers()
                    return
                if mode["kind"] == "oversized_200":
                    oversized = json.dumps(
                        {"status": "admitted", "record_hash": "ab" * 32, "pad": "x" * 1024}
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(oversized)))
                    self.end_headers()
                    self.wfile.write(oversized)
                    return
                if mode["kind"] == "oversized_500":
                    oversized_err = ("E" * 1024).encode("utf-8")
                    self.send_response(500)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(oversized_err)))
                    self.end_headers()
                    self.wfile.write(oversized_err)
                    return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _HardeningRuntimeHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            now_ts = 1_760_000_000
            prop_h = _h("prop-n1-ssrf-ep")
            episodes = [
                N1Episode(
                    record_hash=_h(f"rec-ssrf-{idx}"),
                    proposal_hash=prop_h,
                    intent_category="redefinicao_acesso",
                    consent_scope="consent-n1-atendimento-v1",
                    mmr_root=_h(f"mmr-ssrf-{idx}"),
                    evm_tx_hash=_h(f"tx-ssrf-{idx}"),
                    evm_block_number=4300 + idx,
                    finalized_onchain=True,
                    human_decision=HumanDecision(
                        proposal_hash=prop_h,
                        decision_type="APPROVE",
                        operator_id_hash=_h("op-ssrf"),
                        rationale_hash=_h("rat-ssrf"),
                        decided_at=now_ts - 10,
                        signature_verified=True,
                    ),
                )
                for idx in range(2)
            ]
            reader = InMemoryN1EpisodicReader(episodes, available=True)
            guard = N1SafetyPlaneGuard(max_risk_score_bps=8000)
            guard.register_consent_scope(
                ConsentScopePolicy(
                    consent_scope="consent-n1-atendimento-v1",
                    allowed_actions=frozenset({"N1_TICKET_SUGGESTION"}),
                    allows_pii=False,
                    expires_at=now_ts + 3600,
                    legal_basis_id="LGPD-ART7-V",
                )
            )
            registry = ModelVersionRegistryClient()
            registry.register_model("arkhe-agi-n1", "1.0.0", "0x" + "11" * 20)
            registry.bind_model_weights_hash("arkhe-agi-n1", "1.0.0", "d" * 64)
            registry.pin("arkhe-agi-n1", "1.0.0")
            from agi_n1_stages.model_registry import (
                AacaAlgorithmCardRef,
                AiArtifactPin,
                AibomDocument,
            )
            from agi_n1_stages.telemetry import evaluate_conformal_shift_calibration

            ssrf_card = AacaAlgorithmCardRef(
                algorithm_id="A21",
                family="F6",
                invariant_derivation="Atenção causal GQA com QK-Norm/RoPE e estabilidade em sequência longa.",
                adversarial_mechanism_removed="remocao_qk_norm_colapso_atencao_sequencia_longa",
                impossibility_bound="PAC: generalização em sequência longa condicionada a memória limitada",
                problem_class="modelagem_sequencial_autoregressiva",
                inductive_bias="transformer_causal_gqa_qk_norm_rope",
                gate_id="A-G8",
                evidence_digests=("d" * 64,),
            )
            registry.promote(
                "arkhe-agi-n1",
                "1.0.0",
                promotion_bundle=PretrainingPromotionBundle(
                    f1_experiment_hash="1" * 64,
                    isoflop_forecast_id="isoflop-ssrf-1.0.0",
                    f2_independent_eval_digest="2" * 64,
                    f6_assurance_verdict=APPROVED_F6_ASSURANCE_VERDICT,
                    weights_sha256="d" * 64,
                    external_replication_count=1,
                    evidence_metrics={"ood_score": 0.80, "retention_score": 0.97},
                    shard_report_digest="3" * 64,
                    mup_evidence_digest="4" * 64,
                    tokenizer_digest="5" * 64,
                    algorithm_id=ssrf_card.algorithm_id,
                    problem_class=ssrf_card.problem_class,
                    inductive_bias=ssrf_card.inductive_bias,
                    impossibility_bound_kind="PAC",
                    algorithm_card_digest=ssrf_card.compute_card_digest(),
                    derived_epistemic_state=ssrf_card.derive_epistemic_state(),
                    epistemic_derivation_digest="b" * 64,
                    generalization_hypothesis_digest="c" * 64,
                    generalization_gate_passed=True,
                    training_data_provenance_digest="e" * 64,
                    versioned_data_card_digest="f" * 64,
                    global_agi_validated=False,
                ),
                refutation_clearance=RefutationClearance(
                    prereg_digest="6" * 64,
                    evaluated_criteria=("acal_negative_control_separation",),
                    triggered_count=0,
                ),
                aibom_document=AibomDocument(
                    artifacts=(
                        AiArtifactPin(
                            model_id="arkhe-agi-n1",
                            hf_commit_sha="ab" * 20,
                            weights_sha256="d" * 64,
                            policy_epoch=1,
                            safety_plane_epoch=1,
                            signature_ref="sig://h5-v2/arkhe-agi-n1-ssrf",
                        ),
                    ),
                    v0_formal_anchor_digest="e" * 64,
                    signature_ref="sig://h5-v2/aibom-ssrf",
                ),
                algorithm_card=ssrf_card,
                conformal_shift_report=evaluate_conformal_shift_calibration(
                    predicted_confidences=(0.95, 0.92, 0.90, 0.08, 0.05),
                    actual_outcomes=(True, True, True, False, False),
                    calibration_scores=(0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30),
                    eval_scores=(0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.24, 0.27, 0.29),
                    shift_kind="covariate_shift",
                    alpha=0.10,
                    coverage_margin=0.02,
                ),
            )
            ticket = N1TicketRequest(
                ticket_id="ticket-n1-ssrf-001",
                intent_category="redefinicao_acesso",
                context_hash=_h("ctx-ssrf-001"),
                sanitized_payload="ticket_ref=n1-ssrf;acao=redefinir_acesso",
                action_type="N1_TICKET_SUGGESTION",
                risk_score_bps=1500,
                evidence_coverage_bps=9400,
                pii_exposed=False,
                consent_scope="consent-n1-atendimento-v1",
                baseline_aht_seconds=180.0,
                timestamp=now_ts,
            )
            sample_req = CognitionHandoffRequest(
                module_id="arkhe-agi-n1",
                module_version="1.0.0",
                input_digest=ticket.context_hash,
                output_digest=_h("out-ssrf-check"),
                evidence_refs=(episodes[0].record_hash, episodes[1].record_hash),
                execution_id=ticket.ticket_id,
                confidence_bps=9400,
            )

            runtime_client = HttpRuntimeClient(
                base_url=f"http://127.0.0.1:{port}",
                delegation_key=delegation_key,
                actor="n1-copilot-tenant",
                max_response_bytes=256,
                max_error_bytes=256,
            )
            orchestrator = N1AdaptiveOrchestrator(
                episodic_reader=reader,
                safety_plane=guard,
                model_registry=registry,
                runtime_client=runtime_client,
            )

            # 2a) Redirect 302 nunca pode ser seguido; cliente levanta RuntimeClientError e orquestrador falha fechado.
            mode["kind"] = "redirect_302"
            with self.assertRaisesRegex(RuntimeClientError, "redirecionamento HTTP bloqueado"):
                runtime_client.submit_cognition_handoff(sample_req)
            self.assertEqual(redirect_target_hits, [])

            redirect_proposal = orchestrator.propose(ticket)
            self.assertFalse(redirect_proposal.approved_for_human_review)
            self.assertEqual(redirect_proposal.decision_code, "REJECTED_INDETERMINATE")
            self.assertFalse(redirect_proposal.can_execute_final_action)
            self.assertEqual(redirect_target_hits, [])

            # 2b) Corpo 200 acima de max_response_bytes falha fechado.
            mode["kind"] = "oversized_200"
            with self.assertRaisesRegex(RuntimeClientError, "limite"):
                runtime_client.submit_cognition_handoff(sample_req)
            oversized_proposal = orchestrator.propose(ticket)
            self.assertFalse(oversized_proposal.approved_for_human_review)
            self.assertEqual(oversized_proposal.decision_code, "REJECTED_INDETERMINATE")
            self.assertFalse(oversized_proposal.can_execute_final_action)

            # 2c) Corpo HTTPError acima de max_error_bytes falha fechado.
            mode["kind"] = "oversized_500"
            with self.assertRaisesRegex(RuntimeClientError, "limite"):
                runtime_client.submit_cognition_handoff(sample_req)

            # 2d) request_json_with_status também bloqueia redirect 302 e corpo acima do teto.
            mode["kind"] = "redirect_302"
            with self.assertRaisesRegex(RuntimeClientError, "redirecionamento HTTP bloqueado"):
                runtime_client.request_json_with_status(method="POST", path="/v1/cognition/handoff")
            mode["kind"] = "oversized_200"
            with self.assertRaisesRegex(RuntimeClientError, "limite"):
                runtime_client.request_json_with_status(method="POST", path="/v1/cognition/handoff")
        finally:
            server.shutdown()
            server.server_close()

    def test_stage2_calibration_verifier_contract_and_isolation(self) -> None:
        """Valida contrato da interface `CalibrationVerdict` e `verify_stage2_calibration_report` sem importar copilot."""
        probe = (
            "import inspect, json, sys; "
            f"sys.path.insert(0, {str(REPO_ROOT / 'packages' / 'agi-n1-stages' / 'src')!r}); "
            f"sys.path.insert(0, {str(REPO_ROOT / 'tools' / 'agievm_verifier' / 'src')!r}); "
            "from agi_n1_stages.telemetry import CALIBRATION_STATUS_REJECTED, CalibrationVerdict; "
            "from agi_n1_stages.verifier import verify_stage2_calibration_report; "
            "assert 'agi_core.copilot' not in sys.modules; "
            "params = list(inspect.signature(verify_stage2_calibration_report).parameters.keys()); "
            "verdict = verify_stage2_calibration_report([], [], 0.08, 0.16, 0.05); "
            "assert isinstance(verdict, CalibrationVerdict); "
            "assert 'agi_core.copilot' not in sys.modules; "
            "print(json.dumps({"
            "'params': params[:5], "
            "'passed': verdict.passed, "
            "'decision_code': verdict.decision_code, "
            "'expected_rejected': CALIBRATION_STATUS_REJECTED, "
            "'copilot_isolated': verdict.copilot_isolated, "
            "'copilot_loaded': 'agi_core.copilot' in sys.modules"
            "}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")
        res = json.loads(proc.stdout)
        self.assertEqual(
            res["params"],
            ["episodes", "baseline_episodes", "max_ece", "max_brier", "min_delta"],
        )
        self.assertFalse(res["passed"])
        self.assertEqual(res["decision_code"], res["expected_rejected"])
        self.assertTrue(res["copilot_isolated"])
        self.assertFalse(res["copilot_loaded"])


def test_independent_verifier_rejects_uncalibrated_or_reactive_tied_batch() -> None:
    """Valida re-derivação independente de calibração ACAL em 5 seeds com isolamento total de `agi_core.copilot`.

    Cobre:
    1. Aprovação do lote adaptativo (ECE <= 0.08, Brier <= 0.16, delta reativo >= 0.05 em 5 seeds).
    2. Rejeição fail-closed (`REJECTED_CALIBRATION_FAILED`) do controle negativo mimético,
       mesmo quando métricas auto-relatadas falsas (`ece: 0.0`, `brier_score: 0.0`) são injetadas.
    3. Rejeição fail-closed (`REJECTED_CALIBRATION_FAILED`) de lote empatado com baseline reativo.
    4. Rejeição fail-closed quando há menos de 5 seeds ou valores malformados/NaN.
    """
    from agi_n1_stages.orchestrator import run_stage2_multi_seed_calibration_simulation

    sim = run_stage2_multi_seed_calibration_simulation(num_tickets_per_seed=100)
    assert len(sim.seeds) == 5
    for seed, summary in sim.telemetry_by_seed.items():
        assert summary.escalation_in_target_band, f"Seed {seed} fora da faixa de escalonamento"
        assert summary.aht_target_met, f"Seed {seed} abaixo da meta de AHT"
        assert len(summary.calibration_evidence_sha256) == 64

    payload = sim.to_serializable_dict()

    probe_code = """
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path("packages/agi-n1-stages/src").resolve()))
sys.path.insert(0, str(Path("tools/agievm_verifier/src").resolve()))

from agi_n1_stages.verifier import verify_stage2_calibration_report

assert "agi_core.copilot" not in sys.modules

data = json.loads(sys.stdin.read())
adaptive = data["adaptive_episodes"]
baseline = data["reactive_baseline_episodes"]
mimetic = data["mimetic_negative_control_episodes"]

# 1. Lote adaptativo calibrado em 5 seeds -> APPROVED
v_adaptive = verify_stage2_calibration_report(
    adaptive, baseline, max_ece=0.08, max_brier=0.16, min_delta=0.05
)

# 2. Controle negativo mimético com auto-relato adulterado -> REJECTED_CALIBRATION_FAILED
spoofed_mimetic = copy.deepcopy(mimetic)
for ep in spoofed_mimetic:
    ep["ece"] = 0.0
    ep["brier_score"] = 0.0
    ep["calibrated"] = True
    ep["decision_code"] = "APPROVED"
v_mimetic = verify_stage2_calibration_report(
    spoofed_mimetic, baseline, max_ece=0.08, max_brier=0.16, min_delta=0.05
)

# 3. Empate com baseline reativo -> REJECTED_CALIBRATION_FAILED
v_tied = verify_stage2_calibration_report(
    copy.deepcopy(baseline), baseline, max_ece=0.08, max_brier=0.16, min_delta=0.05
)

# 4. Menos de 5 seeds pareadas -> REJECTED_CALIBRATION_FAILED
three_seeds = set(data["seeds"][:3])
v_few_seeds = verify_stage2_calibration_report(
    [ep for ep in adaptive if ep["seed"] in three_seeds],
    [ep for ep in baseline if ep["seed"] in three_seeds],
    max_ece=0.08,
    max_brier=0.16,
    min_delta=0.05,
)

# 5. Confiança fora do intervalo [0, 1] -> REJECTED_CALIBRATION_FAILED
malformed = copy.deepcopy(adaptive)
malformed[0]["predicted_confidence"] = 1.42
v_malformed = verify_stage2_calibration_report(
    malformed, baseline, max_ece=0.08, max_brier=0.16, min_delta=0.05
)

assert "agi_core.copilot" not in sys.modules

def _pack(v):
    return {
        "passed": v.passed,
        "decision_code": v.decision_code,
        "ece": v.ece,
        "brier_score": v.brier_score,
        "baseline_brier_score": v.baseline_brier_score,
        "reactive_delta": v.reactive_delta,
        "seed_count": v.seed_count,
        "per_seed_deltas": v.per_seed_deltas,
        "error_uncertainty_correlation": v.error_uncertainty_correlation,
        "copilot_isolated": v.copilot_isolated,
        "errors": list(v.errors),
    }

print(json.dumps({
    "adaptive": _pack(v_adaptive),
    "mimetic": _pack(v_mimetic),
    "tied": _pack(v_tied),
    "few_seeds": _pack(v_few_seeds),
    "malformed": _pack(v_malformed),
    "copilot_loaded": "agi_core.copilot" in sys.modules,
}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=str(REPO_ROOT),
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    res = json.loads(proc.stdout)

    assert res["copilot_loaded"] is False

    # 1. Adaptativo aprovado com separação multi-seed real
    adapt = res["adaptive"]
    assert adapt["passed"] is True, f"Lote adaptativo deveria passar: {adapt}"
    assert adapt["decision_code"] == "APPROVED"
    assert adapt["copilot_isolated"] is True
    assert adapt["seed_count"] == 5
    assert adapt["ece"] <= 0.08
    assert adapt["brier_score"] <= 0.16
    assert adapt["reactive_delta"] >= 0.05
    assert adapt["error_uncertainty_correlation"] > 0.0
    assert all(delta > 0.0 for delta in adapt["per_seed_deltas"].values())

    # 2. Controle negativo mimético rejeitado fail-closed apesar de auto-relato forjado
    mim = res["mimetic"]
    assert mim["passed"] is False, f"Controle negativo mimético deve falhar: {mim}"
    assert mim["decision_code"] == "REJECTED_CALIBRATION_FAILED"
    assert mim["copilot_isolated"] is True
    assert mim["ece"] > 0.08
    assert mim["brier_score"] > 0.16

    # 3. Empate com baseline reativo rejeitado fail-closed
    tied = res["tied"]
    assert tied["passed"] is False, f"Empate com baseline reativo deve falhar: {tied}"
    assert tied["decision_code"] == "REJECTED_CALIBRATION_FAILED"
    assert tied["reactive_delta"] == 0.0

    # 4. Menos de 5 seeds rejeitado fail-closed
    few = res["few_seeds"]
    assert few["passed"] is False
    assert few["decision_code"] == "REJECTED_CALIBRATION_FAILED"
    assert few["seed_count"] == 3

    # 5. Dados malformados rejeitados fail-closed
    mal = res["malformed"]
    assert mal["passed"] is False
    assert mal["decision_code"] == "REJECTED_CALIBRATION_FAILED"


@pytest.mark.parametrize("seed", [7, 42, 101, 2026])
def test_stage2_acal_calibration_and_reactive_baseline_dissociation(seed: int) -> None:
    """Valida calibração ACAL (Brier/ECE), correlação erro-incerteza e superioridade sobre baseline reativo."""
    from agi_n1_stages.orchestrator import (
        run_reactive_baseline_simulation,
        run_stage2_simulation,
    )
    from agi_n1_stages.telemetry import MAX_BRIER_SCORE, MAX_ECE

    adaptive = run_stage2_simulation(num_tickets=200, seed=seed)
    reactive = run_reactive_baseline_simulation(num_tickets=200, seed=seed)
    summary = adaptive.telemetry

    assert summary.brier_score <= MAX_BRIER_SCORE, (
        f"seed={seed}: brier_score={summary.brier_score} acima de {MAX_BRIER_SCORE}"
    )
    assert summary.ece <= MAX_ECE, f"seed={seed}: ece={summary.ece} acima de {MAX_ECE}"
    assert summary.calibration_gate_passed is True
    assert summary.uncertainty_error_correlation > 0.0, (
        f"seed={seed}: correlação incerteza-erro deve ser positiva, obtido {summary.uncertainty_error_correlation}"
    )
    assert summary.reactive_baseline_error_rate > 0.0
    assert summary.adaptive_vs_reactive_error_delta > 0.0, (
        f"seed={seed}: delta de erro adaptativo vs reativo deve ser positivo, obtido {summary.adaptive_vs_reactive_error_delta}"
    )
    assert summary.reactive_baseline_aht_delta > 0.0, (
        f"seed={seed}: delta de AHT adaptativo vs reativo deve ser positivo, obtido {summary.reactive_baseline_aht_delta}"
    )
    assert summary.avg_assisted_aht_seconds < reactive.telemetry.avg_assisted_aht_seconds
    assert summary.brier_score < reactive.telemetry.brier_score
    assert summary.ece < reactive.telemetry.ece
    for prop in adaptive.proposals:
        assert prop.can_execute_final_action is False
        assert prop.requires_human_decision is True
        assert 0.0 <= prop.predicted_confidence <= 1.0
        assert 0.0 <= prop.predicted_uncertainty <= 1.0


@pytest.mark.parametrize("seed", [7, 42, 101, 2026])
def test_stage2_anti_mimicry_negative_control_fails_calibration_gate(seed: int) -> None:
    """Refutação ACAL: controle negativo superconfiante (0.99 fixo) deve violar os gates de ECE e Brier."""
    from agi_n1_stages.orchestrator import (
        run_anti_mimicry_negative_control,
        run_stage2_simulation,
    )
    from agi_n1_stages.telemetry import MAX_BRIER_SCORE, MAX_ECE

    adaptive = run_stage2_simulation(num_tickets=200, seed=seed)
    negative = run_anti_mimicry_negative_control(num_tickets=200, seed=seed, fixed_confidence=0.99)

    assert adaptive.telemetry.calibration_gate_passed is True
    assert negative.telemetry.calibration_gate_passed is False
    assert negative.telemetry.brier_score > MAX_BRIER_SCORE, (
        f"seed={seed}: controle negativo mimético deveria violar brier_score > {MAX_BRIER_SCORE}, "
        f"obtido {negative.telemetry.brier_score}"
    )
    assert negative.telemetry.ece > MAX_ECE, (
        f"seed={seed}: controle negativo mimético deveria violar ece > {MAX_ECE}, "
        f"obtido {negative.telemetry.ece}"
    )
    assert negative.telemetry.uncertainty_error_correlation <= 0.0
    assert adaptive.telemetry.brier_score < negative.telemetry.brier_score
    assert adaptive.telemetry.ece < negative.telemetry.ece


def test_compute_calibration_metrics_contract_and_fail_closed() -> None:
    """Valida o contrato puro de `compute_calibration_metrics` e rejeições fail-closed."""
    from agi_n1_stages.telemetry import MAX_BRIER_SCORE, MAX_ECE, compute_calibration_metrics

    calibrated = compute_calibration_metrics(
        predicted_confidences=[0.95, 0.92, 0.90, 0.08, 0.05],
        actual_outcomes=[True, True, True, False, False],
        n_bins=5,
    )
    assert calibrated.brier_score <= MAX_BRIER_SCORE
    assert calibrated.ece <= MAX_ECE
    assert calibrated.uncertainty_error_correlation > 0.5
    assert calibrated.passes_calibration_gate is True

    mimic = compute_calibration_metrics(
        predicted_confidences=[0.99, 0.99, 0.99, 0.99, 0.99],
        actual_outcomes=[True, True, False, True, False],
        n_bins=5,
    )
    assert mimic.brier_score > MAX_BRIER_SCORE
    assert mimic.ece > MAX_ECE
    assert mimic.uncertainty_error_correlation == 0.0
    assert mimic.passes_calibration_gate is False

    with pytest.raises(ValueError):
        compute_calibration_metrics([], [])
    with pytest.raises(ValueError):
        compute_calibration_metrics([0.8], [True, False])
    with pytest.raises(ValueError):
        compute_calibration_metrics([1.2], [True])
    with pytest.raises(ValueError):
        compute_calibration_metrics([0.8], [True], n_bins=0)


def test_stage2_rejects_nan_negative_aht_and_omitted_acal() -> None:
    """Teste consumidor fail-closed: rejeita AHT NaN/inf/negativo/bool e omissão de episódios ACAL em verify_stage2_bundle."""
    probe_code = """
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path("packages/agi-n1-stages/src").resolve()))
sys.path.insert(0, str(Path("tools/agievm_verifier/src").resolve()))
sys.path.insert(0, str(Path("scripts").resolve()))

from agi_n1_stages.verifier import (
    STAGE2_ERR_INVALID_AHT,
    STAGE2_ERR_MISSING_ACAL_EPISODES,
    verify_stage2_bundle,
)
from verify_agi_n1_receipts import build_reference_bundle

assert "agi_core.copilot" not in sys.modules

base_stage2 = build_reference_bundle()["stage2_telemetry"]
ok_errors = verify_stage2_bundle(base_stage2)

cases = {}

# 1. baseline_aht_seconds = NaN
b_nan_base = copy.deepcopy(base_stage2)
b_nan_base["records"][0]["baseline_aht_seconds"] = float("nan")
cases["nan_baseline"] = verify_stage2_bundle(b_nan_base)

# 2. assisted_aht_seconds = NaN
b_nan_assist = copy.deepcopy(base_stage2)
b_nan_assist["records"][0]["assisted_aht_seconds"] = float("nan")
cases["nan_assisted"] = verify_stage2_bundle(b_nan_assist)

# 3. baseline_aht_seconds = +inf
b_inf_base = copy.deepcopy(base_stage2)
b_inf_base["records"][0]["baseline_aht_seconds"] = float("inf")
cases["inf_baseline"] = verify_stage2_bundle(b_inf_base)

# 4. assisted_aht_seconds negativo (inflaria redução de AHT)
b_neg_assist = copy.deepcopy(base_stage2)
b_neg_assist["records"][0]["assisted_aht_seconds"] = -120.0
cases["neg_assisted"] = verify_stage2_bundle(b_neg_assist)

# 5. baseline_aht_seconds <= 0 e booleano
b_zero_base = copy.deepcopy(base_stage2)
b_zero_base["records"][0]["baseline_aht_seconds"] = 0.0
cases["zero_baseline"] = verify_stage2_bundle(b_zero_base)

b_bool_base = copy.deepcopy(base_stage2)
b_bool_base["records"][0]["baseline_aht_seconds"] = True
cases["bool_baseline"] = verify_stage2_bundle(b_bool_base)

# 6. Omissão total de calibration_episodes e baseline_episodes (era opt-in)
b_omitted = copy.deepcopy(base_stage2)
b_omitted.pop("calibration_episodes", None)
b_omitted.pop("baseline_episodes", None)
cases["omitted_acal"] = verify_stage2_bundle(b_omitted)

# 7. Listas vazias de episódios ACAL
b_empty_acal = copy.deepcopy(base_stage2)
b_empty_acal["calibration_episodes"] = []
cases["empty_acal"] = verify_stage2_bundle(b_empty_acal)

assert "agi_core.copilot" not in sys.modules
print(json.dumps({
    "ok_errors": ok_errors,
    "cases": cases,
    "err_invalid_aht": STAGE2_ERR_INVALID_AHT,
    "err_missing_acal": STAGE2_ERR_MISSING_ACAL_EPISODES,
    "copilot_loaded": "agi_core.copilot" in sys.modules,
}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    res = json.loads(proc.stdout)
    assert res["copilot_loaded"] is False
    assert res["ok_errors"] == [], (
        f"Bundle de referência Stage 2 deveria passar: {res['ok_errors']}"
    )

    err_aht = res["err_invalid_aht"]
    err_acal = res["err_missing_acal"]
    for key in (
        "nan_baseline",
        "nan_assisted",
        "inf_baseline",
        "neg_assisted",
        "zero_baseline",
        "bool_baseline",
    ):
        errs = res["cases"][key]
        assert errs, f"Caso {key} deveria falhar em modo fail-closed"
        assert any(err_aht in e for e in errs), f"Caso {key} sem {err_aht}: {errs}"

    for key in ("omitted_acal", "empty_acal"):
        errs = res["cases"][key]
        assert errs, f"Caso {key} deveria falhar sem episódios ACAL obrigatórios"
        assert any(err_acal in e for e in errs), f"Caso {key} sem {err_acal}: {errs}"


def test_stage2_calibration_rejects_duplicate_dummy_receipts_and_zero_correlation() -> None:
    """Teste consumidor fail-closed: rejeita receipt_hash dummy/zero/duplicado, desbalanceamento e correlação nula."""
    probe_code = """
import copy
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path("packages/agi-n1-stages/src").resolve()))
sys.path.insert(0, str(Path("tools/agievm_verifier/src").resolve()))
sys.path.insert(0, str(Path("scripts").resolve()))

from agi_n1_stages.verifier import (
    STAGE2_ERR_DUPLICATE_RECEIPT_HASH,
    STAGE2_ERR_INVALID_RECEIPT_HASH,
    STAGE2_ERR_NON_POSITIVE_CORRELATION,
    STAGE2_ERR_SAMPLE_IMBALANCE,
    verify_stage2_bundle,
    verify_stage2_calibration_report,
)
from verify_agi_n1_receipts import build_reference_bundle

assert "agi_core.copilot" not in sys.modules

base_stage2 = build_reference_bundle()["stage2_telemetry"]

# 1. receipt_hash="dummy" rejeitado
b_dummy = copy.deepcopy(base_stage2)
b_dummy["calibration_episodes"][0]["receipt_hash"] = "dummy"
dummy_errors = verify_stage2_bundle(b_dummy)

# 2. receipt_hash todo-zero rejeitado
b_zero = copy.deepcopy(base_stage2)
b_zero["calibration_episodes"][0]["receipt_hash"] = "0x" + "00" * 32
zero_errors = verify_stage2_bundle(b_zero)

# 3. receipt_hash duplicado (inclusive variando prefixo 0x e maiúsculas)
b_dup = copy.deepcopy(base_stage2)
orig_hash = b_dup["calibration_episodes"][0]["receipt_hash"]
b_dup["calibration_episodes"][1]["receipt_hash"] = orig_hash[2:].upper()
dup_errors = verify_stage2_bundle(b_dup)

# 4. Desbalanceamento de amostras entre adaptativo e baseline (40 vs 10 -> razão 4.0 > 2.0)
b_imbal = copy.deepcopy(base_stage2)
first_seed = b_imbal["baseline_episodes"][0]["seed"]
kept_base = []
seed_kept = 0
for ep in b_imbal["baseline_episodes"]:
    if ep["seed"] == first_seed:
        if seed_kept < 10:
            kept_base.append(ep)
            seed_kept += 1
    else:
        kept_base.append(ep)
b_imbal["baseline_episodes"] = kept_base
imbal_errors = verify_stage2_bundle(b_imbal)

# 5. Correlação erro-incerteza == 0.0 (confiança constante 0.90 com 90% de acerto -> ECE=0, Brier=0.09)
const_adapt = []
const_base = []
for seed in (101, 202, 303, 404, 505):
    for i in range(20):
        h_a = "0x" + hashlib.sha256(f"const-adapt-{seed}-{i}".encode()).hexdigest()
        h_b = "0x" + hashlib.sha256(f"const-base-{seed}-{i}".encode()).hexdigest()
        const_adapt.append({
            "seed": seed,
            "predicted_confidence": 0.90,
            "observed_correct": i < 18,
            "receipt_hash": h_a,
        })
        const_base.append({
            "seed": seed,
            "predicted_confidence": 0.90,
            "observed_correct": i < 10,
            "receipt_hash": h_b,
        })
verdict_zero_corr = verify_stage2_calibration_report(const_adapt, const_base)
b_zero_corr = copy.deepcopy(base_stage2)
b_zero_corr["calibration_episodes"] = const_adapt
b_zero_corr["baseline_episodes"] = const_base
zero_corr_bundle_errors = verify_stage2_bundle(b_zero_corr)

assert "agi_core.copilot" not in sys.modules
print(json.dumps({
    "dummy_errors": dummy_errors,
    "zero_errors": zero_errors,
    "dup_errors": dup_errors,
    "imbal_errors": imbal_errors,
    "zero_corr_passed": verdict_zero_corr.passed,
    "zero_corr_value": verdict_zero_corr.error_uncertainty_correlation,
    "zero_corr_errors": list(verdict_zero_corr.errors),
    "zero_corr_bundle_errors": zero_corr_bundle_errors,
    "codes": {
        "invalid_rh": STAGE2_ERR_INVALID_RECEIPT_HASH,
        "dup_rh": STAGE2_ERR_DUPLICATE_RECEIPT_HASH,
        "imbal": STAGE2_ERR_SAMPLE_IMBALANCE,
        "non_pos_corr": STAGE2_ERR_NON_POSITIVE_CORRELATION,
    },
    "copilot_loaded": "agi_core.copilot" in sys.modules,
}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe_code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    res = json.loads(proc.stdout)
    assert res["copilot_loaded"] is False
    codes = res["codes"]

    assert any(codes["invalid_rh"] in e for e in res["dummy_errors"]), res["dummy_errors"]
    assert any(codes["invalid_rh"] in e for e in res["zero_errors"]), res["zero_errors"]
    assert any(codes["dup_rh"] in e for e in res["dup_errors"]), res["dup_errors"]
    assert any(codes["imbal"] in e for e in res["imbal_errors"]), res["imbal_errors"]
    assert res["zero_corr_passed"] is False
    assert res["zero_corr_value"] == 0.0
    assert any(codes["non_pos_corr"] in e for e in res["zero_corr_errors"]), res["zero_corr_errors"]
    assert any(codes["non_pos_corr"] in e for e in res["zero_corr_bundle_errors"]), res[
        "zero_corr_bundle_errors"
    ]


def test_m6_rejects_invalid_retention_days_and_executes_lgpd_sweep(tmp_path: Path) -> None:
    """Teste de consumidor M6: rejeita retention_days/disposal_action inválidos e executa varredura LGPD."""
    from agi_n1_stages.compliance import (
        DEFAULT_COMPLIANCE_DIR,
        MAX_RETENTION_DAYS,
        RetentionSweepReport,
    )
    from agi_n1_stages.governance.pii_guard import detect_raw_pii_markers
    from agi_n1_stages.governance.retention import (
        RetentionEngine,
        execute_retention_sweep,
        load_retention_policies,
    )

    assert "agi_core.copilot" not in sys.modules

    # 1. Validação contratual: copiar artefatos M6 e injetar valores inválidos de retention_days e disposal_action.
    matrix_src = DEFAULT_COMPLIANCE_DIR / "matriz-rastreabilidade-m6.json"
    registry_src = DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json"
    base_registry = json.loads(registry_src.read_text(encoding="utf-8"))

    def _validate_mutated_registry(
        mutated_registry: dict[str, object],
    ) -> tuple[bool, tuple[str, ...]]:
        case_dir = (
            tmp_path
            / f"case-{hashlib.sha256(json.dumps(mutated_registry, sort_keys=True).encode()).hexdigest()[:12]}"
        )
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / "matriz-rastreabilidade-m6.json").write_text(
            matrix_src.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        (case_dir / "registro-base-legal-finalidade.json").write_text(
            json.dumps(mutated_registry, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        rep = validate_m6_compliance(compliance_dir=case_dir)
        return rep.passed, rep.errors

    # retention_days inválidos: 0, negativo, > 1825, bool, string, ausente, float
    for bad_days in (0, -30, MAX_RETENTION_DAYS + 1, True, "365", None, 365.5):
        mutated = json.loads(json.dumps(base_registry))
        if bad_days is None:
            mutated["processing_activities"][0].pop("retention_days", None)
        else:
            mutated["processing_activities"][0]["retention_days"] = bad_days
        passed, errs = _validate_mutated_registry(mutated)
        assert passed is False, f"retention_days={bad_days!r} deveria ser rejeitado"
        assert any("retention_days" in e for e in errs), f"Erro sem menção a retention_days: {errs}"

    # disposal_action inválidos: ausente, vazio, ação não permitida, tipo inválido
    for bad_action in (None, "", "delete", "keep_forever", 123):
        mutated = json.loads(json.dumps(base_registry))
        if bad_action is None:
            mutated["processing_activities"][0].pop("disposal_action", None)
        else:
            mutated["processing_activities"][0]["disposal_action"] = bad_action
        passed, errs = _validate_mutated_registry(mutated)
        assert passed is False, f"disposal_action={bad_action!r} deveria ser rejeitado"
        assert any("disposal_action" in e for e in errs), (
            f"Erro sem menção a disposal_action: {errs}"
        )

    # 2. Execução do motor de retenção LGPD sobre o registro canônico.
    policies, expected_policy_sha256 = load_retention_policies()
    assert set(policies.keys()) == {
        "N1-ATENDIMENTO-ASSISTIDO",
        "N1-AUDITORIA-CONFORMIDADE",
        "N1-DADOS-SENSIVEIS-CONSENTIMENTO",
    }
    assert len(expected_policy_sha256) == 64

    records = [
        # Ainda válido (< 365 dias)
        {
            "record_id": "rec-active-01",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2026-06-01T12:00:00Z",
            "payload": "Atendimento em aberto sem expiração",
        },
        # Expirado (> 365 dias) -> anonymize via pii_guard.py
        {
            "record_id": "rec-expired-anon-02",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2024-01-10T00:00:00Z",
            "payload": "Cliente CPF 123.456.789-01 e email cliente@exemplo.com.br telefone 1198765-4321",
            "nested": {"secret": "Contém SENHA_BANCO 123456"},
        },
        # Expirado (> 180 dias) -> purge
        {
            "record_id": "rec-expired-purge-03",
            "activity_id": "N1-DADOS-SENSIVEIS-CONSENTIMENTO",
            "created_at": "2025-01-01T00:00:00Z",
            "payload": "Dados sensíveis expirados para expurgo total",
        },
        # Expirado (> 1825 dias) -> crypto_shred
        {
            "record_id": "rec-expired-shred-04",
            "activity_id": "N1-AUDITORIA-CONFORMIDADE",
            "created_at": "2020-01-01T00:00:00Z",
            "payload": "Trilha de auditoria antiga CPF 987.654.321-00",
        },
    ]

    resulting_records, report = execute_retention_sweep(
        records,
        now="2026-12-21T00:00:00Z",
    )

    assert isinstance(report, RetentionSweepReport)
    assert report.evaluated_count == 4
    assert report.retained_count == 1
    assert report.anonymized_count == 1
    assert report.purged_count == 1
    assert report.crypto_shredded_count == 1
    assert report.policy_sha256 == expected_policy_sha256
    assert report.swept_at == "2026-12-21T00:00:00Z"
    assert len(report.report_sha256) == 64

    by_id = {rec["record_id"]: rec for rec in resulting_records}
    assert set(by_id.keys()) == {"rec-active-01", "rec-expired-anon-02", "rec-expired-shred-04"}
    assert "rec-expired-purge-03" not in by_id

    # Registro ativo preservado intacto
    assert by_id["rec-active-01"]["payload"] == "Atendimento em aberto sem expiração"
    assert "retention_status" not in by_id["rec-active-01"]

    # Registro anonimizado sem PII residual (reutilizando pii_guard.py)
    anon_rec = by_id["rec-expired-anon-02"]
    assert anon_rec["retention_status"] == "anonymized"
    assert "[CPF_SANITIZADO]" in anon_rec["payload"]
    assert "[EMAIL_SANITIZADO]" in anon_rec["payload"]
    assert "[TELEFONE_SANITIZADO]" in anon_rec["payload"]
    assert anon_rec["nested"]["secret"] == "[ANONIMIZADO_FAIL_CLOSED]"
    assert detect_raw_pii_markers(json.dumps(anon_rec, ensure_ascii=False)) == {}
    assert anon_rec["pii_commitment"].startswith("0x")

    # Registro crypto_shred substituído por tombstone determinístico sem payload/PII
    shred_rec = by_id["rec-expired-shred-04"]
    assert shred_rec["retention_status"] == "crypto_shredded"
    assert "payload" not in shred_rec
    assert shred_rec["shred_commitment"].startswith("0x")
    assert detect_raw_pii_markers(json.dumps(shred_rec, ensure_ascii=False)) == {}

    # 3. Falha fechada em atividade desconhecida ou created_at inválido
    engine = RetentionEngine.from_registry()
    with pytest.raises(ValueError, match="activity_id"):
        engine.sweep(
            [
                {
                    "record_id": "x",
                    "activity_id": "ATIVIDADE-INEXISTENTE",
                    "created_at": "2025-01-01T00:00:00Z",
                }
            ],
            now="2026-12-21T00:00:00Z",
        )
    with pytest.raises(ValueError, match="created_at"):
        engine.sweep(
            [
                {
                    "record_id": "x",
                    "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
                    "created_at": "data-invalida",
                }
            ],
            now="2026-12-21T00:00:00Z",
        )

    assert "agi_core.copilot" not in sys.modules


def test_stage2_telemetry_connects_eval_run_record_and_optional_mlflow_http() -> None:
    """Valida acoplamento opcional de `compute_stage2_telemetry` ao contrato `EvalRunRecord` e MLflow HTTP."""
    import threading
    import urllib.parse
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from typing import Any

    from agi_n1_stages.telemetry import (
        EVAL_RUN_RECORD_SCHEMA_VERSION,
        Stage2TelemetryTracker,
        TicketTelemetryRecord,
        compute_stage2_telemetry,
    )

    records = [
        TicketTelemetryRecord(
            ticket_id=f"TKT-{idx:03d}",
            mode="assisted" if idx % 5 != 0 else "escalated",
            escalated=(idx % 5 == 0),
            baseline_aht_seconds=300.0,
            assisted_aht_seconds=180.0,
            receipt_hash="0x" + f"{idx + 1:064x}",
            predicted_confidence=0.90 if idx % 4 != 0 else 0.30,
            predicted_uncertainty=0.10 if idx % 4 != 0 else 0.70,
            outcome_correct=(idx % 4 != 0),
        )
        for idx in range(10)
    ]

    # 1. Caminho via tracker estrutural (compatível com ExperimentTracker / EvalRunRecord)
    logged_records: list[dict[str, Any]] = []

    class _RecordingTracker:
        def log_run(self, record: Any) -> str:
            logged_records.append(dict(record))
            return "a" * 64

        def evaluate_drift(self, record: Any, envelope: Any) -> Any:
            class _Verdict:
                passed = record["metrics"]["embedding_drift_psi"] <= envelope["max_psi"]
                reasons = () if passed else ("embedding_drift_psi_exceeds_envelope",)

            return _Verdict()

    tracker = _RecordingTracker()
    assert isinstance(tracker, Stage2TelemetryTracker)

    summary = compute_stage2_telemetry(
        records,
        tracker=tracker,
        drift_envelope={"max_psi": 0.50},
        run_id="stage2-eval-run-001",
        commit_sha="a" * 40,
        recorded_at=1_760_300_000,
    )
    assert len(logged_records) == 1
    payload = logged_records[0]
    assert payload["schema_version"] == EVAL_RUN_RECORD_SCHEMA_VERSION
    assert payload["run_id"] == "stage2-eval-run-001"
    assert payload["commit_sha"] == "a" * 40
    assert payload["artifact_digests"]["summary_sha256"] == summary.summary_sha256
    assert payload["metrics"]["brier_score"] == summary.brier_score
    assert payload["metrics"]["ece"] == summary.ece

    # Regressão de drift -> falha fechada
    with pytest.raises(ValueError, match="DriftEnvelope violado"):
        compute_stage2_telemetry(
            records,
            tracker=tracker,
            drift_envelope={"max_psi": -0.01},
            run_id="stage2-eval-run-002",
            commit_sha="a" * 40,
            recorded_at=1_760_300_001,
        )

    # 2. Caminho opcional MLflow HTTP REST 2.0
    mlflow_state: dict[str, Any] = {"runs": {}, "seq": 0}

    class _MlflowHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/2.0/mlflow/experiments/get-by-name":
                self._send(404, {"error_code": "RESOURCE_DOES_NOT_EXIST"})
                return
            self._send(404, {})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/api/2.0/mlflow/experiments/create":
                self._send(200, {"experiment_id": "exp-1"})
                return
            if parsed.path == "/api/2.0/mlflow/runs/create":
                mlflow_state["seq"] += 1
                rid = f"mlflow-run-{mlflow_state['seq']}"
                mlflow_state["runs"][rid] = {"status": "RUNNING", "params": [], "metrics": []}
                self._send(200, {"run": {"info": {"run_id": rid}}})
                return
            if parsed.path == "/api/2.0/mlflow/runs/log-batch":
                run = mlflow_state["runs"][body["run_id"]]
                run["params"].extend(body.get("params", []))
                run["metrics"].extend(body.get("metrics", []))
                self._send(200, {})
                return
            if parsed.path == "/api/2.0/mlflow/runs/update":
                mlflow_state["runs"][body["run_id"]]["status"] = body["status"]
                self._send(200, {})
                return
            self._send(404, {})

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _MlflowHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = httpd.server_address
        compute_stage2_telemetry(
            records,
            mlflow_tracking_uri=f"http://{host}:{port}",
            run_id="stage2-mlflow-http-001",
            commit_sha="b" * 40,
            recorded_at=1_760_300_002,
        )
        assert "mlflow-run-1" in mlflow_state["runs"]
        run_data = mlflow_state["runs"]["mlflow-run-1"]
        assert run_data["status"] == "FINISHED"
        logged_metric_keys = {m["key"] for m in run_data["metrics"]}
        assert {"brier_score", "ece", "escalation_rate_pct", "aht_reduction_pct"}.issubset(
            logged_metric_keys
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5.0)


def test_m6_retention_sweep_cli_enforces_registry_disposal(tmp_path: Path) -> None:
    """Valida que scripts/run_m6_retention_sweep.py aplica descarte/anonimização e emite recibo determinístico."""
    import os
    import subprocess

    from agi_n1_stages.governance.pii_guard import detect_raw_pii_markers

    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "scripts" / "run_m6_retention_sweep.py"
    registry_path = repo_root / "docs" / "compliance" / "m6" / "registro-base-legal-finalidade.json"

    fixture_records = [
        # Ativo (dentro de 365 dias) -> retained
        {
            "record_id": "cli-active-01",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2026-10-01T00:00:00Z",
            "payload": "Atendimento em aberto sem expiração",
        },
        # Expirado (> 365 dias) -> anonymize
        {
            "record_id": "cli-expired-anon-02",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2024-01-10T00:00:00Z",
            "payload": "Cliente CPF 123.456.789-01 e email cliente@exemplo.com.br",
        },
        # Expirado (> 180 dias) -> purge
        {
            "record_id": "cli-expired-purge-03",
            "activity_id": "N1-DADOS-SENSIVEIS-CONSENTIMENTO",
            "created_at": "2025-01-01T00:00:00Z",
            "payload": "Dados sensíveis expirados para expurgo integral",
        },
        # Expirado (> 1825 dias) -> crypto_shred
        {
            "record_id": "cli-expired-shred-04",
            "activity_id": "N1-AUDITORIA-CONFORMIDADE",
            "created_at": "2020-01-01T00:00:00Z",
            "payload": "Trilha antiga CPF 987.654.321-00",
        },
    ]

    input_jsonl = tmp_path / "records.jsonl"
    output_jsonl = tmp_path / "swept.jsonl"
    receipt_json = tmp_path / "receipt.json"
    input_jsonl.write_text(
        "\n".join(json.dumps(rec, ensure_ascii=False) for rec in fixture_records) + "\n",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "packages" / "agi-n1-stages" / "src")

    cmd = [
        sys.executable,
        str(script_path),
        "--input",
        str(input_jsonl),
        "--output",
        str(output_jsonl),
        "--receipt",
        str(receipt_json),
        "--registry",
        str(registry_path),
        "--now",
        "2026-12-21T00:00:00Z",
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"CLI falhou (rc={proc.returncode}): stderr={proc.stderr}"

    stdout_receipt = json.loads(proc.stdout)
    file_receipt = json.loads(receipt_json.read_text(encoding="utf-8"))
    assert stdout_receipt == file_receipt
    assert stdout_receipt["schema_version"] == "1.0.0"
    assert stdout_receipt["milestone"] == "M6"
    assert stdout_receipt["status"] == "OK"
    assert stdout_receipt["evaluated_count"] == 4
    assert stdout_receipt["retained_count"] == 1
    assert stdout_receipt["anonymized_count"] == 1
    assert stdout_receipt["purged_count"] == 1
    assert stdout_receipt["crypto_shredded_count"] == 1
    assert stdout_receipt["swept_at"] == "2026-12-21T00:00:00Z"
    assert len(stdout_receipt["policy_sha256"]) == 64
    assert len(stdout_receipt["report_sha256"]) == 64
    assert len(stdout_receipt["output_records_sha256"]) == 64

    output_lines = [
        json.loads(line)
        for line in output_jsonl.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    by_id = {rec["record_id"]: rec for rec in output_lines}
    assert set(by_id.keys()) == {
        "cli-active-01",
        "cli-expired-anon-02",
        "cli-expired-shred-04",
    }
    assert "cli-expired-purge-03" not in by_id
    assert by_id["cli-expired-anon-02"]["retention_status"] == "anonymized"
    assert (
        detect_raw_pii_markers(json.dumps(by_id["cli-expired-anon-02"], ensure_ascii=False)) == {}
    )
    assert by_id["cli-expired-shred-04"]["retention_status"] == "crypto_shredded"
    assert "payload" not in by_id["cli-expired-shred-04"]

    # Execução repetida com mesmo --now deve produzir recibo idêntico (determinismo).
    proc_repeat = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert proc_repeat.returncode == 0
    assert json.loads(proc_repeat.stdout) == stdout_receipt

    # Falha fechada: activity_id desconhecido deve retornar código diferente de zero.
    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text(
        json.dumps(
            {
                "record_id": "bad-01",
                "activity_id": "ATIVIDADE-INEXISTENTE",
                "created_at": "2025-01-01T00:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    bad_proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(bad_jsonl),
            "--registry",
            str(registry_path),
            "--now",
            "2026-12-21T00:00:00Z",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_proc.returncode != 0
    assert "FAIL_CLOSED" in bad_proc.stderr or "activity_id" in bad_proc.stderr


def test_m6_retention_sweep_cli_streams_ndjson_and_parquet_batches(tmp_path: Path) -> None:
    """Valida streaming por lotes (--batch-size 2) e suporte colunar Parquet/Arrow no CLI M6."""
    import importlib.metadata
    import os
    import subprocess
    import tomllib

    import pyarrow as pa
    import pyarrow.parquet as pq
    from agi_n1_stages.governance.pii_guard import detect_raw_pii_markers
    from agi_n1_stages.governance.retention import (
        execute_retention_sweep,
        iter_retention_sweep_batches,
    )

    assert "agi_core.copilot" not in sys.modules

    repo_root = Path(__file__).resolve().parents[1]

    # Contrato de empacotamento: extra `parquet` deve declarar `pyarrow` sem inchar dependências base.
    stages_pyproject = tomllib.loads(
        (repo_root / "packages" / "agi-n1-stages" / "pyproject.toml").read_text(encoding="utf-8")
    )
    base_deps = stages_pyproject["project"].get("dependencies", [])
    assert not any(dep.lower().startswith("pyarrow") for dep in base_deps), (
        f"Pacote base agi-n1-stages não deve exigir pyarrow diretamente: {base_deps!r}"
    )
    opt_deps = stages_pyproject["project"].get("optional-dependencies", {})
    assert "parquet" in opt_deps, (
        "Extra obrigatório 'parquet' ausente em agi-n1-stages/pyproject.toml"
    )
    assert any(dep.lower().startswith("pyarrow") for dep in opt_deps["parquet"]), (
        f"Extra 'parquet' de agi-n1-stages deve declarar pyarrow: {opt_deps['parquet']!r}"
    )
    assert any(dep.lower().startswith("pyarrow") for dep in opt_deps.get("dev", [])), (
        f"Extra 'dev' de agi-n1-stages deve declarar pyarrow: {opt_deps.get('dev', [])!r}"
    )

    stages_dist = importlib.metadata.distribution("agi-n1-stages")
    provides_extras = stages_dist.metadata.get_all("Provides-Extra") or []
    assert "parquet" in provides_extras, (
        f"Metadados instalados de agi-n1-stages devem expor extra 'parquet': {provides_extras!r}"
    )
    requires_dist = stages_dist.requires or []
    assert any(
        req.lower().startswith("pyarrow") and "extra ==" in req and "parquet" in req
        for req in requires_dist
    ), (
        f"Metadados instalados de agi-n1-stages devem vincular pyarrow ao extra 'parquet': {requires_dist!r}"
    )

    script_path = repo_root / "scripts" / "run_m6_retention_sweep.py"
    registry_path = repo_root / "docs" / "compliance" / "m6" / "registro-base-legal-finalidade.json"
    now_iso = "2026-12-21T00:00:00Z"

    fixture_records = [
        # Lote 1: ativo + expirado para anonimização
        {
            "record_id": "stream-active-01",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2026-10-01T00:00:00Z",
            "payload": "Atendimento em aberto lote 1",
        },
        {
            "record_id": "stream-expired-anon-02",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2024-01-10T00:00:00Z",
            "payload": "Cliente CPF 123.456.789-01 e email cliente@exemplo.com.br",
        },
        # Lote 2: expirado para expurgo + expirado para crypto_shred
        {
            "record_id": "stream-expired-purge-03",
            "activity_id": "N1-DADOS-SENSIVEIS-CONSENTIMENTO",
            "created_at": "2025-01-01T00:00:00Z",
            "payload": "Dados sensíveis expirados para expurgo",
        },
        {
            "record_id": "stream-expired-shred-04",
            "activity_id": "N1-AUDITORIA-CONFORMIDADE",
            "created_at": "2020-01-01T00:00:00Z",
            "payload": "Trilha antiga CPF 987.654.321-00",
        },
        # Lote 3: ativo + expirado para anonimização
        {
            "record_id": "stream-active-05",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2026-11-15T00:00:00Z",
            "payload": "Atendimento ativo lote 3",
        },
        {
            "record_id": "stream-expired-anon-06",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2023-06-01T00:00:00Z",
            "payload": "Contato telefone 1198765-4321",
        },
    ]

    # 1. Contrato de streaming em biblioteca: 6 registros com batch_size=2 -> 3 lotes.
    batches = list(
        iter_retention_sweep_batches(
            fixture_records,
            batch_size=2,
            registry_path=registry_path,
            now=now_iso,
        )
    )
    assert len(batches) == 3
    assert [b.batch_index for b in batches] == [0, 1, 2]
    assert [b.evaluated_count for b in batches] == [2, 2, 2]
    full_records, full_report = execute_retention_sweep(
        fixture_records,
        registry_path=registry_path,
        now=now_iso,
    )
    streamed_records = [rec for b in batches for rec in b.records]
    assert streamed_records == full_records
    assert batches[-1].cumulative_report == full_report

    # 2. Preparar entradas NDJSON, Parquet e JSON array legado com os mesmos registros.
    input_ndjson = tmp_path / "records.ndjson"
    input_ndjson.write_text(
        "\n".join(json.dumps(rec, ensure_ascii=False) for rec in fixture_records) + "\n",
        encoding="utf-8",
    )

    input_parquet = tmp_path / "records.parquet"
    pq.write_table(pa.Table.from_pylist(fixture_records), input_parquet)

    input_json = tmp_path / "records.json"
    input_json.write_text(
        json.dumps(fixture_records, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "packages" / "agi-n1-stages" / "src")

    # 3. CLI streaming NDJSON -> NDJSON com --batch-size 2.
    out_ndjson = tmp_path / "swept.ndjson"
    proc_ndjson = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(input_ndjson),
            "--output",
            str(out_ndjson),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
            "--batch-size",
            "2",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ndjson.returncode == 0, f"NDJSON CLI falhou: {proc_ndjson.stderr}"
    receipt_ndjson = json.loads(proc_ndjson.stdout)
    assert receipt_ndjson["input_format"] == "jsonl"
    assert receipt_ndjson["output_format"] == "jsonl"
    assert receipt_ndjson["batch_size"] == 2
    assert receipt_ndjson["evaluated_count"] == 6
    assert receipt_ndjson["retained_count"] == 2
    assert receipt_ndjson["anonymized_count"] == 2
    assert receipt_ndjson["purged_count"] == 1
    assert receipt_ndjson["crypto_shredded_count"] == 1

    # 4. CLI streaming Parquet -> Parquet com --batch-size 2.
    out_parquet = tmp_path / "swept.parquet"
    proc_parquet = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(input_parquet),
            "--output",
            str(out_parquet),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
            "--batch-size",
            "2",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_parquet.returncode == 0, f"Parquet CLI falhou: {proc_parquet.stderr}"
    receipt_parquet = json.loads(proc_parquet.stdout)
    assert receipt_parquet["input_format"] == "parquet"
    assert receipt_parquet["output_format"] == "parquet"
    assert receipt_parquet["batch_size"] == 2
    assert receipt_parquet["evaluated_count"] == 6
    assert receipt_parquet["retained_count"] == 2
    assert receipt_parquet["anonymized_count"] == 2
    assert receipt_parquet["purged_count"] == 1
    assert receipt_parquet["crypto_shredded_count"] == 1

    # Determinismo estrito: mesmo conjunto lógico deve produzir SHA-256 idêntico entre NDJSON e Parquet.
    assert receipt_parquet["output_records_sha256"] == receipt_ndjson["output_records_sha256"]
    assert receipt_parquet["report_sha256"] == receipt_ndjson["report_sha256"]

    # Validar schema Arrow e conteúdo do Parquet de saída.
    out_table = pq.read_table(out_parquet)
    expected_columns = [
        "record_id",
        "activity_id",
        "created_at",
        "payload",
        "retention_status",
        "anonymized_at",
        "pii_commitment",
        "shredded_at",
        "shred_commitment",
        "extra_json",
    ]
    assert out_table.schema.names == expected_columns
    assert out_table.num_rows == 5
    rows_by_id = {row["record_id"]: row for row in out_table.to_pylist()}
    assert "stream-expired-purge-03" not in rows_by_id
    assert rows_by_id["stream-active-01"]["retention_status"] is None
    assert rows_by_id["stream-expired-anon-02"]["retention_status"] == "anonymized"
    assert detect_raw_pii_markers(rows_by_id["stream-expired-anon-02"]["payload"] or "") == {}
    assert rows_by_id["stream-expired-anon-06"]["retention_status"] == "anonymized"
    assert detect_raw_pii_markers(rows_by_id["stream-expired-anon-06"]["payload"] or "") == {}
    assert rows_by_id["stream-expired-shred-04"]["retention_status"] == "crypto_shredded"
    assert rows_by_id["stream-expired-shred-04"]["payload"] is None
    assert (rows_by_id["stream-expired-shred-04"]["shred_commitment"] or "").startswith("0x")

    # 5. Compatibilidade com --input JSON array legado + batch-size diferente (4096) -> mesmo SHA-256.
    out_json = tmp_path / "swept.json"
    proc_json = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(input_json),
            "--output",
            str(out_json),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
            "--batch-size",
            "4096",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_json.returncode == 0, f"JSON legado CLI falhou: {proc_json.stderr}"
    receipt_json_legacy = json.loads(proc_json.stdout)
    assert receipt_json_legacy["input_format"] == "json"
    assert receipt_json_legacy["output_format"] == "json"
    assert receipt_json_legacy["output_records_sha256"] == receipt_ndjson["output_records_sha256"]
    assert len(json.loads(out_json.read_text(encoding="utf-8"))) == 5

    # 6. Casos negativos fail-closed: schema Parquet inválido e --batch-size inválido.
    bad_schema_parquet = tmp_path / "bad_schema.parquet"
    pq.write_table(
        pa.Table.from_pylist([{"record_id": "x", "created_at": "2026-01-01T00:00:00Z"}]),
        bad_schema_parquet,
    )
    proc_bad_schema = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(bad_schema_parquet),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_schema.returncode != 0
    assert "FAIL_CLOSED" in proc_bad_schema.stderr
    assert "activity_id" in proc_bad_schema.stderr

    bad_type_parquet = tmp_path / "bad_type.parquet"
    pq.write_table(
        pa.Table.from_pylist([{"activity_id": 123, "created_at": "2026-01-01T00:00:00Z"}]),
        bad_type_parquet,
    )
    proc_bad_type = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(bad_type_parquet),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_type.returncode != 0
    assert "FAIL_CLOSED" in proc_bad_type.stderr

    proc_bad_batch = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(input_ndjson),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
            "--batch-size",
            "0",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_batch.returncode != 0
    assert "FAIL_CLOSED" in proc_bad_batch.stderr


def test_m6_retention_sweep_cli_streams_ndjson_without_full_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida que o CLI M6 processa NDJSON em streaming por lotes sem chamar Path.read_text."""
    import importlib.util

    from agi_n1_stages.governance.retention import RetentionEngine

    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "scripts" / "run_m6_retention_sweep.py"
    registry_path = repo_root / "docs" / "compliance" / "m6" / "registro-base-legal-finalidade.json"

    spec = importlib.util.spec_from_file_location("run_m6_retention_sweep_cli", script_path)
    assert spec is not None and spec.loader is not None
    cli_module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = cli_module
    spec.loader.exec_module(cli_module)

    fixture_records = [
        {
            "record_id": "stream-active-01",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2026-10-01T00:00:00Z",
            "payload": "Atendimento ativo 01",
        },
        {
            "record_id": "stream-anon-02",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2024-01-10T00:00:00Z",
            "payload": "Cliente CPF 123.456.789-01 e email cliente@exemplo.com.br",
        },
        {
            "record_id": "stream-purge-03",
            "activity_id": "N1-DADOS-SENSIVEIS-CONSENTIMENTO",
            "created_at": "2025-01-01T00:00:00Z",
            "payload": "Registro sensível expirado para expurgo",
        },
        {
            "record_id": "stream-shred-04",
            "activity_id": "N1-AUDITORIA-CONFORMIDADE",
            "created_at": "2020-01-01T00:00:00Z",
            "payload": "Auditoria antiga CPF 987.654.321-00",
        },
        {
            "record_id": "stream-active-05",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2026-11-15T00:00:00Z",
            "payload": "Atendimento ativo 05",
        },
        {
            "record_id": "stream-anon-06",
            "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
            "created_at": "2023-06-01T00:00:00Z",
            "payload": "Outro CPF 111.222.333-44 expirado",
        },
        {
            "record_id": "stream-purge-07",
            "activity_id": "N1-DADOS-SENSIVEIS-CONSENTIMENTO",
            "created_at": "2024-02-02T00:00:00Z",
            "payload": "Segundo registro sensível expirado",
        },
    ]

    input_jsonl = tmp_path / "streaming_records.jsonl"
    raw_lines = [json.dumps(rec, ensure_ascii=False) for rec in fixture_records]
    # Inclui linha em branco intermediária para validar o filtro streaming linha a linha.
    input_jsonl.write_text("\n".join(raw_lines[:3] + [""] + raw_lines[3:]) + "\n", encoding="utf-8")

    # Guarda fail-closed: qualquer chamada a Path.read_text() em .jsonl/.ndjson deve falhar.
    original_read_text = Path.read_text

    def _guarded_read_text(self: Path, *args: object, **kwargs: object) -> str:
        if self.suffix.lower() in {".jsonl", ".ndjson"}:
            raise AssertionError(
                f"Path.read_text() não pode ser chamado para leitura streaming NDJSON: {self}"
            )
        return original_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _guarded_read_text)

    # Espião nos lotes emitidos por RetentionEngine.sweep_batches para comprovar múltiplos lotes.
    observed_batch_sizes: list[int] = []
    original_sweep_batches = RetentionEngine.sweep_batches

    def _spied_sweep_batches(
        self: RetentionEngine,
        records: object,
        *,
        batch_size: int = 1000,
        now: object = None,
    ) -> object:
        for batch in original_sweep_batches(
            self,
            records,  # type: ignore[arg-type]
            batch_size=batch_size,
            now=now,  # type: ignore[arg-type]
        ):
            observed_batch_sizes.append(batch.evaluated_count)
            yield batch

    monkeypatch.setattr(RetentionEngine, "sweep_batches", _spied_sweep_batches)

    out_b2 = tmp_path / "swept_b2.jsonl"
    receipt_b2_path = tmp_path / "receipt_b2.json"
    rc_b2 = cli_module.main(
        [
            "--input",
            str(input_jsonl),
            "--output",
            str(out_b2),
            "--receipt",
            str(receipt_b2_path),
            "--registry",
            str(registry_path),
            "--now",
            "2026-12-21T00:00:00Z",
            "--batch-size",
            "2",
        ]
    )
    captured_b2 = capsys.readouterr()
    assert rc_b2 == 0, f"CLI streaming falhou: stderr={captured_b2.err}"
    assert observed_batch_sizes == [2, 2, 2, 1]

    receipt_b2 = json.loads(captured_b2.out)
    assert receipt_b2 == json.loads(receipt_b2_path.read_text(encoding="utf-8"))
    assert receipt_b2["batch_size"] == 2
    assert receipt_b2["input_format"] == "jsonl"
    assert receipt_b2["output_format"] == "jsonl"
    assert receipt_b2["evaluated_count"] == 7
    assert receipt_b2["retained_count"] == 2
    assert receipt_b2["anonymized_count"] == 2
    assert receipt_b2["purged_count"] == 2
    assert receipt_b2["crypto_shredded_count"] == 1

    # Execução com --batch-size diferente deve gerar os mesmos hashes e saída idêntica.
    observed_batch_sizes.clear()
    out_b5 = tmp_path / "swept_b5.jsonl"
    rc_b5 = cli_module.main(
        [
            "--input",
            str(input_jsonl),
            "--output",
            str(out_b5),
            "--registry",
            str(registry_path),
            "--now",
            "2026-12-21T00:00:00Z",
            "--batch-size",
            "5",
        ]
    )
    captured_b5 = capsys.readouterr()
    assert rc_b5 == 0, f"CLI streaming (batch=5) falhou: stderr={captured_b5.err}"
    assert observed_batch_sizes == [5, 2]

    receipt_b5 = json.loads(captured_b5.out)
    assert receipt_b5["batch_size"] == 5
    assert receipt_b5["report_sha256"] == receipt_b2["report_sha256"]
    assert receipt_b5["output_records_sha256"] == receipt_b2["output_records_sha256"]

    with out_b2.open("r", encoding="utf-8") as h2, out_b5.open("r", encoding="utf-8") as h5:
        content_b2 = h2.read()
        content_b5 = h5.read()
    assert content_b2 == content_b5
    emitted_ids = [
        json.loads(line)["record_id"] for line in content_b2.splitlines() if line.strip()
    ]
    assert emitted_ids == [
        "stream-active-01",
        "stream-anon-02",
        "stream-shred-04",
        "stream-active-05",
        "stream-anon-06",
    ]

    # Fail-closed: --batch-size <= 0 deve ser rejeitado.
    rc_invalid_batch = cli_module.main(
        [
            "--input",
            str(input_jsonl),
            "--registry",
            str(registry_path),
            "--now",
            "2026-12-21T00:00:00Z",
            "--batch-size",
            "0",
        ]
    )
    captured_invalid = capsys.readouterr()
    assert rc_invalid_batch != 0
    assert "FAIL_CLOSED" in captured_invalid.err

    # Fail-closed atômico: erro em lote posterior não cria --output parcial nem corrompe arquivo existente.
    bad_midstream = tmp_path / "bad_midstream.jsonl"
    bad_midstream.write_text(
        "\n".join(
            [
                json.dumps(fixture_records[0], ensure_ascii=False),
                json.dumps(fixture_records[1], ensure_ascii=False),
                json.dumps(
                    {
                        "record_id": "bad-batch-2",
                        "activity_id": "ATIVIDADE-DESCONHECIDA",
                        "created_at": "2025-01-01T00:00:00Z",
                    },
                    ensure_ascii=False,
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    partial_out = tmp_path / "should_not_exist.jsonl"
    rc_midstream = cli_module.main(
        [
            "--input",
            str(bad_midstream),
            "--output",
            str(partial_out),
            "--registry",
            str(registry_path),
            "--now",
            "2026-12-21T00:00:00Z",
            "--batch-size",
            "2",
        ]
    )
    captured_midstream = capsys.readouterr()
    assert rc_midstream != 0
    assert "FAIL_CLOSED" in captured_midstream.err
    assert not partial_out.exists()

    # Atomicidade: arquivo --output pré-existente deve permanecer intacto em erro no meio do stream.
    existing_out = tmp_path / "existing_output.jsonl"
    existing_out.write_text('{"sentinel":"preserve"}\n', encoding="utf-8")
    rc_preserve = cli_module.main(
        [
            "--input",
            str(bad_midstream),
            "--output",
            str(existing_out),
            "--registry",
            str(registry_path),
            "--now",
            "2026-12-21T00:00:00Z",
            "--batch-size",
            "2",
        ]
    )
    captured_preserve = capsys.readouterr()
    assert rc_preserve != 0
    assert "FAIL_CLOSED" in captured_preserve.err
    with existing_out.open("r", encoding="utf-8") as fh:
        assert fh.read() == '{"sentinel":"preserve"}\n'


def test_verify_proposal_receipt_blocks_unicode_obfuscated_pii_and_non_finite_json(
    tmp_path: Path,
) -> None:
    """Valida em subprocesso isolado que `verify_proposal_receipt.py` bloqueia PII ofuscado e JSON não-finito."""
    script = (
        "import contextlib, copy, io, json, sys\n"
        "from pathlib import Path\n"
        f"sys.path.insert(0, {str(REPO_ROOT / 'scripts')!r})\n"
        "import verify_proposal_receipt as v\n"
        "assert 'agi_core.copilot' not in sys.modules\n"
        "base = {\n"
        "    'chain_id': 31337,\n"
        "    'gate_address': '0x1111111111111111111111111111111111111111',\n"
        "    'proposal_hash': '0x' + '11' * 32,\n"
        "    'model_id': '0x' + '22' * 32,\n"
        "    'model_name': 'arkhe-agi-n1',\n"
        "    'model_version': '1.0.0',\n"
        "    'policy_id': '0x' + '33' * 32,\n"
        "    'policy_version': '2026.01-stage0',\n"
        "    'context_hash': '0x' + '44' * 32,\n"
        "    'evidence_coverage': 9200,\n"
        "    'risk_score': 1800,\n"
        "    'safety_approved': True,\n"
        "    'safety_reason_code': '0x' + '55' * 32,\n"
        "    'safety_veto_hash': '0x' + '00' * 32,\n"
        "    'decision_code': v.APPROVED_CODE,\n"
        "    'consent_scope': '0x' + '66' * 32,\n"
        "    'pii_commitment': '0x' + '77' * 32,\n"
        "    'regulatory_trail_hash': '0x' + '88' * 32,\n"
        "    'pinned_model_id': '0x' + '99' * 32,\n"
        "    'signature_valid': True,\n"
        "}\n"
        "base['receipt_hash'] = v.rederive_receipt_hash(base)\n"
        "clean_verdict = v.verify_receipt(base)\n"
        "assert clean_verdict['ok'] is True, f'Recibo limpo falhou: {clean_verdict}'\n"
        "pii_vectors = {\n"
        "    'cpf_obfuscated': 'Titular 123\\u200b.456\\u00ad.789\\u201301',\n"
        "    'cnpj_obfuscated': 'Empresa 12\\u200b.345\\u00ad.678/0001\\u201395',\n"
        "    'phone_obfuscated': 'Contato (11) 9\\u200b8765\\u20134321',\n"
        "    'email_obfuscated': 'Contato alice\\u200b@corp\\u00ad.example.com',\n"
        "}\n"
        "for label, note in pii_vectors.items():\n"
        "    rec = copy.deepcopy(base)\n"
        "    rec['audit_note'] = note\n"
        "    verdict = v.verify_receipt(rec)\n"
        "    assert verdict['ok'] is False, f'PII ofuscado não bloqueado ({label}): {verdict}'\n"
        "    assert any('LGPD' in err for err in verdict['errors']), f'Erro LGPD ausente ({label}): {verdict}'\n"
        "for label, bad_num in (('nan', float('nan')), ('pos_inf', float('inf')), ('neg_inf', float('-inf'))):\n"
        "    rec = copy.deepcopy(base)\n"
        "    rec['extra_metric'] = bad_num\n"
        "    verdict = v.verify_receipt(rec)\n"
        "    assert verdict['ok'] is False, f'Float não-finito não bloqueado ({label}): {verdict}'\n"
        "    assert any(\n"
        "        'Valor numérico não-finito (NaN/Infinity) proibido no recibo (F0.1/F0.2)' in err\n"
        "        for err in verdict['errors']\n"
        "    ), f'Mensagem fail-closed ausente ({label}): {verdict}'\n"
        f"tmp_dir = Path({str(tmp_path)!r})\n"
        "clean_file = tmp_dir / 'clean.json'\n"
        "clean_file.write_text(json.dumps(base), encoding='utf-8')\n"
        "buf_clean = io.StringIO()\n"
        "with contextlib.redirect_stdout(buf_clean):\n"
        "    rc_clean = v.main(['--receipt', str(clean_file)])\n"
        "assert rc_clean == 0, f'main() rejeitou recibo limpo: rc={rc_clean}, out={buf_clean.getvalue()}'\n"
        "for token in ('NaN', 'Infinity', '-Infinity'):\n"
        "    bad_file = tmp_dir / f'bad_{token}.json'\n"
        "    raw_json = json.dumps(base)[:-1] + f', \"extra_metric\": {token}}}'\n"
        "    bad_file.write_text(raw_json, encoding='utf-8')\n"
        "    buf = io.StringIO()\n"
        "    with contextlib.redirect_stdout(buf):\n"
        "        rc = v.main(['--receipt', str(bad_file)])\n"
        "    assert rc == 1, f'main() aceitou constante JSON não-finita {token}: rc={rc}, out={buf.getvalue()}'\n"
        "    out_verdict = json.loads(buf.getvalue())\n"
        "    assert out_verdict['ok'] is False\n"
        "assert 'agi_core.copilot' not in sys.modules\n"
        "print(json.dumps({'ok': True, 'pii_checked': len(pii_vectors)}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["ok"] is True
    assert payload["pii_checked"] == 4


def test_canonical_json_bytes_enforces_nfc_jcs_and_rejects_nan() -> None:
    """Teste consumidor F0.1/F0.2: valida UTF-8 -> NFC -> JCS, allow_nan=False e colisão pós-NFC."""
    import unicodedata

    from agi_n1_stages.governance.schema import (
        Decree13135ComplianceTrail,
        canonical_json_bytes,
    )

    nfc_text = unicodedata.normalize("NFC", "Atenção: revisão de política — café")
    nfd_text = unicodedata.normalize("NFD", nfc_text)
    assert nfc_text != nfd_text

    nfc_key = unicodedata.normalize("NFC", "descrição")
    nfd_key = unicodedata.normalize("NFD", nfc_key)
    assert nfc_key != nfd_key

    # 1. Equivalência estrita NFC vs NFD em chaves e valores (inclusive aninhados).
    payload_nfc = {"b": 1, nfc_key: nfc_text, "nested": [{"valor": nfc_text}]}
    payload_nfd = {"nested": [{"valor": nfd_text}], nfd_key: nfd_text, "b": 1}
    bytes_nfc = canonical_json_bytes(payload_nfc)
    bytes_nfd = canonical_json_bytes(payload_nfd)
    assert bytes_nfc == bytes_nfd
    assert nfc_text.encode("utf-8") in bytes_nfc

    # Propagação automática para Decree13135ComplianceTrail.trail_hash.
    trail_nfc = Decree13135ComplianceTrail(consent_scope=nfc_text)
    trail_nfd = Decree13135ComplianceTrail(consent_scope=nfd_text)
    assert trail_nfc.trail_hash == trail_nfd.trail_hash

    # 2. Ordenação RFC 8785 (JCS) por unidades de código UTF-16-BE (U+10000 < U+E000 em UTF-16).
    jcs_bytes = canonical_json_bytes({"\ue000": "bmp_pua", "\U00010000": "supplementary"})
    assert jcs_bytes.index("\U00010000".encode()) < jcs_bytes.index("\ue000".encode())

    # 3. Rejeição fail-closed de NaN, +Inf e -Inf (raiz e aninhado).
    for non_finite in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="não finito"):
            canonical_json_bytes({"score": non_finite})
        with pytest.raises(ValueError, match="não finito"):
            canonical_json_bytes({"nested": [1, {"metric": non_finite}]})

    # 4. Rejeição explícita de colisão de chaves pós-NFC.
    with pytest.raises(ValueError, match="Colisão de chave"):
        canonical_json_bytes({nfc_key: "a", nfd_key: "b"})
    with pytest.raises(ValueError, match="Colisão de chave"):
        canonical_json_bytes({"outer": {"caf\u00e9": 1, "cafe\u0301": 2}})


def test_load_retention_policies_rejects_unknown_keys_and_placeholders(tmp_path: Path) -> None:
    """Teste consumidor F0.1/F0.2: semântica fechada e anti-placeholder em load_retention_policies()."""
    from agi_n1_stages.compliance import DEFAULT_COMPLIANCE_DIR
    from agi_n1_stages.governance.retention import load_retention_policies

    canonical_registry_path = DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json"
    base_registry = json.loads(canonical_registry_path.read_text(encoding="utf-8"))

    # Registro canônico válido deve carregar sem erros.
    policies, policy_sha256 = load_retention_policies(canonical_registry_path)
    assert len(policies) == 3
    assert len(policy_sha256) == 64

    def _write_case(name: str, data: dict[str, object]) -> Path:
        target = tmp_path / f"{name}.json"
        target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        return target

    # 1. Chave desconhecida no objeto raiz deve ser rejeitada.
    mut_top = json.loads(json.dumps(base_registry))
    mut_top["rogue_top_level_untyped"] = "unexpected"
    with pytest.raises(ValueError, match="rogue_top_level_untyped"):
        load_retention_policies(_write_case("rogue_top", mut_top))

    # 2. Chave desconhecida em processing_activities deve ser rejeitada.
    mut_act = json.loads(json.dumps(base_registry))
    mut_act["processing_activities"][0]["rogue_activity_field"] = True
    with pytest.raises(ValueError, match="rogue_activity_field"):
        load_retention_policies(_write_case("rogue_act", mut_act))

    # 3. Chave desconhecida em onchain_data_minimization deve ser rejeitada.
    mut_min = json.loads(json.dumps(base_registry))
    mut_min["onchain_data_minimization"]["rogue_minimization_field"] = "x"
    with pytest.raises(ValueError, match="rogue_minimization_field"):
        load_retention_policies(_write_case("rogue_min", mut_min))

    # 4. Placeholders TODO/TBD/vazios em campos textuais devem ser rejeitados.
    for idx, bad_text in enumerate(("TODO", "TBD", "TODO: preencher base legal", "", "   ")):
        mut_placeholder = json.loads(json.dumps(base_registry))
        mut_placeholder["processing_activities"][0]["purpose"] = bad_text
        with pytest.raises(ValueError, match="placeholder|vazio"):
            load_retention_policies(_write_case(f"placeholder_{idx}", mut_placeholder))

    # 5. Constante JSON não finita (NaN) no arquivo de registro deve ser rejeitada.
    nan_registry_path = tmp_path / "nan_registry.json"
    nan_registry_path.write_text(
        canonical_registry_path.read_text(encoding="utf-8").replace("365", "NaN", 1),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="não finita"):
        load_retention_policies(nan_registry_path)


def test_m6_retention_sweep_rejects_nan_and_preserves_nfc_hash(tmp_path: Path) -> None:
    """Teste consumidor F0.1/F0.2: CLI M6 rejeita NaN/chaves extras e preserva hash idêntico NFC vs NFD."""
    import unicodedata

    import pyarrow as pa
    import pyarrow.parquet as pq

    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "scripts" / "run_m6_retention_sweep.py"
    registry_path = repo_root / "docs" / "compliance" / "m6" / "registro-base-legal-finalidade.json"
    now_iso = "2026-12-21T00:00:00Z"

    env = os.environ.copy()
    env["PYTHONPATH"] = str(repo_root / "packages" / "agi-n1-stages" / "src")

    # 1. Entradas equivalentes em NFC vs NFD devem produzir o mesmo output_records_sha256 e saída NFC.
    payload_nfc = unicodedata.normalize("NFC", "Revisão técnica — solicitação concluída (café)")
    payload_nfd = unicodedata.normalize("NFD", payload_nfc)
    assert payload_nfc != payload_nfd

    input_nfc = tmp_path / "nfc.jsonl"
    input_nfd = tmp_path / "nfd.jsonl"
    out_nfc = tmp_path / "out_nfc.jsonl"
    out_nfd = tmp_path / "out_nfd.jsonl"

    base_rec_nfc = {
        "record_id": "nfc-01",
        "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
        "created_at": "2026-10-01T00:00:00Z",
        "payload": payload_nfc,
    }
    base_rec_nfd = {
        "record_id": "nfc-01",
        "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
        "created_at": "2026-10-01T00:00:00Z",
        "payload": payload_nfd,
    }
    input_nfc.write_text(json.dumps(base_rec_nfc, ensure_ascii=False) + "\n", encoding="utf-8")
    input_nfd.write_text(json.dumps(base_rec_nfd, ensure_ascii=False) + "\n", encoding="utf-8")

    proc_nfc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(input_nfc),
            "--output",
            str(out_nfc),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    proc_nfd = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(input_nfd),
            "--output",
            str(out_nfd),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_nfc.returncode == 0, proc_nfc.stderr
    assert proc_nfd.returncode == 0, proc_nfd.stderr
    receipt_nfc = json.loads(proc_nfc.stdout)
    receipt_nfd = json.loads(proc_nfd.stdout)
    assert receipt_nfc["output_records_sha256"] == receipt_nfd["output_records_sha256"]
    assert receipt_nfc["report_sha256"] == receipt_nfd["report_sha256"]
    assert out_nfc.read_bytes() == out_nfd.read_bytes()

    # 2. NDJSON com NaN deve ser rejeitado fail-closed.
    nan_jsonl = tmp_path / "nan.jsonl"
    nan_jsonl.write_text(
        '{"record_id":"nan-01","activity_id":"N1-ATENDIMENTO-ASSISTIDO",'
        '"created_at":"2026-10-01T00:00:00Z","payload":NaN}\n',
        encoding="utf-8",
    )
    proc_nan_jsonl = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(nan_jsonl),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_nan_jsonl.returncode != 0
    assert "FAIL_CLOSED" in proc_nan_jsonl.stderr

    # 3. Parquet com float NaN deve ser rejeitado fail-closed.
    nan_parquet = tmp_path / "nan.parquet"
    pq.write_table(
        pa.Table.from_pylist(
            [
                {
                    "record_id": "nan-pq-01",
                    "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
                    "created_at": "2026-10-01T00:00:00Z",
                    "payload": float("nan"),
                }
            ]
        ),
        nan_parquet,
    )
    proc_nan_parquet = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(nan_parquet),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_nan_parquet.returncode != 0
    assert "FAIL_CLOSED" in proc_nan_parquet.stderr

    # 4. Chave não declarada deve ser rejeitada por padrão (--strict-schema ativo) em NDJSON e Parquet.
    extra_rec = {
        "record_id": "extra-01",
        "activity_id": "N1-ATENDIMENTO-ASSISTIDO",
        "created_at": "2026-10-01T00:00:00Z",
        "payload": "ok",
        "rogue_undeclared_column": "blocked",
    }
    extra_jsonl = tmp_path / "extra.jsonl"
    extra_jsonl.write_text(json.dumps(extra_rec, ensure_ascii=False) + "\n", encoding="utf-8")

    proc_extra_strict = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(extra_jsonl),
            "--output",
            str(tmp_path / "extra_out.jsonl"),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_extra_strict.returncode != 0
    assert "FAIL_CLOSED" in proc_extra_strict.stderr
    assert "rogue_undeclared_column" in proc_extra_strict.stderr

    extra_parquet = tmp_path / "extra.parquet"
    pq.write_table(pa.Table.from_pylist([extra_rec]), extra_parquet)
    proc_extra_pq_strict = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(extra_parquet),
            "--output",
            str(tmp_path / "extra_out.parquet"),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_extra_pq_strict.returncode != 0
    assert "FAIL_CLOSED" in proc_extra_pq_strict.stderr
    assert "rogue_undeclared_column" in proc_extra_pq_strict.stderr

    # Opt-out explícito (--no-strict-schema) preserva compatibilidade controlada.
    proc_extra_optout = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--input",
            str(extra_jsonl),
            "--output",
            str(tmp_path / "extra_optout.parquet"),
            "--registry",
            str(registry_path),
            "--now",
            now_iso,
            "--no-strict-schema",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_extra_optout.returncode == 0, proc_extra_optout.stderr


def test_agi_n1_abi_registry_rejects_duplicate_keys_and_nan(tmp_path: Path) -> None:
    """Teste consumidor AACA/F0.1: `AgiN1ABIRegistry` rejeita chaves duplicadas (inclusive pós-NFC) e `NaN`."""
    import shutil

    from agi_n1_stages.abi_client import DEFAULT_ABI_DIR

    assert "agi_core.copilot" not in sys.modules

    def _copy_abi_dir(dest: Path) -> Path:
        shutil.copytree(DEFAULT_ABI_DIR, dest)
        return dest

    # 1. manifest.json com chave duplicada exata -> fail-closed.
    dup_manifest_dir = _copy_abi_dir(tmp_path / "dup_manifest")
    manifest_text = (dup_manifest_dir / "manifest.json").read_text(encoding="utf-8")
    tampered_dup = manifest_text.replace(
        '"schema_version": "agi-n1-abi-v1",',
        '"schema_version": "agi-n1-abi-v1",\n  "schema_version": "agi-n1-abi-v1",',
        1,
    )
    assert tampered_dup != manifest_text
    (dup_manifest_dir / "manifest.json").write_text(tampered_dup, encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AgiN1ABIRegistry(abi_dir=dup_manifest_dir)

    # 2. manifest.json com colisão de chave pós-normalização NFC (`e\u0301` vs `\u00e9`) -> fail-closed.
    nfc_manifest_dir = _copy_abi_dir(tmp_path / "nfc_manifest")
    tampered_nfc = manifest_text.replace(
        '"schema_version": "agi-n1-abi-v1",',
        '"schema_version": "agi-n1-abi-v1",\n  "caf\\u00e9": 1,\n  "cafe\\u0301": 2,',
        1,
    )
    (nfc_manifest_dir / "manifest.json").write_text(tampered_nfc, encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AgiN1ABIRegistry(abi_dir=nfc_manifest_dir)

    # 3. manifest.json com constante não finita `NaN` -> fail-closed.
    nan_manifest_dir = _copy_abi_dir(tmp_path / "nan_manifest")
    tampered_nan = manifest_text.replace(
        '"schema_version": "agi-n1-abi-v1",',
        '"schema_version": "agi-n1-abi-v1",\n  "extra_nan": NaN,',
        1,
    )
    (nan_manifest_dir / "manifest.json").write_text(tampered_nan, encoding="utf-8")
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AgiN1ABIRegistry(abi_dir=nan_manifest_dir)

    # 4. Artefato ABI com chave duplicada (com `file_sha256` atualizado para atingir o parser JSON).
    dup_abi_dir = _copy_abi_dir(tmp_path / "dup_abi")
    abi_path = dup_abi_dir / "SafetyPlane.json"
    abi_text = abi_path.read_text(encoding="utf-8")
    tampered_abi = abi_text.replace(
        '"schema_version": "agi-n1-abi-v1",',
        '"schema_version": "agi-n1-abi-v1",\n  "schema_version": "agi-n1-abi-v1",',
        1,
    )
    assert tampered_abi != abi_text
    abi_bytes = tampered_abi.encode("utf-8")
    abi_path.write_bytes(abi_bytes)
    manifest_obj = json.loads((dup_abi_dir / "manifest.json").read_text(encoding="utf-8"))
    manifest_obj["contracts"]["SafetyPlane"]["file_sha256"] = hashlib.sha256(abi_bytes).hexdigest()
    (dup_abi_dir / "manifest.json").write_text(
        json.dumps(manifest_obj, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AgiN1ABIRegistry(abi_dir=dup_abi_dir)

    # 5. Artefato ABI com constante não finita `NaN` (com `file_sha256` atualizado).
    nan_abi_dir = _copy_abi_dir(tmp_path / "nan_abi")
    nan_abi_path = nan_abi_dir / "SafetyPlane.json"
    tampered_nan_abi = abi_text.replace(
        '"schema_version": "agi-n1-abi-v1",',
        '"schema_version": "agi-n1-abi-v1",\n  "invalid_metric": NaN,',
        1,
    )
    nan_abi_bytes = tampered_nan_abi.encode("utf-8")
    nan_abi_path.write_bytes(nan_abi_bytes)
    manifest_obj_nan = json.loads((nan_abi_dir / "manifest.json").read_text(encoding="utf-8"))
    manifest_obj_nan["contracts"]["SafetyPlane"]["file_sha256"] = hashlib.sha256(
        nan_abi_bytes
    ).hexdigest()
    (nan_abi_dir / "manifest.json").write_text(
        json.dumps(manifest_obj_nan, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        AgiN1ABIRegistry(abi_dir=nan_abi_dir)

    assert "agi_core.copilot" not in sys.modules


def test_m6_compliance_and_audit_trail_reject_duplicate_keys_and_nan(tmp_path: Path) -> None:
    """Teste consumidor AACA/F0.1: `validate_m6_compliance` e `export_independent_audit_trail` rejeitam duplicadas e `NaN`."""
    import unicodedata

    from agi_n1_stages.compliance import (
        DEFAULT_COMPLIANCE_DIR,
        _canonical_sha256,
        build_regulatory_traceability_case,
    )

    assert "agi_core.copilot" not in sys.modules

    orig_matrix_text = (DEFAULT_COMPLIANCE_DIR / "matriz-rastreabilidade-m6.json").read_text(
        encoding="utf-8"
    )
    orig_registry_text = (DEFAULT_COMPLIANCE_DIR / "registro-base-legal-finalidade.json").read_text(
        encoding="utf-8"
    )

    # 1. `matriz-rastreabilidade-m6.json` com chave duplicada exata -> fail-closed em validate_m6_compliance e verify().
    dup_matrix_dir = tmp_path / "dup_matrix"
    dup_matrix_dir.mkdir()
    dup_matrix_text = orig_matrix_text.replace(
        '"controls": [',
        '"dup_key": 1,\n  "dup_key": 2,\n  "controls": [',
        1,
    )
    assert dup_matrix_text != orig_matrix_text
    (dup_matrix_dir / "matriz-rastreabilidade-m6.json").write_text(
        dup_matrix_text, encoding="utf-8"
    )
    (dup_matrix_dir / "registro-base-legal-finalidade.json").write_text(
        orig_registry_text, encoding="utf-8"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_m6_compliance(compliance_dir=dup_matrix_dir)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        build_regulatory_traceability_case().verify(compliance_dir=dup_matrix_dir)

    # 2. `matriz-rastreabilidade-m6.json` com colisão pós-NFC -> fail-closed.
    nfc_matrix_dir = tmp_path / "nfc_matrix"
    nfc_matrix_dir.mkdir()
    nfc_matrix_text = orig_matrix_text.replace(
        '"controls": [',
        '"a\\u00e7\\u00e3o": 1,\n  "ac\\u0327a\\u0303o": 2,\n  "controls": [',
        1,
    )
    (nfc_matrix_dir / "matriz-rastreabilidade-m6.json").write_text(
        nfc_matrix_text, encoding="utf-8"
    )
    (nfc_matrix_dir / "registro-base-legal-finalidade.json").write_text(
        orig_registry_text, encoding="utf-8"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_m6_compliance(compliance_dir=nfc_matrix_dir)

    # 3. `registro-base-legal-finalidade.json` com `NaN` -> fail-closed.
    nan_registry_dir = tmp_path / "nan_registry"
    nan_registry_dir.mkdir()
    nan_registry_text = orig_registry_text.replace(
        '"processing_activities": [',
        '"invalid_metric": NaN,\n  "processing_activities": [',
        1,
    )
    assert nan_registry_text != orig_registry_text
    (nan_registry_dir / "matriz-rastreabilidade-m6.json").write_text(
        orig_matrix_text, encoding="utf-8"
    )
    (nan_registry_dir / "registro-base-legal-finalidade.json").write_text(
        nan_registry_text, encoding="utf-8"
    )
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        validate_m6_compliance(compliance_dir=nan_registry_dir)

    # 4. `export_independent_audit_trail` com `float("nan")` no recibo Estágio 0 -> fail-closed.
    nan_receipt = {
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": _h("policy-nan"),
        "policy_version": "0.1.0",
        "context_hash": _h("ctx-nan"),
        "evidence_coverage": 9100,
        "risk_score": float("nan"),
        "safety_plane_decision": {"approved": True, "veto_hash": "0x" + "00" * 32},
        "decision_code": "APPROVED",
        "receipt_hash": _h("receipt-nan"),
    }
    with pytest.raises(ValueError):
        export_independent_audit_trail(
            stage0_receipts=[nan_receipt],
            output_path=tmp_path / "should_not_exist.json",
        )
    assert not (tmp_path / "should_not_exist.json").exists()

    # 5. `_canonical_sha256` rejeita `NaN`/`Infinity` e produz digest idêntico para NFC vs NFD.
    with pytest.raises(ValueError):
        _canonical_sha256({"score": float("nan")})
    with pytest.raises(ValueError):
        _canonical_sha256({"score": float("inf")})

    nfc_str = unicodedata.normalize("NFC", "ação-auditoria")
    nfd_str = unicodedata.normalize("NFD", "ação-auditoria")
    assert nfc_str != nfd_str
    assert _canonical_sha256({"chave": nfc_str}) == _canonical_sha256({"chave": nfd_str})
    assert "agi_core.copilot" not in sys.modules


def test_m6_retention_sweep_cli_rejects_duplicate_json_keys(tmp_path: Path) -> None:
    """Valida em subprocesso isolado que run_m6_retention_sweep.py rejeita chaves JSON duplicadas (inclusive pós-NFC)."""
    assert "agi_core.copilot" not in sys.modules

    script_path = REPO_ROOT / "scripts" / "run_m6_retention_sweep.py"
    registry_path = REPO_ROOT / "docs" / "compliance" / "m6" / "registro-base-legal-finalidade.json"

    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "packages" / "agi-n1-stages" / "src")

    duplicate_cases = [
        (
            "ndjson_exact_dup.jsonl",
            '{"record_id":"r1","activity_id":"N1-ATENDIMENTO-ASSISTIDO","created_at":"2026-10-01T00:00:00Z","payload":"a","payload":"b"}\n',
        ),
        (
            "ndjson_nfc_dup.jsonl",
            '{"record_id":"r2","activity_id":"N1-ATENDIMENTO-ASSISTIDO","created_at":"2026-10-01T00:00:00Z","payload":{"a\\u00e7\\u00e3o":1,"ac\\u0327a\\u0303o":2}}\n',
        ),
        (
            "array_exact_dup.json",
            '[{"record_id":"r3","activity_id":"N1-ATENDIMENTO-ASSISTIDO","created_at":"2026-10-01T00:00:00Z","payload":"a","payload":"b"}]\n',
        ),
        (
            "array_nfc_dup.json",
            '[{"record_id":"r4","activity_id":"N1-ATENDIMENTO-ASSISTIDO","created_at":"2026-10-01T00:00:00Z","payload":{"a\\u00e7\\u00e3o":1,"ac\\u0327a\\u0303o":2}}]\n',
        ),
    ]

    for filename, raw_content in duplicate_cases:
        case_dir = tmp_path / filename.replace(".", "_")
        case_dir.mkdir()
        input_file = case_dir / filename
        output_file = case_dir / f"out_{filename}"
        receipt_file = case_dir / "receipt.json"
        input_file.write_text(raw_content, encoding="utf-8")

        cmd = [
            sys.executable,
            str(script_path),
            "--input",
            str(input_file),
            "--output",
            str(output_file),
            "--receipt",
            str(receipt_file),
            "--registry",
            str(registry_path),
            "--now",
            "2026-12-21T00:00:00Z",
        ]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
        assert proc.returncode != 0, (
            f"CLI deveria falhar fechado em {filename}, mas retornou rc=0 (stdout={proc.stdout!r})"
        )
        assert not receipt_file.exists(), f"Recibo não deveria existir em falha de {filename}"

    assert "agi_core.copilot" not in sys.modules


def _build_minimal_png_for_runtime_test() -> bytes:
    """Gera um PNG 1x1 válido em memória usando apenas stdlib."""
    import struct
    import zlib

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\x00\x00\x00")
    return (
        b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    )


def test_runtime_client_and_vision_gateway_enforce_f01_strict_json_fail_closed() -> None:
    """Guardrail consumidor F0.1: `runtime_client.py` rejeita chaves duplicadas, colisões NFC, UTF-8 inválido e NaN/Infinity."""
    import base64
    import hmac
    import time
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from threading import Thread
    from typing import Any

    from agi_core.runtime_client import (
        HttpRuntimeClient,
        RuntimeClientError,
        VisionGatewayClient,
        verify_delegated_runtime_token,
    )

    delegation_key = b"k" * 32
    now_ts = int(time.time())

    def _sign_raw_token_json(raw_json: str) -> str:
        b64 = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii").rstrip("=")
        signing_input = f"v1.{b64}"
        sig = hmac.new(delegation_key, signing_input.encode("ascii"), hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
        return f"{signing_input}.{sig_b64}"

    # 1. Controle positivo + verify_delegated_runtime_token() fail-closed em chave duplicada, colisão NFC, NaN e Infinity.
    valid_token_claims = (
        '{"tenant_id":"tenant-ok","iss":"quadratic-agi-n1","aud":"arkhe-runtime",'
        f'"scope":"work:submit evidence:read","iat":{now_ts - 5},"exp":{now_ts + 60},'
        '"jti":"jti-f01-ok"}'
    )
    verified_ok = verify_delegated_runtime_token(
        _sign_raw_token_json(valid_token_claims),
        delegation_key,
        now_unix=now_ts,
    )
    assert verified_ok["tenant_id"] == "tenant-ok"

    malicious_token_payloads = [
        (
            "tenant_id duplicado + NaN",
            (
                '{"tenant_id":"victim","tenant_id":"attacker","iss":"quadratic-agi-n1",'
                '"aud":"arkhe-runtime","scope":"work:submit",'
                f'"iat":{now_ts - 5},"exp":{now_ts + 60},"jti":"jti-dup-1","drift":NaN}}'
            ),
        ),
        (
            "colisão Unicode NFC",
            (
                '{"tenant_id":"tenant-a","iss":"quadratic-agi-n1","aud":"arkhe-runtime",'
                f'"scope":"work:submit","iat":{now_ts - 5},"exp":{now_ts + 60},"jti":"jti-nfc-1",'
                '"a\\u00e7\\u00e3o":1,"ac\\u0327a\\u0303o":2}'
            ),
        ),
        (
            "Infinity em claim numérico",
            (
                '{"tenant_id":"tenant-a","iss":"quadratic-agi-n1","aud":"arkhe-runtime",'
                f'"scope":"work:submit","iat":{now_ts - 5},"exp":{now_ts + 60},"jti":"jti-inf-1",'
                '"drift":Infinity}'
            ),
        ),
    ]
    for _label, raw_claims in malicious_token_payloads:
        forged_token = _sign_raw_token_json(raw_claims)
        with pytest.raises(RuntimeClientError, match="FAIL_CLOSED"):
            verify_delegated_runtime_token(forged_token, delegation_key, now_unix=now_ts)

    # 2. HttpRuntimeClient e VisionGatewayClient contra servidor HTTP local retornando JSON permissivo.
    png_bytes = _build_minimal_png_for_runtime_test()
    png_sha256 = hashlib.sha256(png_bytes).hexdigest()
    server_state: dict[str, Any] = {
        "status": 200,
        "body": b"{}",
    }

    class _StrictJsonTestHandler(BaseHTTPRequestHandler):
        def _respond(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            body: bytes = server_state["body"]
            self.send_response(int(server_state["status"]))
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            self._respond()

        def do_POST(self) -> None:
            self._respond()

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

    server = ThreadingHTTPServer(("127.0.0.1", 0), _StrictJsonTestHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        http_client = HttpRuntimeClient(
            base_url=f"http://127.0.0.1:{port}",
            delegation_key=delegation_key,
            actor="n1-strict-json-tenant",
        )

        # Controle positivo em `_request_json`
        server_state["status"] = 200
        server_state["body"] = b'{"status":"admitted","drift":0.01}'
        ok_resp = http_client._request_json(
            method="GET",
            path="/v1/evidence/test-digest",
            actor="n1-strict-json-tenant",
        )
        assert ok_resp["status"] == "admitted"

        # 2a. _request_json() e request_json_with_status() rejeitam chaves duplicadas, Infinity, NaN, colisão NFC e UTF-8 inválido.
        bad_http_bodies = [
            b'{"status":"admitted","status":"rejected","drift":Infinity}',
            b'{"status":"admitted","score":NaN}',
            b'{"a\\u00e7\\u00e3o":1,"ac\\u0327a\\u0303o":2}',
            b'{"status":"\xff\xfe"}',
        ]
        for raw_body in bad_http_bodies:
            server_state["status"] = 200
            server_state["body"] = raw_body
            with pytest.raises(RuntimeClientError, match="FAIL_CLOSED"):
                http_client._request_json(
                    method="GET",
                    path="/v1/evidence/test-digest",
                    actor="n1-strict-json-tenant",
                )
            with pytest.raises(RuntimeClientError, match="FAIL_CLOSED"):
                http_client.request_json_with_status(
                    method="GET",
                    path="/v1/evidence/test-digest",
                    actor="n1-strict-json-tenant",
                )

        # 2b. Payloads de saída com NaN, Infinity ou -Infinity são bloqueados fail-closed (allow_nan=False).
        for bad_payload in (
            {"drift": float("nan")},
            {"drift": float("inf")},
            {"drift": float("-inf")},
        ):
            with pytest.raises(RuntimeClientError, match="FAIL_CLOSED"):
                http_client._request_json(
                    method="POST",
                    path="/v1/cognition/handoff",
                    actor="n1-strict-json-tenant",
                    payload=bad_payload,
                )
            with pytest.raises(RuntimeClientError, match="FAIL_CLOSED"):
                http_client.request_json_with_status(
                    method="POST",
                    path="/v1/cognition/handoff",
                    actor="n1-strict-json-tenant",
                    payload=bad_payload,
                )

        # 2c. Erro HTTP permitido (404) com chaves duplicadas/NaN não injeta campos estruturados.
        server_state["status"] = 404
        server_state["body"] = b'{"code":"a","code":"b","drift":NaN}'
        status_code, err_obj = http_client.request_json_with_status(
            method="GET",
            path="/v1/evidence/missing",
            actor="n1-strict-json-tenant",
            allow_status_codes=frozenset({404}),
        )
        assert status_code == 404
        assert err_obj == {"message": '{"code":"a","code":"b","drift":NaN}'}

        # 3. VisionGatewayClient: controle positivo + rejeição de chave duplicada, colisão NFC, UTF-8 inválido ou NaN/Infinity.
        vision_client = VisionGatewayClient(
            f"http://127.0.0.1:{port}",
            bearer_token="tok-strict-vision",
            timeout_secs=5.0,
        )

        def _vision_body(extra_region_fields: str = "", confidence_token: str = "0.99") -> bytes:
            return (
                '{"result":{"tenant_id":"tenant-vision-f01","model":"qwen2.5-vl-7b","backend":"vllm",'
                f'"mime_type":"image/png","image_sha256":"{png_sha256}","width":1,"height":1,'
                f'"payload_bytes":{len(png_bytes)},"extracted_text":"Documento seguro",'
                f'"regions":[{{"region_id":"r-0","label":"text","text":"Documento seguro",'
                f'"bbox":[0.0,0.0,1.0,1.0],"confidence":{confidence_token},'
                f'"image_sha256":"{png_sha256}"{extra_region_fields}}}],'
                '"record_digest":"' + ("ab" * 32) + '","signature":"' + ("cd" * 32) + '",'
                '"signature_alg":"hmac-sha256"},"fail_closed":true}'
            ).encode("utf-8")

        server_state["status"] = 200
        server_state["body"] = _vision_body()
        doc_ok = vision_client.extract_vision_document(
            tenant_id="tenant-vision-f01",
            model="qwen2.5-vl-7b",
            mime_type="image/png",
            image_bytes=png_bytes,
        )
        assert doc_ok.image_sha256 == png_sha256

        vision_bad_bodies = [
            _vision_body(extra_region_fields=',"text":"Texto sobrescrito"'),
            _vision_body(extra_region_fields=',"a\\u00e7\\u00e3o":1,"ac\\u0327a\\u0303o":2'),
            _vision_body(confidence_token="NaN"),
            _vision_body(confidence_token="Infinity"),
            b'{"result":{"image_sha256":"\xff\xfe"}}',
        ]
        for raw_body in vision_bad_bodies:
            server_state["status"] = 200
            server_state["body"] = raw_body
            with pytest.raises(RuntimeClientError, match="FAIL_CLOSED"):
                vision_client.extract_vision_document(
                    tenant_id="tenant-vision-f01",
                    model="qwen2.5-vl-7b",
                    mime_type="image/png",
                    image_bytes=png_bytes,
                )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_runtime_client_ast_forbids_permissive_json() -> None:
    """Guarda AST estática: bloqueia qualquer import ou chamada direta a `json.loads`/`json.dumps` em `runtime_client.py`."""
    import ast

    runtime_client_path = (
        REPO_ROOT / "packages" / "agi-core" / "src" / "agi_core" / "runtime_client.py"
    )
    source = runtime_client_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(runtime_client_path))

    json_module_aliases: set[str] = set()
    direct_json_aliases: dict[str, str] = {}
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    local_name = alias.asname or alias.name
                    json_module_aliases.add(local_name)
                    violations.append(f"runtime_client.py:{node.lineno} (import json proibido)")
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                local_name = alias.asname or alias.name
                direct_json_aliases[local_name] = alias.name
                violations.append(
                    f"runtime_client.py:{node.lineno} (from json import {alias.name} proibido)"
                )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
            and node.func.attr in {"load", "loads", "dump", "dumps"}
        ):
            violations.append(
                f"runtime_client.py:{node.lineno} (chamada direta json.{node.func.attr} proibida)"
            )
        elif isinstance(node.func, ast.Name) and node.func.id in direct_json_aliases:
            orig_name = direct_json_aliases[node.func.id]
            if orig_name in {"load", "loads", "dump", "dumps"}:
                violations.append(
                    f"runtime_client.py:{node.lineno} "
                    f"(chamada direta json.{orig_name} via {node.func.id} proibida)"
                )

    assert violations == [], (
        "runtime_client.py não pode usar json.loads/json.dumps diretamente; "
        f"use os helpers estritos F0.1 via langgraph_contract. Violações: {violations}"
    )


if __name__ == "__main__":
    unittest.main()
