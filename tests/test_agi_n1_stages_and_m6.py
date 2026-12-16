"""Suíte de testes cobrindo Marco M6 e Estágios 1 a 3 da evolução AGI-N1 em `quadratic-agi`."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from agi_core.abi_client import AgiN1ABIRegistry
from agi_core.compliance import (
    export_independent_audit_trail,
    validate_m6_compliance,
)
from agi_core.episodic import (
    REASON_REJECTED_INDETERMINATE,
    HumanDecision,
    InMemoryN1EpisodicReader,
    N1Episode,
)
from agi_core.model_registry import ModelVersionRegistryClient
from agi_core.safety import (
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
        sol_files = list((REPO_ROOT / "packages" / "agi-core").rglob("*.sol"))
        self.assertEqual(sol_files, [], "quadratic-agi não deve duplicar contratos Solidity")

        registry = AgiN1ABIRegistry()
        hashes = registry.verify_stage_contracts()
        for contract_name in ("AgiN1GateFacade", "ModelRegistry", "N1EpisodeAnchor", "SafetyPlane"):
            self.assertIn(contract_name, hashes)
            self.assertEqual(len(hashes[contract_name]), 64)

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
        from agi_core.copilot import AdaptiveMode, run_stage2_simulation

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

        reg.register_model("arkhe-agi-n1", "1.0.0", addr_v1)
        reg.pin("arkhe-agi-n1", "1.0.0")
        reg.promote("arkhe-agi-n1", "1.0.0")

        reg.register_model("arkhe-agi-n1", "1.1.0", addr_v11)
        reg.promote("arkhe-agi-n1", "1.1.0")

        reg.register_model("arkhe-agi-n1", "2.0.0", addr_v2)
        reg.pin("arkhe-agi-n1", "1.1.0")
        reg.promote("arkhe-agi-n1", "2.0.0")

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

    def test_fail_closed_verifier_rejects_omitted_signature_tampered_hash_mmr_and_human_decision(
        self,
    ) -> None:
        """Regressão fail-closed: rejeita assinatura omitida, receipt_hash/MMR adulterados e HumanDecision sem ECDSA."""
        probe_code = """
import copy
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path("packages/agi-core/src").resolve()))
sys.path.insert(0, str(Path("scripts").resolve()))

from agi_core.verifier import verify_all_stages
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


if __name__ == "__main__":
    unittest.main()
