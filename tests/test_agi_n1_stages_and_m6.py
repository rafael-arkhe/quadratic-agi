"""Suíte de testes cobrindo Marco M6 e Estágios 1 a 3 da evolução AGI-N1 em `quadratic-agi`."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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
from agi_n1_stages.model_registry import ModelVersionRegistryClient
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
        self.assertIn("AgiN1GateFacade", hashes)
        self.assertIn("ModelRegistry", hashes)
        self.assertIn("N1EpisodeAnchor", hashes)
        self.assertIn("SafetyPlane", hashes)
        self.assertIn("AgiN1ReceiptSealed", registry.get("AgiN1GateFacade").event_names)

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

    def test_n1_orchestrator_handoff_submits_delegated_proposal_without_final_execution(
        self,
    ) -> None:
        """Valida handoff delegado HMAC-SHA256 de `N1AdaptiveOrchestrator` preservando `can_execute_final_action = False`."""
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from agi_n1_stages.orchestrator import N1AdaptiveOrchestrator, N1TicketRequest
        from agi_n1_stages.runtime_client import (
            HttpRuntimeClient,
            verify_delegated_runtime_token,
        )

        delegation_key = b"quadratic-agi-n1-delegated-secret-32b"
        now_ts = 1_760_000_000
        expected_record_hash = "ab" * 32
        captured_requests: list[dict[str, object]] = []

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
                    {"path": self.path, "actor": claims["tenant_id"], "body": body}
                )
                resp = {
                    "status": "admitted",
                    "record_hash": expected_record_hash,
                    "worker_digest": expected_record_hash,
                    "execution_id": body["execution_id"],
                    "intent_digest": body["input_digest"],
                    "causal_envelopes": [expected_record_hash],
                }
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
                captured_requests.append({"path": self.path, "actor": claims["tenant_id"]})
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
            registry.promote("arkhe-agi-n1", "1.0.0")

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
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
