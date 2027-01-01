"""Testes de integração consumidores do núcleo **USF P7 · Unified Studio** entre pacotes.

Valida conexões reais (sem mocks/stubs vazios) entre `agi_core.usf_p7_studio` e:
- `agi_core.__init__` (`get_usf_p7_studio_adapter`, isolamento sem `agi_core.copilot`);
- `agi_core.release_manifest` (artefato canônico, smoke checks SDK/CLI e subcomando `usf-p7-snapshot`);
- `agi_core.stateful_graph` (`export_graph_receipt_to_usf_p7_worm` e rejeição de adulteração);
- `agi_core.usf_p7_studio` (`export_usf_p7_compliance_bundle` delegando trilha M6, preservando isolamento);
- `scripts/verify_m6_compliance.py` (`--export-usf-p7-bundle`);
- `agievm_client.cli` (`agievm usf-p7 snapshot|validate-dag|xcf-status|views` e erro fail-closed);
- `agi_core.copilot.effect_ledger` (`reconcile_proposal_effect_via_usf_p7`, regra `XCF-002`).
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
for _src in (
    REPO_ROOT / "packages" / "agi-core" / "src",
    REPO_ROOT / "packages" / "agi-n1-stages" / "src",
    REPO_ROOT / "packages" / "agievm-client" / "src",
    REPO_ROOT / "tools" / "agievm_verifier" / "src",
):
    if _src.is_dir() and str(_src) not in sys.path:
        sys.path.insert(0, str(_src))


def _sample_stage0_receipt() -> dict[str, Any]:
    return {
        "model_name": "arkhe-agi-n1",
        "model_version": "1.0.0",
        "policy_id": "0x" + hashlib.sha256(b"agi-n1-policy-usf-p7").hexdigest(),
        "policy_version": "0.1.0",
        "context_hash": "0x" + hashlib.sha256(b"context-usf-p7-001").hexdigest(),
        "evidence_coverage": 9200,
        "risk_score": 2100,
        "safety_plane_decision": {
            "approved": True,
            "reason_code": "APPROVED",
            "veto_hash": "0x" + "00" * 32,
        },
        "decision_code": "APPROVED",
        "receipt_hash": "0x" + hashlib.sha256(b"receipt-usf-p7-001").hexdigest(),
    }


def test_agi_core_init_adapter_e_isolamento_constitucional() -> None:
    """`agi_core.get_usf_p7_studio_adapter()` expõe `UsfP7StudioPort` sem carregar `agi_core.copilot`."""
    import agi_core
    from agi_core.usf_p7_studio import UsfP7StudioPort

    assert "agi_core.copilot" not in sys.modules
    adapter = agi_core.get_usf_p7_studio_adapter()
    assert isinstance(adapter, UsfP7StudioPort)
    snapshot = adapter.export_snapshot()
    assert snapshot.freeze_authorized is False
    assert snapshot.freeze_gate_status == "NOT_AUTHORIZED"
    assert snapshot.ui_security_authority == "NONE"
    assert snapshot.policy_authority == "USF-FND-003"
    assert "agi_core.copilot" not in sys.modules


def test_release_manifest_inclui_usf_p7_e_cli_snapshot(tmp_path: Path, capsys: Any) -> None:
    """`release_manifest` inclui `usf_p7_studio.py`, executa smoke checks USF P7 e CLI `usf-p7-snapshot`."""
    from agi_core import release_manifest
    from agi_core.usf_p7_studio import UsfP7ContractError, UsfP7RejectionCode

    manifest = release_manifest.build_local_release_manifest(REPO_ROOT, run_smoke_tests=True)
    entry_paths = {entry.path for entry in manifest.entries}
    assert "packages/agi-core/src/agi_core/usf_p7_studio.py" in entry_paths

    smoke_by_name = {check.name: check for check in manifest.smoke_checks}
    assert "sdk_agi_core_usf_p7_studio" in smoke_by_name
    assert smoke_by_name["sdk_agi_core_usf_p7_studio"].passed is True
    assert "cli_usf_p7_studio_snapshot" in smoke_by_name
    assert smoke_by_name["cli_usf_p7_studio_snapshot"].passed is True

    snap_file = tmp_path / "p7_release_snapshot.json"
    assert release_manifest.main(["usf-p7-snapshot", "--output", str(snap_file)]) == 0
    assert "NOT_AUTHORIZED" in capsys.readouterr().out
    assert snap_file.is_file()

    assert release_manifest.main(["usf-p7-snapshot", "--verify", str(snap_file)]) == 0
    assert "USF-FND-003" in capsys.readouterr().out

    # Adulteração do snapshot gravado deve ser rejeitada fail-closed
    tampered = json.loads(snap_file.read_text(encoding="utf-8"))
    tampered["freeze_authorized"] = True
    snap_file.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(UsfP7ContractError) as exc_info:
        release_manifest.main(["usf-p7-snapshot", "--verify", str(snap_file)])
    assert exc_info.value.code == UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED
    assert "agi_core.copilot" not in sys.modules


def test_stateful_graph_vincula_recibo_ao_worm_usf_p7_fail_closed(tmp_path: Path) -> None:
    """`StatefulAgentGraph.export_receipt_to_usf_p7_worm` gera `UsfWormRecord` e rejeita adulteração."""
    from agi_core.graph_contract import GraphContractError, GraphExecutionReceipt
    from agi_core.stateful_graph import (
        FunctionGraphNode,
        JsonlWalCheckpointStore,
        StatefulAgentGraph,
        export_graph_receipt_to_usf_p7_worm,
    )
    from agi_core.usf_p7_studio import (
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfStorageClass,
        evaluate_worm_gc_request,
    )

    store = JsonlWalCheckpointStore(tmp_path / "graph.wal.jsonl")
    graph = StatefulAgentGraph(
        nodes=[
            FunctionGraphNode("etapa_1", lambda st: {**st, "etapa": 1}),
            FunctionGraphNode("etapa_2", lambda st: {**st, "etapa": 2, "ok": True}),
        ],
        checkpoint_store=store,
        graph_id="usf-p7-demo-graph",
    )
    receipt = graph.run({"origem": "usf-p7"}, run_id="run-usf-p7-001")

    binding = graph.export_receipt_to_usf_p7_worm(
        receipt,
        policy_decision_id="pol-fnd003-graph-01",
    )
    assert binding.source_kind == "stateful_graph"
    assert binding.receipt_digest == f"sha256:{receipt.receipt_digest}"
    assert binding.worm_record.storage_class == UsfStorageClass.WORM_PROTECTED
    assert binding.worm_record.execution_id == "run-usf-p7-001"
    assert binding.freeze_authorized is False
    assert binding.ui_security_authority == "NONE"
    assert binding.policy_authority == "USF-FND-003"

    # Registro WORM gerado não pode sofrer GC/mutação (FS-EVD-001)
    with pytest.raises(UsfP7ContractError) as exc_gc:
        evaluate_worm_gc_request(binding.worm_record, mutate_or_delete=True)
    assert exc_gc.value.code == UsfP7RejectionCode.WORM_MUTATION_FORBIDDEN

    # Sem decisão de política USF-FND-003 deve falhar fechado (FS-AUTH-001)
    with pytest.raises(UsfP7ContractError) as exc_pol:
        export_graph_receipt_to_usf_p7_worm(receipt, policy_decision_id="  ")
    assert exc_pol.value.code == UsfP7RejectionCode.POLICY_NOT_AUTHORIZED

    # Recibo com digest adulterado deve falhar fechado antes de gerar WORM
    forged_receipt = GraphExecutionReceipt(
        run_id=receipt.run_id,
        final_checkpoint_digest=receipt.final_checkpoint_digest,
        executed_nodes=receipt.executed_nodes,
        skipped_nodes=receipt.skipped_nodes,
        state=receipt.state,
        media_digests=receipt.media_digests,
        receipt_digest="f" * 64,
        status=receipt.status,
        schema_version=receipt.schema_version,
    )
    with pytest.raises(GraphContractError):
        export_graph_receipt_to_usf_p7_worm(
            forged_receipt,
            policy_decision_id="pol-fnd003-graph-01",
        )
    assert "agi_core.copilot" not in sys.modules


def test_agi_n1_stages_compliance_e_script_verify_m6_com_usf_p7(tmp_path: Path) -> None:
    """`agi_n1_stages.compliance`, `agi_core.usf_p7_studio` e `scripts/verify_m6_compliance.py` exportam pacote M6 + USF P7 sem copilot."""
    import agi_core
    from agi_core.usf_p7_studio import (
        export_usf_p7_compliance_bundle as export_usf_p7_compliance_bundle_core,
    )
    from agi_n1_stages.compliance import UsfP7BundleProvider, export_usf_p7_compliance_bundle

    assert "agi_core.copilot" not in sys.modules
    provider = agi_core.get_usf_p7_studio_adapter()
    assert isinstance(provider, UsfP7BundleProvider)
    bundle_path = tmp_path / "m6_usf_p7_bundle.json"
    bundle = export_usf_p7_compliance_bundle(
        stage0_receipts=[_sample_stage0_receipt()],
        usf_p7_provider=provider,
        output_path=bundle_path,
    )
    core_bundle = export_usf_p7_compliance_bundle_core(
        stage0_receipts=[_sample_stage0_receipt()],
    )
    assert core_bundle["bundle_sha256"] == bundle["bundle_sha256"]
    assert bundle["schema_version"] == "arkhe.m6-usf-p7-bundle.v1"
    assert bundle["freeze_authorized"] is False
    assert bundle["freeze_gate_status"] == "NOT_AUTHORIZED"
    assert bundle["ui_security_authority"] == "NONE"
    assert bundle["policy_authority"] == "USF-FND-003"
    assert bundle["usf_p7_snapshot"]["labs_count"] == 25
    assert bundle_path.is_file()
    assert "agi_core.copilot" not in sys.modules

    script_bundle_path = tmp_path / "script_m6_usf_p7_bundle.json"
    env = {
        **dict(os.environ),
        "PYTHONPATH": ":".join(
            [
                str(REPO_ROOT / "packages" / "agi-core" / "src"),
                str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
                str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
                str(REPO_ROOT),
            ]
        ),
    }
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "verify_m6_compliance.py"),
            "--export-usf-p7-bundle",
            str(script_bundle_path),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["status"] == "OK"
    assert payload["usf_p7"]["freeze_gate_status"] == "NOT_AUTHORIZED"
    assert payload["usf_p7"]["ui_security_authority"] == "NONE"
    assert payload["usf_p7"]["policy_authority"] == "USF-FND-003"
    assert script_bundle_path.is_file()


def test_agievm_client_cli_subcomando_usf_p7_fail_closed(tmp_path: Path, capsys: Any) -> None:
    """`agievm usf-p7` delega ao núcleo USF P7 e emite envelope JSON fail-closed em adulteração."""
    from agievm_client import cli as agievm_cli
    from agievm_client.errors import ExitCodes

    out_path = tmp_path / "agievm_usf_p7.json"
    rc_snap = agievm_cli.main(["usf-p7", "snapshot", "--output", str(out_path)])
    assert rc_snap == ExitCodes.OK
    snap_out = json.loads(capsys.readouterr().out)
    assert snap_out["freeze_gate_status"] == "NOT_AUTHORIZED"
    assert snap_out["ui_security_authority"] == "NONE"
    assert snap_out["policy_authority"] == "USF-FND-003"

    rc_dag = agievm_cli.main(["usf-p7", "validate-dag"])
    assert rc_dag == ExitCodes.OK
    dag_out = json.loads(capsys.readouterr().out)
    assert dag_out["acyclic"] is True and dag_out["node_count"] == 25

    # Adulteração do snapshot deve retornar ExitCodes.VERIFICATION_ERROR com envelope JSON em stderr
    tampered = json.loads(out_path.read_text(encoding="utf-8"))
    tampered["ui_security_authority"] = "ROOT"
    out_path.write_text(json.dumps(tampered), encoding="utf-8")

    rc_bad = agievm_cli.main(["usf-p7", "snapshot", "--verify", str(out_path)])
    assert rc_bad == ExitCodes.VERIFICATION_ERROR
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["ok"] is False
    assert err_payload["command"] == "usf-p7"
    assert err_payload["rule_id"] == "XCF-008"


def test_copilot_effect_ledger_reconcilia_via_usf_p7_e_enforca_xcf002() -> None:
    """`reconcile_proposal_effect_via_usf_p7` conecta `ProposalEffectRecord` ao `receipt_kernel` e `XCF-002`."""
    from agi_core.copilot.effect_ledger import (
        EffectLedgerError,
        EffectLedgerState,
        ProposalEffectRecord,
        derive_operation_id,
        reconcile_proposal_effect_via_usf_p7,
    )
    from agi_core.usf_p7_studio import (
        UsfEvidenceRecordState,
        UsfP7ContractError,
        UsfP7RejectionCode,
        UsfWormRecord,
    )

    op_id = derive_operation_id("idem-usf-p7-reconcile-01")
    proposal_record = ProposalEffectRecord(
        idempotency_key="idem-usf-p7-reconcile-01",
        operation_id=op_id,
        proposal_id="exec-prop-9001",
        proposal_hash="0x" + "11" * 32,
        gate_address="0x" + "22" * 20,
        state=EffectLedgerState.RECONCILIATION_REQUIRED,
        fence=2,
        forwarded_to_attendant=False,
    )
    quarantined_worm = UsfWormRecord(
        record_id="evd-quarantine-9001",
        operation_id="rpc.evidence.submit",
        execution_id="exec-prop-9001",
        idempotency_key="idem-usf-p7-reconcile-01",
        state=UsfEvidenceRecordState.EFFECT_UNKNOWN_QUARANTINED,
        content_digest="sha256:" + "33" * 32,
        policy_decision_id="pol-fnd003-9001",
    )

    reconciled = reconcile_proposal_effect_via_usf_p7(
        proposal_record,
        worm_record=quarantined_worm,
        target_state=EffectLedgerState.COMMIT,
        receipt_digest_hex64="44" * 32,
    )
    assert reconciled.new_state == UsfEvidenceRecordState.RECONCILED
    assert reconciled.ledger_transition.to_state == EffectLedgerState.COMMIT
    assert reconciled.ledger_transition.fence == 3
    assert reconciled.policy_authority == "USF-FND-003"

    # execution_id divergente deve falhar fechado (XCF-002)
    wrong_worm = UsfWormRecord(
        record_id="evd-quarantine-other",
        operation_id="rpc.evidence.submit",
        execution_id="exec-prop-OUTRO",
        idempotency_key="idem-usf-p7-reconcile-01",
        state=UsfEvidenceRecordState.EFFECT_UNKNOWN_QUARANTINED,
    )
    with pytest.raises(UsfP7ContractError) as exc_xcf:
        reconcile_proposal_effect_via_usf_p7(
            proposal_record,
            worm_record=wrong_worm,
            target_state=EffectLedgerState.COMPENSATE,
        )
    assert exc_xcf.value.code == UsfP7RejectionCode.INVALID_STATE_PROMOTION
    assert exc_xcf.value.rule_id == "XCF-002"

    # ProposalEffectRecord fora de RECONCILIATION_REQUIRED deve falhar fechado
    committed_record = ProposalEffectRecord(
        idempotency_key="idem-usf-p7-reconcile-01",
        operation_id=op_id,
        proposal_id="exec-prop-9001",
        proposal_hash="0x" + "11" * 32,
        gate_address="0x" + "22" * 20,
        state=EffectLedgerState.COMMIT,
        fence=3,
        forwarded_to_attendant=True,
    )
    with pytest.raises(EffectLedgerError):
        reconcile_proposal_effect_via_usf_p7(
            committed_record,
            worm_record=quarantined_worm,
            target_state=EffectLedgerState.COMPENSATE,
        )


def _make_live_ac_matrix_telemetry_file(
    path: Path,
    *,
    measured_at_utc: str = "2026-12-27T12:00:00Z",
    max_age_seconds: int = 900,
) -> Path:
    from agi_core.langgraph_contract import canonical_json_dumps
    from agi_core.usf_p7_studio import (
        USF_AC_MATRIX_CANONICAL_GATES,
        USF_AC_MATRIX_CANONICAL_LABS,
        USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION,
        NormativeGatesSnapshot,
        TelemetryFreshnessStatus,
        UsfAcEpistemicClaim,
        UsfAcEvidenceVerdict,
        compute_usf_ac_matrix_telemetry_jcs_sha256,
    )

    unimplemented = {"LAB-08", "LAB-19"}
    payload: dict[str, Any] = {
        "schema_version": USF_AC_MATRIX_TELEMETRY_SCHEMA_VERSION,
        "measured_at_utc": measured_at_utc,
        "max_age_seconds": max_age_seconds,
        "status": TelemetryFreshnessStatus.VERIFIED.value,
        "normative_gates": NormativeGatesSnapshot.canonical().to_dict(),
        "ac_gates": [
            {
                "ac_id": ac_id,
                "criterion": criterion,
                "expected_evidence": expected_evidence,
                "test_symbol": test_symbol,
                "verdict": UsfAcEvidenceVerdict.PASS.value,
                "evidence_digest": "sha256:" + hashlib.sha256(f"ac:{ac_id}".encode()).hexdigest(),
                "summary_pt_br": f"{ac_id} aprovado.",
            }
            for ac_id, criterion, expected_evidence, test_symbol in USF_AC_MATRIX_CANONICAL_GATES
        ],
        "labs": [
            {
                "lab_id": lab_id,
                "domain": domain,
                "implemented": lab_id not in unimplemented,
                "epistemic_claim": (
                    UsfAcEpistemicClaim.VERIFIED.value
                    if lab_id not in unimplemented
                    else UsfAcEpistemicClaim.DECLARED.value
                ),
                "verdict": (
                    UsfAcEvidenceVerdict.PASS.value
                    if lab_id not in unimplemented
                    else UsfAcEvidenceVerdict.NOT_RUN.value
                ),
                "probe_digest": "sha256:" + hashlib.sha256(f"lab:{lab_id}".encode()).hexdigest(),
                "summary_pt_br": (
                    f"{lab_id} verificado."
                    if lab_id not in unimplemented
                    else f"{lab_id} declarado (não implementado)."
                ),
            }
            for lab_id, domain in USF_AC_MATRIX_CANONICAL_LABS
        ],
    }
    payload["jcs_sha256"] = compute_usf_ac_matrix_telemetry_jcs_sha256(payload)
    path.write_text(canonical_json_dumps(payload), encoding="utf-8")
    return path


def test_usf_ac_matrix_live_telemetry_consumers_cli_m6_e_isolamento_tcb(
    tmp_path: Path, capsys: Any
) -> None:
    """Teste consumidor ponta a ponta: falha imediatamente se o validador vivo for removido ou substituído por estado estático."""
    from agi_core.usf_p7_studio import export_usf_p7_compliance_bundle
    from agievm_client import cli as agievm_cli
    from agievm_client.errors import ExitCodes

    # 1. `agievm usf-p7 ac-matrix-telemetry` sem arquivo -> FAIL_CLOSED_MISSING (exit 3)
    rc_missing = agievm_cli.main(
        ["usf-p7", "ac-matrix-telemetry", "--now-utc", "2026-12-27T12:05:00Z"]
    )
    assert rc_missing == ExitCodes.VERIFICATION_ERROR
    out_missing = json.loads(capsys.readouterr().out)
    assert out_missing["status"] == "FAIL_CLOSED_MISSING"
    assert out_missing["passed_ac_count"] is None
    assert out_missing["implemented_lab_count"] is None
    assert out_missing["snapshot"] is None

    # 2. Com arquivo válido -> VERIFIED (exit 0); expirado -> FAIL_CLOSED_EXPIRED (exit 3)
    telemetry_path = _make_live_ac_matrix_telemetry_file(
        tmp_path / "live_ac_matrix.json",
        measured_at_utc="2026-12-27T12:00:00Z",
        max_age_seconds=900,
    )
    rc_ok = agievm_cli.main(
        [
            "usf-p7",
            "ac-matrix-telemetry",
            "--input",
            str(telemetry_path),
            "--now-utc",
            "2026-12-27T12:10:00Z",
        ]
    )
    assert rc_ok == ExitCodes.OK
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["status"] == "VERIFIED"
    assert out_ok["passed_ac_count"] == 16
    assert out_ok["implemented_lab_count"] == 23

    rc_exp = agievm_cli.main(
        [
            "usf-p7",
            "ac-matrix-telemetry",
            "--input",
            str(telemetry_path),
            "--now-utc",
            "2026-12-27T12:15:01Z",
        ]
    )
    assert rc_exp == ExitCodes.VERIFICATION_ERROR
    out_exp = json.loads(capsys.readouterr().out)
    assert out_exp["status"] == "FAIL_CLOSED_EXPIRED"
    assert out_exp["snapshot"] is None

    # 3. `agievm usf-p7 snapshot` e `bundle` carregam telemetria viva ou rebaixam fail-closed
    rc_snap_live = agievm_cli.main(
        [
            "usf-p7",
            "snapshot",
            "--ac-matrix-telemetry",
            str(telemetry_path),
            "--now-utc",
            "2026-12-27T12:05:00Z",
        ]
    )
    assert rc_snap_live == ExitCodes.OK
    snap_live_out = json.loads(capsys.readouterr().out)
    assert snap_live_out["ac_matrix_telemetry"]["status"] == "VERIFIED"
    assert snap_live_out["ac_matrix_telemetry"]["passed_ac_count"] == 16

    # 4. `python3 -O scripts/verify_m6_compliance.py` preserva isolamento TCB e reflete telemetria viva
    env = {
        **dict(os.environ),
        "PYTHONPATH": ":".join(
            [
                str(REPO_ROOT / "packages" / "agi-core" / "src"),
                str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
                str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
                str(REPO_ROOT),
            ]
        ),
    }
    m6_missing_bundle = tmp_path / "m6_missing.json"
    proc_missing = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / "scripts" / "verify_m6_compliance.py"),
            "--export-usf-p7-bundle",
            str(m6_missing_bundle),
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing.returncode == 0, f"stderr={proc_missing.stderr}"
    m6_missing_out = json.loads(proc_missing.stdout)
    assert m6_missing_out["usf_p7"]["ac_matrix_telemetry_status"] == "FAIL_CLOSED_MISSING"
    assert m6_missing_out["usf_p7"]["ac_matrix_passed_count"] is None
    assert m6_missing_out["usf_p7"]["ac_matrix_implemented_lab_count"] is None

    m6_live_bundle = tmp_path / "m6_live.json"
    proc_live = subprocess.run(
        [
            sys.executable,
            "-O",
            str(REPO_ROOT / "scripts" / "verify_m6_compliance.py"),
            "--export-usf-p7-bundle",
            str(m6_live_bundle),
            "--ac-matrix-telemetry",
            str(telemetry_path),
            "--now-utc",
            "2026-12-27T12:05:00Z",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_live.returncode == 0, f"stderr={proc_live.stderr}"
    m6_live_out = json.loads(proc_live.stdout)
    assert m6_live_out["usf_p7"]["ac_matrix_telemetry_status"] == "VERIFIED"
    assert m6_live_out["usf_p7"]["ac_matrix_passed_count"] == 16
    assert m6_live_out["usf_p7"]["ac_matrix_implemented_lab_count"] == 23

    # 5. `export_usf_p7_compliance_bundle` sem telemetria -> FAIL_CLOSED_MISSING (sem `copilot` carregado)
    if "agi_core.copilot" not in sys.modules:
        import agi_core
        from agi_n1_stages.compliance import (
            export_usf_p7_compliance_bundle as export_usf_p7_compliance_bundle_tcb,
        )

        bundle_no_tel = export_usf_p7_compliance_bundle(
            stage0_receipts=[_sample_stage0_receipt()],
        )
        assert bundle_no_tel["ac_matrix_telemetry"]["status"] == "FAIL_CLOSED_MISSING"
        assert bundle_no_tel["ac_matrix_telemetry"]["passed_ac_count"] is None
        bundle_no_tel_tcb = export_usf_p7_compliance_bundle_tcb(
            stage0_receipts=[_sample_stage0_receipt()],
            usf_p7_provider=agi_core.get_usf_p7_studio_adapter(),
        )
        assert bundle_no_tel_tcb["bundle_sha256"] == bundle_no_tel["bundle_sha256"]
        assert "agi_core.copilot" not in sys.modules


def test_f01_consumer_snapshot_verify_rejeita_chave_duplicada_e_nan(tmp_path: Path) -> None:
    """F0.1 consumidor: `usf_p7_studio snapshot --verify` rejeita chave duplicada e `NaN` fail-closed."""
    from agi_core import usf_p7_studio
    from agi_core.langgraph_contract import LangGraphContractError

    snap_file = tmp_path / "consumer_snap.json"
    assert usf_p7_studio.main(["snapshot", "--output", str(snap_file)]) == 0
    raw = snap_file.read_text(encoding="utf-8")

    dup_file = tmp_path / "consumer_dup.json"
    dup_file.write_text(
        raw.replace(
            '"freeze_authorized": false',
            '"freeze_authorized": true, "freeze_authorized": false',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(LangGraphContractError, match="chave JSON duplicada"):
        usf_p7_studio.main(["snapshot", "--verify", str(dup_file)])

    nan_file = tmp_path / "consumer_nan.json"
    nan_file.write_text('{"score": NaN}', encoding="utf-8")
    with pytest.raises(LangGraphContractError, match="constante JSON não-finita"):
        usf_p7_studio.main(["snapshot", "--verify", str(nan_file)])


@pytest.mark.parametrize("ws", [" ", "\t", "\n"])
def test_f01_consumer_copilot_hex_boundaries_reject_ascii_whitespace(ws: str) -> None:
    """F0.1 consumidor: `copilot.schemas` e `copilot.effect_ledger` rejeitam whitespace ASCII em hex."""
    from agi_core.copilot.effect_ledger import AacaOperationalSeamError, validate_aaca_digest_hex
    from agi_core.copilot.schemas import (
        normalize_address,
        normalize_bytes32,
        normalize_hex_bytes,
    )

    assert normalize_hex_bytes("0x") == "0x"
    assert normalize_hex_bytes("0x00ab") == "0x00ab"

    with pytest.raises(ValueError):
        normalize_bytes32("0x" + ("aa" * 31) + (ws * 2), "bytes32")
    with pytest.raises(ValueError):
        normalize_address("0x" + ("bb" * 19) + (ws * 2), "address")
    for bad_hex in (f"0xaa{ws * 2}bb", f"{ws * 2}", f"0x{ws * 2}"):
        with pytest.raises(ValueError):
            normalize_hex_bytes(bad_hex, "bytes")

    with pytest.raises(AacaOperationalSeamError, match="FAIL_CLOSED"):
        validate_aaca_digest_hex(("ab" * 31) + (ws * 2), field_name="card_digest")


def _active_logical_lines(text: str) -> list[str]:
    """Retorna linhas lógicas não comentadas, unindo continuações com barra invertida."""
    logical: list[str] = []
    buffer = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer = f"{buffer} {stripped[:-1].strip()}".strip()
        else:
            combined = f"{buffer} {stripped}".strip()
            buffer = ""
            if combined and not combined.startswith("#"):
                logical.append(combined)
    if buffer:
        logical.append(buffer)
    return logical


def test_all_agi_core_package_tests_are_wired_in_ci_and_makefile() -> None:
    """Falha fechado se qualquer `packages/agi-core/tests/test_*.py` ficar órfão no CI ou Makefile."""
    import re

    import yaml

    agi_core_tests_dir = REPO_ROOT / "packages" / "agi-core" / "tests"
    discovered = sorted(
        path.relative_to(REPO_ROOT).as_posix() for path in agi_core_tests_dir.rglob("test_*.py")
    )
    assert discovered, f"FAIL_CLOSED: nenhuma suíte encontrada em {agi_core_tests_dir}"

    dynamic_glob = "packages/agi-core/tests/test_*.py"
    top_level_discovered = {
        path.relative_to(REPO_ROOT).as_posix() for path in agi_core_tests_dir.glob("test_*.py")
    }

    ci_path = REPO_ROOT / ".github" / "workflows" / "ci-python.yml"
    makefile_path = REPO_ROOT / "Makefile"
    ci_text = ci_path.read_text(encoding="utf-8")
    makefile_text = makefile_path.read_text(encoding="utf-8")
    ci_lines = _active_logical_lines(ci_text)
    makefile_lines = _active_logical_lines(makefile_text)

    def _has_dynamic_isolated_ci_job(workflow_text: str) -> bool:
        workflow = yaml.safe_load(workflow_text)
        if not isinstance(workflow, dict):
            return False
        jobs = workflow.get("jobs")
        if not isinstance(jobs, dict):
            return False
        job = jobs.get("test-agi-core-security")
        if not isinstance(job, dict):
            return False
        steps = job.get("steps")
        if not isinstance(steps, list):
            return False
        for step in steps:
            if not isinstance(step, dict):
                continue
            run_script = step.get("run")
            if not isinstance(run_script, str) or dynamic_glob not in run_script:
                continue
            loop_match = re.search(r"\bfor\s+(\w+)\s+in\b", run_script)
            if loop_match is None:
                continue
            loop_var = re.escape(loop_match.group(1))
            if re.search(rf"\bpytest\b[^\n]*\$\{{?{loop_var}\}}?", run_script):
                return True
        return False

    def _has_dynamic_isolated_makefile_target(raw_makefile: str) -> bool:
        target_match = re.search(
            r"^test-agi-core-security:\s*\n((?:\t.*\n?)+)",
            raw_makefile,
            flags=re.MULTILINE,
        )
        if target_match is None:
            return False
        recipe = target_match.group(1)
        if dynamic_glob not in recipe:
            return False
        loop_match = re.search(r"\bfor\s+(\w+)\s+in\b", recipe)
        if loop_match is None:
            return False
        loop_var = re.escape(loop_match.group(1))
        return bool(re.search(rf"\bpytest\b[^\n]*\$\$?\{{?{loop_var}\}}?", recipe))

    has_dynamic_ci = _has_dynamic_isolated_ci_job(ci_text)
    has_dynamic_makefile = _has_dynamic_isolated_makefile_target(makefile_text)

    missing_in_ci = [
        rel
        for rel in discovered
        if not (has_dynamic_ci and rel in top_level_discovered)
        and not any(rel in line for line in ci_lines)
    ]
    missing_in_makefile = [
        rel
        for rel in discovered
        if not (has_dynamic_makefile and rel in top_level_discovered)
        and not any(rel in line for line in makefile_lines)
    ]

    assert not missing_in_ci, (
        "FAIL_CLOSED: suítes órfãs em packages/agi-core/tests/ ausentes em "
        f".github/workflows/ci-python.yml: {missing_in_ci}"
    )
    assert not missing_in_makefile, (
        "FAIL_CLOSED: suítes órfãs em packages/agi-core/tests/ ausentes no "
        f"Makefile: {missing_in_makefile}"
    )

    # `test_receipt_kernel_workload_id.py` exige invocação `pytest` isolada (TCB `ALLOWED_RECEIPT_KERNEL_MODULES`).
    isolated_suite = "packages/agi-core/tests/test_receipt_kernel_workload_id.py"
    assert isolated_suite in top_level_discovered, (
        f"FAIL_CLOSED: `{isolated_suite}` ausente em {agi_core_tests_dir}."
    )
    test_path_pattern = re.compile(r"(?:[A-Za-z0-9_./-]+/)?test_[A-Za-z0-9_]+\.py")

    def _has_isolated_pytest_invocation(lines: list[str]) -> bool:
        for line in lines:
            if isolated_suite not in line or "pytest" not in line:
                continue
            referenced_tests = test_path_pattern.findall(line)
            if referenced_tests == [isolated_suite]:
                return True
        return False

    assert has_dynamic_ci or _has_isolated_pytest_invocation(ci_lines), (
        f"FAIL_CLOSED: `{isolated_suite}` deve ser executado em invocação `pytest` isolada "
        "em `.github/workflows/ci-python.yml`."
    )
    assert has_dynamic_makefile or _has_isolated_pytest_invocation(makefile_lines), (
        f"FAIL_CLOSED: `{isolated_suite}` deve ser executado em invocação `pytest` isolada "
        "no `Makefile`."
    )
