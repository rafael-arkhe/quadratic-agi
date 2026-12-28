"""Testes de integração consumidores do núcleo **USF P7 · Unified Studio** entre pacotes.

Valida conexões reais (sem mocks/stubs vazios) entre `agi_core.usf_p7_studio` e:
- `agi_core.__init__` (`get_usf_p7_studio_adapter`, isolamento sem `agi_core.copilot`);
- `agi_core.release_manifest` (artefato canônico, smoke checks SDK/CLI e subcomando `usf-p7-snapshot`);
- `agi_core.stateful_graph` (`export_graph_receipt_to_usf_p7_worm` e rejeição de adulteração);
- `agi_n1_stages.compliance` (`export_usf_p7_compliance_bundle`, preservando isolamento);
- `scripts/verify_m6_compliance.py` (`--export-usf-p7-bundle`);
- `agievm_client.cli` (`agievm usf-p7 snapshot|validate-dag|xcf-status|views` e erro fail-closed);
- `agi_core.copilot.effect_ledger` (`reconcile_proposal_effect_via_usf_p7`, regra `XCF-002`).
"""

from __future__ import annotations

import hashlib
import json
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
    """`agi_n1_stages.compliance` e `scripts/verify_m6_compliance.py` exportam pacote M6 + USF P7 sem copilot."""
    from agi_n1_stages.compliance import export_usf_p7_compliance_bundle

    assert "agi_core.copilot" not in sys.modules
    bundle_path = tmp_path / "m6_usf_p7_bundle.json"
    bundle = export_usf_p7_compliance_bundle(
        stage0_receipts=[_sample_stage0_receipt()],
        output_path=bundle_path,
    )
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
        **dict(subprocess.os.environ),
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
