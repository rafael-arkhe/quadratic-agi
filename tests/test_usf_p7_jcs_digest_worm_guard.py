"""Testes de integração ponta a ponta para digest SHA-256 JCS (RFC 8785) e bloqueio fail-closed WORM no USF P7.

Guardrail mecânico ("Se eu deletar isto, qual teste falha?"):
- `test_agievm_usf_p7_bundle_digest_verification_rejects_tampering`: falha imediatamente
  se a verificação de digest SHA-256 JCS (RFC 8785) em `agievm usf-p7` ou em
  `scripts/verify_m6_compliance.py --export-usf-p7-bundle` for removida ou enfraquecida.
- `test_freeze_gate_and_usf_fnd_003_violation_blocks_effect_ledger_and_records_worm`: falha
  imediatamente se o bloqueio fail-closed automático em `stateful_graph.py` ou
  `copilot/effect_ledger.py` (`XCF-002`) ou o registro na trilha WORM for removido.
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
from agi_core.langgraph_contract import canonical_json_dumps, strict_json_loads
from agi_core.receipt_kernel import EffectLedgerState
from agi_core.stateful_graph import (
    FunctionGraphNode,
    JsonlWalCheckpointStore,
    StatefulAgentGraph,
)
from agi_core.usf_p7_studio import (
    ORIGINAL_RC4_SOURCE_127ED848,
    USF_P7_BUNDLE_CANONICALIZATION,
    USF_P7_FREEZE_GATE_STATUS,
    USF_P7_POLICY_AUTHORITY,
    USF_P7_UI_SECURITY_AUTHORITY,
    USF_P7_UI_SECURITY_AUTHORITY_LABEL,
    UsfBundleDigestGatePort,
    UsfBundleIntegrityError,
    UsfEvidenceRecordState,
    UsfFreezeGateViolationError,
    UsfP7RejectionCode,
    UsfP7StudioAdapter,
    UsfStorageClass,
    UsfWormRecord,
    WormBlockReceipt,
    compute_usf_bundle_jcs_sha256,
    export_usf_p7_bundle,
    verify_usf_p7_bundle_jcs,
)
from agievm_client.cli import main as agievm_cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]


def _read_worm_lines(path: Path) -> list[dict[str, Any]]:
    raw_lines = [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [strict_json_loads(line) for line in raw_lines]


def test_agievm_usf_p7_bundle_digest_verification_rejects_tampering(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valida ponta a ponta SHA-256 JCS (RFC 8785) via `agievm usf-p7` e `verify_m6_compliance.py`."""
    adapter = UsfP7StudioAdapter()
    assert isinstance(adapter, UsfBundleDigestGatePort)

    # 1. Exportar bundle via `agievm usf-p7 bundle --output ...` e verificar digest JCS
    cli_bundle_path = tmp_path / "agievm_usf_p7_bundle.json"
    rc_export = agievm_cli_main(["usf-p7", "bundle", "--output", str(cli_bundle_path)])
    assert rc_export == 0
    export_stdout = strict_json_loads(capsys.readouterr().out)
    assert cli_bundle_path.is_file()

    # Verificar portões normativos obrigatórios
    assert export_stdout["canonicalization"] == USF_P7_BUNDLE_CANONICALIZATION == "RFC8785-JCS"
    assert export_stdout["freeze_authorized"] is False
    assert export_stdout["freeze_gate_status"] == USF_P7_FREEZE_GATE_STATUS == "NOT_AUTHORIZED"
    assert export_stdout["ui_security_authority"] == USF_P7_UI_SECURITY_AUTHORITY == "NONE"
    assert (
        export_stdout["ui_security_authority_label"]
        == USF_P7_UI_SECURITY_AUTHORITY_LABEL
        == "Sem autoridade de segurança"
    )
    assert export_stdout["policy_authority"] == USF_P7_POLICY_AUTHORITY == "USF-FND-003"
    assert (
        export_stdout["original_rc4_source_127ed848"]
        == ORIGINAL_RC4_SOURCE_127ED848
        == "NOT_RECOVERED"
    )

    # Recomposição independente do SHA-256 RFC 8785 JCS
    body_without_digest = {k: v for k, v in export_stdout.items() if k != "bundle_sha256"}
    independent_jcs_sha256 = hashlib.sha256(
        canonical_json_dumps(body_without_digest).encode("utf-8")
    ).hexdigest()
    assert export_stdout["bundle_sha256"] == independent_jcs_sha256
    assert compute_usf_bundle_jcs_sha256(export_stdout) == independent_jcs_sha256

    # Verificar via `agievm usf-p7 verify-bundle --input ...`
    rc_verify = agievm_cli_main(["usf-p7", "verify-bundle", "--input", str(cli_bundle_path)])
    assert rc_verify == 0
    verify_stdout = strict_json_loads(capsys.readouterr().out)
    assert verify_stdout["verified"] is True
    assert verify_stdout["bundle_sha256"] == independent_jcs_sha256

    # 2. Exportar bundle combinado via `scripts/verify_m6_compliance.py --export-usf-p7-bundle`
    # em subprocesso isolado para garantir isolamento de TCB (`agi_core.copilot` não carregado).
    m6_bundle_path = tmp_path / "m6_usf_p7_bundle.json"
    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(
        [
            str(REPO_ROOT / "packages" / "agi-core" / "src"),
            str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
            str(REPO_ROOT / "packages" / "agievm-client" / "src"),
            str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
            str(REPO_ROOT),
        ]
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "verify_m6_compliance.py"),
            "--export-usf-p7-bundle",
            str(m6_bundle_path),
        ],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert proc.returncode == 0, f"Falha em verify_m6_compliance.py: {proc.stderr}"
    m6_stdout = strict_json_loads(proc.stdout)
    assert m6_stdout["status"] == "OK"
    assert m6_stdout["usf_p7"]["canonicalization"] == "RFC8785-JCS"
    assert m6_stdout["usf_p7"]["freeze_gate_status"] == "NOT_AUTHORIZED"
    assert m6_stdout["usf_p7"]["ui_security_authority"] == "NONE"
    assert m6_stdout["usf_p7"]["policy_authority"] == "USF-FND-003"
    assert m6_stdout["usf_p7"]["original_rc4_source_127ed848"] == "NOT_RECOVERED"
    assert m6_bundle_path.is_file()

    # Verificar bundle M6 via `agievm usf-p7 verify-bundle`
    rc_m6_verify = agievm_cli_main(["usf-p7", "verify-bundle", "--input", str(m6_bundle_path)])
    assert rc_m6_verify == 0
    m6_verify_stdout = strict_json_loads(capsys.readouterr().out)
    assert m6_verify_stdout["verified"] is True
    assert m6_verify_stdout["bundle_sha256"] == m6_stdout["usf_p7"]["bundle_sha256"]

    # 3. Adulterar payload do bundle M6 e comprovar rejeição fail-closed + registro na trilha WORM
    tampered_bundle = strict_json_loads(m6_bundle_path.read_bytes())
    tampered_bundle["m6_audit_trail"]["total_controls"] = 999
    tampered_path = tmp_path / "tampered_m6_bundle.json"
    tampered_path.write_text(
        json.dumps(tampered_bundle, indent=2, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    worm_trail_path = tmp_path / "worm_cli_blocks.jsonl"

    with pytest.raises(UsfBundleIntegrityError) as exc_tamper:
        verify_usf_p7_bundle_jcs(tampered_path)
    assert exc_tamper.value.code == UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH

    rc_tampered = agievm_cli_main(
        [
            "usf-p7",
            "verify-bundle",
            "--input",
            str(tampered_path),
            "--worm-trail",
            str(worm_trail_path),
            "--execution-id",
            "exec-cli-tamper-001",
        ]
    )
    assert rc_tampered != 0
    captured = capsys.readouterr()
    err_envelope = strict_json_loads(captured.err)
    assert err_envelope["verified"] is False
    assert err_envelope["error_code"] == UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH.value
    assert "worm_receipt_id" in err_envelope
    assert "worm_digest" in err_envelope

    worm_events = _read_worm_lines(worm_trail_path)
    assert len(worm_events) == 1
    assert worm_events[0]["execution_id"] == "exec-cli-tamper-001"
    assert worm_events[0]["violation_code"] == UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH.value
    assert worm_events[0]["worm_record"]["storage_class"] == UsfStorageClass.WORM_PROTECTED.value
    assert worm_events[0]["original_rc4_source_127ed848"] == "NOT_RECOVERED"

    # 4. Telemetria AC-01..AC-16 forjada (VERIFIED sem snapshot válido) mesmo com bundle_sha256
    # recalculado deve falhar fechado e gravar recibo na trilha WORM.
    forged_telemetry_bundle = strict_json_loads(cli_bundle_path.read_bytes())
    assert forged_telemetry_bundle["ac_matrix_telemetry"]["status"] == "FAIL_CLOSED_MISSING"
    forged_telemetry_bundle["ac_matrix_telemetry"]["status"] = "VERIFIED"
    forged_telemetry_bundle["ac_matrix_telemetry"]["passed_ac_count"] = 16
    forged_telemetry_bundle["bundle_sha256"] = compute_usf_bundle_jcs_sha256(
        forged_telemetry_bundle
    )
    forged_tel_path = tmp_path / "forged_telemetry_bundle.json"
    forged_tel_path.write_text(
        json.dumps(forged_telemetry_bundle, indent=2, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    rc_forged_tel = agievm_cli_main(
        [
            "usf-p7",
            "verify-bundle",
            "--input",
            str(forged_tel_path),
            "--worm-trail",
            str(worm_trail_path),
            "--execution-id",
            "exec-cli-forged-telemetry-002",
        ]
    )
    assert rc_forged_tel != 0
    forged_err = strict_json_loads(capsys.readouterr().err)
    assert forged_err["verified"] is False
    assert forged_err["error_code"] == UsfP7RejectionCode.TELEMETRY_INVALID.value
    worm_events_after = _read_worm_lines(worm_trail_path)
    assert len(worm_events_after) == 2
    assert worm_events_after[1]["execution_id"] == "exec-cli-forged-telemetry-002"
    assert worm_events_after[1]["violation_code"] == UsfP7RejectionCode.TELEMETRY_INVALID.value


def test_freeze_gate_and_usf_fnd_003_violation_blocks_effect_ledger_and_records_worm(
    tmp_path: Path,
) -> None:
    """Valida bloqueio fail-closed automático em `stateful_graph.py` e `copilot/effect_ledger.py` (`XCF-002`) com trilha WORM."""
    from agi_core.copilot.effect_ledger import (
        SqliteProposalEffectLedger,
        reconcile_proposal_effect_via_usf_p7,
    )

    valid_bundle = export_usf_p7_bundle()
    worm_trail_path = tmp_path / "worm_blocks.jsonl"
    recorded_receipts: list[WormBlockReceipt] = []

    # --- 1. Bloqueio em `stateful_graph.py` ANTES de executar qualquer nó ---
    node_calls: list[str] = []

    def _side_effect_node(state: dict[str, Any]) -> dict[str, Any]:
        node_calls.append("executado")
        return {**state, "executado": True}

    checkpoint_store = JsonlWalCheckpointStore(tmp_path / "graph_wal.jsonl")
    graph = StatefulAgentGraph(
        nodes=[FunctionGraphNode("passo_critico", _side_effect_node)],
        checkpoint_store=checkpoint_store,
        graph_id="grafo-usf-p7",
    )

    # 1a. Violação de Freeze Gate (mesmo recalculando digest JCS)
    bad_freeze_bundle = dict(valid_bundle)
    bad_freeze_bundle["freeze_authorized"] = True
    bad_freeze_bundle["freeze_gate_status"] = "AUTHORIZED"
    bad_freeze_bundle["bundle_sha256"] = compute_usf_bundle_jcs_sha256(bad_freeze_bundle)

    with pytest.raises(UsfFreezeGateViolationError) as exc_graph_freeze:
        graph.run(
            {"entrada": "teste"},
            run_id="run-graph-freeze-001",
            usf_p7_bundle=bad_freeze_bundle,
            worm_trail_path=worm_trail_path,
            worm_sink=recorded_receipts.append,
        )
    assert exc_graph_freeze.value.code == UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED
    assert exc_graph_freeze.value.worm_receipt is not None
    assert node_calls == []

    # 1b. Violação de autoridade normativa USF-FND-003
    bad_policy_bundle = dict(valid_bundle)
    bad_policy_bundle["policy_authority"] = "POLICY-NAO-AUTORIZADA"
    bad_policy_bundle["bundle_sha256"] = compute_usf_bundle_jcs_sha256(bad_policy_bundle)

    with pytest.raises(UsfFreezeGateViolationError) as exc_graph_policy:
        graph.run(
            {"entrada": "teste"},
            run_id="run-graph-policy-002",
            usf_p7_bundle=bad_policy_bundle,
            worm_trail_path=worm_trail_path,
            worm_sink=recorded_receipts.append,
        )
    assert exc_graph_policy.value.code == UsfP7RejectionCode.POLICY_NOT_AUTHORIZED
    assert exc_graph_policy.value.worm_receipt is not None
    assert node_calls == []

    # 1c. Violação de ORIGINAL_RC4_SOURCE_127ED848
    bad_rc4_bundle = dict(valid_bundle)
    bad_rc4_bundle["original_rc4_source_127ed848"] = "RECOVERED"
    bad_rc4_bundle["bundle_sha256"] = compute_usf_bundle_jcs_sha256(bad_rc4_bundle)

    with pytest.raises(UsfFreezeGateViolationError) as exc_graph_rc4:
        graph.run(
            {"entrada": "teste"},
            run_id="run-graph-rc4-003",
            usf_p7_bundle=bad_rc4_bundle,
            worm_trail_path=worm_trail_path,
            worm_sink=recorded_receipts.append,
        )
    assert exc_graph_rc4.value.code == UsfP7RejectionCode.RC4_SOURCE_INVARIANT_VIOLATED
    assert node_calls == []

    # --- 2. Bloqueio em `copilot/effect_ledger.py` (`XCF-002`) sem mutar SQLite ---
    ledger = SqliteProposalEffectLedger(tmp_path / "effect_ledger.sqlite3")
    proposal_hash = "0x" + "11" * 32
    gate_addr = "0x" + "22" * 20

    # 2a. `reserve()` bloqueado por Freeze Gate violado
    with pytest.raises(UsfFreezeGateViolationError) as exc_ledger_freeze:
        ledger.reserve(
            idempotency_key="idem-bloqueada-freeze",
            proposal_id="prop-freeze-001",
            proposal_hash=proposal_hash,
            gate_address=gate_addr,
            usf_p7_bundle=bad_freeze_bundle,
            worm_trail_path=worm_trail_path,
            worm_sink=recorded_receipts.append,
        )
    assert exc_ledger_freeze.value.code == UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED
    assert exc_ledger_freeze.value.worm_receipt is not None
    assert ledger.get("idem-bloqueada-freeze") is None

    # 2b. `reserve()` bloqueado por violação de digest JCS
    bad_digest_bundle = dict(valid_bundle)
    bad_digest_bundle["labs_count"] = 24
    with pytest.raises(UsfBundleIntegrityError) as exc_ledger_digest:
        ledger.reserve(
            idempotency_key="idem-bloqueada-digest",
            proposal_id="prop-digest-002",
            proposal_hash=proposal_hash,
            gate_address=gate_addr,
            usf_p7_bundle=bad_digest_bundle,
            worm_trail_path=worm_trail_path,
            worm_sink=recorded_receipts.append,
        )
    assert exc_ledger_digest.value.code == UsfP7RejectionCode.BUNDLE_DIGEST_MISMATCH
    assert ledger.get("idem-bloqueada-digest") is None

    # 2c. Fluxo válido -> quarentena `RECONCILIATION_REQUIRED` -> `reconcile` e
    # `reconcile_proposal_effect_via_usf_p7` bloqueados por violação `USF-FND-003`
    reservation = ledger.reserve(
        idempotency_key="idem-valida-xcf002",
        proposal_id="prop-xcf002-003",
        proposal_hash=proposal_hash,
        gate_address=gate_addr,
        usf_p7_bundle=valid_bundle,
        worm_trail_path=worm_trail_path,
        worm_sink=recorded_receipts.append,
    )
    assert reservation.record.state == EffectLedgerState.PREPARE
    dispatched = ledger.transition(
        idempotency_key="idem-valida-xcf002",
        to_state=EffectLedgerState.EXECUTE,
        expected_fence=reservation.record.fence,
        expected_from_state=EffectLedgerState.PREPARE,
    )
    quarantined = ledger.transition(
        idempotency_key="idem-valida-xcf002",
        to_state=EffectLedgerState.RECONCILIATION_REQUIRED,
        reason="timeout_rpc_xcf002",
        expected_fence=dispatched.fence,
        expected_from_state=EffectLedgerState.EXECUTE,
    )
    assert quarantined.state == EffectLedgerState.RECONCILIATION_REQUIRED

    with pytest.raises(UsfFreezeGateViolationError) as exc_reconcile_policy:
        ledger.reconcile(
            idempotency_key="idem-valida-xcf002",
            resolution=EffectLedgerState.COMPENSATE,
            reason="tentativa_sem_usf_fnd_003",
            usf_p7_bundle=bad_policy_bundle,
            worm_trail_path=worm_trail_path,
            worm_sink=recorded_receipts.append,
        )
    assert exc_reconcile_policy.value.code == UsfP7RejectionCode.POLICY_NOT_AUTHORIZED
    still_quarantined = ledger.get("idem-valida-xcf002")
    assert still_quarantined is not None
    assert still_quarantined.state == EffectLedgerState.RECONCILIATION_REQUIRED

    worm_record = UsfWormRecord(
        record_id="evd-xcf002-003",
        operation_id="rpc.evidence.submit",
        execution_id="prop-xcf002-003",
        idempotency_key="idem-valida-xcf002",
        state=UsfEvidenceRecordState.RECONCILIATION_REQUIRED,
        storage_class=UsfStorageClass.WORM_PROTECTED,
        content_digest="sha256:" + "aa" * 32,
        policy_decision_id="pol-fnd003-003",
    )
    with pytest.raises(UsfFreezeGateViolationError) as exc_xcf_helper:
        reconcile_proposal_effect_via_usf_p7(
            quarantined,
            worm_record=worm_record,
            target_state=EffectLedgerState.COMPENSATE,
            usf_p7_bundle=bad_freeze_bundle,
            worm_trail_path=worm_trail_path,
            worm_sink=recorded_receipts.append,
        )
    assert exc_xcf_helper.value.code == UsfP7RejectionCode.FREEZE_NOT_AUTHORIZED

    # --- 3. Conferir trilha WORM append-only persistida e sincronizada com o sink ---
    worm_events = _read_worm_lines(worm_trail_path)
    assert len(recorded_receipts) == 7
    assert len(worm_events) == 7
    recorded_sources = [event["source_component"] for event in worm_events]
    assert "stateful_graph:grafo-usf-p7" in recorded_sources
    assert "effect_ledger:XCF-002:reserve" in recorded_sources
    assert "effect_ledger:XCF-002:reconcile" in recorded_sources
    assert "effect_ledger:XCF-002" in recorded_sources
    for event in worm_events:
        assert event["freeze_authorized"] is False
        assert event["freeze_gate_status"] == "NOT_AUTHORIZED"
        assert event["ui_security_authority"] == "NONE"
        assert event["policy_authority"] == "USF-FND-003"
        assert event["original_rc4_source_127ed848"] == "NOT_RECOVERED"
        assert event["worm_record"]["storage_class"] == UsfStorageClass.WORM_PROTECTED.value

    # --- 4. Com bundle válido, tanto `stateful_graph` quanto `effect_ledger` avançam normalmente ---
    graph_receipt = graph.run(
        {"entrada": "ok"},
        run_id="run-graph-valido-004",
        usf_p7_bundle=valid_bundle,
        worm_trail_path=worm_trail_path,
        worm_sink=recorded_receipts.append,
    )
    assert graph_receipt.status == "COMPLETED"
    assert node_calls == ["executado"]

    reconciled_xcf = reconcile_proposal_effect_via_usf_p7(
        quarantined,
        worm_record=worm_record,
        target_state=EffectLedgerState.COMPENSATE,
        usf_p7_bundle=valid_bundle,
        worm_trail_path=worm_trail_path,
        worm_sink=recorded_receipts.append,
    )
    assert reconciled_xcf.new_state == UsfEvidenceRecordState.RECONCILED

    compensated = ledger.reconcile(
        idempotency_key="idem-valida-xcf002",
        resolution=EffectLedgerState.COMPENSATE,
        reason="compensado_com_bundle_valido",
        usf_p7_bundle=valid_bundle,
        worm_trail_path=worm_trail_path,
        worm_sink=recorded_receipts.append,
    )
    assert compensated.state == EffectLedgerState.COMPENSATE
    # Nenhum evento extra de bloqueio gravado no caminho válido
    assert len(_read_worm_lines(worm_trail_path)) == 7
