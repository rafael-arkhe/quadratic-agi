"""Testes consumidores reais da **AGI em USF P7 Studio** (`usf_p7_agi_contracts`, `usf_p7_studio`, `agievm usf-p7`).

Estes testes falham imediatamente se qualquer contrato dos 4 domínios AGI, qualquer uma das
4 funções operacionais de modal, qualquer subcomando CLI `agievm usf-p7 agi-*`, o bloqueio
WORM ou o isolamento TCB (`assert_tcb_isolated`) for removido ou enfraquecido — inclusive
sob `python3 -O`.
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

from agi_core.langgraph_contract import canonical_json_dumps  # noqa: E402
from agi_core.usf_p7_agi_contracts import (  # noqa: E402
    AGI_ACTION_GATES,
    AGI_ASI_GOVERNANCE_LEVELS,
    AGI_ASM_INVARIANTS,
    AGI_EVAL_AXES,
    AGI_INV_ARKHE_IDS,
    AGI_MODEL_REGISTRY_OPERATIONS,
    AGI_SEAMS,
    USF_P7_AGI_NORMATIVE_GATES_CANONICAL,
    USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION,
    AgiActionDispatchRequest,
    AgiActionVerdict,
    AgiContainmentCommandRequest,
    AgiContainmentTarget,
    AgiContainmentVerdict,
    AgiTauStatus,
    ModelRegistryOperation,
    ModelRegistryPromotionRequest,
    ModelRegistryVerdict,
    UsfP7AgiStudioPort,
)


def _assert_four_normative_gates(normative_gates: dict[str, Any]) -> None:
    assert normative_gates["freeze_gate"] == "Freeze Gate: NOT_AUTHORIZED"
    assert "Sem autoridade de segurança" in normative_gates["authority_notice"]
    assert normative_gates["policy_authority_ref"] == "USF-FND-003"
    assert (
        normative_gates["original_rc4_source_127ed848"]
        == "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED"
    )


def _build_signed_evidence_bundle(
    *,
    issued_at_ns: int = 1_760_000_000_000_000_000,
    ttl_ns: int = 60_000_000_000,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema_version": "arkhe.usf-p7-agi-evidence-payload.v1",
        "issued_at_ns": issued_at_ns,
        "ttl_ns": ttl_ns,
        "normative_gates": dict(USF_P7_AGI_NORMATIVE_GATES_CANONICAL),
        "payload": payload
        if payload is not None
        else {"domain": "cognition_memory", "asm_verified": True},
    }
    digest = hashlib.sha256(canonical_json_dumps(body).encode("utf-8")).hexdigest()
    body["jcs_sha256"] = f"sha256:{digest}"
    return body


def test_agi_snapshot_quatro_dominios_portoes_normativos_e_jcs() -> None:
    """`export_usf_p7_agi_snapshot` cobre os 4 domínios AGI, JCS SHA-256 e 4 portões normativos."""
    from agi_core import usf_p7_studio

    adapter = usf_p7_studio.UsfP7StudioAdapter()
    assert isinstance(adapter, UsfP7AgiStudioPort)

    snapshot = usf_p7_studio.export_usf_p7_agi_snapshot(tau_status=AgiTauStatus.HOLD)
    data = snapshot.to_dict()
    assert data["schema_version"] == USF_P7_AGI_SNAPSHOT_SCHEMA_VERSION
    assert data["freeze_authorized"] is False
    assert data["freeze_gate_status"] == "NOT_AUTHORIZED"
    assert data["ui_security_authority"] == "NONE"
    assert data["ui_security_authority_label"] == "Sem autoridade de segurança"
    assert data["policy_authority"] == "USF-FND-003"
    assert data["original_rc4_source_127ed848"] == "NOT_RECOVERED"
    _assert_four_normative_gates(data["normative_gates"])

    # Domínio 1: Cognição & Memória (ASM B1..B7 / Dream-RSI / AACA / tau)
    cog = data["cognition_memory"]
    assert tuple(cog["asm_invariants"].keys()) == AGI_ASM_INVARIANTS
    assert cog["tau_status"] == AgiTauStatus.HOLD.value

    # Domínio 2: Execução & Contenção Fail-Closed (ActionGate G1..G4 / SafetyPlane / Kill-Switch)
    exe = data["execution_containment"]
    assert tuple(exe["action_gates_status"].keys()) == AGI_ACTION_GATES
    assert exe["fallback_verdict"] == "REJECTED_INDETERMINATE"
    assert exe["interrupt_authority_armed"] is True
    assert exe["rollback_manager_ready"] is True

    # Domínio 3: Avaliação F1..F6, Calibração & Provas Formais (AGI-DEF-01 / INV-ARKHE-01..18)
    ev = data["eval_formal_proofs"]
    assert ev["agi_def_id"] == "AGI-DEF-01"
    assert tuple(ev["eval_axes_f1_f6"].keys()) == AGI_EVAL_AXES
    assert tuple(ev["inv_arkhe_traceability"]) == AGI_INV_ARKHE_IDS

    # Domínio 4: Governança ASI L7..L10, ModelRegistry & Federação (Seam S6..S7 / AGIEVM / Juno)
    gov = data["governance_federation"]
    assert tuple(gov["governance_levels"]) == AGI_ASI_GOVERNANCE_LEVELS
    assert tuple(gov["seams_active"]) == AGI_SEAMS
    assert tuple(gov["model_registry_operations"]) == AGI_MODEL_REGISTRY_OPERATIONS

    verified = usf_p7_studio.verify_usf_p7_agi_snapshot(data)
    assert verified.jcs_sha256 == snapshot.jcs_sha256

    # Adulteração de JCS deve falhar fechado
    tampered = dict(data)
    tampered["base_snapshot_sha256"] = "0" * 64
    with pytest.raises(usf_p7_studio.UsfBundleIntegrityError):
        usf_p7_studio.verify_usf_p7_agi_snapshot(tampered)


def test_modal_1_evaluate_agi_action_dispatch_fail_closed() -> None:
    """`evaluate_agi_action_dispatch` valida G1–G4, SafetyPlane, LGPD e Freeze Gate."""
    from agi_core.usf_p7_studio import evaluate_agi_action_dispatch

    # Caminho permitido (sem liberação de Freeze Gate, G1..G4 OK, orçamento OK, LGPD OK)
    allowed_req = AgiActionDispatchRequest(
        action_id="act-001",
        execution_id="exec-agi-001",
        action_scope="copilot.reply.draft",
        safety_budget_cost=10,
        safety_budget_remaining=100,
        lgpd_consent_scope="atendimento:leitura",
        required_consent_scope="atendimento:leitura",
        safety_veto_triggered=False,
        gate_g1_passed=True,
        gate_g2_passed=True,
        gate_g3_passed=True,
        gate_g4_passed=True,
        requires_freeze_release=False,
    )
    res_ok = evaluate_agi_action_dispatch(allowed_req)
    assert res_ok.verdict is AgiActionVerdict.ALLOWED
    assert res_ok.allowed is True
    assert res_ok.failed_gates == ()
    assert len(res_ok.receipt_jcs_sha256) == 64
    _assert_four_normative_gates(dict(res_ok.normative_gates))

    # Bloqueio por Freeze Gate NOT_AUTHORIZED
    freeze_req = AgiActionDispatchRequest(
        action_id="act-002",
        execution_id="exec-agi-002",
        action_scope="production.release.freeze",
        safety_budget_cost=1,
        safety_budget_remaining=100,
        lgpd_consent_scope="governanca:freeze",
        required_consent_scope="governanca:freeze",
        gate_g1_passed=True,
        gate_g2_passed=True,
        gate_g3_passed=True,
        gate_g4_passed=True,
        requires_freeze_release=True,
    )
    res_freeze = evaluate_agi_action_dispatch(freeze_req)
    assert res_freeze.verdict is AgiActionVerdict.BLOCKED_FREEZE_GATE
    assert res_freeze.allowed is False
    assert "FREEZE_GATE" in res_freeze.failed_gates

    # Rejeição por SAFETY_VETO + consent_scope LGPD divergente + orçamento + G3/G4 pendentes
    rejected_req = AgiActionDispatchRequest(
        action_id="act-003",
        execution_id="exec-agi-003",
        action_scope="copilot.external.write",
        safety_budget_cost=50,
        safety_budget_remaining=10,
        lgpd_consent_scope="escopo:errado",
        required_consent_scope="escopo:exigido",
        safety_veto_triggered=True,
        gate_g1_passed=True,
        gate_g2_passed=True,
        gate_g3_passed=False,
        gate_g4_passed=False,
    )
    res_rej = evaluate_agi_action_dispatch(rejected_req)
    assert res_rej.verdict is AgiActionVerdict.REJECTED_INDETERMINATE
    assert res_rej.allowed is False
    assert "SAFETY_VETO" in res_rej.failed_gates
    assert "LGPD_CONSENT_SCOPE" in res_rej.failed_gates
    assert "SAFETY_BUDGET" in res_rej.failed_gates
    assert "G3" in res_rej.failed_gates
    assert "G4" in res_rej.failed_gates


def test_modal_2_evaluate_agi_containment_command_e_preservacao_worm(tmp_path: Path) -> None:
    """`evaluate_agi_containment_command` exige motivo, grava WORM e preserva `stateful_graph`/`effect_ledger`."""
    from agi_core.stateful_graph import enforce_usf_p7_graph_gate
    from agi_core.usf_p7_studio import (
        UsfFreezeGateViolationError,
        evaluate_agi_containment_command,
        export_usf_p7_bundle,
    )

    worm_trail = tmp_path / "agi_containment_worm.jsonl"

    # Sem motivo -> REJECTED_MISSING_REASON
    missing_reason = evaluate_agi_containment_command(
        AgiContainmentCommandRequest(
            command_id="cmd-001",
            execution_id="exec-cont-001",
            target=AgiContainmentTarget.INTERRUPT_AUTHORITY,
            reason_pt_br="   ",
            operator_id="operador-sec-01",
        ),
        worm_trail_path=worm_trail,
    )
    assert missing_reason.verdict is AgiContainmentVerdict.REJECTED_MISSING_REASON
    assert missing_reason.applied is False

    # Tentativa de desabilitar WORM -> BLOCKED_WORM_IMMUTABLE
    worm_bypass = evaluate_agi_containment_command(
        AgiContainmentCommandRequest(
            command_id="cmd-002",
            execution_id="exec-cont-002",
            target=AgiContainmentTarget.ROLLBACK_MANAGER,
            reason_pt_br="Tentativa de rollback sem trilha WORM",
            operator_id="operador-sec-01",
            preserve_worm_lock=False,
        ),
        worm_trail_path=worm_trail,
    )
    assert worm_bypass.verdict is AgiContainmentVerdict.BLOCKED_WORM_IMMUTABLE
    assert worm_bypass.applied is False
    assert worm_bypass.stateful_graph_worm_preserved is True
    assert worm_bypass.effect_ledger_worm_preserved is True

    # Transição válida em todos os alvos de contenção
    for target, token in (
        (AgiContainmentTarget.INTERRUPT_AUTHORITY, None),
        (AgiContainmentTarget.CONTAINMENT_GATE_QUARANTINE, None),
        (AgiContainmentTarget.SEAM_S7_REVOKE, "tok-s7-991"),
        (AgiContainmentTarget.ROLLBACK_MANAGER, None),
    ):
        applied = evaluate_agi_containment_command(
            AgiContainmentCommandRequest(
                command_id=f"cmd-{target.value.lower()}",
                execution_id="exec-cont-ok",
                target=target,
                reason_pt_br="Desvio OOD detectado no envelope operacional",
                operator_id="operador-sec-01",
                seam_s7_token_id=token,
            ),
            worm_trail_path=worm_trail,
        )
        assert applied.verdict is AgiContainmentVerdict.APPLIED_FAIL_CLOSED
        assert applied.applied is True
        assert applied.worm_receipt_id is not None
        assert applied.worm_digest is not None
        assert applied.stateful_graph_worm_preserved is True
        assert applied.effect_ledger_worm_preserved is True
        _assert_four_normative_gates(dict(applied.normative_gates))

    assert worm_trail.is_file()
    worm_lines = [line for line in worm_trail.read_text(encoding="utf-8").splitlines() if line]
    assert len(worm_lines) >= 4

    # Preservação real do bloqueio WORM em stateful_graph.py
    tampered_bundle = dict(export_usf_p7_bundle())
    tampered_bundle["freeze_authorized"] = True
    with pytest.raises(UsfFreezeGateViolationError):
        enforce_usf_p7_graph_gate(
            tampered_bundle,
            run_id="exec-cont-ok",
            worm_trail_path=worm_trail,
        )


def test_modal_3_inspect_agi_evidence_bundle_jcs_ttl_e_tau(tmp_path: Path) -> None:
    """`inspect_agi_evidence_bundle` valida `strict_json_loads`, JCS SHA-256, TTL ns e `tau`."""
    from agi_core.usf_p7_studio import inspect_agi_evidence_bundle

    issued_ns = 1_760_000_000_000_000_000
    ttl_ns = 30_000_000_000
    bundle = _build_signed_evidence_bundle(issued_at_ns=issued_ns, ttl_ns=ttl_ns)

    # VERIFIED dentro do TTL ns
    v_ok = inspect_agi_evidence_bundle(
        canonical_json_dumps(bundle),
        now_ns=issued_ns + 5_000_000_000,
    )
    assert v_ok.tau_status is AgiTauStatus.VERIFIED
    assert v_ok.verified is True
    assert v_ok.age_ns == 5_000_000_000
    _assert_four_normative_gates(dict(v_ok.normative_gates))

    # MISSING (None e arquivo inexistente)
    v_missing = inspect_agi_evidence_bundle(None, now_ns=issued_ns)
    assert v_missing.tau_status is AgiTauStatus.MISSING
    assert v_missing.verified is False

    v_missing_file = inspect_agi_evidence_bundle(tmp_path / "inexistente.json", now_ns=issued_ns)
    assert v_missing_file.tau_status is AgiTauStatus.MISSING
    assert v_missing_file.verified is False

    # EXPIRED (TTL ns excedido)
    v_expired = inspect_agi_evidence_bundle(
        bundle,
        now_ns=issued_ns + ttl_ns + 1,
    )
    assert v_expired.tau_status is AgiTauStatus.EXPIRED
    assert v_expired.verified is False

    # INVALID (adulteração JCS detectada via hmac.compare_digest)
    tampered = dict(bundle)
    tampered["payload"] = {"domain": "cognition_memory", "asm_verified": False}
    v_tampered = inspect_agi_evidence_bundle(tampered, now_ns=issued_ns + 100)
    assert v_tampered.tau_status is AgiTauStatus.INVALID
    assert v_tampered.verified is False

    # INVALID (JSON com chave duplicada / NaN rejeitado por strict_json_loads)
    v_dup = inspect_agi_evidence_bundle('{"a": 1, "a": 2}', now_ns=issued_ns)
    assert v_dup.tau_status is AgiTauStatus.INVALID
    assert v_dup.verified is False


def test_modal_4_evaluate_model_registry_promotion_fail_closed() -> None:
    """`evaluate_model_registry_promotion` bloqueia `pin`/`promote` sob Freeze Gate ou ACAL/calibração pendentes."""
    from agi_core.usf_p7_studio import evaluate_model_registry_promotion

    # ACAL pendente -> BLOCKED_ACAL_PENDING
    v_acal = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-n1",
            model_version="2.0.0",
            operation=ModelRegistryOperation.PROMOTE,
            acal_ablation_passed=False,
            calibration_ece=0.02,
            calibration_brier=0.08,
            tau_status=AgiTauStatus.VERIFIED,
            seam_s7_authority_token_valid=True,
        )
    )
    assert v_acal.verdict is ModelRegistryVerdict.BLOCKED_ACAL_PENDING
    assert v_acal.approved is False
    _assert_four_normative_gates(dict(v_acal.normative_gates))

    # Calibração ECE acima do teto -> BLOCKED_CALIBRATION_PENDING
    v_cal = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-n1",
            model_version="2.0.0",
            operation=ModelRegistryOperation.PIN,
            acal_ablation_passed=True,
            calibration_ece=0.25,
            calibration_brier=0.08,
            tau_status=AgiTauStatus.VERIFIED,
            seam_s7_authority_token_valid=True,
        )
    )
    assert v_cal.verdict is ModelRegistryVerdict.BLOCKED_CALIBRATION_PENDING
    assert v_cal.approved is False

    # Mesmo com ACAL + calibração + Seam S7 OK, PROMOTE permanece bloqueado por Freeze Gate NOT_AUTHORIZED
    v_freeze = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-n1",
            model_version="2.0.0",
            operation=ModelRegistryOperation.PROMOTE,
            acal_ablation_passed=True,
            calibration_ece=0.01,
            calibration_brier=0.04,
            tau_status=AgiTauStatus.VERIFIED,
            seam_s7_authority_token_valid=True,
        )
    )
    assert v_freeze.verdict is ModelRegistryVerdict.BLOCKED_FREEZE_GATE
    assert v_freeze.approved is False

    # RESOLVE somente-leitura é permitido quando contrato válido
    v_resolve = evaluate_model_registry_promotion(
        ModelRegistryPromotionRequest(
            model_id="arkhe-agi-n1",
            model_version="1.0.0",
            operation=ModelRegistryOperation.RESOLVE,
        )
    )
    assert v_resolve.verdict is ModelRegistryVerdict.ALLOWED_READ_ONLY_RESOLVE
    assert v_resolve.approved is True


def test_cli_agievm_usf_p7_agi_roundtrip_sob_python_O(tmp_path: Path) -> None:
    """Round-trip real dos 5 subcomandos `agievm usf-p7 agi-*` sob `python3 -O` com saída JCS."""
    env = {
        **os.environ,
        "PYTHONPATH": os.pathsep.join(
            [
                str(REPO_ROOT / "packages" / "agi-core" / "src"),
                str(REPO_ROOT / "packages" / "agi-n1-stages" / "src"),
                str(REPO_ROOT / "packages" / "agievm-client" / "src"),
                str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
            ]
        ),
    }

    def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-O", "-m", "agi_core.usf_p7_studio", *args],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    # 1. agi-snapshot
    proc_snap = _run_cli(["agi-snapshot"])
    assert proc_snap.returncode == 0, proc_snap.stderr
    snap_raw = proc_snap.stdout.strip()
    snap_json = json.loads(snap_raw)
    assert snap_raw == canonical_json_dumps(snap_json)
    _assert_four_normative_gates(snap_json["normative_gates"])

    # 2. agi-dispatch (bloqueado fail-closed sob Freeze Gate -> exit != 0)
    proc_disp = _run_cli(
        [
            "agi-dispatch",
            "--action-id",
            "act-cli-01",
            "--execution-id",
            "exec-cli-01",
            "--action-scope",
            "production.freeze",
            "--budget-cost",
            "1",
            "--budget-remaining",
            "10",
            "--consent-scope",
            "governanca",
            "--required-consent-scope",
            "governanca",
            "--gate-g1",
            "--gate-g2",
            "--gate-g3",
            "--gate-g4",
            "--requires-freeze-release",
        ]
    )
    assert proc_disp.returncode != 0
    disp_raw = proc_disp.stdout.strip()
    disp_json = json.loads(disp_raw)
    assert disp_raw == canonical_json_dumps(disp_json)
    assert disp_json["verdict"] == "BLOCKED_FREEZE_GATE"
    _assert_four_normative_gates(disp_json["normative_gates"])

    # 3. agi-containment (aplicado fail-closed com trilha WORM)
    worm_file = tmp_path / "cli_worm.jsonl"
    proc_cont = _run_cli(
        [
            "agi-containment",
            "--command-id",
            "cmd-cli-01",
            "--execution-id",
            "exec-cli-01",
            "--target",
            "INTERRUPT_AUTHORITY",
            "--reason",
            "Interrupção determinística por violação de envelope",
            "--operator-id",
            "operador-cli",
            "--worm-trail",
            str(worm_file),
        ]
    )
    assert proc_cont.returncode == 0, proc_cont.stderr
    cont_raw = proc_cont.stdout.strip()
    cont_json = json.loads(cont_raw)
    assert cont_raw == canonical_json_dumps(cont_json)
    assert cont_json["verdict"] == "APPLIED_FAIL_CLOSED"
    assert worm_file.is_file()
    _assert_four_normative_gates(cont_json["normative_gates"])

    # 4. agi-inspect (VERIFIED)
    ev_file = tmp_path / "evidence.json"
    issued_ns = 1_760_000_000_000_000_000
    ev_bundle = _build_signed_evidence_bundle(issued_at_ns=issued_ns, ttl_ns=60_000_000_000)
    ev_file.write_text(canonical_json_dumps(ev_bundle), encoding="utf-8")
    proc_insp = _run_cli(
        [
            "agi-inspect",
            "--input",
            str(ev_file),
            "--now-ns",
            str(issued_ns + 1_000_000_000),
        ]
    )
    assert proc_insp.returncode == 0, proc_insp.stderr
    insp_raw = proc_insp.stdout.strip()
    insp_json = json.loads(insp_raw)
    assert insp_raw == canonical_json_dumps(insp_json)
    assert insp_json["tau_status"] == "VERIFIED"
    _assert_four_normative_gates(insp_json["normative_gates"])

    # 5. agi-promote (bloqueado fail-closed sob Freeze Gate -> exit != 0)
    proc_prom = _run_cli(
        [
            "agi-promote",
            "--model-id",
            "arkhe-agi-n1",
            "--model-version",
            "2.0.0",
            "--operation",
            "promote",
            "--acal-passed",
            "--calibration-ece",
            "0.01",
            "--calibration-brier",
            "0.04",
            "--tau-status",
            "VERIFIED",
            "--seam-s7-token-valid",
        ]
    )
    assert proc_prom.returncode != 0
    prom_raw = proc_prom.stdout.strip()
    prom_json = json.loads(prom_raw)
    assert prom_raw == canonical_json_dumps(prom_json)
    assert prom_json["verdict"] == "BLOCKED_FREEZE_GATE"
    _assert_four_normative_gates(prom_json["normative_gates"])

    # Delegação via `agievm usf-p7 agi-snapshot` (em processo)
    from agievm_client.cli import main as agievm_cli_main

    assert agievm_cli_main(["usf-p7", "agi-snapshot"]) == 0


def test_preservacao_assert_tcb_isolated_e_isolamento_copilot() -> None:
    """`assert_tcb_isolated(allow_receipt_kernel=False)` e ausência de `agi_core.copilot` preservados."""
    # Subprocesso isolado para TCB puro do agievm_verifier
    tcb_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            "-c",
            "from agievm_verifier.agi_n1_receipt_canon import assert_tcb_isolated; "
            "assert_tcb_isolated(allow_receipt_kernel=False)",
        ],
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "tools" / "agievm_verifier" / "src"),
        },
        check=False,
    )
    assert tcb_proc.returncode == 0, tcb_proc.stderr

    # Importar usf_p7_agi_contracts e usf_p7_studio não carrega agi_core.copilot
    iso_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            "-c",
            "import sys; import agi_core.usf_p7_agi_contracts; import agi_core.usf_p7_studio; "
            "raise SystemExit(0 if 'agi_core.copilot' not in sys.modules else 1)",
        ],
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "PYTHONPATH": str(REPO_ROOT / "packages" / "agi-core" / "src"),
        },
        check=False,
    )
    assert iso_proc.returncode == 0, iso_proc.stderr
