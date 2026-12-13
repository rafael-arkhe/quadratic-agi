"""Testes unitários para o portão fail-closed e veredictos da ponte de governança."""

from __future__ import annotations

import json
import math
from pathlib import Path
import sys
from typing import Any

import pytest

from quadratic_agi import cli as cli_mod
from quadratic_agi import governance as gov_mod
from quadratic_agi.governance import (
    ArkheAnnPyVerifier,
    CheckpointHandle,
    CognitionBridgeClient,
    CognitionBridgeConfig,
    CognitiveDecision,
    GovernanceError,
    GovernanceLeaseError,
    MetacognitiveProfile,
    PurePythonRsiVerifier,
    RsiEvidenceVerifier,
    RustCheckpointCoordinatorClient,
    VerificationOutcome,
    _deterministic_fallback_decision,
    verify_rsi_evidence,
)
from quadratic_agi.policy import VerificationPolicy
from quadratic_agi.train.evidence import build_rsi_evidence_bundle


def _write_stub_worker(base_dir: Path, payload: dict[str, Any] | str, exit_code: int = 0) -> str:
    """Cria um worker stub `arkhe_runtime.bridge_worker` em diretório temporário."""
    pkg_dir = base_dir / "arkhe_runtime"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")

    if isinstance(payload, str):
        body = "\n".join(
            [
                "import sys",
                "sys.stdin.read()",
                f"sys.stdout.write({payload!r})",
                f"sys.exit({exit_code})",
            ]
        )
    else:
        body = "\n".join(
            [
                "import json, sys",
                "sys.stdin.read()",
                f"sys.stdout.write(json.dumps({payload!r}))",
                f"sys.exit({exit_code})",
            ]
        )
    (pkg_dir / "bridge_worker.py").write_text(body, encoding="utf-8")
    return str(base_dir)


def _stub_rsi_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    """Substitui `verify_rsi_evidence` para isolar a lógica da ponte cognitiva."""
    monkeypatch.setattr(
        gov_mod,
        "verify_rsi_evidence",
        lambda bundle, bounds=None: {
            "accumulator_hash": "a" * 64,
            "winding_index": 1,
            "invariant_roots_count": 1,
        },
    )


def _make_coordinator() -> tuple[RustCheckpointCoordinatorClient, dict[str, Any]]:
    live_state: dict[str, Any] = {"committed": False}

    def restore_state(state: Any) -> None:
        live_state.clear()
        live_state.update(state)

    def capture_state() -> Any:
        return dict(live_state)

    coord = RustCheckpointCoordinatorClient(
        restore_hooks={"state": restore_state},
        capture_hooks={"state": capture_state},
    )
    handle = coord.save_checkpoint("cp_safe", {"state": {"committed": False}})
    assert isinstance(handle, CheckpointHandle)
    assert handle.handle_token.startswith("chk:")
    # Simula mutação pendente que deve ser revertida em caso de rejeição
    live_state["committed"] = True
    return coord, live_state


def test_cognition_bridge_config_fail_closed_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARKHE_RUNTIME_DIR", raising=False)
    monkeypatch.delenv("ARKHE_BRIDGE_ALLOW_FALLBACK", raising=False)
    monkeypatch.delenv("ARKHE_BRIDGE_MAX_PREDICTION_ERROR", raising=False)

    cfg = CognitionBridgeConfig()
    assert cfg.allow_deterministic_fallback is False
    assert cfg.max_prediction_error == 0.5
    assert cfg.blocked_anchors == ("CRITICAL_STRESS",)
    assert cfg.blocked_actions == (
        "SHED_LIGHT_LOAD",
        "TRIGGER_AGRESSIVE_PURGE",
        "SCALE_UP_RESOURCES",
    )

    env_cfg = CognitionBridgeConfig.from_env(runtime_id="default-env")
    assert env_cfg.allow_deterministic_fallback is False
    assert env_cfg.max_prediction_error == 0.5
    assert env_cfg.blocked_anchors == ("CRITICAL_STRESS",)
    assert env_cfg.blocked_actions == (
        "SHED_LIGHT_LOAD",
        "TRIGGER_AGRESSIVE_PURGE",
        "SCALE_UP_RESOURCES",
    )


def test_cognition_bridge_config_from_env_overrides(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARKHE_BRIDGE_ALLOW_FALLBACK", "1")
    monkeypatch.setenv("ARKHE_BRIDGE_MAX_PREDICTION_ERROR", "0.25")

    cfg = CognitionBridgeConfig.from_env(runtime_id="override-env")
    assert cfg.allow_deterministic_fallback is True
    assert cfg.max_prediction_error == 0.25

    monkeypatch.setenv("ARKHE_BRIDGE_ALLOW_FALLBACK", "false")
    cfg_false = CognitionBridgeConfig.from_env(runtime_id="override-false")
    assert cfg_false.allow_deterministic_fallback is False


def test_deterministic_fallback_emits_nan_prediction_error() -> None:
    decision = _deterministic_fallback_decision(
        {"cpu_usage": 95.0, "network_latency": 500.0},
        external_goal="probe",
    )
    assert decision.anchor == "CRITICAL_STRESS"
    assert decision.action == "SHED_LIGHT_LOAD"
    assert math.isnan(decision.prediction_error)
    assert decision.fallback_used is True


def test_query_cognition_fails_closed_on_worker_outages(tmp_path: Path) -> None:
    # Diretório ausente
    missing_client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="missing-dir",
            runtime_dir=str(tmp_path / "inexistente"),
        )
    )
    with pytest.raises(GovernanceError):
        missing_client.query_cognition({"cpu_usage": 20.0})

    # Código de saída diferente de zero
    err_dir = _write_stub_worker(tmp_path / "nonzero", {"anchor": "NOMINAL_ACTIVE"}, exit_code=2)
    nonzero_client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="nonzero-exit",
            python_bin=sys.executable,
            runtime_dir=err_dir,
        )
    )
    with pytest.raises(GovernanceError):
        nonzero_client.query_cognition({"cpu_usage": 20.0})

    # JSON inválido
    bad_json_dir = _write_stub_worker(tmp_path / "badjson", "{invalido")
    bad_json_client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="bad-json",
            python_bin=sys.executable,
            runtime_dir=bad_json_dir,
        )
    )
    with pytest.raises(GovernanceError):
        bad_json_client.query_cognition({"cpu_usage": 20.0})


def test_verify_and_gate_fails_closed_and_rolls_back_on_outage(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="outage-gate",
            runtime_dir=str(tmp_path / "nao-existe"),
        )
    )
    with pytest.raises(GovernanceLeaseError):
        client.verify_and_gate(
            checkpoint_digest="b" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


def test_verify_and_gate_blocks_fallback_outage_even_when_opted_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Mesmo com fallback habilitado, prediction_error=NaN continua bloqueado no portão."""
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="optin-fallback-gate",
            runtime_dir=str(tmp_path / "nao-existe"),
            allow_deterministic_fallback=True,
        )
    )
    with pytest.raises(GovernanceLeaseError):
        client.verify_and_gate(
            checkpoint_digest="b" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


def test_verify_and_gate_rejects_critical_stress_anchor_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    runtime_dir = _write_stub_worker(
        tmp_path / "critical_stress",
        {
            "anchor": "CRITICAL_STRESS",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.92,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
            "l4_gate": {"allowed": True},
        },
    )
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="critical-stress-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
        )
    )
    with pytest.raises(GovernanceLeaseError, match="CRITICAL_STRESS"):
        client.verify_and_gate(
            checkpoint_digest="c" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


@pytest.mark.parametrize(
    "blocked_action",
    ["SHED_LIGHT_LOAD", "TRIGGER_AGRESSIVE_PURGE", "SCALE_UP_RESOURCES"],
)
def test_verify_and_gate_rejects_blocked_actions_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, blocked_action: str
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    runtime_dir = _write_stub_worker(
        tmp_path / blocked_action,
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": blocked_action,
            "saturation": 0.4,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
            "l4_gate": {"allowed": True},
        },
    )
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="blocked-action-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
        )
    )
    with pytest.raises(GovernanceLeaseError, match=blocked_action):
        client.verify_and_gate(
            checkpoint_digest="d" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


@pytest.mark.parametrize(
    "bad_error",
    [float("nan"), float("inf"), float("-inf"), -0.01, 0.51],
)
def test_verify_and_gate_enforces_prediction_error_bounds(
    monkeypatch: pytest.MonkeyPatch, bad_error: float
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    client = CognitionBridgeClient(CognitionBridgeConfig(runtime_id="error-bounds-test"))
    monkeypatch.setattr(
        client,
        "query_cognition",
        lambda telemetry, external_goal=None: CognitiveDecision(
            anchor="NOMINAL_ACTIVE",
            action="MAINTAIN_STEADY_STATE",
            saturation=0.2,
            goal=external_goal or "MAINTAIN_STABILITY",
            prediction_error=bad_error,
            horizon=1,
            fallback_used=False,
        ),
    )

    with pytest.raises(GovernanceLeaseError, match="prediction_error"):
        client.verify_and_gate(
            checkpoint_digest="e" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


def test_verify_and_gate_rejects_fallback_decision_when_disallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="fallback-flag-test",
            allow_deterministic_fallback=False,
        )
    )
    monkeypatch.setattr(
        client,
        "query_cognition",
        lambda telemetry, external_goal=None: CognitiveDecision(
            anchor="NOMINAL_ACTIVE",
            action="MAINTAIN_STEADY_STATE",
            saturation=0.2,
            goal=external_goal or "MAINTAIN_STABILITY",
            prediction_error=0.05,
            horizon=1,
            fallback_used=True,
        ),
    )

    with pytest.raises(GovernanceLeaseError, match="fallback"):
        client.verify_and_gate(
            checkpoint_digest="f" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


def test_verify_and_gate_rejects_empty_and_invalid_constraint_outcomes_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    # Duplicate local RollbackManager must be removed; only thin WAL coordinator remains
    assert not hasattr(gov_mod, "RollbackManager")
    assert not hasattr(coord, "checkpoints")

    client = CognitionBridgeClient(CognitionBridgeConfig(runtime_id="empty-constraints-test"))

    with pytest.raises(GovernanceLeaseError, match="constraint_outcomes vazio"):
        client.verify_and_gate(
            checkpoint_digest="2" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}

    # Re-mutate and ensure non-enum outcome also fails closed and rolls back
    live_state["committed"] = True
    with pytest.raises(GovernanceLeaseError, match="Restrição teleológica rejeitada"):
        client.verify_and_gate(
            checkpoint_digest="3" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": "pass"},  # type: ignore[dict-item]
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}


def test_verify_and_gate_allows_nominal_worker_verdict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    runtime_dir = _write_stub_worker(
        tmp_path / "nominal",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.25,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.5,
            "horizon": 2,
            "l4_gate": {"allowed": True},
        },
    )
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="nominal-gate-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
        )
    )
    res = client.verify_and_gate(
        checkpoint_digest="1" * 64,
        profile=MetacognitiveProfile(),
        constraint_outcomes={"safety": VerificationOutcome.PASS},
        evidence_bundle={"steps": []},
        rollback_coordinator=coord,
        checkpoint_id="cp_safe",
    )

    assert res.allowed is True
    assert res.lease_id == "gate-nominal-gate-test-1"
    assert len(res.ledger_entry_hash) == 64
    assert res.policy_digest == client.config.policy.digest()
    assert res.cognitive_decision.anchor == "NOMINAL_ACTIVE"
    assert res.cognitive_decision.action == "MAINTAIN_STEADY_STATE"
    assert res.cognitive_decision.fallback_used is False
    # Estado pendente preservado (sem rollback)
    assert live_state == {"committed": True}


def test_verify_and_gate_rejects_l4_gate_halt_from_bridge_worker_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    runtime_dir = _write_stub_worker(
        tmp_path / "l4_halted",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "HALT",
            "saturation": 0.25,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
            "l4_gate": {
                "allowed": False,
                "action": "halt",
                "reason": "L4 veto",
                "error": None,
            },
        },
    )
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="l4-halt-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
        )
    )
    with pytest.raises(GovernanceLeaseError, match="Portão L4"):
        client.verify_and_gate(
            checkpoint_digest="3" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


@pytest.mark.parametrize(
    "l4_gate_extra",
    [
        {},
        {"l4_gate": None},
        {"l4_gate": True},
        {"l4_gate": {"allowed": 1}},
        {"l4_gate": {"allowed": "true"}},
    ],
)
def test_verify_and_gate_rejects_missing_or_invalid_l4_gate_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    l4_gate_extra: dict[str, Any],
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    payload: dict[str, Any] = {
        "anchor": "NOMINAL_ACTIVE",
        "action": "MAINTAIN_STEADY_STATE",
        "saturation": 0.25,
        "goal": "MAINTAIN_STABILITY",
        "prediction_error": 0.05,
        "horizon": 1,
    }
    payload.update(l4_gate_extra)
    runtime_dir = _write_stub_worker(tmp_path / "missing_l4", payload)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="missing-l4-gate-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
        )
    )
    with pytest.raises(GovernanceLeaseError, match="Portão L4"):
        client.verify_and_gate(
            checkpoint_digest="4" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


def test_pure_python_rsi_verifier_validates_and_rejects_tampered_bundles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gov_mod, "HAS_ARKHE_ANN_PY", False)
    monkeypatch.setattr(gov_mod, "arkhe_ann_py", None)

    assert isinstance(PurePythonRsiVerifier(), RsiEvidenceVerifier)
    assert isinstance(ArkheAnnPyVerifier(), RsiEvidenceVerifier)

    trajectories = [
        {"episode": 0, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.05},
        {"episode": 1, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.02},
    ]
    bundle = build_rsi_evidence_bundle(
        trajectories,
        seed=7,
        mode="rlvr",
        signing_key_hex="42" * 32,
    )

    verified = verify_rsi_evidence(bundle)
    assert verified["accumulator_hash"] == bundle["final_accumulator_hash"]
    assert verified["winding_index"] == 2
    assert verified["invariant_roots_count"] == 2

    # Aceita também JSON serializado em string
    verified_str = verify_rsi_evidence(json.dumps(bundle))
    assert verified_str == verified

    # Assinatura adulterada
    bad_sig = json.loads(json.dumps(bundle))
    orig_sig = bad_sig["nostr_event"]["sig"]
    bad_sig["nostr_event"]["sig"] = ("0" if orig_sig[0] != "0" else "1") + orig_sig[1:]
    with pytest.raises(GovernanceLeaseError, match="invalid_nostr_signature"):
        verify_rsi_evidence(bad_sig)

    # Hash final adulterado
    bad_hash = json.loads(json.dumps(bundle))
    orig_hash = bad_hash["final_accumulator_hash"]
    bad_hash["final_accumulator_hash"] = (
        "0" if orig_hash[0] != "0" else "1"
    ) + orig_hash[1:]
    with pytest.raises(GovernanceLeaseError, match="FinalAccumulatorHashMismatch"):
        verify_rsi_evidence(bad_hash)

    # Limite de métrica / teto de política violado
    tight_bounds = {
        "max_entropy_fp": 100_000_000,
        "max_loss_delta_fp": 10_000,
        "max_weight_norm_fp": 100_000_000,
        "min_entropy_fp": 0,
    }
    with pytest.raises(GovernanceLeaseError, match="PolicyCeilingExceeded"):
        verify_rsi_evidence(bundle, bounds=tight_bounds)

    # Passo violando limite de convergência (weight_norm > max_weight_norm_fp)
    bad_metric_bundle = build_rsi_evidence_bundle(
        [{"episode": 0, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.05, "weight_norm": 200.0}],
        signing_key_hex="42" * 32,
    )
    with pytest.raises(GovernanceLeaseError, match="ConvergenceViolation"):
        verify_rsi_evidence(bad_metric_bundle)

    # Campo desconhecido deve ser rejeitado (deny_unknown_fields)
    unknown_field = json.loads(json.dumps(bundle))
    unknown_field["unexpected"] = True
    with pytest.raises(GovernanceLeaseError, match="Serialization"):
        verify_rsi_evidence(unknown_field)


def test_cli_gate_subcommand_approve_and_reject(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(gov_mod, "HAS_ARKHE_ANN_PY", False)
    monkeypatch.setattr(gov_mod, "arkhe_ann_py", None)

    trajectories = [
        {"episode": 0, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.05},
        {"episode": 1, "kind": "quadratic_audit", "reward": 1.0, "loss": 0.02},
    ]
    strict_bundle = build_rsi_evidence_bundle(
        trajectories,
        signing_key_hex="42" * 32,
    )
    strict_path = tmp_path / "strict_bundle.json"
    strict_path.write_text(json.dumps(strict_bundle), encoding="utf-8")

    lab_bundle = build_rsi_evidence_bundle(
        trajectories,
        policy=VerificationPolicy.lab(),
    )
    lab_path = tmp_path / "lab_bundle.json"
    lab_path.write_text(json.dumps(lab_bundle), encoding="utf-8")

    ok_runtime_dir = _write_stub_worker(
        tmp_path / "cli_ok_worker",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.2,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
            "l4_gate": {"allowed": True},
        },
    )
    monkeypatch.setenv("ARKHE_RUNTIME_DIR", ok_runtime_dir)
    monkeypatch.setenv("ARKHE_PYTHON_BIN", sys.executable)

    # (1) Aprovação em modo strict retorna código 0 e imprime JSON estruturado
    capsys.readouterr()
    code_ok = cli_mod.main(
        [
            "gate",
            "--bundle",
            str(strict_path),
            "--checkpoint-digest",
            "a" * 64,
        ]
    )
    out_ok = capsys.readouterr()
    assert code_ok == 0
    parsed = json.loads(out_ok.out)
    assert parsed["allowed"] is True
    assert parsed["checkpoint_digest"] == "a" * 64
    assert parsed["accumulator_hash"] == strict_bundle["final_accumulator_hash"]
    assert parsed["policy_profile"] == "strict"

    # (2) Pacote de laboratório sob política strict retorna código 1
    code_lab_rejected = cli_mod.main(
        [
            "gate",
            "--bundle",
            str(lab_path),
            "--checkpoint-digest",
            "a" * 64,
            "--policy",
            "strict",
        ]
    )
    err_lab = capsys.readouterr()
    assert code_lab_rejected == 1
    assert "Portão de governança rejeitado" in err_lab.err

    # (3) Pacote de laboratório sob política lab retorna código 0
    code_lab_ok = cli_mod.main(
        [
            "gate",
            "--bundle",
            str(lab_path),
            "--checkpoint-digest",
            "b" * 64,
            "--policy",
            "lab",
        ]
    )
    out_lab = capsys.readouterr()
    assert code_lab_ok == 0
    assert json.loads(out_lab.out)["policy_profile"] == "lab"

    # (4) Pacote adulterado retorna código 1
    tampered = json.loads(json.dumps(strict_bundle))
    tampered["final_accumulator_hash"] = "0" * 64
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    code_bad = cli_mod.main(
        [
            "gate",
            "--bundle",
            str(tampered_path),
            "--checkpoint-digest",
            "c" * 64,
        ]
    )
    capsys.readouterr()
    assert code_bad == 1
