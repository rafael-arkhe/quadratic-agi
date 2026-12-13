"""Testes unitários para o portão fail-closed e veredictos da ponte de governança."""

from __future__ import annotations

import json
import math
from pathlib import Path
import sys
from typing import Any

import pytest

from quadratic_agi import governance as gov_mod
from quadratic_agi.governance import (
    CognitionBridgeClient,
    CognitionBridgeConfig,
    CognitiveDecision,
    GovernanceError,
    GovernanceLeaseError,
    MetacognitiveProfile,
    RollbackManager,
    VerificationOutcome,
    _deterministic_fallback_decision,
)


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


def _make_rollback_manager() -> RollbackManager:
    rb = RollbackManager()
    rb.state_store.bind_layer("state", {"committed": True})
    rb.save_checkpoint("cp_safe", {"state": {"committed": False}})
    # Simula mutação pendente que deve ser revertida em caso de rejeição
    rb.state_store.set_layer_state("state", {"committed": True})
    return rb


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
    rb = _make_rollback_manager()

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
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_verify_and_gate_blocks_fallback_outage_even_when_opted_in(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Mesmo com fallback habilitado, prediction_error=NaN continua bloqueado no portão."""
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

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
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_verify_and_gate_rejects_critical_stress_anchor_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

    runtime_dir = _write_stub_worker(
        tmp_path / "critical_stress",
        {
            "anchor": "CRITICAL_STRESS",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.92,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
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
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


@pytest.mark.parametrize(
    "blocked_action",
    ["SHED_LIGHT_LOAD", "TRIGGER_AGRESSIVE_PURGE", "SCALE_UP_RESOURCES"],
)
def test_verify_and_gate_rejects_blocked_actions_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, blocked_action: str
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

    runtime_dir = _write_stub_worker(
        tmp_path / blocked_action,
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": blocked_action,
            "saturation": 0.4,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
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
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


@pytest.mark.parametrize(
    "bad_error",
    [float("nan"), float("inf"), float("-inf"), -0.01, 0.51],
)
def test_verify_and_gate_enforces_prediction_error_bounds(
    monkeypatch: pytest.MonkeyPatch, bad_error: float
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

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
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_verify_and_gate_rejects_fallback_decision_when_disallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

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
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_verify_and_gate_allows_nominal_worker_verdict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

    runtime_dir = _write_stub_worker(
        tmp_path / "nominal",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.25,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.5,
            "horizon": 2,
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
        rollback_manager=rb,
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
    assert rb.state_store.get_layer_state("state") == {"committed": True}


def test_cognition_bridge_client_no_args_loads_strict_policy_and_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from quadratic_agi.policy import VerificationPolicy

    monkeypatch.delenv("ARKHE_RUNTIME_DIR", raising=False)
    monkeypatch.delenv("ARKHE_BRIDGE_ALLOW_FALLBACK", raising=False)
    monkeypatch.delenv("ARKHE_BRIDGE_MAX_PREDICTION_ERROR", raising=False)

    client = CognitionBridgeClient()
    assert client.policy == VerificationPolicy.strict()
    assert client.config.policy == VerificationPolicy.strict()
    with pytest.raises(GovernanceError):
        client.query_cognition({"cpu_usage": 20.0})


def test_verify_and_gate_rejects_empty_constraint_outcomes_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

    runtime_dir = _write_stub_worker(
        tmp_path / "nominal_empty_constraints",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.25,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
        },
    )
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="empty-constraints-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
        )
    )
    with pytest.raises(GovernanceLeaseError, match="constraint_outcomes"):
        client.verify_and_gate(
            checkpoint_digest="2" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={},
            evidence_bundle={"steps": []},
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_verify_and_gate_rejects_l4_gate_halt_from_bridge_worker_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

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
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_verify_and_gate_rejects_unlisted_cognitive_action_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

    runtime_dir = _write_stub_worker(
        tmp_path / "unlisted_action",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "ARBITRARY_UNLISTED_ACTION",
            "saturation": 0.2,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
        },
    )
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="unlisted-action-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
        )
    )
    with pytest.raises(GovernanceLeaseError, match="ARBITRARY_UNLISTED_ACTION"):
        client.verify_and_gate(
            checkpoint_digest="3" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_verify_and_gate_strict_rejects_non_production_evidence_bundle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from quadratic_agi.policy import VerificationPolicy
    from quadratic_agi.train.evidence import build_rsi_evidence_bundle

    _stub_rsi_evidence(monkeypatch)
    rb = _make_rollback_manager()

    lab_bundle = build_rsi_evidence_bundle(
        [{"episode": 0, "reward": 1.0, "loss": 0.01}],
        policy=VerificationPolicy.lab(),
    )
    client = CognitionBridgeClient(CognitionBridgeConfig(runtime_id="strict-gate"))
    with pytest.raises(GovernanceLeaseError, match="não produtivo"):
        client.verify_and_gate(
            checkpoint_digest="4" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle=lab_bundle,
            rollback_manager=rb,
            checkpoint_id="cp_safe",
        )

    assert rb.state_store.get_layer_state("state") == {"committed": False}


def test_ledger_entry_hash_binds_policy_digest(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from quadratic_agi.policy import VerificationPolicy

    _stub_rsi_evidence(monkeypatch)
    runtime_dir = _write_stub_worker(
        tmp_path / "policy_digest_bind",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "OPTIMIZE_CONGESTION",
            "saturation": 0.25,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.1,
            "horizon": 1,
        },
    )

    strict_client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="audit-bind",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            policy=VerificationPolicy.strict(),
        )
    )
    lab_client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="audit-bind",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            policy=VerificationPolicy.lab(),
        )
    )

    res_strict = strict_client.verify_and_gate(
        checkpoint_digest="5" * 64,
        profile=MetacognitiveProfile(),
        constraint_outcomes={"safety": VerificationOutcome.PASS},
        evidence_bundle={"steps": []},
    )
    res_lab = lab_client.verify_and_gate(
        checkpoint_digest="5" * 64,
        profile=MetacognitiveProfile(),
        constraint_outcomes={"safety": VerificationOutcome.PASS},
        evidence_bundle={"steps": []},
    )

    assert res_strict.policy_digest == VerificationPolicy.strict().digest()
    assert res_lab.policy_digest == VerificationPolicy.lab().digest()
    assert res_strict.policy_digest != res_lab.policy_digest
    assert res_strict.ledger_entry_hash != res_lab.ledger_entry_hash
