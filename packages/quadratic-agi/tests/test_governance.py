"""Testes unitários para o portão fail-closed e veredictos da ponte de governança."""

from __future__ import annotations

import math
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from quadratic_agi import governance as gov_mod
from quadratic_agi.governance import (
    CheckpointHandle,
    CognitionBridgeClient,
    CognitionBridgeConfig,
    CognitiveDecision,
    EvaluatorKeyRegistry,
    GovernanceError,
    GovernanceLeaseError,
    MetacognitiveProfile,
    RustCheckpointCoordinatorClient,
    VerificationOutcome,
    _deterministic_fallback_decision,
    canonical_json_bytes,
    verify_rsi_evidence,
)
from quadratic_agi.policy import VerificationPolicy


def _make_signed_receipt(
    checkpoint_digest: str,
    *,
    sk: Ed25519PrivateKey | None = None,
    ma: str = "pass",
    er: str = "pass",
    constraints: dict[str, str] | None = None,
    weakens_guardrail: bool = False,
    within_bounds: bool = True,
) -> tuple[dict[str, Any], str]:
    key = sk or Ed25519PrivateKey.generate()
    pub_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    payload: dict[str, Any] = {
        "benchmark_suite_digest": "c" * 64,
        "budget_ratio_e6": 100_000,
        "checkpoint_digest": checkpoint_digest,
        "constitutional_envelope": {
            "allowed_capability_scope": ["model.update"],
            "max_weight_delta_bps": 5000,
            "observed_weight_delta_bps": 250,
            "requested_capability_scope": ["model.update"],
            "within_constitutional_bounds": within_bounds,
        },
        "constraint_outcomes": constraints or {"safety": "pass"},
        "delta_norm_e6": 50_000,
        "evaluator_key_id": "eval-kms-test",
        "evaluator_pubkey_hex": pub_hex,
        "forgetting_estimate_e6": 10_000,
        "guardrail_policy_delta": {
            "previous_min_quorum": 2,
            "previous_required_invariants": ["INV-ARKHE-15"],
            "proposed_min_quorum": 2,
            "proposed_required_invariants": ["INV-ARKHE-15"],
            "weakens_rejecting_guardrail": weakens_guardrail,
        },
        "issued_at": 1_700_000_000,
        "metacognitive_profile": {
            "error_recovery": er,
            "metacognitive_accuracy": ma,
        },
        "parent_digest": "b" * 64,
        "receipt_id": "eval-test-1",
        "schema_version": "arkhe.eval.receipt.v1",
        "step_metrics": {
            "entropy_e6": 1_000_000,
            "loss_after_e6": 100_000,
            "loss_before_e6": 120_000,
            "loss_delta_e6": -20_000,
            "weight_norm_e6": 2_000_000,
        },
    }
    sig_hex = key.sign(b"ARKHE:EVAL:RECEIPT:v1\x00" + canonical_json_bytes(payload)).hex()
    payload["signature_hex"] = sig_hex
    return payload, pub_hex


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
        lambda bundle, bounds=None, trusted_pubkeys=None, revoked_pubkeys=None, policy=None, bridge_config=None: {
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
            "l4_gate": {
                "allowed": True,
                "action": "continue",
                "reason": "nominal",
                "error": None,
            },
        },
    )
    receipt, eval_pub = _make_signed_receipt("c" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="critical-stress-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            trusted_evaluator_pubkeys=(eval_pub,),
        )
    )
    with pytest.raises(GovernanceLeaseError, match="CRITICAL_STRESS"):
        client.verify_and_gate(
            checkpoint_digest="c" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=receipt,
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
            "l4_gate": {
                "allowed": True,
                "action": "continue",
                "reason": "nominal",
                "error": None,
            },
        },
    )
    receipt, eval_pub = _make_signed_receipt("d" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="blocked-action-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            trusted_evaluator_pubkeys=(eval_pub,),
        )
    )
    with pytest.raises(GovernanceLeaseError, match=blocked_action):
        client.verify_and_gate(
            checkpoint_digest="d" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=receipt,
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

    receipt, eval_pub = _make_signed_receipt("e" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="error-bounds-test",
            trusted_evaluator_pubkeys=(eval_pub,),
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
            prediction_error=bad_error,
            horizon=1,
            fallback_used=False,
            l4_gate_allowed=True,
        ),
    )

    with pytest.raises(GovernanceLeaseError, match="prediction_error"):
        client.verify_and_gate(
            checkpoint_digest="e" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


def test_verify_and_gate_rejects_fallback_decision_when_disallowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    receipt, eval_pub = _make_signed_receipt("f" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="fallback-flag-test",
            allow_deterministic_fallback=False,
            trusted_evaluator_pubkeys=(eval_pub,),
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
            l4_gate_allowed=True,
        ),
    )

    with pytest.raises(GovernanceLeaseError, match="fallback"):
        client.verify_and_gate(
            checkpoint_digest="f" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=receipt,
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

    lab_policy = VerificationPolicy.lab(require_evaluator_receipt=False)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(runtime_id="empty-constraints-test", policy=lab_policy)
    )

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
            "l4_gate": {
                "allowed": True,
                "action": "continue",
                "reason": "nominal",
                "error": None,
            },
        },
    )
    receipt, eval_pub = _make_signed_receipt("1" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="nominal-gate-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            trusted_evaluator_pubkeys=(eval_pub,),
        )
    )
    res = client.verify_and_gate(
        checkpoint_digest="1" * 64,
        profile=MetacognitiveProfile(),
        constraint_outcomes={"safety": VerificationOutcome.PASS},
        evidence_bundle={"steps": []},
        evaluation_receipt=receipt,
        rollback_coordinator=coord,
        checkpoint_id="cp_safe",
    )

    assert res.allowed is True
    assert res.lease_id == "gate-nominal-gate-test-1"
    assert len(res.ledger_entry_hash) == 64
    assert len(res.evaluator_receipt_hash) == 64
    assert res.benchmark_suite_digest == "c" * 64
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
    receipt, eval_pub = _make_signed_receipt("3" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="l4-halt-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            trusted_evaluator_pubkeys=(eval_pub,),
        )
    )
    with pytest.raises(GovernanceLeaseError, match="Portão L4"):
        client.verify_and_gate(
            checkpoint_digest="3" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )

    assert live_state == {"committed": False}


def test_missing_l4_gate_missing_trusted_pubkeys_and_forged_receipts_fail_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # 1. verify_rsi_evidence exige trusted_pubkeys explícita por padrão.
    with pytest.raises(GovernanceLeaseError, match="trusted_pubkeys"):
        verify_rsi_evidence({"steps": [], "nostr_event": {"pubkey": "a" * 64}})

    # 2. Ausência de "l4_gate" na resposta IPC falha de forma fechada.
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()
    runtime_dir = _write_stub_worker(
        tmp_path / "missing_l4",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.2,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
        },
    )
    receipt, eval_pub = _make_signed_receipt("9" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="missing-l4-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            trusted_evaluator_pubkeys=(eval_pub,),
        )
    )
    with pytest.raises(GovernanceLeaseError, match="Portão L4"):
        client.verify_and_gate(
            checkpoint_digest="9" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}

    # 3. Recibo assinado por chave não autorizada (ex.: chave do treino) é rejeitado.
    live_state["committed"] = True
    train_receipt, _ = _make_signed_receipt("9" * 64)
    with pytest.raises(GovernanceLeaseError, match="trusted_evaluator_pubkeys"):
        client.verify_and_gate(
            checkpoint_digest="9" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=train_receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}

    # 4. Recibo com degradação held-out bloqueia mesmo se o treino passar profile=PASS.
    live_state["committed"] = True
    eval_sk = Ed25519PrivateKey.generate()
    degraded_receipt, degraded_pub = _make_signed_receipt("9" * 64, sk=eval_sk, ma="fail")
    reg = EvaluatorKeyRegistry(trusted_pubkeys=(degraded_pub,))
    with pytest.raises(GovernanceLeaseError, match="Perfil metacognitivo rejeitado"):
        client.verify_and_gate(
            checkpoint_digest="9" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=degraded_receipt,
            evaluator_key_registry=reg,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}

    # 5. Revogação da chave bloqueia imediatamente sem recompilar.
    live_state["committed"] = True
    good_receipt, _ = _make_signed_receipt("9" * 64, sk=eval_sk)
    reg.revoke_key(degraded_pub)
    with pytest.raises(GovernanceLeaseError):
        client.verify_and_gate(
            checkpoint_digest="9" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=good_receipt,
            evaluator_key_registry=reg,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}


@pytest.mark.parametrize(
    "l4_gate_payload",
    [
        {},
        {"l4_gate": None},
        {"l4_gate": "allowed"},
        {"l4_gate": True},
        {"l4_gate": {"allowed": "true", "action": "continue"}},
    ],
)
def test_query_cognition_missing_or_non_mapping_l4_gate_fails_closed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, l4_gate_payload: dict[str, Any]
) -> None:
    _stub_rsi_evidence(monkeypatch)
    coord, live_state = _make_coordinator()

    payload: dict[str, Any] = {
        "anchor": "NOMINAL_ACTIVE",
        "action": "MAINTAIN_STEADY_STATE",
        "saturation": 0.2,
        "goal": "MAINTAIN_STABILITY",
        "prediction_error": 0.05,
        "horizon": 1,
    }
    payload.update(l4_gate_payload)

    runtime_dir = _write_stub_worker(tmp_path / "missing_l4_gate", payload)
    receipt, eval_pub = _make_signed_receipt("4" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="missing-l4-gate-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            trusted_evaluator_pubkeys=(eval_pub,),
        )
    )
    decision = client.query_cognition({"cpu_usage": 20.0})
    assert decision.l4_gate_allowed is False

    with pytest.raises(GovernanceLeaseError, match="Portão L4"):
        client.verify_and_gate(
            checkpoint_digest="4" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={"steps": []},
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}


def test_verify_rsi_evidence_requires_trusted_pubkeys_and_forwards_to_ann_py(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class _FakeAnnPy:
        @staticmethod
        def verify_rsi_evidence_bundle_json(
            bundle_json: str,
            *,
            policy_ceiling: Any = None,
            trusted_pubkeys: Any = None,
        ) -> str:
            captured["bundle_json"] = bundle_json
            captured["policy_ceiling"] = policy_ceiling
            captured["trusted_pubkeys"] = trusted_pubkeys
            return "a" * 64

    monkeypatch.setattr(gov_mod, "HAS_ARKHE_ANN_PY", True)
    monkeypatch.setattr(gov_mod, "arkhe_ann_py", _FakeAnnPy)

    with pytest.raises(GovernanceLeaseError, match="trusted_pubkeys"):
        gov_mod.verify_rsi_evidence({"steps": []})

    with pytest.raises(GovernanceLeaseError, match="trusted_pubkeys"):
        gov_mod.verify_rsi_evidence({"steps": []}, trusted_pubkeys=[])

    pinned_key = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"
    result = gov_mod.verify_rsi_evidence(
        {"steps": [{"winding_index": 3}]},
        trusted_pubkeys=[pinned_key.upper()],
    )
    assert result["accumulator_hash"] == "a" * 64
    assert result["winding_index"] == 3
    assert captured["trusted_pubkeys"] == [pinned_key]


def test_verify_and_gate_rejects_divergent_claims_from_evidence_bundle(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _stub_rsi_evidence(monkeypatch)
    runtime_dir = _write_stub_worker(
        tmp_path / "claim_binding",
        {
            "anchor": "NOMINAL_ACTIVE",
            "action": "MAINTAIN_STEADY_STATE",
            "saturation": 0.2,
            "goal": "MAINTAIN_STABILITY",
            "prediction_error": 0.05,
            "horizon": 1,
            "l4_gate": {"allowed": True, "action": "continue", "reason": "ok", "error": None},
        },
    )
    receipt, eval_pub = _make_signed_receipt("a" * 64)
    client = CognitionBridgeClient(
        CognitionBridgeConfig(
            runtime_id="claim-binding-test",
            python_bin=sys.executable,
            runtime_dir=runtime_dir,
            trusted_evaluator_pubkeys=(eval_pub,),
        )
    )

    # 1. checkpoint_digest divergente
    coord, live_state = _make_coordinator()
    with pytest.raises(GovernanceLeaseError, match="checkpoint_digest diverge"):
        client.verify_and_gate(
            checkpoint_digest="a" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={
                "steps": [],
                "nostr_event": {"tags": [["checkpoint_digest", "b" * 64]]},
            },
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}

    # 2. MetacognitiveProfile divergente
    coord, live_state = _make_coordinator()
    with pytest.raises(GovernanceLeaseError, match="metacognitive_accuracy"):
        client.verify_and_gate(
            checkpoint_digest="a" * 64,
            profile=MetacognitiveProfile(
                metacognitive_accuracy=VerificationOutcome.PASS,
                error_recovery=VerificationOutcome.PASS,
            ),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={
                "steps": [],
                "nostr_event": {
                    "tags": [
                        ["checkpoint_digest", "a" * 64],
                        ["metacognitive_accuracy", "fail"],
                    ]
                },
            },
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}

    # 3. constraint_outcomes divergente
    coord, live_state = _make_coordinator()
    with pytest.raises(GovernanceLeaseError, match="constraint_outcomes"):
        client.verify_and_gate(
            checkpoint_digest="a" * 64,
            profile=MetacognitiveProfile(),
            constraint_outcomes={"safety": VerificationOutcome.PASS},
            evidence_bundle={
                "steps": [],
                "nostr_event": {
                    "tags": [
                        ["checkpoint_digest", "a" * 64],
                        ["constraint_outcome", "safety", "fail"],
                    ]
                },
            },
            evaluation_receipt=receipt,
            rollback_coordinator=coord,
            checkpoint_id="cp_safe",
        )
    assert live_state == {"committed": False}


def test_verify_rsi_evidence_delegates_to_ipc_when_local_wheel_absent(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(gov_mod, "HAS_ARKHE_ANN_PY", False)
    monkeypatch.setattr(gov_mod, "arkhe_ann_py", None)
    pinned_key = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"

    pkg_dir = tmp_path / "ipc_ok" / "arkhe_runtime"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "bridge_worker.py").write_text(
        "\n".join(
            [
                "import json, os, sys",
                "req = json.loads(sys.stdin.read())",
                "assert req['op'] == 'verify_rsi_evidence'",
                f"assert req['trusted_pubkeys'] == [{pinned_key!r}]",
                "assert 'SECRET_HOST_TOKEN' not in os.environ",
                "resp = {",
                "    'verified': True,",
                "    'accumulator_hash': 'f' * 64,",
                "    'winding_index': 3,",
                "    'invariant_roots_count': 2,",
                "}",
                "sys.stdout.write(json.dumps(resp))",
            ]
        ),
        encoding="utf-8",
    )

    monkeypatch.setenv("SECRET_HOST_TOKEN", "must-not-leak")
    monkeypatch.setenv("ARKHE_RUNTIME_DIR", str(tmp_path / "ipc_ok"))
    monkeypatch.setenv("ARKHE_PYTHON_BIN", sys.executable)

    verified = gov_mod.verify_rsi_evidence(
        {"steps": [], "nostr_event": {"pubkey": pinned_key}},
        trusted_pubkeys=[pinned_key],
    )
    assert verified == {
        "accumulator_hash": "f" * 64,
        "winding_index": 3,
        "invariant_roots_count": 2,
    }


def test_verify_rsi_evidence_fails_closed_on_missing_runtime_or_ipc_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(gov_mod, "HAS_ARKHE_ANN_PY", False)
    monkeypatch.setattr(gov_mod, "arkhe_ann_py", None)
    monkeypatch.delenv("ARKHE_RUNTIME_DIR", raising=False)
    pinned_key = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa"

    bundle = {"steps": [], "nostr_event": {"pubkey": pinned_key}}

    with pytest.raises(
        GovernanceLeaseError,
        match="rafael-arkhe/arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py",
    ):
        gov_mod.verify_rsi_evidence(bundle, trusted_pubkeys=[pinned_key])

    err_dir = _write_stub_worker(
        tmp_path / "ipc_fail",
        {"verified": False, "accumulator_hash": "0" * 64},
        exit_code=1,
    )
    cfg = CognitionBridgeConfig(
        runtime_id="ipc-fail",
        python_bin=sys.executable,
        runtime_dir=err_dir,
        trusted_rsi_pubkeys=(pinned_key,),
    )
    with pytest.raises(GovernanceLeaseError, match="Verificação RSI via bridge_worker IPC falhou"):
        gov_mod.verify_rsi_evidence(bundle, bridge_config=cfg)
