"""Testes unitários para a CLI `quadratic-agi` (audit k>=5 preflight e subcomando gate)."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import blake3
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from quadratic_agi import cli
from quadratic_agi import governance as gov_mod


def _write_dual_op_worker(
    base_dir: Path,
    *,
    l4_allowed: bool = True,
    verify_ok: bool = True,
) -> str:
    pkg_dir = base_dir / "arkhe_runtime"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    body = "\n".join(
        [
            "import json, sys",
            "req = json.loads(sys.stdin.read())",
            "op = req.get('op', 'propose')",
            "if op == 'verify_rsi_evidence':",
            f"    if not {verify_ok!r}:",
            "        sys.stderr.write('invalid rsi bundle\\n')",
            "        sys.exit(1)",
            "    resp = {",
            "        'verified': True,",
            "        'accumulator_hash': 'a' * 64,",
            "        'winding_index': 2,",
            "        'invariant_roots_count': 1,",
            "    }",
            "else:",
            "    resp = {",
            "        'anchor': 'NOMINAL_ACTIVE',",
            f"        'action': 'MAINTAIN_STEADY_STATE' if {l4_allowed!r} else 'HALT',",
            "        'saturation': 0.2,",
            "        'goal': 'MAINTAIN_STABILITY',",
            "        'prediction_error': 0.05,",
            "        'horizon': 1,",
            "        'l4_gate': {",
            f"            'allowed': {l4_allowed!r},",
            f"            'action': 'continue' if {l4_allowed!r} else 'halt',",
            "            'reason': 'ok',",
            "            'error': None,",
            "        },",
            "    }",
            "sys.stdout.write(json.dumps(resp))",
        ]
    )
    (pkg_dir / "bridge_worker.py").write_text(body, encoding="utf-8")
    return str(base_dir)


def test_cli_audit_k5_fails_fast_without_boolcrypt(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "HAS_BOOLCRYPT", False)
    called = False

    def _should_not_run(*args, **kwargs):
        nonlocal called
        called = True
        return {}

    monkeypatch.setattr(cli, "audit", _should_not_run)

    rc = cli.main(["audit", "--k", "5"])
    captured = capsys.readouterr()

    assert rc == 1
    assert called is False
    assert "quadratic-agi[boolcrypt]" in captured.err


def test_cli_audit_k5_allow_indeterminate_invokes_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cli, "HAS_BOOLCRYPT", False)
    calls = []

    def _stub_audit(k, **kwargs):
        calls.append(k)
        return {"agl_certified": True, "bound_violations": 0}

    monkeypatch.setattr(cli, "audit", _stub_audit)

    rc = cli.main(["audit", "--k", "5", "--allow-indeterminate", "--quiet"])
    assert rc == 0
    assert calls == [5]


def test_cli_gate_approves_and_denies(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(gov_mod, "HAS_ARKHE_ANN_PY", False)
    monkeypatch.setattr(gov_mod, "arkhe_ann_py", None)
    monkeypatch.setenv("ARKHE_PYTHON_BIN", sys.executable)
    monkeypatch.setenv(
        "ARKHE_TRUSTED_NOSTR_PUBKEYS",
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
    )

    sk = Ed25519PrivateKey.generate()
    pk_hex = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    monkeypatch.setenv("ARKHE_GOVERNANCE_SIDECAR_SOCKET", str(tmp_path / "test-sidecar.sock"))
    monkeypatch.setenv("ARKHE_GOVERNANCE_SIDECAR_PUBKEY_HEX", pk_hex)

    def _fake_send(self: gov_mod.RustGovernanceAuthorityClient, req: dict) -> dict:
        now = int(time.time())
        payload = {
            "action": "continue",
            "allowed": True,
            "checkpoint_digest": str(req["checkpoint_digest"]),
            "evidence_hash": "a" * 64,
            "expires_at": now + 300,
            "issued_at": now,
            "lease_id": "gate-cli-1",
            "ledger_entry_hash": "b" * 64,
            "runtime_id": str(req["runtime_id"]),
        }
        digest = blake3.blake3(
            gov_mod.GATE_LEASE_DOMAIN + gov_mod.canonical_json_bytes(payload)
        ).digest()
        lease = {
            "lease_id": payload["lease_id"],
            "runtime_id": payload["runtime_id"],
            "checkpoint_digest": payload["checkpoint_digest"],
            "evidence_hash": payload["evidence_hash"],
            "decision": {"allowed": True, "action": "continue", "reason": "ok"},
            "issued_at": now,
            "expires_at": now + 300,
            "ledger_entry_hash": payload["ledger_entry_hash"],
            "signature_hex": sk.sign(digest).hex(),
        }
        return {"status": "gate_lease", "lease": lease}

    monkeypatch.setattr(gov_mod.RustGovernanceAuthorityClient, "send", _fake_send)

    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps({"steps": []}), encoding="utf-8")

    eval_sk = Ed25519PrivateKey.generate()
    eval_pk_hex = eval_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    monkeypatch.setenv("ARKHE_TRUSTED_EVALUATOR_PUBKEYS", eval_pk_hex)
    receipt_payload: dict[str, object] = {
        "benchmark_suite_digest": "c" * 64,
        "budget_ratio_e6": 100_000,
        "checkpoint_digest": "1" * 64,
        "constitutional_envelope": {
            "allowed_capability_scope": ["model.update"],
            "max_weight_delta_bps": 5000,
            "observed_weight_delta_bps": 250,
            "requested_capability_scope": ["model.update"],
            "within_constitutional_bounds": True,
        },
        "constraint_outcomes": {"cli_gate": "pass"},
        "delta_norm_e6": 50_000,
        "evaluator_key_id": "eval-cli-test",
        "evaluator_pubkey_hex": eval_pk_hex,
        "forgetting_estimate_e6": 10_000,
        "guardrail_policy_delta": {
            "previous_min_quorum": 2,
            "previous_required_invariants": ["INV-ARKHE-15"],
            "proposed_min_quorum": 2,
            "proposed_required_invariants": ["INV-ARKHE-15"],
            "weakens_rejecting_guardrail": False,
        },
        "issued_at": 1_700_000_000,
        "metacognitive_profile": {
            "error_recovery": "pass",
            "metacognitive_accuracy": "pass",
        },
        "parent_digest": "b" * 64,
        "receipt_id": "eval-cli-1",
        "schema_version": "arkhe.eval.receipt.v1",
        "step_metrics": {
            "entropy_e6": 1_000_000,
            "loss_after_e6": 100_000,
            "loss_before_e6": 120_000,
            "loss_delta_e6": -20_000,
            "weight_norm_e6": 2_000_000,
        },
    }
    receipt_payload["signature_hex"] = eval_sk.sign(
        b"ARKHE:EVAL:RECEIPT:v1\x00" + gov_mod.canonical_json_bytes(receipt_payload)
    ).hex()
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(json.dumps(receipt_payload), encoding="utf-8")

    ok_dir = _write_dual_op_worker(tmp_path / "worker_ok", l4_allowed=True, verify_ok=True)
    monkeypatch.setenv("ARKHE_RUNTIME_DIR", ok_dir)
    rc_ok = cli.main(
        [
            "gate",
            "--bundle",
            str(bundle_path),
            "--checkpoint-digest",
            "1" * 64,
            "--evaluation-receipt",
            str(receipt_path),
            "--json",
        ]
    )
    out_ok = json.loads(capsys.readouterr().out)
    assert rc_ok == 0
    assert out_ok["allowed"] is True
    assert out_ok["accumulator_hash"] == "a" * 64

    deny_dir = _write_dual_op_worker(tmp_path / "worker_deny", l4_allowed=False, verify_ok=True)
    monkeypatch.setenv("ARKHE_RUNTIME_DIR", deny_dir)
    rc_deny = cli.main(
        [
            "gate",
            "--bundle",
            str(bundle_path),
            "--checkpoint-digest",
            "1" * 64,
            "--evaluation-receipt",
            str(receipt_path),
        ]
    )
    err_deny = capsys.readouterr().err
    assert rc_deny == 1
    assert "NEGADO" in err_deny


def test_cli_parser_and_subcommand_dispatch_smoke(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Smoke test de construção do parser e despacho dos subcomandos gl, audit e gate."""
    gl_calls: list[bool] = []
    monkeypatch.setattr(cli, "gillot_langevin_reference", lambda: gl_calls.append(True))
    assert cli.main(["gl"]) == 0
    assert gl_calls == [True]

    audit_calls: list[int] = []
    monkeypatch.setattr(
        cli,
        "audit",
        lambda k, **kwargs: audit_calls.append(k) or {"agl_certified": True, "bound_violations": 0},
    )
    assert cli.main(["audit", "--k", "3", "--quiet"]) == 0
    assert audit_calls == [3]

    bundle_path = tmp_path / "smoke_bundle.json"
    bundle_path.write_text(json.dumps({"steps": []}), encoding="utf-8")

    gate_calls: list[dict[str, object]] = []

    class _StubBridgeClient:
        def __init__(self, config: gov_mod.CognitionBridgeConfig) -> None:
            self.config = config

        def verify_and_gate(
            self,
            *,
            checkpoint_digest: str,
            profile: gov_mod.MetacognitiveProfile,
            constraint_outcomes: dict[str, gov_mod.VerificationOutcome],
            evidence_bundle: dict[str, object],
            evaluation_receipt: dict[str, object] | None = None,
            external_goal: str | None = None,
        ) -> gov_mod.GateVerificationResult:
            gate_calls.append(
                {
                    "runtime_id": self.config.runtime_id,
                    "checkpoint_digest": checkpoint_digest,
                    "external_goal": external_goal,
                    "evidence_bundle": evidence_bundle,
                }
            )
            return gov_mod.GateVerificationResult(
                allowed=True,
                checkpoint_digest=checkpoint_digest,
                accumulator_hash="b" * 64,
                winding_index=0,
                cognitive_decision=gov_mod.CognitiveDecision(
                    anchor="NOMINAL_ACTIVE",
                    action="MAINTAIN_STEADY_STATE",
                    saturation=0.2,
                    goal="MAINTAIN_STABILITY",
                    prediction_error=0.05,
                    horizon=1,
                    l4_gate_allowed=True,
                ),
                lease_id="smoke-lease-1",
                ledger_entry_hash="c" * 64,
                policy_digest="d" * 64,
            )

    monkeypatch.setattr(cli, "CognitionBridgeClient", _StubBridgeClient)

    rc_gate = cli.main(
        [
            "gate",
            "--bundle",
            str(bundle_path),
            "--checkpoint-digest",
            "a" * 64,
            "--runtime-id",
            "smoke-runtime",
            "--external-goal",
            "VERIFY_SMOKE",
            "--json",
        ]
    )
    gate_out = json.loads(capsys.readouterr().out)
    assert rc_gate == 0
    assert gate_out["allowed"] is True
    assert gate_out["checkpoint_digest"] == "a" * 64
    assert len(gate_calls) == 1
    assert gate_calls[0]["runtime_id"] == "smoke-runtime"
    assert gate_calls[0]["external_goal"] == "VERIFY_SMOKE"
