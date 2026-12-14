"""Testes unitários para a CLI `quadratic-agi` (audit k>=5 preflight e subcomando gate)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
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
        "ARKHE_TRUSTED_RSI_PUBKEYS",
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
    )

    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps({"steps": []}), encoding="utf-8")

    ok_dir = _write_dual_op_worker(tmp_path / "worker_ok", l4_allowed=True, verify_ok=True)
    monkeypatch.setenv("ARKHE_RUNTIME_DIR", ok_dir)
    rc_ok = cli.main(
        [
            "gate",
            "--bundle",
            str(bundle_path),
            "--checkpoint-digest",
            "1" * 64,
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

    monkeypatch.setattr(gov_mod, "HAS_ARKHE_ANN_PY", False)
    monkeypatch.setattr(gov_mod, "arkhe_ann_py", None)
    monkeypatch.setenv("ARKHE_PYTHON_BIN", sys.executable)
    monkeypatch.setenv(
        "ARKHE_TRUSTED_RSI_PUBKEYS",
        "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa",
    )
    ok_dir = _write_dual_op_worker(tmp_path / "worker_smoke", l4_allowed=True, verify_ok=True)
    monkeypatch.setenv("ARKHE_RUNTIME_DIR", ok_dir)

    bundle_path = tmp_path / "smoke_bundle.json"
    bundle_path.write_text(json.dumps({"steps": []}), encoding="utf-8")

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
