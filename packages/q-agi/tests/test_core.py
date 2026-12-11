from dataclasses import FrozenInstanceError
import json

import pytest
from q_agi.cli import main as cli_main
from q_agi.core.quantum_threat import ShorResourceModel, VerificationStatus
from q_agi.core.exposure import ExposureModel
from q_agi.core.verifier import AssumptionVerifier, Falsifier
from q_agi.train.attestation import AssumptionAttestation, evaluate_attestation


def test_shor_physical_qubits():
    m = ShorResourceModel()
    # 1200 logical × 3000 physical/logical = 3.6M
    assert m.physical_qubits() == 1200.0 * 3000.0


def test_shor_attack_time():
    m = ShorResourceModel()
    # 1.5e9 gates × 100ns = 150 s
    assert m.attack_time_seconds() == 150.0


def test_shor_assumption_status():
    m = ShorResourceModel()
    r = m.report()
    assert r["assumptions"]["logical_qubits"]["status"] == "partial"
    assert r["assumptions"]["physical_per_logical"]["status"] == "conjecture"


def test_exposure_disagreement():
    m = ExposureModel()
    r = m.report()
    # Glassnode e CoinShares discordam por ordens de magnitude
    assert r["disagreement_ratio"] > 100


def test_exposure_structural_operational():
    m = ExposureModel()
    r = m.report()
    assert r["structural_btc"] == 1_920_000.0
    assert r["operational_btc"] == 4_120_000.0


def test_verifier_status_conjecture():
    v = AssumptionVerifier()
    assert v.status("unknown_assumption") == "conjecture"


def test_verifier_status_verified():
    v = AssumptionVerifier()
    v.register(Falsifier(
        name="f1", assumption="a1", fn=lambda: True,
    ))
    v.run("a1")
    assert v.status("a1") == "verified"


def test_verifier_status_falsified():
    v = AssumptionVerifier()
    v.register(Falsifier(
        name="f1", assumption="a1", fn=lambda: False,
    ))
    v.run("a1")
    assert v.status("a1") == "falsified"


def test_gate_blocks_missing_falsifiers():
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=2,
        status="verified", model_hash="h", tree_commit="t",
    )
    d = evaluate_attestation(att)
    assert d.allowed is False
    assert "falsificadores insuficientes" in d.reason


def test_gate_blocks_partial():
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="partial", model_hash="h", tree_commit="t",
    )
    d = evaluate_attestation(att)
    assert d.allowed is False


def test_gate_allows_verified():
    base = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
    )
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
        record_hash=base.compute_record_hash(),
    )
    d = evaluate_attestation(att)
    assert d.allowed is True
    assert d.reason == "ok"


def test_assumption_attestation_is_frozen():
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
    )
    with pytest.raises(FrozenInstanceError):
        att.status = "partial"


def test_cli_verify_emits_attestation_and_gate_allows(tmp_path, capsys):
    att_file = tmp_path / "attestation.json"
    rc_verify = cli_main(["verify", "--attestation-out", str(att_file)])
    assert rc_verify == 0
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    assert payload["artifact_hash"] != "demo"
    assert payload["tree_commit"] != "demo"
    assert len(payload["artifact_hash"]) == 64
    assert len(payload["record_hash"]) == 64
    assert payload["counterexamples_executed"] > 0

    rc_gate = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc_gate == 0
    out = json.loads(capsys.readouterr().out)
    assert out == {"allowed": True, "reason": "ok"}


def test_cli_gate_rejects_tampered_attestation(tmp_path, capsys):
    att_file = tmp_path / "attestation.json"
    assert cli_main(["verify", "--attestation-out", str(att_file)]) == 0
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    payload["counterexamples_executed"] += 1
    att_file.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False
    assert "record_hash" in out["reason"]


def test_cli_gate_rejects_malformed_json(tmp_path, capsys):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(bad_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_rejects_missing_fields(tmp_path, capsys):
    att_file = tmp_path / "missing.json"
    assert cli_main(["verify", "--attestation-out", str(att_file)]) == 0
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    del payload["record_hash"]
    att_file.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_rejects_boolean_count(tmp_path, capsys):
    att_file = tmp_path / "bool.json"
    assert cli_main(["verify", "--attestation-out", str(att_file)]) == 0
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    payload["item_count"] = True
    att_file.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False
