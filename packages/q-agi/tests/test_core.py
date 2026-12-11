from dataclasses import FrozenInstanceError, asdict, replace
import json

import pytest
from q_agi.cli import main as cli_main
from q_agi.core.epistemic import Assumption, VerificationStatus
from q_agi.core.exposure import ExposureModel
from q_agi.core.mitigations import (
    Assumption as MitigationAssumption,
    VerificationStatus as MitigationVerificationStatus,
)
from q_agi.core.quantum_threat import (
    Assumption as QuantumAssumption,
    ShorResourceModel,
    VerificationStatus as QuantumVerificationStatus,
)
from q_agi.core.verifier import AssumptionVerifier, Falsifier
from q_agi.train.attestation import AssumptionAttestation, evaluate_attestation


def test_shared_epistemic_definitions():
    assert QuantumVerificationStatus is VerificationStatus
    assert MitigationVerificationStatus is VerificationStatus
    assert QuantumAssumption is Assumption
    assert MitigationAssumption is Assumption


def test_assumption_rejects_invalid_status_string():
    with pytest.raises(ValueError, match="Estado epistémico inválido"):
        Assumption(name="a1", claim="test", status="verifed")
    with pytest.raises(ValueError, match="Estado epistémico inválido"):
        Assumption(name="a1", claim="test", status="unknown")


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
    assert r["assumptions"]["gate_time_ns"]["status"] == "conjecture"
    assert r["assumptions"]["depth"]["status"] == "verified"


def test_shor_model_falsifies_when_threshold_exceeded():
    m = ShorResourceModel()
    m.logical_qubits.value = 5000.0  # viola Google Quantum AI (2026): <= 1200
    r = m.report()
    assert r["assumptions"]["logical_qubits"]["status"] == "falsified"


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


def test_exposure_derives_status_from_verifier():
    m = ExposureModel()
    r = m.report()
    assert r["estimates"]["glassnode"]["status"] == "partial"
    assert r["satoshi_cluster"]["genesis"]["status"] == "conjecture"

    # Quebrar consistência interna falsifica glassnode
    m.glassnode.btc = 9_999_999.0
    r2 = m.report()
    assert r2["estimates"]["glassnode"]["status"] == "falsified"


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


def test_verifier_rejects_duplicate_falsifier_name():
    v = AssumptionVerifier()
    v.register(Falsifier(name="f1", assumption="a1", fn=lambda: True))
    with pytest.raises(ValueError, match="Falsificador duplicado"):
        v.register(Falsifier(name="f1", assumption="a1", fn=lambda: True))


def test_verifier_duplicate_run_of_f1_cannot_mask_unrun_f2():
    v = AssumptionVerifier()
    v.register(Falsifier(name="f1", assumption="a1", fn=lambda: True))
    v.register(Falsifier(name="f2", assumption="a1", fn=lambda: True))
    v.run("a1", falsifier_name="f1")
    v.run("a1", falsifier_name="f1")
    assert v.status("a1") == VerificationStatus.PARTIAL
    rep = v.report()["a1"]
    assert rep["falsifiers_registered"] == 2
    assert rep["falsifiers_run"] == 1

    v.run("a1", falsifier_name="f2")
    assert v.status("a1") == VerificationStatus.VERIFIED
    assert v.report()["a1"]["falsifiers_run"] == 2


def test_verifier_uses_latest_result_per_distinct_falsifier():
    state = {"ok": False}
    v = AssumptionVerifier()
    v.register(Falsifier(name="f1", assumption="a1", fn=lambda: state["ok"]))
    v.run("a1")
    assert v.status("a1") == VerificationStatus.FALSIFIED

    state["ok"] = True
    v.run("a1")
    assert v.status("a1") == VerificationStatus.VERIFIED


def test_gate_blocks_missing_falsifiers():
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=2,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=2,
    )
    d = evaluate_attestation(att)
    assert d.allowed is False
    assert "falsificadores insuficientes" in d.reason


def test_gate_blocks_partial():
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="partial", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
    )
    d = evaluate_attestation(att)
    assert d.allowed is False


def test_gate_allows_verified():
    base = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
    )
    att = replace(base, record_hash=base.compute_record_hash())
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


def test_gate_blocks_zero_counterexamples_executed():
    base = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=0,
    )
    att = replace(base, record_hash=base.compute_record_hash())
    d = evaluate_attestation(att)
    assert d.allowed is False


def test_cli_verify_runs_real_model_falsifiers(capsys):
    rc = cli_main(["verify"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["threat.logical_qubits"]["status"] == "partial"
    assert out["threat.physical_per_logical"]["status"] == "conjecture"
    assert out["threat.depth"]["status"] == "verified"
    assert out["exposure.glassnode_2026"]["status"] == "partial"
    assert out["mitigations.pacts.bip322_signing"]["status"] == "verified"
    assert out["mitigations.pacts.stark_verification_support"]["status"] == "conjecture"


def test_cli_gate_without_flags_runs_real_verification_and_fails_closed(capsys):
    rc = cli_main(["gate"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False
    att = out["attestation"]
    assert att["artifact_hash"] != "demo"
    assert len(att["artifact_hash"]) == 64
    assert att["tree_commit"] != "demo"
    assert len(att["tree_commit"]) >= 7
    assert len(att["record_hash"]) == 64


def test_cli_verify_emits_signed_attestation_and_gate_fails_closed_for_partial(tmp_path, capsys):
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
    assert payload["status"] == "partial"

    rc_gate = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc_gate == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_with_verified_attestation_file(tmp_path, capsys):
    base = AssumptionAttestation.from_domain(
        name="verified_model",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    signed = replace(base, record_hash=base.compute_record_hash())
    valid_path = tmp_path / "valid.json"
    valid_path.write_text(json.dumps(asdict(signed)), encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(valid_path)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is True
    assert out["reason"] == "ok"

    # Also accept --attestation alias
    rc_alias = cli_main(["gate", "--attestation", str(valid_path)])
    assert rc_alias == 0
    out_alias = json.loads(capsys.readouterr().out)
    assert out_alias["allowed"] is True

    empty = AssumptionAttestation.from_domain(
        name="empty_model",
        assumption_count=0,
        falsifier_count=0,
        status="verified",
        model_hash=" ",
        tree_commit=" ",
        counterexamples_executed=0,
    )
    empty_signed = replace(empty, record_hash=empty.compute_record_hash())
    empty_path = tmp_path / "empty.json"
    empty_path.write_text(json.dumps(asdict(empty_signed)), encoding="utf-8")
    rc2 = cli_main(["gate", "--attestation-file", str(empty_path)])
    assert rc2 == 1
    out2 = json.loads(capsys.readouterr().out)
    assert out2["allowed"] is False


def test_cli_gate_rejects_tampered_attestation(tmp_path, capsys):
    base = AssumptionAttestation.from_domain(
        name="verified_model",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
    )
    signed = replace(base, record_hash=base.compute_record_hash())
    payload = asdict(signed)
    payload["counterexamples_executed"] += 1

    att_file = tmp_path / "tampered.json"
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
