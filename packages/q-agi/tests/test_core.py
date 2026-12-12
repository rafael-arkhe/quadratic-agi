from dataclasses import FrozenInstanceError, asdict, replace
import json

import pytest
from arkhe_attestation import (
    SignedAttestation,
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
from q_agi.cli import main as cli_main
from q_agi.core.epistemic import Assumption, VerificationStatus
from q_agi.core.quantum_threat import (
    Assumption as QuantumAssumption,
    ShorResourceModel,
    VerificationStatus as QuantumVerificationStatus,
)
from q_agi.core.exposure import ExposureModel
from q_agi.core.mitigations import (
    Assumption as MitigationAssumption,
    VerificationStatus as MitigationVerificationStatus,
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


def _signed_envelope(
    att: AssumptionAttestation,
    algorithm: str = "ed25519",
) -> tuple[SignedAttestation, bytes]:
    if att.record_hash is None:
        att = replace(att, record_hash=att.compute_record_hash())
    if algorithm == "ed25519":
        pk, sk = generate_ed25519_keypair()
    else:
        pk, sk = generate_mldsa65_keypair()
    envelope = SignedAttestation.sign(
        att,
        algorithm=algorithm,
        public_key=pk,
        secret_key=sk,
    )
    return envelope, pk


def _write_key_files(tmp_path, algorithm: str = "ed25519"):
    if algorithm == "ed25519":
        pk, sk = generate_ed25519_keypair()
    else:
        pk, sk = generate_mldsa65_keypair()
    signing_key_file = tmp_path / f"signing_{algorithm}.json"
    signing_key_file.write_text(
        json.dumps(
            {
                "algorithm": algorithm,
                "public_key": pk.hex(),
                "secret_key": sk.hex(),
            }
        ),
        encoding="utf-8",
    )
    trusted_keys_file = tmp_path / f"trusted_{algorithm}.json"
    trusted_keys_file.write_text(json.dumps([pk.hex()]), encoding="utf-8")
    return signing_key_file, trusted_keys_file, pk, sk


def test_gate_blocks_missing_falsifiers():
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=2,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=2,
    )
    envelope, pk = _signed_envelope(att)
    d = evaluate_attestation(envelope, trusted_keys=[pk])
    assert d.allowed is False
    assert "falsificadores insuficientes" in d.reason


def test_gate_blocks_partial():
    att = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="partial", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
    )
    envelope, pk = _signed_envelope(att)
    d = evaluate_attestation(envelope, trusted_keys=[pk])
    assert d.allowed is False


def test_gate_rejects_unsigned_attestation():
    base = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
    )
    att = replace(base, record_hash=base.compute_record_hash())
    pk, _ = generate_ed25519_keypair()
    d = evaluate_attestation(att, trusted_keys=[pk])  # type: ignore[arg-type]
    assert d.allowed is False
    assert "SignedAttestation" in d.reason


@pytest.mark.parametrize("algorithm", ["ed25519", "mldsa65"])
def test_gate_allows_verified_signed_envelope(algorithm):
    base = AssumptionAttestation.from_domain(
        name="x", assumption_count=4, falsifier_count=4,
        status="verified", model_hash="h", tree_commit="t",
        counterexamples_executed=4,
    )
    envelope, pk = _signed_envelope(base, algorithm=algorithm)
    d = evaluate_attestation(envelope, trusted_keys=[pk])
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


@pytest.mark.parametrize("algorithm", ["ed25519", "mldsa65"])
def test_cli_verify_runs_real_model_and_emits_signed_envelope(tmp_path, capsys, algorithm):
    signing_key_file, trusted_keys_file, _, _ = _write_key_files(tmp_path, algorithm=algorithm)
    att_file = tmp_path / f"attestation_{algorithm}.json"
    rc_verify = cli_main([
        "verify",
        "--model", "threat",
        "--attestation-out", str(att_file),
        "--signing-key", str(signing_key_file),
    ])
    assert rc_verify == 0
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    assert payload["algorithm"] == algorithm
    assert len(payload["digest"]) == 64
    att_data = payload["attestation"]
    assert att_data["name"] == "q_agi:threat"
    assert att_data["status"] == "partial"
    assert att_data["artifact_hash"] != "demo"
    assert att_data["tree_commit"] != "demo"
    assert len(att_data["artifact_hash"]) == 64
    assert len(att_data["record_hash"]) == 64
    assert att_data["counterexamples_executed"] > 0

    # Modelo real threat tem suposições partial/conjecture, então o gate deve bloquear
    rc_gate = cli_main([
        "gate",
        "--attestation-file", str(att_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc_gate == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


@pytest.mark.parametrize("algorithm", ["ed25519", "mldsa65"])
def test_cli_gate_allows_valid_verified_signed_envelope(tmp_path, capsys, algorithm):
    _, trusted_keys_file, pk, sk = _write_key_files(tmp_path, algorithm=algorithm)
    base = AssumptionAttestation.from_domain(
        name="q_agi:verified_suite",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
    )
    att = replace(base, record_hash=base.compute_record_hash())
    envelope = SignedAttestation.sign(att, algorithm=algorithm, public_key=pk, secret_key=sk)
    att_file = tmp_path / f"verified_{algorithm}.json"
    att_file.write_text(json.dumps(envelope.to_dict()), encoding="utf-8")

    rc_gate = cli_main([
        "gate",
        "--attestation-file", str(att_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc_gate == 0
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is True
    assert out["reason"] == "ok"
    assert out["algorithm"] == algorithm
    assert out["digest"] == envelope.digest


def test_cli_verify_requires_signing_key_for_attestation_out(tmp_path, capsys):
    att_file = tmp_path / "att.json"
    rc = cli_main(["verify", "--model", "threat", "--attestation-out", str(att_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert "--signing-key" in out["error"]
    assert not att_file.exists()


def test_cli_gate_rejects_legacy_unsigned_attestation(tmp_path, capsys):
    _, trusted_keys_file, _, _ = _write_key_files(tmp_path, algorithm="ed25519")
    base = AssumptionAttestation.from_domain(
        name="legacy",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
    )
    legacy = replace(base, record_hash=base.compute_record_hash())
    att_file = tmp_path / "legacy.json"
    att_file.write_text(json.dumps(asdict(legacy)), encoding="utf-8")

    rc = cli_main([
        "gate",
        "--attestation-file", str(att_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False
    assert "SignedAttestation" in out["reason"]


def test_cli_gate_rejects_forged_sha256_and_untrusted_signer(tmp_path, capsys):
    _, trusted_keys_file, pk, sk = _write_key_files(tmp_path, algorithm="ed25519")
    other_pk, other_sk = generate_ed25519_keypair()

    base = AssumptionAttestation.from_domain(
        name="q_agi:verified_suite",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
    )
    att = replace(base, record_hash=base.compute_record_hash())
    envelope = SignedAttestation.sign(att, algorithm="ed25519", public_key=pk, secret_key=sk)

    # 1. Payload adulterado com SHA-256 e BLAKE3 recalculados pelo atacante
    forged_base = replace(att, counterexamples_executed=99)
    forged_att = replace(forged_base, record_hash=forged_base.compute_record_hash())
    forged_env = replace(envelope, attestation=forged_att, digest=forged_att.compute_digest())
    forged_file = tmp_path / "forged.json"
    forged_file.write_text(json.dumps(forged_env.to_dict()), encoding="utf-8")

    rc_forged = cli_main([
        "gate",
        "--attestation-file", str(forged_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc_forged == 1
    out_forged = json.loads(capsys.readouterr().out)
    assert out_forged["allowed"] is False
    assert "assinatura" in out_forged["reason"]

    # 2. Assinante não confiável
    untrusted_env = SignedAttestation.sign(
        att, algorithm="ed25519", public_key=other_pk, secret_key=other_sk
    )
    untrusted_file = tmp_path / "untrusted.json"
    untrusted_file.write_text(json.dumps(untrusted_env.to_dict()), encoding="utf-8")

    rc_untrusted = cli_main([
        "gate",
        "--attestation-file", str(untrusted_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc_untrusted == 1
    out_untrusted = json.loads(capsys.readouterr().out)
    assert out_untrusted["allowed"] is False
    assert "não confiável" in out_untrusted["reason"]


def test_cli_gate_rejects_malformed_json(tmp_path, capsys):
    _, trusted_keys_file, _, _ = _write_key_files(tmp_path, algorithm="ed25519")
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")

    rc = cli_main([
        "gate",
        "--attestation-file", str(bad_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_rejects_missing_fields(tmp_path, capsys):
    signing_key_file, trusted_keys_file, _, _ = _write_key_files(tmp_path, algorithm="ed25519")
    att_file = tmp_path / "missing.json"
    assert cli_main([
        "verify",
        "--model", "threat",
        "--attestation-out", str(att_file),
        "--signing-key", str(signing_key_file),
    ]) == 0
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    del payload["signature"]
    att_file.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main([
        "gate",
        "--attestation-file", str(att_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_rejects_boolean_count(tmp_path, capsys):
    signing_key_file, trusted_keys_file, _, _ = _write_key_files(tmp_path, algorithm="ed25519")
    att_file = tmp_path / "bool.json"
    assert cli_main([
        "verify",
        "--model", "threat",
        "--attestation-out", str(att_file),
        "--signing-key", str(signing_key_file),
    ]) == 0
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    payload["attestation"]["item_count"] = True
    att_file.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main([
        "gate",
        "--attestation-file", str(att_file),
        "--trusted-keys", str(trusted_keys_file),
    ])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False
