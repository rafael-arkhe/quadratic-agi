import json
from dataclasses import FrozenInstanceError

import pytest
from arkhe_attestation import (
    generate_ed25519_keypair,
    generate_mldsa65_keypair,
)
from q_agi.cli import (
    build_attestation_from_verification,
    serialize_attestation_bundle,
)
from q_agi.cli import (
    main as cli_main,
)
from q_agi.core.epistemic import Assumption, VerificationStatus
from q_agi.core.exposure import ExposureModel
from q_agi.core.mitigations import (
    Assumption as MitigationAssumption,
)
from q_agi.core.mitigations import (
    VerificationStatus as MitigationVerificationStatus,
)
from q_agi.core.quantum_threat import (
    Assumption as QuantumAssumption,
)
from q_agi.core.quantum_threat import (
    ShorResourceModel,
)
from q_agi.core.quantum_threat import (
    VerificationStatus as QuantumVerificationStatus,
)
from q_agi.core.verifier import AssumptionVerifier, Falsifier
from q_agi.train.attestation import AssumptionAttestation, evaluate_attestation


def _write_key_files(tmp_path):
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    signing_file = tmp_path / "signing_keys.json"
    signing_file.write_text(
        json.dumps(
            {
                "ed25519_public_key_hex": ed_pk.hex(),
                "ed25519_secret_key_hex": ed_sk.hex(),
                "mldsa65_public_key_hex": pq_pk.hex(),
                "mldsa65_secret_key_hex": pq_sk.hex(),
            }
        ),
        encoding="utf-8",
    )

    trusted_file = tmp_path / "trusted_keys.json"
    trusted_file.write_text(
        json.dumps(
            {
                "ed25519_public_keys": [ed_pk.hex()],
                "mldsa65_public_keys": [pq_pk.hex()],
            }
        ),
        encoding="utf-8",
    )
    return (ed_pk, ed_sk, pq_pk, pq_sk), signing_file, trusted_file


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
    assert r["assumptions"]["depth"]["status"] == "partial"
    assert "ecdsa_fail_circuit_benchmark" in r["assumptions"]["depth"]["falsifiers"]


def test_shor_model_falsifies_when_threshold_exceeded():
    m = ShorResourceModel()
    m.logical_qubits.value = 5000.0  # viola Google Quantum AI (2026): <= 1200
    r = m.report()
    assert r["assumptions"]["logical_qubits"]["status"] == "falsified"

    m2 = ShorResourceModel()
    m2.depth.value = 5.0e9  # fora do intervalo ECDSA.Fail [1.15e9, 2.0e9]
    r2 = m2.report()
    assert r2["assumptions"]["depth"]["status"] == "falsified"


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
    assert r["estimates"]["chaincode"]["status"] == "partial"
    assert r["satoshi_cluster"]["genesis"]["status"] == "conjecture"

    # Quebrar consistência interna falsifica glassnode
    m.glassnode.btc = 9_999_999.0
    r2 = m.report()
    assert r2["estimates"]["glassnode"]["status"] == "falsified"


def test_exposure_chaincode_midpoint_35_percent():
    m = ExposureModel()
    r = m.report()
    chaincode = r["estimates"]["chaincode"]
    assert chaincode["fraction"] == pytest.approx(0.35)
    assert chaincode["btc"] == pytest.approx(6_965_000.0)
    assert chaincode["status"] == "partial"

    m.chaincode.btc = 4_000_000.0  # incoerente com fraction=0.35
    r2 = m.report()
    assert r2["estimates"]["chaincode"]["status"] == "falsified"


def test_verifier_status_conjecture():
    v = AssumptionVerifier()
    assert v.status("unknown_assumption") == "conjecture"


def test_verifier_status_verified():
    v = AssumptionVerifier()
    v.register(
        Falsifier(
            name="f1",
            assumption="a1",
            fn=lambda: True,
        )
    )
    v.run("a1")
    assert v.status("a1") == "verified"


def test_verifier_status_falsified():
    v = AssumptionVerifier()
    v.register(
        Falsifier(
            name="f1",
            assumption="a1",
            fn=lambda: False,
        )
    )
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
        name="x",
        assumption_count=4,
        falsifier_count=2,
        status="verified",
        model_hash="h",
        tree_commit="t",
        counterexamples_executed=2,
    )
    d = evaluate_attestation(att)
    assert d.allowed is False
    assert "falsificadores insuficientes" in d.reason


def test_gate_blocks_partial():
    att = AssumptionAttestation.from_domain(
        name="x",
        assumption_count=4,
        falsifier_count=4,
        status="partial",
        model_hash="h",
        tree_commit="t",
        counterexamples_executed=4,
    )
    d = evaluate_attestation(att)
    assert d.allowed is False


def test_gate_allows_verified_with_hybrid_signatures():
    ed_pk, ed_sk = generate_ed25519_keypair()
    pq_pk, pq_sk = generate_mldsa65_keypair()

    base = AssumptionAttestation.from_domain(
        name="x",
        assumption_count=4,
        falsifier_count=4,
        status="verified",
        model_hash="h",
        tree_commit="t",
        counterexamples_executed=4,
    )
    att = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    d = evaluate_attestation(
        att,
        trusted_ed25519_keys=[ed_pk],
        trusted_mldsa65_keys=[pq_pk],
    )
    assert d.allowed is True
    assert d.reason == "ok"

    ed_single = base.with_ed25519_signature(ed_sk, public_key=ed_pk)
    assert evaluate_attestation(ed_single, trusted_keys=[ed_pk]).allowed is True

    mldsa_pk, mldsa_sk = generate_mldsa65_keypair()
    mldsa_att = base.with_mldsa65_signature(mldsa_pk, mldsa_sk)
    d2 = evaluate_attestation(mldsa_att, trusted_keys=[mldsa_pk])
    assert d2.allowed is True
    assert d2.reason == "ok"


def test_assumption_attestation_is_frozen():
    att = AssumptionAttestation.from_domain(
        name="x",
        assumption_count=4,
        falsifier_count=4,
        status="verified",
        model_hash="h",
        tree_commit="t",
        counterexamples_executed=4,
    )
    with pytest.raises(FrozenInstanceError):
        att.status = "partial"


def test_cli_verify_honors_model_and_emits_hybrid_rfc0002_attestation(tmp_path, capsys):
    (_, _, _, _), signing_file, trusted_file = _write_key_files(tmp_path)
    att_file = tmp_path / "attestation.json"

    rc_verify = cli_main(
        [
            "verify",
            "--model",
            "threat",
            "--signing-keys-file",
            str(signing_file),
            "--attestation-out",
            str(att_file),
        ]
    )
    assert rc_verify == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["logical_qubits"]["status"] == "partial"
    assert verify_out["physical_per_logical"]["status"] == "conjecture"
    assert verify_out["gate_time_ns"]["status"] == "conjecture"
    assert verify_out["depth"]["status"] == "partial"

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    assert payload["name"] == "q_agi:threat"
    assert payload["status"] == "partial"
    assert payload["artifact_hash"] != "demo"
    assert payload["tree_commit"] != "demo"
    assert len(payload["artifact_hash"]) == 64
    assert len(payload["record_hash"]) == 64
    assert len(payload["rfc0002_digest"]) == 64
    assert len(payload["canonical_cbor_hex"]) > 0
    assert len(bytes.fromhex(payload["ed25519_public_key_hex"])) == 32
    assert len(bytes.fromhex(payload["ed25519_signature_hex"])) == 64
    assert len(bytes.fromhex(payload["mldsa65_public_key_hex"])) == 1952
    assert len(bytes.fromhex(payload["mldsa65_signature_hex"])) == 3309
    assert payload["counterexamples_executed"] > 0

    # Gate fails closed on partial status emitted by real verification
    rc_gate = cli_main(
        [
            "gate",
            "--attestation-file",
            str(att_file),
            "--trusted-keys-file",
            str(trusted_file),
        ]
    )
    assert rc_gate == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_verify_mitigations_has_no_tautological_verified(capsys):
    rc = cli_main(["verify", "--model", "mitigations"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    for key in (
        "pacts.bip322_signing",
        "pacts.opentimestamps_anchoring",
        "hourglass_v2.no_confiscation",
        "quantum_agile.multiple_pqc_families",
        "quantum_agile.signature_size_overhead",
    ):
        assert report[key]["status"] != "verified", f"{key} should not be verified"


def test_cli_gate_allows_signed_verified_attestation(tmp_path, capsys):
    pk, sk = generate_ed25519_keypair()
    base = AssumptionAttestation.from_domain(
        name="q_agi:verified_fixture",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    signed = base.with_ed25519_signature(sk, public_key=pk)

    att_file = tmp_path / "verified.json"
    att_file.write_text(json.dumps(signed.to_dict()), encoding="utf-8")
    keys_file = tmp_path / "keys.json"
    keys_file.write_text(json.dumps([pk.hex()]), encoding="utf-8")

    rc_gate = cli_main(
        [
            "gate",
            "--attestation-file",
            str(att_file),
            "--trusted-keys",
            str(keys_file),
        ]
    )
    assert rc_gate == 0
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is True
    assert out["reason"] == "ok"

    # Without --trusted-keys it must fail closed
    rc_no_keys = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc_no_keys == 1
    out_no_keys = json.loads(capsys.readouterr().out)
    assert out_no_keys["allowed"] is False


def test_cli_gate_allows_verified_hybrid_attestation_and_rejects_forgery(tmp_path, capsys):
    (ed_pk, ed_sk, pq_pk, pq_sk), _, trusted_file = _write_key_files(tmp_path)
    att_file = tmp_path / "verified.json"

    base = AssumptionAttestation.from_domain(
        name="q_agi:release",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
        counterexamples_survived=0,
        counterexamples_equivalent=0,
    )
    signed = base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk)
    bundle = serialize_attestation_bundle(signed)
    att_file.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    # Valid hybrid attestation passes gate
    rc = cli_main(
        [
            "gate",
            "--attestation-file",
            str(att_file),
            "--trusted-keys-file",
            str(trusted_file),
        ]
    )
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is True
    assert out["reason"] == "ok"

    # Without trusted keys -> fails closed
    rc_no_keys = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc_no_keys == 1
    assert json.loads(capsys.readouterr().out)["allowed"] is False

    # Tampered ML-DSA-65 signature -> rejected
    bad_pq = dict(bundle)
    raw_pq = bytearray.fromhex(bad_pq["mldsa65_signature_hex"])
    raw_pq[0] ^= 0xFF
    bad_pq["mldsa65_signature_hex"] = raw_pq.hex()
    bad_pq_file = tmp_path / "bad_pq.json"
    bad_pq_file.write_text(json.dumps(bad_pq), encoding="utf-8")
    rc_bad_pq = cli_main(
        [
            "gate",
            "--attestation-file",
            str(bad_pq_file),
            "--trusted-keys-file",
            str(trusted_file),
        ]
    )
    assert rc_bad_pq == 1
    out_bad_pq = json.loads(capsys.readouterr().out)
    assert out_bad_pq["allowed"] is False
    assert "ML-DSA-65" in out_bad_pq["reason"]

    # Tampered Ed25519 signature -> rejected
    bad_ed = dict(bundle)
    raw_ed = bytearray.fromhex(bad_ed["ed25519_signature_hex"])
    raw_ed[0] ^= 0xFF
    bad_ed["ed25519_signature_hex"] = raw_ed.hex()
    bad_ed_file = tmp_path / "bad_ed.json"
    bad_ed_file.write_text(json.dumps(bad_ed), encoding="utf-8")
    rc_bad_ed = cli_main(
        [
            "gate",
            "--attestation-file",
            str(bad_ed_file),
            "--trusted-keys-file",
            str(trusted_file),
        ]
    )
    assert rc_bad_ed == 1
    out_bad_ed = json.loads(capsys.readouterr().out)
    assert out_bad_ed["allowed"] is False
    assert "Ed25519" in out_bad_ed["reason"]


def test_cli_gate_rejects_tampered_attestation(tmp_path, capsys):
    (ed_pk, ed_sk, pq_pk, pq_sk), _, trusted_file = _write_key_files(tmp_path)
    att_file = tmp_path / "attestation.json"

    base = AssumptionAttestation.from_domain(
        name="q_agi:release",
        assumption_count=2,
        falsifier_count=2,
        status="verified",
        model_hash="a" * 64,
        tree_commit="b" * 40,
        counterexamples_executed=2,
    )
    bundle = serialize_attestation_bundle(base.sign_hybrid(ed_sk, ed_pk, pq_sk, pq_pk))
    bundle["counterexamples_executed"] += 1
    att_file.write_text(json.dumps(bundle), encoding="utf-8")

    rc = cli_main(
        [
            "gate",
            "--attestation-file",
            str(att_file),
            "--trusted-keys-file",
            str(trusted_file),
        ]
    )
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_rejects_malformed_json(tmp_path, capsys):
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(bad_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_rejects_missing_fields(tmp_path, capsys):
    _, signing_file, _ = _write_key_files(tmp_path)
    att_file = tmp_path / "missing.json"
    assert (
        cli_main(
            [
                "verify",
                "--model",
                "threat",
                "--signing-keys-file",
                str(signing_file),
                "--attestation-out",
                str(att_file),
            ]
        )
        == 0
    )
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    del payload["record_hash"]
    att_file.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_gate_rejects_boolean_count(tmp_path, capsys):
    _, signing_file, _ = _write_key_files(tmp_path)
    att_file = tmp_path / "bool.json"
    assert (
        cli_main(
            [
                "verify",
                "--model",
                "threat",
                "--signing-keys-file",
                str(signing_file),
                "--attestation-out",
                str(att_file),
            ]
        )
        == 0
    )
    capsys.readouterr()

    payload = json.loads(att_file.read_text(encoding="utf-8"))
    payload["item_count"] = True
    att_file.write_text(json.dumps(payload), encoding="utf-8")

    rc = cli_main(["gate", "--attestation-file", str(att_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False


def test_cli_verify_attestation_out_rejects_missing_signing_keys(tmp_path, capsys):
    att_file = tmp_path / "missing_keys.json"
    rc = cli_main(["verify", "--model", "threat", "--attestation-out", str(att_file)])
    assert rc == 1
    captured = capsys.readouterr()
    out = json.loads(captured.out)
    assert "error" in out
    assert not att_file.exists()


def test_cli_verify_attestation_out_allows_ephemeral_keys_with_warning(tmp_path, capsys):
    att_file = tmp_path / "ephemeral.json"
    rc = cli_main(
        [
            "verify",
            "--model",
            "threat",
            "--attestation-out",
            str(att_file),
            "--allow-ephemeral-keys",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "efêmeras" in captured.err
    assert att_file.exists()
    report = json.loads(captured.out)
    assert report["logical_qubits"]["status"] == "partial"


def test_cli_verify_exits_nonzero_on_falsified_assumptions(tmp_path, capsys):
    _, signing_file, _ = _write_key_files(tmp_path)
    bad_fixtures = {
        "bip322": {
            "test_vectors": [
                {
                    "message": "Hello World",
                    "expected_tagged_hash": "00" * 32,
                }
            ]
        }
    }
    fixtures_file = tmp_path / "bad_fixtures.json"
    fixtures_file.write_text(json.dumps(bad_fixtures), encoding="utf-8")

    # 1. Plain verify without --attestation-out
    rc_plain = cli_main(
        ["verify", "--model", "mitigations", "--fixtures-dir", str(fixtures_file)]
    )
    assert rc_plain == 1
    report_plain = json.loads(capsys.readouterr().out)
    assert report_plain["pacts.bip322_signing"]["status"] == "falsified"

    # 2. Verify with --attestation-out <file> still writes attestation and prints report
    att_file = tmp_path / "falsified_att.json"
    rc_file = cli_main(
        [
            "verify",
            "--model",
            "mitigations",
            "--fixtures-dir",
            str(fixtures_file),
            "--signing-keys-file",
            str(signing_file),
            "--attestation-out",
            str(att_file),
        ]
    )
    assert rc_file == 1
    assert att_file.exists()
    report_file = json.loads(capsys.readouterr().out)
    assert report_file["pacts.bip322_signing"]["status"] == "falsified"

    # 3. Verify with --attestation-out - prints attestation to stdout and exits 1
    rc_stdout = cli_main(
        [
            "verify",
            "--model",
            "mitigations",
            "--fixtures-dir",
            str(fixtures_file),
            "--signing-keys-file",
            str(signing_file),
            "--attestation-out",
            "-",
        ]
    )
    assert rc_stdout == 1
    att_stdout = json.loads(capsys.readouterr().out)
    assert att_stdout["status"] == "falsified"


def test_build_attestation_from_verification_uses_blake3_digest():
    att = build_attestation_from_verification("exposure")
    assert att.name == "q_agi:exposure"
    assert att.record_hash == att.compute_digest()
    assert att.item_count == 5
    assert att.counterexamples_executed > 0
