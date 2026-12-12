"""
Testes das mitigações.

Cada mitigação é verificada nos três eixos:
  1. Estado epistêmico das suposições (fail-closed sem fixtures externos).
  2. Nível de coerção.
  3. Adotabilidade (só True se todas as críticas estão verificadas).
"""
import hashlib
import json

import pytest
from arkhe_attestation import _native, generate_ed25519_keypair
from q_agi.core.mitigations import (
    CoercionLevel,
    FalsifierRunner,
    FixtureFalsifierRunner,
    MitigationStatus,
    adoptable_mitigations,
    all_mitigations,
    bip322_tagged_hash,
    compute_bip322_to_spend_txid,
    make_hourglass_v2,
    make_pacts,
    make_quantum_agile,
    mitigation_report,
)


def _build_valid_fixtures() -> dict:
    # BIP-322: tagged hash vectors + virtual tx Ed25519 signature
    ed_pk, ed_sk = generate_ed25519_keypair()
    script_pubkey_hex = "0014" + ("ab" * 20)
    message = "PACTs control proof"
    to_spend_txid = compute_bip322_to_spend_txid(message, script_pubkey_hex)
    sig = _native.sign_ed25519(ed_sk, bytes.fromhex(to_spend_txid))

    # OpenTimestamps: Merkle path + OP_RETURN script
    commitment = hashlib.sha256(b"pacts-empirical-commitment-v1").digest()
    sibling_1 = hashlib.sha256(b"ots-sibling-1").digest()
    sibling_2 = hashlib.sha256(b"ots-sibling-2").digest()
    level_1 = hashlib.sha256(commitment + sibling_1).digest()
    merkle_root = hashlib.sha256(sibling_2 + level_1).digest()
    op_return_script = b"\x6a\x20" + commitment

    # Privacy: salted commitments for identical address + timing batch
    salt_1 = bytes.fromhex("11" * 32)
    salt_2 = bytes.fromhex("22" * 32)
    addr = "bc1qexampleaddress000000000000000000000000"
    comm_1 = hashlib.sha256(addr.encode("utf-8") + salt_1).digest()
    comm_2 = hashlib.sha256(addr.encode("utf-8") + salt_2).digest()

    return {
        "bip322": {
            "test_vectors": [
                {
                    "message": "",
                    "expected_tagged_hash": "c90c269c4f8fcbe6880f72a721ddfbf1914268a794cbb21cfafee13770ae19f1",
                },
                {
                    "message": "Hello World",
                    "expected_tagged_hash": "f0eb03b1a75ac6d9847f55c624a99169b5dccba2a31f5b23bea77ba270de0a7a",
                },
            ],
            "signature_proofs": [
                {
                    "message": message,
                    "script_pubkey_hex": script_pubkey_hex,
                    "prevout_txid": "00" * 32,
                    "prevout_vout": 0xFFFFFFFF,
                    "to_spend_txid": to_spend_txid,
                    "public_key_hex": ed_pk.hex(),
                    "signature_hex": sig.hex(),
                }
            ],
        },
        "opentimestamps": {
            "merkle_proofs": [
                {
                    "commitment_hex": commitment.hex(),
                    "merkle_path": [
                        {"position": "right", "hash_hex": sibling_1.hex()},
                        {"position": "left", "hash_hex": sibling_2.hex()},
                    ],
                    "expected_merkle_root_hex": merkle_root.hex(),
                    "block_height": 890123,
                }
            ],
            "op_return_outputs": [
                {
                    "script_pubkey_hex": op_return_script.hex(),
                    "expected_commitment_hex": commitment.hex(),
                    "max_standard_bytes": 83,
                }
            ],
        },
        "privacy": {
            "commitment_samples": [
                {
                    "address": addr,
                    "salt_hex": salt_1.hex(),
                    "commitment_hex": comm_1.hex(),
                },
                {
                    "address": addr,
                    "salt_hex": salt_2.hex(),
                    "commitment_hex": comm_2.hex(),
                },
            ],
            "timing_batches": [
                {"window_seconds": 600, "commitments_in_batch": 16}
            ],
        },
        "nist_pqc": {
            "families": [
                {
                    "family": "hash_based",
                    "algorithm": "SLH-DSA-128s",
                    "standard": "FIPS 205",
                    "public_key_bytes": 32,
                    "signature_bytes": 7856,
                },
                {
                    "family": "module_lattice",
                    "algorithm": "ML-DSA-65",
                    "standard": "FIPS 204",
                    "public_key_bytes": 1952,
                    "signature_bytes": 3309,
                },
                {
                    "family": "ntru_lattice",
                    "algorithm": "FN-DSA-512",
                    "standard": "FIPS 206 (draft)",
                    "public_key_bytes": 897,
                    "signature_bytes": 666,
                },
            ],
            "benchmarks": {
                "ecdsa_signature_bytes": 64,
                "measurements": [
                    {
                        "algorithm": "FN-DSA-512",
                        "signature_bytes": 666,
                        "sign_ms": 0.42,
                        "verify_ms": 0.08,
                    },
                    {
                        "algorithm": "ML-DSA-65",
                        "signature_bytes": 3309,
                        "sign_ms": 0.31,
                        "verify_ms": 0.12,
                    },
                    {
                        "algorithm": "SLH-DSA-128s",
                        "signature_bytes": 7856,
                        "sign_ms": 48.2,
                        "verify_ms": 1.15,
                    },
                ],
            },
        },
    }


# ---------------------------------------------------------------------
# PACTs — fail-closed sem fixtures e verificação com fixtures empíricos
# ---------------------------------------------------------------------

def test_pacts_no_coercion():
    m = make_pacts()
    assert m.coercion == CoercionLevel.NONE
    assert m.requires_fork is False


def test_pacts_not_adoptable_without_stark():
    m = make_pacts()
    assert m.adoptable is False
    critical = [a.name for a in m.critical_assumptions()]
    assert "stark_verification_support" in critical


def test_pacts_fails_closed_without_external_fixtures():
    m = make_pacts()
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "conjecture"
    assert statuses["opentimestamps_anchoring"] == "conjecture"
    assert statuses["privacy_preservation"] == "conjecture"
    assert statuses["stark_verification_support"] == "conjecture"


def test_pacts_verified_with_empirical_fixtures():
    fixtures = _build_valid_fixtures()
    runner = FixtureFalsifierRunner(fixtures)
    assert isinstance(runner, FalsifierRunner)

    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "verified"
    assert statuses["opentimestamps_anchoring"] == "verified"
    assert statuses["privacy_preservation"] == "verified"
    assert statuses["stark_verification_support"] == "conjecture"
    assert m.adoptable is False


def test_pacts_partial_when_only_subset_of_fixtures_provided():
    fixtures = _build_valid_fixtures()
    del fixtures["bip322"]["signature_proofs"]
    del fixtures["privacy"]["timing_batches"]
    runner = FixtureFalsifierRunner(fixtures)

    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "partial"
    assert statuses["privacy_preservation"] == "partial"


def test_pacts_falsified_on_tampered_bip322_and_ots_fixtures():
    fixtures = _build_valid_fixtures()
    # Corrupt BIP-322 Ed25519 signature
    bad_sig = bytearray.fromhex(fixtures["bip322"]["signature_proofs"][0]["signature_hex"])
    bad_sig[0] ^= 0xFF
    fixtures["bip322"]["signature_proofs"][0]["signature_hex"] = bad_sig.hex()

    # Corrupt OpenTimestamps Merkle root
    fixtures["opentimestamps"]["merkle_proofs"][0]["expected_merkle_root_hex"] = "00" * 32

    runner = FixtureFalsifierRunner(fixtures)
    m = make_pacts(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["bip322_signing"] == "falsified"
    assert statuses["opentimestamps_anchoring"] == "falsified"


# ---------------------------------------------------------------------
# Hourglass V2
# ---------------------------------------------------------------------

def test_hourglass_mild_coercion():
    m = make_hourglass_v2()
    assert m.coercion == CoercionLevel.MILD
    assert m.requires_fork is True


def test_hourglass_not_adoptable():
    m = make_hourglass_v2()
    assert m.adoptable is False
    critical = [a.name for a in m.critical_assumptions()]
    assert "soft_fork_consensus" in critical
    assert "fee_market_emerges" in critical


def test_hourglass_no_confiscation_conjecture():
    m = make_hourglass_v2()
    a = next(a for a in m.assumptions if a.name == "no_confiscation")
    assert a.status == "conjecture"


def test_hourglass_p2pk_count_partial():
    m = make_hourglass_v2()
    a = next(a for a in m.assumptions if a.name == "p2pk_address_count")
    assert a.status == "partial"
    assert a.value == 34_000


# ---------------------------------------------------------------------
# Quantum-Agile
# ---------------------------------------------------------------------

def test_quantum_agile_no_coercion():
    m = make_quantum_agile()
    assert m.coercion == CoercionLevel.NONE


def test_quantum_agile_not_adoptable():
    m = make_quantum_agile()
    assert m.adoptable is False


def test_quantum_agile_fails_closed_without_external_fixtures():
    m = make_quantum_agile()
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["multiple_pqc_families"] == "conjecture"
    assert statuses["signature_size_overhead"] == "conjecture"


def test_quantum_agile_verified_with_nist_pqc_fixtures(tmp_path):
    fixtures = _build_valid_fixtures()
    fixture_dir = tmp_path / "fixtures"
    fixture_dir.mkdir()
    (fixture_dir / "nist_pqc.json").write_text(
        json.dumps(fixtures["nist_pqc"]), encoding="utf-8"
    )
    runner = FixtureFalsifierRunner.from_path(fixture_dir)

    m = make_quantum_agile(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["multiple_pqc_families"] == "verified"
    assert statuses["signature_size_overhead"] == "verified"


def test_quantum_agile_falsified_on_insufficient_families_or_bad_overhead():
    fixtures = _build_valid_fixtures()
    fixtures["nist_pqc"]["families"] = fixtures["nist_pqc"]["families"][:2]
    fixtures["nist_pqc"]["benchmarks"]["measurements"][0]["signature_bytes"] = 64  # ratio 1.0 < 10.0

    runner = FixtureFalsifierRunner(fixtures)
    m = make_quantum_agile(runner=runner)
    statuses = {a.name: a.status for a in m.assumptions}
    assert statuses["multiple_pqc_families"] == "falsified"
    assert statuses["signature_size_overhead"] == "falsified"


# ---------------------------------------------------------------------
# Catálogo
# ---------------------------------------------------------------------

def test_all_mitigations_count():
    ms = all_mitigations()
    assert len(ms) == 3
    assert set(ms.keys()) == {"pacts", "hourglass_v2", "quantum_agile"}


def test_no_mitigation_adoptable():
    """Nenhuma mitigação tem todas as suposições críticas verificadas."""
    adoptable = adoptable_mitigations()
    assert len(adoptable) == 0


def test_mitigation_report_structure():
    r = mitigation_report()
    for name, report in r.items():
        assert "status" in report
        assert "coercion" in report
        assert "requires_fork" in report
        assert "adoptable" in report
        assert "critical_assumptions" in report
        assert isinstance(report["critical_assumptions"], list)


def test_coercion_gradient():
    """PACTs < Hourglass < BIP-361 < Burn em termos de coerção."""
    pacts = make_pacts()
    hourglass = make_hourglass_v2()
    order = [CoercionLevel.NONE, CoercionLevel.MILD,
             CoercionLevel.HIGH, CoercionLevel.CONFISCATORY]
    assert order.index(pacts.coercion) < order.index(hourglass.coercion)


@pytest.mark.parametrize("status", ["partial", "conjecture", "falsified"])
def test_mitigation_not_adoptable_for_any_non_verified_status(status):
    from q_agi.core.mitigations import Assumption, Mitigation, VerificationStatus

    m = Mitigation(
        name="test_mitigation",
        description="teste estrito de adoptable",
        assumptions=[
            Assumption(name="a_ok", claim="ok", status=VerificationStatus.VERIFIED),
            Assumption(name="a_block", claim="block", status=status),
        ],
    )
    assert m.adoptable is False
    assert [a.name for a in m.critical_assumptions()] == ["a_block"]


def test_mitigation_adoptable_only_when_all_verified():
    from q_agi.core.mitigations import Assumption, Mitigation, VerificationStatus

    empty_m = Mitigation(name="empty", description="sem suposições", assumptions=[])
    assert empty_m.adoptable is False

    verified_m = Mitigation(
        name="verified_m",
        description="todas verificadas",
        assumptions=[
            Assumption(name="a1", claim="c1", status=VerificationStatus.VERIFIED),
            Assumption(name="a2", claim="c2", status="verified"),
        ],
    )
    assert verified_m.adoptable is True
    assert verified_m.critical_assumptions() == []


def test_mitigation_assumption_rejects_typo_status():
    from q_agi.core.mitigations import Assumption

    with pytest.raises(ValueError, match="Estado epistémico inválido"):
        Assumption(name="a1", claim="c1", status="verifed")
