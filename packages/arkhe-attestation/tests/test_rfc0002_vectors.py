import json
from pathlib import Path

from arkhe_attestation import (
    canonicalize_rfc0002_object,
    evaluate_rfc0002_conformance,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
RFC0002_DIR = (
    REPO_ROOT
    / "arkhe-git"
    / "rfcs"
    / "0002-verification-records-and-integration-protocol"
)


def test_rfc0002_appendix_b1_conformance_vectors_c01_to_c21():
    vectors_path = RFC0002_DIR / "appendix-b1-conformance-vectors" / "vectors.json"
    doc = json.loads(vectors_path.read_text())
    cases = doc["cases"]
    assert len(cases) == 21

    trusted_keys = [
        bytes.fromhex(
            "a5d651c37174cf4ecdded059b9b6387d9942a463d1011ec8ade31ed7c089d0e1"
        ),
        bytes.fromhex(
            "e420deb254b95881cfea2fc4378e45c1e35de4b940677bbb207ad15ebdd492a5"
        ),
    ]

    for idx, case in enumerate(cases, start=1):
        assert case["id"] == f"C{idx:02d}"
        actual = evaluate_rfc0002_conformance(case["input"], trusted_keys)
        assert actual == case["expected_decision"], (
            f"{case['id']} mismatch: expected {case['expected_decision']}, got {actual}"
        )

    assert evaluate_rfc0002_conformance(cases[0]["input"], []) == "SIGNATURE_INVALID"


def test_rfc0002_appendix_b2_parity_vectors_p01_to_p03():
    vectors_path = RFC0002_DIR / "appendix-b2-parity-vectors" / "vectors.json"
    doc = json.loads(vectors_path.read_text())
    cases = doc["cases"]
    assert len(cases) == 3

    for case in cases:
        cbor, digest_hex, sig_msg = canonicalize_rfc0002_object(
            case["object_type"], case["input"]
        )
        expected = case["expected"]
        assert cbor.hex() == expected["canonical_cbor_hex"], f"{case['id']} CBOR mismatch"
        assert digest_hex == expected["digest_hex"], f"{case['id']} digest mismatch"
        assert sig_msg.hex() == expected["signature_message_hex"], (
            f"{case['id']} sig_msg mismatch"
        )
