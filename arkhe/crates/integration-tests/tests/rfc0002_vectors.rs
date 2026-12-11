//! RFC-0002 Appendix B.1 (C01..C21) Conformance and Appendix B.2 (P01..P03) Parity tests.

use arkhe_core::evidence::{
    canonicalize_rfc0002_object, evaluate_rfc0002_conformance, DOMAIN_ASSESS, DOMAIN_ASSESS_SIG,
    DOMAIN_BRANCH, DOMAIN_BRANCH_SIG, DOMAIN_INTENT, DOMAIN_INTENT_SIG, DOMAIN_VERIFY,
    DOMAIN_VERIFY_SIG,
};
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

#[test]
fn rfc0002_appendix_b1_conformance_vectors_c01_to_c21() {
    let path = repo_root().join(
        "arkhe-git/rfcs/0002-verification-records-and-integration-protocol/appendix-b1-conformance-vectors/vectors.json",
    );
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");

    // Verify all 8 normative domain separator hex values
    let seps = doc["domain_separators"]
        .as_object()
        .expect("domain_separators map");
    let expected_seps: &[(&str, &[u8])] = &[
        ("DomainIntent", DOMAIN_INTENT),
        ("DomainIntentSig", DOMAIN_INTENT_SIG),
        ("DomainVerify", DOMAIN_VERIFY),
        ("DomainVerifySig", DOMAIN_VERIFY_SIG),
        ("DomainAssess", DOMAIN_ASSESS),
        ("DomainAssessSig", DOMAIN_ASSESS_SIG),
        ("DomainBranch", DOMAIN_BRANCH),
        ("DomainBranchSig", DOMAIN_BRANCH_SIG),
    ];
    for (name, bytes) in expected_seps {
        assert_eq!(
            seps[*name].as_str().unwrap(),
            hex::encode(bytes),
            "domain separator mismatch for {}",
            name
        );
    }

    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 21, "must contain all 21 cases C01..C21");

    for (idx, case) in cases.iter().enumerate() {
        let id = case["id"].as_str().unwrap();
        assert_eq!(id, format!("C{:02}", idx + 1));
        let expected = case["expected_decision"].as_str().unwrap();
        let actual = evaluate_rfc0002_conformance(&case["input"])
            .unwrap_or_else(|e| panic!("case {} failed to evaluate: {}", id, e));
        assert_eq!(
            actual, expected,
            "conformance case {} failed: expected {}, got {}",
            id, expected, actual
        );
    }
}

#[test]
fn rfc0002_appendix_b2_parity_vectors_p01_to_p03() {
    let path = repo_root().join(
        "arkhe-git/rfcs/0002-verification-records-and-integration-protocol/appendix-b2-parity-vectors/vectors.json",
    );
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {}", path.display(), e));
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");

    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 3, "must contain P01..P03");

    for case in cases {
        let id = case["id"].as_str().unwrap();
        let object_type = case["object_type"].as_str().unwrap();
        let (cbor, digest, sig_msg) = canonicalize_rfc0002_object(object_type, &case["input"])
            .unwrap_or_else(|e| panic!("parity case {} failed: {}", id, e));

        assert_eq!(
            hex::encode(&cbor),
            case["expected"]["canonical_cbor_hex"].as_str().unwrap(),
            "canonical CBOR mismatch for {}",
            id
        );
        assert_eq!(
            hex::encode(digest),
            case["expected"]["digest_hex"].as_str().unwrap(),
            "BLAKE3 digest mismatch for {}",
            id
        );
        assert_eq!(
            hex::encode(&sig_msg),
            case["expected"]["signature_message_hex"].as_str().unwrap(),
            "signature message mismatch for {}",
            id
        );
    }
}
