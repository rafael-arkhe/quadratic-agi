//! RFC-0002 Appendix B.1 (C01..C21) Conformance and Appendix B.2 (P01..P03) Parity tests.

use arkhe_core::evidence::{
    canonicalize_rfc0002_object, evaluate_rfc0002_conformance, generate_ed25519_keypair,
    sign_ed25519, EvidenceVerifier, TrustStore, DOMAIN_ASSESS, DOMAIN_ASSESS_SIG, DOMAIN_BRANCH,
    DOMAIN_BRANCH_SIG, DOMAIN_INTENT, DOMAIN_INTENT_SIG, DOMAIN_VERIFY, DOMAIN_VERIFY_SIG,
};
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
}

fn rfc0002_conformance_trust_store() -> TrustStore {
    let mut store = TrustStore::new();
    // Verifier-1 and Verifier-2 public keys from Appendix B.1 conformance vectors.
    store
        .add_ed25519_hex("a5d651c37174cf4ecdded059b9b6387d9942a463d1011ec8ade31ed7c089d0e1")
        .expect("valid verifier-1 hex");
    store
        .add_ed25519_hex("e420deb254b95881cfea2fc4378e45c1e35de4b940677bbb207ad15ebdd492a5")
        .expect("valid verifier-2 hex");
    store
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

    let verifier = EvidenceVerifier::new(rfc0002_conformance_trust_store());
    let cases = doc["cases"].as_array().expect("cases array");
    assert_eq!(cases.len(), 21, "must contain all 21 cases C01..C21");

    // Chaves confiáveis explícitas dos verificadores dos vetores canônicos RFC-0002.
    let trusted_keys = vec![
        hex::decode("a5d651c37174cf4ecdded059b9b6387d9942a463d1011ec8ade31ed7c089d0e1")
            .expect("valid verifier-1 pubkey hex"),
        hex::decode("e420deb254b95881cfea2fc4378e45c1e35de4b940677bbb207ad15ebdd492a5")
            .expect("valid verifier-2 pubkey hex"),
    ];

    for (idx, case) in cases.iter().enumerate() {
        let id = case["id"].as_str().unwrap();
        assert_eq!(id, format!("C{:02}", idx + 1));
        let expected = case["expected_decision"].as_str().unwrap();
        let actual = evaluate_rfc0002_conformance(&case["input"], &trusted_keys)
            .unwrap_or_else(|e| panic!("case {} failed to evaluate: {}", id, e));
        assert_eq!(
            actual, expected,
            "conformance case {} failed: expected {}, got {}",
            id, expected, actual
        );
        let actual_via_verifier = verifier
            .evaluate_rfc0002_conformance(&case["input"])
            .unwrap_or_else(|e| panic!("case {} verifier failed to evaluate: {}", id, e));
        assert_eq!(
            actual_via_verifier, expected,
            "verifier conformance case {} failed: expected {}, got {}",
            id, expected, actual_via_verifier
        );
    }

    // Rejeição de chaves fora da raiz de confiança (trust root) configurada.
    let c01 = &cases[0]["input"];
    assert_eq!(
        evaluate_rfc0002_conformance(c01, &[]).unwrap(),
        "SIGNATURE_INVALID"
    );
    let c20 = &cases[19]["input"];
    assert_eq!(
        evaluate_rfc0002_conformance(c20, &[]).unwrap(),
        "NEEDS_VERIFICATION"
    );
}

#[test]
fn evidence_verifier_rejects_untrusted_keys_and_unsigned_records() {
    let verifier = EvidenceVerifier::new(rfc0002_conformance_trust_store());

    // 1. Valid Ed25519 signature created by a key NOT in TrustStore (no self-trust!).
    let (rogue_pk, rogue_sk) = generate_ed25519_keypair();
    let mut rogue_vr = serde_json::json!({
        "record_version": 1,
        "intent_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "claim_refs": ["claim:invariant-1"],
        "verifier_principal": "did:arkhe:rogue",
        "verification_method": "formal-smt-v1",
        "result": "CERTIFIED",
        "environment": "linux-x86_64",
        "base_frontier_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "issued_at": 1790000000,
        "policy_ref": "policy:prod-v1"
    });
    let (_, _, sig_msg) = canonicalize_rfc0002_object("VerificationRecord", &rogue_vr).unwrap();
    let rogue_sig = sign_ed25519(&rogue_sk, &sig_msg).unwrap();
    rogue_vr["verifier_pubkey_hex"] = serde_json::Value::String(hex::encode(rogue_pk));
    rogue_vr["signature_hex"] = serde_json::Value::String(hex::encode(rogue_sig));

    assert_eq!(
        verifier
            .evaluate_rfc0002_conformance(&serde_json::json!({ "verification_record": rogue_vr }))
            .unwrap(),
        "SIGNATURE_INVALID"
    );

    // 2. Unsigned primary VerificationRecord -> SIGNATURE_INVALID.
    let unsigned_vr = serde_json::json!({
        "record_version": 1,
        "intent_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "result": "CERTIFIED"
    });
    assert_eq!(
        verifier
            .evaluate_rfc0002_conformance(
                &serde_json::json!({ "verification_record": unsigned_vr })
            )
            .unwrap(),
        "SIGNATURE_INVALID"
    );

    // 3. Unsigned evidence_items with forged `"signature_valid": true` -> discarded -> NEEDS_VERIFICATION.
    let unsigned_items = serde_json::json!({
        "evidence_items": [
            {
                "record_version": 1,
                "intent_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "result": "CERTIFIED",
                "signature_valid": true
            }
        ]
    });
    assert_eq!(
        verifier
            .evaluate_rfc0002_conformance(&unsigned_items)
            .unwrap(),
        "NEEDS_VERIFICATION"
    );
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
