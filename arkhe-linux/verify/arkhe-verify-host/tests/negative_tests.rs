use arkhe_verify_host::{ArtifactVerification, VerifyError};
use sha2::{Digest, Sha256};
use std::io::Write;
use tempfile::NamedTempFile;

fn setup_artifact(content: &[u8]) -> (NamedTempFile, String) {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(content).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(content);
    let expected_hash = hex::encode(hasher.finalize());
    (file, expected_hash)
}

#[test]
fn test_valid_artifact() {
    let verifier = ArtifactVerification::new();
    let (file, expected_hash) = setup_artifact(b"arkhe-linux test content");
    let bundle = format!(
        r#"{{"signature_valid": true, "rekor_binding": "{}"}}"#,
        expected_hash
    );

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert!(result.is_ok());
}

#[test]
fn test_negative_hash_mismatch() {
    let verifier = ArtifactVerification::new();
    let (file, _) = setup_artifact(b"arkhe-linux test content");
    let wrong_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let bundle = format!(
        r#"{{"signature_valid": true, "rekor_binding": "{}"}}"#,
        wrong_hash
    );

    let result = verifier.verify_and_load(file.path(), wrong_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::HashMismatch);
}

#[test]
fn test_negative_invalid_signature() {
    let verifier = ArtifactVerification::new();
    let (file, expected_hash) = setup_artifact(b"arkhe-linux test content");
    let bundle = format!(
        r#"{{"signature_valid": false, "rekor_binding": "{}"}}"#,
        expected_hash
    );

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_negative_rekor_misbinding_cve_2024_53267() {
    let verifier = ArtifactVerification::new();
    let (file, expected_hash) = setup_artifact(b"arkhe-linux test content");
    let wrong_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    // The signature is valid, but the Rekor entry binds to a DIFFERENT artifact hash (CVE-2024-53267)
    let bundle = format!(
        r#"{{"signature_valid": true, "rekor_binding": "{}"}}"#,
        wrong_hash
    );

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::RekorMisbinding);
}

#[test]
fn test_negative_sanitization_limit_exceeded() {
    let mut verifier = ArtifactVerification::new();
    // Lower limit to test
    verifier.allowlist_max_bytes = 5;
    let (file, expected_hash) = setup_artifact(b"arkhe-linux test content which is > 5 bytes");
    let bundle = format!(
        r#"{{"signature_valid": true, "rekor_binding": "{}"}}"#,
        expected_hash
    );

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SanitizationFailed);
}
