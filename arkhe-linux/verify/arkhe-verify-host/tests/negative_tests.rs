use arkhe_verify_host::{
    ArtifactVerification, OfflineTrustRoot, VerifyError, MAX_BUNDLE_BYTES, MAX_TRUST_ROOT_BYTES,
};
use base64::{engine::general_purpose::STANDARD as BASE64_STD, Engine as _};
use olpc_cjson::CanonicalFormatter;
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::conf::{Conf, ConfMethod};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::sign::Signer;
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509NameBuilder, X509};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sigstore::cosign::bundle::Payload as RekorPayload;
use std::io::Write;
use std::process::Command;
use tempfile::NamedTempFile;

const INTEGRATED_TIME: i64 = 1_700_000_000;
const CERT_VALID_FROM: i64 = 1_699_990_000;
const CERT_VALID_UNTIL: i64 = 1_700_010_000;

struct TestKeyPair {
    private: PKey<Private>,
    public_pem: String,
}

struct TestCert {
    cert: X509,
    private: PKey<Private>,
    pem: String,
    der: Vec<u8>,
}

struct TestPki {
    fulcio_ca: TestCert,
    leaf: TestCert,
    rekor: TestKeyPair,
}

fn generate_ec_p256() -> TestKeyPair {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec_key = EcKey::generate(&group).unwrap();
    let private = PKey::from_ec_key(ec_key).unwrap();
    let public_pem = String::from_utf8(private.public_key_to_pem().unwrap()).unwrap();
    TestKeyPair {
        private,
        public_pem,
    }
}

fn generate_cert(
    issuer: Option<&TestCert>,
    cn: &str,
    not_before_unix: i64,
    not_after_unix: i64,
) -> TestCert {
    let kp = generate_ec_p256();
    let mut name_builder = X509NameBuilder::new().unwrap();
    name_builder
        .append_entry_by_text("O", "Arkhe Test TCB")
        .unwrap();
    name_builder.append_entry_by_text("CN", cn).unwrap();
    let subject_name = name_builder.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&subject_name).unwrap();
    builder.set_pubkey(&kp.private).unwrap();

    let mut serial_bn = BigNum::new().unwrap();
    serial_bn.rand(128, MsbOption::MAYBE_ZERO, true).unwrap();
    let serial = Asn1Integer::from_bn(&serial_bn).unwrap();
    builder.set_serial_number(&serial).unwrap();

    let not_before = Asn1Time::from_unix(not_before_unix).unwrap();
    let not_after = Asn1Time::from_unix(not_after_unix).unwrap();
    builder.set_not_before(&not_before).unwrap();
    builder.set_not_after(&not_after).unwrap();

    let conf = Conf::new(ConfMethod::default()).unwrap();
    let mut extensions = Vec::new();
    {
        let ctx = match issuer {
            Some(ca) => builder.x509v3_context(Some(&ca.cert), Some(&conf)),
            None => builder.x509v3_context(None, Some(&conf)),
        };

        extensions.push(SubjectKeyIdentifier::new().build(&ctx).unwrap());

        if issuer.is_none() {
            extensions.push(
                BasicConstraints::new()
                    .critical()
                    .ca()
                    .pathlen(1)
                    .build()
                    .unwrap(),
            );
            extensions.push(
                KeyUsage::new()
                    .critical()
                    .key_cert_sign()
                    .crl_sign()
                    .build()
                    .unwrap(),
            );
        } else {
            extensions.push(BasicConstraints::new().critical().build().unwrap());
            extensions.push(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
            );
            extensions.push(ExtendedKeyUsage::new().code_signing().build().unwrap());
            extensions.push(
                AuthorityKeyIdentifier::new()
                    .keyid(true)
                    .build(&ctx)
                    .unwrap(),
            );
            extensions.push(
                SubjectAlternativeName::new()
                    .critical()
                    .email("builder@arkhe.test")
                    .build(&ctx)
                    .unwrap(),
            );
        }
    }

    for ext in extensions {
        builder.append_extension(ext).unwrap();
    }

    match issuer {
        Some(ca) => {
            builder.set_issuer_name(ca.cert.subject_name()).unwrap();
            builder.sign(&ca.private, MessageDigest::sha256()).unwrap();
        }
        None => {
            builder.set_issuer_name(&subject_name).unwrap();
            builder.sign(&kp.private, MessageDigest::sha256()).unwrap();
        }
    }

    let cert = builder.build();
    let pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
    let der = cert.to_der().unwrap();

    TestCert {
        cert,
        private: kp.private,
        pem,
        der,
    }
}

fn setup_pki(leaf_not_before: i64, leaf_not_after: i64) -> TestPki {
    let fulcio_ca = generate_cert(None, "fulcio-test-root.arkhe", 1_600_000_000, 1_900_000_000);
    let leaf = generate_cert(
        Some(&fulcio_ca),
        "fulcio-test-leaf.arkhe",
        leaf_not_before,
        leaf_not_after,
    );
    let rekor = generate_ec_p256();
    TestPki {
        fulcio_ca,
        leaf,
        rekor,
    }
}

impl TestPki {
    fn trust_root(&self) -> OfflineTrustRoot {
        OfflineTrustRoot::new(
            vec![self.fulcio_ca.pem.clone()],
            vec![self.rekor.public_pem.clone()],
        )
    }
}

fn sign_ecdsa_sha256(key: &PKey<Private>, data: &[u8]) -> Vec<u8> {
    let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
    signer.update(data).unwrap();
    signer.sign_to_vec().unwrap()
}

fn build_rekor_body(rekor_hash: &str, artifact_sig_b64: &str, leaf_cert_pem: &str) -> Vec<u8> {
    let body = json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {
                "hash": {
                    "algorithm": "sha256",
                    "value": rekor_hash
                }
            },
            "signature": {
                "content": artifact_sig_b64,
                "publicKey": {
                    "content": BASE64_STD.encode(leaf_cert_pem.as_bytes())
                }
            }
        }
    });
    serde_json::to_vec(&body).unwrap()
}

fn sign_rekor_payload(payload: &RekorPayload, rekor_key: &PKey<Private>) -> Vec<u8> {
    let mut canonical = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut canonical, CanonicalFormatter::new());
    payload.serialize(&mut serializer).unwrap();
    sign_ecdsa_sha256(rekor_key, &canonical)
}

fn build_cosign_bundle(
    pki: &TestPki,
    artifact_bytes: &[u8],
    rekor_hash_override: Option<&str>,
    integrated_time: i64,
) -> String {
    let artifact_hash = hex::encode(Sha256::digest(artifact_bytes));
    let rekor_hash = rekor_hash_override.unwrap_or(&artifact_hash);

    let artifact_sig = sign_ecdsa_sha256(&pki.leaf.private, artifact_bytes);
    let artifact_sig_b64 = BASE64_STD.encode(&artifact_sig);
    let cert_b64 = BASE64_STD.encode(pki.leaf.pem.as_bytes());

    let rekor_body = build_rekor_body(rekor_hash, &artifact_sig_b64, &pki.leaf.pem);
    let payload = RekorPayload {
        body: BASE64_STD.encode(&rekor_body),
        integrated_time,
        log_index: 42,
        log_id: "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d".to_string(),
    };
    let set = sign_rekor_payload(&payload, &pki.rekor.private);

    let bundle = json!({
        "base64Signature": artifact_sig_b64,
        "cert": cert_b64,
        "rekorBundle": {
            "SignedEntryTimestamp": BASE64_STD.encode(&set),
            "Payload": {
                "body": payload.body,
                "integratedTime": payload.integrated_time,
                "logIndex": payload.log_index,
                "logID": payload.log_id
            }
        }
    });
    serde_json::to_string(&bundle).unwrap()
}

fn build_protobuf_bundle(pki: &TestPki, artifact_bytes: &[u8], include_tlog_proof: bool) -> String {
    let artifact_hash = hex::encode(Sha256::digest(artifact_bytes));
    let artifact_sig = sign_ecdsa_sha256(&pki.leaf.private, artifact_bytes);
    let artifact_sig_b64 = BASE64_STD.encode(&artifact_sig);
    let rekor_body = build_rekor_body(&artifact_hash, &artifact_sig_b64, &pki.leaf.pem);
    let log_id_hex = "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";
    let log_id_bytes = hex::decode(log_id_hex).unwrap();

    let payload = RekorPayload {
        body: BASE64_STD.encode(&rekor_body),
        integrated_time: INTEGRATED_TIME,
        log_index: 7,
        log_id: log_id_hex.to_string(),
    };
    let set = sign_rekor_payload(&payload, &pki.rekor.private);

    let tlog_entries = if include_tlog_proof {
        json!([
            {
                "logIndex": "7",
                "logId": {
                    "keyId": BASE64_STD.encode(&log_id_bytes)
                },
                "kindVersion": {
                    "kind": "hashedrekord",
                    "version": "0.0.1"
                },
                "integratedTime": INTEGRATED_TIME.to_string(),
                "inclusionPromise": {
                    "signedEntryTimestamp": BASE64_STD.encode(&set)
                },
                "canonicalizedBody": BASE64_STD.encode(&rekor_body)
            }
        ])
    } else {
        json!([])
    };

    let bundle = json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
        "verificationMaterial": {
            "x509CertificateChain": {
                "certificates": [
                    { "rawBytes": BASE64_STD.encode(&pki.leaf.der) }
                ]
            },
            "tlogEntries": tlog_entries
        },
        "messageSignature": {
            "messageDigest": {
                "algorithm": "SHA2_256",
                "digest": BASE64_STD.encode(Sha256::digest(artifact_bytes))
            },
            "signature": artifact_sig_b64
        }
    });
    serde_json::to_string(&bundle).unwrap()
}

fn setup_artifact(content: &[u8]) -> (NamedTempFile, String) {
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(content).unwrap();
    let expected_hash = hex::encode(Sha256::digest(content));
    (file, expected_hash)
}

#[test]
fn test_valid_artifact_cosign_bundle() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux verified kernel image";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_cosign_bundle(&pki, payload, None, INTEGRATED_TIME);

    let loaded = verifier
        .verify_and_load(file.path(), &expected_hash, &bundle)
        .expect("valid signed Cosign bundle must pass verification");
    assert_eq!(loaded, payload);
}

#[test]
fn test_valid_artifact_protobuf_bundle() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux verified protobuf bundle payload";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_protobuf_bundle(&pki, payload, true);

    let loaded = verifier
        .verify_and_load(file.path(), &expected_hash, &bundle)
        .expect("valid Sigstore protobuf bundle must pass verification");
    assert_eq!(loaded, payload);
}

#[test]
fn test_negative_missing_trust_root_fails_closed() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::new();
    let payload = b"arkhe-linux test content";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_cosign_bundle(&pki, payload, None, INTEGRATED_TIME);

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_negative_hash_mismatch() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux test content";
    let (file, _) = setup_artifact(payload);
    let wrong_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    let bundle = build_cosign_bundle(&pki, payload, None, INTEGRATED_TIME);

    let result = verifier.verify_and_load(file.path(), wrong_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::HashMismatch);
}

#[test]
fn test_negative_invalid_signature() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux test content";
    let (file, expected_hash) = setup_artifact(payload);
    // Bundle signed over different bytes than the artifact on disk
    let bundle = build_cosign_bundle(
        &pki,
        b"tampered bytes",
        Some(&expected_hash),
        INTEGRATED_TIME,
    );

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_negative_untrusted_fulcio_ca() {
    let signer_pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let other_pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    // Trust root trusts a different Fulcio CA, even though Rekor key matches
    let trust_root = OfflineTrustRoot::new(
        vec![other_pki.fulcio_ca.pem.clone()],
        vec![signer_pki.rekor.public_pem.clone()],
    );
    let verifier = ArtifactVerification::with_trust_root(trust_root);

    let payload = b"arkhe-linux untrusted ca payload";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_cosign_bundle(&signer_pki, payload, None, INTEGRATED_TIME);

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_negative_untrusted_rekor_key() {
    let signer_pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let other_rekor = generate_ec_p256();
    let trust_root = OfflineTrustRoot::new(
        vec![signer_pki.fulcio_ca.pem.clone()],
        vec![other_rekor.public_pem],
    );
    let verifier = ArtifactVerification::with_trust_root(trust_root);

    let payload = b"arkhe-linux untrusted rekor payload";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_cosign_bundle(&signer_pki, payload, None, INTEGRATED_TIME);

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_negative_expired_fulcio_certificate() {
    // Leaf certificate expired before INTEGRATED_TIME
    let pki = setup_pki(INTEGRATED_TIME - 7_200, INTEGRATED_TIME - 3_600);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux expired cert payload";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_cosign_bundle(&pki, payload, None, INTEGRATED_TIME);

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_negative_missing_rekor_proof() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux missing rekor proof payload";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_protobuf_bundle(&pki, payload, false);

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::RekorMisbinding);
}

#[test]
fn test_negative_rekor_misbinding_cve_2024_53267() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux test content";
    let (file, expected_hash) = setup_artifact(payload);
    let wrong_hash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
    // Valid Fulcio cert, valid artifact signature, valid Rekor SET,
    // but Rekor entry binds to a DIFFERENT artifact hash (CVE-2024-53267)
    let bundle = build_cosign_bundle(&pki, payload, Some(wrong_hash), INTEGRATED_TIME);

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::RekorMisbinding);
}

#[test]
fn test_negative_sanitization_limit_exceeded() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let mut verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    verifier.allowlist_max_bytes = 5;
    let payload = b"arkhe-linux test content which is > 5 bytes";
    let (file, expected_hash) = setup_artifact(payload);
    let bundle = build_cosign_bundle(&pki, payload, None, INTEGRATED_TIME);

    let result = verifier.verify_and_load(file.path(), &expected_hash, &bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SanitizationFailed);
}

#[test]
fn test_negative_legacy_boolean_json_rejected() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux legacy mock bypass attempt";
    let (file, expected_hash) = setup_artifact(payload);
    let legacy_bundle = format!(
        r#"{{"signature_valid": true, "rekor_binding": "{}"}}"#,
        expected_hash
    );

    let result = verifier.verify_and_load(file.path(), &expected_hash, &legacy_bundle);
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_negative_malformed_bundle_rejected() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    let payload = b"arkhe-linux malformed bundle test";
    let (file, expected_hash) = setup_artifact(payload);

    let result = verifier.verify_and_load(file.path(), &expected_hash, "{not valid json");
    assert_eq!(result.unwrap_err(), VerifyError::SignatureInvalid);
}

#[test]
fn test_cli_verifies_valid_bundle_and_fails_closed_on_errors() {
    let bin = env!("CARGO_BIN_EXE_arkhe-verify-host");
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let payload = b"arkhe-linux cli verified artifact";
    let (artifact_file, expected_hash) = setup_artifact(payload);
    let bundle_json = build_cosign_bundle(&pki, payload, None, INTEGRATED_TIME);

    let mut bundle_file = NamedTempFile::new().unwrap();
    bundle_file.write_all(bundle_json.as_bytes()).unwrap();

    let mut trust_root_file = NamedTempFile::new().unwrap();
    let trust_root_json = serde_json::to_string(&pki.trust_root()).unwrap();
    trust_root_file
        .write_all(trust_root_json.as_bytes())
        .unwrap();

    // Valid invocation must exit 0
    let ok_output = Command::new(bin)
        .args([
            "--artifact",
            artifact_file.path().to_str().unwrap(),
            "--expected-hash",
            &expected_hash,
            "--bundle",
            bundle_file.path().to_str().unwrap(),
            "--trust-root",
            trust_root_file.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        ok_output.status.success(),
        "expected CLI success, stderr: {}",
        String::from_utf8_lossy(&ok_output.stderr)
    );

    // Wrong expected hash must fail closed with non-zero exit code
    let bad_hash_output = Command::new(bin)
        .args([
            "--artifact",
            artifact_file.path().to_str().unwrap(),
            "--expected-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--bundle",
            bundle_file.path().to_str().unwrap(),
            "--trust-root",
            trust_root_file.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_hash_output.status.success());

    // Legacy boolean JSON bundle must fail closed with non-zero exit code
    let mut legacy_bundle_file = NamedTempFile::new().unwrap();
    let legacy_bundle = format!(
        r#"{{"signature_valid": true, "rekor_binding": "{}"}}"#,
        expected_hash
    );
    legacy_bundle_file
        .write_all(legacy_bundle.as_bytes())
        .unwrap();

    let legacy_output = Command::new(bin)
        .args([
            "--artifact",
            artifact_file.path().to_str().unwrap(),
            "--expected-hash",
            &expected_hash,
            "--bundle",
            legacy_bundle_file.path().to_str().unwrap(),
            "--trust-root",
            trust_root_file.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!legacy_output.status.success());
}

#[test]
fn trust_root_rejects_unknown_fields_and_oversized_inputs() {
    let bin = env!("CARGO_BIN_EXE_arkhe-verify-host");
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);
    let trust_root = pki.trust_root();

    // 1. Unknown field in OfflineTrustRoot JSON must be rejected fail-closed
    let unknown_field_json = json!({
        "fulcio_certs_pem": trust_root.fulcio_certs_pem,
        "rekor_public_keys_pem": trust_root.rekor_public_keys_pem,
        "unexpected_field": true
    })
    .to_string();
    assert_eq!(
        OfflineTrustRoot::from_json(&unknown_field_json).unwrap_err(),
        VerifyError::SignatureInvalid
    );

    let mut unknown_field_file = NamedTempFile::new().unwrap();
    unknown_field_file
        .write_all(unknown_field_json.as_bytes())
        .unwrap();
    assert_eq!(
        OfflineTrustRoot::from_file(unknown_field_file.path()).unwrap_err(),
        VerifyError::SignatureInvalid
    );

    // 2. Oversized valid OfflineTrustRoot JSON (> MAX_TRUST_ROOT_BYTES) must be rejected with SanitizationFailed
    let valid_trust_root_json = serde_json::to_string(&trust_root).unwrap();
    let oversized_trust_root_json = format!(
        "{}{}",
        " ".repeat(MAX_TRUST_ROOT_BYTES),
        valid_trust_root_json
    );
    assert_eq!(
        OfflineTrustRoot::from_json(&oversized_trust_root_json).unwrap_err(),
        VerifyError::SanitizationFailed
    );

    let mut oversized_trust_root_file = NamedTempFile::new().unwrap();
    oversized_trust_root_file
        .write_all(oversized_trust_root_json.as_bytes())
        .unwrap();
    assert_eq!(
        OfflineTrustRoot::from_file(oversized_trust_root_file.path()).unwrap_err(),
        VerifyError::SanitizationFailed
    );

    // 3. Oversized valid --bundle JSON (> MAX_BUNDLE_BYTES) must fail closed in CLI
    let payload = b"arkhe-linux oversized bundle cli test";
    let (artifact_file, expected_hash) = setup_artifact(payload);
    let valid_bundle_json = build_cosign_bundle(&pki, payload, None, INTEGRATED_TIME);
    let oversized_bundle_json = format!("{}{}", " ".repeat(MAX_BUNDLE_BYTES), valid_bundle_json);

    let mut oversized_bundle_file = NamedTempFile::new().unwrap();
    oversized_bundle_file
        .write_all(oversized_bundle_json.as_bytes())
        .unwrap();

    let mut valid_trust_root_file = NamedTempFile::new().unwrap();
    valid_trust_root_file
        .write_all(valid_trust_root_json.as_bytes())
        .unwrap();

    let oversized_bundle_output = Command::new(bin)
        .args([
            "--artifact",
            artifact_file.path().to_str().unwrap(),
            "--expected-hash",
            &expected_hash,
            "--bundle",
            oversized_bundle_file.path().to_str().unwrap(),
            "--trust-root",
            valid_trust_root_file.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !oversized_bundle_output.status.success(),
        "oversized --bundle must fail closed"
    );
}

#[test]
fn verify_and_load_enforces_bounded_take_without_overshoot() {
    let pki = setup_pki(CERT_VALID_FROM, CERT_VALID_UNTIL);

    // 1. Multi-chunk artifact (> 64 KiB) at exact boundary (payload.len() == allowlist_max_bytes)
    // must succeed in both verify_and_load and verify_file_streaming
    let payload = vec![0xA5u8; 130 * 1024 + 17];
    let (file, expected_hash) = setup_artifact(&payload);
    let bundle = build_cosign_bundle(&pki, &payload, None, INTEGRATED_TIME);

    let mut exact_verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    exact_verifier.allowlist_max_bytes = payload.len();
    let loaded = exact_verifier
        .verify_and_load(file.path(), &expected_hash, &bundle)
        .expect("artifact at exact allowlist_max_bytes must pass verify_and_load");
    assert_eq!(loaded, payload);

    let streamed_len = exact_verifier
        .verify_file_streaming(file.path(), &expected_hash, &bundle)
        .expect("artifact at exact allowlist_max_bytes must pass verify_file_streaming");
    assert_eq!(streamed_len, payload.len() as u64);

    // 2. Limit - 1 on regular file must fail with SanitizationFailed in both paths
    let mut tight_verifier = ArtifactVerification::with_trust_root(pki.trust_root());
    tight_verifier.allowlist_max_bytes = payload.len() - 1;
    assert_eq!(
        tight_verifier
            .verify_and_load(file.path(), &expected_hash, &bundle)
            .unwrap_err(),
        VerifyError::SanitizationFailed
    );
    assert_eq!(
        tight_verifier
            .verify_file_streaming(file.path(), &expected_hash, &bundle)
            .unwrap_err(),
        VerifyError::SanitizationFailed
    );

    // 3. verify_file_streaming must reject HashMismatch fail-closed
    let wrong_hash = "0000000000000000000000000000000000000000000000000000000000000000";
    assert_eq!(
        exact_verifier
            .verify_file_streaming(file.path(), wrong_hash, &bundle)
            .unwrap_err(),
        VerifyError::HashMismatch
    );

    // 4. FIFO stream (metadata.len() == 0) must stop after take(limit + 1) without overshooting
    #[cfg(unix)]
    {
        let temp_dir = tempfile::tempdir().unwrap();
        let fifo_path = temp_dir.path().join("bounded_stream.fifo");
        let mkfifo_status = Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("mkfifo must be available on unix");
        assert!(mkfifo_status.success(), "mkfifo failed");

        let total_stream_bytes = 4 * 1024 * 1024usize;
        let chunk = vec![b'A'; 8192];
        let writer_path = fifo_path.clone();
        let writer = std::thread::spawn(move || {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&writer_path)
                .expect("open fifo for write");
            let mut written = 0usize;
            let mut hit_broken_pipe = false;
            while written < total_stream_bytes {
                match file.write(&chunk) {
                    Ok(0) => break,
                    Ok(n) => written += n,
                    Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {
                        hit_broken_pipe = true;
                        break;
                    }
                    Err(err) => panic!("unexpected fifo write error: {err}"),
                }
            }
            (written, hit_broken_pipe)
        });

        let mut fifo_verifier = ArtifactVerification::with_trust_root(pki.trust_root());
        fifo_verifier.allowlist_max_bytes = 64;
        let result = fifo_verifier.verify_and_load(&fifo_path, &expected_hash, &bundle);
        assert_eq!(result.unwrap_err(), VerifyError::SanitizationFailed);

        let (written, hit_broken_pipe) = writer.join().expect("fifo writer thread panicked");
        assert!(
            hit_broken_pipe && written < total_stream_bytes,
            "verify_and_load overshot bounded take: written={written}, hit_broken_pipe={hit_broken_pipe}"
        );
    }
}
