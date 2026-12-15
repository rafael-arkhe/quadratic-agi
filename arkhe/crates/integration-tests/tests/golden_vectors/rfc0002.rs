//! Categoria 10: vetores normativos de conformidade RFC-0002 (Apêndice B.1).

use arkhe_core::Digest32;
use arkhe_rfc0002_attestation::evidence::{
    canonicalize_rfc0002_object, evaluate_rfc0002_conformance, sign_ed25519,
};
use ed25519_dalek::SigningKey;

use super::verifier::{load_golden_vectors, verify_ml_dsa_65_hex, GoldenVector};

fn sign_rfc0002_verification_record(record: &mut serde_json::Value, seed: [u8; 32]) -> Vec<u8> {
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let (_, _, sig_msg) =
        canonicalize_rfc0002_object("VerificationRecord", record).expect("valid RFC-0002 record");
    let sig = sign_ed25519(&seed, &sig_msg).expect("Ed25519 signing must succeed");
    record["verifier_pubkey_hex"] = serde_json::json!(hex::encode(pk));
    record["signature_hex"] = serde_json::json!(hex::encode(sig));
    pk.to_vec()
}

pub fn verify_vector(v: &GoldenVector) {
    let case = v.input["case"].as_str().unwrap();
    match case {
        "DOM-001" => {
            let sample_body =
                hex::decode(v.input["sample_body_cbor_hex"].as_str().unwrap()).unwrap();
            let expected_seps = v.expected_output["separators"].as_object().unwrap();
            let normative: [(&str, &[u8]); 8] = [
                ("DomainIntent", b"AKG:INTENT:v1\0"),
                ("DomainIntentSig", b"AKG:INTENT-SIG:v1\0"),
                ("DomainVerify", b"AKG:VERIFY:v1\0"),
                ("DomainVerifySig", b"AKG:VERIFY-SIG:v1\0"),
                ("DomainAssess", b"AKG:ASSESS:v1\0"),
                ("DomainAssessSig", b"AKG:ASSESS-SIG:v1\0"),
                ("DomainBranch", b"AKG:BRANCH:v1\0"),
                ("DomainBranchSig", b"AKG:BRANCH-SIG:v1\0"),
            ];
            assert_eq!(expected_seps.len(), normative.len());
            for (name, domain_bytes) in normative {
                let spec = &expected_seps[name];
                assert_eq!(
                    hex::encode(domain_bytes),
                    spec["hex"].as_str().unwrap(),
                    "domain {name} hex"
                );
                assert_eq!(
                    domain_bytes.len() as u64,
                    spec["byte_len"].as_u64().unwrap(),
                    "domain {name} len"
                );
                assert_eq!(
                    Digest32::blake3(domain_bytes, &sample_body).to_hex(),
                    spec["sample_blake3_hex"].as_str().unwrap(),
                    "domain {name} blake3"
                );
            }
        }
        "C01" | "C02" => {
            let sig_valid = verify_ml_dsa_65_hex(
                v.input["signing_payload_hex"].as_str().unwrap(),
                v.input["signature_hex"].as_str().unwrap(),
                v.input["public_key_hex"].as_str().unwrap(),
                v.input["fips204_context_hex"].as_str().unwrap(),
            );
            assert_eq!(
                sig_valid,
                v.expected_output["signature_valid"].as_bool().unwrap(),
                "{} signature_valid",
                v.id
            );
            let decision = if sig_valid {
                "VALID"
            } else {
                "SIGNATURE_INVALID"
            };
            assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
        }
        "C04" => {
            let mut vr = serde_json::json!({
                "intent_digest": "intent-c04",
                "verifier_principal": v.input["verifier"],
            });
            let pk = sign_rfc0002_verification_record(&mut vr, [0x04; 32]);
            let case_input = serde_json::json!({
                "author_principal": v.input["author"],
                "verification_record": vr,
            });
            let decision = evaluate_rfc0002_conformance(&case_input, &[pk])
                .expect("C04 production evaluation must succeed");
            assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
        }
        "C07" => {
            let verified_at = v.input["verified_at"].as_u64().unwrap();
            let max_age = v.input["max_age_secs"].as_u64().unwrap();
            let now = v.input["now"].as_u64().unwrap();
            let mut vr = serde_json::json!({
                "intent_digest": "intent-c07",
                "verifier_principal": "principal:verifier-c07",
                "issued_at": verified_at,
            });
            let pk = sign_rfc0002_verification_record(&mut vr, [0x07; 32]);
            let case_input = serde_json::json!({
                "verification_record": vr,
                "freshness_min_issued_at": now.saturating_sub(max_age),
                "expect_sufficiency_check": true,
            });
            let raw_decision = evaluate_rfc0002_conformance(&case_input, &[pk])
                .expect("C07 production evaluation must succeed");
            let decision = match raw_decision.as_str() {
                "RECORD_INSUFFICIENT" => "INSUFFICIENT",
                "EVIDENCE_SUFFICIENT" => "SUFFICIENT",
                other => {
                    panic!("unexpected C07 decision from production crate: {other}")
                }
            };
            assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
        }
        "C16" => {
            let case_input = serde_json::json!({
                "composition": {
                    "mode": v.input["environment"],
                    "evidence_tier": v.input["evidence_class"],
                }
            });
            let decision = evaluate_rfc0002_conformance(&case_input, &[])
                .expect("C16 production evaluation must succeed");
            assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
        }
        "C20" => {
            assert!(
                v.input["resolution_rule"].is_null(),
                "C20 vector expects null resolution_rule"
            );
            let records = v.input["records"].as_array().unwrap();
            let mut items = Vec::with_capacity(records.len());
            let mut trusted_keys = Vec::new();
            for (idx, r) in records.iter().enumerate() {
                let mut item = serde_json::json!({
                    "intent_digest": "intent-c20",
                    "verifier_principal": r["verifier"],
                    "result": r["status"],
                });
                if r["signature_valid"].as_bool() == Some(true) {
                    let seed = [0x20u8.wrapping_add(idx as u8); 32];
                    let pk = sign_rfc0002_verification_record(&mut item, seed);
                    trusted_keys.push(pk);
                }
                items.push(item);
            }
            let case_input = serde_json::json!({
                "evidence_items": items,
            });
            let decision = evaluate_rfc0002_conformance(&case_input, &trusted_keys)
                .expect("C20 production evaluation must succeed");
            assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
        }
        "C21" => {
            let cert = &v.input["certified_record"];
            let fals = &v.input["falsified_record"];
            let cert_ok = verify_ml_dsa_65_hex(
                cert["signing_payload_hex"].as_str().unwrap(),
                cert["signature_hex"].as_str().unwrap(),
                cert["public_key_hex"].as_str().unwrap(),
                cert["fips204_context_hex"].as_str().unwrap(),
            );
            let fals_ok = verify_ml_dsa_65_hex(
                fals["signing_payload_hex"].as_str().unwrap(),
                fals["signature_hex"].as_str().unwrap(),
                fals["public_key_hex"].as_str().unwrap(),
                fals["fips204_context_hex"].as_str().unwrap(),
            );
            assert!(cert_ok);
            assert!(!fals_ok);
            let discarded = u64::from(!cert_ok) + u64::from(!fals_ok);
            assert_eq!(
                discarded,
                v.expected_output["discarded_invalid_records"]
                    .as_u64()
                    .unwrap()
            );
            assert_eq!("CERTIFIED", v.expected_output["decision"].as_str().unwrap());
        }
        other => panic!("unknown RFC-0002 case: {other}"),
    }
}

#[test]
fn verify_rfc0002_golden_vectors() {
    let vectors = load_golden_vectors();
    let mut checked = 0usize;
    for v in &vectors.vectors {
        if v.component == "RFC-0002 Conformance" {
            verify_vector(v);
            checked += 1;
        }
    }
    assert_eq!(checked, 8, "Expected 8 RFC-0002 conformance vectors");
}
