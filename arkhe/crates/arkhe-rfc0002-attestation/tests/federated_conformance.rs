use arkhe_rfc0002_attestation::evidence::FIPS204_CTX_RFC0002_V1;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde_json::Value;

const VECTORS_JSON: &str =
    include_str!("../../../../tests/vectors/akg_federated_conformance_v1.json");

#[test]
fn federated_conformance_mldsa65_rfc0002_and_tee_blake3() {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("valid conformance json");
    assert_eq!(doc["schema"], "akg-federated-conformance/v1");
    assert_eq!(doc["profile"]["signature"], "ML-DSA-65");
    assert_eq!(doc["profile"]["mmr"], "AKG-MMR-v2");

    let pk_bytes: [u8; ml_dsa_65::PK_LEN] =
        hex::decode(doc["ml_dsa_65"]["public_key_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).expect("valid ML-DSA-65 pk");

    let mut saw_rfc0002 = false;
    for entry in doc["ml_dsa_65"]["valid_vectors"].as_array().unwrap() {
        let ctx = hex::decode(entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(entry["message_hex"].as_str().unwrap()).unwrap();
        let sig: [u8; ml_dsa_65::SIG_LEN] = hex::decode(entry["signature_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(!ctx.is_empty());
        assert!(
            pk.verify(&msg, &sig, &ctx),
            "valid vector {} must verify",
            entry["id"]
        );
        if ctx == FIPS204_CTX_RFC0002_V1 {
            saw_rfc0002 = true;
        }
    }
    assert!(saw_rfc0002, "RFC-0002 named context vector must be present");

    for entry in doc["ml_dsa_65"]["invalid_vectors"].as_array().unwrap() {
        let ctx = hex::decode(entry["context_hex"].as_str().unwrap()).unwrap();
        let msg = hex::decode(entry["message_hex"].as_str().unwrap()).unwrap();
        let sig: [u8; ml_dsa_65::SIG_LEN] = hex::decode(entry["signature_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        if entry["reason"] == "context_mismatch" {
            assert!(!pk.verify(&msg, &sig, &ctx));
        } else if entry["reason"] == "empty_context_rejected_by_default" {
            assert!(!pk.verify(&msg, &sig, FIPS204_CTX_RFC0002_V1));
        }
    }

    // TEE CosmWasm BLAKE3 co-attestation parity
    let tee = &doc["tee_co_attestation"];
    let domain = tee["domain_ascii"].as_str().unwrap().as_bytes();
    assert_eq!(domain, b"ARKHE-TEE-COATTEST-V1");
    let scheme_id = tee["scheme_id"].as_str().unwrap().as_bytes();
    let action_digest = hex::decode(tee["action_digest_hex"].as_str().unwrap()).unwrap();
    let proof_digest = hex::decode(tee["proof_digest_hex"].as_str().unwrap()).unwrap();
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(scheme_id);
    hasher.update(&action_digest);
    hasher.update(&proof_digest);
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(hasher.finalize().as_bytes());
    assert_eq!(
        hex::encode(report_data),
        tee["cosmwasm_blake3_v1"]["report_data_hex"]
            .as_str()
            .unwrap()
    );
}
