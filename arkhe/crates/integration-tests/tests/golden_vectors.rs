//! Golden vector conformance harness (`golden-vectors-v2`) backed by canonical
//! `arkhe-core`, `arkhe-wormgraph`, `arkhe-mmr`, and `fips204`.
//!
//! Verifies all 39 normative vectors across all 10 categories in
//! `tests/golden_vectors.json`:
//! 1. BLAKE3
//! 2. GGUF Canonicalization (AKG-CBOR-v1)
//! 3. WormGraph MMR Empty (AKG-MMR-v2)
//! 4. WormGraph MMR Inclusion (AKG-MMR-v2)
//! 5. WormGraph MMR Consistency (AKG-MMR-v2)
//! 6. WormGraph MMR Negative (fail-closed)
//! 7. C2PA Manifest Parsing
//! 8. AFiR Receipt ML-DSA-65 (FIPS 204)
//! 9. TEE Collateral Decision (TEE-03 / FailClosedOnStale)
//! 10. RFC-0002 Conformance (Appendix B.1)

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use arkhe_core::canonical::{decode_canonical, encode_value};
use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_core::Digest32;
use arkhe_mmr::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    PROFILE_ID,
};
use arkhe_rfc0002_attestation::evidence::{
    canonicalize_rfc0002_object, evaluate_rfc0002_conformance, sign_ed25519,
};
use arkhe_tee::{
    select_collateral_with_policy, CachedCollateral, CollateralPolicy, CollateralSource,
    CollateralValidity, QuoteCollateralV3, TeeError,
};
use arkhe_verify::Fips204Context;
use arkhe_wormgraph::WormGraph;
use ed25519_dalek::SigningKey;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner, Verifier as PqcVerifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct GoldenVector {
    id: String,
    component: String,
    normative_source: String,
    description: String,
    input: serde_json::Value,
    expected_output: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct GoldenVectorSet {
    #[serde(rename = "$schema")]
    schema: Option<String>,
    version: String,
    generated_by: String,
    vectors: Vec<GoldenVector>,
}

pub trait ArkheVerifier {
    fn blake3_hash(&self, data: &[u8]) -> String;
    fn canonicalize_gguf(&self, metadata: &serde_json::Value) -> String;
    fn mmr_root_only(&self, leaves: &[String]) -> String;
    fn mmr_root(&self, leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>);
    #[allow(clippy::too_many_arguments)]
    fn verify_mmr_proof(
        &self,
        profile: &str,
        leaf_hex: &str,
        leaf_index: u64,
        total_leaves: u64,
        hashes: &[String],
        directions: &[String],
        expected_root_hex: &str,
    ) -> bool;
    fn mmr_consistency(
        &self,
        leaves: &[String],
        old_size: usize,
    ) -> (String, String, Vec<String>, Vec<String>, Vec<String>);
    #[allow(clippy::too_many_arguments)]
    fn verify_mmr_consistency(
        &self,
        profile: &str,
        old_size: u64,
        new_size: u64,
        old_root_hex: &str,
        new_root_hex: &str,
        old_peaks: &[String],
        right_siblings: &[String],
        new_peaks: &[String],
    ) -> bool;
    fn canonicalize_c2pa(&self, claim: &serde_json::Value) -> String;
}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

fn verify_ml_dsa_65_hex(payload_hex: &str, sig_hex: &str, pk_hex: &str, ctx_hex: &str) -> bool {
    let Ok(payload) = hex::decode(payload_hex) else {
        return false;
    };
    let Ok(ctx) = hex::decode(ctx_hex) else {
        return false;
    };
    if ctx.len() > 255 || !Fips204Context::is_registered(&ctx) {
        return false;
    }
    let Ok(pk_vec) = hex::decode(pk_hex) else {
        return false;
    };
    let Ok(sig_vec) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; ml_dsa_65::PK_LEN], _> = pk_vec.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ml_dsa_65::SIG_LEN], _> = sig_vec.try_into() else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(&payload, &sig_arr, &ctx)
}

/// Native Rust verifier backed by canonical `arkhe-core` and `arkhe-mmr`.
struct NativeVerifier;

impl NativeVerifier {
    fn new() -> Self {
        Self
    }
}

impl ArkheVerifier for NativeVerifier {
    fn blake3_hash(&self, data: &[u8]) -> String {
        Digest32::blake3(b"", data).to_hex()
    }

    fn canonicalize_gguf(&self, metadata: &serde_json::Value) -> String {
        hex::encode(encode_value(metadata))
    }

    fn mmr_root_only(&self, leaves: &[String]) -> String {
        let mut mmr = Mmr::new();
        for leaf in leaves {
            mmr.append(decode_hex_32(leaf).expect("valid 32-byte leaf hex"));
        }
        hex::encode(mmr.root())
    }

    fn mmr_root(&self, leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>) {
        let mut mmr = Mmr::new();
        for leaf in leaves {
            mmr.append(decode_hex_32(leaf).expect("valid 32-byte leaf hex"));
        }
        let root = hex::encode(mmr.root());
        let proof = mmr.generate_proof(index).expect("valid target index");
        assert_eq!(proof.profile, PROFILE_ID);
        (root, proof.hashes_hex(), proof.directions)
    }

    fn verify_mmr_proof(
        &self,
        profile: &str,
        leaf_hex: &str,
        leaf_index: u64,
        total_leaves: u64,
        hashes: &[String],
        directions: &[String],
        expected_root_hex: &str,
    ) -> bool {
        let Some(leaf) = decode_hex_32(leaf_hex) else {
            return false;
        };
        let Some(expected_root) = decode_hex_32(expected_root_hex) else {
            return false;
        };
        let Some(decoded_hashes) = hashes
            .iter()
            .map(|h| decode_hex_32(h))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let proof = InclusionProof {
            profile: profile.to_string(),
            leaf_index,
            total_leaves,
            hashes: decoded_hashes,
            directions: directions.to_vec(),
        };
        verify_inclusion_proof(&leaf, &proof, &expected_root)
    }

    fn mmr_consistency(
        &self,
        leaves: &[String],
        old_size: usize,
    ) -> (String, String, Vec<String>, Vec<String>, Vec<String>) {
        let mut mmr = Mmr::new();
        let mut old_root = mmr.root();
        for (idx, leaf) in leaves.iter().enumerate() {
            mmr.append(decode_hex_32(leaf).expect("valid 32-byte leaf hex"));
            if idx + 1 == old_size {
                old_root = mmr.root();
            }
        }
        let new_root = mmr.root();
        let proof = mmr
            .generate_consistency_proof(old_size)
            .expect("valid consistency range");
        assert_eq!(proof.profile, PROFILE_ID);
        (
            hex::encode(old_root),
            hex::encode(new_root),
            proof.old_peaks_hex(),
            proof.right_siblings_hex(),
            proof.new_peaks_hex(),
        )
    }

    fn verify_mmr_consistency(
        &self,
        profile: &str,
        old_size: u64,
        new_size: u64,
        old_root_hex: &str,
        new_root_hex: &str,
        old_peaks: &[String],
        right_siblings: &[String],
        new_peaks: &[String],
    ) -> bool {
        let Some(old_root) = decode_hex_32(old_root_hex) else {
            return false;
        };
        let Some(new_root) = decode_hex_32(new_root_hex) else {
            return false;
        };
        let Some(old_peaks) = old_peaks
            .iter()
            .map(|h| decode_hex_32(h))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let Some(right_siblings) = right_siblings
            .iter()
            .map(|h| decode_hex_32(h))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let Some(new_peaks) = new_peaks
            .iter()
            .map(|h| decode_hex_32(h))
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let proof = ConsistencyProof {
            profile: profile.to_string(),
            old_size,
            new_size,
            old_peaks,
            right_siblings,
            new_peaks,
        };
        verify_consistency_proof(&old_root, &new_root, &proof)
    }

    fn canonicalize_c2pa(&self, claim: &serde_json::Value) -> String {
        const REQUIRED_STRING_FIELDS: [&str; 3] = ["instanceID", "signature", "alg"];
        let Some(obj) = claim.as_object() else {
            return String::new();
        };
        let has_valid_generator_info = obj
            .get("claim_generator_info")
            .and_then(|v| v.as_array())
            .is_some_and(|entries| {
                !entries.is_empty()
                    && entries.iter().all(|entry| {
                        entry.as_object().is_some_and(|map| {
                            let has_name = map
                                .get("name")
                                .and_then(|v| v.as_str())
                                .is_some_and(|s| !s.is_empty());
                            let version_valid = map
                                .get("version")
                                .is_none_or(|v| v.as_str().is_some_and(|s| !s.is_empty()));
                            has_name && version_valid
                        })
                    })
            });
        let has_all_string_fields = REQUIRED_STRING_FIELDS.iter().all(|field| {
            obj.get(*field)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        });
        if !has_valid_generator_info || !has_all_string_fields {
            return String::new();
        }
        hex::encode(encode_value(claim))
    }
}

/// WASM-boundary verifier backed by `arkhe_mmr::wasm` JSON-boundary entrypoints.
struct WasmVerifier;

impl WasmVerifier {
    fn new() -> Self {
        Self
    }
}

impl ArkheVerifier for WasmVerifier {
    fn blake3_hash(&self, data: &[u8]) -> String {
        Digest32::blake3(b"", data).to_hex()
    }

    fn canonicalize_gguf(&self, metadata: &serde_json::Value) -> String {
        hex::encode(encode_value(metadata))
    }

    fn mmr_root_only(&self, leaves: &[String]) -> String {
        let leaves_json = serde_json::to_string(leaves).unwrap();
        arkhe_mmr::wasm::compute_mmr_root_json(&leaves_json).expect("valid leaves JSON")
    }

    fn mmr_root(&self, leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>) {
        let leaves_json = serde_json::to_string(leaves).unwrap();
        let out_json = arkhe_mmr::wasm::mmr_root_and_proof_json(&leaves_json, index)
            .expect("valid WASM root and proof");
        let parsed: serde_json::Value = serde_json::from_str(&out_json).unwrap();
        assert_eq!(parsed["profile"].as_str().unwrap(), PROFILE_ID);
        let root = parsed["root_hash_hex"].as_str().unwrap().to_string();
        let hashes = parsed["inclusion_proof_hashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let dirs = parsed["inclusion_proof_directions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        (root, hashes, dirs)
    }

    fn verify_mmr_proof(
        &self,
        profile: &str,
        leaf_hex: &str,
        leaf_index: u64,
        total_leaves: u64,
        hashes: &[String],
        directions: &[String],
        expected_root_hex: &str,
    ) -> bool {
        let proof_json = serde_json::json!({
            "profile": profile,
            "leaf_index": leaf_index,
            "total_leaves": total_leaves,
            "hashes": hashes,
            "directions": directions,
        })
        .to_string();
        arkhe_mmr::wasm::verify_inclusion_proof_json(leaf_hex, &proof_json, expected_root_hex)
    }

    fn mmr_consistency(
        &self,
        leaves: &[String],
        old_size: usize,
    ) -> (String, String, Vec<String>, Vec<String>, Vec<String>) {
        let leaves_json = serde_json::to_string(leaves).unwrap();
        let out_json = arkhe_mmr::wasm::mmr_consistency_proof_json(&leaves_json, old_size)
            .expect("valid WASM consistency proof");
        let parsed: serde_json::Value = serde_json::from_str(&out_json).unwrap();
        assert_eq!(parsed["profile"].as_str().unwrap(), PROFILE_ID);
        let to_vec = |key: &str| -> Vec<String> {
            parsed[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        (
            parsed["old_root_hex"].as_str().unwrap().to_string(),
            parsed["new_root_hex"].as_str().unwrap().to_string(),
            to_vec("old_peaks"),
            to_vec("right_siblings"),
            to_vec("new_peaks"),
        )
    }

    fn verify_mmr_consistency(
        &self,
        profile: &str,
        old_size: u64,
        new_size: u64,
        old_root_hex: &str,
        new_root_hex: &str,
        old_peaks: &[String],
        right_siblings: &[String],
        new_peaks: &[String],
    ) -> bool {
        let proof_json = serde_json::json!({
            "profile": profile,
            "old_size": old_size,
            "new_size": new_size,
            "old_peaks": old_peaks,
            "right_siblings": right_siblings,
            "new_peaks": new_peaks,
        })
        .to_string();
        arkhe_mmr::wasm::verify_consistency_proof_json(old_root_hex, new_root_hex, &proof_json)
    }

    fn canonicalize_c2pa(&self, claim: &serde_json::Value) -> String {
        NativeVerifier::new().canonicalize_c2pa(claim)
    }
}

fn load_golden_vectors() -> GoldenVectorSet {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../../tests/golden_vectors.json");
    let json_data = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("Failed to read golden_vectors.json at {path:?}: {e}"));
    assert!(
        !json_data.is_empty(),
        "golden_vectors.json must not be empty"
    );
    serde_json::from_str(&json_data).expect("Failed to parse golden_vectors.json")
}

fn json_str_array(val: &serde_json::Value) -> Vec<String> {
    val.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}

fn dummy_tee_collateral() -> QuoteCollateralV3 {
    QuoteCollateralV3 {
        pck_crl_issuer_chain: "issuer".into(),
        root_ca_crl: vec![1],
        pck_crl: vec![2],
        tcb_info_issuer_chain: "tcb-issuer".into(),
        tcb_info: "{}".into(),
        tcb_info_signature: vec![3],
        qe_identity_issuer_chain: "qe-issuer".into(),
        qe_identity: "{}".into(),
        qe_identity_signature: vec![4],
        pck_certificate_chain: None,
    }
}

fn pccs_entry(fetched_at: u64) -> CachedCollateral {
    CachedCollateral::new(
        dummy_tee_collateral(),
        fetched_at,
        CollateralSource::Pccs {
            url: "https://pccs.example".into(),
        },
    )
}

fn cache_entry(fetched_at: u64) -> CachedCollateral {
    CachedCollateral::new(
        dummy_tee_collateral(),
        fetched_at,
        CollateralSource::LocalCache {
            path: PathBuf::from("/tmp/arkhe-tee-golden-v2.json"),
        },
    )
}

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

#[test]
fn run_all_39_golden_vectors() {
    let vectors = load_golden_vectors();
    assert_eq!(vectors.version, "golden-vectors-v2");
    assert_eq!(
        vectors.schema.as_deref(),
        Some("https://arkhe.dev/schemas/golden-vectors-v2.json")
    );
    assert_eq!(
        vectors.vectors.len(),
        39,
        "golden_vectors.json must contain all 39 normative v2 vectors"
    );

    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("native", &native), ("wasm", &wasm)];

    let mut blake3_checked = 0usize;
    let mut gguf_checked = 0usize;
    let mut mmr_empty_checked = 0usize;
    let mut mmr_inclusion_checked = 0usize;
    let mut mmr_consistency_checked = 0usize;
    let mut mmr_negative_checked = 0usize;
    let mut c2pa_checked = 0usize;
    let mut afir_checked = 0usize;
    let mut tee_checked = 0usize;
    let mut rfc0002_checked = 0usize;

    for v in &vectors.vectors {
        match v.component.as_str() {
            "BLAKE3" => {
                let data_hex = v.input["data_hex"].as_str().unwrap();
                let data = hex::decode(data_hex).unwrap();
                let expected = v.expected_output["hash_hex"].as_str().unwrap();
                for (name, verifier) in verifiers {
                    assert_eq!(
                        verifier.blake3_hash(&data),
                        expected,
                        "{name} BLAKE3 failed on {}",
                        v.id
                    );
                }
                blake3_checked += 1;
            }
            "GGUF Canonicalization" => {
                let expected_cbor = v.expected_output["canonical_cbor_hex"].as_str().unwrap();
                let expected_hash = v.expected_output["canonical_hash_hex"].as_str().unwrap();
                for (name, verifier) in verifiers {
                    let actual_cbor = verifier.canonicalize_gguf(&v.input["metadata"]);
                    assert_eq!(
                        actual_cbor, expected_cbor,
                        "{name} GGUF canonical CBOR failed on {}",
                        v.id
                    );
                    let cbor_bytes = hex::decode(&actual_cbor).unwrap();
                    decode_canonical(&cbor_bytes)
                        .expect("GGUF canonical CBOR must decode under AKG-CBOR-v1");
                    assert_eq!(
                        verifier.blake3_hash(&cbor_bytes),
                        expected_hash,
                        "{name} GGUF canonical hash failed on {}",
                        v.id
                    );
                }
                gguf_checked += 1;
            }
            "WormGraph MMR Empty" => {
                let leaves = json_str_array(&v.input["leaves"]);
                let expected_root = v.expected_output["root_hash_hex"].as_str().unwrap();
                for (name, verifier) in verifiers {
                    assert_eq!(
                        verifier.mmr_root_only(&leaves),
                        expected_root,
                        "{name} empty MMR root failed on {}",
                        v.id
                    );
                }
                mmr_empty_checked += 1;
            }
            "WormGraph MMR" => {
                let leaves = json_str_array(&v.input["leaves"]);
                let index = v.input["target_index"].as_u64().unwrap() as usize;
                let profile = v.expected_output["profile"].as_str().unwrap();
                let expected_root = v.expected_output["root_hash_hex"].as_str().unwrap();
                let expected_hashes = json_str_array(&v.expected_output["inclusion_proof_hashes"]);
                let expected_dirs =
                    json_str_array(&v.expected_output["inclusion_proof_directions"]);
                let mut tampered_leaf =
                    decode_hex_32(&leaves[index]).expect("valid 32-byte leaf hex");
                tampered_leaf[0] ^= 0x01;
                let tampered_leaf_hex = hex::encode(tampered_leaf);

                for (name, verifier) in verifiers {
                    let (actual_root, actual_hashes, actual_dirs) =
                        verifier.mmr_root(&leaves, index);
                    assert_eq!(
                        actual_root, expected_root,
                        "{name} MMR root failed on {}",
                        v.id
                    );
                    assert_eq!(
                        actual_hashes, expected_hashes,
                        "{name} MMR proof hashes failed on {}",
                        v.id
                    );
                    assert_eq!(
                        actual_dirs, expected_dirs,
                        "{name} MMR proof directions failed on {}",
                        v.id
                    );
                    assert!(
                        verifier.verify_mmr_proof(
                            profile,
                            &leaves[index],
                            index as u64,
                            leaves.len() as u64,
                            &actual_hashes,
                            &actual_dirs,
                            &actual_root,
                        ),
                        "{name} MMR proof verification failed on {}",
                        v.id
                    );

                    // Negative check: mutated leaf must fail closed.
                    assert!(
                        !verifier.verify_mmr_proof(
                            profile,
                            &tampered_leaf_hex,
                            index as u64,
                            leaves.len() as u64,
                            &actual_hashes,
                            &actual_dirs,
                            &actual_root,
                        ),
                        "{name} verifier accepted tampered leaf on {}",
                        v.id
                    );
                }
                mmr_inclusion_checked += 1;
            }
            "WormGraph MMR Consistency" => {
                let leaves = json_str_array(&v.input["leaves"]);
                let old_size = v.input["old_size"].as_u64().unwrap();
                let new_size = v.input["new_size"].as_u64().unwrap();
                let profile = v.expected_output["profile"].as_str().unwrap();
                let expected_old_root = v.expected_output["old_root_hex"].as_str().unwrap();
                let expected_new_root = v.expected_output["new_root_hex"].as_str().unwrap();
                let expected_old_peaks = json_str_array(&v.expected_output["old_peaks"]);
                let expected_right_sibs = json_str_array(&v.expected_output["right_siblings"]);
                let expected_new_peaks = json_str_array(&v.expected_output["new_peaks"]);

                for (name, verifier) in verifiers {
                    let (old_root, new_root, old_peaks, right_sibs, new_peaks) =
                        verifier.mmr_consistency(&leaves, old_size as usize);
                    assert_eq!(
                        old_root, expected_old_root,
                        "{name} old_root failed on {}",
                        v.id
                    );
                    assert_eq!(
                        new_root, expected_new_root,
                        "{name} new_root failed on {}",
                        v.id
                    );
                    assert_eq!(
                        old_peaks, expected_old_peaks,
                        "{name} old_peaks failed on {}",
                        v.id
                    );
                    assert_eq!(
                        right_sibs, expected_right_sibs,
                        "{name} right_siblings failed on {}",
                        v.id
                    );
                    assert_eq!(
                        new_peaks, expected_new_peaks,
                        "{name} new_peaks failed on {}",
                        v.id
                    );
                    assert!(
                        verifier.verify_mmr_consistency(
                            profile,
                            old_size,
                            new_size,
                            &old_root,
                            &new_root,
                            &old_peaks,
                            &right_sibs,
                            &new_peaks,
                        ),
                        "{name} consistency verification failed on {}",
                        v.id
                    );
                }
                mmr_consistency_checked += 1;
            }
            "WormGraph MMR Negative" => {
                let expected_valid = v.expected_output["valid"].as_bool().unwrap();
                assert!(!expected_valid, "negative vector must expect valid=false");
                let kind = v.input["kind"].as_str().unwrap();
                let profile = v.input["profile"].as_str().unwrap();

                for (name, verifier) in verifiers {
                    let actual = match kind {
                        "inclusion" => verifier.verify_mmr_proof(
                            profile,
                            v.input["leaf_hex"].as_str().unwrap(),
                            v.input["leaf_index"].as_u64().unwrap(),
                            v.input["total_leaves"].as_u64().unwrap(),
                            &json_str_array(&v.input["hashes"]),
                            &json_str_array(&v.input["directions"]),
                            v.input["expected_root_hex"].as_str().unwrap(),
                        ),
                        "consistency" => verifier.verify_mmr_consistency(
                            profile,
                            v.input["old_size"].as_u64().unwrap(),
                            v.input["new_size"].as_u64().unwrap(),
                            v.input["old_root_hex"].as_str().unwrap(),
                            v.input["new_root_hex"].as_str().unwrap(),
                            &json_str_array(&v.input["old_peaks"]),
                            &json_str_array(&v.input["right_siblings"]),
                            &json_str_array(&v.input["new_peaks"]),
                        ),
                        other => panic!("unknown negative vector kind: {other}"),
                    };
                    assert!(
                        !actual,
                        "{name} verifier erroneously accepted negative vector {}",
                        v.id
                    );
                }
                mmr_negative_checked += 1;
            }
            "C2PA Manifest Parsing" => {
                let expected = v.expected_output["canonical_cbor_hex"]
                    .as_str()
                    .unwrap_or("");
                let expected_hash = v.expected_output["claim_hash_hex"].as_str().unwrap_or("");
                for (name, verifier) in verifiers {
                    let result = verifier.canonicalize_c2pa(&v.input["claim_json"]);
                    if v.id == "C2PA-NEG-001" {
                        assert_eq!(result, "", "{name} C2PA negative test failed on {}", v.id);
                    } else {
                        assert_eq!(result, expected, "{name} C2PA failed on {}", v.id);
                        let claim_bytes = hex::decode(&result).unwrap();
                        decode_canonical(&claim_bytes)
                            .expect("C2PA canonical CBOR must decode under AKG-CBOR-v1");
                        assert_eq!(
                            verifier.blake3_hash(&claim_bytes),
                            expected_hash,
                            "{name} C2PA hash failed on {}",
                            v.id
                        );
                    }
                }
                c2pa_checked += 1;
            }
            "AFiR Receipt ML-DSA-65" => {
                let payload_hex = v.input["payload_hex"].as_str().unwrap();
                let sig_hex = v.input["signature_hex"].as_str().unwrap();
                let pk_hex = v.input["public_key_hex"].as_str().unwrap();
                let ctx_hex = v.input["fips204_context_hex"].as_str().unwrap();
                let expected_valid = v.expected_output["valid"].as_bool().unwrap();

                if let Some(receipt) = v.input.get("receipt") {
                    let profile_byte =
                        u8::from_str_radix(v.input["profile_byte"].as_str().unwrap(), 16).unwrap();
                    let mut recomputed = vec![profile_byte];
                    recomputed.extend_from_slice(&encode_value(receipt));
                    assert_eq!(hex::encode(&recomputed), payload_hex, "{} payload", v.id);
                    assert_eq!(
                        Digest32::blake3(b"", &recomputed).to_hex(),
                        v.input["payload_blake3_hex"].as_str().unwrap(),
                        "{} payload_blake3_hex",
                        v.id
                    );
                }

                let actual_valid = verify_ml_dsa_65_hex(payload_hex, sig_hex, pk_hex, ctx_hex);
                assert_eq!(
                    actual_valid, expected_valid,
                    "ML-DSA-65 verification mismatch on {}",
                    v.id
                );
                afir_checked += 1;
            }
            "TEE Collateral Decision" => {
                let pccs_ok = v.input["pccs_available"].as_bool().unwrap();
                let cache_present = v.input["cache_present"].as_bool().unwrap();
                let cache_age = v.input["cache_age_secs"].as_u64();
                let ttl = Duration::from_secs(v.input["ttl_secs"].as_u64().unwrap());
                let policy = match v.input["policy"].as_str().unwrap() {
                    "FailClosedOnStale" => CollateralPolicy::FailClosedOnStale,
                    "AllowStaleDegraded" => CollateralPolicy::AllowStaleDegraded,
                    other => panic!("unknown TEE policy: {other}"),
                };

                let now = 20_000_000_000u64;
                let net = if pccs_ok {
                    Ok(pccs_entry(now))
                } else {
                    Err("pccs offline".into())
                };
                let cache = if cache_present {
                    let age = cache_age.expect("cache_present implies cache_age_secs");
                    Some(cache_entry(now - age * 1_000_000))
                } else {
                    None
                };

                let result = select_collateral_with_policy(net, cache, ttl, now, policy);
                let expected_accepted = v.expected_output["accepted"].as_bool().unwrap();
                assert_eq!(result.is_ok(), expected_accepted, "{} accepted", v.id);

                match result {
                    Ok(decision) => {
                        let validity_name = match decision.validity {
                            CollateralValidity::Fresh => "Fresh",
                            CollateralValidity::LocalCache => "LocalCache",
                            CollateralValidity::StaleCache => "StaleCache",
                        };
                        assert_eq!(
                            Some(validity_name),
                            v.expected_output["validity"].as_str(),
                            "{} validity",
                            v.id
                        );
                        assert_eq!(
                            Some(decision.degraded),
                            v.expected_output["degraded"].as_bool(),
                            "{} degraded",
                            v.id
                        );
                        assert_eq!(None, v.expected_output["error"].as_str(), "{} error", v.id);
                    }
                    Err(err) => {
                        let err_name = match err {
                            TeeError::StaleCollateralRejected { .. } => "StaleCollateralRejected",
                            TeeError::NoCollateralAvailable { .. } => "NoCollateralAvailable",
                            other => panic!("unexpected TEE error on {}: {other:?}", v.id),
                        };
                        assert_eq!(
                            Some(err_name),
                            v.expected_output["error"].as_str(),
                            "{} error",
                            v.id
                        );
                        assert_eq!(
                            None,
                            v.expected_output["validity"].as_str(),
                            "{} validity",
                            v.id
                        );
                        assert_eq!(
                            None,
                            v.expected_output["degraded"].as_bool(),
                            "{} degraded",
                            v.id
                        );
                    }
                }
                tee_checked += 1;
            }
            "RFC-0002 Conformance" => {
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
                rfc0002_checked += 1;
            }
            other => panic!("Unknown golden vector component: {other}"),
        }
    }

    assert_eq!(blake3_checked, 2, "Expected 2 BLAKE3 vectors");
    assert_eq!(gguf_checked, 1, "Expected 1 GGUF canonicalization vector");
    assert_eq!(
        mmr_empty_checked, 1,
        "Expected 1 empty MMR vector (MMR-000)"
    );
    assert_eq!(mmr_inclusion_checked, 7, "Expected 7 MMR inclusion vectors");
    assert_eq!(
        mmr_consistency_checked, 5,
        "Expected 5 MMR consistency vectors"
    );
    assert_eq!(
        mmr_negative_checked, 4,
        "Expected 4 negative MMR tamper vectors"
    );
    assert_eq!(c2pa_checked, 2, "Expected 2 C2PA manifest parsing vectors");
    assert_eq!(afir_checked, 4, "Expected 4 AFiR ML-DSA-65 vectors");
    assert_eq!(tee_checked, 5, "Expected 5 TEE collateral decision vectors");
    assert_eq!(
        rfc0002_checked, 8,
        "Expected 8 RFC-0002 conformance vectors"
    );
    assert_eq!(
        blake3_checked
            + gguf_checked
            + mmr_empty_checked
            + mmr_inclusion_checked
            + mmr_consistency_checked
            + mmr_negative_checked
            + c2pa_checked
            + afir_checked
            + tee_checked
            + rfc0002_checked,
        39
    );
}

#[test]
fn c2pa_rejects_non_array_claim_generator_info() {
    let legacy_claim = serde_json::json!({
        "claim_generator_info": "arkhe-signer/1.0",
        "instanceID": "xmp:iid:legacy-001",
        "signature": "c2pa.signature",
        "alg": "es256"
    });
    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("native", &native), ("wasm", &wasm)];
    for (name, verifier) in verifiers {
        assert_eq!(
            verifier.canonicalize_c2pa(&legacy_claim),
            "",
            "{name} C2PA 2.3 requires claim_generator_info to be a non-empty array of objects"
        );
    }
}

#[test]
fn verify_ml_dsa_65_hex_rejects_empty_and_unregistered_fips204_contexts() {
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x5Au8; 32]);
    let pk_hex = hex::encode(pk.into_bytes());
    let payload = b"arkhe-fips204-context-enforcement-test";
    let payload_hex = hex::encode(payload);

    // Control: registered context must succeed.
    let registered_ctx = Fips204Context::AfirV2.as_bytes();
    let registered_sig = sk
        .try_sign_with_seed(&[0u8; 32], payload, registered_ctx)
        .expect("registered context signing must succeed");
    assert!(
        verify_ml_dsa_65_hex(
            &payload_hex,
            &hex::encode(registered_sig),
            &pk_hex,
            &hex::encode(registered_ctx),
        ),
        "valid signature under registered FIPS 204 context must verify"
    );

    // Negative 1: empty context ("") must be rejected even with a mathematically valid signature.
    let empty_sig = sk
        .try_sign_with_seed(&[0u8; 32], payload, b"")
        .expect("empty context signing must succeed");
    assert!(
        !verify_ml_dsa_65_hex(&payload_hex, &hex::encode(empty_sig), &pk_hex, ""),
        "verify_ml_dsa_65_hex must reject empty FIPS 204 context"
    );

    // Negative 2: unregistered context must be rejected even with a mathematically valid signature.
    let unregistered_ctx = b"unregistered-custom-context-v1";
    let unregistered_sig = sk
        .try_sign_with_seed(&[0u8; 32], payload, unregistered_ctx)
        .expect("unregistered context signing must succeed");
    assert!(
        !verify_ml_dsa_65_hex(
            &payload_hex,
            &hex::encode(unregistered_sig),
            &pk_hex,
            &hex::encode(unregistered_ctx),
        ),
        "verify_ml_dsa_65_hex must reject unregistered FIPS 204 context"
    );

    // Negative 3: overlong context (> 255 bytes) must be rejected.
    let overlong_ctx = vec![b'a'; 256];
    assert!(
        !verify_ml_dsa_65_hex(
            &payload_hex,
            &hex::encode(registered_sig),
            &pk_hex,
            &hex::encode(&overlong_ctx),
        ),
        "verify_ml_dsa_65_hex must reject FIPS 204 context longer than 255 bytes"
    );
}

#[tokio::test]
async fn wormgraph_anchors_golden_mmr_prefixes_and_verifies_consistency() {
    let vectors = load_golden_vectors();
    let mut snapshots: Vec<(usize, [u8; 32])> = Vec::new();
    let mut full_leaves: Vec<[u8; 32]> = Vec::new();

    for v in &vectors.vectors {
        if v.component == "WormGraph MMR" {
            let leaves: Vec<[u8; 32]> = v.input["leaves"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| decode_hex_32(s.as_str().unwrap()).expect("valid 32-byte leaf hex"))
                .collect();
            let root = decode_hex_32(v.expected_output["root_hash_hex"].as_str().unwrap())
                .expect("valid 32-byte root hex");
            if leaves.len() > full_leaves.len() {
                full_leaves = leaves;
            }
            snapshots.push((v.input["leaves"].as_array().unwrap().len(), root));
        }
    }

    let mut mmr = Mmr::new();
    for leaf in &full_leaves {
        mmr.append(*leaf);
    }
    let final_root = mmr.root();

    let graph = WormGraph::new();
    let mut previous_record: Option<Digest32> = None;

    for &(old_size, old_root) in &snapshots {
        let proof = mmr
            .generate_consistency_proof(old_size)
            .expect("consistency proof for golden prefix");
        assert!(
            verify_consistency_proof(&old_root, &final_root, &proof),
            "offline consistency proof failed for golden prefix size={old_size}"
        );

        let record_hash = Digest32::blake3(b"quadratic-agi:golden-mmr-prefix:v1\0", &old_root);
        let envelope = EvidenceEnvelope {
            record_hash,
            kind: format!("golden-mmr-prefix:{old_size}"),
            subject: Digest32(final_root),
            payload_digest: Digest32(old_root),
            policy_digest: None,
            causal_parents: previous_record.into_iter().collect(),
        };

        let committed = graph.append_verified(envelope.clone()).await.unwrap();
        assert_eq!(committed, record_hash);
        let loaded = graph
            .get(record_hash)
            .await
            .unwrap()
            .expect("anchored golden prefix must be readable from canonical WormGraph");
        assert_eq!(loaded, envelope);
        previous_record = Some(record_hash);
    }
}
