use std::fs;
use std::path::PathBuf;

use arkhe_core::contracts::{to_vec_canonical, ContentHash, MMRProfile};
use arkhe_mmr::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    PROFILE_ID,
};
use arkhe_wormgraph::WormGraph;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as PqcVerifier};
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
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

fn verify_ml_dsa_65_hex(
    payload_hex: &str,
    sig_hex: &str,
    pk_hex: &str,
    ctx_hex: &str,
) -> bool {
    let Ok(payload) = hex::decode(payload_hex) else {
        return false;
    };
    let Ok(ctx) = hex::decode(ctx_hex) else {
        return false;
    };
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

/// Native Rust verifier backed by `arkhe-mmr`, `arkhe-wormgraph`, and `arkhe-core`.
struct NativeVerifier;

impl NativeVerifier {
    fn new() -> Self {
        Self
    }

    fn compute_mmr_profile_root(leaves: &[[u8; 32]]) -> ContentHash {
        let n = leaves.len();
        if n == 0 {
            return MMRProfile::bag_peaks(0, &[]);
        }

        let mut p = 1usize;
        while p <= n {
            p *= 2;
        }
        p /= 2;

        let mut current_idx = 0usize;
        let mut rem = n;
        let mut peaks = Vec::new();
        while p > 0 {
            if rem >= p {
                let mut level: Vec<ContentHash> = leaves[current_idx..current_idx + p]
                    .iter()
                    .map(|leaf| MMRProfile::hash_leaf(leaf))
                    .collect();
                while level.len() > 1 {
                    let mut next = Vec::with_capacity(level.len() / 2);
                    for pair in level.chunks_exact(2) {
                        next.push(MMRProfile::hash_parent(&pair[0], &pair[1]));
                    }
                    level = next;
                }
                peaks.push(level[0]);
                current_idx += p;
                rem -= p;
            }
            p /= 2;
        }

        MMRProfile::bag_peaks(n as u64, &peaks)
    }
}

impl ArkheVerifier for NativeVerifier {
    fn blake3_hash(&self, data: &[u8]) -> String {
        hex::encode(ContentHash::blake3(data).0)
    }

    fn canonicalize_gguf(&self, metadata: &serde_json::Value) -> String {
        let cbor = to_vec_canonical(metadata).expect("GGUF metadata must be valid AKG-CBOR-v1");
        hex::encode(cbor)
    }

    fn mmr_root_only(&self, leaves: &[String]) -> String {
        let mut mmr = Mmr::new();
        for leaf in leaves {
            mmr.append(decode_hex_32(leaf).expect("valid 32-byte leaf hex"));
        }
        hex::encode(mmr.root())
    }

    fn mmr_root(&self, leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>) {
        let decoded_leaves: Vec<[u8; 32]> = leaves
            .iter()
            .map(|s| decode_hex_32(s).expect("valid 32-byte leaf hex"))
            .collect();

        let mut graph = WormGraph::new();
        for leaf in &decoded_leaves {
            graph.append_leaf(*leaf);
        }

        let root = graph.root();
        let profile_root = Self::compute_mmr_profile_root(&decoded_leaves);
        assert_eq!(
            root, profile_root.0,
            "arkhe-core MMRProfile root diverged from WormGraph AKG-MMR-v2 root"
        );

        let proof = graph
            .generate_proof(index)
            .expect("target_index must be in bounds for WormGraph MMR");

        (hex::encode(root), proof.hashes_hex(), proof.directions)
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
        let Some(root) = decode_hex_32(expected_root_hex) else {
            return false;
        };
        let mut decoded_hashes = Vec::with_capacity(hashes.len());
        for h in hashes {
            let Some(arr) = decode_hex_32(h) else {
                return false;
            };
            decoded_hashes.push(arr);
        }
        let proof = InclusionProof {
            profile: profile.to_string(),
            leaf_index,
            total_leaves,
            hashes: decoded_hashes,
            directions: directions.to_vec(),
        };
        verify_inclusion_proof(&leaf, &proof, &root)
    }

    fn mmr_consistency(
        &self,
        leaves: &[String],
        old_size: usize,
    ) -> (String, String, Vec<String>, Vec<String>, Vec<String>) {
        let decoded: Vec<[u8; 32]> = leaves
            .iter()
            .map(|s| decode_hex_32(s).expect("valid 32-byte leaf hex"))
            .collect();
        let mut old_mmr = Mmr::new();
        for leaf in &decoded[..old_size] {
            old_mmr.append(*leaf);
        }
        let mut new_mmr = Mmr::new();
        for leaf in &decoded {
            new_mmr.append(*leaf);
        }
        let proof = new_mmr
            .generate_consistency_proof(old_size)
            .expect("consistency proof");
        (
            hex::encode(old_mmr.root()),
            hex::encode(new_mmr.root()),
            proof.old_peaks.iter().map(hex::encode).collect(),
            proof.right_siblings.iter().map(hex::encode).collect(),
            proof.new_peaks.iter().map(hex::encode).collect(),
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
        let decode_all = |items: &[String]| -> Option<Vec<[u8; 32]>> {
            items.iter().map(|s| decode_hex_32(s)).collect()
        };
        let (Some(old_peaks), Some(right_siblings), Some(new_peaks)) = (
            decode_all(old_peaks),
            decode_all(right_siblings),
            decode_all(new_peaks),
        ) else {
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
        match to_vec_canonical(claim) {
            Ok(cbor) => hex::encode(cbor),
            Err(_) => String::new(),
        }
    }
}

/// Real WASM verifier backed by `arkhe_mmr::wasm` JSON-boundary entrypoints.
struct WasmVerifier;

impl WasmVerifier {
    fn new() -> Self {
        Self
    }
}

impl ArkheVerifier for WasmVerifier {
    fn blake3_hash(&self, data: &[u8]) -> String {
        hex::encode(ContentHash::blake3(data).0)
    }

    fn canonicalize_gguf(&self, metadata: &serde_json::Value) -> String {
        let cbor = to_vec_canonical(metadata).expect("GGUF metadata must be valid AKG-CBOR-v1");
        hex::encode(cbor)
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
        .unwrap_or_else(|e| panic!("Failed to read golden_vectors.json at {:?}: {}", path, e));
    assert!(
        !json_data.trim().is_empty(),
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

/// Avalia a política de decisão de colateral TEE conforme a invariante TEE-03
/// e o padrão fail-closed em `StaleCache`.
fn evaluate_tee_collateral_decision(
    pccs_available: bool,
    cache_present: bool,
    cache_age_secs: Option<u64>,
    ttl_secs: u64,
    policy: &str,
) -> (bool, Option<&'static str>, Option<bool>, Option<&'static str>) {
    if pccs_available {
        return (true, Some("Fresh"), Some(false), None);
    }
    if !cache_present {
        return (false, None, None, Some("NoCollateralAvailable"));
    }
    let age = cache_age_secs.expect("cache_present implies cache_age_secs");
    if age <= ttl_secs {
        // TEE-03: cache local nunca é Fresh e sempre é degradado.
        return (true, Some("LocalCache"), Some(true), None);
    }
    match policy {
        "FailClosedOnStale" => (false, None, None, Some("StaleCollateralRejected")),
        "AllowStaleDegraded" => (true, Some("StaleCache"), Some(true), None),
        other => panic!("unknown TEE policy: {other}"),
    }
}

#[test]
fn run_golden_vectors_native_and_wasm() {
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

    let mut mmr_empty_checked = 0usize;
    let mut mmr_inclusion_checked = 0usize;
    let mut mmr_consistency_checked = 0usize;
    let mut mmr_negative_checked = 0usize;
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
                    arkhe_core::canonical::decode(&cbor_bytes)
                        .expect("GGUF canonical CBOR must decode under AKG-CBOR-v1");
                    assert_eq!(
                        verifier.blake3_hash(&cbor_bytes),
                        expected_hash,
                        "{name} GGUF canonical hash failed on {}",
                        v.id
                    );
                }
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
                    let mut tampered_leaf = decode_hex_32(&leaves[index]).unwrap();
                    tampered_leaf[0] ^= 0x01;
                    assert!(
                        !verifier.verify_mmr_proof(
                            profile,
                            &hex::encode(tampered_leaf),
                            index as u64,
                            leaves.len() as u64,
                            &actual_hashes,
                            &actual_dirs,
                            &actual_root,
                        ),
                        "{name} accepted tampered leaf on {}",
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
                        arkhe_core::canonical::decode(&claim_bytes)
                            .expect("C2PA canonical CBOR must decode under AKG-CBOR-v1");
                        assert_eq!(
                            verifier.blake3_hash(&claim_bytes),
                            expected_hash,
                            "{name} C2PA hash failed on {}",
                            v.id
                        );
                    }
                }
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
                    recomputed.extend_from_slice(
                        &to_vec_canonical(receipt).expect("canonical AFiR CBOR"),
                    );
                    assert_eq!(hex::encode(&recomputed), payload_hex, "{} payload", v.id);
                    assert_eq!(
                        native.blake3_hash(&recomputed),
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
                let pccs = v.input["pccs_available"].as_bool().unwrap();
                let cache_present = v.input["cache_present"].as_bool().unwrap();
                let cache_age = v.input["cache_age_secs"].as_u64();
                let ttl_secs = v.input["ttl_secs"].as_u64().unwrap();
                let policy = v.input["policy"].as_str().unwrap();

                let (accepted, validity, degraded, error) = evaluate_tee_collateral_decision(
                    pccs,
                    cache_present,
                    cache_age,
                    ttl_secs,
                    policy,
                );
                assert_eq!(
                    accepted,
                    v.expected_output["accepted"].as_bool().unwrap(),
                    "{} accepted",
                    v.id
                );
                assert_eq!(
                    validity,
                    v.expected_output["validity"].as_str(),
                    "{} validity",
                    v.id
                );
                assert_eq!(
                    degraded,
                    v.expected_output["degraded"].as_bool(),
                    "{} degraded",
                    v.id
                );
                assert_eq!(
                    error,
                    v.expected_output["error"].as_str(),
                    "{} error",
                    v.id
                );
                // TEE-03 invariant check: non-PCCS collateral is never Fresh.
                if !pccs && accepted {
                    assert_ne!(validity, Some("Fresh"));
                    assert_eq!(degraded, Some(true));
                }
                tee_checked += 1;
            }
            "RFC-0002 Conformance" => {
                let case = v.input["case"].as_str().unwrap();
                match case {
                    "DOM-001" => {
                        let sample_body =
                            hex::decode(v.input["sample_body_cbor_hex"].as_str().unwrap()).unwrap();
                        let separators = v.expected_output["separators"].as_object().unwrap();
                        assert_eq!(separators.len(), 8);
                        for (name, spec) in separators {
                            let raw = hex::decode(spec["hex"].as_str().unwrap()).unwrap();
                            assert_eq!(
                                raw.len() as u64,
                                spec["byte_len"].as_u64().unwrap(),
                                "domain {name} len"
                            );
                            let mut combined = raw;
                            combined.extend_from_slice(&sample_body);
                            assert_eq!(
                                native.blake3_hash(&combined),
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
                        let same = v.input["author"] == v.input["verifier"];
                        let decision = if same { "REJECTED" } else { "VALID" };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C07" => {
                        let verified_at = v.input["verified_at"].as_u64().unwrap();
                        let max_age = v.input["max_age_secs"].as_u64().unwrap();
                        let now = v.input["now"].as_u64().unwrap();
                        let decision = if now > verified_at + max_age {
                            "INSUFFICIENT"
                        } else {
                            "SUFFICIENT"
                        };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C16" => {
                        let env = v.input["environment"].as_str().unwrap();
                        let cls = v.input["evidence_class"].as_str().unwrap();
                        let decision = if env == "production" && cls == "bootstrap" {
                            "REJECTED"
                        } else {
                            "ALLOWED"
                        };
                        assert_eq!(decision, v.expected_output["decision"].as_str().unwrap());
                    }
                    "C20" => {
                        let records = v.input["records"].as_array().unwrap();
                        let has_certified = records.iter().any(|r| {
                            r["status"] == "CERTIFIED" && r["signature_valid"] == true
                        });
                        let has_falsified = records.iter().any(|r| {
                            r["status"] == "FALSIFIED" && r["signature_valid"] == true
                        });
                        let has_rule = !v.input["resolution_rule"].is_null();
                        let decision = if has_certified && has_falsified && !has_rule {
                            "DISPUTED"
                        } else {
                            "RESOLVED"
                        };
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
                        assert_eq!(
                            "CERTIFIED",
                            v.expected_output["decision"].as_str().unwrap()
                        );
                    }
                    other => panic!("unknown RFC-0002 case: {other}"),
                }
                rfc0002_checked += 1;
            }
            _ => panic!("Unknown component: {}", v.component),
        }
    }

    assert_eq!(mmr_empty_checked, 1, "Expected 1 empty MMR vector (MMR-000)");
    assert_eq!(mmr_inclusion_checked, 7, "Expected 7 MMR inclusion vectors");
    assert_eq!(
        mmr_consistency_checked, 5,
        "Expected 5 MMR consistency vectors"
    );
    assert_eq!(
        mmr_negative_checked, 4,
        "Expected 4 negative MMR tamper vectors"
    );
    assert_eq!(afir_checked, 4, "Expected 4 AFiR ML-DSA-65 vectors");
    assert_eq!(tee_checked, 5, "Expected 5 TEE collateral decision vectors");
    assert_eq!(rfc0002_checked, 8, "Expected 8 RFC-0002 conformance vectors");
}

#[test]
fn c2pa_rejects_non_array_claim_generator_info() {
    let native = NativeVerifier::new();
    let legacy_claim = serde_json::json!({
        "claim_generator_info": "Arkhe/1.0",
        "instanceID": "urn:uuid:dummy",
        "signature": "sig_dummy",
        "alg": "sha256"
    });
    assert_eq!(
        native.canonicalize_c2pa(&legacy_claim),
        "",
        "C2PA 2.3 requires claim_generator_info to be a non-empty array of objects"
    );
}

#[test]
fn wormgraph_consistency_proofs_across_golden_vector_prefixes() {
    let vectors = load_golden_vectors();
    let mut snapshots: Vec<(usize, [u8; 32])> = Vec::new();
    let mut full_leaves: Vec<[u8; 32]> = Vec::new();

    for v in &vectors.vectors {
        if v.component == "WormGraph MMR" {
            let leaves: Vec<[u8; 32]> = v.input["leaves"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| decode_hex_32(s.as_str().unwrap()).unwrap())
                .collect();
            let root = decode_hex_32(v.expected_output["root_hash_hex"].as_str().unwrap()).unwrap();
            if leaves.len() > full_leaves.len() {
                full_leaves = leaves.clone();
            }
            snapshots.push((leaves.len(), root));
        }
    }

    let mut graph = WormGraph::new();
    for leaf in &full_leaves {
        graph.append_leaf(*leaf);
    }
    let final_root = graph.root();

    for &(old_size, old_root) in &snapshots {
        let proof = graph
            .generate_consistency_proof(old_size)
            .expect("consistency proof for golden prefix");
        assert!(
            WormGraph::verify_consistency(&old_root, &final_root, &proof),
            "offline consistency proof failed for golden prefix size={old_size}"
        );
    }
}
