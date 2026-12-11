use std::fs;
use std::path::PathBuf;

use arkhe_core::contracts::{to_vec_canonical, ContentHash, MMRProfile};
use arkhe_mmr::{InclusionProof, PROFILE_ID};
use arkhe_wormgraph::WormGraph;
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
    version: String,
    generated_by: String,
    vectors: Vec<GoldenVector>,
}

pub trait ArkheVerifier {
    fn blake3_hash(&self, data: &[u8]) -> String;
    fn canonicalize_gguf(&self, metadata: &serde_json::Value) -> String;
    fn mmr_root(&self, leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>);
    fn verify_mmr_proof(
        &self,
        leaf_hex: &str,
        leaf_index: usize,
        total_leaves: usize,
        hashes: &[String],
        directions: &[String],
        expected_root_hex: &str,
    ) -> bool;
    fn canonicalize_c2pa(&self, claim: &serde_json::Value) -> String;
}

fn decode_hex_32(hex_str: &str) -> [u8; 32] {
    let bytes = hex::decode(hex_str).expect("valid hex");
    assert_eq!(bytes.len(), 32, "expected 32-byte hex digest");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    arr
}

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

    fn mmr_root(&self, leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>) {
        let decoded_leaves: Vec<[u8; 32]> = leaves.iter().map(|s| decode_hex_32(s)).collect();

        let mut graph = WormGraph::new();
        for leaf in &decoded_leaves {
            graph.append_leaf(*leaf);
        }

        let root = graph.root();
        let profile_root = Self::compute_mmr_profile_root(&decoded_leaves);
        assert_eq!(
            root, profile_root.0,
            "arkhe-core MMRProfile root diverged from WormGraph AKG-MMR-v1 root"
        );

        let proof = graph
            .generate_proof(index)
            .expect("target_index must be in bounds for WormGraph MMR");

        (hex::encode(root), proof.hashes_hex(), proof.directions)
    }

    fn verify_mmr_proof(
        &self,
        leaf_hex: &str,
        leaf_index: usize,
        total_leaves: usize,
        hashes: &[String],
        directions: &[String],
        expected_root_hex: &str,
    ) -> bool {
        let leaf = decode_hex_32(leaf_hex);
        let expected_root = decode_hex_32(expected_root_hex);
        let proof = InclusionProof {
            profile: PROFILE_ID.to_string(),
            leaf_index: leaf_index as u64,
            total_leaves: total_leaves as u64,
            hashes: hashes.iter().map(|h| decode_hex_32(h)).collect(),
            directions: directions.to_vec(),
        };
        WormGraph::verify_proof(&leaf, &proof, &expected_root)
    }

    fn canonicalize_c2pa(&self, claim: &serde_json::Value) -> String {
        const REQUIRED_FIELDS: [&str; 4] =
            ["claim_generator_info", "instanceID", "signature", "alg"];
        let Some(obj) = claim.as_object() else {
            return String::new();
        };
        let has_all_required = REQUIRED_FIELDS.iter().all(|field| {
            obj.get(*field)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty())
        });
        if !has_all_required {
            return String::new();
        }
        match to_vec_canonical(claim) {
            Ok(cbor) => hex::encode(cbor),
            Err(_) => String::new(),
        }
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

#[test]
fn run_golden_vectors() {
    let vectors = load_golden_vectors();
    assert_eq!(
        vectors.vectors.len(),
        10,
        "golden_vectors.json must contain all 10 normative vectors"
    );

    let native = NativeVerifier::new();
    let mut mmr_vectors_checked = 0usize;

    for v in &vectors.vectors {
        match v.component.as_str() {
            "BLAKE3" => {
                let data_hex = v.input["data_hex"].as_str().unwrap();
                let data = hex::decode(data_hex).unwrap();
                let expected = v.expected_output["hash_hex"].as_str().unwrap();
                assert_eq!(
                    native.blake3_hash(&data),
                    expected,
                    "BLAKE3 failed on {}",
                    v.id
                );
            }
            "GGUF Canonicalization" => {
                let expected_cbor = v.expected_output["canonical_cbor_hex"].as_str().unwrap();
                let expected_hash = v.expected_output["canonical_hash_hex"].as_str().unwrap();
                let actual_cbor = native.canonicalize_gguf(&v.input["metadata"]);
                assert_eq!(
                    actual_cbor, expected_cbor,
                    "GGUF canonical CBOR failed on {}",
                    v.id
                );
                let cbor_bytes = hex::decode(&actual_cbor).unwrap();
                arkhe_core::canonical::decode(&cbor_bytes)
                    .expect("GGUF canonical CBOR must decode under AKG-CBOR-v1");
                assert_eq!(
                    native.blake3_hash(&cbor_bytes),
                    expected_hash,
                    "GGUF canonical hash failed on {}",
                    v.id
                );
            }
            "WormGraph MMR" => {
                let leaves: Vec<String> = v.input["leaves"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().to_string())
                    .collect();
                let index = v.input["target_index"].as_u64().unwrap() as usize;

                let (native_root, native_hashes, native_dirs) = native.mmr_root(&leaves, index);

                let expected_root = v.expected_output["root_hash_hex"].as_str().unwrap();
                let expected_hashes: Vec<String> = v.expected_output["inclusion_proof_hashes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().to_string())
                    .collect();
                let expected_dirs: Vec<String> = v.expected_output["inclusion_proof_directions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().to_string())
                    .collect();

                assert_eq!(native_root, expected_root, "MMR root failed on {}", v.id);
                assert_eq!(
                    native_hashes, expected_hashes,
                    "MMR proof hashes failed on {}",
                    v.id
                );
                assert_eq!(
                    native_dirs, expected_dirs,
                    "MMR proof directions failed on {}",
                    v.id
                );
                assert!(
                    native.verify_mmr_proof(
                        &leaves[index],
                        index,
                        leaves.len(),
                        &expected_hashes,
                        &expected_dirs,
                        expected_root,
                    ),
                    "MMR inclusion proof verification failed on {}",
                    v.id
                );

                // Negative check: mutated leaf must fail closed.
                let mut tampered_leaf = decode_hex_32(&leaves[index]);
                tampered_leaf[0] ^= 0x01;
                assert!(
                    !native.verify_mmr_proof(
                        &hex::encode(tampered_leaf),
                        index,
                        leaves.len(),
                        &expected_hashes,
                        &expected_dirs,
                        expected_root,
                    ),
                    "Tampered leaf was accepted on {}",
                    v.id
                );

                mmr_vectors_checked += 1;
            }
            "C2PA Manifest Parsing" => {
                let expected = v.expected_output["canonical_cbor_hex"]
                    .as_str()
                    .unwrap_or("");
                let expected_hash = v.expected_output["claim_hash_hex"].as_str().unwrap_or("");
                let native_result = native.canonicalize_c2pa(&v.input["claim_json"]);

                if v.id == "C2PA-NEG-001" {
                    assert_eq!(
                        native_result, "",
                        "Native C2PA negative test failed on {}",
                        v.id
                    );
                } else {
                    assert_eq!(native_result, expected, "Native C2PA failed on {}", v.id);
                    let claim_bytes = hex::decode(&native_result).unwrap();
                    arkhe_core::canonical::decode(&claim_bytes)
                        .expect("C2PA canonical CBOR must decode under AKG-CBOR-v1");
                    assert_eq!(
                        native.blake3_hash(&claim_bytes),
                        expected_hash,
                        "Native C2PA hash failed on {}",
                        v.id
                    );
                }
            }
            _ => panic!("Unknown component: {}", v.component),
        }
    }

    assert_eq!(
        mmr_vectors_checked, 5,
        "Expected 5 MMR golden vectors (MMR-001..MMR-007)"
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
                .map(|s| decode_hex_32(s.as_str().unwrap()))
                .collect();
            let root = decode_hex_32(v.expected_output["root_hash_hex"].as_str().unwrap());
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
            WormGraph::verify_consistency_proof(&old_root, &final_root, &proof),
            "offline consistency proof failed for golden prefix size={old_size}"
        );
    }
}
