use std::fs;
use std::path::PathBuf;

use arkhe_core::contracts::{to_vec_canonical, ContentHash};
use arkhe_mmr::{verify_inclusion_proof, InclusionProof, PROFILE_ID};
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

    fn leaf_hash(leaf_data: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(1 + leaf_data.len());
        buf.push(0x00);
        buf.extend_from_slice(leaf_data);
        ContentHash::blake3(&buf).0
    }

    fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(1 + 32 + 32);
        buf.push(0x01);
        buf.extend_from_slice(left);
        buf.extend_from_slice(right);
        ContentHash::blake3(&buf).0
    }

    fn bag_hash(size: u64, right_peak: &[u8; 32], left_acc: &[u8; 32]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(1 + 8 + 32 + 32);
        buf.push(0x02);
        buf.extend_from_slice(&size.to_le_bytes());
        buf.extend_from_slice(right_peak);
        buf.extend_from_slice(left_acc);
        ContentHash::blake3(&buf).0
    }

    fn peaks_layout(n: usize) -> Vec<(usize, usize)> {
        let mut peaks = Vec::new();
        if n == 0 {
            return peaks;
        }
        let mut p = 1usize;
        while p <= n {
            p *= 2;
        }
        p /= 2;

        let mut current_idx = 0usize;
        let mut rem = n;
        while p > 0 {
            if rem >= p {
                peaks.push((current_idx, p));
                current_idx += p;
                rem -= p;
            }
            p /= 2;
        }
        peaks
    }

    fn peak_hashes(leaves: &[String], layout: &[(usize, usize)]) -> Vec<[u8; 32]> {
        let mut out = Vec::with_capacity(layout.len());
        for &(start_idx, size) in layout {
            let mut level: Vec<[u8; 32]> = (start_idx..start_idx + size)
                .map(|i| {
                    let raw = hex::decode(&leaves[i]).expect("valid leaf hex");
                    Self::leaf_hash(&raw)
                })
                .collect();
            while level.len() > 1 {
                let mut next = Vec::with_capacity(level.len() / 2);
                for pair in level.as_chunks::<2>().0 {
                    next.push(Self::node_hash(&pair[0], &pair[1]));
                }
                level = next;
            }
            out.push(level[0]);
        }
        out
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
        let n = leaves.len();
        let layout = Self::peaks_layout(n);
        let peaks = Self::peak_hashes(leaves, &layout);

        let root = if peaks.is_empty() {
            ContentHash::blake3(b"").0
        } else if peaks.len() == 1 {
            peaks[0]
        } else {
            let mut acc = *peaks.last().unwrap();
            for peak in peaks[..peaks.len() - 1].iter().rev() {
                acc = Self::bag_hash(n as u64, &acc, peak);
            }
            acc
        };

        let (target_peak_idx, &(target_start, target_size)) = layout
            .iter()
            .enumerate()
            .find(|&(_, &(start, size))| index >= start && index < start + size)
            .expect("target_index out of bounds");

        let mut proof_hashes = Vec::new();
        let mut proof_directions = Vec::new();

        let mut level: Vec<[u8; 32]> = (target_start..target_start + target_size)
            .map(|i| {
                let raw = hex::decode(&leaves[i]).expect("valid leaf hex");
                Self::leaf_hash(&raw)
            })
            .collect();
        let mut current_pos = index - target_start;

        while level.len() > 1 {
            let sibling_pos = current_pos ^ 1;
            proof_hashes.push(hex::encode(level[sibling_pos]));
            if current_pos.is_multiple_of(2) {
                proof_directions.push("right".to_string());
            } else {
                proof_directions.push("left".to_string());
            }

            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.as_chunks::<2>().0 {
                next.push(Self::node_hash(&pair[0], &pair[1]));
            }
            level = next;
            current_pos /= 2;
        }

        for (i, peak) in peaks.iter().enumerate() {
            if i != target_peak_idx {
                proof_hashes.push(hex::encode(peak));
                proof_directions.push(format!("bag_peak_{i}"));
            }
        }

        (hex::encode(root), proof_hashes, proof_directions)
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
        let root = decode_hex_32(expected_root_hex);
        let proof = InclusionProof {
            profile: PROFILE_ID.to_string(),
            leaf_index: leaf_index as u64,
            total_leaves: total_leaves as u64,
            hashes: hashes.iter().map(|h| decode_hex_32(h)).collect(),
            directions: directions.to_vec(),
        };
        verify_inclusion_proof(&leaf, &proof, &root)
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
        !json_data.is_empty(),
        "golden_vectors.json must not be empty"
    );
    serde_json::from_str(&json_data).expect("Failed to parse golden_vectors.json")
}

#[test]
fn run_golden_vectors() {
    let vectors = load_golden_vectors();
    assert!(
        !vectors.vectors.is_empty(),
        "golden_vectors.json must contain at least one vector"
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
                        &native_hashes,
                        &native_dirs,
                        expected_root,
                    ),
                    "Native MMR proof verification failed on {}",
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
