use std::fs;
use std::path::PathBuf;
use std::process::Command;

use arkhe_core::contracts::{to_vec_canonical, ContentHash};
use arkhe_mmr::{verify_inclusion_proof, InclusionProof, Mmr, PROFILE_ID};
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
        let mut mmr = Mmr::new();
        for leaf_hex in leaves {
            mmr.append(decode_hex_32(leaf_hex));
        }
        let root = hex::encode(mmr.root());
        let proof = mmr
            .generate_proof(index)
            .expect("valid target_index for golden vector");
        (root, proof.hashes_hex(), proof.directions)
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

struct WasmVerifier {
    wasm_module_path: PathBuf,
}

impl WasmVerifier {
    fn new() -> Self {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let wasm_module_path = manifest_dir
            .join("../../../arkhe-agi-p2p/packages/mcp-server/wasm/arkhe_mmr.js")
            .canonicalize()
            .expect("compiled arkhe_mmr WASM Node package must exist");
        Self { wasm_module_path }
    }
}

#[derive(Deserialize)]
struct WasmRootAndProof {
    root_hash_hex: String,
    inclusion_proof_hashes: Vec<String>,
    inclusion_proof_directions: Vec<String>,
}

impl ArkheVerifier for WasmVerifier {
    fn blake3_hash(&self, _data: &[u8]) -> String {
        String::new()
    }
    fn canonicalize_gguf(&self, _metadata: &serde_json::Value) -> String {
        String::new()
    }
    fn mmr_root(&self, leaves: &[String], index: usize) -> (String, Vec<String>, Vec<String>) {
        let leaves_json = serde_json::to_string(leaves).expect("serialize leaves");
        let script = r#"
const wasm = require(process.argv[1]);
const res = wasm.mmr_root_and_proof_json(process.argv[2], Number(process.argv[3]));
process.stdout.write(res);
"#;
        let output = Command::new("node")
            .arg("-e")
            .arg(script)
            .arg(&self.wasm_module_path)
            .arg(&leaves_json)
            .arg(index.to_string())
            .output()
            .expect("node must be available to execute arkhe_mmr WASM verifier");
        assert!(
            output.status.success(),
            "WASM mmr_root_and_proof_json failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let parsed: WasmRootAndProof = serde_json::from_slice(&output.stdout)
            .expect("valid JSON output from WASM mmr_root_and_proof_json");
        (
            parsed.root_hash_hex,
            parsed.inclusion_proof_hashes,
            parsed.inclusion_proof_directions,
        )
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
        let proof_json = serde_json::json!({
            "profile": PROFILE_ID,
            "leaf_index": leaf_index,
            "total_leaves": total_leaves,
            "hashes": hashes,
            "directions": directions,
        })
        .to_string();
        let script = r#"
const wasm = require(process.argv[1]);
const ok = wasm.verify_inclusion_proof_json(process.argv[2], process.argv[3], process.argv[4]);
process.stdout.write(ok ? "true" : "false");
"#;
        let output = Command::new("node")
            .arg("-e")
            .arg(script)
            .arg(&self.wasm_module_path)
            .arg(leaf_hex)
            .arg(&proof_json)
            .arg(expected_root_hex)
            .output()
            .expect("node must be available to execute arkhe_mmr WASM verifier");
        assert!(
            output.status.success(),
            "WASM verify_inclusion_proof_json failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim() == "true"
    }
    fn canonicalize_c2pa(&self, _claim: &serde_json::Value) -> String {
        String::new()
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
    let wasm = WasmVerifier::new();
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
                let (wasm_root, wasm_hashes, wasm_dirs) = wasm.mmr_root(&leaves, index);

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

                assert_eq!(
                    native_root, expected_root,
                    "Native root mismatch on {}",
                    v.id
                );
                assert_eq!(
                    native_hashes, expected_hashes,
                    "Native hashes mismatch on {}",
                    v.id
                );
                assert_eq!(
                    native_dirs, expected_dirs,
                    "Native dirs mismatch on {}",
                    v.id
                );
                assert_eq!(wasm_root, expected_root, "WASM root mismatch on {}", v.id);
                assert_eq!(
                    wasm_hashes, expected_hashes,
                    "WASM hashes mismatch on {}",
                    v.id
                );
                assert_eq!(wasm_dirs, expected_dirs, "WASM dirs mismatch on {}", v.id);

                // Verify inclusion proof on both Native and WASM
                assert!(
                    native.verify_mmr_proof(
                        &leaves[index],
                        index,
                        leaves.len(),
                        &native_hashes,
                        &native_dirs,
                        expected_root,
                    ),
                    "Native verification failed on {}",
                    v.id
                );
                assert!(
                    wasm.verify_mmr_proof(
                        &leaves[index],
                        index,
                        leaves.len(),
                        &wasm_hashes,
                        &wasm_dirs,
                        expected_root,
                    ),
                    "WASM verification failed on {}",
                    v.id
                );

                // Tampered leaf must be rejected on both Native and WASM
                let mut tampered_leaf_bytes = decode_hex_32(&leaves[index]);
                tampered_leaf_bytes[31] ^= 0xFF;
                let tampered_leaf_hex = hex::encode(tampered_leaf_bytes);
                assert!(
                    !native.verify_mmr_proof(
                        &tampered_leaf_hex,
                        index,
                        leaves.len(),
                        &native_hashes,
                        &native_dirs,
                        expected_root,
                    ),
                    "Native verifier accepted tampered leaf on {}",
                    v.id
                );
                assert!(
                    !wasm.verify_mmr_proof(
                        &tampered_leaf_hex,
                        index,
                        leaves.len(),
                        &wasm_hashes,
                        &wasm_dirs,
                        expected_root,
                    ),
                    "WASM verifier accepted tampered leaf on {}",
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
