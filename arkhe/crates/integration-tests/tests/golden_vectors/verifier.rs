//! Módulo interno compartilhado de verificadores (`NativeVerifier` e `WasmVerifier`)
//! e carregador de `tests/golden_vectors.json` para as categorias de teste golden.

use std::fs;
use std::path::PathBuf;

use arkhe_core::canonical::encode_value;
use arkhe_core::Digest32;
use arkhe_mmr::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    PROFILE_ID,
};
use arkhe_verify_primitives::Fips204Context;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as PqcVerifier};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct GoldenVector {
    pub id: String,
    pub component: String,
    pub normative_source: String,
    pub description: String,
    pub input: serde_json::Value,
    pub expected_output: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GoldenVectorSet {
    #[serde(rename = "$schema")]
    pub schema: Option<String>,
    pub version: String,
    pub generated_by: String,
    pub vectors: Vec<GoldenVector>,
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

pub fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str).ok()?;
    bytes.try_into().ok()
}

pub fn verify_ml_dsa_65_hex(payload_hex: &str, sig_hex: &str, pk_hex: &str, ctx_hex: &str) -> bool {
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

/// Verificador Rust nativo apoiado nos crates canônicos `arkhe-core` e `arkhe-mmr`.
pub struct NativeVerifier;

impl NativeVerifier {
    pub fn new() -> Self {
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

/// Verificador de fronteira WASM apoiado nos pontos de entrada JSON de `arkhe_mmr::wasm`.
pub struct WasmVerifier;

impl WasmVerifier {
    pub fn new() -> Self {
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

pub fn load_golden_vectors() -> GoldenVectorSet {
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

pub fn json_str_array(val: &serde_json::Value) -> Vec<String> {
    val.as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect()
}
