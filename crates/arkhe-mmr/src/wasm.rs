use crate::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    PROFILE_ID,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct RootAndProofOutput {
    profile: String,
    root_hash_hex: String,
    inclusion_proof_hashes: Vec<String>,
    inclusion_proof_directions: Vec<String>,
}

#[derive(Serialize)]
struct ConsistencyProofOutput {
    profile: String,
    old_size: u64,
    new_size: u64,
    old_root_hex: String,
    new_root_hex: String,
    old_peaks: Vec<String>,
    right_siblings: Vec<String>,
    new_peaks: Vec<String>,
}

#[derive(Deserialize)]
struct ProofJsonInput {
    profile: Option<String>,
    leaf_index: u64,
    total_leaves: u64,
    #[serde(alias = "inclusion_proof_hashes", alias = "siblings")]
    hashes: Vec<serde_json::Value>,
    #[serde(alias = "inclusion_proof_directions")]
    directions: Vec<String>,
}

#[derive(Deserialize)]
struct ConsistencyProofJsonInput {
    profile: Option<String>,
    old_size: u64,
    new_size: u64,
    old_peaks: Vec<serde_json::Value>,
    right_siblings: Vec<serde_json::Value>,
    new_peaks: Vec<serde_json::Value>,
}

fn parse_hash_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("expected 32-byte hash, got {} bytes", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn parse_hash_value(val: &serde_json::Value) -> Result<[u8; 32], String> {
    if let Some(s) = val.as_str() {
        return parse_hash_hex(s);
    }
    if let Some(arr) = val.as_array() {
        if arr.len() != 32 {
            return Err(format!("expected 32-byte array, got {}", arr.len()));
        }
        let mut out = [0u8; 32];
        for (i, item) in arr.iter().enumerate() {
            let byte = item
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| "invalid byte value in hash array".to_string())?;
            out[i] = byte;
        }
        return Ok(out);
    }
    Err("hash must be a 64-char hex string or 32-byte array".to_string())
}

fn parse_hash_vec(values: &[serde_json::Value]) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        out.push(parse_hash_value(v)?);
    }
    Ok(out)
}

/// Computes the `AKG-MMR-v2` root hash from a JSON array of 64-char hex leaf strings.
#[wasm_bindgen]
pub fn compute_mmr_root_json(leaves_hex_json: &str) -> Result<String, String> {
    let leaves_hex: Vec<String> =
        serde_json::from_str(leaves_hex_json).map_err(|e| format!("invalid leaves JSON: {e}"))?;
    let mut mmr = Mmr::new();
    for leaf_hex in leaves_hex {
        mmr.append(parse_hash_hex(&leaf_hex)?);
    }
    Ok(hex::encode(mmr.root()))
}

/// Computes the `AKG-MMR-v2` root and O(log N) inclusion proof for `target_index`
/// from a JSON array of 64-char hex leaf strings.
#[wasm_bindgen]
pub fn mmr_root_and_proof_json(
    leaves_hex_json: &str,
    target_index: usize,
) -> Result<String, String> {
    let leaves_hex: Vec<String> =
        serde_json::from_str(leaves_hex_json).map_err(|e| format!("invalid leaves JSON: {e}"))?;
    let mut mmr = Mmr::new();
    for leaf_hex in leaves_hex {
        mmr.append(parse_hash_hex(&leaf_hex)?);
    }
    let root_hash_hex = hex::encode(mmr.root());
    let proof = mmr
        .generate_proof(target_index)
        .map_err(|e| e.to_string())?;
    let output = RootAndProofOutput {
        profile: proof.profile.clone(),
        root_hash_hex,
        inclusion_proof_hashes: proof.hashes_hex(),
        inclusion_proof_directions: proof.directions,
    };
    serde_json::to_string(&output).map_err(|e| format!("serialization error: {e}"))
}

/// Generates an `AKG-MMR-v2` M-to-N consistency proof JSON from a JSON array of 64-char hex leaves.
#[wasm_bindgen]
pub fn mmr_consistency_proof_json(
    leaves_hex_json: &str,
    old_size: usize,
) -> Result<String, String> {
    let leaves_hex: Vec<String> =
        serde_json::from_str(leaves_hex_json).map_err(|e| format!("invalid leaves JSON: {e}"))?;
    if old_size > leaves_hex.len() {
        return Err(format!(
            "old_size ({old_size}) exceeds leaf count ({})",
            leaves_hex.len()
        ));
    }
    let mut mmr = Mmr::new();
    let mut old_root = mmr.root();
    for (idx, leaf_hex) in leaves_hex.iter().enumerate() {
        mmr.append(parse_hash_hex(leaf_hex)?);
        if idx + 1 == old_size {
            old_root = mmr.root();
        }
    }
    let new_root = mmr.root();
    let proof = mmr
        .generate_consistency_proof(old_size)
        .map_err(|e| e.to_string())?;
    let output = ConsistencyProofOutput {
        profile: proof.profile.clone(),
        old_size: proof.old_size,
        new_size: proof.new_size,
        old_root_hex: hex::encode(old_root),
        new_root_hex: hex::encode(new_root),
        old_peaks: proof.old_peaks_hex(),
        right_siblings: proof.right_siblings_hex(),
        new_peaks: proof.new_peaks_hex(),
    };
    serde_json::to_string(&output).map_err(|e| format!("serialization error: {e}"))
}

/// Verifies a serialized `AKG-MMR-v2` inclusion proof JSON against a hex leaf and hex root.
///
/// Accepts proof hashes encoded either as 64-char hex strings or 32-byte integer arrays
/// (matching `Digest32` serde JSON representation). Rejects unversioned or mismatched profiles
/// and never panics on untrusted input.
#[wasm_bindgen]
pub fn verify_inclusion_proof_json(
    leaf_hex: &str,
    proof_json: &str,
    expected_root_hex: &str,
) -> bool {
    let Ok(leaf) = parse_hash_hex(leaf_hex) else {
        return false;
    };
    let Ok(expected_root) = parse_hash_hex(expected_root_hex) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<ProofJsonInput>(proof_json) else {
        return false;
    };
    let Some(profile) = parsed.profile else {
        return false;
    };
    if profile != PROFILE_ID {
        return false;
    }

    let Ok(hashes) = parse_hash_vec(&parsed.hashes) else {
        return false;
    };

    let proof = InclusionProof {
        profile,
        leaf_index: parsed.leaf_index,
        total_leaves: parsed.total_leaves,
        hashes,
        directions: parsed.directions,
    };

    verify_inclusion_proof(&leaf, &proof, &expected_root)
}

/// Verifies a serialized `AKG-MMR-v2` consistency proof JSON against `old_root_hex` and `new_root_hex`.
/// Never panics on untrusted input.
#[wasm_bindgen]
pub fn verify_consistency_proof_json(
    old_root_hex: &str,
    new_root_hex: &str,
    proof_json: &str,
) -> bool {
    let Ok(old_root) = parse_hash_hex(old_root_hex) else {
        return false;
    };
    let Ok(new_root) = parse_hash_hex(new_root_hex) else {
        return false;
    };
    let Ok(parsed) = serde_json::from_str::<ConsistencyProofJsonInput>(proof_json) else {
        return false;
    };
    let Some(profile) = parsed.profile else {
        return false;
    };
    if profile != PROFILE_ID {
        return false;
    }

    let Ok(old_peaks) = parse_hash_vec(&parsed.old_peaks) else {
        return false;
    };
    let Ok(right_siblings) = parse_hash_vec(&parsed.right_siblings) else {
        return false;
    };
    let Ok(new_peaks) = parse_hash_vec(&parsed.new_peaks) else {
        return false;
    };

    let proof = ConsistencyProof {
        profile,
        old_size: parsed.old_size,
        new_size: parsed.new_size,
        old_peaks,
        right_siblings,
        new_peaks,
    };

    verify_consistency_proof(&old_root, &new_root, &proof)
}
