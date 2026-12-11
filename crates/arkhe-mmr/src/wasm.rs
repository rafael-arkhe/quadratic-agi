use crate::{verify_inclusion_proof, InclusionProof, Mmr, PROFILE_ID};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct RootAndProofOutput {
    profile: String,
    root_hash_hex: String,
    inclusion_proof_hashes: Vec<String>,
    inclusion_proof_directions: Vec<String>,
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

/// Computes the `AKG-MMR-v1` root hash from a JSON array of 64-char hex leaf strings.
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

/// Computes the `AKG-MMR-v1` root and O(log N) inclusion proof for `target_index`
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

/// Verifies a serialized `AKG-MMR-v1` inclusion proof JSON against a hex leaf and hex root.
///
/// Accepts proof hashes encoded either as 64-char hex strings or 32-byte integer arrays
/// (matching `Digest32` serde JSON representation). Rejects unversioned or mismatched profiles.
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

    let mut hashes = Vec::with_capacity(parsed.hashes.len());
    for h in &parsed.hashes {
        let Ok(arr) = parse_hash_value(h) else {
            return false;
        };
        hashes.push(arr);
    }

    let proof = InclusionProof {
        profile,
        leaf_index: parsed.leaf_index,
        total_leaves: parsed.total_leaves,
        hashes,
        directions: parsed.directions,
    };

    verify_inclusion_proof(&leaf, &proof, &expected_root)
}
