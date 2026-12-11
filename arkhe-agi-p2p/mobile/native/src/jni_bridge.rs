use arkhe_core::Digest32;
use arkhe_mobile_mmr::LocalMmr;

/// Bridge functions for Android JNI integration
pub fn mobile_compute_bagged_peak(leaf_hashes_hex: &[String]) -> Result<String, String> {
    let mut mmr = LocalMmr::new();
    for h in leaf_hashes_hex {
        let digest = Digest32::from_hex(h).map_err(|e| e.to_string())?;
        mmr.append_leaf(digest);
    }
    Ok(mmr.compute_bagged_peak().to_hex())
}

/// Generates a serialized `AKG-MMR-v1` `MmrProof` JSON for `leaf_index`.
pub fn mobile_generate_proof(
    leaf_hashes_hex: &[String],
    leaf_index: usize,
) -> Result<String, String> {
    let mut mmr = LocalMmr::new();
    for h in leaf_hashes_hex {
        let digest = Digest32::from_hex(h).map_err(|e| e.to_string())?;
        mmr.append_leaf(digest);
    }
    let proof = mmr
        .generate_inclusion_proof(leaf_index)
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&proof).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_mobile_mmr::{MmrProof, PROFILE_ID};

    #[test]
    fn test_jni_bridge_peak() {
        let leaves = vec![
            arkhe_core::hash_blake3(b"1").to_hex(),
            arkhe_core::hash_blake3(b"2").to_hex(),
        ];
        let peak = mobile_compute_bagged_peak(&leaves).unwrap();
        assert!(!peak.is_empty());

        let proof_json = mobile_generate_proof(&leaves, 0).unwrap();
        let proof: MmrProof = serde_json::from_str(&proof_json).unwrap();
        assert_eq!(proof.profile, PROFILE_ID);
        assert_eq!(proof.bagged_peak_hash.to_hex(), peak);
        assert!(LocalMmr::verify_inclusion(
            &arkhe_core::hash_blake3(b"1"),
            &proof
        ));
    }
}
