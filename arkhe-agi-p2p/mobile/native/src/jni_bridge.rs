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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jni_bridge_peak() {
        let leaves = vec![
            arkhe_core::hash_blake3(b"1").to_hex(),
            arkhe_core::hash_blake3(b"2").to_hex(),
        ];
        let peak = mobile_compute_bagged_peak(&leaves).unwrap();
        assert!(!peak.is_empty());
    }
}
