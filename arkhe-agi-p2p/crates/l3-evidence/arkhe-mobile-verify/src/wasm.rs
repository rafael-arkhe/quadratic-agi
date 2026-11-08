use crate::bundle::{OfflineBundleVerifier, OfflineVerificationBundle, VerificationReport};
use wasm_bindgen::prelude::*;

/// WASM export interface for lightweight web/embedded verification
#[wasm_bindgen]
pub fn verify_bundle_json(bundle_json: &str) -> Result<String, String> {
    let bundle: OfflineVerificationBundle = serde_json::from_str(bundle_json)
        .map_err(|e| format!("Failed to parse OfflineVerificationBundle JSON: {}", e))?;
    let report: VerificationReport = OfflineBundleVerifier::verify_bundle(&bundle);
    serde_json::to_string(&report)
        .map_err(|e| format!("Failed to serialize VerificationReport JSON: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_json_interface_error() {
        let res = verify_bundle_json("invalid json");
        assert!(res.is_err());
    }
}
