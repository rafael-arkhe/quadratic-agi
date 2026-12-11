use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationData {
    pub attestation_blob: Vec<u8>,
    pub verified_boot_state: String, // e.g., "VERIFIED_GREEN"
    pub verified_boot_key: Digest32,
    pub os_patch_level: u32,
}

pub struct TitanM2AttestationBinding;

impl TitanM2AttestationBinding {
    /// Computes device_attestation_hash = H(attestation_blob || first_wer_nonce || app_measurement)
    pub fn compute_device_attestation_hash(
        attestation_blob: &[u8],
        first_wer_nonce: u64,
        app_measurement: &Digest32,
    ) -> Digest32 {
        let mut data = Vec::new();
        data.extend_from_slice(attestation_blob);
        data.extend_from_slice(&first_wer_nonce.to_be_bytes());
        data.extend_from_slice(app_measurement.as_bytes());
        arkhe_core::hash_blake3(&data)
    }

    pub fn verify_binding(
        expected_hash: &Digest32,
        attestation_blob: &[u8],
        first_wer_nonce: u64,
        app_measurement: &Digest32,
    ) -> bool {
        let computed = Self::compute_device_attestation_hash(
            attestation_blob,
            first_wer_nonce,
            app_measurement,
        );
        computed == *expected_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_titan_m2_binding() {
        let blob = b"TITAN-M2-KEYMINT-QUOTE";
        let nonce = 1001u64;
        let app_meas = arkhe_core::hash_blake3(b"apk_signature_sha256");

        let hash =
            TitanM2AttestationBinding::compute_device_attestation_hash(blob, nonce, &app_meas);
        assert!(TitanM2AttestationBinding::verify_binding(
            &hash, blob, nonce, &app_meas
        ));
        assert!(!TitanM2AttestationBinding::verify_binding(
            &hash,
            b"wrong_quote",
            nonce,
            &app_meas
        ));
    }
}
