use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::MlDsa65KeyPair;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

pub struct TestDeviceIdentity {
    pub device_id: String,
    pub titan_m2_attestation_blob: Vec<u8>,
    pub app_measurement: Digest32,
    pub first_wer_nonce: u64,
    pub strongbox_pqc_key: MlDsa65KeyPair,
    pub tee_ed25519_key: SigningKey,
}

impl TestDeviceIdentity {
    pub fn new_mock(device_id: &str) -> Self {
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let pqc_key = MlDsa65KeyPair::generate();
        let attestation_blob =
            format!("TITAN-M2-ATTESTATION-BOOT-RECORD-FOR-{}", device_id).into_bytes();
        let app_measurement =
            hash_blake3(format!("APK-SHA256-MEASUREMENT-FOR-{}", device_id).as_bytes());

        Self {
            device_id: device_id.to_string(),
            titan_m2_attestation_blob: attestation_blob,
            app_measurement,
            first_wer_nonce: 42,
            strongbox_pqc_key: pqc_key,
            tee_ed25519_key: ed_key,
        }
    }

    /// Computes H(attestation_blob || first_wer_nonce || app_measurement)
    pub fn compute_device_attestation_hash(&self) -> Digest32 {
        let mut data = Vec::new();
        data.extend_from_slice(&self.titan_m2_attestation_blob);
        data.extend_from_slice(&self.first_wer_nonce.to_be_bytes());
        data.extend_from_slice(self.app_measurement.as_bytes());
        hash_blake3(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_identity() {
        let dev = TestDeviceIdentity::new_mock("pixel-8-pro");
        let h = dev.compute_device_attestation_hash();
        assert_ne!(h, Digest32::ZERO);
    }
}
