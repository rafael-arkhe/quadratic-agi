use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_mobile_wer::{build_keymint_attestation_chain, TitanM2AttestationBinding, TitanM2Policy};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

pub struct TestDeviceIdentity {
    pub device_id: String,
    pub titan_m2_attestation_blob: Vec<u8>,
    pub titan_m2_root_cert_der: Vec<u8>,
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
        let first_wer_nonce = 42u64;
        let app_measurement =
            hash_blake3(format!("APK-SHA256-MEASUREMENT-FOR-{}", device_id).as_bytes());
        let challenge = TitanM2AttestationBinding::compute_attestation_challenge(
            first_wer_nonce,
            &app_measurement,
        );
        let boot_key = hash_blake3(format!("VERIFIED-BOOT-KEY-{}", device_id).as_bytes());
        let (attestation_blob, root_cert_der) = build_keymint_attestation_chain(
            device_id.as_bytes(),
            &challenge,
            boot_key.as_bytes(),
            true,
            0, // VERIFIED_GREEN
        );

        Self {
            device_id: device_id.to_string(),
            titan_m2_attestation_blob: attestation_blob,
            titan_m2_root_cert_der: root_cert_der,
            app_measurement,
            first_wer_nonce,
            strongbox_pqc_key: pqc_key,
            tee_ed25519_key: ed_key,
        }
    }

    pub fn titan_m2_policy(&self) -> TitanM2Policy {
        TitanM2Policy::strict(vec![self.titan_m2_root_cert_der.clone()])
    }

    /// Computes H(attestation_blob || first_wer_nonce || app_measurement)
    pub fn compute_device_attestation_hash(&self) -> Digest32 {
        TitanM2AttestationBinding::compute_device_attestation_hash(
            &self.titan_m2_attestation_blob,
            self.first_wer_nonce,
            &self.app_measurement,
        )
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
