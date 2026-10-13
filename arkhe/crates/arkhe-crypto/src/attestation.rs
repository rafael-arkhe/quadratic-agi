//! Atestação remota com verificação de assinatura do fabricante.

use ed25519_dalek::{Signature, VerifyingKey};

#[derive(Debug, Clone)]
pub struct RemoteAttestation {
    pub nonce: [u8; 32],
    pub measurement: [u8; 32],
    pub epoch: u64,
    pub vendor_signature: [u8; 64],
    pub vendor_public_key: [u8; 32],
}

impl RemoteAttestation {
    pub(crate) fn signed_message(nonce: &[u8; 32], measurement: &[u8; 32], epoch: u64) -> Vec<u8> {
        let mut msg = Vec::with_capacity(32 + 32 + 8);
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(measurement);
        msg.extend_from_slice(&epoch.to_le_bytes());
        msg
    }

    pub fn is_fresh_and_matches(
        &self,
        challenge_nonce: &[u8; 32],
        expected_measurement: &[u8; 32],
        current_epoch: u64,
        trusted_vendor_keys: &[VerifyingKey],
    ) -> bool {
        if &self.nonce != challenge_nonce {
            return false;
        }
        if &self.measurement != expected_measurement {
            return false;
        }
        if self.epoch > current_epoch {
            return false;
        }
        if current_epoch.saturating_sub(self.epoch) > 1 {
            return false;
        }

        let Ok(vk) = VerifyingKey::from_bytes(&self.vendor_public_key) else {
            return false;
        };
        if !trusted_vendor_keys.contains(&vk) {
            return false;
        }
        let Ok(sig) = Signature::from_slice(&self.vendor_signature) else {
            return false;
        };
        let msg = Self::signed_message(&self.nonce, &self.measurement, self.epoch);
        vk.verify_strict(&msg, &sig).is_ok()
    }
}
