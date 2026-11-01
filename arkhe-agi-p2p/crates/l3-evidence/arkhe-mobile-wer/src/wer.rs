use crate::action::MobileAction;
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Work Evidence Record (MobileWER)
/// Canonically anchored into the local Merkle Mountain Range (MMR).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileWER {
    pub version: u8,
    /// H(attestation_blob || first_wer_nonce || app_measurement)
    pub device_attestation_hash: Digest32,
    pub app_id: Digest32,
    pub action: MobileAction,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
    pub policy_digest: Digest32,
    pub performed_at: u64,
    pub evidence_refs: Vec<Digest32>,
}

impl MobileWER {
    pub fn compute_hash(&self) -> Digest32 {
        let mut data = Vec::new();
        data.extend_from_slice(b"AKG:MOBILE:ACT:v1\0");
        data.extend_from_slice(&[self.version]);
        data.extend_from_slice(self.device_attestation_hash.as_bytes());
        data.extend_from_slice(self.app_id.as_bytes());
        let action_bytes = serde_json::to_vec(&self.action).unwrap_or_default();
        data.extend_from_slice(&action_bytes);
        data.extend_from_slice(self.input_digest.as_bytes());
        data.extend_from_slice(self.output_digest.as_bytes());
        data.extend_from_slice(self.policy_digest.as_bytes());
        data.extend_from_slice(&self.performed_at.to_be_bytes());
        for r in &self.evidence_refs {
            data.extend_from_slice(r.as_bytes());
        }
        arkhe_core::hash_blake3(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mobile_wer_hashing() {
        let wer = MobileWER {
            version: 1,
            device_attestation_hash: arkhe_core::hash_blake3(b"attest"),
            app_id: arkhe_core::hash_blake3(b"space.arkhe.mobile"),
            action: MobileAction::InferenceExecution {
                model_name: "llama3-8b".into(),
                token_count: 128,
            },
            input_digest: arkhe_core::hash_blake3(b"in"),
            output_digest: arkhe_core::hash_blake3(b"out"),
            policy_digest: arkhe_core::hash_blake3(b"constitution_v1"),
            performed_at: 1770000000,
            evidence_refs: vec![],
        };

        let h1 = wer.compute_hash();
        let h2 = wer.compute_hash();
        assert_eq!(h1, h2);
        assert_ne!(h1, Digest32::ZERO);
    }
}
