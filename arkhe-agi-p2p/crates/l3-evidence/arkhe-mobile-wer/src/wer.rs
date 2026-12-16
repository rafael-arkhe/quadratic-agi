use crate::action::MobileAction;
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Current canonical protocol version for MobileWER.
pub const MOBILE_WER_VERSION: u8 = 2;

#[derive(thiserror::Error, Debug)]
pub enum WerError {
    #[error("Versão MobileWER não suportada: {0}")]
    UnsupportedVersion(u8),
    #[error("Falha ao codificar MobileAction de forma canônica: {0}")]
    CanonicalEncoding(String),
    #[error("Comprimento do campo excede u32::MAX")]
    LengthOverflow,
}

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
    pub fn compute_hash(&self) -> Result<Digest32, WerError> {
        if self.version != MOBILE_WER_VERSION {
            return Err(WerError::UnsupportedVersion(self.version));
        }
        let mut data = Vec::new();
        data.extend_from_slice(b"AKG:MOBILE:ACT:v2\0");
        data.extend_from_slice(&[self.version]);
        data.extend_from_slice(self.device_attestation_hash.as_bytes());
        data.extend_from_slice(self.app_id.as_bytes());
        let action_bytes = arkhe_core::to_canonical_cbor(&self.action)
            .map_err(|e| WerError::CanonicalEncoding(e.to_string()))?;
        let action_len = u32::try_from(action_bytes.len()).map_err(|_| WerError::LengthOverflow)?;
        data.extend_from_slice(&action_len.to_be_bytes());
        data.extend_from_slice(&action_bytes);
        data.extend_from_slice(self.input_digest.as_bytes());
        data.extend_from_slice(self.output_digest.as_bytes());
        data.extend_from_slice(self.policy_digest.as_bytes());
        data.extend_from_slice(&self.performed_at.to_be_bytes());
        let refs_count =
            u32::try_from(self.evidence_refs.len()).map_err(|_| WerError::LengthOverflow)?;
        data.extend_from_slice(&refs_count.to_be_bytes());
        for r in &self.evidence_refs {
            data.extend_from_slice(r.as_bytes());
        }
        Ok(arkhe_core::hash_blake3(&data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mobile_wer_hashing() {
        let wer = MobileWER {
            version: MOBILE_WER_VERSION,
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

        let h1 = wer.compute_hash().unwrap();
        let h2 = wer.compute_hash().unwrap();
        assert_eq!(h1, h2);
        assert_ne!(h1, Digest32::ZERO);

        // Legacy v1 rejected
        let mut legacy = wer.clone();
        legacy.version = 1;
        assert!(matches!(
            legacy.compute_hash(),
            Err(WerError::UnsupportedVersion(1))
        ));

        // Evidence refs length prefix changes hash when refs added
        let mut with_ref = wer;
        with_ref
            .evidence_refs
            .push(arkhe_core::hash_blake3(b"ref1"));
        assert_ne!(h1, with_ref.compute_hash().unwrap());
    }
}
