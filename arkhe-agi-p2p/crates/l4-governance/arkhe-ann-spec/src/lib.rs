use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

pub mod rsi_evidence;
pub use rsi_evidence::{
    compute_nostr_state_digest, verify_rsi_evidence_bundle, RsiEvidenceBundle, RsiEvidenceError,
    RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord,
    RSI_STEP_DELTA_SCHEMA_VERSION,
};

/// Formal specification types for A.N.N. (Autonomous Neural Network).
/// Represents the formal model with no central weight authority, where trust
/// is established strictly through cryptographic verification against a quasi-periodic
/// winding accumulator state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindingAccumulatorState {
    pub winding_index: u64,
    pub accumulator_hash: Digest32,
    pub quasi_periodic_modulus: u64,
    pub invariant_roots: Vec<Digest32>,
}

impl WindingAccumulatorState {
    pub fn new(modulus: u64) -> Self {
        Self {
            winding_index: 0,
            accumulator_hash: Digest32::ZERO,
            quasi_periodic_modulus: modulus,
            invariant_roots: Vec::new(),
        }
    }

    pub fn wind_step(&mut self, state_delta: &[u8]) -> Digest32 {
        self.winding_index = (self.winding_index + 1) % self.quasi_periodic_modulus;
        let mut data = Vec::new();
        data.extend_from_slice(self.accumulator_hash.as_bytes());
        data.extend_from_slice(&self.winding_index.to_be_bytes());
        data.extend_from_slice(state_delta);
        self.accumulator_hash = arkhe_core::hash_blake3(&data);
        self.invariant_roots.push(self.accumulator_hash);
        self.accumulator_hash
    }

    pub fn verify_state_transition(&self, previous_hash: &Digest32, delta: &[u8], expected_hash: &Digest32, step: u64) -> bool {
        let mut data = Vec::new();
        data.extend_from_slice(previous_hash.as_bytes());
        data.extend_from_slice(&step.to_be_bytes());
        data.extend_from_slice(delta);
        let computed = arkhe_core::hash_blake3(&data);
        computed == *expected_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ann_accumulator_winding() {
        let mut state = WindingAccumulatorState::new(1000);
        let h0 = state.accumulator_hash;
        let h1 = state.wind_step(b"delta1");
        assert_ne!(h0, h1);
        assert!(state.verify_state_transition(&h0, b"delta1", &h1, 1));
    }
}
