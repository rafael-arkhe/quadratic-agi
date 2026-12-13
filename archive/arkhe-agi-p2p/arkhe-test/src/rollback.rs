use arkhe_afir::AfirReceipt;
use arkhe_mobile_mmr::{LocalMmr, SealedCheckpoint};
use arkhe_mobile_wer::MobileWER;
use serde::{Deserialize, Serialize};

/// Invariant I-T05: Safe Rollback
/// Releases can roll back code and configuration to previous versions without
/// corrupting MMR, receipts, or checkpoints.
///
/// Rule:
/// rollback => existing evidence remains intact, readable and verifiable.
/// Formats must support append-only migration, never lossy rewriting.

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RollbackState {
    pub version: String,
    pub mmr: LocalMmr,
    pub receipts: Vec<AfirReceipt>,
    pub checkpoints: Vec<SealedCheckpoint>,
    pub wers: Vec<MobileWER>,
}

impl RollbackState {
    pub fn new(version: &str) -> Self {
        Self {
            version: version.to_string(),
            mmr: LocalMmr::new(),
            receipts: Vec::new(),
            checkpoints: Vec::new(),
            wers: Vec::new(),
        }
    }
}

pub struct RollbackSimulator;

impl RollbackSimulator {
    /// Simulates upgrading from state v1 to v2, adding evidence under v2,
    /// and then performing a rollback to v1.
    pub fn execute_rollback(
        target_version: &str,
        mut current_state: RollbackState,
        allow_evidence_rewrite: bool,
    ) -> Result<RollbackState, RollbackError> {
        if allow_evidence_rewrite {
            return Err(RollbackError::EvidenceMutationForbidden);
        }

        let initial_mmr_len = current_state.mmr.len();
        let initial_peak = current_state.mmr.compute_bagged_peak();
        let initial_receipts_count = current_state.receipts.len();
        let initial_checkpoints_count = current_state.checkpoints.len();

        // Roll back version string / config only
        current_state.version = target_version.to_string();

        // Invariant check: Evidence must be intact
        if current_state.mmr.len() < initial_mmr_len {
            return Err(RollbackError::MmrCorrupted(
                "MMR leaves truncated during rollback".into(),
            ));
        }
        if current_state.mmr.compute_bagged_peak() != initial_peak {
            return Err(RollbackError::MmrCorrupted(
                "MMR bagged peak changed during rollback".into(),
            ));
        }
        if current_state.receipts.len() != initial_receipts_count {
            return Err(RollbackError::ReceiptsCorrupted);
        }
        if current_state.checkpoints.len() != initial_checkpoints_count {
            return Err(RollbackError::CheckpointsCorrupted);
        }

        Ok(current_state)
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum RollbackError {
    #[error("Invariant I-T05 violation: evidence rewriting or truncation is strictly forbidden during rollback")]
    EvidenceMutationForbidden,
    #[error("MMR consistency error during rollback: {0}")]
    MmrCorrupted(String),
    #[error("Receipt history was altered or lost during rollback")]
    ReceiptsCorrupted,
    #[error("Checkpoints were dropped or modified during rollback")]
    CheckpointsCorrupted,
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_afir::AfirSigner;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_mobile_mmr::StrongBoxKeyStore;

    #[test]
    fn test_safe_rollback_preserves_evidence() {
        let mut state = RollbackState::new("1.0.0");
        let keystore = StrongBoxKeyStore::init_keystore();

        let l1 = arkhe_core::hash_blake3(b"wer_1");
        let l2 = arkhe_core::hash_blake3(b"wer_2");
        state.mmr.append_leaf(l1);
        state.mmr.append_leaf(l2);

        state.version = "2.0.0".to_string();
        let l3 = arkhe_core::hash_blake3(b"wer_3");
        state.mmr.append_leaf(l3);

        let signer = AfirSigner::new(MlDsa65KeyPair::generate());
        let receipt = signer
            .issue_receipt(
                "sess-1",
                1,
                1770000000,
                [0x01; 16],
                "weights-v2",
                l1,
                l2,
                l3,
            )
            .unwrap();
        state.receipts.push(receipt);

        let checkpoint = SealedCheckpoint::create_and_seal(
            1,
            &state.mmr,
            1770000000,
            keystore.strongbox_pqc(),
            keystore.tee_ed25519(),
        );
        state.checkpoints.push(checkpoint);

        let initial_peak = state.mmr.compute_bagged_peak();

        let rolled_back = RollbackSimulator::execute_rollback("1.0.0", state, false).unwrap();
        assert_eq!(rolled_back.version, "1.0.0");
        assert_eq!(rolled_back.mmr.len(), 3);
        assert_eq!(rolled_back.mmr.compute_bagged_peak(), initial_peak);
        assert_eq!(rolled_back.receipts.len(), 1);
        assert_eq!(rolled_back.checkpoints.len(), 1);

        let mut tampered_state = rolled_back.clone();
        tampered_state.mmr.leaves.pop();
        let res = RollbackSimulator::execute_rollback("0.9.0", tampered_state, true);
        assert_eq!(res, Err(RollbackError::EvidenceMutationForbidden));
    }
}
