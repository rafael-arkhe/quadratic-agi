use crate::storage::ChunkStorage;
use arkhe_ann_spec::{RsiEvidenceBundle, RsiVerificationPolicy, WindingAccumulatorState};
use arkhe_omninode_client::CidV1;
use arkhe_openclaw::{BftError, RsiAdmissionGate, SelfImprovementProposal};

pub struct OmniNodeServer {
    pub storage: ChunkStorage,
    pub port: u16,
    pub rsi_gate: RsiAdmissionGate,
    pub committed_weight_cids: Vec<String>,
}

impl OmniNodeServer {
    /// Initializes an OmniNode server with a fail-closed RSI admission gate
    /// (empty trusted publisher pubkey set until explicitly configured).
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self {
            storage,
            port,
            rsi_gate: RsiAdmissionGate::fail_closed_empty(),
            committed_weight_cids: Vec::new(),
        }
    }

    /// Initializes an OmniNode server with an explicit [`RsiVerificationPolicy`].
    pub fn with_rsi_policy(
        storage: ChunkStorage,
        port: u16,
        policy: RsiVerificationPolicy,
    ) -> Self {
        Self {
            storage,
            port,
            rsi_gate: RsiAdmissionGate::new(policy),
            committed_weight_cids: Vec::new(),
        }
    }

    /// Executes the L4 RSI admission check (`arkhe-ann-spec` + `arkhe-openclaw`)
    /// before storing and committing a proposed model weight chunk.
    pub fn commit_weight_update(
        &mut self,
        proposal: &SelfImprovementProposal,
        bundle: &RsiEvidenceBundle,
        weight_chunk: Vec<u8>,
    ) -> Result<(CidV1, WindingAccumulatorState), BftError> {
        let acc = self.rsi_gate.verify_and_admit(proposal, bundle)?;
        let cid = CidV1::from_bytes(&weight_chunk);
        self.storage.put(cid.clone(), weight_chunk);
        self.committed_weight_cids.push(cid.to_string_repr());
        Ok((cid, acc))
    }

    pub async fn run(&self) {
        println!("OmniNode server listening on 0.0.0.0:{}", self.port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::RsiEvidenceError;

    const SIGNED_FIXTURE: &str =
        include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");

    fn load_fixture() -> RsiEvidenceBundle {
        serde_json::from_str(SIGNED_FIXTURE).expect("valid v2 signed RSI fixture")
    }

    #[test]
    fn test_omninode_verifies_rsi_bundle_before_committing_weights() {
        let bundle = load_fixture();
        let pubkey = bundle
            .nostr_event
            .pubkey
            .clone()
            .expect("fixture has pubkey");
        let policy = RsiVerificationPolicy::new([pubkey]);
        let (proposal, _) = SelfImprovementProposal::new_with_rsi_evidence(
            "rsi-trainer-1".into(),
            "RSI-v3.3 sharp weight update".into(),
            "bafk2-weights-v3-3".into(),
            arkhe_core::hash_blake3(b"eval-pass"),
            1770000000,
            &bundle,
            &policy,
        )
        .expect("valid signed bundle builds proposal");

        let weights = b"quantized-rsi-v3.3-weights".to_vec();
        let expected_cid = CidV1::from_bytes(&weights);

        // 1. Default fail-closed server rejects commit and leaves storage untouched
        let mut fail_closed = OmniNodeServer::new(ChunkStorage::new(), 9001);
        assert_eq!(
            fail_closed.commit_weight_update(&proposal, &bundle, weights.clone()),
            Err(BftError::RsiEvidenceRejected(
                RsiEvidenceError::EmptyTrustedPubkeys
            ))
        );
        assert!(fail_closed.storage.get(&expected_cid).is_none());
        assert!(fail_closed.committed_weight_cids.is_empty());

        // 2. Forged signature is rejected without touching storage
        let mut server = OmniNodeServer::with_rsi_policy(ChunkStorage::new(), 9001, policy);
        let mut forged = bundle.clone();
        forged.nostr_event.sig = Some("00".repeat(64));
        assert!(matches!(
            server.commit_weight_update(&proposal, &forged, weights.clone()),
            Err(BftError::RsiEvidenceRejected(
                RsiEvidenceError::UnsignedOrUnboundTelemetry(_)
            ))
        ));
        assert!(server.storage.get(&expected_cid).is_none());

        // 3. Valid signed bundle commits weights cleanly
        let (cid, acc) = server
            .commit_weight_update(&proposal, &bundle, weights.clone())
            .expect("verified RSI bundle must commit weights");
        assert_eq!(cid, expected_cid);
        assert_eq!(acc.accumulator_hash.to_hex(), bundle.final_accumulator_hash);
        assert_eq!(server.storage.get(&cid), Some(weights));
        assert_eq!(server.committed_weight_cids.len(), 1);
    }
}
