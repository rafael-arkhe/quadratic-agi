use std::collections::HashMap;

use arkhe_ann_spec::{RsiEvidenceBundle, RsiVerificationPolicy, WindingAccumulatorState};
use arkhe_hyperspace_sdk::{ConsensusError, MysticetiDagState};
use arkhe_openclaw::{BftError, RsiAdmissionGate, SelfImprovementProposal};

pub struct MysticetiConsensusEngine {
    pub node_id: String,
    pub dag: MysticetiDagState,
    pub rsi_gate: RsiAdmissionGate,
    pub admitted_proposals: Vec<SelfImprovementProposal>,
}

impl MysticetiConsensusEngine {
    /// Initializes the consensus engine with a fail-closed RSI admission gate
    /// (empty trusted publisher pubkey set until explicitly configured).
    pub fn new(node_id: String) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            rsi_gate: RsiAdmissionGate::fail_closed_empty(),
            admitted_proposals: Vec::new(),
        }
    }

    /// Initializes the consensus engine with an explicit [`RsiVerificationPolicy`].
    pub fn with_rsi_policy(node_id: String, policy: RsiVerificationPolicy) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            rsi_gate: RsiAdmissionGate::new(policy),
            admitted_proposals: Vec::new(),
        }
    }

    /// Initializes the consensus engine with an explicit validator key set and a fail-closed
    /// RSI admission gate.
    pub fn with_validators(
        node_id: String,
        validators: HashMap<String, [u8; 32]>,
    ) -> Result<Self, ConsensusError> {
        Ok(Self {
            node_id,
            dag: MysticetiDagState::with_validators(validators)?,
            rsi_gate: RsiAdmissionGate::fail_closed_empty(),
            admitted_proposals: Vec::new(),
        })
    }

    /// Verifies an incoming RSI self-improvement proposal through `arkhe-ann-spec`
    /// and `arkhe-openclaw` before admitting it for DAG propagation.
    pub fn admit_rsi_proposal(
        &mut self,
        proposal: SelfImprovementProposal,
        bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, BftError> {
        let acc = self.rsi_gate.verify_and_admit(&proposal, bundle)?;
        self.admitted_proposals.push(proposal);
        Ok(acc)
    }

    pub async fn start(&self) {
        println!("Node {} advancing DAG consensus rounds...", self.node_id);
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
    fn test_hyperspace_admits_verified_rsi_proposal_and_rejects_untrusted_or_tampered() {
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

        // 1. Default fail-closed engine (empty trusted pubkeys) rejects the proposal
        let mut fail_closed_engine = MysticetiConsensusEngine::new("node_fail_closed".into());
        assert_eq!(
            fail_closed_engine.admit_rsi_proposal(proposal.clone(), &bundle),
            Err(BftError::RsiEvidenceRejected(
                RsiEvidenceError::EmptyTrustedPubkeys
            ))
        );
        assert!(fail_closed_engine.admitted_proposals.is_empty());

        // 2. Properly configured engine admits the verified proposal
        let mut engine =
            MysticetiConsensusEngine::with_rsi_policy("node_hyperspace_1".into(), policy);
        let acc = engine
            .admit_rsi_proposal(proposal.clone(), &bundle)
            .expect("verified RSI proposal must be admitted");
        assert_eq!(acc.accumulator_hash.to_hex(), bundle.final_accumulator_hash);
        assert_eq!(engine.admitted_proposals.len(), 1);

        // 3. Tampered bundle metadata is rejected before DAG propagation
        let mut tampered = bundle.clone();
        tampered.seed = 9999;
        assert!(matches!(
            engine.admit_rsi_proposal(proposal, &tampered),
            Err(BftError::RsiEvidenceRejected(
                RsiEvidenceError::MetadataMismatch { .. }
            ))
        ));
        assert_eq!(engine.admitted_proposals.len(), 1);
    }
}
