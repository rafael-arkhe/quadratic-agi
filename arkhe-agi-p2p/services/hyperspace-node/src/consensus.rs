use arkhe_ann_spec::WindingAccumulatorState;
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_hyperspace_sdk::MysticetiDagState;
use arkhe_openclaw::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftRoundState, BftVote,
    SelfImprovementProposal,
};
use ed25519_dalek::SigningKey;

pub struct MysticetiConsensusEngine {
    pub node_id: String,
    pub dag: MysticetiDagState,
    governance: Option<BftConsensusSimulator>,
}

impl MysticetiConsensusEngine {
    pub fn new(node_id: String) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            governance: None,
        }
    }

    pub fn with_governance(node_id: String, governance: BftConsensusSimulator) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            governance: Some(governance),
        }
    }

    /// Enforces L4 `arkhe-ann-spec` signed RSI evidence verification before admitting
    /// a self-improvement proposal into BFT consensus voting.
    pub fn admit_rsi_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
    ) -> Result<WindingAccumulatorState, BftError> {
        let gov = self
            .governance
            .as_mut()
            .ok_or(BftError::GovernanceNotConfigured)?;
        gov.admit_proposal(proposal)
    }

    pub fn cast_governance_vote(&mut self, vote: BftVote) -> Result<(), BftError> {
        let gov = self
            .governance
            .as_mut()
            .ok_or(BftError::GovernanceNotConfigured)?;
        gov.cast_vote(vote)
    }

    pub fn evaluate_governance_proposal(
        &self,
        proposal_id: &Digest32,
        round: u64,
    ) -> Result<BftRoundState, BftError> {
        let gov = self
            .governance
            .as_ref()
            .ok_or(BftError::GovernanceNotConfigured)?;
        Ok(gov.evaluate_proposal(proposal_id, round))
    }

    pub fn issue_governance_approval_receipt(
        &self,
        proposal_id: &Digest32,
        round: u64,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<BftApprovalReceipt, BftError> {
        let gov = self
            .governance
            .as_ref()
            .ok_or(BftError::GovernanceNotConfigured)?;
        gov.issue_approval_receipt(proposal_id, round, pqc_key, ed_key)
    }

    pub async fn start(&self) {
        println!("Node {} advancing DAG consensus rounds...", self.node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::{
        compute_nostr_state_digest,
        rsi_evidence::{RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord},
        ConvergenceBounds, RsiEvidenceBundle, RsiTrustRoots, SignedRsiEvidenceEnvelope,
        StepMetrics, RSI_STEP_DELTA_SCHEMA_VERSION,
    };
    use std::collections::HashMap;

    fn sample_bundle() -> RsiEvidenceBundle {
        let mut acc =
            WindingAccumulatorState::try_new(1000, 2, ConvergenceBounds::default()).unwrap();
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: 1_000_500,
            entropy_e6: 5_000,
            grad_norm_e6: 10_000,
            loss_e6: 1_000_000,
            metric_delta_hash: String::new(),
            mode: "sharp".into(),
            optimizer: "adam".into(),
            param_delta_hash: arkhe_core::hash_blake3(b"p1").to_hex(),
            purity_e6: 999_500,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            step_index: 1,
            visibility_e6: 750_000,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
        let delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&delta);
        let prev = acc.accumulator_hash;
        let next = acc
            .wind_step(&delta, &StepMetrics::new(1_000_500, 0, 5_000))
            .unwrap();
        let final_hash = next.to_hex();
        let delta_bundle_digest = arkhe_core::hash_blake3(delta_digest.as_bytes()).to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash.clone()),
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 16,
            effective_rank: 1.0005,
            lambda_ratio: None,
            mode: "sharp".into(),
            purity: 0.9995,
            s_measure: 0.005,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: None,
            timestamp: "2026-12-12T00:00:00Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.75,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        RsiEvidenceBundle {
            dim: 16,
            final_accumulator_hash: final_hash,
            mode: "sharp".into(),
            n_samples: 8,
            nostr_event: RsiNostrEvent {
                content,
                kind: 39000,
            },
            optimizer: "adam".into(),
            quasi_periodic_modulus: 1000,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            seed: 42,
            steps: vec![RsiStepDeltaRecord {
                accumulator_hash: next.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev.to_hex(),
                winding_index: 1,
            }],
        }
    }

    #[test]
    fn test_hyperspace_enforces_signed_rsi_proposal_admission() {
        let producer_key = SigningKey::from_bytes(&[21u8; 32]);
        let validator_key = SigningKey::from_bytes(&[22u8; 32]);
        let mut validators = HashMap::new();
        validators.insert("val-1".to_string(), validator_key.verifying_key());

        let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
        let gov = BftConsensusSimulator::new_with_rsi_governance(
            validators,
            0,
            roots,
            ConvergenceBounds::default(),
        )
        .unwrap();
        let mut engine = MysticetiConsensusEngine::with_governance("hyperspace-1".into(), gov);

        // Unsigned proposal is rejected
        let unsigned = SelfImprovementProposal::new(
            "agent-1".into(),
            "unsigned".into(),
            "cid-1".into(),
            arkhe_core::hash_blake3(b"fake"),
            1770000000,
        );
        assert_eq!(
            engine.admit_rsi_proposal(&unsigned),
            Err(BftError::MissingRsiEvidence)
        );
        let vote_unadmitted = BftVote::new_signed(
            "val-1".into(),
            unsigned.proposal_id,
            true,
            1,
            &validator_key,
        )
        .unwrap();
        assert_eq!(
            engine.cast_governance_vote(vote_unadmitted),
            Err(BftError::ProposalNotAdmitted(unsigned.proposal_id))
        );

        // Signed proposal is admitted and reaches BFT commit
        let envelope =
            SignedRsiEvidenceEnvelope::sign_ed25519(sample_bundle(), &producer_key).unwrap();
        let proposal = SelfImprovementProposal::from_rsi_envelope(
            "agent-1".into(),
            "verified rsi update".into(),
            "cid-verified".into(),
            1770000001,
            envelope,
        )
        .unwrap();
        assert!(engine.admit_rsi_proposal(&proposal).is_ok());

        let vote = BftVote::new_signed(
            "val-1".into(),
            proposal.proposal_id,
            true,
            1,
            &validator_key,
        )
        .unwrap();
        engine.cast_governance_vote(vote).unwrap();
        assert_eq!(
            engine.evaluate_governance_proposal(&proposal.proposal_id, 1),
            Ok(BftRoundState::FinalizedCommit)
        );
    }
}
