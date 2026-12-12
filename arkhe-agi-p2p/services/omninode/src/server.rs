use crate::storage::ChunkStorage;
use arkhe_ann_spec::WindingAccumulatorState;
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_openclaw::{
    BftApprovalReceipt, BftConsensusSimulator, BftError, BftRoundState, BftVote,
    SelfImprovementProposal,
};
use ed25519_dalek::SigningKey;

pub struct OmniNodeServer {
    pub storage: ChunkStorage,
    pub port: u16,
    governance: Option<BftConsensusSimulator>,
}

impl OmniNodeServer {
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self {
            storage,
            port,
            governance: None,
        }
    }

    pub fn with_governance(
        storage: ChunkStorage,
        port: u16,
        governance: BftConsensusSimulator,
    ) -> Self {
        Self {
            storage,
            port,
            governance: Some(governance),
        }
    }

    /// Enforces L4 `arkhe-ann-spec` signed RSI evidence verification before admitting
    /// a self-improvement proposal on OmniNode.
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

    pub async fn run(&self) {
        println!("OmniNode server listening on 0.0.0.0:{}", self.port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::{
        compute_nostr_state_digest,
        rsi_evidence::{RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord},
        ConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError, RsiTrustRoots,
        SignedRsiEvidenceEnvelope, StepMetrics, RSI_STEP_DELTA_SCHEMA_VERSION,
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
    fn test_omninode_enforces_signed_rsi_proposal_admission() {
        let producer_key = SigningKey::from_bytes(&[31u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[32u8; 32]);
        let validator_key = SigningKey::from_bytes(&[33u8; 32]);
        let mut validators = HashMap::new();
        validators.insert("omni-val-1".to_string(), validator_key.verifying_key());

        let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
        let gov = BftConsensusSimulator::new_with_rsi_governance(
            validators,
            0,
            roots,
            ConvergenceBounds::default(),
        )
        .unwrap();
        let mut server = OmniNodeServer::with_governance(ChunkStorage::new(), 9001, gov);

        // Envelope signed by untrusted key fails closed
        let rogue_env =
            SignedRsiEvidenceEnvelope::sign_ed25519(sample_bundle(), &rogue_key).unwrap();
        let rogue_prop = SelfImprovementProposal::from_rsi_envelope(
            "rogue".into(),
            "forged".into(),
            "cid-rogue".into(),
            1770000000,
            rogue_env,
        )
        .unwrap();
        assert_eq!(
            server.admit_rsi_proposal(&rogue_prop),
            Err(BftError::InvalidRsiEvidence(RsiEvidenceError::UntrustedKey))
        );

        // Trusted signed envelope succeeds and reaches commit
        let valid_env =
            SignedRsiEvidenceEnvelope::sign_ed25519(sample_bundle(), &producer_key).unwrap();
        let valid_prop = SelfImprovementProposal::from_rsi_envelope(
            "agent-omni".into(),
            "valid update".into(),
            "cid-valid".into(),
            1770000001,
            valid_env,
        )
        .unwrap();
        assert!(server.admit_rsi_proposal(&valid_prop).is_ok());

        let vote = BftVote::new_signed(
            "omni-val-1".into(),
            valid_prop.proposal_id,
            true,
            1,
            &validator_key,
        )
        .unwrap();
        server.cast_governance_vote(vote).unwrap();
        assert_eq!(
            server.evaluate_governance_proposal(&valid_prop.proposal_id, 1),
            Ok(BftRoundState::FinalizedCommit)
        );
    }
}
