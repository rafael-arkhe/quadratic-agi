use arkhe_core::Digest32;
use arkhe_hyperspace_sdk::{ConsensusError, MysticetiDagState};
use arkhe_openclaw::{
    BftConsensusSimulator, BftRoundState, GovernanceExecutionGate, GovernanceExecutionPermit,
    GovernanceGateError, HumanQuorumAttestation, ProposalScope, SelfImprovementProposal,
};
use std::collections::HashMap;

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ConsensusGovernanceError {
    #[error("Portão de governança não configurado no motor de consenso (fail-closed)")]
    GovernanceGateNotConfigured,
    #[error("Proposta bloqueada pelo portão de governança: {0}")]
    GateDenied(#[from] GovernanceGateError),
}

pub struct MysticetiConsensusEngine {
    pub node_id: String,
    pub dag: MysticetiDagState,
    governance_gate: Option<GovernanceExecutionGate>,
    applied_proposals: Vec<Digest32>,
}

impl MysticetiConsensusEngine {
    pub fn new(node_id: String) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            governance_gate: None,
            applied_proposals: Vec::new(),
        }
    }

    pub fn with_validators(
        node_id: String,
        validators: HashMap<String, [u8; 32]>,
    ) -> Result<Self, ConsensusError> {
        Ok(Self {
            node_id,
            dag: MysticetiDagState::with_validators(validators)?,
            governance_gate: None,
            applied_proposals: Vec::new(),
        })
    }

    pub fn with_governance_gate(node_id: String, governance_gate: GovernanceExecutionGate) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            governance_gate: Some(governance_gate),
            applied_proposals: Vec::new(),
        }
    }

    pub fn applied_proposals(&self) -> &[Digest32] {
        &self.applied_proposals
    }

    /// Commits a self-improvement proposal only after `GovernanceExecutionGate`
    /// authorizes execution for the given BFT round state, scope, and human attestations.
    pub fn commit_self_improvement_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
        bft_state: &BftRoundState,
        scope: ProposalScope,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, ConsensusGovernanceError> {
        let gate = self
            .governance_gate
            .as_ref()
            .ok_or(ConsensusGovernanceError::GovernanceGateNotConfigured)?;

        let permit = gate.authorize_execution(proposal, bft_state, scope, attestations)?;
        self.applied_proposals.push(proposal.proposal_id);
        Ok(permit)
    }

    /// Evaluates BFT round consensus from `BftConsensusSimulator` and routes
    /// proposal application through `GovernanceExecutionGate`.
    pub fn commit_from_bft_simulator(
        &mut self,
        bft: &BftConsensusSimulator,
        round: u64,
        proposal: &SelfImprovementProposal,
        scope: ProposalScope,
        attestations: &[HumanQuorumAttestation],
    ) -> Result<GovernanceExecutionPermit, ConsensusGovernanceError> {
        let bft_state = bft.evaluate_proposal(&proposal.proposal_id, round);
        self.commit_self_improvement_proposal(proposal, &bft_state, scope, attestations)
    }

    pub async fn start(&self) {
        println!("Node {} advancing DAG consensus rounds...", self.node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_openclaw::BftVote;
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use std::collections::HashMap;

    fn make_keys(
        prefix: &str,
        count: usize,
        seed_offset: u64,
    ) -> (HashMap<String, VerifyingKey>, Vec<(String, SigningKey)>) {
        let mut registry = HashMap::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(seed_offset + i as u64).to_le_bytes());
            let signing_key = SigningKey::from_bytes(&seed);
            let id = format!("{prefix}_{i}");
            registry.insert(id.clone(), signing_key.verifying_key());
            keys.push((id, signing_key));
        }
        (registry, keys)
    }

    #[test]
    fn test_consensus_engine_fails_closed_without_governance_gate() {
        let mut engine = MysticetiConsensusEngine::new("node_1".into());
        let proposal = SelfImprovementProposal::new(
            "agent_1".into(),
            "Alterar invariantes".into(),
            "cid-1".into(),
            arkhe_core::hash_blake3(b"evidence"),
            1770000000,
        );

        let err = engine
            .commit_self_improvement_proposal(
                &proposal,
                &BftRoundState::FinalizedCommit,
                ProposalScope::Standard,
                &[],
            )
            .unwrap_err();
        assert_eq!(err, ConsensusGovernanceError::GovernanceGateNotConfigured);
        assert!(engine.applied_proposals().is_empty());
    }

    #[test]
    fn test_consensus_engine_enforces_bft_and_human_quorum_gate() {
        let (validators, val_keys) = make_keys("val", 4, 1);
        let mut bft = BftConsensusSimulator::new(validators, 1).unwrap();

        let (humans, human_keys) = make_keys("human", 3, 100);
        let gate = GovernanceExecutionGate::new(humans, 2).unwrap();
        let mut engine = MysticetiConsensusEngine::with_governance_gate("node_1".into(), gate);

        let proposal = SelfImprovementProposal::new(
            "agent_rlvr".into(),
            "Atualização constitucional de pesos".into(),
            "bafk2-weights".into(),
            arkhe_core::hash_blake3(b"canonical_rlvr_evidence"),
            1770000000,
        );

        // Before BFT commit -> Pending, blocked
        assert!(engine
            .commit_from_bft_simulator(&bft, 1, &proposal, ProposalScope::ProtectedWeights, &[],)
            .is_err());
        assert!(engine.applied_proposals().is_empty());

        // 3 of 4 validators approve -> FinalizedCommit
        for (vid, sk) in &val_keys[0..3] {
            let vote = BftVote::new_signed(vid.clone(), proposal.proposal_id, true, 1, sk).unwrap();
            bft.cast_vote(vote).unwrap();
        }
        assert_eq!(
            bft.evaluate_proposal(&proposal.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        // Protected weights still blocked without human quorum!
        assert!(engine
            .commit_from_bft_simulator(&bft, 1, &proposal, ProposalScope::ProtectedWeights, &[],)
            .is_err());
        assert!(engine.applied_proposals().is_empty());

        // Add 2 valid human Ed25519 attestations -> allowed and recorded!
        let att0 = HumanQuorumAttestation::new_signed(
            human_keys[0].0.clone(),
            &proposal,
            true,
            1770000020,
            &human_keys[0].1,
        )
        .unwrap();
        let att1 = HumanQuorumAttestation::new_signed(
            human_keys[1].0.clone(),
            &proposal,
            true,
            1770000021,
            &human_keys[1].1,
        )
        .unwrap();

        let permit = engine
            .commit_from_bft_simulator(
                &bft,
                1,
                &proposal,
                ProposalScope::ProtectedWeights,
                &[att0, att1],
            )
            .unwrap();
        assert_eq!(permit.proposal_id, proposal.proposal_id);
        assert_eq!(engine.applied_proposals(), &[proposal.proposal_id]);
    }
}
