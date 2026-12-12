use arkhe_hyperspace_sdk::{ConsensusError, MysticetiDagState};
use arkhe_openclaw::{ProposalVerdict, SelfImprovementProposal};
use governance_sidecar::{
    current_unix_timestamp, GateDecisionLease, HumanQuorumCertificate, LeaseError, SidecarVerifier,
};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum ConsensusGovernanceError {
    #[error("Verificador do sidecar de governança não configurado (fail-closed)")]
    GovernanceVerifierNotConfigured,
    #[error("Falha na verificação de governança do sidecar: {0}")]
    Lease(#[from] LeaseError),
}

pub struct MysticetiConsensusEngine {
    pub node_id: String,
    pub dag: MysticetiDagState,
    governance_verifier: Option<SidecarVerifier>,
    accepted_weight_cids: Vec<String>,
    accepted_constitutional_updates: Vec<String>,
}

impl MysticetiConsensusEngine {
    pub fn new(node_id: String) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            governance_verifier: None,
            accepted_weight_cids: Vec::new(),
            accepted_constitutional_updates: Vec::new(),
        }
    }

    pub fn with_validators(
        node_id: String,
        validators: HashMap<String, [u8; 32]>,
    ) -> Result<Self, ConsensusError> {
        Ok(Self {
            node_id,
            dag: MysticetiDagState::with_validators(validators)?,
            governance_verifier: None,
            accepted_weight_cids: Vec::new(),
            accepted_constitutional_updates: Vec::new(),
        })
    }

    pub fn with_governance_verifier(node_id: String, verifier: SidecarVerifier) -> Self {
        Self {
            node_id,
            dag: MysticetiDagState::new(),
            governance_verifier: Some(verifier),
            accepted_weight_cids: Vec::new(),
            accepted_constitutional_updates: Vec::new(),
        }
    }

    pub fn accepted_weight_cids(&self) -> &[String] {
        &self.accepted_weight_cids
    }

    pub fn accepted_constitutional_updates(&self) -> &[String] {
        &self.accepted_constitutional_updates
    }

    /// Verifies a signed sidecar lease and (when `RequiresHumanQuorum` or protected update applies)
    /// a sidecar-verified `HumanQuorumCertificate` before accepting a weight CID update.
    pub fn accept_weight_update(
        &mut self,
        proposal: &SelfImprovementProposal,
        verdict: &ProposalVerdict,
        is_protected_update: bool,
        lease: &GateDecisionLease,
        human_quorum_cert: Option<&HumanQuorumCertificate>,
    ) -> Result<(), ConsensusGovernanceError> {
        let verifier = self
            .governance_verifier
            .as_ref()
            .ok_or(ConsensusGovernanceError::GovernanceVerifierNotConfigured)?;
        verifier.verify_proposal_commit(
            proposal,
            verdict,
            is_protected_update,
            lease,
            human_quorum_cert,
            current_unix_timestamp(),
        )?;
        self.accepted_weight_cids
            .push(proposal.new_weights_cid.clone());
        Ok(())
    }

    /// Constitutional updates are always protected under Invariant I-07 and MUST carry
    /// both a valid sidecar lease and a verified `HumanQuorumCertificate`.
    pub fn accept_constitutional_update(
        &mut self,
        proposal: &SelfImprovementProposal,
        verdict: &ProposalVerdict,
        lease: &GateDecisionLease,
        human_quorum_cert: Option<&HumanQuorumCertificate>,
    ) -> Result<(), ConsensusGovernanceError> {
        let verifier = self
            .governance_verifier
            .as_ref()
            .ok_or(ConsensusGovernanceError::GovernanceVerifierNotConfigured)?;
        verifier.verify_proposal_commit(
            proposal,
            verdict,
            true,
            lease,
            human_quorum_cert,
            current_unix_timestamp(),
        )?;
        self.accepted_constitutional_updates
            .push(proposal.proposal_id.to_hex());
        Ok(())
    }

    pub async fn start(&self) {
        println!("Node {} advancing DAG consensus rounds...", self.node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::hash_blake3;
    use arkhe_openclaw::BftVote;
    use ed25519_dalek::SigningKey;
    use governance_sidecar::{GovernanceConfig, GovernanceEngine, HumanQuorumSignature};

    fn key(seed: u64) -> SigningKey {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&seed.to_le_bytes());
        SigningKey::from_bytes(&b)
    }

    type KeyList = Vec<(String, SigningKey)>;

    fn setup_governance() -> (GovernanceEngine, KeyList, KeyList) {
        let mut validators = HashMap::new();
        let mut val_keys = Vec::new();
        for i in 0..4u64 {
            let sk = key(10 + i);
            let id = format!("v{i}");
            validators.insert(id.clone(), sk.verifying_key());
            val_keys.push((id, sk));
        }
        let mut human_ops = HashMap::new();
        let mut op_keys = Vec::new();
        for i in 0..2u64 {
            let sk = key(100 + i);
            let id = format!("op{i}");
            human_ops.insert(id.clone(), sk.verifying_key());
            op_keys.push((id, sk));
        }
        let engine = GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key: key(999),
            validators,
            byzantine_nodes: 1,
            human_operators: human_ops,
            human_quorum_threshold: 2,
            lease_ttl_secs: 120,
            ledger_path: None,
            trusted_telemetry_pubkeys: Vec::new(),
        })
        .unwrap();
        (engine, val_keys, op_keys)
    }

    #[test]
    fn test_hyperspace_rejects_without_human_quorum_and_accepts_with_certificate() {
        let (mut gov, val_keys, op_keys) = setup_governance();
        let mut consensus =
            MysticetiConsensusEngine::with_governance_verifier("hs-1".into(), gov.verifier());

        let proposal = SelfImprovementProposal::new(
            "quadratic-agi".into(),
            "Upgrade weights".into(),
            "bafk2-weights-v9".into(),
            hash_blake3(b"eval-ok"),
            current_unix_timestamp(),
        );
        let votes: Vec<BftVote> = val_keys[0..3]
            .iter()
            .map(|(id, sk)| {
                BftVote::new_signed(id.clone(), proposal.proposal_id, true, 1, sk).unwrap()
            })
            .collect();

        let sub = gov
            .submit_proposal("hs-1", proposal.clone(), 1, true, None, votes, None)
            .unwrap();
        assert_eq!(sub.verdict, ProposalVerdict::RequiresHumanQuorum);

        let sigs: Vec<HumanQuorumSignature> = op_keys
            .iter()
            .map(|(id, sk)| {
                HumanQuorumSignature::new_signed(
                    id.clone(),
                    &proposal,
                    &proposal.eval_verdict_hash.to_hex(),
                    sk,
                )
                .unwrap()
            })
            .collect();
        let certified = gov
            .submit_human_quorum_signatures("hs-1", &sub.proposal_id, sigs)
            .unwrap();
        let cert = certified.human_quorum_certificate.unwrap();
        let lease = certified.lease.unwrap();

        // Missing human quorum certificate when RequiresHumanQuorum applies -> rejected
        let err_missing = consensus.accept_weight_update(
            &proposal,
            &ProposalVerdict::RequiresHumanQuorum,
            true,
            &lease,
            None,
        );
        assert_eq!(
            err_missing,
            Err(ConsensusGovernanceError::Lease(
                LeaseError::MissingHumanQuorumCertificate
            ))
        );

        // Protected constitutional update with ApprovedByBft but no human quorum cert -> rejected
        let err_const = consensus.accept_constitutional_update(
            &proposal,
            &ProposalVerdict::ApprovedByBft,
            &lease,
            None,
        );
        assert_eq!(
            err_const,
            Err(ConsensusGovernanceError::Lease(
                LeaseError::ProtectedUpdateRequiresHumanQuorum
            ))
        );

        // Valid lease + verified human quorum certificate -> accepted
        consensus
            .accept_weight_update(
                &proposal,
                &ProposalVerdict::RequiresHumanQuorum,
                true,
                &lease,
                Some(&cert),
            )
            .unwrap();
        assert_eq!(consensus.accepted_weight_cids(), &["bafk2-weights-v9"]);

        consensus
            .accept_constitutional_update(
                &proposal,
                &ProposalVerdict::RequiresHumanQuorum,
                &lease,
                Some(&cert),
            )
            .unwrap();
        assert_eq!(consensus.accepted_constitutional_updates().len(), 1);
    }
}
