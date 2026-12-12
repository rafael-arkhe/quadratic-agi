use crate::storage::ChunkStorage;
use arkhe_omninode_client::CidV1;
use arkhe_openclaw::{ProposalVerdict, SelfImprovementProposal};
use governance_sidecar::{
    current_unix_timestamp, GateDecisionLease, HumanQuorumCertificate, LeaseError, SidecarVerifier,
};
use std::sync::{Arc, Mutex};
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum OmniNodeGovernanceError {
    #[error("Verificador do sidecar de governança não configurado (fail-closed)")]
    GovernanceVerifierNotConfigured,
    #[error("CID dos pesos não corresponde ao CID aprovado na proposta")]
    WeightCidMismatch,
    #[error("Falha na verificação de governança do sidecar: {0}")]
    Lease(#[from] LeaseError),
}

pub struct OmniNodeServer {
    pub storage: ChunkStorage,
    pub port: u16,
    governance_verifier: Option<SidecarVerifier>,
    accepted_constitutional_updates: Arc<Mutex<Vec<String>>>,
}

impl OmniNodeServer {
    pub fn new(storage: ChunkStorage, port: u16) -> Self {
        Self {
            storage,
            port,
            governance_verifier: None,
            accepted_constitutional_updates: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_governance_verifier(
        storage: ChunkStorage,
        port: u16,
        verifier: SidecarVerifier,
    ) -> Self {
        Self {
            storage,
            port,
            governance_verifier: Some(verifier),
            accepted_constitutional_updates: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Verifies sidecar lease and (when required) human quorum certificate before accepting
    /// and storing a model weight CID chunk.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_weight_cid(
        &self,
        cid: CidV1,
        data: Vec<u8>,
        proposal: &SelfImprovementProposal,
        verdict: &ProposalVerdict,
        is_protected_update: bool,
        lease: &GateDecisionLease,
        human_quorum_cert: Option<&HumanQuorumCertificate>,
    ) -> Result<(), OmniNodeGovernanceError> {
        let verifier = self
            .governance_verifier
            .as_ref()
            .ok_or(OmniNodeGovernanceError::GovernanceVerifierNotConfigured)?;
        if cid.to_string_repr() != proposal.new_weights_cid {
            return Err(OmniNodeGovernanceError::WeightCidMismatch);
        }
        verifier.verify_proposal_commit(
            proposal,
            verdict,
            is_protected_update,
            lease,
            human_quorum_cert,
            current_unix_timestamp(),
        )?;
        self.storage.put(cid, data);
        Ok(())
    }

    /// Constitutional updates are always protected under Invariant I-07 and require
    /// a valid sidecar lease plus a verified `HumanQuorumCertificate`.
    pub fn accept_constitutional_update(
        &self,
        proposal: &SelfImprovementProposal,
        verdict: &ProposalVerdict,
        lease: &GateDecisionLease,
        human_quorum_cert: Option<&HumanQuorumCertificate>,
    ) -> Result<(), OmniNodeGovernanceError> {
        let verifier = self
            .governance_verifier
            .as_ref()
            .ok_or(OmniNodeGovernanceError::GovernanceVerifierNotConfigured)?;
        verifier.verify_proposal_commit(
            proposal,
            verdict,
            true,
            lease,
            human_quorum_cert,
            current_unix_timestamp(),
        )?;
        let mut updates = self.accepted_constitutional_updates.lock().unwrap();
        updates.push(proposal.proposal_id.to_hex());
        Ok(())
    }

    pub fn accepted_constitutional_updates(&self) -> Vec<String> {
        self.accepted_constitutional_updates.lock().unwrap().clone()
    }

    pub async fn run(&self) {
        println!("OmniNode server listening on 0.0.0.0:{}", self.port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_core::hash_blake3;
    use arkhe_openclaw::BftVote;
    use ed25519_dalek::SigningKey;
    use governance_sidecar::{GovernanceConfig, GovernanceEngine, HumanQuorumSignature};
    use std::collections::HashMap;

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
            let sk = key(20 + i);
            let id = format!("v{i}");
            validators.insert(id.clone(), sk.verifying_key());
            val_keys.push((id, sk));
        }
        let mut human_ops = HashMap::new();
        let mut op_keys = Vec::new();
        for i in 0..2u64 {
            let sk = key(200 + i);
            let id = format!("op{i}");
            human_ops.insert(id.clone(), sk.verifying_key());
            op_keys.push((id, sk));
        }
        let engine = GovernanceEngine::new(GovernanceConfig {
            sidecar_signing_key: key(888),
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
    fn test_omninode_rejects_unverified_weight_cid_and_accepts_certified() {
        let (mut gov, val_keys, op_keys) = setup_governance();
        let storage = ChunkStorage::new();
        let server =
            OmniNodeServer::with_governance_verifier(storage.clone(), 9001, gov.verifier());

        let weight_bytes = b"lora-weight-tensor-v2".to_vec();
        let cid = CidV1::from_bytes(&weight_bytes);

        let proposal = SelfImprovementProposal::new(
            "quadratic-agi".into(),
            "Store new weights".into(),
            cid.to_string_repr(),
            hash_blake3(b"eval-verdict"),
            current_unix_timestamp(),
        );
        let votes: Vec<BftVote> = val_keys[0..3]
            .iter()
            .map(|(id, sk)| {
                BftVote::new_signed(id.clone(), proposal.proposal_id, true, 1, sk).unwrap()
            })
            .collect();

        let sub = gov
            .submit_proposal("omninode", proposal.clone(), 1, true, None, votes, None)
            .unwrap();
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
            .submit_human_quorum_signatures("omninode", &sub.proposal_id, sigs)
            .unwrap();
        let cert = certified.human_quorum_certificate.unwrap();
        let lease = certified.lease.unwrap();

        // Missing human quorum cert -> rejected and NOT stored
        let err = server.accept_weight_cid(
            cid.clone(),
            weight_bytes.clone(),
            &proposal,
            &ProposalVerdict::RequiresHumanQuorum,
            true,
            &lease,
            None,
        );
        assert_eq!(
            err,
            Err(OmniNodeGovernanceError::Lease(
                LeaseError::MissingHumanQuorumCertificate
            ))
        );
        assert!(storage.get(&cid).is_none());

        // Valid lease + human quorum cert -> accepted and stored
        server
            .accept_weight_cid(
                cid.clone(),
                weight_bytes.clone(),
                &proposal,
                &ProposalVerdict::RequiresHumanQuorum,
                true,
                &lease,
                Some(&cert),
            )
            .unwrap();
        assert_eq!(storage.get(&cid), Some(weight_bytes));
    }
}
