use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfImprovementProposal {
    pub proposal_id: Digest32,
    pub proposer_id: String,
    pub description: String,
    pub new_weights_cid: String,
    pub eval_verdict_hash: Digest32,
    pub submitted_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalVerdict {
    Pending,
    ApprovedByBft,
    Rejected,
    RequiresHumanQuorum,
}

impl SelfImprovementProposal {
    pub fn new(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
    ) -> Self {
        let mut data = Vec::new();
        data.extend_from_slice(proposer_id.as_bytes());
        data.extend_from_slice(description.as_bytes());
        data.extend_from_slice(new_weights_cid.as_bytes());
        data.extend_from_slice(eval_verdict_hash.as_bytes());
        data.extend_from_slice(&submitted_at.to_be_bytes());
        let proposal_id = arkhe_core::hash_blake3(&data);

        Self {
            proposal_id,
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proposal_hash() {
        let prop = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Fine-tuned LoRA weights for math reasoning".into(),
            "bafk2-blake3-lora".into(),
            arkhe_core::hash_blake3(b"verdict"),
            1770000000,
        );
        assert_ne!(prop.proposal_id, Digest32::ZERO);
    }
}
