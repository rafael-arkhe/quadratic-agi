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

const PROPOSAL_HASH_DOMAIN: &str = "ARKHE:OPENCLAW:SELF_IMPROVEMENT_PROPOSAL:v1";

#[derive(Serialize)]
struct ProposalHashPayload<'a> {
    proposer_id: &'a str,
    description: &'a str,
    new_weights_cid: &'a str,
    eval_verdict_hash: &'a Digest32,
    submitted_at: u64,
}

impl SelfImprovementProposal {
    pub fn new(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
    ) -> Self {
        let payload = ProposalHashPayload {
            proposer_id: &proposer_id,
            description: &description,
            new_weights_cid: &new_weights_cid,
            eval_verdict_hash: &eval_verdict_hash,
            submitted_at,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .expect("canonical CBOR serialization of proposal fields cannot fail");
        let proposal_id = arkhe_core::hash_domain(PROPOSAL_HASH_DOMAIN, &encoded);

        Self {
            proposal_id,
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
        }
    }

    /// Recomputes the canonical domain-separated proposal identifier from this proposal's fields.
    pub fn compute_id(&self) -> Digest32 {
        let payload = ProposalHashPayload {
            proposer_id: &self.proposer_id,
            description: &self.description,
            new_weights_cid: &self.new_weights_cid,
            eval_verdict_hash: &self.eval_verdict_hash,
            submitted_at: self.submitted_at,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .expect("canonical CBOR serialization of proposal fields cannot fail");
        arkhe_core::hash_domain(PROPOSAL_HASH_DOMAIN, &encoded)
    }

    /// Returns `true` iff `self.proposal_id` matches the canonical hash of the proposal fields.
    pub fn verify_id(&self) -> bool {
        self.proposal_id == self.compute_id()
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

    #[test]
    fn test_proposal_hash_resists_boundary_shifts() {
        let verdict = arkhe_core::hash_blake3(b"verdict");

        let prop_a = SelfImprovementProposal::new(
            "agent-a".into(),
            "bc".into(),
            "cid-1".into(),
            verdict,
            1770000000,
        );
        let prop_b = SelfImprovementProposal::new(
            "agent-ab".into(),
            "c".into(),
            "cid-1".into(),
            verdict,
            1770000000,
        );
        assert_ne!(
            prop_a.proposal_id, prop_b.proposal_id,
            "Shifted proposer_id/description boundaries must produce distinct proposal_ids"
        );

        let prop_c = SelfImprovementProposal::new(
            "agent-a".into(),
            "desc-x".into(),
            "yz".into(),
            verdict,
            1770000000,
        );
        let prop_d = SelfImprovementProposal::new(
            "agent-a".into(),
            "desc-xy".into(),
            "z".into(),
            verdict,
            1770000000,
        );
        assert_ne!(
            prop_c.proposal_id, prop_d.proposal_id,
            "Shifted description/new_weights_cid boundaries must produce distinct proposal_ids"
        );

        let prop_a_repeat = SelfImprovementProposal::new(
            "agent-a".into(),
            "bc".into(),
            "cid-1".into(),
            verdict,
            1770000000,
        );
        assert_eq!(prop_a.proposal_id, prop_a_repeat.proposal_id);
    }
}
