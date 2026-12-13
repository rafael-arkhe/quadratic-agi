use arkhe_ann_spec::canonical_codec::{hash_domain, to_canonical_cbor};
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Governance impact scope of a self-improvement proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalScope {
    /// Routine non-protected heuristic or runtime parameter update.
    Standard,
    /// Protected model weights update requiring human quorum canonification (I-07).
    ProtectedWeights,
    /// Constitutional invariant or governance rule amendment requiring human quorum (I-07).
    ConstitutionalAmendment,
}

impl ProposalScope {
    /// Returns `true` when this scope cannot execute on BFT approval alone.
    pub const fn requires_human_quorum(self) -> bool {
        matches!(self, Self::ProtectedWeights | Self::ConstitutionalAmendment)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfImprovementProposal {
    pub proposal_id: Digest32,
    pub proposer_id: String,
    pub description: String,
    pub new_weights_cid: String,
    pub eval_verdict_hash: Digest32,
    pub submitted_at: u64,
    pub scope: ProposalScope,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalVerdict {
    Pending,
    ApprovedByBft,
    Rejected,
    RequiresHumanQuorum,
}

const PROPOSAL_HASH_DOMAIN: &str = "ARKHE:OPENCLAW:SELF_IMPROVEMENT_PROPOSAL:v2";

#[derive(Serialize)]
struct ProposalHashPayload<'a> {
    proposer_id: &'a str,
    description: &'a str,
    new_weights_cid: &'a str,
    eval_verdict_hash: &'a Digest32,
    submitted_at: u64,
    scope: ProposalScope,
}

impl SelfImprovementProposal {
    pub fn new(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
        scope: ProposalScope,
    ) -> Self {
        let mut proposal = Self {
            proposal_id: Digest32::ZERO,
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
            scope,
        };
        proposal.proposal_id = proposal
            .compute_proposal_id()
            .expect("canonical CBOR serialization of proposal fields cannot fail");
        proposal
    }

    /// Recomputes the canonical domain-separated CBOR digest over all proposal fields,
    /// including `scope`.
    pub fn compute_proposal_id(&self) -> Result<Digest32, String> {
        let payload = ProposalHashPayload {
            proposer_id: &self.proposer_id,
            description: &self.description,
            new_weights_cid: &self.new_weights_cid,
            eval_verdict_hash: &self.eval_verdict_hash,
            submitted_at: self.submitted_at,
            scope: self.scope,
        };
        let encoded = to_canonical_cbor(&payload)?;
        Ok(hash_domain(PROPOSAL_HASH_DOMAIN, &encoded))
    }

    /// Returns `true` iff `self.proposal_id` matches the recomputed canonical digest of all fields.
    pub fn verify_proposal_id(&self) -> bool {
        self.compute_proposal_id()
            .map(|expected| expected == self.proposal_id)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::canonical_codec::hash_blake3;

    #[test]
    fn test_proposal_hash() {
        let prop = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Fine-tuned LoRA weights for math reasoning".into(),
            "bafk2-blake3-lora".into(),
            hash_blake3(b"verdict"),
            1770000000,
            ProposalScope::ProtectedWeights,
        );
        assert_ne!(prop.proposal_id, Digest32::ZERO);
        assert!(prop.verify_proposal_id());
    }

    #[test]
    fn test_proposal_hash_binds_scope_and_detects_tampering() {
        let verdict = hash_blake3(b"verdict");
        let prop_std = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Update".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        let prop_prot = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Update".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::ProtectedWeights,
        );
        let prop_const = SelfImprovementProposal::new(
            "agent-alpha".into(),
            "Update".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::ConstitutionalAmendment,
        );

        assert_ne!(prop_std.proposal_id, prop_prot.proposal_id);
        assert_ne!(prop_prot.proposal_id, prop_const.proposal_id);
        assert_ne!(prop_std.proposal_id, prop_const.proposal_id);

        let mut tampered = prop_prot.clone();
        tampered.scope = ProposalScope::Standard;
        assert!(!tampered.verify_proposal_id());
    }

    #[test]
    fn test_proposal_hash_resists_boundary_shifts() {
        let verdict = hash_blake3(b"verdict");

        let prop_a = SelfImprovementProposal::new(
            "agent-a".into(),
            "bc".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
        );
        let prop_b = SelfImprovementProposal::new(
            "agent-ab".into(),
            "c".into(),
            "cid-1".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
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
            ProposalScope::Standard,
        );
        let prop_d = SelfImprovementProposal::new(
            "agent-a".into(),
            "desc-xy".into(),
            "z".into(),
            verdict,
            1770000000,
            ProposalScope::Standard,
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
            ProposalScope::Standard,
        );
        assert_eq!(prop_a.proposal_id, prop_a_repeat.proposal_id);
    }
}
