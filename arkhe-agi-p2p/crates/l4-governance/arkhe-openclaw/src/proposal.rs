use arkhe_ann_spec::{
    verify_signed_rsi_evidence_envelope, ConvergenceBounds, RsiEvidenceError, RsiTrustRoots,
    SignedRsiEvidenceEnvelope, WindingAccumulatorState,
};
use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SelfImprovementProposal {
    pub proposal_id: Digest32,
    pub proposer_id: String,
    pub description: String,
    pub new_weights_cid: String,
    pub eval_verdict_hash: Digest32,
    pub submitted_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_evidence: Option<SignedRsiEvidenceEnvelope>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    rsi_accumulator_hash: Option<&'a Digest32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rsi_event_id: Option<&'a Digest32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rsi_publisher_pubkey: Option<&'a str>,
}

impl SelfImprovementProposal {
    fn compute_id(
        proposer_id: &str,
        description: &str,
        new_weights_cid: &str,
        eval_verdict_hash: &Digest32,
        submitted_at: u64,
    ) -> Digest32 {
        let payload = ProposalHashPayload {
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .expect("canonical CBOR serialization of proposal fields cannot fail");
        arkhe_core::hash_domain(PROPOSAL_HASH_DOMAIN, &encoded)
    }

    pub fn new(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
    ) -> Self {
        let proposal_id = Self::compute_id(
            &proposer_id,
            &description,
            &new_weights_cid,
            &eval_verdict_hash,
            submitted_at,
        );

        Self {
            proposal_id,
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
            rsi_evidence: None,
        }
    }

    /// Constructs a proposal bound to a [`SignedRsiEvidenceEnvelope`], pinning
    /// `eval_verdict_hash` to the envelope's canonical domain-separated digest.
    pub fn from_rsi_envelope(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        submitted_at: u64,
        rsi_evidence: SignedRsiEvidenceEnvelope,
    ) -> Result<Self, RsiEvidenceError> {
        let eval_verdict_hash = Digest32::from_hex(&rsi_evidence.envelope_digest).map_err(|e| {
            RsiEvidenceError::InvalidDigest {
                field: "envelope_digest",
                reason: e.to_string(),
            }
        })?;
        let proposal_id = Self::compute_id(
            &proposer_id,
            &description,
            &new_weights_cid,
            &eval_verdict_hash,
            submitted_at,
        );

        Ok(Self {
            proposal_id,
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
            rsi_evidence: Some(rsi_evidence),
        })
    }

    /// Recomputes the canonical proposal identifier from its header fields.
    pub fn expected_proposal_id(&self) -> Digest32 {
        Self::compute_id(
            &self.proposer_id,
            &self.description,
            &self.new_weights_cid,
            &self.eval_verdict_hash,
            self.submitted_at,
        )
    }

    /// Verifies the attached [`SignedRsiEvidenceEnvelope`] against pinned trust roots
    /// and convergence bounds, failing closed if the envelope is absent or unbound.
    pub fn verify_rsi_evidence(
        &self,
        trust_roots: &RsiTrustRoots,
        bounds: ConvergenceBounds,
    ) -> Result<WindingAccumulatorState, RsiEvidenceError> {
        let envelope = self
            .rsi_evidence
            .as_ref()
            .ok_or(RsiEvidenceError::MissingEvidenceEnvelope)?;
        let declared_digest = Digest32::from_hex(&envelope.envelope_digest).map_err(|e| {
            RsiEvidenceError::InvalidDigest {
                field: "envelope_digest",
                reason: e.to_string(),
            }
        })?;
        if declared_digest != self.eval_verdict_hash {
            return Err(RsiEvidenceError::EnvelopeDigestMismatch);
        }
        verify_signed_rsi_evidence_envelope(envelope, trust_roots, bounds)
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
