use arkhe_ann_spec::{
    verify_rsi_evidence_bundle, RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy,
    WindingAccumulatorState,
};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_accumulator_hash: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_event_id: Option<Digest32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsi_publisher_pubkey: Option<String>,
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
    pub fn new(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
    ) -> Self {
        Self::build_internal(
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
            None,
            None,
            None,
        )
    }

    /// Constructs a [`SelfImprovementProposal`] cryptographically bound to a verified RSI evidence bundle.
    ///
    /// Fails closed if NIP-01 BIP-340 verification, metadata consistency, or convergence bounds fail.
    pub fn new_with_rsi_evidence(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
        bundle: &RsiEvidenceBundle,
        policy: &RsiVerificationPolicy,
    ) -> Result<(Self, WindingAccumulatorState), RsiEvidenceError> {
        let acc = verify_rsi_evidence_bundle(bundle, policy)?;
        let event_id_hex = bundle.nostr_event.id.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("ausência de nostr_event.id".to_string())
        })?;
        let event_id =
            Digest32::from_hex(event_id_hex).map_err(|e| RsiEvidenceError::InvalidDigest {
                field: "nostr_event.id",
                reason: e.to_string(),
            })?;
        let publisher_pubkey = bundle.nostr_event.pubkey.clone().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "ausência de nostr_event.pubkey".to_string(),
            )
        })?;

        let proposal = Self::build_internal(
            proposer_id,
            description,
            new_weights_cid,
            eval_verdict_hash,
            submitted_at,
            Some(acc.accumulator_hash),
            Some(event_id),
            Some(publisher_pubkey),
        );
        Ok((proposal, acc))
    }

    /// Re-verifies an RSI evidence bundle against `policy` and confirms it matches the proposal's bound fields.
    pub fn verify_rsi_evidence(
        &self,
        bundle: &RsiEvidenceBundle,
        policy: &RsiVerificationPolicy,
    ) -> Result<WindingAccumulatorState, RsiEvidenceError> {
        let acc = verify_rsi_evidence_bundle(bundle, policy)?;
        let expected_acc = self.rsi_accumulator_hash.ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "proposta sem rsi_accumulator_hash vinculado".to_string(),
            )
        })?;
        let expected_event_id = self.rsi_event_id.ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "proposta sem rsi_event_id vinculado".to_string(),
            )
        })?;
        let expected_pubkey = self.rsi_publisher_pubkey.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "proposta sem rsi_publisher_pubkey vinculado".to_string(),
            )
        })?;

        if expected_acc != acc.accumulator_hash {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "proposal.rsi_accumulator_hash",
                expected: expected_acc.to_hex(),
                actual: acc.accumulator_hash.to_hex(),
            });
        }
        let actual_event_id = bundle.nostr_event.id.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("ausência de nostr_event.id".to_string())
        })?;
        if expected_event_id.to_hex() != actual_event_id {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "proposal.rsi_event_id",
                expected: expected_event_id.to_hex(),
                actual: actual_event_id.to_string(),
            });
        }
        let actual_pubkey = bundle.nostr_event.pubkey.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "ausência de nostr_event.pubkey".to_string(),
            )
        })?;
        if expected_pubkey != actual_pubkey {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "proposal.rsi_publisher_pubkey",
                expected: expected_pubkey.to_string(),
                actual: actual_pubkey.to_string(),
            });
        }

        Ok(acc)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_internal(
        proposer_id: String,
        description: String,
        new_weights_cid: String,
        eval_verdict_hash: Digest32,
        submitted_at: u64,
        rsi_accumulator_hash: Option<Digest32>,
        rsi_event_id: Option<Digest32>,
        rsi_publisher_pubkey: Option<String>,
    ) -> Self {
        let payload = ProposalHashPayload {
            proposer_id: &proposer_id,
            description: &description,
            new_weights_cid: &new_weights_cid,
            eval_verdict_hash: &eval_verdict_hash,
            submitted_at,
            rsi_accumulator_hash: rsi_accumulator_hash.as_ref(),
            rsi_event_id: rsi_event_id.as_ref(),
            rsi_publisher_pubkey: rsi_publisher_pubkey.as_deref(),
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
            rsi_accumulator_hash,
            rsi_event_id,
            rsi_publisher_pubkey,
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
