use crate::proposal::SelfImprovementProposal;
use crate::reputation::AgentReputationTracker;
use arkhe_ann_spec::{ConvergenceBounds, RsiEvidenceError, RsiTrustRoots, WindingAccumulatorState};
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const BFT_VOTE_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_VOTE:v1";
const BFT_APPROVAL_RECEIPT_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_APPROVAL_RECEIPT:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum BftError {
    #[error("O simulador BFT requer pelo menos um validador registrado")]
    ZeroValidators,
    #[error("Limite bizantino excedido: byzantine_nodes ({byzantine_nodes}) * 3 >= total_nodes ({total_nodes})")]
    ByzantineThresholdExceeded {
        byzantine_nodes: usize,
        total_nodes: usize,
    },
    #[error("Validador não registrado: {0}")]
    UnregisteredVoter(String),
    #[error("O voto não está assinado (assinatura vazia)")]
    UnsignedVote,
    #[error("Assinatura Ed25519 malformada: esperado {expected} bytes, obtido {actual}")]
    MalformedSignature { expected: usize, actual: usize },
    #[error("Assinatura Ed25519 inválida para o validador: {voter_id}")]
    InvalidSignature { voter_id: String },
    #[error("Equivocação detectada para o validador '{voter_id}' na proposta {proposal_id} na rodada {round}")]
    EquivocationDetected {
        voter_id: String,
        proposal_id: Digest32,
        round: u64,
    },
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
    #[error("As raízes confiáveis RSI não podem estar vazias")]
    EmptyTrustRoots,
    #[error("Governança RSI não configurada neste nó")]
    GovernanceNotConfigured,
    #[error("Identificador da proposta diverge dos campos canônicos")]
    ProposalIdMismatch,
    #[error("A proposta não contém um envelope de evidências RSI assinado")]
    MissingRsiEvidence,
    #[error("Envelope de evidências RSI rejeitado: {0}")]
    InvalidRsiEvidence(#[from] RsiEvidenceError),
    #[error("A proposta {0} não foi admitida com envelope RSI verificado antes da votação BFT")]
    ProposalNotAdmitted(Digest32),
    #[error("A proposta {proposal_id} não atingiu quórum BFT de aprovação na rodada {round}")]
    ProposalNotCommitted { proposal_id: Digest32, round: u64 },
}

#[derive(Serialize)]
struct VoteSigningPayload<'a> {
    voter_id: &'a str,
    proposal_id: &'a Digest32,
    approve: bool,
    round: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVote {
    pub voter_id: String,
    pub proposal_id: Digest32,
    pub approve: bool,
    pub round: u64,
    pub signature: Vec<u8>,
}

impl BftVote {
    /// Computes the domain-separated canonical CBOR digest for signing/verifying a vote.
    pub fn signing_digest(&self) -> Result<Digest32, BftError> {
        let payload = VoteSigningPayload {
            voter_id: &self.voter_id,
            proposal_id: &self.proposal_id,
            approve: self.approve,
            round: self.round,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(BFT_VOTE_DOMAIN, &encoded))
    }

    /// Creates a new Ed25519-signed `BftVote`.
    pub fn new_signed(
        voter_id: String,
        proposal_id: Digest32,
        approve: bool,
        round: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, BftError> {
        let mut vote = Self {
            voter_id,
            proposal_id,
            approve,
            round,
            signature: Vec::new(),
        };
        let digest = vote.signing_digest()?;
        let sig = signing_key.sign(digest.as_bytes());
        vote.signature = sig.to_bytes().to_vec();
        Ok(vote)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BftRoundState {
    InProgress,
    FinalizedCommit,
    FinalizedReject,
    Timeout,
}

#[derive(Serialize)]
struct ApprovalReceiptPayload<'a> {
    proposal_id: &'a Digest32,
    round: u64,
    envelope_digest: &'a Digest32,
    final_accumulator_hash: &'a Digest32,
}

/// Post-quantum + Ed25519 hybrid approval receipt emitted upon BFT supermajority commit
/// of a verified RSI self-improvement proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftApprovalReceipt {
    pub proposal_id: Digest32,
    pub round: u64,
    pub envelope_digest: Digest32,
    pub final_accumulator_hash: Digest32,
    pub hybrid_signature: DistributedHybridSignature,
}

impl BftApprovalReceipt {
    pub fn signing_digest(&self) -> Result<Digest32, BftError> {
        let payload = ApprovalReceiptPayload {
            proposal_id: &self.proposal_id,
            round: self.round,
            envelope_digest: &self.envelope_digest,
            final_accumulator_hash: &self.final_accumulator_hash,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            BFT_APPROVAL_RECEIPT_DOMAIN,
            &encoded,
        ))
    }

    pub fn verify_against(
        &self,
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), CryptoError> {
        let Ok(digest) = self.signing_digest() else {
            return Err(CryptoError::InvalidPqcSignature);
        };
        self.hybrid_signature.verify_against(
            digest.as_bytes(),
            trusted_pqc_keys,
            trusted_ed25519_keys,
        )
    }
}

#[derive(Clone, Debug)]
struct AdmittedProposalRecord {
    envelope_digest: Digest32,
    final_accumulator_hash: Digest32,
}

type VoteKey = (Digest32, u64, String);

pub struct BftConsensusSimulator {
    validators: HashMap<String, VerifyingKey>,
    total_nodes: usize,
    byzantine_nodes: usize,
    quorum: usize,
    votes: HashMap<VoteKey, BftVote>,
    equivocators: HashSet<VoteKey>,
    reputation: AgentReputationTracker,
    rsi_trust_roots: Option<RsiTrustRoots>,
    convergence_bounds: ConvergenceBounds,
    require_rsi_admission: bool,
    admitted_proposals: HashMap<Digest32, AdmittedProposalRecord>,
}

impl BftConsensusSimulator {
    /// Initializes a fail-closed BFT consensus simulator with a registered validator set.
    ///
    /// Enforces ADR-004 safety invariants:
    /// - `total_nodes > 0`
    /// - `byzantine_nodes * 3 < total_nodes`
    /// - `quorum = ceil(2 * total_nodes / 3) >= 1`
    pub fn new(
        validators: HashMap<String, VerifyingKey>,
        byzantine_nodes: usize,
    ) -> Result<Self, BftError> {
        let total_nodes = validators.len();
        if total_nodes == 0 {
            return Err(BftError::ZeroValidators);
        }
        if byzantine_nodes
            .checked_mul(3)
            .is_none_or(|b3| b3 >= total_nodes)
        {
            return Err(BftError::ByzantineThresholdExceeded {
                byzantine_nodes,
                total_nodes,
            });
        }

        let quorum = total_nodes
            .checked_mul(2)
            .map(|n2| n2.div_ceil(3))
            .unwrap_or(usize::MAX);
        debug_assert!(quorum >= 1);

        Ok(Self {
            validators,
            total_nodes,
            byzantine_nodes,
            quorum,
            votes: HashMap::new(),
            equivocators: HashSet::new(),
            reputation: AgentReputationTracker::new(),
            rsi_trust_roots: None,
            convergence_bounds: ConvergenceBounds::default(),
            require_rsi_admission: false,
            admitted_proposals: HashMap::new(),
        })
    }

    /// Initializes a fail-closed BFT simulator that requires every proposal to pass
    /// [`arkhe_ann_spec::verify_signed_rsi_evidence_envelope`] against pinned trust roots
    /// and [`ConvergenceBounds`] before any BFT votes are admitted.
    pub fn new_with_rsi_governance(
        validators: HashMap<String, VerifyingKey>,
        byzantine_nodes: usize,
        trust_roots: RsiTrustRoots,
        convergence_bounds: ConvergenceBounds,
    ) -> Result<Self, BftError> {
        if trust_roots.ed25519_keys.is_empty() {
            return Err(BftError::EmptyTrustRoots);
        }
        let mut sim = Self::new(validators, byzantine_nodes)?;
        sim.rsi_trust_roots = Some(trust_roots);
        sim.convergence_bounds = convergence_bounds;
        sim.require_rsi_admission = true;
        Ok(sim)
    }

    /// Verifies and admits a [`SelfImprovementProposal`] backed by a signed RSI evidence
    /// envelope, failing closed on missing envelopes, untrusted keys, tampered payloads,
    /// or convergence bound violations.
    pub fn admit_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
    ) -> Result<WindingAccumulatorState, BftError> {
        let trust_roots = self
            .rsi_trust_roots
            .as_ref()
            .ok_or(BftError::GovernanceNotConfigured)?;
        if trust_roots.ed25519_keys.is_empty() {
            return Err(BftError::EmptyTrustRoots);
        }
        if proposal.proposal_id != proposal.expected_proposal_id() {
            return Err(BftError::ProposalIdMismatch);
        }
        if proposal.rsi_evidence.is_none() {
            return Err(BftError::MissingRsiEvidence);
        }

        let acc = proposal.verify_rsi_evidence(trust_roots, self.convergence_bounds)?;
        self.admitted_proposals.insert(
            proposal.proposal_id,
            AdmittedProposalRecord {
                envelope_digest: proposal.eval_verdict_hash,
                final_accumulator_hash: acc.accumulator_hash,
            },
        );
        Ok(acc)
    }

    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals.contains_key(proposal_id)
    }

    /// Emits a post-quantum ML-DSA-65 + Ed25519 [`BftApprovalReceipt`] for an admitted
    /// proposal that has reached [`BftRoundState::FinalizedCommit`].
    pub fn issue_approval_receipt(
        &self,
        proposal_id: &Digest32,
        round: u64,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<BftApprovalReceipt, BftError> {
        let admitted = self
            .admitted_proposals
            .get(proposal_id)
            .ok_or(BftError::ProposalNotAdmitted(*proposal_id))?;
        if self.evaluate_proposal(proposal_id, round) != BftRoundState::FinalizedCommit {
            return Err(BftError::ProposalNotCommitted {
                proposal_id: *proposal_id,
                round,
            });
        }

        let mut receipt = BftApprovalReceipt {
            proposal_id: *proposal_id,
            round,
            envelope_digest: admitted.envelope_digest,
            final_accumulator_hash: admitted.final_accumulator_hash,
            hybrid_signature: DistributedHybridSignature::sign(pqc_key, ed_key, &[]),
        };
        let digest = receipt.signing_digest()?;
        receipt.hybrid_signature =
            DistributedHybridSignature::sign(pqc_key, ed_key, digest.as_bytes());
        Ok(receipt)
    }

    pub fn total_nodes(&self) -> usize {
        self.total_nodes
    }

    pub fn byzantine_nodes(&self) -> usize {
        self.byzantine_nodes
    }

    pub fn quorum(&self) -> usize {
        self.quorum
    }

    pub fn reputation_tracker(&self) -> &AgentReputationTracker {
        &self.reputation
    }

    pub fn reputation_tracker_mut(&mut self) -> &mut AgentReputationTracker {
        &mut self.reputation
    }

    pub fn is_equivocator(&self, proposal_id: &Digest32, round: u64, voter_id: &str) -> bool {
        self.equivocators
            .contains(&(*proposal_id, round, voter_id.to_string()))
    }

    /// Validates validator membership, RSI proposal admission (when enabled), and Ed25519 signature,
    /// deduplicates identical replays, and detects/slashes equivocation for conflicting votes in the
    /// same `(proposal_id, round)`.
    pub fn cast_vote(&mut self, vote: BftVote) -> Result<(), BftError> {
        if self.require_rsi_admission && !self.admitted_proposals.contains_key(&vote.proposal_id) {
            return Err(BftError::ProposalNotAdmitted(vote.proposal_id));
        }

        let verifying_key = self
            .validators
            .get(&vote.voter_id)
            .ok_or_else(|| BftError::UnregisteredVoter(vote.voter_id.clone()))?;

        if vote.signature.is_empty() {
            return Err(BftError::UnsignedVote);
        }
        if vote.signature.len() != 64 {
            return Err(BftError::MalformedSignature {
                expected: 64,
                actual: vote.signature.len(),
            });
        }

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&vote.signature);
        let signature = Signature::from_bytes(&sig_bytes);

        let digest = vote.signing_digest()?;
        verifying_key
            .verify_strict(digest.as_bytes(), &signature)
            .map_err(|_| BftError::InvalidSignature {
                voter_id: vote.voter_id.clone(),
            })?;

        let key: VoteKey = (vote.proposal_id, vote.round, vote.voter_id.clone());

        if self.equivocators.contains(&key) {
            return Err(BftError::EquivocationDetected {
                voter_id: vote.voter_id,
                proposal_id: vote.proposal_id,
                round: vote.round,
            });
        }

        if let Some(existing) = self.votes.get(&key) {
            if existing.approve == vote.approve {
                // Identical replay: idempotent no-op.
                return Ok(());
            }

            // Conflicting vote in the same (proposal_id, round): equivocation!
            let voter_id = vote.voter_id;
            let proposal_id = vote.proposal_id;
            let round = vote.round;

            self.votes.remove(&key);
            self.equivocators.insert(key);
            self.reputation.get_or_register(&voter_id).record_dispute();

            return Err(BftError::EquivocationDetected {
                voter_id,
                proposal_id,
                round,
            });
        }

        self.votes.insert(key, vote);
        Ok(())
    }

    /// Evaluates BFT 2/3+ quorum for a specific `(proposal_id, round)`.
    /// In OpenCLAW-P2P: 20 nodes with up to 20% byzantine nodes (4 byzantine nodes).
    /// Supermajority required: ceil(2 * 20 / 3) = 14 votes.
    pub fn evaluate_proposal(&self, proposal_id: &Digest32, round: u64) -> BftRoundState {
        let mut approves = 0usize;
        let mut rejects = 0usize;

        for ((pid, r, _), vote) in &self.votes {
            if pid == proposal_id && *r == round {
                if vote.approve {
                    approves += 1;
                } else {
                    rejects += 1;
                }
            }
        }

        let round_equivocators = self
            .equivocators
            .iter()
            .filter(|(pid, r, _)| pid == proposal_id && *r == round)
            .count();

        if approves >= self.quorum {
            BftRoundState::FinalizedCommit
        } else if rejects >= self.quorum {
            BftRoundState::FinalizedReject
        } else if approves + rejects + round_equivocators >= self.total_nodes {
            BftRoundState::Timeout
        } else {
            BftRoundState::InProgress
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_validator_swarm(
        count: usize,
    ) -> (HashMap<String, VerifyingKey>, Vec<(String, SigningKey)>) {
        let mut registry = HashMap::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let signing_key = SigningKey::from_bytes(&seed);
            let voter_id = format!("node_{}", i);
            registry.insert(voter_id.clone(), signing_key.verifying_key());
            keys.push((voter_id, signing_key));
        }
        (registry, keys)
    }

    #[test]
    fn test_bft_20_nodes_20_percent_byzantine() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_weights_update");

        assert_eq!(sim.quorum(), 14);

        // 14 honest nodes vote approve (reaching 2/3 quorum = 14)
        for (voter_id, signing_key) in &keys[0..14] {
            let vote = BftVote::new_signed(voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        // 4 byzantine nodes vote reject
        for (voter_id, signing_key) in &keys[14..18] {
            let vote = BftVote::new_signed(voter_id.clone(), prop, false, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        let state = sim.evaluate_proposal(&prop, 1);
        assert_eq!(state, BftRoundState::FinalizedCommit);
    }

    #[test]
    fn test_ballot_stuffing_deduplicated() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_ballot_stuffing");

        let (voter_id, signing_key) = &keys[0];
        let vote = BftVote::new_signed(voter_id.clone(), prop, true, 1, signing_key).unwrap();

        // Single validator replays 14 identical signed approval votes
        for _ in 0..14 {
            sim.cast_vote(vote.clone()).unwrap();
        }

        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
    }

    #[test]
    fn test_rejects_unsigned_malformed_corrupted_and_unregistered_votes() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_forgery");

        let (voter_id, signing_key) = &keys[0];

        // 1. Unsigned vote
        let unsigned = BftVote {
            voter_id: voter_id.clone(),
            proposal_id: prop,
            approve: true,
            round: 1,
            signature: Vec::new(),
        };
        assert_eq!(sim.cast_vote(unsigned), Err(BftError::UnsignedVote));

        // 2. Malformed signature (wrong length)
        let malformed = BftVote {
            voter_id: voter_id.clone(),
            proposal_id: prop,
            approve: true,
            round: 1,
            signature: vec![0xAA; 16],
        };
        assert_eq!(
            sim.cast_vote(malformed),
            Err(BftError::MalformedSignature {
                expected: 64,
                actual: 16
            })
        );

        // 3. Corrupted signature (flipped byte)
        let mut corrupted =
            BftVote::new_signed(voter_id.clone(), prop, true, 1, signing_key).unwrap();
        corrupted.signature[0] ^= 0xFF;
        assert_eq!(
            sim.cast_vote(corrupted),
            Err(BftError::InvalidSignature {
                voter_id: voter_id.clone()
            })
        );

        // 4. Signed with wrong validator's key
        let wrong_key_vote =
            BftVote::new_signed(voter_id.clone(), prop, true, 1, &keys[1].1).unwrap();
        assert_eq!(
            sim.cast_vote(wrong_key_vote),
            Err(BftError::InvalidSignature {
                voter_id: voter_id.clone()
            })
        );

        // 5. Unregistered voter
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let unregistered =
            BftVote::new_signed("rogue_node".into(), prop, true, 1, &rogue_key).unwrap();
        assert_eq!(
            sim.cast_vote(unregistered),
            Err(BftError::UnregisteredVoter("rogue_node".into()))
        );

        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
    }

    #[test]
    fn test_cross_round_isolation() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_rounds");

        for (voter_id, signing_key) in &keys[0..14] {
            let vote = BftVote::new_signed(voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        assert_eq!(sim.evaluate_proposal(&prop, 2), BftRoundState::InProgress);
    }

    #[test]
    fn test_equivocation_disqualifies_and_slashes_reputation() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_equivocation");

        // 14 validators approve
        for (voter_id, signing_key) in &keys[0..14] {
            let vote = BftVote::new_signed(voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );

        // Validator 0 equivocates by also submitting a reject vote in the same round
        let (equivocator_id, equivocator_key) = &keys[0];
        let conflicting_vote =
            BftVote::new_signed(equivocator_id.clone(), prop, false, 1, equivocator_key).unwrap();
        assert_eq!(
            sim.cast_vote(conflicting_vote.clone()),
            Err(BftError::EquivocationDetected {
                voter_id: equivocator_id.clone(),
                proposal_id: prop,
                round: 1,
            })
        );

        // Equivocator's vote is removed from tally -> only 13 approvals left -> InProgress
        assert!(sim.is_equivocator(&prop, 1, equivocator_id));
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);

        // Reputation was slashed via record_dispute
        let rep = sim
            .reputation_tracker()
            .get(equivocator_id)
            .expect("equivocator must be recorded in reputation tracker");
        assert_eq!(rep.disputed_inferences, 1);
        assert!(rep.reputation_score < 1.0);

        // Replaying the conflicting vote stays rejected without double-slashing
        assert_eq!(
            sim.cast_vote(conflicting_vote),
            Err(BftError::EquivocationDetected {
                voter_id: equivocator_id.clone(),
                proposal_id: prop,
                round: 1,
            })
        );
        assert_eq!(
            sim.reputation_tracker()
                .get(equivocator_id)
                .unwrap()
                .disputed_inferences,
            1
        );
    }

    #[test]
    fn test_fail_closed_configuration_invariants() {
        // Zero validators rejected
        let empty = HashMap::new();
        assert_eq!(
            BftConsensusSimulator::new(empty, 0).err(),
            Some(BftError::ZeroValidators)
        );

        // byzantine_nodes * 3 >= total_nodes rejected
        let (registry_20, _) = make_validator_swarm(20);
        assert_eq!(
            BftConsensusSimulator::new(registry_20, 7).err(),
            Some(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: 7,
                total_nodes: 20,
            })
        );

        let (registry_3, _) = make_validator_swarm(3);
        assert_eq!(
            BftConsensusSimulator::new(registry_3, 1).err(),
            Some(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: 1,
                total_nodes: 3,
            })
        );

        // Valid minimal configs produce quorum >= 1
        let (registry_1, _) = make_validator_swarm(1);
        let sim_1 = BftConsensusSimulator::new(registry_1, 0).unwrap();
        assert_eq!(sim_1.quorum(), 1);

        let (registry_4, _) = make_validator_swarm(4);
        let sim_4 = BftConsensusSimulator::new(registry_4, 1).unwrap();
        assert_eq!(sim_4.quorum(), 3);
    }

    fn make_test_rsi_bundle() -> arkhe_ann_spec::RsiEvidenceBundle {
        use arkhe_ann_spec::{
            compute_nostr_state_digest,
            rsi_evidence::{
                RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord,
            },
            RsiEvidenceBundle, StepMetrics, RSI_STEP_DELTA_SCHEMA_VERSION,
        };

        let mut acc =
            WindingAccumulatorState::try_new(1000, 4, ConvergenceBounds::default()).unwrap();
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: 1_000_250,
            entropy_e6: 4_000,
            grad_norm_e6: 12_000,
            loss_e6: 500_000,
            metric_delta_hash: String::new(),
            mode: "sharp".into(),
            optimizer: "adam".into(),
            param_delta_hash: arkhe_core::hash_blake3(b"delta-param-1").to_hex(),
            purity_e6: 999_750,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.into(),
            script_version: "RSI-v3.3".into(),
            step_index: 1,
            visibility_e6: 760_000,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
        let delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&delta);
        let prev = acc.accumulator_hash;
        let next = acc
            .wind_step(&delta, &StepMetrics::new(1_000_250, 0, 4_000))
            .unwrap();
        let final_hash = next.to_hex();
        let delta_bundle_digest = arkhe_core::hash_blake3(delta_digest.as_bytes()).to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash.clone()),
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 16,
            effective_rank: 1.00025,
            lambda_ratio: Some(0.92),
            mode: "sharp".into(),
            purity: 0.99975,
            s_measure: 0.004,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: None,
            timestamp: "2026-12-12T08:00:00Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.76,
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
    fn test_rsi_admission_gate_and_hybrid_approval_receipt() {
        use arkhe_ann_spec::SignedRsiEvidenceEnvelope;

        let (registry, keys) = make_validator_swarm(4);
        let producer_key = SigningKey::from_bytes(&[55u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[56u8; 32]);
        let validator_pqc = MlDsa65KeyPair::generate();
        let validator_ed = &keys[0].1;

        // Fail closed on empty trust roots
        assert_eq!(
            BftConsensusSimulator::new_with_rsi_governance(
                registry.clone(),
                1,
                RsiTrustRoots::default(),
                ConvergenceBounds::default(),
            )
            .err(),
            Some(BftError::EmptyTrustRoots)
        );

        let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
        let mut sim = BftConsensusSimulator::new_with_rsi_governance(
            registry,
            1,
            roots,
            ConvergenceBounds::default(),
        )
        .unwrap();

        // 1. Unsigned proposal rejected
        let unsigned = SelfImprovementProposal::new(
            "proposer-1".into(),
            "missing envelope".into(),
            "cid-0".into(),
            arkhe_core::hash_blake3(b"fake"),
            1770000000,
        );
        assert_eq!(
            sim.admit_proposal(&unsigned),
            Err(BftError::MissingRsiEvidence)
        );

        // 2. Untrusted signer rejected
        let rogue_env =
            SignedRsiEvidenceEnvelope::sign_ed25519(make_test_rsi_bundle(), &rogue_key).unwrap();
        let rogue_prop = SelfImprovementProposal::from_rsi_envelope(
            "proposer-1".into(),
            "rogue".into(),
            "cid-1".into(),
            1770000001,
            rogue_env,
        )
        .unwrap();
        assert_eq!(
            sim.admit_proposal(&rogue_prop),
            Err(BftError::InvalidRsiEvidence(RsiEvidenceError::UntrustedKey))
        );

        // 3. Altered envelope rejected
        let mut tampered_env =
            SignedRsiEvidenceEnvelope::sign_ed25519(make_test_rsi_bundle(), &producer_key).unwrap();
        tampered_env.bundle.seed = 9999;
        let tampered_prop = SelfImprovementProposal::from_rsi_envelope(
            "proposer-1".into(),
            "tampered".into(),
            "cid-2".into(),
            1770000002,
            tampered_env,
        )
        .unwrap();
        assert_eq!(
            sim.admit_proposal(&tampered_prop),
            Err(BftError::InvalidRsiEvidence(
                RsiEvidenceError::EnvelopeDigestMismatch
            ))
        );

        // Votes for unadmitted proposal are blocked before BFT voting starts
        let blocked_vote = BftVote::new_signed(
            keys[0].0.clone(),
            tampered_prop.proposal_id,
            true,
            1,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(
            sim.cast_vote(blocked_vote),
            Err(BftError::ProposalNotAdmitted(tampered_prop.proposal_id))
        );

        // 4. Valid signed envelope is admitted, reaches BFT commit, and emits hybrid receipt
        let valid_env =
            SignedRsiEvidenceEnvelope::sign_ed25519(make_test_rsi_bundle(), &producer_key).unwrap();
        let valid_prop = SelfImprovementProposal::from_rsi_envelope(
            "proposer-1".into(),
            "verified rsi run".into(),
            "cid-3".into(),
            1770000003,
            valid_env,
        )
        .unwrap();
        let verified_acc = sim.admit_proposal(&valid_prop).unwrap();
        assert!(sim.is_proposal_admitted(&valid_prop.proposal_id));

        for (voter_id, signing_key) in &keys[0..3] {
            let vote = BftVote::new_signed(
                voter_id.clone(),
                valid_prop.proposal_id,
                true,
                1,
                signing_key,
            )
            .unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&valid_prop.proposal_id, 1),
            BftRoundState::FinalizedCommit
        );

        let receipt = sim
            .issue_approval_receipt(&valid_prop.proposal_id, 1, &validator_pqc, validator_ed)
            .unwrap();
        assert_eq!(
            receipt.final_accumulator_hash,
            verified_acc.accumulator_hash
        );
        assert!(receipt
            .verify_against(
                std::slice::from_ref(&validator_pqc.public),
                &[validator_ed.verifying_key().to_bytes()],
            )
            .is_ok());
    }
}
