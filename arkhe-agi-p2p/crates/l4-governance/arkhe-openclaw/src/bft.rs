use crate::proposal::SelfImprovementProposal;
use crate::reputation::AgentReputationTracker;
use arkhe_ann_spec::{
    RsiEvidenceBundle, RsiEvidenceError, RsiVerificationPolicy, WindingAccumulatorState,
};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const BFT_VOTE_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_VOTE:v1";
const BFT_VALIDATOR_SET_DOMAIN: &str = "ARKHE:OPENCLAW:VALIDATOR_SET:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum BftError {
    #[error("O simulador BFT requer pelo menos um validador registrado")]
    ZeroValidators,
    #[error("Limite bizantino excedido: byzantine_nodes ({byzantine_nodes}) * 3 >= total_nodes ({total_nodes})")]
    ByzantineThresholdExceeded {
        byzantine_nodes: usize,
        total_nodes: usize,
    },
    #[error("Chave pública Ed25519 duplicada entre os validadores '{first_voter_id}' e '{duplicate_voter_id}'")]
    DuplicateVerifyingKey {
        first_voter_id: String,
        duplicate_voter_id: String,
    },
    #[error("Validador não registrado: {0}")]
    UnregisteredVoter(String),
    #[error("Validador penalizado por equivocação não pode votar: {voter_id}")]
    ValidatorSlashed { voter_id: String },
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
    #[error("Política de verificação RSI não configurada (falha fechada)")]
    RsiPolicyNotConfigured,
    #[error("Evidência RSI rejeitada pelo portão L4: {0}")]
    RsiEvidenceRejected(#[from] RsiEvidenceError),
    #[error("Proposta {0} não foi admitida pelo portão de evidências RSI")]
    ProposalNotAdmitted(Digest32),
}

/// Reusable fail-closed L4 admission gate for RSI self-improvement proposals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsiAdmissionGate {
    policy: RsiVerificationPolicy,
}

impl RsiAdmissionGate {
    /// Creates an admission gate with the given [`RsiVerificationPolicy`].
    pub fn new(policy: RsiVerificationPolicy) -> Self {
        Self { policy }
    }

    /// Creates a fail-closed admission gate with an empty trusted publisher pubkey set.
    pub fn fail_closed_empty() -> Self {
        Self {
            policy: RsiVerificationPolicy::fail_closed_empty(),
        }
    }

    pub fn policy(&self) -> &RsiVerificationPolicy {
        &self.policy
    }

    /// Verifies an RSI evidence bundle and its cryptographic binding to `proposal`.
    pub fn verify_and_admit(
        &self,
        proposal: &SelfImprovementProposal,
        bundle: &RsiEvidenceBundle,
    ) -> Result<WindingAccumulatorState, BftError> {
        let acc = proposal.verify_rsi_evidence(bundle, &self.policy)?;
        Ok(acc)
    }
}

#[derive(Serialize)]
struct ValidatorSetEntry<'a> {
    voter_id: &'a str,
    verifying_key: [u8; 32],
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

type VoteKey = (Digest32, u64, String);
type RoundKey = (Digest32, u64);

pub struct BftConsensusSimulator {
    validators: HashMap<String, VerifyingKey>,
    validator_set_hash: Digest32,
    total_nodes: usize,
    byzantine_nodes: usize,
    quorum: usize,
    votes: HashMap<VoteKey, BftVote>,
    equivocators: HashSet<VoteKey>,
    slashed_validators: HashSet<String>,
    latched_states: HashMap<RoundKey, BftRoundState>,
    reputation: AgentReputationTracker,
    rsi_gate: Option<RsiAdmissionGate>,
    admitted_proposals: HashMap<Digest32, WindingAccumulatorState>,
}

impl BftConsensusSimulator {
    /// Initializes a fail-closed BFT consensus simulator with a registered validator set.
    ///
    /// Enforces ADR-004 safety invariants:
    /// - `total_nodes > 0`
    /// - `byzantine_nodes * 3 < total_nodes`
    /// - All validator `VerifyingKey` 32-byte encodings are unique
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

        let mut sorted_validators: Vec<(&str, [u8; 32])> = validators
            .iter()
            .map(|(voter_id, vk)| (voter_id.as_str(), vk.to_bytes()))
            .collect();
        sorted_validators.sort_unstable_by(|a, b| a.0.cmp(b.0));

        let mut seen_keys: HashMap<[u8; 32], &str> = HashMap::with_capacity(total_nodes);
        for &(voter_id, key_bytes) in &sorted_validators {
            if let Some(&first_voter_id) = seen_keys.get(&key_bytes) {
                return Err(BftError::DuplicateVerifyingKey {
                    first_voter_id: first_voter_id.to_string(),
                    duplicate_voter_id: voter_id.to_string(),
                });
            }
            seen_keys.insert(key_bytes, voter_id);
        }

        let entries: Vec<ValidatorSetEntry<'_>> = sorted_validators
            .iter()
            .map(|&(voter_id, verifying_key)| ValidatorSetEntry {
                voter_id,
                verifying_key,
            })
            .collect();
        let encoded = arkhe_core::to_canonical_cbor(&entries)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        let validator_set_hash = arkhe_core::hash_domain(BFT_VALIDATOR_SET_DOMAIN, &encoded);

        let quorum = total_nodes
            .checked_mul(2)
            .map(|n2| n2.div_ceil(3))
            .unwrap_or(usize::MAX);
        debug_assert!(quorum >= 1);

        Ok(Self {
            validators,
            validator_set_hash,
            total_nodes,
            byzantine_nodes,
            quorum,
            votes: HashMap::new(),
            equivocators: HashSet::new(),
            slashed_validators: HashSet::new(),
            latched_states: HashMap::new(),
            reputation: AgentReputationTracker::new(),
            rsi_gate: None,
            admitted_proposals: HashMap::new(),
        })
    }

    /// Initializes a BFT consensus simulator with an active fail-closed RSI admission policy.
    ///
    /// When configured, proposals must pass [`Self::register_rsi_proposal`] before any validator
    /// can cast a vote on them.
    pub fn new_with_rsi_policy(
        validators: HashMap<String, VerifyingKey>,
        byzantine_nodes: usize,
        rsi_policy: RsiVerificationPolicy,
    ) -> Result<Self, BftError> {
        let mut sim = Self::new(validators, byzantine_nodes)?;
        sim.rsi_gate = Some(RsiAdmissionGate::new(rsi_policy));
        Ok(sim)
    }

    /// Configures or updates the RSI evidence verification policy on this simulator.
    pub fn set_rsi_policy(&mut self, rsi_policy: RsiVerificationPolicy) {
        self.rsi_gate = Some(RsiAdmissionGate::new(rsi_policy));
    }

    /// Verifies and admits a [`SelfImprovementProposal`] backed by a signed RSI evidence bundle.
    ///
    /// Fails closed if no RSI policy is configured, if `arkhe-ann-spec` rejects the bundle,
    /// or if the proposal's bound fields do not match the verified evidence.
    pub fn register_rsi_proposal(
        &mut self,
        proposal: &SelfImprovementProposal,
        bundle: &RsiEvidenceBundle,
    ) -> Result<&WindingAccumulatorState, BftError> {
        let gate = self
            .rsi_gate
            .as_ref()
            .ok_or(BftError::RsiPolicyNotConfigured)?;
        let acc = gate.verify_and_admit(proposal, bundle)?;
        self.admitted_proposals.insert(proposal.proposal_id, acc);
        Ok(self
            .admitted_proposals
            .get(&proposal.proposal_id)
            .expect("just inserted admitted proposal"))
    }

    pub fn is_proposal_admitted(&self, proposal_id: &Digest32) -> bool {
        self.admitted_proposals.contains_key(proposal_id)
    }

    pub fn admitted_accumulator(&self, proposal_id: &Digest32) -> Option<&WindingAccumulatorState> {
        self.admitted_proposals.get(proposal_id)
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

    pub fn validator_set_hash(&self) -> Digest32 {
        self.validator_set_hash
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

    pub fn is_slashed(&self, voter_id: &str) -> bool {
        self.slashed_validators.contains(voter_id)
    }

    /// Validates validator membership, RSI proposal admission (when configured), and Ed25519
    /// signature, enforces persistent slashing, deduplicates identical replays, detects/slashes
    /// equivocation for conflicting votes in the same `(proposal_id, round)`, and latches
    /// terminal round states.
    pub fn cast_vote(&mut self, vote: BftVote) -> Result<(), BftError> {
        if self.rsi_gate.is_some() && !self.admitted_proposals.contains_key(&vote.proposal_id) {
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

        let round_key: RoundKey = (vote.proposal_id, vote.round);
        let key: VoteKey = (vote.proposal_id, vote.round, vote.voter_id.clone());

        if self.equivocators.contains(&key) {
            return Err(BftError::EquivocationDetected {
                voter_id: vote.voter_id,
                proposal_id: vote.proposal_id,
                round: vote.round,
            });
        }

        if self.slashed_validators.contains(&vote.voter_id) {
            return Err(BftError::ValidatorSlashed {
                voter_id: vote.voter_id,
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
            let is_latched = self.latched_states.contains_key(&round_key);

            if !is_latched {
                self.votes.remove(&key);
            }
            self.equivocators.insert(key);
            self.slashed_validators.insert(voter_id.clone());
            self.reputation.get_or_register(&voter_id).record_dispute();

            if !is_latched {
                self.latch_if_terminal(&proposal_id, round);
            }

            return Err(BftError::EquivocationDetected {
                voter_id,
                proposal_id,
                round,
            });
        }

        let proposal_id = vote.proposal_id;
        let round = vote.round;
        self.votes.insert(key, vote);
        self.latch_if_terminal(&proposal_id, round);
        Ok(())
    }

    fn latch_if_terminal(&mut self, proposal_id: &Digest32, round: u64) {
        let round_key = (*proposal_id, round);
        if self.latched_states.contains_key(&round_key) {
            return;
        }
        let state = self.compute_round_state(proposal_id, round);
        if state != BftRoundState::InProgress {
            self.latched_states.insert(round_key, state);
        }
    }

    fn compute_round_state(&self, proposal_id: &Digest32, round: u64) -> BftRoundState {
        let mut approves = 0usize;
        let mut rejects = 0usize;
        let mut voted_in_round = HashSet::new();

        for ((pid, r, voter_id), vote) in &self.votes {
            if pid == proposal_id && *r == round {
                voted_in_round.insert(voter_id.as_str());
                if vote.approve {
                    approves += 1;
                } else {
                    rejects += 1;
                }
            }
        }

        if approves >= self.quorum {
            return BftRoundState::FinalizedCommit;
        }
        if rejects >= self.quorum {
            return BftRoundState::FinalizedReject;
        }

        let remaining = self
            .validators
            .keys()
            .filter(|voter_id| {
                !voted_in_round.contains(voter_id.as_str())
                    && !self.slashed_validators.contains(*voter_id)
            })
            .count();

        if approves.saturating_add(remaining) < self.quorum
            && rejects.saturating_add(remaining) < self.quorum
        {
            BftRoundState::Timeout
        } else {
            BftRoundState::InProgress
        }
    }

    /// Evaluates BFT 2/3+ quorum for a specific `(proposal_id, round)`.
    /// In OpenCLAW-P2P: 20 nodes with up to 20% byzantine nodes (4 byzantine nodes).
    /// Supermajority required: ceil(2 * 20 / 3) = 14 votes.
    pub fn evaluate_proposal(&self, proposal_id: &Digest32, round: u64) -> BftRoundState {
        if let Some(latched) = self.latched_states.get(&(*proposal_id, round)) {
            return latched.clone();
        }
        self.compute_round_state(proposal_id, round)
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
        let prop = arkhe_core::hash_blake3(b"proposal_equivocation_pre_finality");

        // 13 validators approve (below quorum of 14 -> round is still InProgress)
        for (voter_id, signing_key) in &keys[0..13] {
            let vote = BftVote::new_signed(voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);

        // Validator 0 equivocates before finalization by also submitting a reject vote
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

        // Pre-finalization equivocator's vote is removed from tally (12 approvals left)
        assert!(sim.is_equivocator(&prop, 1, equivocator_id));
        assert!(sim.is_slashed(equivocator_id));
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);

        // One more approval reaches 13 (not 14), proving validator 0's vote was removed
        let vote_13 = BftVote::new_signed(keys[13].0.clone(), prop, true, 1, &keys[13].1).unwrap();
        sim.cast_vote(vote_13).unwrap();
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);

        // Reputation was slashed via record_dispute
        let rep = sim
            .reputation_tracker()
            .get(equivocator_id)
            .expect("equivocator must be recorded in reputation tracker");
        assert_eq!(rep.disputed_inferences(), 1);
        assert!(rep.reputation_score() < 1.0);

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
                .disputed_inferences(),
            1
        );

        // A 14th valid approval (keys[14]) now finalizes the round
        let vote_14 = BftVote::new_signed(keys[14].0.clone(), prop, true, 1, &keys[14].1).unwrap();
        sim.cast_vote(vote_14).unwrap();
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
    }

    #[test]
    fn test_post_finalization_equivocation_slashes_without_reverting_commit() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_latched_finality");

        // 14 of 20 validators approve -> latches FinalizedCommit
        for (voter_id, signing_key) in &keys[0..14] {
            let vote = BftVote::new_signed(voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );

        // Validator 0 sends a late conflicting reject vote in the finalized round
        let (equivocator_id, equivocator_key) = &keys[0];
        let conflicting_vote =
            BftVote::new_signed(equivocator_id.clone(), prop, false, 1, equivocator_key).unwrap();
        assert_eq!(
            sim.cast_vote(conflicting_vote),
            Err(BftError::EquivocationDetected {
                voter_id: equivocator_id.clone(),
                proposal_id: prop,
                round: 1,
            })
        );

        // Validator is slashed, but the latched FinalizedCommit verdict never reverts
        assert!(sim.is_equivocator(&prop, 1, equivocator_id));
        assert!(sim.is_slashed(equivocator_id));
        assert_eq!(
            sim.reputation_tracker()
                .get(equivocator_id)
                .unwrap()
                .disputed_inferences(),
            1
        );
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
    }

    #[test]
    fn test_slashed_validator_rejected_across_rounds_and_proposals() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop_1 = arkhe_core::hash_blake3(b"proposal_1");
        let prop_2 = arkhe_core::hash_blake3(b"proposal_2");

        let (byz_id, byz_key) = &keys[0];
        let approve_r1 = BftVote::new_signed(byz_id.clone(), prop_1, true, 1, byz_key).unwrap();
        let reject_r1 = BftVote::new_signed(byz_id.clone(), prop_1, false, 1, byz_key).unwrap();

        sim.cast_vote(approve_r1).unwrap();
        assert_eq!(
            sim.cast_vote(reject_r1),
            Err(BftError::EquivocationDetected {
                voter_id: byz_id.clone(),
                proposal_id: prop_1,
                round: 1,
            })
        );
        assert!(sim.is_slashed(byz_id));

        // Attempt to vote in round 2 of the same proposal -> ValidatorSlashed
        let vote_r2 = BftVote::new_signed(byz_id.clone(), prop_1, true, 2, byz_key).unwrap();
        assert_eq!(
            sim.cast_vote(vote_r2),
            Err(BftError::ValidatorSlashed {
                voter_id: byz_id.clone(),
            })
        );

        // Attempt to vote on a completely different proposal -> ValidatorSlashed
        let vote_prop_2 = BftVote::new_signed(byz_id.clone(), prop_2, true, 1, byz_key).unwrap();
        assert_eq!(
            sim.cast_vote(vote_prop_2),
            Err(BftError::ValidatorSlashed {
                voter_id: byz_id.clone(),
            })
        );
    }

    #[test]
    fn test_rejects_duplicate_verifying_keys() {
        let (mut registry, keys) = make_validator_swarm(4);
        // Register a fifth validator reusing node_0's Ed25519 verifying key
        registry.insert("sybil_clone".to_string(), keys[0].1.verifying_key());

        assert_eq!(
            BftConsensusSimulator::new(registry, 1).err(),
            Some(BftError::DuplicateVerifyingKey {
                first_voter_id: "node_0".to_string(),
                duplicate_voter_id: "sybil_clone".to_string(),
            })
        );
    }

    #[test]
    fn test_unreachable_round_transitions_to_timeout_early() {
        let (registry, keys) = make_validator_swarm(20);
        let mut sim = BftConsensusSimulator::new(registry, 4).unwrap();
        let prop_split = arkhe_core::hash_blake3(b"proposal_split_timeout");

        // 7 approves + 6 rejects -> remaining 7 -> approves + remaining = 14 >= 14 (still InProgress)
        for (voter_id, signing_key) in &keys[0..7] {
            let vote =
                BftVote::new_signed(voter_id.clone(), prop_split, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        for (voter_id, signing_key) in &keys[7..13] {
            let vote =
                BftVote::new_signed(voter_id.clone(), prop_split, false, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop_split, 1),
            BftRoundState::InProgress
        );

        // 7th reject -> remaining 6 -> neither 7+6 nor 7+6 can reach quorum 14 -> immediate Timeout
        let vote_13 =
            BftVote::new_signed(keys[13].0.clone(), prop_split, false, 1, &keys[13].1).unwrap();
        sim.cast_vote(vote_13).unwrap();
        assert_eq!(
            sim.evaluate_proposal(&prop_split, 1),
            BftRoundState::Timeout
        );

        // Additional votes cannot change latched Timeout
        let vote_14 =
            BftVote::new_signed(keys[14].0.clone(), prop_split, true, 1, &keys[14].1).unwrap();
        sim.cast_vote(vote_14).unwrap();
        assert_eq!(
            sim.evaluate_proposal(&prop_split, 1),
            BftRoundState::Timeout
        );

        // Also test Timeout triggered by persistent slashing excluding remaining voters
        let prop_slash = arkhe_core::hash_blake3(b"proposal_slash_timeout");
        for (voter_id, signing_key) in &keys[0..7] {
            let vote =
                BftVote::new_signed(voter_id.clone(), prop_slash, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        for (voter_id, signing_key) in &keys[7..13] {
            let vote =
                BftVote::new_signed(voter_id.clone(), prop_slash, false, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop_slash, 1),
            BftRoundState::InProgress
        );

        // Validator 19 equivocates in another round -> slashed persistently -> only 6 eligible remain
        let prop_other = arkhe_core::hash_blake3(b"proposal_other");
        let v19_a =
            BftVote::new_signed(keys[19].0.clone(), prop_other, true, 1, &keys[19].1).unwrap();
        let v19_b =
            BftVote::new_signed(keys[19].0.clone(), prop_other, false, 1, &keys[19].1).unwrap();
        sim.cast_vote(v19_a).unwrap();
        assert!(sim.cast_vote(v19_b).is_err());

        assert_eq!(
            sim.evaluate_proposal(&prop_slash, 1),
            BftRoundState::Timeout
        );
    }

    #[test]
    fn test_validator_set_hash_is_deterministic() {
        let (registry_a, keys) = make_validator_swarm(4);
        let mut registry_b = HashMap::new();
        for (voter_id, signing_key) in keys.iter().rev() {
            registry_b.insert(voter_id.clone(), signing_key.verifying_key());
        }

        let sim_a = BftConsensusSimulator::new(registry_a, 1).unwrap();
        let sim_b = BftConsensusSimulator::new(registry_b, 1).unwrap();
        assert_ne!(sim_a.validator_set_hash(), Digest32::ZERO);
        assert_eq!(sim_a.validator_set_hash(), sim_b.validator_set_hash());

        let (registry_c, _) = make_validator_swarm(5);
        let sim_c = BftConsensusSimulator::new(registry_c, 1).unwrap();
        assert_ne!(sim_a.validator_set_hash(), sim_c.validator_set_hash());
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
}
