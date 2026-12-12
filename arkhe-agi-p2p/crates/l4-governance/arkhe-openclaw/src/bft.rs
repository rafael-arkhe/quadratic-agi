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

pub struct BftConsensusSimulator {
    validators: HashMap<String, VerifyingKey>,
    total_nodes: usize,
    byzantine_nodes: usize,
    quorum: usize,
    votes: HashMap<VoteKey, BftVote>,
    equivocators: HashSet<VoteKey>,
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

    /// Validates validator membership, RSI proposal admission (when configured), and Ed25519
    /// signature, deduplicates identical replays, and detects/slashes equivocation for
    /// conflicting votes in the same `(proposal_id, round)`.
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
}
