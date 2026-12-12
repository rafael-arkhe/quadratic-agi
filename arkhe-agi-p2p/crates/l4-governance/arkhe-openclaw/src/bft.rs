use crate::proposal::SelfImprovementProposal;
use crate::reputation::AgentReputationTracker;
use arkhe_ann_spec::{ConvergenceBounds, RsiEvidenceError, RsiTrustRoots, WindingAccumulatorState};
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

const VALIDATOR_SET_DOMAIN: &str = "ARKHE:OPENCLAW:VALIDATOR_SET:v1";
const BFT_VOTE_DOMAIN: &str = "ARKHE:OPENCLAW:BFT_VOTE:v2";
const QUORUM_CERTIFICATE_DOMAIN: &str = "ARKHE:OPENCLAW:QUORUM_CERTIFICATE:v1";
const EQUIVOCATION_PROOF_DOMAIN: &str = "ARKHE:OPENCLAW:EQUIVOCATION_PROOF:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum BftError {
    #[error("O simulador BFT requer pelo menos um validador registrado")]
    ZeroValidators,
    #[error("Limite bizantino excedido: byzantine_nodes ({byzantine_nodes}) * 3 >= total_nodes ({total_nodes})")]
    ByzantineThresholdExceeded {
        byzantine_nodes: usize,
        total_nodes: usize,
    },
    #[error("Identificador de validador duplicado no conjunto: {0}")]
    DuplicateVoterId(String),
    #[error("Chave pública Ed25519 duplicada para o validador '{voter_id}' (já registrada para '{existing_voter_id}')")]
    DuplicateVerifyingKey {
        voter_id: String,
        existing_voter_id: String,
    },
    #[error("Chave pública Ed25519 inválida para o validador: {voter_id}")]
    InvalidVerifyingKey { voter_id: String },
    #[error("Resumo do conjunto de validadores divergente: esperado {expected}, obtido {actual}")]
    ValidatorSetHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Estouro aritmético ao avançar a época do conjunto de validadores")]
    EpochOverflow,
    #[error("Identificador de cadeia divergente: esperado '{expected}', obtido '{actual}'")]
    ChainIdMismatch { expected: String, actual: String },
    #[error("Época divergente: esperado {expected}, obtido {actual}")]
    EpochMismatch { expected: u64, actual: u64 },
    #[error("Conjunto de validadores divergente: esperado {expected}, obtido {actual}")]
    ValidatorSetMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Validador não registrado: {0}")]
    UnregisteredVoter(String),
    #[error("Validador bloqueado por equivocação na época atual: {voter_id}")]
    ValidatorJailed { voter_id: String },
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
    #[error("Quórum insuficiente no certificado: necessário {required}, obtido {actual}")]
    InsufficientQuorum { required: usize, actual: usize },
    #[error("Voto duplicado no certificado de quórum para o validador: {voter_id}")]
    DuplicateVoteInCertificate { voter_id: String },
    #[error("Voto incompatível com o certificado de quórum para o validador: {voter_id}")]
    InvalidCertificateVote { voter_id: String },
    #[error("Veredito conflitante no certificado de quórum para o validador: {voter_id}")]
    ConflictingVerdictInCertificate { voter_id: String },
    #[error("Resumo do certificado de quórum divergente: esperado {expected}, obtido {actual}")]
    CertificateHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Prova de equivocação inválida: {0}")]
    InvalidEquivocationProof(String),
    #[error("Resumo da prova de equivocação divergente: esperado {expected}, obtido {actual}")]
    EquivocationProofHashMismatch {
        expected: Digest32,
        actual: Digest32,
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
struct ValidatorSetHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    byzantine_nodes: usize,
    validators: &'a BTreeMap<String, [u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorSet {
    chain_id: String,
    epoch: u64,
    byzantine_nodes: usize,
    validators: BTreeMap<String, [u8; 32]>,
    validator_set_hash: Digest32,
}

impl ValidatorSet {
    /// Creates a validated, domain-bound `ValidatorSet`.
    ///
    /// Enforces ADR-004 and BFT safety invariants:
    /// - `total_nodes > 0`
    /// - `3 * byzantine_nodes < total_nodes`
    /// - unique `voter_id` entries
    /// - unique 32-byte Ed25519 `VerifyingKey` entries
    pub fn new(
        chain_id: impl Into<String>,
        epoch: u64,
        validators: impl IntoIterator<Item = (String, VerifyingKey)>,
        byzantine_nodes: usize,
    ) -> Result<Self, BftError> {
        let chain_id = chain_id.into();
        let mut canonical_validators = BTreeMap::new();
        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::new();

        for (voter_id, verifying_key) in validators {
            if canonical_validators.contains_key(&voter_id) {
                return Err(BftError::DuplicateVoterId(voter_id));
            }
            let key_bytes = verifying_key.to_bytes();
            if let Some(existing_voter_id) = seen_keys.insert(key_bytes, voter_id.clone()) {
                return Err(BftError::DuplicateVerifyingKey {
                    voter_id,
                    existing_voter_id,
                });
            }
            canonical_validators.insert(voter_id, key_bytes);
        }

        let total_nodes = canonical_validators.len();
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

        let validator_set_hash = Self::compute_hash_from_parts(
            &chain_id,
            epoch,
            byzantine_nodes,
            &canonical_validators,
        )?;

        Ok(Self {
            chain_id,
            epoch,
            byzantine_nodes,
            validators: canonical_validators,
            validator_set_hash,
        })
    }

    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        byzantine_nodes: usize,
        validators: &BTreeMap<String, [u8; 32]>,
    ) -> Result<Digest32, BftError> {
        let payload = ValidatorSetHashPayload {
            chain_id,
            epoch,
            byzantine_nodes,
            validators,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(VALIDATOR_SET_DOMAIN, &encoded))
    }

    /// Re-validates all invariants and canonical hash (protects deserialized `ValidatorSet`s).
    pub fn validate(&self) -> Result<(), BftError> {
        let total_nodes = self.validators.len();
        if total_nodes == 0 {
            return Err(BftError::ZeroValidators);
        }
        if self
            .byzantine_nodes
            .checked_mul(3)
            .is_none_or(|b3| b3 >= total_nodes)
        {
            return Err(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: self.byzantine_nodes,
                total_nodes,
            });
        }

        let mut seen_keys: HashMap<[u8; 32], String> = HashMap::with_capacity(total_nodes);
        for (voter_id, key_bytes) in &self.validators {
            VerifyingKey::from_bytes(key_bytes).map_err(|_| BftError::InvalidVerifyingKey {
                voter_id: voter_id.clone(),
            })?;
            if let Some(existing_voter_id) = seen_keys.insert(*key_bytes, voter_id.clone()) {
                return Err(BftError::DuplicateVerifyingKey {
                    voter_id: voter_id.clone(),
                    existing_voter_id,
                });
            }
        }

        let expected_hash = Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            self.byzantine_nodes,
            &self.validators,
        )?;
        if self.validator_set_hash != expected_hash {
            return Err(BftError::ValidatorSetHashMismatch {
                expected: expected_hash,
                actual: self.validator_set_hash,
            });
        }

        Ok(())
    }

    /// Produces a rotated `ValidatorSet` for `epoch + 1`, excluding any slashed/jailed voters.
    pub fn next_epoch(
        &self,
        excluded_voters: &HashSet<String>,
        byzantine_nodes: usize,
    ) -> Result<Self, BftError> {
        self.validate()?;
        let next_epoch = self.epoch.checked_add(1).ok_or(BftError::EpochOverflow)?;
        let mut next_validators = Vec::with_capacity(self.validators.len());
        for (voter_id, key_bytes) in &self.validators {
            if !excluded_voters.contains(voter_id) {
                let vk = VerifyingKey::from_bytes(key_bytes).map_err(|_| {
                    BftError::InvalidVerifyingKey {
                        voter_id: voter_id.clone(),
                    }
                })?;
                next_validators.push((voter_id.clone(), vk));
            }
        }
        Self::new(
            self.chain_id.clone(),
            next_epoch,
            next_validators,
            byzantine_nodes,
        )
    }

    pub fn chain_id(&self) -> &str {
        &self.chain_id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn byzantine_nodes(&self) -> usize {
        self.byzantine_nodes
    }

    pub fn total_nodes(&self) -> usize {
        self.validators.len()
    }

    pub fn quorum(&self) -> usize {
        let total = self.validators.len();
        let quorum = total
            .checked_mul(2)
            .map(|n2| n2.div_ceil(3))
            .unwrap_or(usize::MAX);
        debug_assert!(quorum >= 1);
        quorum
    }

    pub fn validator_set_hash(&self) -> Digest32 {
        self.validator_set_hash
    }

    pub fn contains_voter(&self, voter_id: &str) -> bool {
        self.validators.contains_key(voter_id)
    }

    pub fn verifying_key(&self, voter_id: &str) -> Result<VerifyingKey, BftError> {
        let key_bytes = self
            .validators
            .get(voter_id)
            .ok_or_else(|| BftError::UnregisteredVoter(voter_id.to_string()))?;
        VerifyingKey::from_bytes(key_bytes).map_err(|_| BftError::InvalidVerifyingKey {
            voter_id: voter_id.to_string(),
        })
    }

    pub fn validators(&self) -> &BTreeMap<String, [u8; 32]> {
        &self.validators
    }
}

#[derive(Serialize)]
struct VoteSigningPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    voter_id: &'a str,
    proposal_id: &'a Digest32,
    approve: bool,
    round: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftVote {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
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
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            voter_id: &self.voter_id,
            proposal_id: &self.proposal_id,
            approve: self.approve,
            round: self.round,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(BFT_VOTE_DOMAIN, &encoded))
    }

    /// Creates a new Ed25519-signed `BftVote` bound to `validator_set`.
    pub fn new_signed(
        validator_set: &ValidatorSet,
        voter_id: String,
        proposal_id: Digest32,
        approve: bool,
        round: u64,
        signing_key: &SigningKey,
    ) -> Result<Self, BftError> {
        let mut vote = Self {
            chain_id: validator_set.chain_id().to_string(),
            epoch: validator_set.epoch(),
            validator_set_hash: validator_set.validator_set_hash(),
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

    /// Verifies domain binding, validator membership, and strict Ed25519 signature.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        if self.chain_id != validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: validator_set.validator_set_hash(),
                actual: self.validator_set_hash,
            });
        }

        let verifying_key = validator_set.verifying_key(&self.voter_id)?;

        if self.signature.is_empty() {
            return Err(BftError::UnsignedVote);
        }
        if self.signature.len() != 64 {
            return Err(BftError::MalformedSignature {
                expected: 64,
                actual: self.signature.len(),
            });
        }

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.signature);
        let signature = Signature::from_bytes(&sig_bytes);

        let digest = self.signing_digest()?;
        verifying_key
            .verify_strict(digest.as_bytes(), &signature)
            .map_err(|_| BftError::InvalidSignature {
                voter_id: self.voter_id.clone(),
            })
    }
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
    rsi_trust_roots: Option<RsiTrustRoots>,
    convergence_bounds: ConvergenceBounds,
    require_rsi_admission: bool,
    admitted_proposals: HashMap<Digest32, AdmittedProposalRecord>,
}

impl QuorumCertificate {
    fn compute_hash_from_parts(
        chain_id: &str,
        epoch: u64,
        validator_set_hash: &Digest32,
        proposal_id: &Digest32,
        round: u64,
        approve: bool,
        votes: &[BftVote],
    ) -> Result<Digest32, BftError> {
        let payload = QuorumCertificateHashPayload {
            chain_id,
            epoch,
            validator_set_hash,
            proposal_id,
            round,
            approve,
            votes,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(QUORUM_CERTIFICATE_DOMAIN, &encoded))
    }

    fn seal(
        validator_set: &ValidatorSet,
        proposal_id: Digest32,
        round: u64,
        approve: bool,
        mut votes: Vec<BftVote>,
    ) -> Result<Self, BftError> {
        votes.sort_by(|a, b| a.voter_id.cmp(&b.voter_id));
        let chain_id = validator_set.chain_id().to_string();
        let epoch = validator_set.epoch();
        let validator_set_hash = validator_set.validator_set_hash();
        let certificate_hash = Self::compute_hash_from_parts(
            &chain_id,
            epoch,
            &validator_set_hash,
            &proposal_id,
            round,
            approve,
            &votes,
        )?;
        let cert = Self {
            chain_id,
            epoch,
            validator_set_hash,
            proposal_id,
            round,
            approve,
            votes,
            certificate_hash,
        };
        cert.verify(validator_set)?;
        Ok(cert)
    }

    pub fn verdict(&self) -> BftRoundState {
        if self.approve {
            BftRoundState::FinalizedCommit
        } else {
            BftRoundState::FinalizedReject
        }
    }

    /// Independently verifies this `QuorumCertificate` offline against `validator_set`.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        validator_set.validate()?;

        if self.chain_id != validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: validator_set.validator_set_hash(),
                actual: self.validator_set_hash,
            });
        }

        let required = validator_set.quorum();
        if self.votes.len() < required {
            return Err(BftError::InsufficientQuorum {
                required,
                actual: self.votes.len(),
            });
        }

        let mut seen_voters = HashSet::with_capacity(self.votes.len());
        for vote in &self.votes {
            if vote.proposal_id != self.proposal_id || vote.round != self.round {
                return Err(BftError::InvalidCertificateVote {
                    voter_id: vote.voter_id.clone(),
                });
            }
            if vote.approve != self.approve {
                return Err(BftError::ConflictingVerdictInCertificate {
                    voter_id: vote.voter_id.clone(),
                });
            }
            if !seen_voters.insert(vote.voter_id.as_str()) {
                return Err(BftError::DuplicateVoteInCertificate {
                    voter_id: vote.voter_id.clone(),
                });
            }
            vote.verify(validator_set)?;
        }

        let expected_hash = Self::compute_hash_from_parts(
            &self.chain_id,
            self.epoch,
            &self.validator_set_hash,
            &self.proposal_id,
            self.round,
            self.approve,
            &self.votes,
        )?;
        if self.certificate_hash != expected_hash {
            return Err(BftError::CertificateHashMismatch {
                expected: expected_hash,
                actual: self.certificate_hash,
            });
        }

        Ok(())
    }
}

#[derive(Serialize)]
struct EquivocationProofHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    voter_id: &'a str,
    proposal_id: &'a Digest32,
    round: u64,
    vote_a: &'a BftVote,
    vote_b: &'a BftVote,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub voter_id: String,
    pub proposal_id: Digest32,
    pub round: u64,
    pub vote_a: BftVote,
    pub vote_b: BftVote,
    pub proof_hash: Digest32,
}

impl EquivocationProof {
    fn compute_hash_from_payload(
        payload: &EquivocationProofHashPayload<'_>,
    ) -> Result<Digest32, BftError> {
        let encoded = arkhe_core::to_canonical_cbor(payload)
            .map_err(|e| BftError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(EQUIVOCATION_PROOF_DOMAIN, &encoded))
    }

    /// Constructs and verifies a canonical `EquivocationProof` from two conflicting signed votes.
    pub fn new(
        validator_set: &ValidatorSet,
        first: BftVote,
        second: BftVote,
    ) -> Result<Self, BftError> {
        let (vote_a, vote_b) = if first.approve && !second.approve {
            (first, second)
        } else if !first.approve && second.approve {
            (second, first)
        } else {
            return Err(BftError::InvalidEquivocationProof(
                "os dois votos não apresentam vereditos conflitantes".into(),
            ));
        };

        let chain_id = validator_set.chain_id().to_string();
        let epoch = validator_set.epoch();
        let validator_set_hash = validator_set.validator_set_hash();
        let voter_id = vote_a.voter_id.clone();
        let proposal_id = vote_a.proposal_id;
        let round = vote_a.round;

        let proof_hash = Self::compute_hash_from_payload(&EquivocationProofHashPayload {
            chain_id: &chain_id,
            epoch,
            validator_set_hash: &validator_set_hash,
            voter_id: &voter_id,
            proposal_id: &proposal_id,
            round,
            vote_a: &vote_a,
            vote_b: &vote_b,
        })?;

        let proof = Self {
            chain_id,
            epoch,
            validator_set_hash,
            voter_id,
            proposal_id,
            round,
            vote_a,
            vote_b,
            proof_hash,
        };
        proof.verify(validator_set)?;
        Ok(proof)
    }

    /// Independently verifies this `EquivocationProof` against `validator_set`.
    pub fn verify(&self, validator_set: &ValidatorSet) -> Result<(), BftError> {
        validator_set.validate()?;

        if self.chain_id != validator_set.chain_id() {
            return Err(BftError::ChainIdMismatch {
                expected: validator_set.chain_id().to_string(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch != validator_set.epoch() {
            return Err(BftError::EpochMismatch {
                expected: validator_set.epoch(),
                actual: self.epoch,
            });
        }
        if self.validator_set_hash != validator_set.validator_set_hash() {
            return Err(BftError::ValidatorSetMismatch {
                expected: validator_set.validator_set_hash(),
                actual: self.validator_set_hash,
            });
        }

        if self.vote_a.voter_id != self.voter_id || self.vote_b.voter_id != self.voter_id {
            return Err(BftError::InvalidEquivocationProof(
                "os votos pertencem a validadores distintos".into(),
            ));
        }
        if self.vote_a.proposal_id != self.proposal_id
            || self.vote_b.proposal_id != self.proposal_id
        {
            return Err(BftError::InvalidEquivocationProof(
                "os votos pertencem a propostas distintas".into(),
            ));
        }
        if self.vote_a.round != self.round || self.vote_b.round != self.round {
            return Err(BftError::InvalidEquivocationProof(
                "os votos pertencem a rodadas distintas".into(),
            ));
        }
        if self.vote_a.approve == self.vote_b.approve {
            return Err(BftError::InvalidEquivocationProof(
                "os dois votos não apresentam vereditos conflitantes".into(),
            ));
        }

        self.vote_a.verify(validator_set)?;
        self.vote_b.verify(validator_set)?;

        let expected_hash = Self::compute_hash_from_payload(&EquivocationProofHashPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            validator_set_hash: &self.validator_set_hash,
            voter_id: &self.voter_id,
            proposal_id: &self.proposal_id,
            round: self.round,
            vote_a: &self.vote_a,
            vote_b: &self.vote_b,
        })?;
        if self.proof_hash != expected_hash {
            return Err(BftError::EquivocationProofHashMismatch {
                expected: expected_hash,
                actual: self.proof_hash,
            });
        }

        Ok(())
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
    validator_set: ValidatorSet,
    votes: HashMap<VoteKey, BftVote>,
    certificates: HashMap<RoundKey, QuorumCertificate>,
    jailed_validators: HashSet<String>,
    equivocation_proofs: HashMap<String, EquivocationProof>,
    reputation: AgentReputationTracker,
}

impl BftConsensusSimulator {
    /// Initializes a fail-closed BFT consensus simulator with a validated `ValidatorSet`.
    pub fn new(validator_set: ValidatorSet) -> Result<Self, BftError> {
        validator_set.validate()?;
        Ok(Self {
            validator_set,
            votes: HashMap::new(),
            certificates: HashMap::new(),
            jailed_validators: HashSet::new(),
            equivocation_proofs: HashMap::new(),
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
        self.validator_set.total_nodes()
    }

    pub fn byzantine_nodes(&self) -> usize {
        self.validator_set.byzantine_nodes()
    }

    pub fn quorum(&self) -> usize {
        self.validator_set.quorum()
    }

    pub fn reputation_tracker(&self) -> &AgentReputationTracker {
        &self.reputation
    }

    pub fn reputation_tracker_mut(&mut self) -> &mut AgentReputationTracker {
        &mut self.reputation
    }

    pub fn quorum_certificate(
        &self,
        proposal_id: &Digest32,
        round: u64,
    ) -> Option<&QuorumCertificate> {
        self.certificates.get(&(*proposal_id, round))
    }

    pub fn equivocation_proof(&self, voter_id: &str) -> Option<&EquivocationProof> {
        self.equivocation_proofs.get(voter_id)
    }

    /// Validates validator membership, RSI proposal admission (when configured), and Ed25519
    /// signature, enforces persistent slashing, deduplicates identical replays, detects/slashes
    /// equivocation for conflicting votes in the same `(proposal_id, round)`, and latches
    /// terminal round states.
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

    pub fn jailed_validators(&self) -> &HashSet<String> {
        &self.jailed_validators
    }

    /// Produces a rotated `ValidatorSet` for `epoch + 1`, excluding all jailed validators.
    pub fn next_epoch_validator_set(
        &self,
        byzantine_nodes: usize,
    ) -> Result<ValidatorSet, BftError> {
        self.validator_set
            .next_epoch(&self.jailed_validators, byzantine_nodes)
    }

    /// Verifies and applies external slashing evidence, permanently jailing the offending
    /// validator for the current epoch across all rounds and proposals and slashing its reputation.
    ///
    /// Already-sealed `QuorumCertificate`s remain immutable.
    pub fn apply_equivocation_proof(&mut self, proof: EquivocationProof) -> Result<(), BftError> {
        proof.verify(&self.validator_set)?;
        self.jail_validator(proof);
        Ok(())
    }

    fn jail_validator(&mut self, proof: EquivocationProof) {
        let voter_id = proof.voter_id.clone();
        if self.jailed_validators.insert(voter_id.clone()) {
            self.votes.retain(|(_, _, vid), _| vid != &voter_id);
            self.reputation.get_or_register(&voter_id).record_dispute();
            self.equivocation_proofs.insert(voter_id, proof);
        }
    }

    /// Validates domain binding, validator membership, and Ed25519 signature, rejects jailed
    /// validators, deduplicates identical replays, detects/slashes equivocation via
    /// `EquivocationProof`, and seals an immutable `QuorumCertificate` once `quorum` is reached.
    pub fn cast_vote(&mut self, vote: BftVote) -> Result<(), BftError> {
        vote.verify(&self.validator_set)?;

        if self.jailed_validators.contains(&vote.voter_id) {
            return Err(BftError::ValidatorJailed {
                voter_id: vote.voter_id,
            });
        }

        let key: VoteKey = (vote.proposal_id, vote.round, vote.voter_id.clone());

        if let Some(existing) = self.votes.get(&key) {
            if existing.approve == vote.approve {
                // Identical replay: idempotent no-op.
                return Ok(());
            }

            // Conflicting vote in the same (proposal_id, round): equivocation!
            let voter_id = vote.voter_id.clone();
            let proposal_id = vote.proposal_id;
            let round = vote.round;
            let proof = EquivocationProof::new(&self.validator_set, existing.clone(), vote)?;
            self.jail_validator(proof);

            return Err(BftError::EquivocationDetected {
                voter_id,
                proposal_id,
                round,
            });
        }

        let proposal_id = vote.proposal_id;
        let round = vote.round;
        let approve = vote.approve;
        self.votes.insert(key, vote);

        let round_key = (proposal_id, round);
        if !self.certificates.contains_key(&round_key) {
            let matching_votes: Vec<BftVote> = self
                .votes
                .iter()
                .filter(|((pid, r, _), v)| {
                    *pid == proposal_id && *r == round && v.approve == approve
                })
                .map(|(_, v)| v.clone())
                .collect();

            if matching_votes.len() >= self.validator_set.quorum() {
                let cert = QuorumCertificate::seal(
                    &self.validator_set,
                    proposal_id,
                    round,
                    approve,
                    matching_votes,
                )?;
                self.certificates.insert(round_key, cert);
            }
        }

        Ok(())
    }

    /// Evaluates BFT 2/3+ quorum for a specific `(proposal_id, round)`.
    ///
    /// Once a `QuorumCertificate` is sealed for `(proposal_id, round)`, its verdict is immutable.
    /// Otherwise, if remaining non-jailed, non-voted validators are insufficient to reach `quorum`
    /// for either outcome, returns `BftRoundState::Timeout`.
    pub fn evaluate_proposal(&self, proposal_id: &Digest32, round: u64) -> BftRoundState {
        if let Some(cert) = self.certificates.get(&(*proposal_id, round)) {
            return cert.verdict();
        }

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

        let quorum = self.validator_set.quorum();
        if approves >= quorum {
            return BftRoundState::FinalizedCommit;
        }
        if rejects >= quorum {
            return BftRoundState::FinalizedReject;
        }

        let jailed = self.jailed_validators.len();
        let remaining = self
            .validator_set
            .total_nodes()
            .saturating_sub(approves + rejects + jailed);

        if approves + remaining < quorum && rejects + remaining < quorum {
            BftRoundState::Timeout
        } else {
            BftRoundState::InProgress
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reputation::MAX_REPUTATION_BPS;

    fn make_validator_swarm(
        chain_id: &str,
        epoch: u64,
        count: usize,
        byzantine_nodes: usize,
    ) -> (ValidatorSet, Vec<(String, SigningKey)>) {
        let mut registry = Vec::with_capacity(count);
        let mut keys = Vec::with_capacity(count);
        for i in 0..count {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let signing_key = SigningKey::from_bytes(&seed);
            let voter_id = format!("node_{}", i);
            registry.push((voter_id.clone(), signing_key.verifying_key()));
            keys.push((voter_id, signing_key));
        }
        let validator_set = ValidatorSet::new(chain_id, epoch, registry, byzantine_nodes).unwrap();
        (validator_set, keys)
    }

    #[test]
    fn test_bft_20_nodes_20_percent_byzantine() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_weights_update");

        assert_eq!(sim.quorum(), 14);

        // 14 honest nodes vote approve (reaching 2/3 quorum = 14)
        for (voter_id, signing_key) in &keys[0..14] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        // 4 byzantine nodes vote reject
        for (voter_id, signing_key) in &keys[14..18] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, false, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        let state = sim.evaluate_proposal(&prop, 1);
        assert_eq!(state, BftRoundState::FinalizedCommit);

        let cert = sim
            .quorum_certificate(&prop, 1)
            .expect("quorum certificate must be sealed");
        assert!(cert.approve);
        assert_eq!(cert.votes.len(), 14);
        cert.verify(&vset).unwrap();
    }

    #[test]
    fn test_ballot_stuffing_deduplicated() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_ballot_stuffing");

        let (voter_id, signing_key) = &keys[0];
        let vote =
            BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();

        // Single validator replays 14 identical signed approval votes
        for _ in 0..14 {
            sim.cast_vote(vote.clone()).unwrap();
        }

        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
        assert!(sim.quorum_certificate(&prop, 1).is_none());
    }

    #[test]
    fn test_rejects_unsigned_malformed_corrupted_and_unregistered_votes() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_forgery");

        let (voter_id, signing_key) = &keys[0];

        // 1. Unsigned vote
        let unsigned = BftVote {
            chain_id: vset.chain_id().to_string(),
            epoch: vset.epoch(),
            validator_set_hash: vset.validator_set_hash(),
            voter_id: voter_id.clone(),
            proposal_id: prop,
            approve: true,
            round: 1,
            signature: Vec::new(),
        };
        assert_eq!(sim.cast_vote(unsigned), Err(BftError::UnsignedVote));

        // 2. Malformed signature (wrong length)
        let malformed = BftVote {
            chain_id: vset.chain_id().to_string(),
            epoch: vset.epoch(),
            validator_set_hash: vset.validator_set_hash(),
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
            BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
        corrupted.signature[0] ^= 0xFF;
        assert_eq!(
            sim.cast_vote(corrupted),
            Err(BftError::InvalidSignature {
                voter_id: voter_id.clone()
            })
        );

        // 4. Signed with wrong validator's key
        let wrong_key_vote =
            BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, &keys[1].1).unwrap();
        assert_eq!(
            sim.cast_vote(wrong_key_vote),
            Err(BftError::InvalidSignature {
                voter_id: voter_id.clone()
            })
        );

        // 5. Unregistered voter
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let unregistered =
            BftVote::new_signed(&vset, "rogue_node".into(), prop, true, 1, &rogue_key).unwrap();
        assert_eq!(
            sim.cast_vote(unregistered),
            Err(BftError::UnregisteredVoter("rogue_node".into()))
        );

        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
    }

    #[test]
    fn test_cross_round_isolation() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_rounds");

        for (voter_id, signing_key) in &keys[0..14] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        assert_eq!(sim.evaluate_proposal(&prop, 2), BftRoundState::InProgress);
    }

    #[test]
    fn test_quorum_certificate_immutable_after_late_equivocation() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_immutable_qc");

        // 14 validators approve -> seals QuorumCertificate
        for (voter_id, signing_key) in &keys[0..14] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        let sealed_cert = sim.quorum_certificate(&prop, 1).unwrap().clone();
        sealed_cert.verify(&vset).unwrap();

        // Validator 0 equivocates late in the same round
        let (equivocator_id, equivocator_key) = &keys[0];
        let conflicting_vote = BftVote::new_signed(
            &vset,
            equivocator_id.clone(),
            prop,
            false,
            1,
            equivocator_key,
        )
        .unwrap();
        assert_eq!(
            sim.cast_vote(conflicting_vote.clone()),
            Err(BftError::EquivocationDetected {
                voter_id: equivocator_id.clone(),
                proposal_id: prop,
                round: 1,
            })
        );

        // Finality MUST NOT roll back: sealed QuorumCertificate remains immutable
        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
        assert_eq!(sim.quorum_certificate(&prop, 1), Some(&sealed_cert));

        // Equivocator is permanently jailed and slashed
        assert!(sim.is_jailed(equivocator_id));
        let proof = sim
            .equivocation_proof(equivocator_id)
            .expect("equivocation proof must be recorded");
        proof.verify(&vset).unwrap();

        let rep = sim
            .reputation_tracker()
            .get(equivocator_id)
            .expect("equivocator must be recorded in reputation tracker");
        assert_eq!(rep.disputed_inferences(), 1);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);

        // Replaying the conflicting vote or voting in another round/proposal is rejected without double-slashing
        assert_eq!(
            sim.cast_vote(conflicting_vote),
            Err(BftError::ValidatorJailed {
                voter_id: equivocator_id.clone(),
            })
        );
        let next_round_vote = BftVote::new_signed(
            &vset,
            equivocator_id.clone(),
            prop,
            true,
            2,
            equivocator_key,
        )
        .unwrap();
        assert_eq!(
            sim.cast_vote(next_round_vote),
            Err(BftError::ValidatorJailed {
                voter_id: equivocator_id.clone(),
            })
        );
        assert_eq!(
            sim.reputation_tracker()
                .get(equivocator_id)
                .unwrap()
                .disputed_inferences(),
            1
        );
    }

    #[test]
    fn test_portable_equivocation_proof_jails_across_peers_and_rotates_epoch() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 7, 2);
        let mut node_a = BftConsensusSimulator::new(vset.clone()).unwrap();
        let mut node_b = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop_1 = arkhe_core::hash_blake3(b"proposal_1");
        let prop_2 = arkhe_core::hash_blake3(b"proposal_2");

        let (bad_id, bad_key) = &keys[0];
        let v_yes = BftVote::new_signed(&vset, bad_id.clone(), prop_1, true, 1, bad_key).unwrap();
        let v_no = BftVote::new_signed(&vset, bad_id.clone(), prop_1, false, 1, bad_key).unwrap();

        node_a.cast_vote(v_yes).unwrap();
        assert_eq!(
            node_a.cast_vote(v_no),
            Err(BftError::EquivocationDetected {
                voter_id: bad_id.clone(),
                proposal_id: prop_1,
                round: 1,
            })
        );

        let proof = node_a.equivocation_proof(bad_id).unwrap().clone();
        // Gossip proof via canonical CBOR to Node B
        let proof_bytes = arkhe_core::to_canonical_cbor(&proof).unwrap();
        let received_proof: EquivocationProof =
            arkhe_core::from_canonical_cbor(&proof_bytes).unwrap();

        node_b.apply_equivocation_proof(received_proof).unwrap();
        assert!(node_b.is_jailed(bad_id));
        assert_eq!(
            node_b
                .reputation_tracker()
                .get(bad_id)
                .unwrap()
                .disputed_inferences(),
            1
        );

        // Jailed validator is rejected on Node B in round 2 and in a different proposal
        let r2_vote = BftVote::new_signed(&vset, bad_id.clone(), prop_1, true, 2, bad_key).unwrap();
        assert_eq!(
            node_b.cast_vote(r2_vote),
            Err(BftError::ValidatorJailed {
                voter_id: bad_id.clone(),
            })
        );
        let p2_vote = BftVote::new_signed(&vset, bad_id.clone(), prop_2, true, 1, bad_key).unwrap();
        assert_eq!(
            node_b.cast_vote(p2_vote),
            Err(BftError::ValidatorJailed {
                voter_id: bad_id.clone(),
            })
        );

        // Epoch rotation excludes the jailed validator
        let next_vset = node_b.next_epoch_validator_set(1).unwrap();
        assert_eq!(next_vset.epoch(), 2);
        assert_eq!(next_vset.total_nodes(), 6);
        assert!(!next_vset.contains_voter(bad_id));
    }

    #[test]
    fn test_cross_chain_and_cross_epoch_replay_rejected() {
        let (vset_chain_a_e1, keys) = make_validator_swarm("chain-a", 1, 4, 1);
        let (vset_chain_b_e1, _) = make_validator_swarm("chain-b", 1, 4, 1);
        let (vset_chain_a_e2, _) = make_validator_swarm("chain-a", 2, 4, 1);

        let mut sim_chain_b = BftConsensusSimulator::new(vset_chain_b_e1.clone()).unwrap();
        let mut sim_epoch_2 = BftConsensusSimulator::new(vset_chain_a_e2.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_replay");

        let vote_a_e1 = BftVote::new_signed(
            &vset_chain_a_e1,
            keys[0].0.clone(),
            prop,
            true,
            1,
            &keys[0].1,
        )
        .unwrap();

        assert_eq!(
            sim_chain_b.cast_vote(vote_a_e1.clone()),
            Err(BftError::ChainIdMismatch {
                expected: "chain-b".into(),
                actual: "chain-a".into(),
            })
        );
        assert_eq!(
            sim_epoch_2.cast_vote(vote_a_e1.clone()),
            Err(BftError::EpochMismatch {
                expected: 2,
                actual: 1,
            })
        );

        // Even if attacker rewrites vote metadata to match chain-b, signature verification fails
        let mut tampered = vote_a_e1;
        tampered.chain_id = "chain-b".into();
        tampered.validator_set_hash = vset_chain_b_e1.validator_set_hash();
        assert_eq!(
            sim_chain_b.cast_vote(tampered),
            Err(BftError::InvalidSignature {
                voter_id: keys[0].0.clone(),
            })
        );
    }

    #[test]
    fn test_timeout_when_quorum_becomes_mathematically_unreachable() {
        // n = 4, f = 1, quorum = 3
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_timeout");

        // 1 approve, 1 reject -> remaining = 2 -> still reachable (1+2=3)
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap(),
        )
        .unwrap();
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[1].0.clone(), prop, false, 1, &keys[1].1).unwrap(),
        )
        .unwrap();
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);

        // Node 2 equivocates -> jailed! Now approves=1, rejects=1, jailed=1, remaining=1
        // max approves = 2 < 3, max rejects = 2 < 3 -> Timeout immediately!
        sim.cast_vote(
            BftVote::new_signed(&vset, keys[2].0.clone(), prop, true, 1, &keys[2].1).unwrap(),
        )
        .unwrap();
        let _ = sim.cast_vote(
            BftVote::new_signed(&vset, keys[2].0.clone(), prop, false, 1, &keys[2].1).unwrap(),
        );
        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::Timeout);
    }

    #[test]
    fn test_validator_set_rejects_empty_byzantine_and_duplicate_keys() {
        // Zero validators rejected
        let empty: Vec<(String, VerifyingKey)> = Vec::new();
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, empty, 0).err(),
            Some(BftError::ZeroValidators)
        );

        // byzantine_nodes * 3 >= total_nodes rejected
        let (_, keys_20) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let entries_20: Vec<_> = keys_20
            .iter()
            .map(|(id, sk)| (id.clone(), sk.verifying_key()))
            .collect();
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, entries_20, 7).err(),
            Some(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: 7,
                total_nodes: 20,
            })
        );

        let entries_3: Vec<_> = keys_20[0..3]
            .iter()
            .map(|(id, sk)| (id.clone(), sk.verifying_key()))
            .collect();
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, entries_3, 1).err(),
            Some(BftError::ByzantineThresholdExceeded {
                byzantine_nodes: 1,
                total_nodes: 3,
            })
        );

        // Duplicate VerifyingKey under two distinct voter IDs rejected (Sybil defense)
        let dup_vk = keys_20[0].1.verifying_key();
        let sybil_entries = vec![
            ("node_a".to_string(), dup_vk),
            ("node_b".to_string(), dup_vk),
            ("node_c".to_string(), keys_20[1].1.verifying_key()),
            ("node_d".to_string(), keys_20[2].1.verifying_key()),
        ];
        assert_eq!(
            ValidatorSet::new("arkhe-mainnet", 1, sybil_entries, 1).err(),
            Some(BftError::DuplicateVerifyingKey {
                voter_id: "node_b".into(),
                existing_voter_id: "node_a".into(),
            })
        );

        // Valid minimal configs produce quorum >= 1
        let (vset_1, _) = make_validator_swarm("arkhe-mainnet", 1, 1, 0);
        assert_eq!(vset_1.quorum(), 1);
        let (vset_4, _) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        assert_eq!(vset_4.quorum(), 3);
    }

    #[test]
    fn test_quorum_certificate_verify_rejects_tampering() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_qc_tamper");

        for (voter_id, signing_key) in &keys[0..3] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        let cert = sim.quorum_certificate(&prop, 1).unwrap().clone();
        cert.verify(&vset).unwrap();

        // Insufficient votes
        let mut short_cert = cert.clone();
        short_cert.votes.pop();
        assert_eq!(
            short_cert.verify(&vset),
            Err(BftError::InsufficientQuorum {
                required: 3,
                actual: 2
            })
        );

        // Duplicate signer
        let mut dup_cert = cert.clone();
        dup_cert.votes[2] = dup_cert.votes[0].clone();
        assert_eq!(
            dup_cert.verify(&vset),
            Err(BftError::DuplicateVoteInCertificate {
                voter_id: dup_cert.votes[0].voter_id.clone()
            })
        );

        // Conflicting verdict inside certificate
        let mut mixed_cert = cert.clone();
        mixed_cert.votes[2] =
            BftVote::new_signed(&vset, keys[2].0.clone(), prop, false, 1, &keys[2].1).unwrap();
        assert_eq!(
            mixed_cert.verify(&vset),
            Err(BftError::ConflictingVerdictInCertificate {
                voter_id: keys[2].0.clone()
            })
        );

        // Tampered certificate hash
        let mut bad_hash = cert;
        bad_hash.certificate_hash = Digest32::ZERO;
        assert!(matches!(
            bad_hash.verify(&vset),
            Err(BftError::CertificateHashMismatch { .. })
        ));
    }

    #[test]
    fn test_canonical_cbor_roundtrip_all_bft_artifacts() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_cbor");

        // ValidatorSet round-trip
        let vset_bytes = arkhe_core::to_canonical_cbor(&vset).unwrap();
        let vset_back: ValidatorSet = arkhe_core::from_canonical_cbor(&vset_bytes).unwrap();
        assert_eq!(vset, vset_back);
        vset_back.validate().unwrap();

        // BftVote round-trip
        let vote0 =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap();
        let vote_bytes = arkhe_core::to_canonical_cbor(&vote0).unwrap();
        let vote_back: BftVote = arkhe_core::from_canonical_cbor(&vote_bytes).unwrap();
        assert_eq!(vote0, vote_back);
        vote_back.verify(&vset).unwrap();

        // Seal QuorumCertificate and round-trip
        sim.cast_vote(vote0).unwrap();
        for (voter_id, signing_key) in &keys[1..3] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        let cert = sim.quorum_certificate(&prop, 1).unwrap().clone();
        let cert_bytes = arkhe_core::to_canonical_cbor(&cert).unwrap();
        let cert_back: QuorumCertificate = arkhe_core::from_canonical_cbor(&cert_bytes).unwrap();
        assert_eq!(cert, cert_back);
        cert_back.verify(&vset).unwrap();

        // Generate EquivocationProof and round-trip
        let conflict =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, false, 1, &keys[0].1).unwrap();
        let _ = sim.cast_vote(conflict);
        let proof = sim.equivocation_proof(&keys[0].0).unwrap().clone();
        let proof_bytes = arkhe_core::to_canonical_cbor(&proof).unwrap();
        let proof_back: EquivocationProof = arkhe_core::from_canonical_cbor(&proof_bytes).unwrap();
        assert_eq!(proof, proof_back);
        proof_back.verify(&vset).unwrap();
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
