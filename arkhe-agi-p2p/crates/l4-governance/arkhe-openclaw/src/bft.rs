use crate::canonical_hash_domain;
use crate::registry::{GovernanceRegistry, RegistryError};
use crate::reputation::{AgentReputationTracker, ReputationError};
use arkhe_core::Digest32;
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
    #[error(
        "Resumo do conjunto de validadores divergente: esperado {expected:?}, obtido {actual:?}"
    )]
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
    #[error("Conjunto de validadores divergente: esperado {expected:?}, obtido {actual:?}")]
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
    #[error("Equivocação detectada para o validador '{voter_id}' na proposta {proposal_id:?} na rodada {round}")]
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
    #[error(
        "Resumo do certificado de quórum divergente: esperado {expected:?}, obtido {actual:?}"
    )]
    CertificateHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Prova de equivocação inválida: {0}")]
    InvalidEquivocationProof(String),
    #[error("Resumo da prova de equivocação divergente: esperado {expected:?}, obtido {actual:?}")]
    EquivocationProofHashMismatch {
        expected: Digest32,
        actual: Digest32,
    },
    #[error("Erro no registro de governança: {0}")]
    Registry(#[from] RegistryError),
    #[error("Erro no rastreador de reputação: {0}")]
    Reputation(#[from] ReputationError),
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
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
        canonical_hash_domain(VALIDATOR_SET_DOMAIN, &payload).map_err(BftError::SerializationError)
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
        canonical_hash_domain(BFT_VOTE_DOMAIN, &payload).map_err(BftError::SerializationError)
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
        let sig = signing_key.sign(&digest.0);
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
            .verify_strict(&digest.0, &signature)
            .map_err(|_| BftError::InvalidSignature {
                voter_id: self.voter_id.clone(),
            })
    }
}

#[derive(Serialize)]
struct QuorumCertificateHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    validator_set_hash: &'a Digest32,
    proposal_id: &'a Digest32,
    round: u64,
    approve: bool,
    votes: &'a [BftVote],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub chain_id: String,
    pub epoch: u64,
    pub validator_set_hash: Digest32,
    pub proposal_id: Digest32,
    pub round: u64,
    pub approve: bool,
    pub votes: Vec<BftVote>,
    pub certificate_hash: Digest32,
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
        canonical_hash_domain(QUORUM_CERTIFICATE_DOMAIN, &payload)
            .map_err(BftError::SerializationError)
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
        canonical_hash_domain(EQUIVOCATION_PROOF_DOMAIN, payload)
            .map_err(BftError::SerializationError)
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
        let reputation =
            AgentReputationTracker::from_admitted_keys(validator_set.validators().clone());
        Ok(Self {
            validator_set,
            votes: HashMap::new(),
            certificates: HashMap::new(),
            jailed_validators: HashSet::new(),
            equivocation_proofs: HashMap::new(),
            reputation,
        })
    }

    /// Initializes a fail-closed BFT consensus simulator directly from a human-quorum-signed
    /// genesis `GovernanceRegistry` snapshot.
    pub fn from_registry(
        registry: &GovernanceRegistry,
        byzantine_nodes: usize,
    ) -> Result<Self, BftError> {
        registry.verify_genesis()?;
        let validator_set = Self::validator_set_from_registry(registry, byzantine_nodes)?;
        let reputation = AgentReputationTracker::from_verified_registry(registry.clone())?;
        Ok(Self {
            validator_set,
            votes: HashMap::new(),
            certificates: HashMap::new(),
            jailed_validators: HashSet::new(),
            equivocation_proofs: HashMap::new(),
            reputation,
        })
    }

    /// Rotates the BFT validator set and reputation tracker to a verified successor
    /// `GovernanceRegistry` epoch, preserving reputation penalties for retained agents.
    pub fn rotate_registry(
        &mut self,
        next_registry: &GovernanceRegistry,
        byzantine_nodes: usize,
    ) -> Result<(), BftError> {
        self.reputation.rotate_registry(next_registry.clone())?;
        let next_validator_set = Self::validator_set_from_registry(next_registry, byzantine_nodes)?;
        self.validator_set = next_validator_set;
        self.votes.clear();
        self.jailed_validators.clear();
        self.equivocation_proofs.clear();
        Ok(())
    }

    fn validator_set_from_registry(
        registry: &GovernanceRegistry,
        byzantine_nodes: usize,
    ) -> Result<ValidatorSet, BftError> {
        let mut validators = Vec::with_capacity(registry.admitted_agents.len());
        for (agent_id, key_bytes) in &registry.admitted_agents {
            let vk =
                VerifyingKey::from_bytes(key_bytes).map_err(|_| BftError::InvalidVerifyingKey {
                    voter_id: agent_id.clone(),
                })?;
            validators.push((agent_id.clone(), vk));
        }
        ValidatorSet::new(
            registry.chain_id.clone(),
            registry.epoch,
            validators,
            byzantine_nodes,
        )
    }

    pub fn validator_set(&self) -> &ValidatorSet {
        &self.validator_set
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

    pub fn is_jailed(&self, voter_id: &str) -> bool {
        self.jailed_validators.contains(voter_id)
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
            if let Ok(rep) = self.reputation.get_or_register(&voter_id) {
                rep.record_dispute();
            }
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
        let prop = Digest32::blake3(b"", b"proposal_weights_update");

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
        let prop = Digest32::blake3(b"", b"proposal_ballot_stuffing");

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
        let prop = Digest32::blake3(b"", b"proposal_forgery");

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
        let prop = Digest32::blake3(b"", b"proposal_rounds");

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
        let prop = Digest32::blake3(b"", b"proposal_immutable_qc");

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
        let prop_1 = Digest32::blake3(b"", b"proposal_1");
        let prop_2 = Digest32::blake3(b"", b"proposal_2");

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
        let proof_bytes = crate::to_canonical_cbor(&proof).unwrap();
        let received_proof: EquivocationProof =
            ciborium::from_reader(proof_bytes.as_slice()).unwrap();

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
        let prop = Digest32::blake3(b"", b"proposal_replay");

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
        let prop = Digest32::blake3(b"", b"proposal_timeout");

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
        let prop = Digest32::blake3(b"", b"proposal_qc_tamper");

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
        let prop = Digest32::blake3(b"", b"proposal_cbor");

        // ValidatorSet round-trip
        let vset_bytes = crate::to_canonical_cbor(&vset).unwrap();
        let vset_back: ValidatorSet = ciborium::from_reader(vset_bytes.as_slice()).unwrap();
        assert_eq!(vset, vset_back);
        vset_back.validate().unwrap();

        // BftVote round-trip
        let vote0 =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap();
        let vote_bytes = crate::to_canonical_cbor(&vote0).unwrap();
        let vote_back: BftVote = ciborium::from_reader(vote_bytes.as_slice()).unwrap();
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
        let cert_bytes = crate::to_canonical_cbor(&cert).unwrap();
        let cert_back: QuorumCertificate = ciborium::from_reader(cert_bytes.as_slice()).unwrap();
        assert_eq!(cert, cert_back);
        cert_back.verify(&vset).unwrap();

        // Generate EquivocationProof and round-trip
        let conflict =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, false, 1, &keys[0].1).unwrap();
        let _ = sim.cast_vote(conflict);
        let proof = sim.equivocation_proof(&keys[0].0).unwrap().clone();
        let proof_bytes = crate::to_canonical_cbor(&proof).unwrap();
        let proof_back: EquivocationProof = ciborium::from_reader(proof_bytes.as_slice()).unwrap();
        assert_eq!(proof, proof_back);
        proof_back.verify(&vset).unwrap();
    }

    #[test]
    fn test_bft_simulator_from_signed_registry_and_epoch_rotation() {
        use crate::registry::test_helpers::*;

        let (genesis, humans, agents) = make_test_genesis_registry();
        let mut sim = BftConsensusSimulator::from_registry(&genesis, 1).unwrap();
        assert_eq!(sim.validator_set().epoch(), 1);
        assert_eq!(sim.total_nodes(), 4);

        // Equivocation in epoch 1 slashes agent_0 reputation
        let prop = Digest32::blake3(b"", b"epoch1-proposal");
        let v_yes = BftVote::new_signed(
            sim.validator_set(),
            agents[0].0.clone(),
            prop,
            true,
            1,
            &agents[0].1,
        )
        .unwrap();
        let v_no = BftVote::new_signed(
            sim.validator_set(),
            agents[0].0.clone(),
            prop,
            false,
            1,
            &agents[0].1,
        )
        .unwrap();
        sim.cast_vote(v_yes).unwrap();
        assert!(matches!(
            sim.cast_vote(v_no),
            Err(BftError::EquivocationDetected { .. })
        ));
        let slashed_bps = sim
            .reputation_tracker()
            .get("agent_0")
            .unwrap()
            .reputation_bps();

        // Rotate to epoch 2 admitting agent_4
        let co_signers: Vec<(&str, &SigningKey)> = humans[..2]
            .iter()
            .map(|(id, sk)| (id.as_str(), sk))
            .collect();
        let epoch2_agents = make_signing_keys("agent", 5, 200);
        let epoch2 = GovernanceRegistry::new_signed_successor(
            &genesis,
            2,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            epoch2_agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_2.to_string()],
            &co_signers,
        )
        .unwrap();
        sim.rotate_registry(&epoch2, 1).unwrap();
        assert_eq!(sim.validator_set().epoch(), 2);
        assert_eq!(sim.total_nodes(), 5);
        assert!(sim.validator_set().contains_voter("agent_4"));
        // Slashed reputation from epoch 1 is preserved across rotation
        assert_eq!(
            sim.reputation_tracker()
                .get("agent_0")
                .unwrap()
                .reputation_bps(),
            slashed_bps
        );

        // Downgrade to epoch 1 fails closed
        assert!(matches!(
            sim.rotate_registry(&genesis, 1),
            Err(BftError::Reputation(ReputationError::Registry(
                RegistryError::NonMonotonicEpoch {
                    previous: 2,
                    candidate: 1,
                }
            )))
        ));
    }
}
