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

#[derive(Serialize)]
struct ApprovalReceiptPayload<'a> {
    proposal_id: &'a Digest32,
    round: u64,
    envelope_digest: &'a Digest32,
    final_accumulator_hash: &'a Digest32,
}

/// Post-quantum ML-DSA-65 + Ed25519 hybrid approval receipt emitted upon BFT supermajority
/// commit of a verified RSI self-improvement proposal.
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
    rsi_trust_roots: Option<RsiTrustRoots>,
    convergence_bounds: ConvergenceBounds,
    require_rsi_admission: bool,
    admitted_proposals: HashMap<Digest32, AdmittedProposalRecord>,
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
        validator_set: ValidatorSet,
        trust_roots: RsiTrustRoots,
        convergence_bounds: ConvergenceBounds,
    ) -> Result<Self, BftError> {
        if trust_roots.ed25519_keys.is_empty() {
            return Err(BftError::EmptyTrustRoots);
        }
        let mut sim = Self::new(validator_set)?;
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
        if !proposal.verify_id() {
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
                final_accumulator_hash: acc.accumulator_hash(),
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
            if let Some(pubkey) = self.validator_set.validators().get(&voter_id) {
                let _ = self.reputation.record_equivocation_slash(pubkey);
            }
            self.equivocation_proofs.insert(voter_id, proof);
        }
    }

    /// Validates RSI proposal admission (when configured), domain binding, validator membership,
    /// and Ed25519 signature, rejects jailed validators, deduplicates identical replays,
    /// detects/slashes equivocation via `EquivocationProof`, and seals an immutable
    /// `QuorumCertificate` once `quorum` is reached.
    pub fn cast_vote(&mut self, vote: BftVote) -> Result<(), BftError> {
        if self.require_rsi_admission && !self.admitted_proposals.contains_key(&vote.proposal_id) {
            return Err(BftError::ProposalNotAdmitted(vote.proposal_id));
        }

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
    use crate::reputation::{DEFAULT_MIN_VALIDATOR_BOND, MAX_REPUTATION_BPS};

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

    fn make_test_rsi_bundle() -> arkhe_ann_spec::RsiEvidenceBundle {
        use arkhe_ann_spec::{
            compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
            RsiEvidenceBundle, RsiNostrContent, RsiNostrEvent, RsiStepDeltaPayload,
            RsiStepDeltaRecord, StepMetrics, NOSTR_KIND_RSI_EVIDENCE,
            RSI_STEP_DELTA_SCHEMA_VERSION,
        };
        use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey as SchnorrSigningKey};
        use sha2::{Digest, Sha256};

        let bounds = ConvergenceBounds::default();
        let mut acc = WindingAccumulatorState::try_new(1000, 4, bounds).unwrap();
        let mut payload = RsiStepDeltaPayload {
            effective_rank_e6: 1_000_250,
            entropy_e6: 4_000,
            grad_norm_e6: 12_000,
            loss_delta_e6: 0,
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
            weight_norm_e6: 1_000_250,
        };
        payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
        let delta = payload.to_canonical_json_bytes().unwrap();
        let delta_digest = arkhe_core::hash_blake3(&delta);
        let prev = acc.accumulator_hash();
        let next = acc
            .wind_step(&delta, &StepMetrics::new(1_000_250, 0, 4_000))
            .unwrap();
        let final_hash = next.to_hex();
        let delta_bundle_digest = arkhe_core::hash_blake3(delta_digest.as_bytes()).to_hex();

        let policy_digest = compute_policy_digest(&bounds).unwrap().to_hex();
        let nostr_sk = SchnorrSigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let pubkey_hex = hex::encode(nostr_sk.verifying_key().to_bytes());
        let created_at = 1_765_423_038u64;
        let tags: Vec<Vec<String>> = Vec::new();

        let mut bundle = RsiEvidenceBundle {
            convergence_bounds: bounds,
            dim: 16,
            final_accumulator_hash: final_hash.clone(),
            mode: "sharp".into(),
            n_samples: 8,
            nostr_event: RsiNostrEvent {
                content: String::new(),
                created_at,
                id: String::new(),
                kind: NOSTR_KIND_RSI_EVIDENCE,
                pubkey: pubkey_hex.clone(),
                sig: String::new(),
                tags: tags.clone(),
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
        };

        let bundle_header_digest = compute_bundle_header_digest(&bundle).unwrap().to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash),
            bundle_header_digest,
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 16,
            effective_rank: 1.00025,
            lambda_ratio: Some(0.92),
            mode: "sharp".into(),
            policy_digest: Some(policy_digest),
            purity: 0.99975,
            s_measure: 0.004,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: None,
            timestamp: "2026-12-12T08:00:00Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.76,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());
        let content_json = serde_json::to_string(&content).unwrap();

        let serialized_event = serde_json::to_string(&(
            0u8,
            &pubkey_hex,
            created_at,
            NOSTR_KIND_RSI_EVIDENCE,
            &tags,
            &content_json,
        ))
        .unwrap();
        let id_bytes: [u8; 32] = Sha256::digest(serialized_event.as_bytes()).into();
        let sig = nostr_sk.sign_prehash(&id_bytes).unwrap();

        bundle.nostr_event.content = content_json;
        bundle.nostr_event.id = hex::encode(id_bytes);
        bundle.nostr_event.sig = hex::encode(sig.to_bytes());
        bundle
    }

    #[test]
    fn test_bft_20_nodes_20_percent_byzantine() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 20, 4);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let prop = arkhe_core::hash_blake3(b"proposal_weights_update");

        assert_eq!(sim.quorum(), 14);

        for (voter_id, signing_key) in &keys[0..14] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, true, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }
        for (voter_id, signing_key) in &keys[14..18] {
            let vote =
                BftVote::new_signed(&vset, voter_id.clone(), prop, false, 1, signing_key).unwrap();
            sim.cast_vote(vote).unwrap();
        }

        assert_eq!(
            sim.evaluate_proposal(&prop, 1),
            BftRoundState::FinalizedCommit
        );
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
        for _ in 0..14 {
            sim.cast_vote(vote.clone()).unwrap();
        }

        assert_eq!(sim.evaluate_proposal(&prop, 1), BftRoundState::InProgress);
        assert!(sim.quorum_certificate(&prop, 1).is_none());
    }

    #[test]
    fn test_equivocation_jails_validator_and_slashes_enrolled_reputation() {
        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let mut sim = BftConsensusSimulator::new(vset.clone()).unwrap();
        let pk0 = keys[0].1.verifying_key().to_bytes();
        sim.reputation_tracker_mut()
            .enroll_validator(pk0, DEFAULT_MIN_VALIDATOR_BOND, 1)
            .unwrap();
        assert_eq!(
            sim.reputation_tracker().reputation_bps_or_default(&pk0),
            MAX_REPUTATION_BPS
        );

        let prop = arkhe_core::hash_blake3(b"proposal_equivocation");
        let approve =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, true, 1, &keys[0].1).unwrap();
        let reject =
            BftVote::new_signed(&vset, keys[0].0.clone(), prop, false, 1, &keys[0].1).unwrap();
        sim.cast_vote(approve).unwrap();
        assert_eq!(
            sim.cast_vote(reject),
            Err(BftError::EquivocationDetected {
                voter_id: keys[0].0.clone(),
                proposal_id: prop,
                round: 1,
            })
        );

        assert!(sim.jailed_validators().contains(&keys[0].0));
        assert_eq!(sim.reputation_tracker().reputation_bps_or_default(&pk0), 0);
        let proof = sim.equivocation_proof(&keys[0].0).unwrap().clone();
        proof.verify(&vset).unwrap();

        let next_vset = sim.next_epoch_validator_set(0).unwrap();
        assert_eq!(next_vset.epoch(), 2);
        assert!(!next_vset.contains_voter(&keys[0].0));
    }

    #[test]
    fn test_rsi_admission_gate_and_hybrid_approval_receipt() {
        use arkhe_ann_spec::SignedRsiEvidenceEnvelope;

        let (vset, keys) = make_validator_swarm("arkhe-mainnet", 1, 4, 1);
        let producer_key = SigningKey::from_bytes(&[55u8; 32]);
        let rogue_key = SigningKey::from_bytes(&[56u8; 32]);
        let validator_pqc = MlDsa65KeyPair::generate();
        let validator_ed = &keys[0].1;

        // Fail closed on empty trust roots
        assert_eq!(
            BftConsensusSimulator::new_with_rsi_governance(
                vset.clone(),
                RsiTrustRoots::default(),
                ConvergenceBounds::default(),
            )
            .err(),
            Some(BftError::EmptyTrustRoots)
        );

        let roots = RsiTrustRoots::ed25519_only(vec![producer_key.verifying_key().to_bytes()]);
        let mut sim = BftConsensusSimulator::new_with_rsi_governance(
            vset.clone(),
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
            &vset,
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
                &vset,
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
            verified_acc.accumulator_hash()
        );
        assert!(receipt
            .verify_against(
                std::slice::from_ref(&validator_pqc.public),
                &[validator_ed.verifying_key().to_bytes()],
            )
            .is_ok());
    }

    #[test]
    fn test_bft_approval_receipt_rejects_empty_fips204_context_signature() {
        use arkhe_crypto::{MlDsa65Signature, FIPS204_CTX_HYBRID_PQC_V1};
        use ed25519_dalek::Signer;
        use fips204::ml_dsa_65;
        use fips204::traits::{SerDes, Signer as MlDsaSigner};

        let (raw_pk, raw_sk) = ml_dsa_65::try_keygen().expect("keygen");
        let pqc_pubkey = MlDsa65PublicKey {
            key_bytes: raw_pk.into_bytes().to_vec(),
        };
        let ed_key = SigningKey::from_bytes(&[77u8; 32]);
        let ed_pubkey = ed_key.verifying_key().to_bytes();

        let proposal_id = arkhe_core::hash_blake3(b"bft-empty-ctx-proposal");
        let envelope_digest = arkhe_core::hash_blake3(b"bft-empty-ctx-envelope");
        let final_accumulator_hash = arkhe_core::hash_blake3(b"bft-empty-ctx-accumulator");

        let mut receipt = BftApprovalReceipt {
            proposal_id,
            round: 1,
            envelope_digest,
            final_accumulator_hash,
            hybrid_signature: DistributedHybridSignature {
                strongbox_pqc_sig: MlDsa65Signature {
                    sig_bytes: Vec::new(),
                },
                strongbox_pqc_pubkey: pqc_pubkey.clone(),
                tee_ed25519_sig: Vec::new(),
                tee_ed25519_pubkey: ed_pubkey.to_vec(),
            },
        };

        let digest = receipt.signing_digest().expect("signing digest");
        let ed_sig = ed_key.sign(digest.as_bytes()).to_bytes().to_vec();

        // 1. Signature produced under empty FIPS 204 context (&[]) must be rejected fail-closed
        let empty_ctx_pqc_sig = raw_sk
            .try_sign(digest.as_bytes(), &[])
            .expect("empty-context raw ML-DSA-65 signature");
        receipt.hybrid_signature.strongbox_pqc_sig = MlDsa65Signature {
            sig_bytes: empty_ctx_pqc_sig.to_vec(),
        };
        receipt.hybrid_signature.tee_ed25519_sig = ed_sig.clone();

        assert!(matches!(
            receipt.verify_against(std::slice::from_ref(&pqc_pubkey), &[ed_pubkey]),
            Err(CryptoError::InvalidPqcSignature)
        ));

        // 2. Signature produced under canonical FIPS204_CTX_HYBRID_PQC_V1 is accepted
        let canonical_ctx_pqc_sig = raw_sk
            .try_sign(digest.as_bytes(), FIPS204_CTX_HYBRID_PQC_V1)
            .expect("canonical-context raw ML-DSA-65 signature");
        receipt.hybrid_signature.strongbox_pqc_sig = MlDsa65Signature {
            sig_bytes: canonical_ctx_pqc_sig.to_vec(),
        };
        receipt.hybrid_signature.tee_ed25519_sig = ed_sig;

        assert!(receipt
            .verify_against(std::slice::from_ref(&pqc_pubkey), &[ed_pubkey])
            .is_ok());
    }
}
