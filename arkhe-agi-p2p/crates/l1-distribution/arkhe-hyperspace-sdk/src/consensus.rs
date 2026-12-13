use arkhe_consensus_core::{
    ConsensusCoreError, EquivocationEvidence, ValidatorRegistry, ValidatorSet,
};
use arkhe_core::Digest32;
use arkhe_crypto::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, TrustRootRegistry, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

const DAG_BLOCK_DOMAIN: &[u8] = b"arkhe.mysticeti.dag_block.v1";

/// Fixed PQC overhead per DAG block: ML-DSA-65 public key (1952 B) + signature (3309 B) = 5261 B.
pub const DAG_BLOCK_PQC_OVERHEAD_BYTES: usize = MLDSA65_PUBLIC_KEY_LEN + MLDSA65_SIGNATURE_LEN;

/// Maximum gossip serialized size budget per DAG block, explicitly accounting for
/// [`DAG_BLOCK_PQC_OVERHEAD_BYTES`] plus header metadata and parent references.
pub const MAX_DAG_BLOCK_GOSSIP_BYTES: usize = 64 * 1024;

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("comitê de validadores inválido ou chave não registrada na raiz confiável")]
    InvalidCommittee,
    #[error("bloco excede o orçamento de gossip ({actual} > {max} bytes)")]
    GossipBudgetExceeded { actual: usize, max: usize },
    #[error("hash do bloco DAG inválido")]
    InvalidBlockHash,
    #[error("assinatura ML-DSA-65 do bloco DAG inválida")]
    InvalidSignature,
    #[error("validador não confiável ou chave incompatível com o autor '{0}'")]
    UntrustedValidator(String),
    #[error("rodada fora do intervalo permitido: {round} (rodada atual: {current_round})")]
    OutOfRangeRound { round: u64, current_round: u64 },
    #[error("pai ausente no DAG: {0}")]
    MissingParent(Digest32),
    #[error("bloco pai {parent} tem rodada inválida {parent_round} (esperado {expected_round})")]
    InvalidParentRound {
        parent: Digest32,
        parent_round: u64,
        expected_round: u64,
    },
    #[error("referência duplicada de bloco pai no bloco")]
    DuplicateParent,
    #[error("bloco duplicado já inserido no DAG")]
    DuplicateBlock,
    #[error("equivocação detectada para o autor '{author}' na rodada {round}")]
    EquivocationDetected {
        round: u64,
        author: String,
        proof: Box<EquivocationProof>,
    },
    #[error("validador bloqueado por equivocação: {0}")]
    JailedValidator(String),
    #[error("prova de equivocação inválida: {0}")]
    InvalidEquivocationProof(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagBlock {
    pub round: u64,
    pub author: String,
    pub author_pubkey: MlDsa65PublicKey,
    pub parents: Vec<Digest32>,
    pub payload_digest: Digest32,
    pub block_hash: Digest32,
    pub signature: MlDsa65Signature,
}

impl DagBlock {
    /// Creates and signs a new DAG block with a post-quantum ML-DSA-65 keypair.
    pub fn new_signed(
        round: u64,
        author: String,
        parents: Vec<Digest32>,
        payload: &[u8],
        keypair: &MlDsa65KeyPair,
    ) -> Self {
        let payload_digest = arkhe_core::hash_blake3(payload);
        let canonical = Self::encode_canonical_bytes(
            round,
            &author,
            &keypair.public,
            &parents,
            &payload_digest,
        );
        let block_hash = arkhe_core::hash_blake3(&canonical);
        let signature = keypair.sign(&canonical);

        Self {
            round,
            author,
            author_pubkey: keypair.public.clone(),
            parents,
            payload_digest,
            block_hash,
            signature,
        }
    }

    fn encode_canonical_bytes(
        round: u64,
        author: &str,
        author_pubkey: &MlDsa65PublicKey,
        parents: &[Digest32],
        payload_digest: &Digest32,
    ) -> Vec<u8> {
        let mut data = Vec::with_capacity(
            DAG_BLOCK_DOMAIN.len()
                + 8
                + 8
                + author.len()
                + 8
                + author_pubkey.key_bytes.len()
                + 8
                + parents.len() * 32
                + 32,
        );
        data.extend_from_slice(DAG_BLOCK_DOMAIN);
        data.extend_from_slice(&round.to_be_bytes());
        data.extend_from_slice(&(author.len() as u64).to_be_bytes());
        data.extend_from_slice(author.as_bytes());
        data.extend_from_slice(&(author_pubkey.key_bytes.len() as u64).to_be_bytes());
        data.extend_from_slice(&author_pubkey.key_bytes);
        data.extend_from_slice(&(parents.len() as u64).to_be_bytes());
        for p in parents {
            data.extend_from_slice(p.as_bytes());
        }
        data.extend_from_slice(payload_digest.as_bytes());
        data
    }

    /// Returns the canonical domain-separated byte representation hashed and signed by the author.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        Self::encode_canonical_bytes(
            self.round,
            &self.author,
            &self.author_pubkey,
            &self.parents,
            &self.payload_digest,
        )
    }

    /// Computes the wire/gossip size estimate including the 1952-byte ML-DSA-65 public key
    /// and 3309-byte ML-DSA-65 signature.
    pub fn estimated_serialized_size(&self) -> usize {
        8 // round
            + self.author.len()
            + self.author_pubkey.key_bytes.len()
            + self.parents.len().saturating_mul(32)
            + 32 // payload_digest
            + 32 // block_hash
            + self.signature.sig_bytes.len()
    }

    /// Verifies the block's canonical BLAKE3 hash and ML-DSA-65 signature offline.
    pub fn verify(&self) -> Result<(), ConsensusError> {
        if self.author_pubkey.key_bytes.len() != MLDSA65_PUBLIC_KEY_LEN
            || self.signature.sig_bytes.len() != MLDSA65_SIGNATURE_LEN
        {
            return Err(ConsensusError::InvalidSignature);
        }
        let canonical = self.canonical_bytes();
        let expected_hash = arkhe_core::hash_blake3(&canonical);
        if self.block_hash != expected_hash {
            return Err(ConsensusError::InvalidBlockHash);
        }
        if !self.author_pubkey.verify(&canonical, &self.signature) {
            return Err(ConsensusError::InvalidSignature);
        }
        Ok(())
    }
}

/// Cryptographically verifiable proof that a validator signed two conflicting DAG blocks
/// in the same `(round, author)` slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationProof {
    pub round: u64,
    pub author: String,
    pub author_pubkey: MlDsa65PublicKey,
    pub block_a: DagBlock,
    pub block_b: DagBlock,
}

impl EquivocationProof {
    /// Verifies that both conflicting blocks are authentically signed by the same pinned
    /// validator for the same `(round, author)` slot with distinct block hashes.
    pub fn verify(&self, trust_roots: &TrustRootRegistry) -> Result<(), ConsensusError> {
        if self.block_a.round != self.round || self.block_b.round != self.round {
            return Err(ConsensusError::InvalidEquivocationProof("round mismatch"));
        }
        if self.block_a.author != self.author || self.block_b.author != self.author {
            return Err(ConsensusError::InvalidEquivocationProof("author mismatch"));
        }
        if self.block_a.author_pubkey != self.author_pubkey
            || self.block_b.author_pubkey != self.author_pubkey
        {
            return Err(ConsensusError::InvalidEquivocationProof(
                "author_pubkey mismatch",
            ));
        }
        if self.block_a.block_hash == self.block_b.block_hash {
            return Err(ConsensusError::InvalidEquivocationProof(
                "blocks are identical",
            ));
        }
        if !trust_roots.is_mldsa65_trusted(&self.author_pubkey) {
            return Err(ConsensusError::UntrustedValidator(self.author.clone()));
        }
        self.block_a.verify()?;
        self.block_b.verify()?;
        Ok(())
    }

    /// Converts this verified DAG equivocation proof into canonical [`EquivocationEvidence`]
    /// accepted by [`ValidatorRegistry`] and reputation trackers.
    pub fn to_evidence(&self) -> Result<EquivocationEvidence, ConsensusCoreError> {
        EquivocationEvidence::new(
            self.author.clone(),
            self.round,
            *self.block_a.block_hash.as_bytes(),
            *self.block_b.block_hash.as_bytes(),
        )
    }
}

/// Record of a committed 3-round Mysticeti wave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveCertificate {
    pub wave: u64,
    pub propose_round: u64,
    pub leader: String,
    pub leader_block_hash: Digest32,
    pub vote_count: usize,
    pub certificate_count: usize,
}

/// 3-round pipelined Mysticeti BFT DAG consensus state machine with ML-DSA-65 authentication
/// and verifiable equivocation proofs.
pub struct MysticetiDagState {
    pub blocks: HashMap<Digest32, DagBlock>,
    pub current_round: u64,
    validators: BTreeMap<String, MlDsa65PublicKey>,
    ordered_validators: Vec<String>,
    trust_roots: TrustRootRegistry,
    author_round_blocks: HashMap<(u64, String), Digest32>,
    round_blocks: HashMap<u64, Vec<Digest32>>,
    finalized_blocks: HashSet<Digest32>,
    committed_waves: HashMap<u64, WaveCertificate>,
    equivocations: Vec<EquivocationProof>,
    registry: ValidatorRegistry,
    jailed_validators: HashSet<String>,
}

impl MysticetiDagState {
    /// Creates an empty fail-closed DAG state with no trusted validators.
    pub fn new() -> Self {
        Self {
            blocks: HashMap::new(),
            current_round: 0,
            validators: BTreeMap::new(),
            ordered_validators: Vec::new(),
            trust_roots: TrustRootRegistry::new(),
            author_round_blocks: HashMap::new(),
            round_blocks: HashMap::new(),
            finalized_blocks: HashSet::new(),
            committed_waves: HashMap::new(),
            equivocations: Vec::new(),
            registry: ValidatorRegistry::new(),
            jailed_validators: HashSet::new(),
        }
    }

    /// Creates a DAG state backed by an explicit validator committee and shared [`TrustRootRegistry`].
    /// Every validator public key must already be pinned in `trust_roots`.
    pub fn with_validators(
        validators: BTreeMap<String, MlDsa65PublicKey>,
        trust_roots: TrustRootRegistry,
    ) -> Result<Self, ConsensusError> {
        if validators.is_empty() {
            return Err(ConsensusError::InvalidCommittee);
        }
        let mut registry = ValidatorRegistry::new();
        for (id, pk) in &validators {
            if !trust_roots.is_mldsa65_trusted(pk) {
                return Err(ConsensusError::InvalidCommittee);
            }
            registry
                .register_committee_member(id.clone(), 1)
                .map_err(|_| ConsensusError::InvalidCommittee)?;
        }
        let ordered_validators = validators.keys().cloned().collect();
        Ok(Self {
            blocks: HashMap::new(),
            current_round: 0,
            validators,
            ordered_validators,
            trust_roots,
            author_round_blocks: HashMap::new(),
            round_blocks: HashMap::new(),
            finalized_blocks: HashSet::new(),
            committed_waves: HashMap::new(),
            equivocations: Vec::new(),
            registry,
            jailed_validators: HashSet::new(),
        })
    }

    /// Convenience constructor that registers all committee keys into a new [`TrustRootRegistry`].
    pub fn from_committee(
        validators: BTreeMap<String, MlDsa65PublicKey>,
    ) -> Result<Self, ConsensusError> {
        let mut trust_roots = TrustRootRegistry::new();
        for pk in validators.values() {
            trust_roots
                .register_mldsa65(pk.clone())
                .map_err(|_| ConsensusError::InvalidCommittee)?;
        }
        Self::with_validators(validators, trust_roots)
    }

    /// Returns the BFT quorum threshold `2f + 1` where `f = (n - 1) / 3`.
    pub fn quorum_threshold(&self) -> usize {
        let n = self.ordered_validators.len();
        if n == 0 {
            return 0;
        }
        let f = (n - 1) / 3;
        2 * f + 1
    }

    /// Deterministically selects the leader for 1-indexed `wave`, skipping
    /// any validators jailed for equivocation while keeping `quorum_threshold`
    /// tied to the full epoch committee size.
    pub fn wave_leader(&self, wave: u64) -> Option<&str> {
        let n = self.ordered_validators.len();
        if wave == 0 || n == 0 {
            return None;
        }
        let start = ((wave - 1) as usize) % n;
        for offset in 0..n {
            let candidate = &self.ordered_validators[(start + offset) % n];
            if !self.is_validator_jailed(candidate) {
                return Some(candidate.as_str());
            }
        }
        None
    }

    pub fn validator_registry(&self) -> &ValidatorRegistry {
        &self.registry
    }

    pub fn is_validator_jailed(&self, validator_id: &str) -> bool {
        self.registry.is_jailed(validator_id) || self.jailed_validators.contains(validator_id)
    }

    pub fn is_jailed(&self, author: &str) -> bool {
        self.is_validator_jailed(author)
    }

    pub fn jailed_validators(&self) -> &HashSet<String> {
        &self.jailed_validators
    }

    /// Prepares the next-epoch [`ValidatorSet`] excluding all validators jailed by equivocation.
    pub fn prepare_next_epoch(
        &self,
        current: &ValidatorSet,
        next_byzantine_nodes: usize,
    ) -> Result<ValidatorSet, ConsensusCoreError> {
        self.registry
            .prepare_next_epoch(current, next_byzantine_nodes)
    }

    pub fn equivocations(&self) -> &[EquivocationProof] {
        &self.equivocations
    }

    pub fn committed_waves(&self) -> &HashMap<u64, WaveCertificate> {
        &self.committed_waves
    }

    pub fn trust_roots(&self) -> &TrustRootRegistry {
        &self.trust_roots
    }

    /// Validates and inserts a signed [`DagBlock`], detecting equivocation and advancing
    /// 3-round Mysticeti wave commits.
    pub fn insert_block(&mut self, block: DagBlock) -> Result<(), ConsensusError> {
        let size = block.estimated_serialized_size();
        if size > MAX_DAG_BLOCK_GOSSIP_BYTES {
            return Err(ConsensusError::GossipBudgetExceeded {
                actual: size,
                max: MAX_DAG_BLOCK_GOSSIP_BYTES,
            });
        }

        // 1. Validate author identity against committee and TrustRootRegistry
        let Some(expected_pk) = self.validators.get(&block.author) else {
            return Err(ConsensusError::UntrustedValidator(block.author.clone()));
        };
        if expected_pk != &block.author_pubkey
            || !self.trust_roots.is_mldsa65_trusted(&block.author_pubkey)
        {
            return Err(ConsensusError::UntrustedValidator(block.author.clone()));
        }

        // 1b. Reject blocks from validators jailed for equivocation
        if self.is_validator_jailed(&block.author) {
            return Err(ConsensusError::JailedValidator(block.author.clone()));
        }

        // 2. Verify canonical block hash and ML-DSA-65 signature
        block.verify()?;

        // 3. Validate round range (rounds start at 1 and advance at most 1 ahead of current_round)
        if block.round == 0 || block.round > self.current_round.saturating_add(1) {
            return Err(ConsensusError::OutOfRangeRound {
                round: block.round,
                current_round: self.current_round,
            });
        }

        // 4. Reject exact duplicate block
        if self.blocks.contains_key(&block.block_hash) {
            return Err(ConsensusError::DuplicateBlock);
        }

        // 5. Validate parent references
        let mut seen_parents = HashSet::with_capacity(block.parents.len());
        if block.round == 1 && !block.parents.is_empty() {
            return Err(ConsensusError::InvalidParentRound {
                parent: block.parents[0],
                parent_round: 0,
                expected_round: 0,
            });
        }
        if block.round > 1 && block.parents.is_empty() {
            return Err(ConsensusError::MissingParent(Digest32::ZERO));
        }
        for parent_hash in &block.parents {
            if !seen_parents.insert(*parent_hash) {
                return Err(ConsensusError::DuplicateParent);
            }
            let Some(parent_block) = self.blocks.get(parent_hash) else {
                return Err(ConsensusError::MissingParent(*parent_hash));
            };
            let expected_parent_round = block.round - 1;
            if parent_block.round != expected_parent_round {
                return Err(ConsensusError::InvalidParentRound {
                    parent: *parent_hash,
                    parent_round: parent_block.round,
                    expected_round: expected_parent_round,
                });
            }
        }

        // 6. Detect equivocation: conflicting signed block for same (round, author)
        let slot = (block.round, block.author.clone());
        if let Some(existing_hash) = self.author_round_blocks.get(&slot) {
            let existing_block = self
                .blocks
                .get(existing_hash)
                .expect("indexed block exists");
            let proof = EquivocationProof {
                round: block.round,
                author: block.author.clone(),
                author_pubkey: block.author_pubkey.clone(),
                block_a: existing_block.clone(),
                block_b: block,
            };
            if let Ok(evidence) = proof.to_evidence() {
                let _ = self.registry.record_equivocation(&evidence);
            }
            self.jailed_validators.insert(proof.author.clone());
            self.equivocations.push(proof.clone());
            return Err(ConsensusError::EquivocationDetected {
                round: proof.round,
                author: proof.author.clone(),
                proof: Box::new(proof),
            });
        }

        // 7. Insert authenticated block into DAG
        let block_round = block.round;
        let block_hash = block.block_hash;
        if block_round > self.current_round {
            self.current_round = block_round;
        }
        self.author_round_blocks.insert(slot, block_hash);
        self.round_blocks
            .entry(block_round)
            .or_default()
            .push(block_hash);
        self.blocks.insert(block_hash, block);

        // 8. Check if this block completes a 3-round Mysticeti wave certificate
        self.try_commit_waves(block_round);

        Ok(())
    }

    fn try_commit_waves(&mut self, cert_round: u64) {
        // Wave w consists of:
        // - propose_round = 3*(w - 1) + 1  (rounds 1, 4, 7, ...)
        // - vote_round    = propose_round + 1 (rounds 2, 5, 8, ...)
        // - cert_round    = propose_round + 2 (rounds 3, 6, 9, ...)
        if cert_round < 3 || !cert_round.is_multiple_of(3) {
            return;
        }
        let wave = cert_round / 3;
        if self.committed_waves.contains_key(&wave) {
            return;
        }
        let propose_round = cert_round - 2;
        let vote_round = cert_round - 1;
        let quorum = self.quorum_threshold();
        if quorum == 0 {
            return;
        }

        let Some(leader) = self.wave_leader(wave).map(str::to_string) else {
            return;
        };
        let Some(&leader_hash) = self
            .author_round_blocks
            .get(&(propose_round, leader.clone()))
        else {
            return;
        };

        // Round 2 (vote round): blocks at vote_round whose parents include leader_hash
        let mut vote_block_hashes = HashSet::new();
        let mut vote_authors = HashSet::new();
        if let Some(v_hashes) = self.round_blocks.get(&vote_round) {
            for v_hash in v_hashes {
                if let Some(v_block) = self.blocks.get(v_hash) {
                    if v_block.parents.contains(&leader_hash) {
                        vote_block_hashes.insert(*v_hash);
                        vote_authors.insert(v_block.author.as_str());
                    }
                }
            }
        }
        if vote_authors.len() < quorum {
            return;
        }

        // Round 3 (certificate round): blocks at cert_round that reference >= quorum
        // distinct voting blocks from vote_round
        let mut cert_authors = HashSet::new();
        if let Some(c_hashes) = self.round_blocks.get(&cert_round) {
            for c_hash in c_hashes {
                if let Some(c_block) = self.blocks.get(c_hash) {
                    let certified_vote_authors: HashSet<&str> = c_block
                        .parents
                        .iter()
                        .filter(|p| vote_block_hashes.contains(*p))
                        .filter_map(|p| self.blocks.get(p).map(|b| b.author.as_str()))
                        .collect();
                    if certified_vote_authors.len() >= quorum {
                        cert_authors.insert(c_block.author.as_str());
                    }
                }
            }
        }

        if cert_authors.len() >= quorum {
            let cert = WaveCertificate {
                wave,
                propose_round,
                leader,
                leader_block_hash: leader_hash,
                vote_count: vote_authors.len(),
                certificate_count: cert_authors.len(),
            };
            self.committed_waves.insert(wave, cert);
            self.finalize_causal_history(leader_hash);
        }
    }

    fn finalize_causal_history(&mut self, root_hash: Digest32) {
        let mut queue = VecDeque::new();
        queue.push_back(root_hash);
        while let Some(hash) = queue.pop_front() {
            if self.finalized_blocks.insert(hash) {
                if let Some(block) = self.blocks.get(&hash) {
                    for parent in &block.parents {
                        if !self.finalized_blocks.contains(parent) {
                            queue.push_back(*parent);
                        }
                    }
                }
            }
        }
    }
}

impl Default for MysticetiDagState {
    fn default() -> Self {
        Self::new()
    }
}

pub trait DagConsensusReader {
    fn is_finalized(&self, block_hash: &Digest32) -> bool;
    fn get_round(&self) -> u64;
}

impl DagConsensusReader for MysticetiDagState {
    fn is_finalized(&self, block_hash: &Digest32) -> bool {
        self.finalized_blocks.contains(block_hash)
    }

    fn get_round(&self) -> u64 {
        self.current_round
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_4_validator_committee() -> (Vec<(String, MlDsa65KeyPair)>, MysticetiDagState) {
        let validators: Vec<(String, MlDsa65KeyPair)> = (1..=4)
            .map(|i| (format!("val{i}"), MlDsa65KeyPair::generate()))
            .collect();
        let committee: BTreeMap<String, MlDsa65PublicKey> = validators
            .iter()
            .map(|(id, kp)| (id.clone(), kp.public.clone()))
            .collect();
        let dag = MysticetiDagState::from_committee(committee).unwrap();
        (validators, dag)
    }

    #[test]
    fn test_mysticeti_3_round_wave_commit_finality() {
        let (validators, mut dag) = setup_4_validator_committee();
        assert_eq!(dag.quorum_threshold(), 3); // n=4, f=1, 2f+1=3
        assert_eq!(dag.wave_leader(1), Some("val1"));

        // Round 1 (Propose): all 4 validators propose
        let mut r1_hashes = Vec::new();
        for (id, kp) in &validators {
            let block = DagBlock::new_signed(1, id.clone(), vec![], b"r1-tx", kp);
            assert!(block.estimated_serialized_size() >= DAG_BLOCK_PQC_OVERHEAD_BYTES);
            r1_hashes.push(block.block_hash);
            dag.insert_block(block).unwrap();
        }
        let leader_hash = r1_hashes[0];
        // After round 1, leader is NOT finalized
        assert!(!dag.is_finalized(&leader_hash));
        assert_eq!(dag.get_round(), 1);

        // Round 2 (Vote): 3 validators vote for leader_hash (quorum = 3)
        let mut r2_hashes = Vec::new();
        for (id, kp) in &validators[..3] {
            let block = DagBlock::new_signed(2, id.clone(), r1_hashes.clone(), b"r2-vote", kp);
            r2_hashes.push(block.block_hash);
            dag.insert_block(block).unwrap();
        }
        // After round 2, still NOT finalized (needs 3-round certificate)
        assert!(!dag.is_finalized(&leader_hash));
        assert_eq!(dag.get_round(), 2);

        // Round 3 (Certificate): first 2 cert blocks are not yet quorum
        for (id, kp) in &validators[..2] {
            let block = DagBlock::new_signed(3, id.clone(), r2_hashes.clone(), b"r3-cert", kp);
            dag.insert_block(block).unwrap();
        }
        assert!(!dag.is_finalized(&leader_hash));

        // 3rd cert block completes 2f+1 certificate -> leader is finalized!
        let (id3, kp3) = &validators[2];
        let cert3 = DagBlock::new_signed(3, id3.clone(), r2_hashes.clone(), b"r3-cert-3", kp3);
        dag.insert_block(cert3).unwrap();

        assert!(dag.is_finalized(&leader_hash));
        assert_eq!(dag.get_round(), 3);
        assert!(dag.committed_waves().contains_key(&1));
        assert!(!dag.is_finalized(&Digest32::ZERO));
    }

    #[test]
    fn test_mysticeti_detects_equivocation_and_emits_verifiable_proof() {
        let (validators, mut dag) = setup_4_validator_committee();
        let (id, kp) = &validators[0];

        let b1 = DagBlock::new_signed(1, id.clone(), vec![], b"payload-A", kp);
        let b2 = DagBlock::new_signed(1, id.clone(), vec![], b"payload-B", kp);
        dag.insert_block(b1).unwrap();

        let err = dag.insert_block(b2).unwrap_err();
        match err {
            ConsensusError::EquivocationDetected {
                round,
                author,
                proof,
            } => {
                assert_eq!(round, 1);
                assert_eq!(author, "val1");
                assert!(proof.verify(dag.trust_roots()).is_ok());
            }
            other => panic!("expected EquivocationDetected, got {other:?}"),
        }
        assert_eq!(dag.equivocations().len(), 1);
        assert!(dag.equivocations()[0].verify(dag.trust_roots()).is_ok());
        // Equivocator is jailed immediately and excluded from wave_leader
        assert!(dag.is_validator_jailed("val1"));
        assert!(dag.is_jailed("val1"));
        assert!(dag.jailed_validators().contains("val1"));
        assert_eq!(dag.wave_leader(1), Some("val2"));

        // Subsequent blocks from jailed author are rejected immediately
        let b3 = DagBlock::new_signed(
            2,
            id.clone(),
            vec![dag.equivocations()[0].block_a.block_hash],
            b"after-jail",
            kp,
        );
        assert_eq!(
            dag.insert_block(b3),
            Err(ConsensusError::JailedValidator("val1".into()))
        );
    }

    #[test]
    fn test_equivocation_jails_author_skips_wave_leader_and_keeps_quorum_threshold() {
        let (validators, mut dag) = setup_4_validator_committee();
        let initial_quorum = dag.quorum_threshold();
        assert_eq!(initial_quorum, 3);
        assert_eq!(dag.wave_leader(1), Some("val1"));

        let (id1, kp1) = &validators[0];
        let b1 = DagBlock::new_signed(1, id1.clone(), vec![], b"payload-A", kp1);
        let b1_hash = b1.block_hash;
        let b2 = DagBlock::new_signed(1, id1.clone(), vec![], b"payload-B", kp1);
        dag.insert_block(b1).unwrap();

        // Equivocation immediately jails val1
        assert!(matches!(
            dag.insert_block(b2),
            Err(ConsensusError::EquivocationDetected { .. })
        ));
        assert!(dag.is_jailed("val1"));

        // Quorum threshold remains tied to full epoch committee size (3f + 1 -> 2f + 1 = 3)
        assert_eq!(dag.quorum_threshold(), initial_quorum);

        // wave_leader skips jailed val1 and selects val2
        assert_eq!(dag.wave_leader(1), Some("val2"));
        assert_eq!(dag.wave_leader(5), Some("val2"));

        // Future blocks from jailed val1 are rejected
        let r2_jailed = DagBlock::new_signed(2, id1.clone(), vec![b1_hash], b"r2-from-jailed", kp1);
        assert_eq!(
            dag.insert_block(r2_jailed),
            Err(ConsensusError::JailedValidator("val1".into()))
        );

        // Honest validators can still propose and advance rounds
        let (id2, kp2) = &validators[1];
        let r1_v2 = DagBlock::new_signed(1, id2.clone(), vec![], b"r1-v2", kp2);
        let r1_v2_hash = r1_v2.block_hash;
        dag.insert_block(r1_v2).unwrap();
        let r2_v2 = DagBlock::new_signed(2, id2.clone(), vec![r1_v2_hash], b"r2-v2", kp2);
        assert!(dag.insert_block(r2_v2).is_ok());
    }

    #[test]
    fn test_mysticeti_rejects_invalid_hash_sig_untrusted_missing_parents_and_oob_rounds() {
        let (validators, mut dag) = setup_4_validator_committee();
        let (id1, kp1) = &validators[0];

        // 1. Untrusted validator key
        let rogue_kp = MlDsa65KeyPair::generate();
        let rogue_block = DagBlock::new_signed(1, id1.clone(), vec![], b"rogue", &rogue_kp);
        assert!(matches!(
            dag.insert_block(rogue_block),
            Err(ConsensusError::UntrustedValidator(_))
        ));

        // 2. Tampered block_hash
        let mut bad_hash = DagBlock::new_signed(1, id1.clone(), vec![], b"ok", kp1);
        bad_hash.block_hash = Digest32::ZERO;
        assert_eq!(
            dag.insert_block(bad_hash),
            Err(ConsensusError::InvalidBlockHash)
        );

        // 3. Tampered signature
        let mut bad_sig = DagBlock::new_signed(1, id1.clone(), vec![], b"ok", kp1);
        bad_sig.signature.sig_bytes[0] ^= 0xFF;
        assert_eq!(
            dag.insert_block(bad_sig),
            Err(ConsensusError::InvalidSignature)
        );

        // 4. Out-of-range round (round 0 and round 5 when current_round == 0)
        let r0 = DagBlock::new_signed(0, id1.clone(), vec![], b"r0", kp1);
        assert!(matches!(
            dag.insert_block(r0),
            Err(ConsensusError::OutOfRangeRound { round: 0, .. })
        ));
        let r5 = DagBlock::new_signed(5, id1.clone(), vec![], b"r5", kp1);
        assert!(matches!(
            dag.insert_block(r5),
            Err(ConsensusError::OutOfRangeRound { round: 5, .. })
        ));

        // 5. Missing parent on round 2
        let valid_r1 = DagBlock::new_signed(1, id1.clone(), vec![], b"r1", kp1);
        dag.insert_block(valid_r1).unwrap();
        let missing_parent = arkhe_core::hash_blake3(b"nonexistent");
        let bad_r2 = DagBlock::new_signed(2, id1.clone(), vec![missing_parent], b"r2", kp1);
        assert_eq!(
            dag.insert_block(bad_r2),
            Err(ConsensusError::MissingParent(missing_parent))
        );
    }
}
