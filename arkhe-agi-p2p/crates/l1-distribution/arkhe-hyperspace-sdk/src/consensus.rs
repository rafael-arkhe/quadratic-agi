use arkhe_core::Digest32;
use arkhe_crypto::{
    sign_ed25519, verify_ed25519_strict, Ed25519SigningKey, ED25519_PUBLIC_KEY_LEN,
    ED25519_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const DAG_BLOCK_HASH_DOMAIN: &str = "arkhe.hyperspace.dag_block.hash.v1";
const DAG_BLOCK_SIG_DOMAIN: &str = "arkhe.hyperspace.dag_block.sig.v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("Hash do bloco DAG inválido ou adulterado")]
    InvalidBlockHash,
    #[error("Autor não pertence ao conjunto de validadores fixado ou chave pública divergente")]
    UntrustedAuthor,
    #[error("Assinatura Ed25519 do bloco inválida ou ausente")]
    InvalidSignature,
    #[error("Equivocação detectada para (round={round}, author={author})")]
    Equivocation { round: u64, author: String },
    #[error("Bloco pai ausente no DAG: {0}")]
    MissingParent(Digest32),
    #[error("Rodada inválida ou salto não monotônico: atual={current_round}, bloco={block_round}")]
    InvalidRound {
        current_round: u64,
        block_round: u64,
    },
    #[error("Bloco da rodada > 1 deve referenciar ao menos um bloco pai")]
    EmptyParents,
    #[error("Bloco pai deve pertencer a uma rodada anterior à do bloco filho")]
    InvalidParentRound,
    #[error("Conjunto de validadores ou quórum BFT inválido")]
    InvalidCommittee,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagBlock {
    pub round: u64,
    pub author: String,
    pub author_pubkey: [u8; ED25519_PUBLIC_KEY_LEN],
    pub parents: Vec<Digest32>,
    pub payload_digest: Digest32,
    pub block_hash: Digest32,
    pub signature: Vec<u8>,
}

impl DagBlock {
    /// Calcula o resumo canônico com separação de domínio de um bloco DAG.
    pub fn compute_block_hash(
        round: u64,
        author: &str,
        author_pubkey: &[u8; ED25519_PUBLIC_KEY_LEN],
        parents: &[Digest32],
        payload_digest: &Digest32,
    ) -> Digest32 {
        let mut data = Vec::with_capacity(
            8 + 8 + author.len() + ED25519_PUBLIC_KEY_LEN + 8 + parents.len() * 32 + 32,
        );
        data.extend_from_slice(&round.to_be_bytes());
        data.extend_from_slice(&(author.len() as u64).to_be_bytes());
        data.extend_from_slice(author.as_bytes());
        data.extend_from_slice(author_pubkey);
        data.extend_from_slice(&(parents.len() as u64).to_be_bytes());
        for p in parents {
            data.extend_from_slice(p.as_bytes());
        }
        data.extend_from_slice(payload_digest.as_bytes());
        arkhe_core::hash_domain(DAG_BLOCK_HASH_DOMAIN, &data)
    }

    /// Serializa os campos canônicos do bloco para assinatura e verificação Ed25519.
    pub fn signing_message(&self) -> Vec<u8> {
        let mut msg = Vec::with_capacity(
            DAG_BLOCK_SIG_DOMAIN.len()
                + 32
                + 8
                + 8
                + self.author.len()
                + ED25519_PUBLIC_KEY_LEN
                + 8
                + self.parents.len() * 32
                + 32,
        );
        msg.extend_from_slice(DAG_BLOCK_SIG_DOMAIN.as_bytes());
        msg.extend_from_slice(self.block_hash.as_bytes());
        msg.extend_from_slice(&self.round.to_be_bytes());
        msg.extend_from_slice(&(self.author.len() as u64).to_be_bytes());
        msg.extend_from_slice(self.author.as_bytes());
        msg.extend_from_slice(&self.author_pubkey);
        msg.extend_from_slice(&(self.parents.len() as u64).to_be_bytes());
        for p in &self.parents {
            msg.extend_from_slice(p.as_bytes());
        }
        msg.extend_from_slice(self.payload_digest.as_bytes());
        msg
    }

    /// Constrói e assina um `DagBlock` com a chave Ed25519 do validador autor.
    pub fn new(
        round: u64,
        author: String,
        parents: Vec<Digest32>,
        payload: &[u8],
        signing_key: &Ed25519SigningKey,
    ) -> Self {
        let payload_digest = arkhe_core::hash_blake3(payload);
        let author_pubkey = signing_key.verifying_key().to_bytes();
        let block_hash =
            Self::compute_block_hash(round, &author, &author_pubkey, &parents, &payload_digest);

        let mut block = Self {
            round,
            author,
            author_pubkey,
            parents,
            payload_digest,
            block_hash,
            signature: Vec::new(),
        };
        let msg = block.signing_message();
        block.signature = sign_ed25519(signing_key, &msg).to_vec();
        block
    }

    /// Recomputa o hash do bloco e verifica a assinatura Ed25519 estrita sobre os campos canônicos.
    pub fn verify(&self) -> Result<(), ConsensusError> {
        let expected_hash = Self::compute_block_hash(
            self.round,
            &self.author,
            &self.author_pubkey,
            &self.parents,
            &self.payload_digest,
        );
        if self.block_hash != expected_hash {
            return Err(ConsensusError::InvalidBlockHash);
        }

        let sig_bytes: [u8; ED25519_SIGNATURE_LEN] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ConsensusError::InvalidSignature)?;

        let msg = self.signing_message();
        verify_ed25519_strict(&self.author_pubkey, &msg, &sig_bytes)
            .map_err(|_| ConsensusError::InvalidSignature)
    }
}

pub struct MysticetiDagState {
    pub blocks: HashMap<Digest32, DagBlock>,
    pub current_round: u64,
    pub validators: HashMap<String, [u8; ED25519_PUBLIC_KEY_LEN]>,
    pub quorum_threshold: usize,
    pub finalized_blocks: HashSet<Digest32>,
    authored_rounds: HashMap<(u64, String), Digest32>,
    certifications: HashMap<Digest32, HashSet<String>>,
}

impl MysticetiDagState {
    /// Calcula o limiar de quórum BFT (`2f + 1` para `n = 3f + 1`, ou maioria qualificada `> 2/3`).
    pub fn bft_quorum_threshold(validator_count: usize) -> usize {
        (2 * validator_count) / 3 + 1
    }

    /// Cria um estado DAG fail-closed sem validadores configurados.
    /// Nenhum bloco será admitido até que um conjunto de validadores seja configurado
    /// via [`MysticetiDagState::with_validators`].
    pub fn new() -> Self {
        Self {
            blocks: HashMap::new(),
            current_round: 0,
            validators: HashMap::new(),
            quorum_threshold: usize::MAX,
            finalized_blocks: HashSet::new(),
            authored_rounds: HashMap::new(),
            certifications: HashMap::new(),
        }
    }

    /// Cria um estado DAG com um conjunto fixado de validadores e quórum BFT `2f + 1`.
    pub fn with_validators(
        validators: HashMap<String, [u8; ED25519_PUBLIC_KEY_LEN]>,
    ) -> Result<Self, ConsensusError> {
        if validators.is_empty() {
            return Err(ConsensusError::InvalidCommittee);
        }
        let quorum_threshold = Self::bft_quorum_threshold(validators.len());
        Self::with_validators_and_quorum(validators, quorum_threshold)
    }

    /// Cria um estado DAG com conjunto fixado de validadores e limiar de quórum explícito.
    pub fn with_validators_and_quorum(
        validators: HashMap<String, [u8; ED25519_PUBLIC_KEY_LEN]>,
        quorum_threshold: usize,
    ) -> Result<Self, ConsensusError> {
        if validators.is_empty() || quorum_threshold == 0 || quorum_threshold > validators.len() {
            return Err(ConsensusError::InvalidCommittee);
        }
        Ok(Self {
            blocks: HashMap::new(),
            current_round: 0,
            validators,
            quorum_threshold,
            finalized_blocks: HashSet::new(),
            authored_rounds: HashMap::new(),
            certifications: HashMap::new(),
        })
    }

    /// Admite um `DagBlock` autenticado e atualiza certificações de quórum BFT.
    pub fn insert_block(&mut self, block: DagBlock) -> Result<(), ConsensusError> {
        // 1. Rodada deve ser >= 1 e não pode saltar além de current_round + 1
        if block.round == 0 || block.round > self.current_round.saturating_add(1) {
            return Err(ConsensusError::InvalidRound {
                current_round: self.current_round,
                block_round: block.round,
            });
        }

        // 2. Autor deve pertencer ao conjunto de validadores fixado com chave pública exata
        let expected_pubkey = self
            .validators
            .get(&block.author)
            .ok_or(ConsensusError::UntrustedAuthor)?;
        if expected_pubkey != &block.author_pubkey {
            return Err(ConsensusError::UntrustedAuthor);
        }

        // 3. Integridade do hash do bloco e assinatura Ed25519 estrita
        block.verify()?;

        // 4. Detecção de equivocação ou duplicata em (round, author)
        let round_author = (block.round, block.author.clone());
        if self.authored_rounds.contains_key(&round_author) {
            return Err(ConsensusError::Equivocation {
                round: block.round,
                author: block.author,
            });
        }

        // 5. Validação de pais: rodada > 1 exige ao menos um pai presente em rodada anterior
        if block.round > 1 && block.parents.is_empty() {
            return Err(ConsensusError::EmptyParents);
        }
        for parent_hash in &block.parents {
            let parent = self
                .blocks
                .get(parent_hash)
                .ok_or(ConsensusError::MissingParent(*parent_hash))?;
            if parent.round >= block.round {
                return Err(ConsensusError::InvalidParentRound);
            }
        }

        // 6. Registra bloco no DAG e contabiliza certificações de validadores distintos
        let block_hash = block.block_hash;
        let author = block.author.clone();
        let parents = block.parents.clone();

        if block.round > self.current_round {
            self.current_round = block.round;
        }
        self.authored_rounds.insert(round_author, block_hash);
        self.blocks.insert(block_hash, block);

        for parent_hash in parents {
            let certifiers = self.certifications.entry(parent_hash).or_default();
            certifiers.insert(author.clone());
            if certifiers.len() >= self.quorum_threshold {
                self.finalized_blocks.insert(parent_hash);
            }
        }

        Ok(())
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

    type CommitteeKeys = Vec<(String, Ed25519SigningKey)>;
    type ValidatorMap = HashMap<String, [u8; ED25519_PUBLIC_KEY_LEN]>;

    fn make_committee() -> (CommitteeKeys, ValidatorMap) {
        let mut keys = Vec::new();
        let mut validators = HashMap::new();
        for i in 1u8..=4 {
            let name = format!("val_{i}");
            let sk = Ed25519SigningKey::from_bytes(&[i; 32]);
            validators.insert(name.clone(), sk.verifying_key().to_bytes());
            keys.push((name, sk));
        }
        (keys, validators)
    }

    #[test]
    fn test_dag_finalizes_only_after_bft_quorum_certification() {
        let (keys, validators) = make_committee();
        let mut dag = MysticetiDagState::with_validators(validators).unwrap();
        // 4 validators -> f = 1, 2f + 1 = 3
        assert_eq!(dag.quorum_threshold, 3);

        // Round 1: val_1 proposes b1
        let b1 = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx1", &keys[0].1);
        let b1_hash = b1.block_hash;
        dag.insert_block(b1).unwrap();

        // Single valid block must NOT be finalized yet
        assert!(!dag.is_finalized(&b1_hash));
        assert_eq!(dag.get_round(), 1);
        assert!(!dag.is_finalized(&Digest32::ZERO));

        // Round 2: val_1 and val_2 certify b1 (2 < 3) -> still not finalized
        let r2_v1 = DagBlock::new(2, keys[0].0.clone(), vec![b1_hash], b"r2_1", &keys[0].1);
        dag.insert_block(r2_v1).unwrap();
        assert!(!dag.is_finalized(&b1_hash));

        let r2_v2 = DagBlock::new(2, keys[1].0.clone(), vec![b1_hash], b"r2_2", &keys[1].1);
        dag.insert_block(r2_v2).unwrap();
        assert!(!dag.is_finalized(&b1_hash));

        // Round 2: val_3 certifies b1 (3 == 2f + 1) -> b1 is now finalized!
        let r2_v3 = DagBlock::new(2, keys[2].0.clone(), vec![b1_hash], b"r2_3", &keys[2].1);
        let r2_v3_hash = r2_v3.block_hash;
        dag.insert_block(r2_v3).unwrap();

        assert!(dag.is_finalized(&b1_hash));
        assert!(!dag.is_finalized(&r2_v3_hash));
        assert_eq!(dag.get_round(), 2);
    }

    #[test]
    fn test_dag_rejects_tampered_unsigned_untrusted_equivocating_and_invalid_blocks() {
        let (keys, validators) = make_committee();
        let mut dag = MysticetiDagState::with_validators(validators).unwrap();

        // 1. Tampered block_hash
        let mut tampered_hash = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx", &keys[0].1);
        tampered_hash.block_hash = arkhe_core::hash_blake3(b"fake_hash");
        assert_eq!(
            dag.insert_block(tampered_hash),
            Err(ConsensusError::InvalidBlockHash)
        );

        // 2. Missing / invalid signature
        let mut unsigned = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx", &keys[0].1);
        unsigned.signature.clear();
        assert_eq!(
            dag.insert_block(unsigned),
            Err(ConsensusError::InvalidSignature)
        );

        let mut forged_sig = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx", &keys[0].1);
        forged_sig.signature[0] ^= 0xFF;
        assert_eq!(
            dag.insert_block(forged_sig),
            Err(ConsensusError::InvalidSignature)
        );

        // 3. Untrusted author (not in committee)
        let outsider_sk = Ed25519SigningKey::from_bytes(&[0x99; 32]);
        let outsider_block = DagBlock::new(1, "outsider".into(), vec![], b"tx", &outsider_sk);
        assert_eq!(
            dag.insert_block(outsider_block),
            Err(ConsensusError::UntrustedAuthor)
        );

        // 4. Impersonated committee author signed with wrong key
        let impersonated = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx", &outsider_sk);
        assert_eq!(
            dag.insert_block(impersonated),
            Err(ConsensusError::UntrustedAuthor)
        );

        // 5. Round 0 and non-monotonic round jump (round 2 before round 1)
        let round0 = DagBlock::new(0, keys[0].0.clone(), vec![], b"tx", &keys[0].1);
        assert_eq!(
            dag.insert_block(round0),
            Err(ConsensusError::InvalidRound {
                current_round: 0,
                block_round: 0,
            })
        );
        let jump = DagBlock::new(2, keys[0].0.clone(), vec![], b"tx", &keys[0].1);
        assert_eq!(
            dag.insert_block(jump),
            Err(ConsensusError::InvalidRound {
                current_round: 0,
                block_round: 2,
            })
        );

        // Insert valid round-1 block
        let b1 = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx1", &keys[0].1);
        let b1_hash = b1.block_hash;
        dag.insert_block(b1).unwrap();

        // 6. Duplicate (round, author) equivocation
        let equivocation = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx1_alt", &keys[0].1);
        assert_eq!(
            dag.insert_block(equivocation),
            Err(ConsensusError::Equivocation {
                round: 1,
                author: keys[0].0.clone(),
            })
        );

        // 7. Round > 1 with empty parents
        let empty_parents = DagBlock::new(2, keys[1].0.clone(), vec![], b"r2", &keys[1].1);
        assert_eq!(
            dag.insert_block(empty_parents),
            Err(ConsensusError::EmptyParents)
        );

        // 8. Missing parent digest
        let missing_parent_hash = arkhe_core::hash_blake3(b"unknown_parent");
        let missing_parent = DagBlock::new(
            2,
            keys[1].0.clone(),
            vec![missing_parent_hash],
            b"r2",
            &keys[1].1,
        );
        assert_eq!(
            dag.insert_block(missing_parent),
            Err(ConsensusError::MissingParent(missing_parent_hash))
        );

        // 9. Non-monotonic round jump (round 3 when current_round is 1)
        let round_jump = DagBlock::new(3, keys[1].0.clone(), vec![b1_hash], b"r3", &keys[1].1);
        assert_eq!(
            dag.insert_block(round_jump),
            Err(ConsensusError::InvalidRound {
                current_round: 1,
                block_round: 3,
            })
        );

        // 10. Default empty committee fails closed
        let mut empty_dag = MysticetiDagState::new();
        let valid_b = DagBlock::new(1, keys[0].0.clone(), vec![], b"tx", &keys[0].1);
        assert_eq!(
            empty_dag.insert_block(valid_b),
            Err(ConsensusError::UntrustedAuthor)
        );
    }
}
