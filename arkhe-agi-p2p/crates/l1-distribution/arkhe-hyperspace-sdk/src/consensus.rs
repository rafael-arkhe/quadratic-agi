use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagBlock {
    pub round: u64,
    pub author: String,
    pub parents: Vec<Digest32>,
    pub payload_digest: Digest32,
    pub block_hash: Digest32,
}

impl DagBlock {
    pub fn new(round: u64, author: String, parents: Vec<Digest32>, payload: &[u8]) -> Self {
        let payload_digest = arkhe_core::hash_blake3(payload);
        let mut data = Vec::new();
        data.extend_from_slice(&round.to_be_bytes());
        data.extend_from_slice(author.as_bytes());
        for p in &parents {
            data.extend_from_slice(p.as_bytes());
        }
        data.extend_from_slice(payload_digest.as_bytes());
        let block_hash = arkhe_core::hash_blake3(&data);

        Self {
            round,
            author,
            parents,
            payload_digest,
            block_hash,
        }
    }
}

pub struct MysticetiDagState {
    pub blocks: HashMap<Digest32, DagBlock>,
    pub current_round: u64,
}

impl MysticetiDagState {
    pub fn new() -> Self {
        Self {
            blocks: HashMap::new(),
            current_round: 0,
        }
    }

    pub fn insert_block(&mut self, block: DagBlock) {
        if block.round > self.current_round {
            self.current_round = block.round;
        }
        self.blocks.insert(block.block_hash, block);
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
        self.blocks.contains_key(block_hash)
    }

    fn get_round(&self) -> u64 {
        self.current_round
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dag_consensus_reader() {
        let mut dag = MysticetiDagState::new();
        let b1 = DagBlock::new(1, "node1".into(), vec![], b"tx1");
        let hash = b1.block_hash;
        dag.insert_block(b1);

        assert!(dag.is_finalized(&hash));
        assert_eq!(dag.get_round(), 1);
        assert!(!dag.is_finalized(&Digest32::ZERO));
    }
}
