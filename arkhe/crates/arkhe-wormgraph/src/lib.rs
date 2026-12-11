//! Grafo de auditoria causal append-only.
//!
//! LIMITAÇÃO: sem assinatura nem âncora externa, quem tem escrita
//! pode reescrever a cadeia inteira. Deteção de reescrita requer
//! âncora externa (log de transparência).

pub mod daemon;
pub mod mmr;

pub use daemon::{
    current_unix_timestamp, spawn_ephemeral_isolated_client, spawn_isolated_daemon,
    verify_records_against_anchor, EvidentialError, EvidentialLogClient, EvidentialReceipt,
    EvidentialRecord, ExternalCheckpointAnchor, FailClosedErrorClient, FileCheckpointAnchor,
    IsolatedDaemonHandle, IsolatedEvidentialDaemon, MemoryCheckpointAnchor, SignedCheckpoint,
    UnixEvidentialClient, GENESIS_HASH,
};
pub use mmr::{verify_mmr_consistency, Blake3Mmr, MmrConsistencyProof};

use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct AuditNode {
    pub record_hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub payload: Vec<u8>,
    pub timestamp: u64,
}

pub struct WormGraph {
    nodes: Vec<AuditNode>,
}

impl WormGraph {
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    pub fn append(&mut self, payload: Vec<u8>, timestamp: u64) -> [u8; 32] {
        let parent = self.nodes.last().map(|n| n.record_hash);
        let record_hash = Self::compute_hash(parent, &payload, timestamp);
        self.nodes.push(AuditNode {
            record_hash,
            parent_hash: parent,
            payload,
            timestamp,
        });
        record_hash
    }

    pub fn verify_chain(&self) -> bool {
        let mut expected_parent: Option<[u8; 32]> = None;
        for node in &self.nodes {
            if node.parent_hash != expected_parent {
                return false;
            }
            let computed = Self::compute_hash(node.parent_hash, &node.payload, node.timestamp);
            if computed != node.record_hash {
                return false;
            }
            expected_parent = Some(node.record_hash);
        }
        true
    }

    fn compute_hash(parent: Option<[u8; 32]>, payload: &[u8], timestamp: u64) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([u8::from(parent.is_some())]);
        if let Some(p) = parent {
            hasher.update(p);
        }
        hasher.update((payload.len() as u64).to_le_bytes());
        hasher.update(payload);
        hasher.update(timestamp.to_le_bytes());
        hasher.finalize().into()
    }

    #[cfg(test)]
    fn nodes_mut(&mut self) -> &mut Vec<AuditNode> {
        &mut self.nodes
    }
}

impl Default for WormGraph {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_chain_passes() {
        let mut g = WormGraph::new();
        g.append(b"a".to_vec(), 1);
        g.append(b"b".to_vec(), 2);
        assert!(g.verify_chain());
    }

    #[test]
    fn tampered_payload_rejected() {
        let mut g = WormGraph::new();
        g.append(b"original".to_vec(), 1);
        g.append(b"data".to_vec(), 2);
        g.nodes_mut()[0].payload = b"tampered".to_vec();
        assert!(!g.verify_chain());
    }

    #[test]
    fn tampered_hash_rejected() {
        let mut g = WormGraph::new();
        g.append(b"a".to_vec(), 1);
        g.nodes_mut()[0].record_hash[0] ^= 0xFF;
        assert!(!g.verify_chain());
    }
}
