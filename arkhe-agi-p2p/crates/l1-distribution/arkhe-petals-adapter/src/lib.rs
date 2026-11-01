use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Petals layer routing fallback.
/// Note: Petals distributes layers across swarms, but does NOT provide
/// cryptographic integrity proofs. Integrity verification is explicitly
/// delegated to Layer 2 (AFiR / SPICE).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PetalsSwarmNode {
    pub peer_id: String,
    pub start_layer: usize,
    pub end_layer: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PetalsLayerExecution {
    pub session_id: String,
    pub layer_range: (usize, usize),
    pub input_tensor_digest: Digest32,
    pub output_tensor_digest: Digest32,
}

pub struct PetalsFallbackAdapter {
    pub nodes: Vec<PetalsSwarmNode>,
}

impl PetalsFallbackAdapter {
    pub fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    pub fn register_node(&mut self, node: PetalsSwarmNode) {
        self.nodes.push(node);
    }

    /// Simulates running intermediate layers on a Petals peer.
    /// Returns intermediate execution details. The caller must submit this to L2 for AFiR signing.
    pub fn forward_pass(
        &self,
        session_id: &str,
        layer_range: (usize, usize),
        input: &[u8],
    ) -> PetalsLayerExecution {
        let input_tensor_digest = arkhe_core::hash_blake3(input);
        // Emulate forward pass tensor transformation
        let mut out = input.to_vec();
        out.extend_from_slice(b":petals_transformed");
        let output_tensor_digest = arkhe_core::hash_blake3(&out);

        PetalsLayerExecution {
            session_id: session_id.to_string(),
            layer_range,
            input_tensor_digest,
            output_tensor_digest,
        }
    }
}

impl Default for PetalsFallbackAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_petals_forward() {
        let adapter = PetalsFallbackAdapter::new();
        let exec = adapter.forward_pass("sess-1", (0, 8), b"input_embeddings");
        assert_eq!(exec.layer_range, (0, 8));
        assert_ne!(exec.input_tensor_digest, exec.output_tensor_digest);
    }
}
