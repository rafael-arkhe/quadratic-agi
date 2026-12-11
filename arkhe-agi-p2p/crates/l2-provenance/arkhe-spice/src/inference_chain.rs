use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceStepNode {
    pub step_index: usize,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
    pub step_hash: Digest32,
}

impl InferenceStepNode {
    pub fn new(step_index: usize, input_digest: Digest32, output_digest: Digest32) -> Self {
        let mut data = Vec::new();
        data.extend_from_slice(&step_index.to_be_bytes());
        data.extend_from_slice(input_digest.as_bytes());
        data.extend_from_slice(output_digest.as_bytes());
        let step_hash = arkhe_core::hash_blake3(&data);

        Self {
            step_index,
            input_digest,
            output_digest,
            step_hash,
        }
    }
}

/// Append-only Merkle tree for SPICE Inference Chain
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InferenceChain {
    pub steps: Vec<InferenceStepNode>,
}

impl InferenceChain {
    pub fn new() -> Self {
        Self { steps: Vec::new() }
    }

    pub fn append_step(&mut self, input_digest: Digest32, output_digest: Digest32) -> Digest32 {
        let index = self.steps.len();
        let node = InferenceStepNode::new(index, input_digest, output_digest);
        self.steps.push(node);
        self.compute_root()
    }

    /// Computes the candidate Merkle root that would result from appending
    /// `(input_digest, output_digest)` as the next step, without mutating `self.steps`.
    pub fn preview_append_root(
        &self,
        input_digest: Digest32,
        output_digest: Digest32,
    ) -> Digest32 {
        let index = self.steps.len();
        let candidate = InferenceStepNode::new(index, input_digest, output_digest);
        let mut hashes: Vec<Digest32> = Vec::with_capacity(self.steps.len() + 1);
        hashes.extend(self.steps.iter().map(|s| s.step_hash));
        hashes.push(candidate.step_hash);
        Self::compute_root_from_hashes(hashes)
    }

    pub fn compute_root(&self) -> Digest32 {
        if self.steps.is_empty() {
            return Digest32::ZERO;
        }
        let hashes: Vec<Digest32> = self.steps.iter().map(|s| s.step_hash).collect();
        Self::compute_root_from_hashes(hashes)
    }

    fn compute_root_from_hashes(mut current_hashes: Vec<Digest32>) -> Digest32 {
        if current_hashes.is_empty() {
            return Digest32::ZERO;
        }

        while current_hashes.len() > 1 {
            let mut next_level = Vec::new();
            for chunk in current_hashes.chunks(2) {
                if chunk.len() == 2 {
                    let mut data = Vec::new();
                    data.extend_from_slice(chunk[0].as_bytes());
                    data.extend_from_slice(chunk[1].as_bytes());
                    next_level.push(arkhe_core::hash_blake3(&data));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            current_hashes = next_level;
        }

        current_hashes[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inference_chain_merkle() {
        let mut chain = InferenceChain::new();
        let in1 = arkhe_core::hash_blake3(b"token1");
        let out1 = arkhe_core::hash_blake3(b"token2");
        let preview1 = chain.preview_append_root(in1, out1);
        assert!(chain.steps.is_empty(), "preview must not mutate chain");
        let root1 = chain.append_step(in1, out1);
        assert_eq!(preview1, root1);
        assert_ne!(root1, Digest32::ZERO);

        let in2 = out1;
        let out2 = arkhe_core::hash_blake3(b"token3");
        let preview2 = chain.preview_append_root(in2, out2);
        assert_eq!(chain.steps.len(), 1);
        let root2 = chain.append_step(in2, out2);
        assert_eq!(preview2, root2);
        assert_ne!(root1, root2);
        assert_eq!(chain.compute_root(), root2);
    }
}
