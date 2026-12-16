use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Domain separation prefix for Merkle tree leaves:
/// `BLAKE3(0x00 || step_index.to_be_bytes() || input_digest || output_digest)`.
const LEAF_DOMAIN_TAG: u8 = 0x00;

/// Domain separation prefix for Merkle tree internal nodes:
/// `BLAKE3(0x01 || left_digest || right_digest)`.
const INTERNAL_DOMAIN_TAG: u8 = 0x01;

/// Domain separation prefix for finalized non-empty Merkle roots with leaf-count binding:
/// `BLAKE3(0x02 || (leaf_count as u64).to_be_bytes() || merkle_root)`.
const ROOT_DOMAIN_TAG: u8 = 0x02;

/// Computes the canonical domain-separated leaf digest for an inference step.
fn compute_leaf_hash(
    step_index: u64,
    input_digest: &Digest32,
    output_digest: &Digest32,
) -> Digest32 {
    let mut data = [0u8; 1 + 8 + 32 + 32];
    data[0] = LEAF_DOMAIN_TAG;
    data[1..9].copy_from_slice(&step_index.to_be_bytes());
    data[9..41].copy_from_slice(input_digest.as_bytes());
    data[41..73].copy_from_slice(output_digest.as_bytes());
    arkhe_core::hash_blake3(&data)
}

/// Computes the canonical domain-separated internal node digest for a pair of child digests.
fn compute_internal_hash(left: &Digest32, right: &Digest32) -> Digest32 {
    let mut data = [0u8; 1 + 32 + 32];
    data[0] = INTERNAL_DOMAIN_TAG;
    data[1..33].copy_from_slice(left.as_bytes());
    data[33..65].copy_from_slice(right.as_bytes());
    arkhe_core::hash_blake3(&data)
}

/// Finalizes a non-empty Merkle root by binding the exact leaf count under `ROOT_DOMAIN_TAG`.
fn finalize_root(leaf_count: u64, merkle_root: &Digest32) -> Digest32 {
    let mut data = [0u8; 1 + 8 + 32];
    data[0] = ROOT_DOMAIN_TAG;
    data[1..9].copy_from_slice(&leaf_count.to_be_bytes());
    data[9..41].copy_from_slice(merkle_root.as_bytes());
    arkhe_core::hash_blake3(&data)
}

/// Typed errors returned when validating an [`InferenceChain`] or its Merkle inclusion proofs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum InferenceChainError {
    #[error("a cadeia de inferência está vazia")]
    EmptyChain,

    #[error("índice de passo não sequencial: esperado {expected}, obtido {actual}")]
    StepIndexMismatch { expected: u64, actual: u64 },

    #[error("divergência de hash no passo {step_index}: esperado {expected}, obtido {actual}")]
    StepHashMismatch {
        step_index: u64,
        expected: Digest32,
        actual: Digest32,
    },

    #[error("divergência na raiz Merkle: esperado {expected}, obtido {actual}")]
    RootMismatch {
        expected: Digest32,
        actual: Digest32,
    },

    #[error(
        "continuidade quebrada no passo {step_index}: saída anterior {previous_output} != entrada atual {current_input}"
    )]
    ContinuityBroken {
        step_index: u64,
        previous_output: Digest32,
        current_input: Digest32,
    },

    #[error("índice de passo {step_index} fora dos limites para cadeia de tamanho {chain_len}")]
    StepIndexOutOfBounds { step_index: u64, chain_len: u64 },

    #[error("prova de inclusão Merkle inválida: {reason}")]
    InvalidProof { reason: String },
}

/// Position of a sibling digest relative to the current hash along a Merkle path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SiblingSide {
    Left,
    Right,
}

/// Single step in an [`InferenceInclusionProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProofStep {
    pub sibling: Digest32,
    pub side: SiblingSide,
}

/// Merkle inclusion proof binding a step at `step_index` into a tree of `leaf_count` steps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceInclusionProof {
    pub step_index: u64,
    pub leaf_count: u64,
    pub siblings: Vec<MerkleProofStep>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceStepNode {
    step_index: u64,
    input_digest: Digest32,
    output_digest: Digest32,
    step_hash: Digest32,
}

impl InferenceStepNode {
    pub fn new(step_index: u64, input_digest: Digest32, output_digest: Digest32) -> Self {
        let step_hash = compute_leaf_hash(step_index, &input_digest, &output_digest);

        Self {
            step_index,
            input_digest,
            output_digest,
            step_hash,
        }
    }

    pub fn step_index(&self) -> u64 {
        self.step_index
    }

    pub fn input_digest(&self) -> Digest32 {
        self.input_digest
    }

    pub fn output_digest(&self) -> Digest32 {
        self.output_digest
    }

    pub fn step_hash(&self) -> Digest32 {
        self.step_hash
    }

    /// Recomputes the domain-separated leaf hash from `(step_index, input_digest, output_digest)`.
    pub fn recompute_hash(&self) -> Digest32 {
        compute_leaf_hash(self.step_index, &self.input_digest, &self.output_digest)
    }
}

/// Append-only Merkle tree for SPICE Inference Chain.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InferenceChain {
    steps: Vec<InferenceStepNode>,
}

impl InferenceChain {
    pub fn new() -> Self {
        Self { steps: Vec::new() }
    }

    pub fn steps(&self) -> &[InferenceStepNode] {
        &self.steps
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    pub fn get(&self, index: usize) -> Option<&InferenceStepNode> {
        self.steps.get(index)
    }

    pub fn append_step(&mut self, input_digest: Digest32, output_digest: Digest32) -> Digest32 {
        let index = self.steps.len() as u64;
        let node = InferenceStepNode::new(index, input_digest, output_digest);
        self.steps.push(node);
        self.compute_root()
    }

    /// Computes the candidate Merkle root that would result from appending
    /// `(input_digest, output_digest)` as the next step, without mutating `self.steps`.
    pub fn preview_append_root(&self, input_digest: Digest32, output_digest: Digest32) -> Digest32 {
        let index = self.steps.len() as u64;
        let candidate_hash = compute_leaf_hash(index, &input_digest, &output_digest);
        let mut hashes: Vec<Digest32> = Vec::with_capacity(self.steps.len() + 1);
        hashes.extend(self.steps.iter().map(InferenceStepNode::recompute_hash));
        hashes.push(candidate_hash);
        Self::compute_root_from_hashes(hashes)
    }

    /// Computes the domain-separated, leaf-count-bound Merkle root by recomputing every leaf
    /// digest from its payload rather than trusting cached `step_hash` fields.
    pub fn compute_root(&self) -> Digest32 {
        if self.steps.is_empty() {
            return Digest32::ZERO;
        }
        let hashes: Vec<Digest32> = self
            .steps
            .iter()
            .map(InferenceStepNode::recompute_hash)
            .collect();
        Self::compute_root_from_hashes(hashes)
    }

    /// Validates that all step indices are sequential starting at `0`, every cached `step_hash`
    /// matches its recomputed leaf digest, and the computed Merkle root equals `expected_root`.
    pub fn verify_chain(&self, expected_root: &Digest32) -> Result<(), InferenceChainError> {
        self.verify_steps_integrity()?;

        let actual_root = self.compute_root();
        if actual_root != *expected_root {
            return Err(InferenceChainError::RootMismatch {
                expected: *expected_root,
                actual: actual_root,
            });
        }
        Ok(())
    }

    /// Opt-in check verifying that every consecutive step links `steps[i].input_digest` to
    /// `steps[i - 1].output_digest`.
    pub fn verify_continuity(&self) -> Result<(), InferenceChainError> {
        for pair in self.steps.windows(2) {
            let prev = &pair[0];
            let curr = &pair[1];
            if curr.input_digest != prev.output_digest {
                return Err(InferenceChainError::ContinuityBroken {
                    step_index: curr.step_index,
                    previous_output: prev.output_digest,
                    current_input: curr.input_digest,
                });
            }
        }
        Ok(())
    }

    /// Generates a Merkle inclusion proof for the step at `step_index`.
    pub fn generate_inclusion_proof(
        &self,
        step_index: usize,
    ) -> Result<InferenceInclusionProof, InferenceChainError> {
        if step_index >= self.steps.len() {
            return Err(InferenceChainError::StepIndexOutOfBounds {
                step_index: step_index as u64,
                chain_len: self.steps.len() as u64,
            });
        }

        self.verify_steps_integrity()?;

        let leaf_count = self.steps.len() as u64;
        let mut current_level: Vec<Digest32> = self
            .steps
            .iter()
            .map(InferenceStepNode::recompute_hash)
            .collect();
        let mut idx = step_index;
        let mut siblings = Vec::new();

        while current_level.len() > 1 {
            if idx.is_multiple_of(2) {
                if idx + 1 < current_level.len() {
                    siblings.push(MerkleProofStep {
                        sibling: current_level[idx + 1],
                        side: SiblingSide::Right,
                    });
                }
            } else {
                siblings.push(MerkleProofStep {
                    sibling: current_level[idx - 1],
                    side: SiblingSide::Left,
                });
            }

            let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));
            for chunk in current_level.chunks(2) {
                if chunk.len() == 2 {
                    next_level.push(compute_internal_hash(&chunk[0], &chunk[1]));
                } else {
                    next_level.push(chunk[0]);
                }
            }

            idx /= 2;
            current_level = next_level;
        }

        Ok(InferenceInclusionProof {
            step_index: step_index as u64,
            leaf_count,
            siblings,
        })
    }

    /// Verifies a Merkle inclusion proof against `expected_root` by recomputing the leaf digest
    /// from `step`'s payload rather than trusting a caller-supplied digest.
    pub fn verify_inclusion_proof(
        proof: &InferenceInclusionProof,
        step: &InferenceStepNode,
        expected_root: &Digest32,
    ) -> Result<(), InferenceChainError> {
        if proof.leaf_count == 0 {
            return Err(InferenceChainError::EmptyChain);
        }
        if proof.step_index >= proof.leaf_count {
            return Err(InferenceChainError::StepIndexOutOfBounds {
                step_index: proof.step_index,
                chain_len: proof.leaf_count,
            });
        }
        if step.step_index != proof.step_index {
            return Err(InferenceChainError::StepIndexMismatch {
                expected: proof.step_index,
                actual: step.step_index,
            });
        }

        let recomputed_leaf = step.recompute_hash();
        if step.step_hash != recomputed_leaf {
            return Err(InferenceChainError::StepHashMismatch {
                step_index: step.step_index,
                expected: recomputed_leaf,
                actual: step.step_hash,
            });
        }

        let mut current = recomputed_leaf;
        let mut idx = proof.step_index;
        let mut level_len = proof.leaf_count;
        let mut sibling_iter = proof.siblings.iter();

        while level_len > 1 {
            if idx.is_multiple_of(2) {
                if idx + 1 < level_len {
                    let proof_step =
                        sibling_iter
                            .next()
                            .ok_or_else(|| InferenceChainError::InvalidProof {
                                reason: "proof is missing required right sibling".to_string(),
                            })?;
                    if proof_step.side != SiblingSide::Right {
                        return Err(InferenceChainError::InvalidProof {
                            reason: "expected right sibling for even node index".to_string(),
                        });
                    }
                    current = compute_internal_hash(&current, &proof_step.sibling);
                }
                // Odd trailing node is promoted unchanged without consuming a sibling.
            } else {
                let proof_step =
                    sibling_iter
                        .next()
                        .ok_or_else(|| InferenceChainError::InvalidProof {
                            reason: "proof is missing required left sibling".to_string(),
                        })?;
                if proof_step.side != SiblingSide::Left {
                    return Err(InferenceChainError::InvalidProof {
                        reason: "expected left sibling for odd node index".to_string(),
                    });
                }
                current = compute_internal_hash(&proof_step.sibling, &current);
            }

            idx /= 2;
            level_len = level_len.div_ceil(2);
        }

        if sibling_iter.next().is_some() {
            return Err(InferenceChainError::InvalidProof {
                reason: "proof contains unexpected trailing siblings".to_string(),
            });
        }

        let computed_root = finalize_root(proof.leaf_count, &current);
        if computed_root != *expected_root {
            return Err(InferenceChainError::RootMismatch {
                expected: *expected_root,
                actual: computed_root,
            });
        }

        Ok(())
    }

    fn verify_steps_integrity(&self) -> Result<(), InferenceChainError> {
        for (i, step) in self.steps.iter().enumerate() {
            let expected_index = i as u64;
            if step.step_index != expected_index {
                return Err(InferenceChainError::StepIndexMismatch {
                    expected: expected_index,
                    actual: step.step_index,
                });
            }
            let expected_hash = step.recompute_hash();
            if step.step_hash != expected_hash {
                return Err(InferenceChainError::StepHashMismatch {
                    step_index: step.step_index,
                    expected: expected_hash,
                    actual: step.step_hash,
                });
            }
        }
        Ok(())
    }

    fn compute_root_from_hashes(mut current_hashes: Vec<Digest32>) -> Digest32 {
        if current_hashes.is_empty() {
            return Digest32::ZERO;
        }

        let leaf_count = current_hashes.len() as u64;

        while current_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
            for chunk in current_hashes.chunks(2) {
                if chunk.len() == 2 {
                    next_level.push(compute_internal_hash(&chunk[0], &chunk[1]));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            current_hashes = next_level;
        }

        finalize_root(leaf_count, &current_hashes[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(label: &[u8]) -> Digest32 {
        arkhe_core::hash_blake3(label)
    }

    #[test]
    fn test_inference_chain_merkle() {
        let mut chain = InferenceChain::new();
        assert_eq!(chain.compute_root(), Digest32::ZERO);
        assert!(chain.verify_chain(&Digest32::ZERO).is_ok());

        let in1 = sample_digest(b"token1");
        let out1 = sample_digest(b"token2");
        let preview1 = chain.preview_append_root(in1, out1);
        assert!(chain.is_empty(), "preview must not mutate chain");
        let root1 = chain.append_step(in1, out1);
        assert_eq!(preview1, root1);
        assert_ne!(root1, Digest32::ZERO);
        assert!(chain.verify_chain(&root1).is_ok());

        let in2 = out1;
        let out2 = sample_digest(b"token3");
        let preview2 = chain.preview_append_root(in2, out2);
        assert_eq!(chain.len(), 1);
        let root2 = chain.append_step(in2, out2);
        assert_eq!(preview2, root2);
        assert_ne!(root1, root2);
        assert_eq!(chain.compute_root(), root2);
        assert!(chain.verify_chain(&root2).is_ok());
        assert!(chain.verify_continuity().is_ok());
    }

    #[test]
    fn test_deterministic_u64_domain_tagged_leaf_hash() {
        let input = sample_digest(b"prompt");
        let output = sample_digest(b"completion");
        let node = InferenceStepNode::new(42, input, output);

        let mut expected_preimage = Vec::new();
        expected_preimage.push(0x00);
        expected_preimage.extend_from_slice(&42u64.to_be_bytes());
        expected_preimage.extend_from_slice(input.as_bytes());
        expected_preimage.extend_from_slice(output.as_bytes());

        assert_eq!(expected_preimage.len(), 73);
        assert_eq!(node.step_index(), 42u64);
        assert_eq!(
            node.step_hash(),
            arkhe_core::hash_blake3(&expected_preimage)
        );
        assert_eq!(node.recompute_hash(), node.step_hash());
    }

    #[test]
    fn test_three_leaf_vs_two_leaf_collision_resistance() {
        // Build a 3-leaf tree with leaves [L0, L1, L2]:
        // unfinalized merkle root = H(0x01 || H(0x01 || L0 || L1) || L2)
        // finalized root          = H(0x02 || 3u64_be || unfinalized_root)
        let mut chain3 = InferenceChain::new();
        let d0 = sample_digest(b"step0");
        let d1 = sample_digest(b"step1");
        let d2 = sample_digest(b"step2");
        let d3 = sample_digest(b"step3");
        chain3.append_step(d0, d1);
        chain3.append_step(d1, d2);
        let root3 = chain3.append_step(d2, d3);

        let l0 = chain3.get(0).unwrap().recompute_hash();
        let l1 = chain3.get(1).unwrap().recompute_hash();
        let l2 = chain3.get(2).unwrap().recompute_hash();
        let internal_01 = compute_internal_hash(&l0, &l1);
        let unfinalized_3 = compute_internal_hash(&internal_01, &l2);

        // Even if an attacker could supply `[internal_01, l2]` directly as two leaves,
        // leaf-count binding under 0x02 makes the 2-leaf root distinct from the 3-leaf root.
        let forged_2_leaf_root = InferenceChain::compute_root_from_hashes(vec![internal_01, l2]);
        assert_eq!(
            forged_2_leaf_root,
            finalize_root(2, &unfinalized_3),
            "2-leaf root must bind leaf_count = 2"
        );
        assert_eq!(
            root3,
            finalize_root(3, &unfinalized_3),
            "3-leaf root must bind leaf_count = 3"
        );
        assert_ne!(root3, forged_2_leaf_root);
        assert_ne!(root3, unfinalized_3);

        // Also ensure a 2-leaf chain with identical prefix differs from the 3-leaf chain.
        let mut chain2 = InferenceChain::new();
        chain2.append_step(d0, d1);
        let root2 = chain2.append_step(d1, d2);
        assert_ne!(root2, root3);
    }

    #[test]
    fn test_tampered_deserialized_step_hash_is_ignored_by_compute_root_and_rejected_by_verify() {
        let mut chain = InferenceChain::new();
        let root = chain.append_step(sample_digest(b"in0"), sample_digest(b"out0"));

        let mut json_val = serde_json::to_value(&chain).expect("serialize chain");
        let forged_hash = sample_digest(b"forged-leaf-hash");
        json_val["steps"][0]["step_hash"] =
            serde_json::to_value(forged_hash).expect("serialize forged hash");

        let tampered: InferenceChain =
            serde_json::from_value(json_val).expect("deserialize tampered chain");

        // compute_root recomputes from payload and ignores the forged cached step_hash.
        assert_eq!(tampered.compute_root(), root);

        // verify_chain explicitly detects the forged cached step_hash.
        let err = tampered
            .verify_chain(&root)
            .expect_err("verify_chain must reject tampered step_hash");
        assert!(matches!(
            err,
            InferenceChainError::StepHashMismatch {
                step_index: 0,
                actual,
                ..
            } if actual == forged_hash
        ));
    }

    #[test]
    fn test_non_sequential_deserialized_step_index_is_rejected() {
        let mut chain = InferenceChain::new();
        chain.append_step(sample_digest(b"in0"), sample_digest(b"out0"));
        let root = chain.append_step(sample_digest(b"out0"), sample_digest(b"out1"));

        let mut json_val = serde_json::to_value(&chain).expect("serialize chain");
        json_val["steps"][1]["step_index"] = serde_json::json!(99u64);

        let tampered: InferenceChain =
            serde_json::from_value(json_val).expect("deserialize tampered chain");

        let err = tampered
            .verify_chain(&root)
            .expect_err("verify_chain must reject non-sequential step_index");
        assert_eq!(
            err,
            InferenceChainError::StepIndexMismatch {
                expected: 1,
                actual: 99,
            }
        );

        let proof_err = tampered
            .generate_inclusion_proof(0)
            .expect_err("generate_inclusion_proof must reject non-sequential chain");
        assert_eq!(
            proof_err,
            InferenceChainError::StepIndexMismatch {
                expected: 1,
                actual: 99,
            }
        );
    }

    #[test]
    fn test_verify_continuity_detects_broken_link() {
        let mut chain = InferenceChain::new();
        assert!(chain.verify_continuity().is_ok());

        let d0 = sample_digest(b"d0");
        let d1 = sample_digest(b"d1");
        let unrelated = sample_digest(b"unrelated");
        let d2 = sample_digest(b"d2");

        chain.append_step(d0, d1);
        assert!(chain.verify_continuity().is_ok());

        let root = chain.append_step(unrelated, d2);
        // Chain integrity still holds (continuity is opt-in for multi-session routers).
        assert!(chain.verify_chain(&root).is_ok());

        let err = chain
            .verify_continuity()
            .expect_err("broken continuity must fail verify_continuity");
        assert_eq!(
            err,
            InferenceChainError::ContinuityBroken {
                step_index: 1,
                previous_output: d1,
                current_input: unrelated,
            }
        );
    }

    #[test]
    fn test_valid_inclusion_proofs_across_even_and_odd_tree_sizes() {
        for len in [1usize, 2, 3, 4, 5, 7, 8] {
            let mut chain = InferenceChain::new();
            let mut prev = sample_digest(b"seed");
            let mut root = Digest32::ZERO;
            for i in 0..len {
                let next = sample_digest(format!("step-{len}-{i}").as_bytes());
                root = chain.append_step(prev, next);
                prev = next;
            }

            assert!(chain.verify_chain(&root).is_ok());
            assert!(chain.verify_continuity().is_ok());

            for i in 0..len {
                let proof = chain
                    .generate_inclusion_proof(i)
                    .expect("proof generation must succeed");
                let step = chain.get(i).expect("step must exist");
                InferenceChain::verify_inclusion_proof(&proof, step, &root)
                    .expect("valid inclusion proof must verify");
            }

            assert_eq!(
                chain.generate_inclusion_proof(len),
                Err(InferenceChainError::StepIndexOutOfBounds {
                    step_index: len as u64,
                    chain_len: len as u64,
                })
            );
        }
    }

    #[test]
    fn test_forged_and_malformed_inclusion_proofs_are_rejected() {
        let mut chain = InferenceChain::new();
        assert_eq!(
            chain.generate_inclusion_proof(0),
            Err(InferenceChainError::StepIndexOutOfBounds {
                step_index: 0,
                chain_len: 0,
            })
        );

        let d0 = sample_digest(b"a");
        let d1 = sample_digest(b"b");
        let d2 = sample_digest(b"c");
        let d3 = sample_digest(b"d");
        chain.append_step(d0, d1);
        chain.append_step(d1, d2);
        let root = chain.append_step(d2, d3);

        let step0 = chain.get(0).unwrap().clone();
        let valid_proof = chain.generate_inclusion_proof(0).unwrap();

        // 1. Wrong expected root
        assert!(matches!(
            InferenceChain::verify_inclusion_proof(&valid_proof, &step0, &sample_digest(b"wrong")),
            Err(InferenceChainError::RootMismatch { .. })
        ));

        // 2. Tampered sibling digest
        let mut bad_sibling = valid_proof.clone();
        bad_sibling.siblings[0].sibling = sample_digest(b"tampered-sibling");
        assert!(matches!(
            InferenceChain::verify_inclusion_proof(&bad_sibling, &step0, &root),
            Err(InferenceChainError::RootMismatch { .. })
        ));

        // 3. Flipped sibling side
        let mut flipped_side = valid_proof.clone();
        flipped_side.siblings[0].side = SiblingSide::Left;
        assert!(matches!(
            InferenceChain::verify_inclusion_proof(&flipped_side, &step0, &root),
            Err(InferenceChainError::InvalidProof { .. })
        ));

        // 4. Truncated proof
        let mut truncated = valid_proof.clone();
        truncated.siblings.pop();
        assert!(matches!(
            InferenceChain::verify_inclusion_proof(&truncated, &step0, &root),
            Err(InferenceChainError::InvalidProof { .. })
        ));

        // 5. Extra trailing sibling
        let mut extra = valid_proof.clone();
        extra.siblings.push(MerkleProofStep {
            sibling: sample_digest(b"extra"),
            side: SiblingSide::Right,
        });
        assert!(matches!(
            InferenceChain::verify_inclusion_proof(&extra, &step0, &root),
            Err(InferenceChainError::InvalidProof { .. })
        ));

        // 6. Modified step payload (recomputed leaf hash fails root check)
        let forged_step = InferenceStepNode::new(0, d0, sample_digest(b"forged-output"));
        assert!(matches!(
            InferenceChain::verify_inclusion_proof(&valid_proof, &forged_step, &root),
            Err(InferenceChainError::RootMismatch { .. })
        ));

        // 7. Deserialized step with tampered step_hash
        let mut step_json = serde_json::to_value(&step0).unwrap();
        step_json["step_hash"] = serde_json::to_value(sample_digest(b"fake-step-hash")).unwrap();
        let tampered_step: InferenceStepNode = serde_json::from_value(step_json).unwrap();
        assert!(matches!(
            InferenceChain::verify_inclusion_proof(&valid_proof, &tampered_step, &root),
            Err(InferenceChainError::StepHashMismatch { step_index: 0, .. })
        ));

        // 8. Empty leaf_count proof
        let empty_proof = InferenceInclusionProof {
            step_index: 0,
            leaf_count: 0,
            siblings: Vec::new(),
        };
        assert_eq!(
            InferenceChain::verify_inclusion_proof(&empty_proof, &step0, &root),
            Err(InferenceChainError::EmptyChain)
        );
    }
}
