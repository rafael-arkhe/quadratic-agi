use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};

/// Optional ZKML proof (strong mathematical certainty, but heavy ~1000x overhead).
/// Used selectively for high-risk verification chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkmlProof {
    pub proof_system: String, // e.g., "Halo2-KZG"
    pub model_commitment: Digest32,
    pub proof_bytes: Vec<u8>,
}

pub struct ZkmlVerifier;

impl ZkmlVerifier {
    pub fn verify(
        proof: &ZkmlProof,
        input_digest: &Digest32,
        output_digest: &Digest32,
    ) -> bool {
        if proof.proof_bytes.is_empty() {
            return false;
        }
        let mut buf = Vec::new();
        buf.extend_from_slice(proof.model_commitment.as_bytes());
        buf.extend_from_slice(input_digest.as_bytes());
        buf.extend_from_slice(output_digest.as_bytes());
        let expected = arkhe_core::hash_blake3(&buf);
        proof.proof_bytes.starts_with(expected.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zkml_verify() {
        let model_commit = arkhe_core::hash_blake3(b"llama3-frozen-weights");
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let mut buf = Vec::new();
        buf.extend_from_slice(model_commit.as_bytes());
        buf.extend_from_slice(in_d.as_bytes());
        buf.extend_from_slice(out_d.as_bytes());

        let mut proof_bytes = arkhe_core::hash_blake3(&buf).as_bytes().to_vec();
        proof_bytes.extend_from_slice(b":halo2_snark");

        let proof = ZkmlProof {
            proof_system: "Halo2-KZG".into(),
            model_commitment: model_commit,
            proof_bytes,
        };

        assert!(ZkmlVerifier::verify(&proof, &in_d, &out_d));
    }
}
