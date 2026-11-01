use crate::receipt::AfirReceipt;

pub struct AfirVerifier;

impl AfirVerifier {
    pub fn verify_offline(receipt: &AfirReceipt) -> Result<(), VerificationError> {
        if receipt.version != 1 {
            return Err(VerificationError::UnsupportedVersion(receipt.version));
        }

        let payload = AfirReceipt::compute_signing_payload(
            &receipt.session_id,
            receipt.sequence_number,
            &receipt.model_weights_cid,
            &receipt.input_digest,
            &receipt.output_digest,
            &receipt.inference_root,
        );

        if !receipt.signer_public_key.verify(&payload, &receipt.signature) {
            return Err(VerificationError::InvalidSignature);
        }

        Ok(())
    }
}

#[derive(thiserror::Error, Debug)]
pub enum VerificationError {
    #[error("Unsupported AFiR version: {0}")]
    UnsupportedVersion(u8),
    #[error("Invalid ML-DSA-65 signature on AFiR receipt")]
    InvalidSignature,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::AfirSigner;
    use arkhe_core::hash_blake3;
    use arkhe_crypto::MlDsa65KeyPair;

    #[test]
    fn test_afir_issue_and_verify() {
        let keypair = MlDsa65KeyPair::generate();
        let signer = AfirSigner::new(keypair);

        let input_digest = hash_blake3(b"user_prompt_tokens");
        let output_digest = hash_blake3(b"generated_token_ids");
        let inference_root = hash_blake3(b"spice_merkle_root");

        let receipt = signer.issue_receipt(
            "session-abc",
            1,
            "bafk2-blake3-llama3-weights",
            input_digest,
            output_digest,
            inference_root,
        );

        assert!(AfirVerifier::verify_offline(&receipt).is_ok());

        let mut tampered = receipt.clone();
        tampered.output_digest = hash_blake3(b"tampered");
        assert!(AfirVerifier::verify_offline(&tampered).is_err());
    }
}
