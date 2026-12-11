use crate::receipt::{AfirReceipt, AFIR_RECEIPT_VERSION};
use arkhe_crypto::MlDsa65PublicKey;

pub struct AfirVerifier;

impl AfirVerifier {
    pub fn verify_offline(receipt: &AfirReceipt) -> Result<(), VerificationError> {
        if receipt.version != AFIR_RECEIPT_VERSION {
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

        if !receipt
            .signer_public_key
            .verify(&payload, &receipt.signature)
        {
            return Err(VerificationError::InvalidSignature);
        }

        Ok(())
    }

    pub fn verify_with_trusted_keys(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), VerificationError> {
        if trusted_keys.is_empty() || !trusted_keys.contains(&receipt.signer_public_key) {
            return Err(VerificationError::UntrustedSigner);
        }
        Self::verify_offline(receipt)
    }
}

#[derive(thiserror::Error, Debug)]
pub enum VerificationError {
    #[error("Unsupported AFiR version: {0}")]
    UnsupportedVersion(u8),
    #[error("Invalid ML-DSA-65 signature on AFiR receipt")]
    InvalidSignature,
    #[error("AFiR receipt signer key is not in trusted keys")]
    UntrustedSigner,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::AfirSigner;
    use arkhe_core::hash_blake3;
    use arkhe_crypto::{MlDsa65KeyPair, MlDsa65Signature, MLDSA65_SIGNATURE_LEN};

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

        assert_eq!(receipt.version, AFIR_RECEIPT_VERSION);
        assert!(AfirVerifier::verify_offline(&receipt).is_ok());

        let mut tampered = receipt.clone();
        tampered.output_digest = hash_blake3(b"tampered");
        assert!(AfirVerifier::verify_offline(&tampered).is_err());

        // Legacy v1 receipt rejected cleanly
        let mut legacy = receipt.clone();
        legacy.version = 1;
        assert!(matches!(
            AfirVerifier::verify_offline(&legacy),
            Err(VerificationError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn test_afir_payload_framing_prevents_boundary_collision() {
        let d1 = hash_blake3(b"in");
        let d2 = hash_blake3(b"out");
        let d3 = hash_blake3(b"root");

        let p1 = AfirReceipt::compute_signing_payload("ab", 7, "c", &d1, &d2, &d3);
        let p2 = AfirReceipt::compute_signing_payload("a", 7, "bc", &d1, &d2, &d3);
        assert_ne!(p1, p2);
    }

    #[test]
    fn test_afir_verifier_rejects_forged_mldsa65_signature() {
        let keypair = MlDsa65KeyPair::generate();
        let input_digest = hash_blake3(b"prompt");
        let output_digest = hash_blake3(b"reply");
        let inference_root = hash_blake3(b"root");

        let payload = AfirReceipt::compute_signing_payload(
            "sess-forged",
            1,
            "cid-1",
            &input_digest,
            &output_digest,
            &inference_root,
        );
        let digest = hash_blake3(&payload);

        let mut forged_sig = vec![0u8; MLDSA65_SIGNATURE_LEN];
        forged_sig[..32].copy_from_slice(digest.as_bytes());
        forged_sig[32..32 + keypair.public.key_bytes.len()]
            .copy_from_slice(&keypair.public.key_bytes);

        let forged_receipt = AfirReceipt {
            version: AFIR_RECEIPT_VERSION,
            session_id: "sess-forged".into(),
            sequence_number: 1,
            model_weights_cid: "cid-1".into(),
            input_digest,
            output_digest,
            inference_root,
            signer_public_key: keypair.public.clone(),
            signature: MlDsa65Signature {
                sig_bytes: forged_sig,
            },
        };

        assert!(AfirVerifier::verify_offline(&forged_receipt).is_err());
    }
}
