use crate::receipt::{AfirReceipt, ReceiptError, AFIR_RECEIPT_VERSION};
use arkhe_crypto::MlDsa65PublicKey;

pub struct AfirVerifier;

impl AfirVerifier {
    pub fn verify_offline(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), VerificationError> {
        if receipt.version != AFIR_RECEIPT_VERSION {
            return Err(VerificationError::UnsupportedVersion(receipt.version));
        }

        if receipt.nonce == [0u8; 16] {
            return Err(VerificationError::ZeroNonce);
        }

        let Some(pinned_key) = trusted_keys
            .iter()
            .find(|k| *k == &receipt.signer_public_key)
        else {
            return Err(VerificationError::UntrustedSigner);
        };

        let payload = AfirReceipt::compute_signing_payload(
            &receipt.session_id,
            receipt.sequence_number,
            receipt.timestamp,
            &receipt.nonce,
            &receipt.model_weights_cid,
            &receipt.input_digest,
            &receipt.output_digest,
            &receipt.inference_root,
            pinned_key,
        )?;

        if !pinned_key.verify(&payload, &receipt.signature) {
            return Err(VerificationError::InvalidSignature);
        }

        Ok(())
    }

    pub fn verify_with_trusted_keys(
        receipt: &AfirReceipt,
        trusted_keys: &[MlDsa65PublicKey],
    ) -> Result<(), VerificationError> {
        Self::verify_offline(receipt, trusted_keys)
    }
}

#[derive(thiserror::Error, Debug)]
pub enum VerificationError {
    #[error("Versão AFiR não suportada: {0}")]
    UnsupportedVersion(u8),
    #[error("O nonce do recibo AFiR não pode ser composto apenas por zeros")]
    ZeroNonce,
    #[error("Assinatura ML-DSA-65 inválida no recibo AFiR")]
    InvalidSignature,
    #[error("A chave signatária do recibo AFiR não está nas chaves confiáveis")]
    UntrustedSigner,
    #[error("Enquadramento de payload inválido no recibo AFiR: {0}")]
    InvalidPayload(#[from] ReceiptError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::AfirSigner;
    use arkhe_core::hash_blake3;
    use arkhe_crypto::{MlDsa65KeyPair, MlDsa65Signature, MLDSA65_SIGNATURE_LEN};

    const TEST_TIMESTAMP: u64 = 1_770_000_000;
    const TEST_NONCE: [u8; 16] = [0x42; 16];

    #[test]
    fn test_afir_issue_and_verify() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);

        let input_digest = hash_blake3(b"user_prompt_tokens");
        let output_digest = hash_blake3(b"generated_token_ids");
        let inference_root = hash_blake3(b"spice_merkle_root");

        let receipt = signer
            .issue_receipt(
                "session-abc",
                1,
                TEST_TIMESTAMP,
                TEST_NONCE,
                "bafk2-blake3-llama3-weights",
                input_digest,
                output_digest,
                inference_root,
            )
            .expect("valid receipt should be issued");

        assert_eq!(receipt.version, AFIR_RECEIPT_VERSION);
        assert!(AfirVerifier::verify_offline(&receipt, &trusted_keys).is_ok());

        let mut tampered = receipt.clone();
        tampered.output_digest = hash_blake3(b"tampered");
        assert!(matches!(
            AfirVerifier::verify_offline(&tampered, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));

        let mut tampered_ts = receipt.clone();
        tampered_ts.timestamp += 1;
        assert!(matches!(
            AfirVerifier::verify_offline(&tampered_ts, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));

        let mut tampered_nonce = receipt.clone();
        tampered_nonce.nonce[0] ^= 0x01;
        assert!(matches!(
            AfirVerifier::verify_offline(&tampered_nonce, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));

        // Legacy v1 receipt rejected cleanly
        let mut legacy = receipt.clone();
        legacy.version = 1;
        assert!(matches!(
            AfirVerifier::verify_offline(&legacy, &trusted_keys),
            Err(VerificationError::UnsupportedVersion(1))
        ));
    }

    #[test]
    fn test_afir_rejects_untrusted_key_and_empty_trusted_list() {
        let trusted_keypair = MlDsa65KeyPair::generate();
        let attacker_keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![trusted_keypair.public.clone()];

        let attacker_signer = AfirSigner::new(attacker_keypair);
        let input_digest = hash_blake3(b"prompt");
        let output_digest = hash_blake3(b"reply");
        let inference_root = hash_blake3(b"root");

        let self_signed_attacker = attacker_signer
            .issue_receipt(
                "sess-attacker",
                1,
                TEST_TIMESTAMP,
                TEST_NONCE,
                "cid-1",
                input_digest,
                output_digest,
                inference_root,
            )
            .unwrap();

        assert!(matches!(
            AfirVerifier::verify_offline(&self_signed_attacker, &trusted_keys),
            Err(VerificationError::UntrustedSigner)
        ));

        assert!(matches!(
            AfirVerifier::verify_offline(&self_signed_attacker, &[]),
            Err(VerificationError::UntrustedSigner)
        ));
    }

    #[test]
    fn test_afir_rejects_zero_nonce_on_issue_and_verify() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);

        let d1 = hash_blake3(b"in");
        let d2 = hash_blake3(b"out");
        let d3 = hash_blake3(b"root");

        assert_eq!(
            signer.issue_receipt("sess", 1, TEST_TIMESTAMP, [0u8; 16], "cid", d1, d2, d3),
            Err(ReceiptError::ZeroNonce)
        );

        let mut receipt = signer
            .issue_receipt("sess", 1, TEST_TIMESTAMP, TEST_NONCE, "cid", d1, d2, d3)
            .unwrap();
        receipt.nonce = [0u8; 16];
        assert!(matches!(
            AfirVerifier::verify_offline(&receipt, &trusted_keys),
            Err(VerificationError::ZeroNonce)
        ));
    }

    #[test]
    fn test_afir_payload_framing_prevents_boundary_collision() {
        let keypair = MlDsa65KeyPair::generate();
        let d1 = hash_blake3(b"in");
        let d2 = hash_blake3(b"out");
        let d3 = hash_blake3(b"root");

        let p1 = AfirReceipt::compute_signing_payload(
            "ab",
            7,
            TEST_TIMESTAMP,
            &TEST_NONCE,
            "c",
            &d1,
            &d2,
            &d3,
            &keypair.public,
        )
        .unwrap();
        let p2 = AfirReceipt::compute_signing_payload(
            "a",
            7,
            TEST_TIMESTAMP,
            &TEST_NONCE,
            "bc",
            &d1,
            &d2,
            &d3,
            &keypair.public,
        )
        .unwrap();
        assert_ne!(p1, p2);

        // Shifting boundary on an actually signed receipt must fail verification
        let trusted_keys = vec![keypair.public.clone()];
        let signer = AfirSigner::new(keypair);
        let mut shifted = signer
            .issue_receipt("ab", 7, TEST_TIMESTAMP, TEST_NONCE, "c", d1, d2, d3)
            .unwrap();
        shifted.session_id = "a".into();
        shifted.model_weights_cid = "bc".into();
        assert!(matches!(
            AfirVerifier::verify_offline(&shifted, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));
    }

    #[test]
    fn test_afir_verifier_rejects_forged_mldsa65_signature() {
        let keypair = MlDsa65KeyPair::generate();
        let trusted_keys = vec![keypair.public.clone()];
        let input_digest = hash_blake3(b"prompt");
        let output_digest = hash_blake3(b"reply");
        let inference_root = hash_blake3(b"root");

        let payload = AfirReceipt::compute_signing_payload(
            "sess-forged",
            1,
            TEST_TIMESTAMP,
            &TEST_NONCE,
            "cid-1",
            &input_digest,
            &output_digest,
            &inference_root,
            &keypair.public,
        )
        .unwrap();
        let digest = hash_blake3(&payload);

        let mut forged_sig = vec![0u8; MLDSA65_SIGNATURE_LEN];
        forged_sig[..32].copy_from_slice(digest.as_bytes());
        forged_sig[32..32 + keypair.public.key_bytes.len()]
            .copy_from_slice(&keypair.public.key_bytes);

        let forged_receipt = AfirReceipt {
            version: AFIR_RECEIPT_VERSION,
            session_id: "sess-forged".into(),
            sequence_number: 1,
            timestamp: TEST_TIMESTAMP,
            nonce: TEST_NONCE,
            model_weights_cid: "cid-1".into(),
            input_digest,
            output_digest,
            inference_root,
            signer_public_key: keypair.public.clone(),
            signature: MlDsa65Signature {
                sig_bytes: forged_sig,
            },
        };

        assert!(matches!(
            AfirVerifier::verify_offline(&forged_receipt, &trusted_keys),
            Err(VerificationError::InvalidSignature)
        ));
    }
}
