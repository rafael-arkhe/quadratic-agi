use crate::receipt::{AfirReceipt, ReceiptError, AFIR_RECEIPT_VERSION};
use arkhe_core::Digest32;
use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey};

pub struct AfirSigner {
    keypair: MlDsa65KeyPair,
}

impl AfirSigner {
    pub fn new(keypair: MlDsa65KeyPair) -> Self {
        Self { keypair }
    }

    pub fn public_key(&self) -> &MlDsa65PublicKey {
        &self.keypair.public
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_receipt(
        &self,
        session_id: &str,
        sequence_number: u64,
        timestamp: u64,
        nonce: [u8; 16],
        model_weights_cid: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        inference_root: Digest32,
    ) -> Result<AfirReceipt, ReceiptError> {
        if nonce == [0u8; 16] {
            return Err(ReceiptError::ZeroNonce);
        }

        let payload = AfirReceipt::compute_signing_payload(
            session_id,
            sequence_number,
            timestamp,
            &nonce,
            model_weights_cid,
            &input_digest,
            &output_digest,
            &inference_root,
            &self.keypair.public,
        )?;
        let signature = self.keypair.sign(&payload);

        Ok(AfirReceipt {
            version: AFIR_RECEIPT_VERSION,
            session_id: session_id.to_string(),
            sequence_number,
            timestamp,
            nonce,
            model_weights_cid: model_weights_cid.to_string(),
            input_digest,
            output_digest,
            inference_root,
            signer_public_key: self.keypair.public.clone(),
            signature,
        })
    }
}
