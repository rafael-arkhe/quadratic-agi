use crate::receipt::AfirReceipt;
use arkhe_core::Digest32;
use arkhe_crypto::MlDsa65KeyPair;

pub struct AfirSigner {
    keypair: MlDsa65KeyPair,
}

impl AfirSigner {
    pub fn new(keypair: MlDsa65KeyPair) -> Self {
        Self { keypair }
    }

    pub fn issue_receipt(
        &self,
        session_id: &str,
        sequence_number: u64,
        model_weights_cid: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        inference_root: Digest32,
    ) -> AfirReceipt {
        let payload = AfirReceipt::compute_signing_payload(
            session_id,
            sequence_number,
            model_weights_cid,
            &input_digest,
            &output_digest,
            &inference_root,
        );
        let signature = self.keypair.sign(&payload);

        AfirReceipt {
            version: 1,
            session_id: session_id.to_string(),
            sequence_number,
            model_weights_cid: model_weights_cid.to_string(),
            input_digest,
            output_digest,
            inference_root,
            signer_public_key: self.keypair.public.clone(),
            signature,
        }
    }
}
