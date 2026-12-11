use arkhe_core::Digest32;
use arkhe_crypto::{MlDsa65PublicKey, MlDsa65Signature};
use serde::{Deserialize, Serialize};

/// Current framed protocol version for AfirReceipt.
pub const AFIR_RECEIPT_VERSION: u8 = 2;

/// AFiR (SPICE TEE-free Profile) Receipt
/// Proves that an inference fragment was processed and signed by an authenticated instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReceipt {
    pub version: u8,
    pub session_id: String,
    pub sequence_number: u64,
    pub model_weights_cid: String,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
    pub inference_root: Digest32, // anchors into SPICE Merkle tree
    pub signer_public_key: MlDsa65PublicKey,
    pub signature: MlDsa65Signature,
}

impl AfirReceipt {
    pub fn compute_signing_payload(
        session_id: &str,
        sequence_number: u64,
        model_weights_cid: &str,
        input_digest: &Digest32,
        output_digest: &Digest32,
        inference_root: &Digest32,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(b"AFIR:RECEIPT:v2:");
        let session_len = u32::try_from(session_id.len()).expect("session_id exceeds u32::MAX");
        data.extend_from_slice(&session_len.to_be_bytes());
        data.extend_from_slice(session_id.as_bytes());
        data.extend_from_slice(&sequence_number.to_be_bytes());
        let cid_len =
            u32::try_from(model_weights_cid.len()).expect("model_weights_cid exceeds u32::MAX");
        data.extend_from_slice(&cid_len.to_be_bytes());
        data.extend_from_slice(model_weights_cid.as_bytes());
        data.extend_from_slice(input_digest.as_bytes());
        data.extend_from_slice(output_digest.as_bytes());
        data.extend_from_slice(inference_root.as_bytes());
        data
    }
}
