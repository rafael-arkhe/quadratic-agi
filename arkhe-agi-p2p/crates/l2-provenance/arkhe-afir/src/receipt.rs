use arkhe_core::Digest32;
use arkhe_crypto::{MlDsa65PublicKey, MlDsa65Signature};
use serde::{Deserialize, Serialize};

/// Current framed protocol version for AfirReceipt.
pub const AFIR_RECEIPT_VERSION: u8 = 2;

/// Errors returned while constructing or framing an [`AfirReceipt`].
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    #[error("O nonce do recibo AFiR não pode ser composto apenas por zeros")]
    ZeroNonce,
    #[error("O campo `{field}` do recibo AFiR excede o comprimento máximo u32")]
    FieldTooLong { field: &'static str },
}

/// Length-prefixed field. A field the u32 prefix cannot express is refused, never
/// truncated: a truncated length would let two different inputs share an encoding.
fn put(out: &mut Vec<u8>, field_name: &'static str, field: &[u8]) -> Result<(), ReceiptError> {
    let len = u32::try_from(field.len())
        .map_err(|_| ReceiptError::FieldTooLong { field: field_name })?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// AFiR (SPICE TEE-free Profile) Receipt
/// Proves that an inference fragment was processed and signed by an authenticated instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AfirReceipt {
    pub version: u8,
    pub session_id: String,
    pub sequence_number: u64,
    pub timestamp: u64,
    pub nonce: [u8; 16],
    pub model_weights_cid: String,
    pub input_digest: Digest32,
    pub output_digest: Digest32,
    pub inference_root: Digest32, // anchors into SPICE Merkle tree
    pub signer_public_key: MlDsa65PublicKey,
    pub signature: MlDsa65Signature,
}

impl AfirReceipt {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_signing_payload(
        session_id: &str,
        sequence_number: u64,
        timestamp: u64,
        nonce: &[u8; 16],
        model_weights_cid: &str,
        input_digest: &Digest32,
        output_digest: &Digest32,
        inference_root: &Digest32,
        signer_public_key: &MlDsa65PublicKey,
    ) -> Result<Vec<u8>, ReceiptError> {
        let mut data = Vec::new();
        data.extend_from_slice(b"AFIR:RECEIPT:v2:");
        put(&mut data, "session_id", session_id.as_bytes())?;
        data.extend_from_slice(&sequence_number.to_be_bytes());
        data.extend_from_slice(&timestamp.to_be_bytes());
        data.extend_from_slice(nonce);
        put(&mut data, "model_weights_cid", model_weights_cid.as_bytes())?;
        data.extend_from_slice(input_digest.as_bytes());
        data.extend_from_slice(output_digest.as_bytes());
        data.extend_from_slice(inference_root.as_bytes());
        put(
            &mut data,
            "signer_public_key",
            &signer_public_key.key_bytes,
        )?;
        Ok(data)
    }
}
