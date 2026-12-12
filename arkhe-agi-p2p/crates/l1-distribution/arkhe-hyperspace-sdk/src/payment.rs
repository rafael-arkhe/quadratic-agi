use arkhe_core::Digest32;
use arkhe_crypto::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, TrustRootRegistry, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};

const SETTLEMENT_DOMAIN: &[u8] = b"arkhe.hyperspace.payment_settlement.v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentChannel {
    pub channel_id: Digest32,
    pub sender: String,
    pub sender_pubkey: MlDsa65PublicKey,
    pub recipient: String,
    pub total_deposit: u64,
    pub settled_amount: u64,
    pub nonce: u64,
    pub is_closed: bool,
}

impl PaymentChannel {
    pub fn new(
        sender: String,
        sender_pubkey: MlDsa65PublicKey,
        recipient: String,
        deposit: u64,
    ) -> Self {
        let mut id_input = Vec::new();
        id_input.extend_from_slice(sender.as_bytes());
        id_input.push(b':');
        id_input.extend_from_slice(&sender_pubkey.key_bytes);
        id_input.push(b':');
        id_input.extend_from_slice(recipient.as_bytes());
        id_input.push(b':');
        id_input.extend_from_slice(&deposit.to_be_bytes());
        let channel_id = arkhe_core::hash_blake3(&id_input);

        Self {
            channel_id,
            sender,
            sender_pubkey,
            recipient,
            total_deposit: deposit,
            settled_amount: 0,
            nonce: 0,
            is_closed: false,
        }
    }

    /// Streams an incremental payment using checked `u64` arithmetic and signs the canonical
    /// settlement payload with the sender's ML-DSA-65 keypair.
    pub fn stream_payment(
        &mut self,
        amount: u64,
        sender_keypair: &MlDsa65KeyPair,
    ) -> Result<StreamingSettlement, ChannelError> {
        if self.is_closed {
            return Err(ChannelError::ChannelClosed);
        }
        if sender_keypair.public != self.sender_pubkey {
            return Err(ChannelError::UntrustedSender);
        }

        let next_settled = self
            .settled_amount
            .checked_add(amount)
            .ok_or(ChannelError::ArithmeticOverflow)?;
        if next_settled > self.total_deposit {
            return Err(ChannelError::InsufficientFunds);
        }
        let next_nonce = self
            .nonce
            .checked_add(1)
            .ok_or(ChannelError::ArithmeticOverflow)?;

        let canonical_payload =
            StreamingSettlement::canonical_payload(&self.channel_id, next_settled, next_nonce);
        let settlement_digest = arkhe_core::hash_blake3(&canonical_payload);
        let signature = sender_keypair.sign(&canonical_payload);

        self.settled_amount = next_settled;
        self.nonce = next_nonce;

        Ok(StreamingSettlement {
            channel_id: self.channel_id,
            cumulative_amount: self.settled_amount,
            nonce: self.nonce,
            settlement_digest,
            sender_pubkey: sender_keypair.public.clone(),
            signature,
        })
    }

    pub fn close(&mut self) {
        self.is_closed = true;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingSettlement {
    pub channel_id: Digest32,
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: Digest32,
    pub sender_pubkey: MlDsa65PublicKey,
    pub signature: MlDsa65Signature,
}

impl StreamingSettlement {
    /// Returns the canonical domain-separated payload bytes signed by the sender.
    pub fn canonical_payload(channel_id: &Digest32, cumulative_amount: u64, nonce: u64) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SETTLEMENT_DOMAIN.len() + 32 + 8 + 8);
        payload.extend_from_slice(SETTLEMENT_DOMAIN);
        payload.extend_from_slice(channel_id.as_bytes());
        payload.extend_from_slice(&cumulative_amount.to_be_bytes());
        payload.extend_from_slice(&nonce.to_be_bytes());
        payload
    }

    /// Verifies the settlement digest and ML-DSA-65 signature offline against a pinned
    /// [`TrustRootRegistry`].
    pub fn verify_offline(&self, trust_roots: &TrustRootRegistry) -> Result<(), ChannelError> {
        let canonical =
            Self::canonical_payload(&self.channel_id, self.cumulative_amount, self.nonce);
        let expected_digest = arkhe_core::hash_blake3(&canonical);
        if self.settlement_digest != expected_digest {
            return Err(ChannelError::InvalidSettlementDigest);
        }
        if self.sender_pubkey.key_bytes.len() != MLDSA65_PUBLIC_KEY_LEN
            || self.signature.sig_bytes.len() != MLDSA65_SIGNATURE_LEN
        {
            return Err(ChannelError::InvalidSignature);
        }
        trust_roots
            .verify_mldsa65(&self.sender_pubkey, &canonical, &self.signature)
            .map_err(|e| match e {
                arkhe_crypto::CryptoError::UntrustedKey => ChannelError::UntrustedSender,
                _ => ChannelError::InvalidSignature,
            })
    }

    /// Verifies the settlement offline against a single expected pinned sender public key.
    pub fn verify_against_key(
        &self,
        expected_sender_pubkey: &MlDsa65PublicKey,
    ) -> Result<(), ChannelError> {
        let mut registry = TrustRootRegistry::new();
        registry
            .register_mldsa65(expected_sender_pubkey.clone())
            .map_err(|_| ChannelError::UntrustedSender)?;
        self.verify_offline(&registry)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    #[error("O canal está fechado")]
    ChannelClosed,
    #[error("Saldo insuficiente no canal")]
    InsufficientFunds,
    #[error("Estouro aritmético no cálculo de saldo ou nonce do canal")]
    ArithmeticOverflow,
    #[error("Chave pública do remetente não confiável ou incompatível com o canal")]
    UntrustedSender,
    #[error("Resumo criptográfico da liquidação inválido")]
    InvalidSettlementDigest,
    #[error("Assinatura ML-DSA-65 da liquidação inválida")]
    InvalidSignature,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_streaming_payment_signed_and_verified_offline() {
        let sender_kp = MlDsa65KeyPair::generate();
        let other_kp = MlDsa65KeyPair::generate();
        let mut trust_roots = TrustRootRegistry::new();
        trust_roots
            .register_mldsa65(sender_kp.public.clone())
            .unwrap();

        let mut chan = PaymentChannel::new(
            "agent_alice".into(),
            sender_kp.public.clone(),
            "worker_bob".into(),
            1000,
        );
        let s1 = chan.stream_payment(200, &sender_kp).unwrap();
        assert_eq!(s1.cumulative_amount, 200);
        assert!(s1.verify_offline(&trust_roots).is_ok());

        let s2 = chan.stream_payment(300, &sender_kp).unwrap();
        assert_eq!(s2.cumulative_amount, 500);
        assert_eq!(s2.nonce, 2);
        assert!(s2.verify_offline(&trust_roots).is_ok());

        // Tampering with cumulative_amount fails verification
        let mut tampered = s2.clone();
        tampered.cumulative_amount = 999;
        assert_eq!(
            tampered.verify_offline(&trust_roots),
            Err(ChannelError::InvalidSettlementDigest)
        );

        // Wrong keypair cannot stream on this channel
        assert_eq!(
            chan.stream_payment(10, &other_kp),
            Err(ChannelError::UntrustedSender)
        );

        // Unpinned key fails offline verification
        let empty_roots = TrustRootRegistry::new();
        assert_eq!(
            s2.verify_offline(&empty_roots),
            Err(ChannelError::UntrustedSender)
        );
    }

    #[test]
    fn test_streaming_payment_rejects_u64_overflow() {
        let sender_kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new(
            "agent_alice".into(),
            sender_kp.public.clone(),
            "worker_bob".into(),
            u64::MAX,
        );
        chan.stream_payment(u64::MAX - 10, &sender_kp).unwrap();
        let err = chan.stream_payment(20, &sender_kp).unwrap_err();
        assert_eq!(err, ChannelError::ArithmeticOverflow);
        assert_eq!(chan.settled_amount, u64::MAX - 10);
        assert_eq!(chan.nonce, 1);

        // Nonce overflow check
        chan.nonce = u64::MAX;
        let nonce_err = chan.stream_payment(1, &sender_kp).unwrap_err();
        assert_eq!(nonce_err, ChannelError::ArithmeticOverflow);
        assert_eq!(chan.nonce, u64::MAX);
    }
}
