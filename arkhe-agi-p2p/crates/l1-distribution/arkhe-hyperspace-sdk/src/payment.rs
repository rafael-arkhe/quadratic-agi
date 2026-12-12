use arkhe_core::Digest32;
use arkhe_crypto::{
    sign_ed25519, verify_ed25519_strict, Ed25519SigningKey, ED25519_PUBLIC_KEY_LEN,
    ED25519_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};

const CHANNEL_ID_DOMAIN: &str = "arkhe.hyperspace.payment_channel.v1";
const SETTLEMENT_DOMAIN: &str = "arkhe.hyperspace.streaming_settlement.v1";

/// Calcula o resumo canônico com separação de domínio para uma liquidação em fluxo.
pub fn compute_settlement_digest(
    channel_id: &Digest32,
    sender_pubkey: &[u8; ED25519_PUBLIC_KEY_LEN],
    cumulative_amount: u64,
    nonce: u64,
) -> Digest32 {
    let mut data = Vec::with_capacity(32 + ED25519_PUBLIC_KEY_LEN + 8 + 8);
    data.extend_from_slice(channel_id.as_bytes());
    data.extend_from_slice(sender_pubkey);
    data.extend_from_slice(&cumulative_amount.to_be_bytes());
    data.extend_from_slice(&nonce.to_be_bytes());
    arkhe_core::hash_domain(SETTLEMENT_DOMAIN, &data)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentChannel {
    pub channel_id: Digest32,
    pub sender: String,
    pub sender_pubkey: [u8; ED25519_PUBLIC_KEY_LEN],
    pub recipient: String,
    pub total_deposit: u64,
    pub settled_amount: u64,
    pub nonce: u64,
    pub is_closed: bool,
}

impl PaymentChannel {
    pub fn new(
        sender: String,
        sender_pubkey: [u8; ED25519_PUBLIC_KEY_LEN],
        recipient: String,
        deposit: u64,
    ) -> Self {
        let mut id_data =
            Vec::with_capacity(8 + sender.len() + ED25519_PUBLIC_KEY_LEN + 8 + recipient.len() + 8);
        id_data.extend_from_slice(&(sender.len() as u64).to_be_bytes());
        id_data.extend_from_slice(sender.as_bytes());
        id_data.extend_from_slice(&sender_pubkey);
        id_data.extend_from_slice(&(recipient.len() as u64).to_be_bytes());
        id_data.extend_from_slice(recipient.as_bytes());
        id_data.extend_from_slice(&deposit.to_be_bytes());
        let channel_id = arkhe_core::hash_domain(CHANNEL_ID_DOMAIN, &id_data);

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

    pub fn stream_payment(
        &mut self,
        amount: u64,
        sender_signing_key: &Ed25519SigningKey,
    ) -> Result<StreamingSettlement, ChannelError> {
        if self.is_closed {
            return Err(ChannelError::ChannelClosed);
        }
        if amount == 0 {
            return Err(ChannelError::ZeroAmount);
        }
        if sender_signing_key.verifying_key().to_bytes() != self.sender_pubkey {
            return Err(ChannelError::SenderKeyMismatch);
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

        let settlement_digest = compute_settlement_digest(
            &self.channel_id,
            &self.sender_pubkey,
            next_settled,
            next_nonce,
        );
        let signature = sign_ed25519(sender_signing_key, settlement_digest.as_bytes()).to_vec();

        self.settled_amount = next_settled;
        self.nonce = next_nonce;

        Ok(StreamingSettlement {
            channel_id: self.channel_id,
            sender_pubkey: self.sender_pubkey,
            cumulative_amount: self.settled_amount,
            nonce: self.nonce,
            settlement_digest,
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
    pub sender_pubkey: [u8; ED25519_PUBLIC_KEY_LEN],
    pub cumulative_amount: u64,
    pub nonce: u64,
    pub settlement_digest: Digest32,
    pub signature: Vec<u8>,
}

impl StreamingSettlement {
    /// Verifica offline a autenticidade da liquidação: identificador do canal, chave pública
    /// do remetente, monotonicidade do nonce, resumo canônico e assinatura Ed25519 estrita.
    pub fn verify(
        &self,
        expected_channel_id: &Digest32,
        expected_sender_pubkey: &[u8; ED25519_PUBLIC_KEY_LEN],
        last_verified_nonce: u64,
    ) -> Result<(), ChannelError> {
        if &self.channel_id != expected_channel_id {
            return Err(ChannelError::ChannelIdMismatch);
        }
        if &self.sender_pubkey != expected_sender_pubkey {
            return Err(ChannelError::SenderKeyMismatch);
        }
        if self.nonce <= last_verified_nonce {
            return Err(ChannelError::StaleNonce {
                last_nonce: last_verified_nonce,
                actual_nonce: self.nonce,
            });
        }

        let expected_digest = compute_settlement_digest(
            &self.channel_id,
            &self.sender_pubkey,
            self.cumulative_amount,
            self.nonce,
        );
        if self.settlement_digest != expected_digest {
            return Err(ChannelError::DigestMismatch);
        }

        let sig_bytes: [u8; ED25519_SIGNATURE_LEN] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ChannelError::InvalidSignature)?;

        verify_ed25519_strict(
            expected_sender_pubkey,
            self.settlement_digest.as_bytes(),
            &sig_bytes,
        )
        .map_err(|_| ChannelError::InvalidSignature)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ChannelError {
    #[error("O canal está fechado")]
    ChannelClosed,
    #[error("Saldo insuficiente no canal")]
    InsufficientFunds,
    #[error("Estouro aritmético no canal de pagamento")]
    ArithmeticOverflow,
    #[error("O valor do pagamento em fluxo deve ser maior que zero")]
    ZeroAmount,
    #[error("Assinatura Ed25519 da liquidação inválida ou ausente")]
    InvalidSignature,
    #[error("Identificador do canal divergente na liquidação")]
    ChannelIdMismatch,
    #[error(
        "Nonce de liquidação obsoleto ou não monotônico: esperado > {last_nonce}, obtido {actual_nonce}"
    )]
    StaleNonce { last_nonce: u64, actual_nonce: u64 },
    #[error("Resumo da liquidação divergente")]
    DigestMismatch,
    #[error("Chave pública do remetente não corresponde ao canal")]
    SenderKeyMismatch,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&[0x33u8; 32])
    }

    #[test]
    fn test_streaming_payment_signed_and_verified() {
        let sk = sender_key();
        let pk = sk.verifying_key().to_bytes();
        let mut chan = PaymentChannel::new("agent_alice".into(), pk, "worker_bob".into(), 1000);

        let s1 = chan.stream_payment(200, &sk).unwrap();
        assert_eq!(s1.cumulative_amount, 200);
        assert_eq!(s1.nonce, 1);
        assert!(s1.verify(&chan.channel_id, &pk, 0).is_ok());

        let s2 = chan.stream_payment(300, &sk).unwrap();
        assert_eq!(s2.cumulative_amount, 500);
        assert_eq!(s2.nonce, 2);
        assert!(s2.verify(&chan.channel_id, &pk, 1).is_ok());
    }

    #[test]
    fn test_stream_payment_rejects_u64_overflow_and_zero_without_mutation() {
        let sk = sender_key();
        let pk = sk.verifying_key().to_bytes();
        let mut chan = PaymentChannel::new("agent_alice".into(), pk, "worker_bob".into(), u64::MAX);

        // Zero amount rejected without mutating state
        assert_eq!(chan.stream_payment(0, &sk), Err(ChannelError::ZeroAmount));
        assert_eq!(chan.settled_amount, 0);
        assert_eq!(chan.nonce, 0);

        // Seed non-zero settled_amount
        let s1 = chan.stream_payment(100, &sk).unwrap();
        assert_eq!(s1.cumulative_amount, 100);
        assert_eq!(chan.settled_amount, 100);
        assert_eq!(chan.nonce, 1);

        // Streaming u64::MAX must fail with ArithmeticOverflow in both debug and --release
        assert_eq!(
            chan.stream_payment(u64::MAX, &sk),
            Err(ChannelError::ArithmeticOverflow)
        );
        assert_eq!(chan.settled_amount, 100);
        assert_eq!(chan.nonce, 1);

        // Nonce overflow must also fail without mutating settled_amount or nonce
        chan.nonce = u64::MAX;
        assert_eq!(
            chan.stream_payment(1, &sk),
            Err(ChannelError::ArithmeticOverflow)
        );
        assert_eq!(chan.settled_amount, 100);
        assert_eq!(chan.nonce, u64::MAX);
    }

    #[test]
    fn test_streaming_settlement_verify_rejects_tampering_stale_nonce_and_wrong_key() {
        let sk = sender_key();
        let pk = sk.verifying_key().to_bytes();
        let attacker_sk = Ed25519SigningKey::from_bytes(&[0x44u8; 32]);
        let attacker_pk = attacker_sk.verifying_key().to_bytes();

        let mut chan = PaymentChannel::new("agent_alice".into(), pk, "worker_bob".into(), 1000);
        let s1 = chan.stream_payment(250, &sk).unwrap();

        // Wrong sender key rejected on stream_payment
        assert_eq!(
            chan.stream_payment(50, &attacker_sk),
            Err(ChannelError::SenderKeyMismatch)
        );

        // 1. Tampered amount fails digest check
        let mut tampered_amount = s1.clone();
        tampered_amount.cumulative_amount = 999;
        assert_eq!(
            tampered_amount.verify(&chan.channel_id, &pk, 0),
            Err(ChannelError::DigestMismatch)
        );

        // 2. Tampered amount with recomputed digest still fails signature check
        tampered_amount.settlement_digest = compute_settlement_digest(
            &tampered_amount.channel_id,
            &tampered_amount.sender_pubkey,
            tampered_amount.cumulative_amount,
            tampered_amount.nonce,
        );
        assert_eq!(
            tampered_amount.verify(&chan.channel_id, &pk, 0),
            Err(ChannelError::InvalidSignature)
        );

        // 3. Stale nonce (nonce <= last_verified_nonce) fails
        assert_eq!(
            s1.verify(&chan.channel_id, &pk, 1),
            Err(ChannelError::StaleNonce {
                last_nonce: 1,
                actual_nonce: 1,
            })
        );
        assert_eq!(
            s1.verify(&chan.channel_id, &pk, 5),
            Err(ChannelError::StaleNonce {
                last_nonce: 5,
                actual_nonce: 1,
            })
        );

        // 4. Wrong channel ID fails
        let wrong_channel = arkhe_core::hash_blake3(b"other_channel");
        assert_eq!(
            s1.verify(&wrong_channel, &pk, 0),
            Err(ChannelError::ChannelIdMismatch)
        );

        // 5. Settlement signed by a different key fails
        let mut forged_with_attacker = s1.clone();
        forged_with_attacker.signature = sign_ed25519(
            &attacker_sk,
            forged_with_attacker.settlement_digest.as_bytes(),
        )
        .to_vec();
        assert_eq!(
            forged_with_attacker.verify(&chan.channel_id, &pk, 0),
            Err(ChannelError::InvalidSignature)
        );
        assert_eq!(
            s1.verify(&chan.channel_id, &attacker_pk, 0),
            Err(ChannelError::SenderKeyMismatch)
        );
    }
}
