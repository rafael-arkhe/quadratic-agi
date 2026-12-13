use arkhe_core::Digest32;
use arkhe_crypto::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65Signature, TrustRootRegistry, MLDSA65_PUBLIC_KEY_LEN,
    MLDSA65_SIGNATURE_LEN,
};
use k256::ecdsa::{RecoveryId, Signature as Secp256k1Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha3::{Digest as Sha3Digest, Keccak256};

const SETTLEMENT_DOMAIN: &[u8] = b"arkhe.hyperspace.payment_settlement.v1";
const EIP191_PREFIX_32: &[u8] = b"\x19Ethereum Signed Message:\n32";

/// Vinculação do canal de pagamento ao contrato EVM `PaymentChannel.sol`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmBinding {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_address: [u8; 20],
}

/// Envelope EIP-191 secp256k1 compatível com `PaymentChannel.sol::settlePayment`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvmSettlementEnvelope {
    pub chain_id: u64,
    pub verifying_contract: [u8; 20],
    pub channel_id: [u8; 32],
    pub sender_address: [u8; 20],
    /// `keccak256(abi.encode(verifying_contract, chain_id, channel_id, amount, nonce))`
    pub settlement_hash: [u8; 32],
    /// `keccak256("\x19Ethereum Signed Message:\n32" || settlement_hash)`
    pub eth_signed_message_hash: [u8; 32],
    /// Assinatura secp256k1 de 65 bytes (`r || s || v`) com normalização EIP-2 low-s e `v` em `{27, 28}`.
    pub signature: Vec<u8>,
}

/// Deriva o endereço Ethereum de 20 bytes a partir de uma chave pública secp256k1.
pub fn ethereum_address_from_verifying_key(verifying_key: &VerifyingKey) -> [u8; 20] {
    let encoded = verifying_key.to_encoded_point(false);
    let uncompressed = &encoded.as_bytes()[1..]; // remove prefixo 0x04
    let hash = Keccak256::digest(uncompressed);
    let mut address = [0u8; 20];
    address.copy_from_slice(&hash[12..32]);
    address
}

/// Calcula `keccak256(abi.encode(verifying_contract, chain_id, sender, recipient, seq))`
/// idêntico a `PaymentChannel.sol::openChannel`.
pub fn compute_evm_channel_id(
    verifying_contract: [u8; 20],
    chain_id: u64,
    sender: [u8; 20],
    recipient: [u8; 20],
    seq: u64,
) -> [u8; 32] {
    let mut buf = [0u8; 160];
    buf[12..32].copy_from_slice(&verifying_contract);
    buf[56..64].copy_from_slice(&chain_id.to_be_bytes());
    buf[76..96].copy_from_slice(&sender);
    buf[108..128].copy_from_slice(&recipient);
    buf[152..160].copy_from_slice(&seq.to_be_bytes());
    Keccak256::digest(buf).into()
}

/// Calcula `keccak256(abi.encode(verifying_contract, chain_id, channel_id, amount, nonce))`
/// idêntico a `PaymentChannel.sol::getSettlementHash`.
pub fn compute_evm_settlement_hash(
    verifying_contract: [u8; 20],
    chain_id: u64,
    channel_id: [u8; 32],
    cumulative_amount: u64,
    nonce: u64,
) -> [u8; 32] {
    let mut buf = [0u8; 160];
    buf[12..32].copy_from_slice(&verifying_contract);
    buf[56..64].copy_from_slice(&chain_id.to_be_bytes());
    buf[64..96].copy_from_slice(&channel_id);
    buf[120..128].copy_from_slice(&cumulative_amount.to_be_bytes());
    buf[152..160].copy_from_slice(&nonce.to_be_bytes());
    Keccak256::digest(buf).into()
}

/// Calcula o resumo EIP-191 `keccak256("\x19Ethereum Signed Message:\n32" || settlement_hash)`.
pub fn compute_eth_signed_message_hash(settlement_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(EIP191_PREFIX_32);
    hasher.update(settlement_hash);
    hasher.finalize().into()
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_binding: Option<EvmBinding>,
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
            evm_binding: None,
        }
    }

    /// Cria um canal vinculado ao `channel_id`, `chain_id` e `verifying_contract` on-chain
    /// para emissão de recibos duplamente assinados (ML-DSA-65 + secp256k1 EIP-191).
    pub fn new_with_evm_binding(
        sender: String,
        sender_pubkey: MlDsa65PublicKey,
        recipient: String,
        deposit: u64,
        evm_binding: EvmBinding,
    ) -> Self {
        let channel_id = Digest32::new(evm_binding.channel_id);
        Self {
            channel_id,
            sender,
            sender_pubkey,
            recipient,
            total_deposit: deposit,
            settled_amount: 0,
            nonce: 0,
            is_closed: false,
            evm_binding: Some(evm_binding),
        }
    }

    /// Vincula um canal recém-criado (`nonce == 0`) a um canal EVM on-chain.
    pub fn bind_evm(&mut self, evm_binding: EvmBinding) -> Result<(), ChannelError> {
        if self.is_closed {
            return Err(ChannelError::ChannelClosed);
        }
        if self.nonce != 0 {
            return Err(ChannelError::ChannelAlreadyActive);
        }
        self.channel_id = Digest32::new(evm_binding.channel_id);
        self.evm_binding = Some(evm_binding);
        Ok(())
    }

    /// Emite um pagamento incremental usando aritmética verificada `u64` e assina o payload
    /// canônico com o par de chaves ML-DSA-65 do remetente.
    pub fn stream_payment(
        &mut self,
        amount: u64,
        sender_keypair: &MlDsa65KeyPair,
    ) -> Result<StreamingSettlement, ChannelError> {
        self.stream_payment_internal(amount, sender_keypair, None)
    }

    /// Emite um pagamento incremental com assinatura dupla: ML-DSA-65 (verificação P2P
    /// pós-quântica) e envelope EIP-191 secp256k1 (`k256`) compatível com `PaymentChannel.sol`.
    pub fn stream_dual_signed_payment(
        &mut self,
        amount: u64,
        sender_keypair: &MlDsa65KeyPair,
        evm_signing_key: &SigningKey,
    ) -> Result<StreamingSettlement, ChannelError> {
        self.stream_payment_internal(amount, sender_keypair, Some(evm_signing_key))
    }

    fn stream_payment_internal(
        &mut self,
        amount: u64,
        sender_keypair: &MlDsa65KeyPair,
        evm_signing_key: Option<&SigningKey>,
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

        let evm_envelope = if let Some(signing_key) = evm_signing_key {
            let binding = self
                .evm_binding
                .as_ref()
                .ok_or(ChannelError::MissingEvmBinding)?;
            let derived_sender = ethereum_address_from_verifying_key(signing_key.verifying_key());
            if derived_sender != binding.sender_address {
                return Err(ChannelError::UntrustedSender);
            }
            Some(Self::sign_evm_envelope(
                binding,
                next_settled,
                next_nonce,
                signing_key,
            )?)
        } else {
            None
        };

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
            evm_envelope,
        })
    }

    fn sign_evm_envelope(
        binding: &EvmBinding,
        cumulative_amount: u64,
        nonce: u64,
        signing_key: &SigningKey,
    ) -> Result<EvmSettlementEnvelope, ChannelError> {
        let settlement_hash = compute_evm_settlement_hash(
            binding.verifying_contract,
            binding.chain_id,
            binding.channel_id,
            cumulative_amount,
            nonce,
        );
        let eth_signed_message_hash = compute_eth_signed_message_hash(&settlement_hash);

        let (sig, rec_id) = signing_key
            .sign_prehash_recoverable(&eth_signed_message_hash)
            .map_err(|_| ChannelError::InvalidEvmSignature)?;

        // Garante normalização EIP-2 low-s antes de serializar.
        let (low_s_sig, final_rec_id) = match sig.normalize_s() {
            Some(normalized) => {
                let flipped = RecoveryId::new(!rec_id.is_y_odd(), rec_id.is_x_reduced());
                (normalized, flipped)
            }
            None => (sig, rec_id),
        };

        let mut sig_bytes = Vec::with_capacity(65);
        sig_bytes.extend_from_slice(&low_s_sig.to_bytes());
        sig_bytes.push(final_rec_id.to_byte() + 27);

        Ok(EvmSettlementEnvelope {
            chain_id: binding.chain_id,
            verifying_contract: binding.verifying_contract,
            channel_id: binding.channel_id,
            sender_address: binding.sender_address,
            settlement_hash,
            eth_signed_message_hash,
            signature: sig_bytes,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evm_envelope: Option<EvmSettlementEnvelope>,
}

impl StreamingSettlement {
    /// Retorna os bytes canônicos com separação de domínio assinados pelo remetente.
    pub fn canonical_payload(channel_id: &Digest32, cumulative_amount: u64, nonce: u64) -> Vec<u8> {
        let mut payload = Vec::with_capacity(SETTLEMENT_DOMAIN.len() + 32 + 8 + 8);
        payload.extend_from_slice(SETTLEMENT_DOMAIN);
        payload.extend_from_slice(channel_id.as_bytes());
        payload.extend_from_slice(&cumulative_amount.to_be_bytes());
        payload.extend_from_slice(&nonce.to_be_bytes());
        payload
    }

    /// Verifica o resumo da liquidação, a assinatura ML-DSA-65 contra um
    /// [`TrustRootRegistry`] fixado e, quando presente, o envelope secp256k1 EIP-191.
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
            })?;

        if let Some(envelope) = &self.evm_envelope {
            self.verify_evm_envelope(envelope)?;
        }

        Ok(())
    }

    /// Verifica o envelope EIP-191 secp256k1 (hash de liquidação, low-s EIP-2 e recuperação de endereço).
    pub fn verify_evm_envelope(
        &self,
        envelope: &EvmSettlementEnvelope,
    ) -> Result<(), ChannelError> {
        if envelope.channel_id != *self.channel_id.as_bytes() {
            return Err(ChannelError::InvalidEvmEnvelope);
        }

        let expected_settlement_hash = compute_evm_settlement_hash(
            envelope.verifying_contract,
            envelope.chain_id,
            envelope.channel_id,
            self.cumulative_amount,
            self.nonce,
        );
        if envelope.settlement_hash != expected_settlement_hash {
            return Err(ChannelError::InvalidEvmEnvelope);
        }

        let expected_eth_hash = compute_eth_signed_message_hash(&expected_settlement_hash);
        if envelope.eth_signed_message_hash != expected_eth_hash {
            return Err(ChannelError::InvalidEvmEnvelope);
        }

        if envelope.signature.len() != 65 {
            return Err(ChannelError::InvalidEvmSignature);
        }
        let v = envelope.signature[64];
        if v != 27 && v != 28 {
            return Err(ChannelError::InvalidEvmSignature);
        }
        let rec_id = RecoveryId::from_byte(v - 27).ok_or(ChannelError::InvalidEvmSignature)?;
        let sig = Secp256k1Signature::from_slice(&envelope.signature[..64])
            .map_err(|_| ChannelError::InvalidEvmSignature)?;

        // Rejeita assinaturas maleáveis (high-s) conforme EIP-2.
        if sig.normalize_s().is_some() {
            return Err(ChannelError::InvalidEvmSignature);
        }

        let recovered_key = VerifyingKey::recover_from_prehash(&expected_eth_hash, &sig, rec_id)
            .map_err(|_| ChannelError::InvalidEvmSignature)?;
        let recovered_address = ethereum_address_from_verifying_key(&recovered_key);
        if recovered_address != envelope.sender_address {
            return Err(ChannelError::InvalidEvmSignature);
        }

        Ok(())
    }

    /// Verifica a liquidação offline contra uma única chave pública esperada do remetente.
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
    #[error("Vinculação EVM ausente no canal de pagamento")]
    MissingEvmBinding,
    #[error("Não é possível alterar a vinculação EVM após o início dos pagamentos")]
    ChannelAlreadyActive,
    #[error("Envelope de liquidação EVM inconsistente com o estado do recibo")]
    InvalidEvmEnvelope,
    #[error("Assinatura secp256k1 EIP-191 do envelope EVM inválida")]
    InvalidEvmSignature,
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
        assert!(s1.evm_envelope.is_none());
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

    #[test]
    fn test_dual_signed_evm_voucher_and_cross_language_vector() {
        let sender_kp = MlDsa65KeyPair::generate();
        let mut trust_roots = TrustRootRegistry::new();
        trust_roots
            .register_mldsa65(sender_kp.public.clone())
            .unwrap();

        let evm_privkey = [0x11u8; 32];
        let evm_signing_key = SigningKey::from_bytes((&evm_privkey).into()).unwrap();
        let sender_address = ethereum_address_from_verifying_key(evm_signing_key.verifying_key());

        let mut verifying_contract = [0u8; 20];
        verifying_contract[18] = 0x50;
        verifying_contract[19] = 0x00;

        let mut recipient_address = [0u8; 20];
        recipient_address[18] = 0x0b;
        recipient_address[19] = 0x0b;

        let chain_id: u64 = 31337;
        let channel_id = compute_evm_channel_id(
            verifying_contract,
            chain_id,
            sender_address,
            recipient_address,
            1,
        );

        let binding = EvmBinding {
            chain_id,
            verifying_contract,
            channel_id,
            sender_address,
        };

        let mut chan = PaymentChannel::new_with_evm_binding(
            format!("0x{}", hex::encode(sender_address)),
            sender_kp.public.clone(),
            format!("0x{}", hex::encode(recipient_address)),
            1_000_000_000_000_000_000,
            binding,
        );

        let voucher = chan
            .stream_dual_signed_payment(250_000_000_000_000_000, &sender_kp, &evm_signing_key)
            .unwrap();

        assert!(voucher.verify_offline(&trust_roots).is_ok());
        let env = voucher.evm_envelope.as_ref().unwrap();
        assert_eq!(env.signature.len(), 65);
        assert!(env.signature[64] == 27 || env.signature[64] == 28);

        // Tampering with EVM signature must fail offline verification
        let mut tampered = voucher.clone();
        tampered.evm_envelope.as_mut().unwrap().signature[0] ^= 0xff;
        assert_eq!(
            tampered.verify_offline(&trust_roots),
            Err(ChannelError::InvalidEvmSignature)
        );

        // Wrong EVM signing key must be rejected
        let wrong_evm_key = SigningKey::from_bytes((&[0x22u8; 32]).into()).unwrap();
        assert_eq!(
            chan.stream_dual_signed_payment(100, &sender_kp, &wrong_evm_key),
            Err(ChannelError::UntrustedSender)
        );

        // Print deterministic cross-language vector for PaymentChannel.t.sol verification
        println!("CROSS_LANG_SENDER=0x{}", hex::encode(sender_address));
        println!("CROSS_LANG_CHANNEL_ID=0x{}", hex::encode(channel_id));
        println!(
            "CROSS_LANG_SETTLEMENT_HASH=0x{}",
            hex::encode(env.settlement_hash)
        );
        println!(
            "CROSS_LANG_ETH_SIGNED_HASH=0x{}",
            hex::encode(env.eth_signed_message_hash)
        );
        println!("CROSS_LANG_SIGNATURE=0x{}", hex::encode(&env.signature));
    }
}
