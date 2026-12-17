use arkhe_core::Digest32;
pub use arkhe_verify_primitives::{
    decode_and_verify_receipt_envelope, verify_receipt_envelope, EnvelopeError, Fips204Context,
    MmrProofRef, ReceiptEnvelope, SuiteId, SuitePolicy, RECEIPT_ENVELOPE_VERSION_V1,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
pub use ed25519_dalek::{
    Signature as Ed25519Signature, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use k256::schnorr::{Signature as SchnorrSignature, VerifyingKey as SchnorrVerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use subtle::ConstantTimeEq;

/// Domain separation tag for L4 Governance Gateway RSI admission certificates.
pub const RSI_ADMISSION_CERT_DOMAIN: &str = "ARKHE:L4_GATEWAY:RSI_ADMISSION_CERTIFICATE:v1";

/// Byte length of an Ed25519 public key.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Signs `message` with an Ed25519 signing key and returns the 64-byte signature.
pub fn sign_ed25519(signing_key: &SigningKey, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
    signing_key.sign(message).to_bytes()
}

/// Verifies an Ed25519 signature strictly (`verify_strict`) against `public_key`.
pub fn verify_ed25519_strict(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
) -> Result<(), CryptoError> {
    let verifying_key =
        VerifyingKey::from_bytes(public_key).map_err(|e| CryptoError::Ed25519(e.to_string()))?;
    let sig = Signature::from_bytes(signature);
    verifying_key
        .verify_strict(message, &sig)
        .map_err(|e| CryptoError::Ed25519(e.to_string()))
}

/// Verifies an Ed25519 signature strictly against a non-empty list of pinned trust roots.
pub fn verify_ed25519_against(
    public_key: &[u8; ED25519_PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; ED25519_SIGNATURE_LEN],
    trusted_keys: &[[u8; ED25519_PUBLIC_KEY_LEN]],
) -> Result<(), CryptoError> {
    if trusted_keys.is_empty() || !trusted_keys.contains(public_key) {
        return Err(CryptoError::UntrustedKey);
    }
    verify_ed25519_strict(public_key, message, signature)
}

/// Byte length of a FIPS 204 ML-DSA-65 public key.
pub const MLDSA65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;

/// Byte length of a FIPS 204 ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Byte length of a BIP-340 x-only secp256k1 public key.
pub const BIP340_PUBLIC_KEY_LEN: usize = 32;

/// Byte length of a BIP-340 Schnorr signature.
pub const BIP340_SIGNATURE_LEN: usize = 64;

/// Contexto canônico não vazio de separação de domínio FIPS 204 para
/// assinaturas PQC híbridas (`b"arkhe-hybrid-pqc-v1"`).
pub const FIPS204_CTX_HYBRID_PQC_V1: &[u8] = b"arkhe-hybrid-pqc-v1";

/// Contexto canônico não vazio de separação de domínio FIPS 204 para
/// recibos AFiR v2 (`b"arkhe-afir-v2"`).
pub const FIPS204_CTX_AFIR_V2: &[u8] = b"arkhe-afir-v2";

/// Contexto padrão não vazio para assinatura e verificação ML-DSA-65.
const ML_DSA_CONTEXT: &[u8] = FIPS204_CTX_HYBRID_PQC_V1;

/// Tamanho em bytes de uma chave pública FIPS 205 SLH-DSA-SHA2-128s (32 bytes).
pub const SLH_DSA_128S_PUBLIC_KEY_LEN: usize = arkhe_pqc_core::SLH_DSA_SHA2_128S_PK_LEN;

/// Tamanho em bytes de uma chave privada FIPS 205 SLH-DSA-SHA2-128s (64 bytes).
pub const SLH_DSA_128S_SECRET_KEY_LEN: usize = arkhe_pqc_core::SLH_DSA_SHA2_128S_SK_LEN;

/// Tamanho em bytes de uma assinatura FIPS 205 SLH-DSA-SHA2-128s (7856 bytes).
pub const SLH_DSA_128S_SIGNATURE_LEN: usize = arkhe_pqc_core::SLH_DSA_SHA2_128S_SIG_LEN;

/// Tamanho em bytes da semente determinística FIPS 205 SLH-DSA-SHA2-128s (48 bytes).
pub const SLH_DSA_128S_SEED_LEN: usize = arkhe_pqc_core::SLH_DSA_SHA2_128S_SEED_LEN;

/// Contexto canônico não vazio de separação de domínio FIPS 205 para
/// contingência constitucional SLH-DSA no diário L4 (`b"arkhe-l4-slh-dsa-contingency-v1"`).
pub const FIPS205_CTX_L4_CONTINGENCY_V1: &[u8] = b"arkhe-l4-slh-dsa-contingency-v1";

/// Contexto canônico não vazio FIPS 205 para rotação emergencial constitucional (I-WG-06).
pub const FIPS205_CTX_EMERGENCY_ROTATION_V1: &[u8] = b"arkhe-slh-dsa-emergency-rotation-v1";

/// Assinatura digital pós-quântica baseada em hash SLH-DSA-SHA2-128s (FIPS 205, 7856 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsa128sSignature {
    pub sig_bytes: Vec<u8>,
}

/// Chave pública pós-quântica baseada em hash SLH-DSA-SHA2-128s (FIPS 205, 32 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlhDsa128sPublicKey {
    pub key_bytes: Vec<u8>,
}

/// Par de chaves SLH-DSA-SHA2-128s (FIPS 205) respaldado por `arkhe-pqc-core`.
pub struct SlhDsa128sKeyPair {
    pub public: SlhDsa128sPublicKey,
    private: arkhe_pqc_core::SlhDsaSha2_128sPrivateKey,
}

/// Contrato de verificação fail-closed para assinaturas SLH-DSA-SHA2-128s (FIPS 205).
pub trait SlhDsa128sVerifier {
    /// Verifica `signature` sobre `message` sob `context` não vazio (`1..=255` bytes).
    fn verify_slh_dsa_128s(
        &self,
        message: &[u8],
        signature: &SlhDsa128sSignature,
        context: &[u8],
    ) -> Result<(), CryptoError>;
}

fn map_slh_dsa_pqc_error(err: arkhe_pqc_core::PqcError) -> CryptoError {
    match err {
        arkhe_pqc_core::PqcError::EmptyContext
        | arkhe_pqc_core::PqcError::ContextTooLong { .. } => CryptoError::InvalidContextLength,
        arkhe_pqc_core::PqcError::InvalidPublicKeyLength { .. }
        | arkhe_pqc_core::PqcError::InvalidPublicKey => CryptoError::InvalidSlhDsaKeyLength,
        arkhe_pqc_core::PqcError::InvalidSignatureLength { .. }
        | arkhe_pqc_core::PqcError::InvalidSignature
        | arkhe_pqc_core::PqcError::SigningFailed => CryptoError::InvalidSlhDsaSignature,
        _ => CryptoError::InvalidSlhDsaSignature,
    }
}

/// Verifica uma assinatura FIPS 205 `SLH-DSA-SHA2-128s` de 7856 bytes de forma fail-closed
/// delegando diretamente ao `arkhe-pqc-core` (rejeita contexto vazio ou > 255 bytes).
pub fn verify_slh_dsa_128s_strict(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), CryptoError> {
    arkhe_pqc_core::verify_slh_dsa_sha2_128s(public_key, message, signature, context)
        .map_err(map_slh_dsa_pqc_error)
}

impl SlhDsa128sKeyPair {
    /// Gera um par de chaves SLH-DSA-SHA2-128s usando o CSPRNG do sistema via `arkhe-pqc-core`.
    pub fn generate() -> Result<Self, CryptoError> {
        let (pk, sk) =
            arkhe_pqc_core::generate_slh_dsa_sha2_128s_keypair().map_err(map_slh_dsa_pqc_error)?;
        Ok(Self {
            public: SlhDsa128sPublicKey {
                key_bytes: pk.to_bytes().to_vec(),
            },
            private: sk,
        })
    }

    /// Deriva deterministicamente um par de chaves SLH-DSA-SHA2-128s a partir de 48 bytes de semente.
    pub fn from_seed(seed: &[u8; SLH_DSA_128S_SEED_LEN]) -> Result<Self, CryptoError> {
        let (pk, sk) = arkhe_pqc_core::keygen_slh_dsa_sha2_128s_from_seed(seed)
            .map_err(map_slh_dsa_pqc_error)?;
        Ok(Self {
            public: SlhDsa128sPublicKey {
                key_bytes: pk.to_bytes().to_vec(),
            },
            private: sk,
        })
    }

    /// Assina `message` sob o contexto canônico não vazio [`FIPS205_CTX_L4_CONTINGENCY_V1`].
    pub fn sign(&self, message: &[u8]) -> SlhDsa128sSignature {
        self.sign_with_context(message, FIPS205_CTX_L4_CONTINGENCY_V1)
            .expect("falha ao assinar com FIPS 205 SLH-DSA-SHA2-128s")
    }

    /// Assina `message` sob `context` explícito não vazio (`1..=255` bytes) com aleatoriedade do SO.
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<SlhDsa128sSignature, CryptoError> {
        let sig = self
            .private
            .sign(message, context)
            .map_err(map_slh_dsa_pqc_error)?;
        Ok(SlhDsa128sSignature {
            sig_bytes: sig.to_vec(),
        })
    }

    /// Assina `message` deterministicamente (`hedged = false`) sob `context` explícito não vazio.
    pub fn sign_deterministic_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<SlhDsa128sSignature, CryptoError> {
        let sig = self
            .private
            .sign_deterministic(message, context)
            .map_err(map_slh_dsa_pqc_error)?;
        Ok(SlhDsa128sSignature {
            sig_bytes: sig.to_vec(),
        })
    }
}

impl SlhDsa128sPublicKey {
    /// Decodifica e valida uma chave pública SLH-DSA-SHA2-128s (32 bytes) via `arkhe-pqc-core`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let pk = arkhe_pqc_core::SlhDsaSha2_128sPublicKey::from_bytes(bytes)
            .map_err(map_slh_dsa_pqc_error)?;
        Ok(Self {
            key_bytes: pk.to_bytes().to_vec(),
        })
    }

    /// Verifica `signature` sobre `message` sob o contexto canônico [`FIPS205_CTX_L4_CONTINGENCY_V1`].
    pub fn verify(&self, message: &[u8], signature: &SlhDsa128sSignature) -> bool {
        self.verify_with_context(message, signature, FIPS205_CTX_L4_CONTINGENCY_V1)
            .is_ok()
    }

    /// Verifica `signature` sobre `message` sob `context` explícito não vazio (`1..=255` bytes).
    pub fn verify_with_context(
        &self,
        message: &[u8],
        signature: &SlhDsa128sSignature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        verify_slh_dsa_128s_strict(&self.key_bytes, message, &signature.sig_bytes, context)
    }
}

impl SlhDsa128sVerifier for SlhDsa128sPublicKey {
    fn verify_slh_dsa_128s(
        &self,
        message: &[u8],
        signature: &SlhDsa128sSignature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        self.verify_with_context(message, signature, context)
    }
}

/// ML-DSA-65 (FIPS 204) post-quantum digital signature (3309 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65Signature {
    pub sig_bytes: Vec<u8>,
}

/// ML-DSA-65 (FIPS 204) post-quantum public key (1952 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlDsa65PublicKey {
    pub key_bytes: Vec<u8>,
}

/// ML-DSA-65 (FIPS 204) keypair.
///
/// Retains `fips204::ml_dsa_65::PrivateKey`, which derives `ZeroizeOnDrop` so
/// secret key material is automatically scrubbed when dropped.
pub struct MlDsa65KeyPair {
    pub public: MlDsa65PublicKey,
    private: ml_dsa_65::PrivateKey,
}

impl MlDsa65KeyPair {
    pub fn generate() -> Self {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("FIPS 204 ML-DSA-65 key generation failed");

        Self {
            public: MlDsa65PublicKey {
                key_bytes: pk.into_bytes().to_vec(),
            },
            private: sk,
        }
    }

    pub fn sign(&self, message: &[u8]) -> MlDsa65Signature {
        self.sign_with_context(message, ML_DSA_CONTEXT)
            .expect("FIPS 204 ML-DSA-65 signing failed")
    }

    /// Assina `message` com um `context` explícito não vazio de separação de
    /// domínio FIPS 204 (`1..=255` bytes conforme NIST FIPS 204 §5.2).
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<MlDsa65Signature, CryptoError> {
        if context.is_empty() || context.len() > 255 {
            return Err(CryptoError::InvalidContextLength);
        }
        let sig = self
            .private
            .try_sign(message, context)
            .map_err(|_| CryptoError::InvalidPqcSignature)?;
        Ok(MlDsa65Signature {
            sig_bytes: sig.to_vec(),
        })
    }
}

impl MlDsa65PublicKey {
    pub fn verify(&self, message: &[u8], signature: &MlDsa65Signature) -> bool {
        self.verify_with_context(message, signature, ML_DSA_CONTEXT)
    }

    /// Verifica `signature` sobre `message` sob um `context` explícito não vazio
    /// de separação de domínio FIPS 204 (`1..=255` bytes), sem fallback para
    /// contexto vazio.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        signature: &MlDsa65Signature,
        context: &[u8],
    ) -> bool {
        if context.is_empty() || context.len() > 255 {
            return false;
        }
        let Ok(pk_bytes): Result<[u8; ml_dsa_65::PK_LEN], _> = self.key_bytes.as_slice().try_into()
        else {
            return false;
        };

        let Ok(sig_bytes): Result<[u8; ml_dsa_65::SIG_LEN], _> =
            signature.sig_bytes.as_slice().try_into()
        else {
            return false;
        };

        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes) else {
            return false;
        };

        pk.verify(message, &sig_bytes, context)
    }
}

/// Distributed Hybrid Checkpoint Signature
/// StrongBox enforces ML-DSA-65; TEE/software enforces Ed25519
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistributedHybridSignature {
    pub strongbox_pqc_sig: MlDsa65Signature,
    pub strongbox_pqc_pubkey: MlDsa65PublicKey,
    pub tee_ed25519_sig: Vec<u8>,
    pub tee_ed25519_pubkey: Vec<u8>,
}

impl DistributedHybridSignature {
    pub fn sign(pqc_key: &MlDsa65KeyPair, ed_key: &SigningKey, message: &[u8]) -> Self {
        Self::sign_with_context(pqc_key, ed_key, message, ML_DSA_CONTEXT)
            .expect("FIPS 204 hybrid signing failed")
    }

    /// Assina `message` com ML-DSA-65 (sob `context` não vazio) e Ed25519.
    pub fn sign_with_context(
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
        message: &[u8],
        context: &[u8],
    ) -> Result<Self, CryptoError> {
        let pqc_sig = pqc_key.sign_with_context(message, context)?;
        let ed_sig = ed_key.sign(message);

        Ok(Self {
            strongbox_pqc_sig: pqc_sig,
            strongbox_pqc_pubkey: pqc_key.public.clone(),
            tee_ed25519_sig: ed_sig.to_bytes().to_vec(),
            tee_ed25519_pubkey: ed_key.verifying_key().to_bytes().to_vec(),
        })
    }

    /// Verifies both signatures strictly against expected pinned public keys.
    /// Rejects any mismatch against the embedded keys and verifies both signatures
    /// directly using the caller-supplied expected keys.
    pub fn verify(
        &self,
        message: &[u8],
        expected_pqc_pubkey: &MlDsa65PublicKey,
        expected_ed25519_pubkey: &[u8; 32],
    ) -> Result<(), CryptoError> {
        self.verify_with_context(
            message,
            expected_pqc_pubkey,
            expected_ed25519_pubkey,
            ML_DSA_CONTEXT,
        )
    }

    /// Verifica ambas as assinaturas estritamente contra as chaves públicas
    /// fixadas usando um `context` explícito não vazio FIPS 204 para ML-DSA-65.
    pub fn verify_with_context(
        &self,
        message: &[u8],
        expected_pqc_pubkey: &MlDsa65PublicKey,
        expected_ed25519_pubkey: &[u8; 32],
        context: &[u8],
    ) -> Result<(), CryptoError> {
        if self.strongbox_pqc_pubkey.key_bytes.len() != expected_pqc_pubkey.key_bytes.len()
            || !bool::from(
                self.strongbox_pqc_pubkey
                    .key_bytes
                    .as_slice()
                    .ct_eq(expected_pqc_pubkey.key_bytes.as_slice()),
            )
        {
            return Err(CryptoError::UntrustedKey);
        }

        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }

        if !bool::from(
            self.tee_ed25519_pubkey
                .as_slice()
                .ct_eq(expected_ed25519_pubkey.as_slice()),
        ) {
            return Err(CryptoError::UntrustedKey);
        }

        // 1. Verify StrongBox ML-DSA-65 signature (FIPS 204) with the pinned key
        if !expected_pqc_pubkey.verify_with_context(message, &self.strongbox_pqc_sig, context) {
            return Err(CryptoError::InvalidPqcSignature);
        }

        // 2. Verify TEE Ed25519 signature strictly with the pinned key
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.tee_ed25519_sig);
        verify_ed25519_strict(expected_ed25519_pubkey, message, &sig_bytes)
    }

    /// Verifies both signatures strictly against externally pinned trust roots.
    pub fn verify_against(
        &self,
        message: &[u8],
        trusted_pqc_keys: &[MlDsa65PublicKey],
        trusted_ed25519_keys: &[[u8; 32]],
    ) -> Result<(), CryptoError> {
        if trusted_pqc_keys.is_empty() || trusted_ed25519_keys.is_empty() {
            return Err(CryptoError::UntrustedKey);
        }

        let Some(pinned_pqc) = trusted_pqc_keys
            .iter()
            .find(|k| *k == &self.strongbox_pqc_pubkey)
        else {
            return Err(CryptoError::UntrustedKey);
        };

        if self.tee_ed25519_pubkey.len() != 32 || self.tee_ed25519_sig.len() != 64 {
            return Err(CryptoError::InvalidEd25519KeyLength);
        }
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&self.tee_ed25519_pubkey);
        let Some(pinned_ed) = trusted_ed25519_keys.iter().find(|k| *k == &pk_bytes) else {
            return Err(CryptoError::UntrustedKey);
        };

        self.verify(message, pinned_pqc, pinned_ed)
    }
}

/// Verifies a BIP-340 Schnorr signature over raw message bytes against a 32-byte x-only
/// secp256k1 public key (used by Nostr NIP-01 over the 32-byte SHA-256 event ID).
pub fn verify_bip340_schnorr(
    xonly_pubkey: &[u8; BIP340_PUBLIC_KEY_LEN],
    message: &[u8],
    signature_bytes: &[u8; BIP340_SIGNATURE_LEN],
) -> Result<(), CryptoError> {
    let verifying_key = SchnorrVerifyingKey::from_bytes(xonly_pubkey.into())
        .map_err(|e| CryptoError::InvalidSecp256k1Key(e.to_string()))?;
    let signature = SchnorrSignature::try_from(signature_bytes.as_slice())
        .map_err(|e| CryptoError::InvalidSchnorrSignature(e.to_string()))?;
    verifying_key
        .verify_raw(message, &signature)
        .map_err(|e| CryptoError::InvalidSchnorrSignature(e.to_string()))
}

/// Shared registry of pinned cryptographic trust roots across L1 and L4 crates.
///
/// Manages pinned ML-DSA-65 (FIPS 204), Ed25519, and x-only secp256k1 (BIP-340 / NIP-01)
/// public keys for strictly offline verification.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRootRegistry {
    mldsa65_keys: Vec<MlDsa65PublicKey>,
    #[serde(default)]
    slh_dsa_128s_keys: Vec<SlhDsa128sPublicKey>,
    ed25519_keys: Vec<[u8; 32]>,
    secp256k1_xonly_keys: Vec<[u8; BIP340_PUBLIC_KEY_LEN]>,
}

impl TrustRootRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_mldsa65(&mut self, key: MlDsa65PublicKey) -> Result<(), CryptoError> {
        let pk_bytes: [u8; ml_dsa_65::PK_LEN] = key
            .key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidPqcKeyLength)?;
        ml_dsa_65::PublicKey::try_from_bytes(pk_bytes)
            .map_err(|_| CryptoError::InvalidPqcKeyLength)?;
        if !self.mldsa65_keys.contains(&key) {
            self.mldsa65_keys.push(key);
        }
        Ok(())
    }

    pub fn register_slh_dsa_128s(&mut self, key: SlhDsa128sPublicKey) -> Result<(), CryptoError> {
        let validated = SlhDsa128sPublicKey::from_bytes(&key.key_bytes)?;
        if !self.slh_dsa_128s_keys.contains(&validated) {
            self.slh_dsa_128s_keys.push(validated);
        }
        Ok(())
    }

    pub fn register_ed25519(&mut self, key: [u8; 32]) -> Result<(), CryptoError> {
        VerifyingKey::from_bytes(&key).map_err(|e| CryptoError::Ed25519(e.to_string()))?;
        if !self.ed25519_keys.contains(&key) {
            self.ed25519_keys.push(key);
        }
        Ok(())
    }

    pub fn register_secp256k1_xonly(
        &mut self,
        key: [u8; BIP340_PUBLIC_KEY_LEN],
    ) -> Result<(), CryptoError> {
        SchnorrVerifyingKey::from_bytes((&key).into())
            .map_err(|e| CryptoError::InvalidSecp256k1Key(e.to_string()))?;
        if !self.secp256k1_xonly_keys.contains(&key) {
            self.secp256k1_xonly_keys.push(key);
        }
        Ok(())
    }

    pub fn is_mldsa65_trusted(&self, key: &MlDsa65PublicKey) -> bool {
        self.mldsa65_keys.contains(key)
    }

    pub fn is_slh_dsa_128s_trusted(&self, key: &SlhDsa128sPublicKey) -> bool {
        self.slh_dsa_128s_keys.contains(key)
    }

    pub fn slh_dsa_128s_keys(&self) -> &[SlhDsa128sPublicKey] {
        &self.slh_dsa_128s_keys
    }

    /// Verifica assinatura SLH-DSA-SHA2-128s offline estritamente contra raiz confiável fixada.
    pub fn verify_slh_dsa_128s_with_context(
        &self,
        public_key: &SlhDsa128sPublicKey,
        message: &[u8],
        signature: &SlhDsa128sSignature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        if !self.is_slh_dsa_128s_trusted(public_key) {
            return Err(CryptoError::UntrustedKey);
        }
        public_key.verify_slh_dsa_128s(message, signature, context)
    }

    pub fn is_ed25519_trusted(&self, key: &[u8; 32]) -> bool {
        self.ed25519_keys.contains(key)
    }

    pub fn is_secp256k1_xonly_trusted(&self, key: &[u8; BIP340_PUBLIC_KEY_LEN]) -> bool {
        self.secp256k1_xonly_keys.contains(key)
    }

    pub fn mldsa65_keys(&self) -> &[MlDsa65PublicKey] {
        &self.mldsa65_keys
    }

    pub fn ed25519_keys(&self) -> &[[u8; 32]] {
        &self.ed25519_keys
    }

    pub fn secp256k1_xonly_keys(&self) -> &[[u8; BIP340_PUBLIC_KEY_LEN]] {
        &self.secp256k1_xonly_keys
    }

    /// Verifies an ML-DSA-65 signature offline strictly against a pinned trust root.
    pub fn verify_mldsa65(
        &self,
        public_key: &MlDsa65PublicKey,
        message: &[u8],
        signature: &MlDsa65Signature,
    ) -> Result<(), CryptoError> {
        self.verify_mldsa65_with_context(public_key, message, signature, ML_DSA_CONTEXT)
    }

    /// Verifica uma assinatura ML-DSA-65 offline estritamente contra um trust
    /// root fixado sob um `context` explícito não vazio FIPS 204.
    pub fn verify_mldsa65_with_context(
        &self,
        public_key: &MlDsa65PublicKey,
        message: &[u8],
        signature: &MlDsa65Signature,
        context: &[u8],
    ) -> Result<(), CryptoError> {
        if !self.is_mldsa65_trusted(public_key) {
            return Err(CryptoError::UntrustedKey);
        }
        if !public_key.verify_with_context(message, signature, context) {
            return Err(CryptoError::InvalidPqcSignature);
        }
        Ok(())
    }

    /// Verifies a hybrid ML-DSA-65 + Ed25519 signature strictly against pinned trust roots.
    pub fn verify_hybrid(
        &self,
        message: &[u8],
        signature: &DistributedHybridSignature,
    ) -> Result<(), CryptoError> {
        signature.verify_against(message, &self.mldsa65_keys, &self.ed25519_keys)
    }

    /// Verifies a BIP-340 Schnorr signature strictly against a pinned x-only secp256k1 key.
    pub fn verify_bip340_schnorr(
        &self,
        xonly_pubkey: &[u8; BIP340_PUBLIC_KEY_LEN],
        message: &[u8],
        signature_bytes: &[u8; BIP340_SIGNATURE_LEN],
    ) -> Result<(), CryptoError> {
        if !self.is_secp256k1_xonly_trusted(xonly_pubkey) {
            return Err(CryptoError::UntrustedKey);
        }
        verify_bip340_schnorr(xonly_pubkey, message, signature_bytes)
    }
}

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("Assinatura PQC ML-DSA-65 inválida")]
    InvalidPqcSignature,
    #[error("Comprimento ou codificação de chave pública ML-DSA-65 inválida")]
    InvalidPqcKeyLength,
    #[error("Assinatura PQC SLH-DSA-SHA2-128s inválida")]
    InvalidSlhDsaSignature,
    #[error("Comprimento ou codificação de chave pública SLH-DSA-SHA2-128s inválida")]
    InvalidSlhDsaKeyLength,
    #[error("Comprimento de contexto FIPS 204/205 inválido (exigido entre 1 e 255 bytes)")]
    InvalidContextLength,
    #[error("Comprimento de chave ou assinatura Ed25519 inválido")]
    InvalidEd25519KeyLength,
    #[error("Erro Ed25519: {0}")]
    Ed25519(String),
    #[error("Chave pública x-only secp256k1 inválida: {0}")]
    InvalidSecp256k1Key(String),
    #[error("Assinatura BIP-340 Schnorr inválida: {0}")]
    InvalidSchnorrSignature(String),
    #[error("A chave pública incorporada não está presente na raiz confiável")]
    UntrustedKey,
    #[error("Erro de serialização canônica do certificado: {0}")]
    SerializationError(String),
    #[error("Quórum de gateways insuficiente: exigido {required}, verificado {verified}")]
    InsufficientGatewayQuorum { required: usize, verified: usize },
    #[error("Política de confiança do gateway inválida ou não configurada")]
    InvalidGatewayPolicy,
    #[error("Divergência de vínculo no certificado de admissão RSI: {0}")]
    CertificateBindingMismatch(&'static str),
}

/// Pinned cryptographic identity of a trusted L4 Governance Gateway instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTrustRoot {
    pub gateway_id: String,
    pub pqc_pubkey: MlDsa65PublicKey,
    pub ed25519_pubkey: [u8; 32],
}

/// Fail-closed gateway trust policy supporting single-gateway or k-of-n threshold quorums.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayTrustPolicy {
    pub trusted_gateways: Vec<GatewayTrustRoot>,
    pub required_quorum: usize,
}

impl GatewayTrustPolicy {
    /// Creates a policy requiring a single pinned gateway.
    pub fn single(root: GatewayTrustRoot) -> Self {
        Self {
            trusted_gateways: vec![root],
            required_quorum: 1,
        }
    }

    /// Creates a fail-closed threshold quorum policy across distinct trusted gateways.
    pub fn quorum(
        trusted_gateways: Vec<GatewayTrustRoot>,
        required_quorum: usize,
    ) -> Result<Self, CryptoError> {
        if trusted_gateways.is_empty()
            || required_quorum == 0
            || required_quorum > trusted_gateways.len()
        {
            return Err(CryptoError::InvalidGatewayPolicy);
        }
        Ok(Self {
            trusted_gateways,
            required_quorum,
        })
    }

    /// Verifies that `certs` contain at least `required_quorum` valid certificates from distinct
    /// pinned gateways binding the exact `(proposal_id, final_accumulator_hash, delta_bundle_digest)`.
    pub fn verify_certificates(
        &self,
        certs: &[RsiAdmissionCertificate],
        expected_proposal_id: &Digest32,
        expected_final_accumulator_hash: &Digest32,
        expected_delta_bundle_digest: &Digest32,
    ) -> Result<(), CryptoError> {
        if self.trusted_gateways.is_empty()
            || self.required_quorum == 0
            || self.required_quorum > self.trusted_gateways.len()
        {
            return Err(CryptoError::InvalidGatewayPolicy);
        }

        let mut verified_gateways = HashSet::new();
        for cert in certs {
            if cert.proposal_id != *expected_proposal_id {
                return Err(CryptoError::CertificateBindingMismatch("proposal_id"));
            }
            if cert.final_accumulator_hash != *expected_final_accumulator_hash {
                return Err(CryptoError::CertificateBindingMismatch(
                    "final_accumulator_hash",
                ));
            }
            if cert.delta_bundle_digest != *expected_delta_bundle_digest {
                return Err(CryptoError::CertificateBindingMismatch(
                    "delta_bundle_digest",
                ));
            }

            let Some(root) = self
                .trusted_gateways
                .iter()
                .find(|g| g.gateway_id == cert.gateway_id)
            else {
                return Err(CryptoError::UntrustedKey);
            };

            cert.verify_with_root(root)?;
            verified_gateways.insert(root.gateway_id.clone());
        }

        if verified_gateways.len() < self.required_quorum {
            return Err(CryptoError::InsufficientGatewayQuorum {
                required: self.required_quorum,
                verified: verified_gateways.len(),
            });
        }

        Ok(())
    }
}

#[derive(Serialize)]
struct RsiAdmissionCertSigningPayload<'a> {
    proposal_id: &'a Digest32,
    final_accumulator_hash: &'a Digest32,
    delta_bundle_digest: &'a Digest32,
    nostr_event_id: &'a Digest32,
    issued_at: u64,
    gateway_id: &'a str,
}

/// Domain-separated hybrid-signed admission certificate issued by the L4 Governance Gateway.
///
/// Binds `proposal_id`, `final_accumulator_hash`, and `delta_bundle_digest` so P2P nodes
/// (`hyperspace-node`, `omninode`) can verify RSI safety in constant time without Nostr or secp256k1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiAdmissionCertificate {
    pub proposal_id: Digest32,
    pub final_accumulator_hash: Digest32,
    pub delta_bundle_digest: Digest32,
    pub nostr_event_id: Digest32,
    pub issued_at: u64,
    pub gateway_id: String,
    pub signature: DistributedHybridSignature,
}

impl RsiAdmissionCertificate {
    /// Computes the domain-separated canonical CBOR digest covered by `signature`.
    pub fn signing_digest(&self) -> Result<Digest32, CryptoError> {
        let payload = RsiAdmissionCertSigningPayload {
            proposal_id: &self.proposal_id,
            final_accumulator_hash: &self.final_accumulator_hash,
            delta_bundle_digest: &self.delta_bundle_digest,
            nostr_event_id: &self.nostr_event_id,
            issued_at: self.issued_at,
            gateway_id: &self.gateway_id,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| CryptoError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(RSI_ADMISSION_CERT_DOMAIN, &encoded))
    }

    /// Issues and signs a new admission certificate using the gateway's hybrid keys.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        proposal_id: Digest32,
        final_accumulator_hash: Digest32,
        delta_bundle_digest: Digest32,
        nostr_event_id: Digest32,
        issued_at: u64,
        gateway_id: String,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<Self, CryptoError> {
        let payload = RsiAdmissionCertSigningPayload {
            proposal_id: &proposal_id,
            final_accumulator_hash: &final_accumulator_hash,
            delta_bundle_digest: &delta_bundle_digest,
            nostr_event_id: &nostr_event_id,
            issued_at,
            gateway_id: &gateway_id,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| CryptoError::SerializationError(e.to_string()))?;
        let digest = arkhe_core::hash_domain(RSI_ADMISSION_CERT_DOMAIN, &encoded);
        let signature = DistributedHybridSignature::sign(pqc_key, ed_key, digest.as_bytes());
        Ok(Self {
            proposal_id,
            final_accumulator_hash,
            delta_bundle_digest,
            nostr_event_id,
            issued_at,
            gateway_id,
            signature,
        })
    }

    /// Verifies this certificate strictly against a single pinned `GatewayTrustRoot`.
    pub fn verify_with_root(&self, root: &GatewayTrustRoot) -> Result<(), CryptoError> {
        if self.gateway_id != root.gateway_id {
            return Err(CryptoError::UntrustedKey);
        }
        let digest = self.signing_digest()?;
        self.signature
            .verify(digest.as_bytes(), &root.pqc_pubkey, &root.ed25519_pubkey)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn test_mldsa65_flow_and_lengths() {
        let keypair = MlDsa65KeyPair::generate();
        assert_eq!(keypair.public.key_bytes.len(), ml_dsa_65::PK_LEN);
        assert_eq!(keypair.public.key_bytes.len(), 1952);

        let msg = b"arkhe inference receipt";
        let sig = keypair.sign(msg);
        assert_eq!(sig.sig_bytes.len(), ml_dsa_65::SIG_LEN);
        assert_eq!(sig.sig_bytes.len(), 3309);

        assert!(keypair.public.verify(msg, &sig));
        assert!(!keypair.public.verify(b"different msg", &sig));
    }

    #[test]
    fn test_mldsa65_rejects_public_key_only_forgery() {
        let keypair = MlDsa65KeyPair::generate();
        let msg = b"forged arkhe receipt";

        // Attempt 1: legacy mock signature format using only public key + message digest
        let msg_digest = arkhe_core::hash_blake3(msg);
        let mut legacy_forged = Vec::new();
        legacy_forged.extend_from_slice(b"ML-DSA-65:");
        legacy_forged.extend_from_slice(&[0xAB; 32]);
        legacy_forged.extend_from_slice(msg_digest.as_bytes());
        legacy_forged.extend_from_slice(&keypair.public.key_bytes);
        let legacy_sig = MlDsa65Signature {
            sig_bytes: legacy_forged,
        };
        assert!(!keypair.public.verify(msg, &legacy_sig));

        // Attempt 2: exact 3309-byte forged signature constructed without private key
        let mut exact_len_forged = vec![0u8; ml_dsa_65::SIG_LEN];
        exact_len_forged[..10].copy_from_slice(b"ML-DSA-65:");
        exact_len_forged[42..74].copy_from_slice(msg_digest.as_bytes());
        exact_len_forged[74..74 + ml_dsa_65::PK_LEN].copy_from_slice(&keypair.public.key_bytes);
        let exact_len_sig = MlDsa65Signature {
            sig_bytes: exact_len_forged,
        };
        assert!(!keypair.public.verify(msg, &exact_len_sig));
    }

    #[test]
    fn test_mldsa65_rejects_tampered_signature_and_wrong_key() {
        let keypair = MlDsa65KeyPair::generate();
        let other_keypair = MlDsa65KeyPair::generate();
        let msg = b"authentic arkhe message";
        let sig = keypair.sign(msg);

        // Wrong public key
        assert!(!other_keypair.public.verify(msg, &sig));

        // Tampered signature byte
        let mut tampered = sig.clone();
        tampered.sig_bytes[0] ^= 0xFF;
        assert!(!keypair.public.verify(msg, &tampered));
    }

    #[test]
    fn test_mldsa65_rejects_invalid_lengths() {
        let keypair = MlDsa65KeyPair::generate();
        let msg = b"length check message";
        let sig = keypair.sign(msg);

        // Short and long signatures
        let short_sig = MlDsa65Signature {
            sig_bytes: sig.sig_bytes[..ml_dsa_65::SIG_LEN - 1].to_vec(),
        };
        assert!(!keypair.public.verify(msg, &short_sig));

        let mut long_bytes = sig.sig_bytes.clone();
        long_bytes.push(0x00);
        let long_sig = MlDsa65Signature {
            sig_bytes: long_bytes,
        };
        assert!(!keypair.public.verify(msg, &long_sig));

        // Short (legacy 32-byte) and long public keys
        let short_pk = MlDsa65PublicKey {
            key_bytes: vec![0x11; 32],
        };
        assert!(!short_pk.verify(msg, &sig));

        let mut long_pk_bytes = keypair.public.key_bytes.clone();
        long_pk_bytes.push(0x00);
        let long_pk = MlDsa65PublicKey {
            key_bytes: long_pk_bytes,
        };
        assert!(!long_pk.verify(msg, &sig));
    }

    #[test]
    fn test_distributed_hybrid_sig() {
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let msg = b"checkpoint:merkle-mountain-range-peak-hash";

        let hybrid = DistributedHybridSignature::sign(&pqc_key, &ed_key, msg);
        let trusted_pqc = [pqc_key.public.clone()];
        let trusted_ed = [ed_key.verifying_key().to_bytes()];
        assert!(hybrid
            .verify_against(msg, &trusted_pqc, &trusted_ed)
            .is_ok());
        assert!(hybrid
            .verify_against(b"corrupted", &trusted_pqc, &trusted_ed)
            .is_err());

        let mut tampered_pqc = hybrid.clone();
        tampered_pqc.strongbox_pqc_sig.sig_bytes[0] ^= 0xFF;
        assert!(tampered_pqc
            .verify_against(msg, &trusted_pqc, &trusted_ed)
            .is_err());
    }

    #[test]
    fn test_distributed_hybrid_sig_rejects_mismatched_or_untrusted_keys() {
        let pqc_key = MlDsa65KeyPair::generate();
        let other_pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let other_ed_key = SigningKey::generate(&mut rng);
        let msg = b"checkpoint:key-pinning-test";

        let hybrid = DistributedHybridSignature::sign(&pqc_key, &ed_key, msg);
        let expected_ed = ed_key.verifying_key().to_bytes();
        let other_ed = other_ed_key.verifying_key().to_bytes();

        // Exact pinned keys succeed
        assert!(hybrid.verify(msg, &pqc_key.public, &expected_ed).is_ok());

        // Mismatched PQC key fails with UntrustedKey
        assert!(matches!(
            hybrid.verify(msg, &other_pqc_key.public, &expected_ed),
            Err(CryptoError::UntrustedKey)
        ));

        // Mismatched Ed25519 key fails with UntrustedKey
        assert!(matches!(
            hybrid.verify(msg, &pqc_key.public, &other_ed),
            Err(CryptoError::UntrustedKey)
        ));

        // Empty trusted key lists fail closed with UntrustedKey
        assert!(matches!(
            hybrid.verify_against(msg, &[], &[expected_ed]),
            Err(CryptoError::UntrustedKey)
        ));
        assert!(matches!(
            hybrid.verify_against(msg, std::slice::from_ref(&pqc_key.public), &[]),
            Err(CryptoError::UntrustedKey)
        ));

        // Self-signed signature from untrusted attacker keys fails closed
        let attacker_hybrid = DistributedHybridSignature::sign(&other_pqc_key, &other_ed_key, msg);
        assert!(matches!(
            attacker_hybrid.verify(msg, &pqc_key.public, &expected_ed),
            Err(CryptoError::UntrustedKey)
        ));
    }

    #[test]
    fn test_bip340_schnorr_official_vector_and_registry() {
        // BIP-340 official test vector 0:
        // secret key = 0000000000000000000000000000000000000000000000000000000000000003
        // public key = F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9
        // message    = 0000000000000000000000000000000000000000000000000000000000000000
        // signature  = E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215
        //              25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0
        let pk_bytes: [u8; 32] =
            hex::decode("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9")
                .unwrap()
                .try_into()
                .unwrap();
        let msg: [u8; 32] = [0u8; 32];
        let sig_bytes: [u8; 64] = hex::decode(
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215\
             25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
        )
        .unwrap()
        .try_into()
        .unwrap();

        assert!(verify_bip340_schnorr(&pk_bytes, &msg, &sig_bytes).is_ok());

        // Tampered message fails
        let mut bad_msg = msg;
        bad_msg[0] = 1;
        assert!(matches!(
            verify_bip340_schnorr(&pk_bytes, &bad_msg, &sig_bytes),
            Err(CryptoError::InvalidSchnorrSignature(_))
        ));

        // Registry enforces pinned key
        let mut registry = TrustRootRegistry::new();
        assert!(matches!(
            registry.verify_bip340_schnorr(&pk_bytes, &msg, &sig_bytes),
            Err(CryptoError::UntrustedKey)
        ));
        registry.register_secp256k1_xonly(pk_bytes).unwrap();
        assert!(registry
            .verify_bip340_schnorr(&pk_bytes, &msg, &sig_bytes)
            .is_ok());
    }

    #[test]
    fn test_trust_root_registry_mldsa65_and_hybrid() {
        let pqc_key = MlDsa65KeyPair::generate();
        let untrusted_pqc = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let msg = b"shared-l1-l4-trust-root-payload";

        let pqc_sig = pqc_key.sign(msg);
        let hybrid_sig = DistributedHybridSignature::sign(&pqc_key, &ed_key, msg);

        let mut registry = TrustRootRegistry::new();
        assert!(matches!(
            registry.verify_mldsa65(&pqc_key.public, msg, &pqc_sig),
            Err(CryptoError::UntrustedKey)
        ));

        registry.register_mldsa65(pqc_key.public.clone()).unwrap();
        registry
            .register_ed25519(ed_key.verifying_key().to_bytes())
            .unwrap();

        assert!(registry
            .verify_mldsa65(&pqc_key.public, msg, &pqc_sig)
            .is_ok());
        assert!(registry.verify_hybrid(msg, &hybrid_sig).is_ok());

        let untrusted_sig = untrusted_pqc.sign(msg);
        assert!(matches!(
            registry.verify_mldsa65(&untrusted_pqc.public, msg, &untrusted_sig),
            Err(CryptoError::UntrustedKey)
        ));
    }

    #[test]
    fn test_ed25519_strict_helpers_and_trust_pinning() {
        let signing_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let other_key = SigningKey::from_bytes(&[0x22u8; 32]);
        let pk = signing_key.verifying_key().to_bytes();
        let other_pk = other_key.verifying_key().to_bytes();
        let msg = b"arkhe:ed25519:strict";

        let sig = sign_ed25519(&signing_key, msg);
        assert!(verify_ed25519_strict(&pk, msg, &sig).is_ok());
        assert!(verify_ed25519_against(&pk, msg, &sig, &[pk]).is_ok());

        // Empty trusted list fails closed
        assert!(matches!(
            verify_ed25519_against(&pk, msg, &sig, &[]),
            Err(CryptoError::UntrustedKey)
        ));

        // Untrusted key fails closed
        assert!(matches!(
            verify_ed25519_against(&pk, msg, &sig, &[other_pk]),
            Err(CryptoError::UntrustedKey)
        ));

        // Tampered message fails
        assert!(verify_ed25519_against(&pk, b"tampered", &sig, &[pk]).is_err());

        // Tampered signature fails
        let mut bad_sig = sig;
        bad_sig[0] ^= 0xFF;
        assert!(verify_ed25519_against(&pk, msg, &bad_sig, &[pk]).is_err());
    }

    #[test]
    fn test_mldsa65_context_parameterized_sign_and_verify() {
        let keypair = MlDsa65KeyPair::generate();
        let msg = b"arkhe afir v2 payload";

        let sig = keypair
            .sign_with_context(msg, FIPS204_CTX_AFIR_V2)
            .expect("sign with registered non-empty context");

        assert!(keypair
            .public
            .verify_with_context(msg, &sig, FIPS204_CTX_AFIR_V2));
        // Default verifier (FIPS204_CTX_HYBRID_PQC_V1) must reject a different context
        assert!(!keypair.public.verify(msg, &sig));
        assert!(!keypair
            .public
            .verify_with_context(msg, &sig, FIPS204_CTX_HYBRID_PQC_V1));
        assert!(!keypair.public.verify_with_context(msg, &sig, b""));
        assert!(!keypair
            .public
            .verify_with_context(msg, &sig, b"arkhe-evidential-v3"));

        // Empty and >255-byte contexts fail closed
        assert!(matches!(
            keypair.sign_with_context(msg, b""),
            Err(CryptoError::InvalidContextLength)
        ));
        assert!(matches!(
            keypair.sign_with_context(msg, &[0u8; 256]),
            Err(CryptoError::InvalidContextLength)
        ));
        assert!(!keypair.public.verify_with_context(msg, &sig, &[0u8; 256]));

        // Boundary: 255-byte context is valid per FIPS 204 §5.2
        let max_ctx = [0x5Au8; 255];
        let max_sig = keypair
            .sign_with_context(msg, &max_ctx)
            .expect("255-byte context is allowed");
        assert!(keypair.public.verify_with_context(msg, &max_sig, &max_ctx));
    }

    #[test]
    fn test_mldsa65_and_hybrid_reject_empty_context_signatures() {
        let (raw_pk, raw_sk) = ml_dsa_65::try_keygen().expect("keygen");
        let msg = b"arkhe empty-context regression payload";
        let raw_empty_ctx_sig = raw_sk
            .try_sign(msg, &[])
            .expect("raw fips204 empty-context signature");

        let pqc_pubkey = MlDsa65PublicKey {
            key_bytes: raw_pk.into_bytes().to_vec(),
        };
        let empty_ctx_sig = MlDsa65Signature {
            sig_bytes: raw_empty_ctx_sig.to_vec(),
        };

        // Direct ML-DSA-65 verifiers reject empty-context signatures fail-closed
        assert!(!pqc_pubkey.verify(msg, &empty_ctx_sig));
        assert!(!pqc_pubkey.verify_with_context(msg, &empty_ctx_sig, b""));
        assert!(!pqc_pubkey.verify_with_context(msg, &empty_ctx_sig, FIPS204_CTX_HYBRID_PQC_V1));

        // TrustRootRegistry rejects empty-context signatures fail-closed
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let ed_pubkey = ed_key.verifying_key().to_bytes();
        let ed_sig = ed_key.sign(msg).to_bytes().to_vec();

        let hybrid_with_empty_ctx = DistributedHybridSignature {
            strongbox_pqc_sig: empty_ctx_sig.clone(),
            strongbox_pqc_pubkey: pqc_pubkey.clone(),
            tee_ed25519_sig: ed_sig,
            tee_ed25519_pubkey: ed_pubkey.to_vec(),
        };

        assert!(matches!(
            hybrid_with_empty_ctx.verify(msg, &pqc_pubkey, &ed_pubkey),
            Err(CryptoError::InvalidPqcSignature)
        ));
        assert!(matches!(
            hybrid_with_empty_ctx.verify_with_context(msg, &pqc_pubkey, &ed_pubkey, b""),
            Err(CryptoError::InvalidPqcSignature)
        ));
        assert!(matches!(
            hybrid_with_empty_ctx.verify_against(
                msg,
                std::slice::from_ref(&pqc_pubkey),
                &[ed_pubkey],
            ),
            Err(CryptoError::InvalidPqcSignature)
        ));

        let mut registry = TrustRootRegistry::new();
        registry.register_mldsa65(pqc_pubkey.clone()).unwrap();
        registry.register_ed25519(ed_pubkey).unwrap();

        assert!(matches!(
            registry.verify_mldsa65(&pqc_pubkey, msg, &empty_ctx_sig),
            Err(CryptoError::InvalidPqcSignature)
        ));
        assert!(matches!(
            registry.verify_mldsa65_with_context(&pqc_pubkey, msg, &empty_ctx_sig, b""),
            Err(CryptoError::InvalidPqcSignature)
        ));
        assert!(matches!(
            registry.verify_hybrid(msg, &hybrid_with_empty_ctx),
            Err(CryptoError::InvalidPqcSignature)
        ));
    }

    #[test]
    fn test_distributed_hybrid_context_separation() {
        let pqc_key = MlDsa65KeyPair::generate();
        let mut rng = OsRng;
        let ed_key = SigningKey::generate(&mut rng);
        let ed_pubkey = ed_key.verifying_key().to_bytes();
        let msg = b"hybrid context-separated payload";

        assert!(matches!(
            DistributedHybridSignature::sign_with_context(&pqc_key, &ed_key, msg, b""),
            Err(CryptoError::InvalidContextLength)
        ));
        assert!(matches!(
            DistributedHybridSignature::sign_with_context(&pqc_key, &ed_key, msg, &[0u8; 256]),
            Err(CryptoError::InvalidContextLength)
        ));

        let afir_hybrid = DistributedHybridSignature::sign_with_context(
            &pqc_key,
            &ed_key,
            msg,
            FIPS204_CTX_AFIR_V2,
        )
        .expect("hybrid sign with FIPS204_CTX_AFIR_V2");

        assert!(afir_hybrid
            .verify_with_context(msg, &pqc_key.public, &ed_pubkey, FIPS204_CTX_AFIR_V2)
            .is_ok());
        assert!(matches!(
            afir_hybrid.verify(msg, &pqc_key.public, &ed_pubkey),
            Err(CryptoError::InvalidPqcSignature)
        ));
        assert!(matches!(
            afir_hybrid.verify_with_context(msg, &pqc_key.public, &ed_pubkey, b""),
            Err(CryptoError::InvalidPqcSignature)
        ));
    }

    #[test]
    fn test_slh_dsa_128s_sign_verify_and_non_empty_context_enforcement() {
        let seed = [0x42u8; SLH_DSA_128S_SEED_LEN];
        let kp = SlhDsa128sKeyPair::from_seed(&seed).expect("keygen determinístico SLH-DSA-128s");
        assert_eq!(kp.public.key_bytes.len(), SLH_DSA_128S_PUBLIC_KEY_LEN);
        assert_eq!(SLH_DSA_128S_PUBLIC_KEY_LEN, 32);
        assert_eq!(SLH_DSA_128S_SIGNATURE_LEN, 7856);

        let msg = b"arkhe-l4-contingency-envelope-v1";
        let sig = kp
            .sign_deterministic_with_context(msg, FIPS205_CTX_L4_CONTINGENCY_V1)
            .expect("assinatura SLH-DSA-128s válida");
        assert_eq!(sig.sig_bytes.len(), SLH_DSA_128S_SIGNATURE_LEN);

        assert!(kp.public.verify(msg, &sig));
        assert_eq!(
            verify_slh_dsa_128s_strict(
                &kp.public.key_bytes,
                msg,
                &sig.sig_bytes,
                FIPS205_CTX_L4_CONTINGENCY_V1,
            ),
            Ok(())
        );

        // Contexto FIPS 205 vazio é rejeitado (fail-closed).
        assert_eq!(
            kp.sign_deterministic_with_context(msg, b""),
            Err(CryptoError::InvalidContextLength)
        );
        assert_eq!(
            verify_slh_dsa_128s_strict(&kp.public.key_bytes, msg, &sig.sig_bytes, b""),
            Err(CryptoError::InvalidContextLength)
        );

        // Contexto > 255 bytes é rejeitado.
        let long_ctx = [b'x'; 256];
        assert_eq!(
            verify_slh_dsa_128s_strict(&kp.public.key_bytes, msg, &sig.sig_bytes, &long_ctx),
            Err(CryptoError::InvalidContextLength)
        );

        // Mensagem ou assinatura adulterada é rejeitada.
        assert_eq!(
            verify_slh_dsa_128s_strict(
                &kp.public.key_bytes,
                b"tampered-payload",
                &sig.sig_bytes,
                FIPS205_CTX_L4_CONTINGENCY_V1,
            ),
            Err(CryptoError::InvalidSlhDsaSignature)
        );
        let mut tampered_sig = sig.sig_bytes.clone();
        tampered_sig[0] ^= 0x01;
        assert_eq!(
            verify_slh_dsa_128s_strict(
                &kp.public.key_bytes,
                msg,
                &tampered_sig,
                FIPS205_CTX_L4_CONTINGENCY_V1,
            ),
            Err(CryptoError::InvalidSlhDsaSignature)
        );

        // Chave pública truncada é rejeitada.
        assert_eq!(
            verify_slh_dsa_128s_strict(
                &kp.public.key_bytes[..16],
                msg,
                &sig.sig_bytes,
                FIPS205_CTX_L4_CONTINGENCY_V1,
            ),
            Err(CryptoError::InvalidSlhDsaKeyLength)
        );
    }

    #[test]
    fn test_slh_dsa_128s_verify_7856b_and_reject_empty_context() {
        let seed = [0x6Bu8; SLH_DSA_128S_SEED_LEN];
        let kp = SlhDsa128sKeyPair::from_seed(&seed).expect("keygen slh-dsa-128s");
        assert_eq!(kp.public.key_bytes.len(), SLH_DSA_128S_PUBLIC_KEY_LEN);
        assert_eq!(SLH_DSA_128S_PUBLIC_KEY_LEN, 32);
        assert_eq!(SLH_DSA_128S_SIGNATURE_LEN, 7856);

        let msg = b"quadratic-agi-p2p-slh-dsa-contingency";
        let sig = kp
            .sign_deterministic_with_context(msg, FIPS205_CTX_EMERGENCY_ROTATION_V1)
            .expect("sign slh-dsa-128s");
        assert_eq!(sig.sig_bytes.len(), 7856);

        assert_eq!(
            kp.public
                .verify_slh_dsa_128s(msg, &sig, FIPS205_CTX_EMERGENCY_ROTATION_V1),
            Ok(())
        );
        assert_eq!(
            kp.public.verify_slh_dsa_128s(msg, &sig, b""),
            Err(CryptoError::InvalidContextLength)
        );
        assert_eq!(
            kp.sign_deterministic_with_context(msg, b""),
            Err(CryptoError::InvalidContextLength)
        );

        let mut registry = TrustRootRegistry::new();
        assert_eq!(
            registry.verify_slh_dsa_128s_with_context(
                &kp.public,
                msg,
                &sig,
                FIPS205_CTX_EMERGENCY_ROTATION_V1,
            ),
            Err(CryptoError::UntrustedKey)
        );
        registry
            .register_slh_dsa_128s(kp.public.clone())
            .expect("register slh-dsa key");
        assert_eq!(
            registry.verify_slh_dsa_128s_with_context(
                &kp.public,
                msg,
                &sig,
                FIPS205_CTX_EMERGENCY_ROTATION_V1,
            ),
            Ok(())
        );
    }
}
