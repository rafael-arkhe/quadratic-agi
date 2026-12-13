//! Primitivas de assinatura e verificação Ed25519 fail-closed com [`TrustStore`]
//! para atestações de execução de worker (`INV-ARKHE-08`).

use std::fmt;

use ed25519_dalek::{Signature as Ed25519Signature, Signer as _, SigningKey, VerifyingKey};
use rand::rngs::OsRng;

use crate::canonical;

/// Comprimentos exatos de chaves e assinaturas Ed25519.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;
pub const ED25519_SECRET_KEY_LEN: usize = 32;
pub const ED25519_SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    CanonicalCbor(canonical::Error),
    InvalidKeyLength { expected: usize, got: usize },
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CanonicalCbor(e) => write!(f, "canonical CBOR error: {e:?}"),
            Self::InvalidKeyLength { expected, got } => {
                write!(f, "invalid key length: expected {expected}, got {got}")
            }
        }
    }
}

impl std::error::Error for EvidenceError {}

impl From<canonical::Error> for EvidenceError {
    fn from(err: canonical::Error) -> Self {
        Self::CanonicalCbor(err)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Constrói mensagem assinável com separação de domínio: `sig_domain || digest`.
pub fn signature_message(sig_domain: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(sig_domain.len() + 32);
    out.extend_from_slice(sig_domain);
    out.extend_from_slice(digest);
    out
}

/// Gera um par de chaves Ed25519 como `(public_key_bytes, secret_key_bytes)`.
pub fn generate_ed25519_keypair() -> ([u8; ED25519_PUBLIC_KEY_LEN], [u8; ED25519_SECRET_KEY_LEN]) {
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key().to_bytes();
    (pk, sk.to_bytes())
}

/// Assina `message` com uma chave privada Ed25519 de 32 bytes.
pub fn sign_ed25519(
    secret_key: &[u8],
    message: &[u8],
) -> Result<[u8; ED25519_SIGNATURE_LEN], EvidenceError> {
    let sk_arr: [u8; ED25519_SECRET_KEY_LEN] =
        secret_key
            .try_into()
            .map_err(|_| EvidenceError::InvalidKeyLength {
                expected: ED25519_SECRET_KEY_LEN,
                got: secret_key.len(),
            })?;
    let sk = SigningKey::from_bytes(&sk_arr);
    Ok(sk.sign(message).to_bytes())
}

/// Verifica estritamente uma assinatura Ed25519 contra uma raiz de confiança não vazia (fail-closed).
pub fn verify_ed25519(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: &[Vec<u8>],
) -> bool {
    if public_key.len() != ED25519_PUBLIC_KEY_LEN || signature.len() != ED25519_SIGNATURE_LEN {
        return false;
    }
    if trusted_keys.is_empty()
        || !trusted_keys
            .iter()
            .any(|k| constant_time_eq(k.as_slice(), public_key))
    {
        return false;
    }
    let Ok(pk_arr): Result<[u8; ED25519_PUBLIC_KEY_LEN], _> = public_key.try_into() else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; ED25519_SIGNATURE_LEN], _> = signature.try_into() else {
        return false;
    };
    let sig = Ed25519Signature::from_bytes(&sig_arr);
    vk.verify_strict(message, &sig).is_ok()
}

/// Raiz de confiança explícita para chaves públicas Ed25519 autorizadas (fail-closed quando vazia).
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    ed25519_keys: Vec<Vec<u8>>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_ed25519_keys<I>(keys: I) -> Self
    where
        I: IntoIterator<Item = [u8; ED25519_PUBLIC_KEY_LEN]>,
    {
        Self {
            ed25519_keys: keys.into_iter().map(|k| k.to_vec()).collect(),
        }
    }

    pub fn add_ed25519_key(&mut self, key: [u8; ED25519_PUBLIC_KEY_LEN]) {
        self.ed25519_keys.push(key.to_vec());
    }

    pub fn verify_ed25519(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        verify_ed25519(public_key, message, signature, &self.ed25519_keys)
    }
}
