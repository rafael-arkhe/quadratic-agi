//! Digests endereçados por conteúdo com separação de domínio (`INV-ARKHE-06`, `INV-ARKHE-13`).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::canonical;
use crate::contracts::{CanonicalError, ContentHash};

/// Erros retornados ao analisar ou calcular digests endereçados por conteúdo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestError {
    InvalidHex(String),
    InvalidLength { expected: usize, got: usize },
    Canonical(CanonicalError),
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex(e) => write!(f, "invalid hex digest: {e}"),
            Self::InvalidLength { expected, got } => {
                write!(
                    f,
                    "invalid digest length: expected {expected} bytes, got {got}"
                )
            }
            Self::Canonical(e) => write!(f, "canonical CBOR error: {e}"),
        }
    }
}

impl std::error::Error for DigestError {}

impl From<CanonicalError> for DigestError {
    fn from(err: CanonicalError) -> Self {
        Self::Canonical(err)
    }
}

/// Calcula um `ContentHash` BLAKE3-256 com separação de domínio: `BLAKE3(domain || payload)`.
pub fn domain_digest(domain: &[u8], payload: &[u8]) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    ContentHash(*hasher.finalize().as_bytes())
}

/// Codifica `value` em bytes canônicos `AKG-CBOR-v1` e retorna seu `ContentHash`
/// com separação de domínio: `BLAKE3(domain || AKG-CBOR-v1(value))`.
pub fn canonical_digest<T: Serialize + ?Sized>(
    domain: &[u8],
    value: &T,
) -> Result<ContentHash, CanonicalError> {
    let cbor = canonical::to_vec(value)?;
    Ok(domain_digest(domain, &cbor))
}

/// Referência persistente e endereçada por conteúdo a um artefato de evidência (`INV-ARKHE-13`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub domain: String,
    pub digest: ContentHash,
}
