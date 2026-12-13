//! Domain-separated BLAKE3 content-addressed digests (`INV-ARKHE-06`, `INV-ARKHE-13`).
//!
//! Provides deterministic, WASM-compatible content-addressed identity primitives so that
//! evidence artifacts maintain stable cryptographic identity independent of context,
//! while sufficiency is re-evaluated per policy context (`INV-ARKHE-13`).

use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::canonical;

/// Erro estruturado de codificação/decodificação canônica `AKG-CBOR-v1`.
pub type CanonicalError = canonical::Error;

/// Identificador de Conteúdo criptográfico de 32 bytes (BLAKE3).
/// Serializado em `AKG-CBOR-v1` como byte string (Major Type 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContentHash(pub [u8; 32]);

impl Serialize for ContentHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for ContentHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ContentHashVisitor;

        impl<'de> Visitor<'de> for ContentHashVisitor {
            type Value = ContentHash;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a 32-byte ContentHash")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; 32] = v
                    .try_into()
                    .map_err(|_| E::invalid_length(v.len(), &self))?;
                Ok(ContentHash(arr))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut arr = [0u8; 32];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(33, &self));
                }
                Ok(ContentHash(arr))
            }
        }

        deserializer.deserialize_bytes(ContentHashVisitor)
    }
}

/// Errors returned when parsing or computing content-addressed digests.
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

/// Computes a domain-separated BLAKE3-256 `ContentHash`: `BLAKE3(domain || payload)`.
pub fn domain_digest(domain: &[u8], payload: &[u8]) -> ContentHash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    ContentHash(*hasher.finalize().as_bytes())
}

/// Encodes `value` into `AKG-CBOR-v1` canonical bytes and returns its domain-separated
/// BLAKE3-256 `ContentHash`: `BLAKE3(domain || AKG-CBOR-v1(value))`.
pub fn canonical_digest<T: Serialize + ?Sized>(
    domain: &[u8],
    value: &T,
) -> Result<ContentHash, CanonicalError> {
    let cbor = canonical::to_vec(value)?;
    Ok(domain_digest(domain, &cbor))
}

/// Verifies that `expected` matches `domain_digest(domain, payload)`.
pub fn verify_domain_digest(expected: &ContentHash, domain: &[u8], payload: &[u8]) -> bool {
    domain_digest(domain, payload) == *expected
}

/// Encodes a `ContentHash` as a 64-character lowercase hexadecimal string.
pub fn to_hex(hash: &ContentHash) -> String {
    hex::encode(hash.0)
}

/// Decodes a 64-character hexadecimal string into a `ContentHash`.
pub fn from_hex(hex_str: &str) -> Result<ContentHash, DigestError> {
    let bytes = hex::decode(hex_str).map_err(|e| DigestError::InvalidHex(e.to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|v: Vec<u8>| DigestError::InvalidLength {
            expected: 32,
            got: v.len(),
        })?;
    Ok(ContentHash(arr))
}

/// Trait for content-addressed artifacts that maintain persistent cryptographic identity
/// per `INV-ARKHE-13` ("Evidence Is Persistently Referenceable").
pub trait ContentAddressed {
    /// Normative domain separator bytes for this artifact class.
    fn content_domain(&self) -> &'static [u8];

    /// Deterministic `AKG-CBOR-v1` + `BLAKE3` content-addressed digest.
    fn content_digest(&self) -> Result<ContentHash, CanonicalError>;
}

/// Persistent, context-independent content-addressed reference to an evidence artifact
/// (`INV-ARKHE-13`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub domain: String,
    pub digest: ContentHash,
}

impl EvidenceRef {
    /// Constructs a persistent `EvidenceRef` for any `ContentAddressed` value.
    pub fn from_addressed<T: ContentAddressed>(value: &T) -> Result<Self, CanonicalError> {
        let domain_str = String::from_utf8_lossy(value.content_domain())
            .trim_end_matches('\0')
            .to_owned();
        Ok(Self {
            domain: domain_str,
            digest: value.content_digest()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct SampleArtifact {
        id: u64,
        label: String,
    }

    impl ContentAddressed for SampleArtifact {
        fn content_domain(&self) -> &'static [u8] {
            b"AKG:SAMPLE:v1\0"
        }

        fn content_digest(&self) -> Result<ContentHash, CanonicalError> {
            canonical_digest(self.content_domain(), self)
        }
    }

    #[test]
    fn inv_arkhe_13_content_addressed_identity_is_deterministic_and_domain_separated() {
        let a = SampleArtifact {
            id: 7,
            label: "proof-alpha".into(),
        };
        let b = SampleArtifact {
            id: 7,
            label: "proof-alpha".into(),
        };
        let c = SampleArtifact {
            id: 8,
            label: "proof-alpha".into(),
        };

        let ref_a = EvidenceRef::from_addressed(&a).unwrap();
        let ref_b = EvidenceRef::from_addressed(&b).unwrap();
        let ref_c = EvidenceRef::from_addressed(&c).unwrap();

        assert_eq!(ref_a, ref_b);
        assert_ne!(ref_a.digest, ref_c.digest);

        // Domain separation prevents cross-domain collisions on identical payloads.
        let d1 = domain_digest(b"AKG:DOMAIN-A:v1\0", b"payload");
        let d2 = domain_digest(b"AKG:DOMAIN-B:v1\0", b"payload");
        assert_ne!(d1, d2);
        assert!(verify_domain_digest(&d1, b"AKG:DOMAIN-A:v1\0", b"payload"));
        assert!(!verify_domain_digest(&d1, b"AKG:DOMAIN-B:v1\0", b"payload"));
        assert!(!verify_domain_digest(
            &d1,
            b"AKG:DOMAIN-A:v1\0",
            b"tampered"
        ));
    }

    #[test]
    fn hex_roundtrip_and_invalid_input_rejection() {
        let h = domain_digest(b"AKG:TEST:v1\0", b"abc");
        let encoded = to_hex(&h);
        assert_eq!(encoded.len(), 64);
        assert_eq!(from_hex(&encoded).unwrap(), h);

        assert!(matches!(from_hex("zzzz"), Err(DigestError::InvalidHex(_))));
        assert_eq!(
            from_hex("deadbeef"),
            Err(DigestError::InvalidLength {
                expected: 32,
                got: 4
            })
        );
    }
}
