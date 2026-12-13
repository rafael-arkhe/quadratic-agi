//! Contratos tipados de hash, identidade e registro de execução de worker
//! para o adaptador constitucional.

use std::fmt;

use arkhe_core::Digest32;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::canonical;

/// Alias para erros de codificação canônica `AKG-CBOR-v1`.
pub type CanonicalError = canonical::Error;

/// Digest criptográfico canônico de 32 bytes (BLAKE3), interoperável com [`arkhe_core::Digest32`].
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

impl ContentHash {
    /// Calcula o digest BLAKE3 canônico de 32 bytes sobre `data`.
    pub fn blake3(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }
}

impl From<Digest32> for ContentHash {
    fn from(digest: Digest32) -> Self {
        Self(digest.0)
    }
}

impl From<ContentHash> for Digest32 {
    fn from(hash: ContentHash) -> Self {
        Digest32(hash.0)
    }
}

/// Identificador Descentralizado (DID) do solicitante ou worker.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DID(pub String);

/// Registro de execução de worker vinculado a uma mutação de código ou estado (`INV-ARKHE-08`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerExecutionRecord {
    pub record_hash: ContentHash,
    pub prev_hash: ContentHash,
    pub worker_id: DID,
    pub intent_digest: ContentHash,
    pub execution_status: i32,
    pub output_payload_hash: ContentHash,
    pub timestamp: u64,
}
