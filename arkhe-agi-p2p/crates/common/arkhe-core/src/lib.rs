use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Digest32(pub [u8; 32]);

impl Digest32 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self, CoreError> {
        if slice.len() != 32 {
            return Err(CoreError::InvalidDigestLength(slice.len()));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        Ok(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self, CoreError> {
        let bytes = hex::decode(s).map_err(|e| CoreError::HexDecode(e.to_string()))?;
        Self::from_bytes(&bytes)
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest32({})", self.to_hex())
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

pub fn hash_blake3(data: &[u8]) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data);
    Digest32(*hasher.finalize().as_bytes())
}

pub fn hash_domain(domain: &str, data: &[u8]) -> Digest32 {
    let mut hasher = blake3::Hasher::new_keyed(&blake3_derive_key(domain));
    hasher.update(data);
    Digest32(*hasher.finalize().as_bytes())
}

fn blake3_derive_key(domain: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ARKHE:DOMAIN_KEY:v1:");
    hasher.update(domain.as_bytes());
    *hasher.finalize().as_bytes()
}

pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, CoreError> {
    let mut buffer = Vec::new();
    ciborium::ser::into_writer(value, &mut buffer)
        .map_err(|e| CoreError::Serialization(e.to_string()))?;
    Ok(buffer)
}

pub fn from_canonical_cbor<T: for<'a> Deserialize<'a>>(bytes: &[u8]) -> Result<T, CoreError> {
    ciborium::de::from_reader(bytes).map_err(|e| CoreError::Deserialization(e.to_string()))
}

#[derive(thiserror::Error, Debug)]
pub enum CoreError {
    #[error("Invalid digest length: expected 32, got {0}")]
    InvalidDigestLength(usize),
    #[error("Hex decode error: {0}")]
    HexDecode(String),
    #[error("Serialization error: {0}")]
    Serialization(String),
    #[error("Deserialization error: {0}")]
    Deserialization(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_digest_and_hashing() {
        let data = b"hello arkhe p2p";
        let d = hash_blake3(data);
        assert_ne!(d, Digest32::ZERO);
        let hex = d.to_hex();
        let parsed = Digest32::from_hex(&hex).unwrap();
        assert_eq!(d, parsed);
    }

    #[test]
    fn test_cbor_roundtrip() {
        let d = hash_blake3(b"test");
        let bytes = to_canonical_cbor(&d).unwrap();
        let back: Digest32 = from_canonical_cbor(&bytes).unwrap();
        assert_eq!(d, back);
    }
}
