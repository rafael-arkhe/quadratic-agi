use arkhe_core::Digest32;
use serde::{Deserialize, Serialize};
use std::fmt;

/// OmniNode content-addressing: BLAKE3 (multihash code 0x1e) converted to CIDv1
/// Profile: CIDv1 codec = 0x55 (raw binary), multihash = 0x1e (blake3-256), length = 32
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MultihashBlake3 {
    pub code: u64,
    pub digest: Digest32,
}

#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CidV1 {
    pub version: u64,
    pub codec: u64,
    pub multihash: MultihashBlake3,
}

impl CidV1 {
    pub const CODEC_RAW: u64 = 0x55;
    pub const MULTIHASH_BLAKE3: u64 = 0x1e;

    pub fn from_digest(digest: Digest32) -> Self {
        Self {
            version: 1,
            codec: Self::CODEC_RAW,
            multihash: MultihashBlake3 {
                code: Self::MULTIHASH_BLAKE3,
                digest,
            },
        }
    }

    pub fn from_bytes(data: &[u8]) -> Self {
        let digest = arkhe_core::hash_blake3(data);
        Self::from_digest(digest)
    }

    pub fn to_string_repr(&self) -> String {
        format!("bafk2-blake3-{}", self.multihash.digest.to_hex())
    }
}

impl fmt::Debug for CidV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CidV1({})", self.to_string_repr())
    }
}

impl fmt::Display for CidV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_string_repr())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidv1_creation() {
        let weights = b"layer.0.attention.weight.gguf_tensor_block";
        let cid = CidV1::from_bytes(weights);
        assert_eq!(cid.version, 1);
        assert_eq!(cid.codec, CidV1::CODEC_RAW);
        assert_eq!(cid.multihash.code, CidV1::MULTIHASH_BLAKE3);
        assert!(cid.to_string_repr().starts_with("bafk2-blake3-"));
    }
}
