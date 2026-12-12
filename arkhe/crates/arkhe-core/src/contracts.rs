use std::fmt;

use crate::canonical;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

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

mod cbor_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BytesVisitor;

        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a byte string or sequence of bytes")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(byte) = seq.next_element::<u8>()? {
                    out.push(byte);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_bytes(BytesVisitor)
    }
}

impl ContentHash {
    /// Calcula o digest BLAKE3 canônico de 32 bytes sobre `data`.
    pub fn blake3(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }
}

/// Identificador Descentralizado (DID) do solicitante
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DID(pub String);

/// Intenção de Trabalho Canônica
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkIntent {
    pub requested_by: DID,
    pub intent_type: String,
    pub target: ContentHash,
    #[serde(with = "cbor_bytes")]
    pub parameters: Vec<u8>,
    pub context: Vec<ContentHash>,
    pub request_identity: ContentHash,
    pub created_at: u64,
}

impl WorkIntent {
    /// Calcula o digest canônico da intenção usando BLAKE3 sobre AKG-CBOR-v1
    pub fn intent_digest(&self) -> Result<ContentHash, CanonicalError> {
        let canonical_bytes = to_vec_canonical(self)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe:intent:v1");
        hasher.update(&canonical_bytes);
        Ok(ContentHash(*hasher.finalize().as_bytes()))
    }

    /// Deriva o OperationId para garantia de idempotência via serialização CBOR canônica do tipo de intenção
    pub fn operation_id(&self) -> Result<ContentHash, CanonicalError> {
        let intent_type_cbor = to_vec_canonical(&self.intent_type)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe:operation:v1");
        hasher.update(&intent_type_cbor);
        hasher.update(self.target.0.as_slice());
        hasher.update(self.request_identity.0.as_slice());
        Ok(ContentHash(*hasher.finalize().as_bytes()))
    }
}

/// Registro Causal de Execução de Worker para o WormGraph
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerExecutionRecord {
    pub record_hash: ContentHash,
    pub prev_hash: ContentHash,
    pub worker_id: DID,
    pub intent_digest: ContentHash,
    pub execution_status: u8,
    pub output_payload_hash: ContentHash,
    pub timestamp: u64,
}

/// Decisão Binária de Autorização (Inviolável)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorizationDecision {
    Allow {
        authorized_at: u64,
        proof_ref: ContentHash,
    },
    Reject {
        rejected_at: u64,
        reason_code: u32,
    },
}

/// Perfil Estrutural da Merkle Mountain Range (MMRProfile v1)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MMRProfile {
    pub leaf_count: u64,
    pub peak_hashes: Vec<ContentHash>,
    pub bagged_root: ContentHash,
}

impl MMRProfile {
    /// Calcula a hash do nó folha aplicando domain separation 0x00 (`AKG-MMR-v1`: `BLAKE3(0x00 || leaf)`).
    pub fn hash_leaf(data: &[u8]) -> ContentHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x00]); // Domain Separator para folhas
        hasher.update(data);
        ContentHash(*hasher.finalize().as_bytes())
    }

    /// Calcula o nó interno aplicando domain separation 0x01 (`AKG-MMR-v1`: `BLAKE3(0x01 || left || right)`).
    pub fn hash_parent(left: &ContentHash, right: &ContentHash) -> ContentHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x01]); // Domain Separator para nós internos
        hasher.update(&left.0);
        hasher.update(&right.0);
        ContentHash(*hasher.finalize().as_bytes())
    }

    /// Calcula o hash de ensacamento aplicando domain separation 0x02 (`AKG-MMR-v1`: `BLAKE3(0x02 || leaf_count_u64_le || right_acc || left_peak)`).
    pub fn bag_hash(
        leaf_count: u64,
        right_acc: &ContentHash,
        left_peak: &ContentHash,
    ) -> ContentHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x02]); // Domain Separator para bagging de picos
        hasher.update(&leaf_count.to_le_bytes());
        hasher.update(&right_acc.0);
        hasher.update(&left_peak.0);
        ContentHash(*hasher.finalize().as_bytes())
    }

    /// Realiza o ensacamento à direita (right-to-left bagging) conforme `AKG-MMR-v1`.
    /// - 0 picos -> `BLAKE3("")`
    /// - 1 pico -> retornado diretamente sem `bag_hash`
    /// - >1 picos -> dobramento da direita para a esquerda usando `bag_hash`
    pub fn bag_peaks(leaf_count: u64, peaks: &[ContentHash]) -> ContentHash {
        match peaks.len() {
            0 => ContentHash::blake3(b""),
            1 => peaks[0],
            _ => {
                let mut iter = peaks.iter().rev();
                let mut current = *iter.next().unwrap();

                for peak in iter {
                    current = Self::bag_hash(leaf_count, &current, peak);
                }

                current
            }
        }
    }
}

pub fn to_vec_canonical<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    canonical::to_vec(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmr_profile_empty_matches_blake3_empty() {
        let root = MMRProfile::bag_peaks(0, &[]);
        assert_eq!(root, ContentHash::blake3(b""));
    }

    #[test]
    fn mmr_profile_single_peak_returned_directly() {
        let mut leaf = [0u8; 32];
        leaf[31] = 1;
        let peak = MMRProfile::hash_leaf(&leaf);
        let root = MMRProfile::bag_peaks(1, &[peak]);
        assert_eq!(root, peak);
        assert_eq!(
            root.0,
            [
                0x60, 0x49, 0x9e, 0xb3, 0x80, 0xfe, 0xac, 0xa0, 0xc5, 0xb5, 0x38, 0x59, 0x82, 0xe2,
                0x0a, 0xbe, 0x3b, 0x4b, 0x3e, 0xf7, 0xff, 0x50, 0x37, 0xdf, 0xad, 0x34, 0x4b, 0x5f,
                0x8a, 0x80, 0x2c, 0x7b,
            ]
        );
    }

    #[test]
    fn mmr_profile_three_leaves_bags_right_to_left() {
        let make_leaf = |n: u8| {
            let mut leaf = [0u8; 32];
            leaf[31] = n;
            MMRProfile::hash_leaf(&leaf)
        };
        let p0 = MMRProfile::hash_parent(&make_leaf(1), &make_leaf(2));
        let p1 = make_leaf(3);
        let root = MMRProfile::bag_peaks(3, &[p0, p1]);
        assert_eq!(
            root.0,
            [
                0xec, 0x10, 0xfc, 0xf9, 0x46, 0x42, 0xcc, 0xc8, 0xa3, 0x4d, 0x4c, 0xf2, 0x02, 0x38,
                0xdf, 0x55, 0x2f, 0x64, 0x55, 0x13, 0xa0, 0xd0, 0xed, 0xeb, 0x9b, 0x5c, 0x22, 0x4d,
                0xbb, 0x9c, 0x0f, 0xa6,
            ]
        );
    }

    #[test]
    fn work_intent_serializes_binary_fields_as_major_type_2_and_roundtrips() {
        use crate::canonical::{self, CborValue};

        let target = ContentHash::blake3(b"target-artifact");
        let ctx_0 = ContentHash::blake3(b"ctx-0");
        let ctx_1 = ContentHash::blake3(b"ctx-1");
        let req_id = ContentHash::blake3(b"req-id");
        let params = vec![0xde, 0xad, 0xbe, 0xef];

        let intent = WorkIntent {
            requested_by: DID("did:arkhe:agent-1".into()),
            intent_type: "patch.verify".into(),
            target,
            parameters: params.clone(),
            context: vec![ctx_0, ctx_1],
            request_identity: req_id,
            created_at: 1_733_875_200,
        };

        let encoded = to_vec_canonical(&intent).expect("WorkIntent must serialize canonically");
        let decoded = canonical::decode(&encoded).expect("WorkIntent CBOR must decode strictly");

        // Re-encoding decoded value must yield bit-for-bit identical canonical bytes.
        let reencoded = canonical::encode(&decoded).expect("re-encode must succeed");
        assert_eq!(encoded, reencoded);

        let CborValue::Map(map) = decoded else {
            panic!("WorkIntent must encode as a CBOR map");
        };

        assert_eq!(
            map.get(&CborValue::Text("target".into())),
            Some(&CborValue::Bytes(target.0.to_vec()))
        );
        assert_eq!(
            map.get(&CborValue::Text("parameters".into())),
            Some(&CborValue::Bytes(params))
        );
        assert_eq!(
            map.get(&CborValue::Text("request_identity".into())),
            Some(&CborValue::Bytes(req_id.0.to_vec()))
        );
        assert_eq!(
            map.get(&CborValue::Text("context".into())),
            Some(&CborValue::Array(vec![
                CborValue::Bytes(ctx_0.0.to_vec()),
                CborValue::Bytes(ctx_1.0.to_vec()),
            ]))
        );

        let d1 = intent.intent_digest().expect("intent_digest");
        let d2 = intent.intent_digest().expect("intent_digest deterministic");
        assert_eq!(d1, d2);

        let op1 = intent.operation_id().expect("operation_id");
        let op2 = intent.operation_id().expect("operation_id deterministic");
        assert_eq!(op1, op2);
        assert_ne!(d1, op1);
    }

    #[test]
    fn to_vec_canonical_rejects_floats_without_panic() {
        #[derive(Serialize)]
        struct WithFloat {
            score: f64,
        }

        let err = to_vec_canonical(&WithFloat { score: 0.99 }).unwrap_err();
        assert_eq!(err, CanonicalError::ForbiddenType);
    }
}
