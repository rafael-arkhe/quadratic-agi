use crate::canonical::{canonicalize, CborValue};
use serde::{Deserialize, Serialize};

/// Identificador de Conteúdo criptográfico de 32 bytes (BLAKE3)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContentHash(pub [u8; 32]);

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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkIntent {
    pub requested_by: DID,
    pub intent_type: String,
    pub target: ContentHash,
    pub parameters: Vec<u8>,
    pub context: Vec<ContentHash>,
    pub request_identity: ContentHash,
    pub created_at: u64,
}

impl WorkIntent {
    /// Calcula o digest canônico da intenção usando BLAKE3 sobre AKG-CBOR-v1
    pub fn intent_digest(&self) -> ContentHash {
        let canonical_bytes =
            to_vec_canonical(self).expect("Falha ao serializar WorkIntent em AKG-CBOR-v1");
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe:intent:v1");
        hasher.update(&canonical_bytes);
        ContentHash(*hasher.finalize().as_bytes())
    }

    /// Deriva o OperationId para garantia de idempotência via serialização CBOR canônica do tipo de intenção
    pub fn operation_id(&self) -> ContentHash {
        let intent_type_cbor = to_vec_canonical(&self.intent_type)
            .expect("Falha ao serializar intent_type em AKG-CBOR-v1");
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe:operation:v1");
        hasher.update(&intent_type_cbor);
        hasher.update(self.target.0.as_slice());
        hasher.update(self.request_identity.0.as_slice());
        ContentHash(*hasher.finalize().as_bytes())
    }
}

/// Registro Causal de Execução de Worker para o WormGraph
#[derive(Debug, Clone, Serialize, Deserialize)]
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

pub fn to_vec_canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let json_bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;

    // Simplistic translation from json to CborValue to be canonicalized
    // In a full implementation, `arkhe_cbor` would be provided directly
    // This provides a fallback that utilizes `crate::canonical::canonicalize` which guarantees AKG-CBOR-v1 determinism.
    fn json_to_cbor(val: serde_json::Value) -> Result<CborValue, String> {
        match val {
            serde_json::Value::Null => Ok(CborValue::Null),
            serde_json::Value::Bool(b) => Ok(CborValue::Bool(b)),
            serde_json::Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    Ok(CborValue::Unsigned(u))
                } else if let Some(i) = n.as_i64() {
                    Ok(CborValue::Negative(i))
                } else {
                    Err("Floats not allowed in AKG-CBOR-v1".to_string())
                }
            }
            serde_json::Value::String(s) => Ok(CborValue::Text(s)),
            serde_json::Value::Array(arr) => {
                let mut out = Vec::new();
                for v in arr {
                    out.push(json_to_cbor(v)?);
                }
                Ok(CborValue::Array(out))
            }
            serde_json::Value::Object(obj) => {
                let mut map = std::collections::BTreeMap::new();
                for (k, v) in obj {
                    map.insert(CborValue::Text(k), json_to_cbor(v)?);
                }
                Ok(CborValue::Map(map))
            }
        }
    }

    let json_val: serde_json::Value =
        serde_json::from_slice(&json_bytes).map_err(|e| e.to_string())?;
    let cbor_val = json_to_cbor(json_val)?;

    Ok(canonicalize(&cbor_val))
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
}
