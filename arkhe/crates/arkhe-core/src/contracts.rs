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
    /// Calcula a hash do nó folha aplicando domain separation 0x00
    pub fn hash_leaf(index: u64, data: &[u8]) -> ContentHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x00]); // Domain Separator para folhas
        hasher.update(&index.to_le_bytes());
        hasher.update(data);
        ContentHash(*hasher.finalize().as_bytes())
    }

    /// Calcula o nó interno aplicando domain separation 0x01
    pub fn hash_parent(left: &ContentHash, right: &ContentHash) -> ContentHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x01]); // Domain Separator para nós internos
        hasher.update(&left.0);
        hasher.update(&right.0);
        ContentHash(*hasher.finalize().as_bytes())
    }

    /// Realiza o ensacamento à direita (right-to-left bagging) prefixado pelo tamanho total de folhas
    pub fn bag_peaks(leaf_count: u64, peaks: &[ContentHash]) -> ContentHash {
        if peaks.is_empty() {
            return ContentHash([0u8; 32]);
        }
        let mut iter = peaks.iter().rev();
        let mut current = *iter.next().unwrap();

        for peak in iter {
            current = Self::hash_parent(peak, &current);
        }

        // Prefixa o cálculo final com a contagem total de folhas para evitar ataques de extensão
        let mut final_hasher = blake3::Hasher::new();
        final_hasher.update(b"arkhe:mmr:bagged_root:v1");
        final_hasher.update(&leaf_count.to_le_bytes());
        final_hasher.update(&current.0);
        ContentHash(*final_hasher.finalize().as_bytes())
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
