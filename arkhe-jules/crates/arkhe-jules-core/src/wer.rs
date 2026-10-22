use crate::cbor;
use crate::hash::ContentHash;
use crate::types::Timestamp;
use serde::{Deserialize, Serialize};

pub const DOMAIN_WER: &[u8; 12] = b"AKG:WER:v1\0\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CognitiveOperation {
    Decide,
    Verify,
    Perceive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelfCheckResult {
    Pass,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerExecutionRecord {
    pub prev_hash: Option<ContentHash>,
    pub module_id: String,
    pub module_version: String,
    pub operation: CognitiveOperation,
    pub inputs: Vec<ContentHash>,
    pub output: ContentHash,
    pub self_check: SelfCheckResult,
    pub completed_at: Timestamp,
    // Note: `signature` and `record_hash` are excluded from the preimage.
    pub signature: Option<Vec<u8>>,
    pub record_hash: ContentHash,
}

#[derive(Serialize)]
struct WerUnsigned<'a> {
    prev_hash: Option<&'a ContentHash>,
    module_id: &'a str,
    module_version: &'a str,
    operation: &'a CognitiveOperation,
    inputs: &'a [ContentHash],
    output: &'a ContentHash,
    self_check: &'a SelfCheckResult,
    completed_at: Timestamp,
}

impl WorkerExecutionRecord {
    pub fn compute_hash(&self) -> Result<ContentHash, crate::error::ArkheError> {
        let unsigned = WerUnsigned {
            prev_hash: self.prev_hash.as_ref(),
            module_id: &self.module_id,
            module_version: &self.module_version,
            operation: &self.operation,
            inputs: &self.inputs,
            output: &self.output,
            self_check: &self.self_check,
            completed_at: self.completed_at,
        };
        let cbor = cbor::canonical(&unsigned)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_WER);
        hasher.update(&cbor);
        Ok(ContentHash(*hasher.finalize().as_bytes()))
    }

    pub fn finalized(mut self) -> Result<Self, crate::error::ArkheError> {
        self.record_hash = self.compute_hash()?;
        Ok(self)
    }
}
