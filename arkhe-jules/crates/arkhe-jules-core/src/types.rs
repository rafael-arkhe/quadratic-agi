use crate::cbor;
use crate::error::ArkheError;
use crate::hash::ContentHash;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const SAFETY_CLEARANCE_DOMAIN: &str = "ARKHE/JULES/SAFETY_CLEARANCE/v2";
pub const SAFETY_CLEARANCE_HASH_DOMAIN: &str = "ARKHE/JULES/SAFETY_CLEARANCE_HASH/v1";
pub const MAX_SAFETY_CLEARANCE_TTL_SECS: i64 = 300;

/// Fase do `ContainmentGate` vinculada criptograficamente a cada `SafetyClearance` v2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GatePhase {
    PreDispatch,
    PostExecution,
    Promotion,
}

/// Token de liberação assinado em Ed25519 e de curta duração emitido pelo sidecar isolado
/// do plano de segurança semântico para `(operation_id, parameters_digest, policy_digest, phase)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyClearance {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub policy_digest: ContentHash,
    pub model_weights_hash: ContentHash,
    /// Identificador criptográfico do workload do sidecar atestado (binário + configuração).
    pub workload_id: ContentHash,
    pub phase: GatePhase,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub signer_key_id: String,
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct UnsignedSafetyClearance<'a> {
    operation_id: &'a ContentHash,
    parameters_digest: &'a ContentHash,
    policy_digest: &'a ContentHash,
    model_weights_hash: &'a ContentHash,
    workload_id: &'a ContentHash,
    phase: GatePhase,
    issued_at: Timestamp,
    expires_at: Timestamp,
    signer_key_id: &'a str,
}

impl SafetyClearance {
    pub fn signing_payload(&self) -> Result<ContentHash, ArkheError> {
        let unsigned = UnsignedSafetyClearance {
            operation_id: &self.operation_id,
            parameters_digest: &self.parameters_digest,
            policy_digest: &self.policy_digest,
            model_weights_hash: &self.model_weights_hash,
            workload_id: &self.workload_id,
            phase: self.phase,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
            signer_key_id: &self.signer_key_id,
        };
        let bytes = cbor::canonical(&unsigned)?;
        Ok(ContentHash::domain(SAFETY_CLEARANCE_DOMAIN, &[&bytes]))
    }

    pub fn content_hash(&self) -> Result<ContentHash, ArkheError> {
        let bytes = cbor::canonical(self)?;
        Ok(ContentHash::domain(SAFETY_CLEARANCE_HASH_DOMAIN, &[&bytes]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Did(pub String);

impl Did {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Opaque nonce provided by the caller, stable across retries of the same logical operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestIdentity(pub ContentHash);

impl RequestIdentity {
    pub fn new(idempotency_key: &[u8]) -> Self {
        Self(ContentHash::hash(idempotency_key))
    }
}

/// Timestamp in seconds since Unix epoch. Sourced from external origin, never from local clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(pub i64);

impl Timestamp {
    pub fn now() -> Self {
        // Legitimate use only in POC/test. In production, sourced from transparency log.
        Self(chrono::Utc::now().timestamp())
    }
    pub fn from_secs(s: i64) -> Self {
        Self(s)
    }
}
