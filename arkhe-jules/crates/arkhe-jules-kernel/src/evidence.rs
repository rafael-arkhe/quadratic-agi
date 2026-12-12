use arkhe_jules_core::{ContentHash, WorkerExecutionRecord};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerAttestation {
    pub key_id: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum Evidence {
    WorkerExecution(WorkerExecutionRecord),
    Verification {
        record_hash: ContentHash,
        operation_id: ContentHash,
        verified: bool,
        signer_key_id: String,
        signature: Vec<u8>,
    },
    Approval {
        record_hash: ContentHash,
        operation_id: ContentHash,
        approvals: Vec<SignerAttestation>,
    },
}

/// Canonical domain-separated signing payload for `Evidence::Verification`.
pub fn verification_signing_payload(
    record_hash: &ContentHash,
    operation_id: &ContentHash,
    verified: bool,
) -> ContentHash {
    let verified_byte = [u8::from(verified)];
    ContentHash::domain(
        "ARKHE/JULES/VERIFICATION/v1",
        &[
            record_hash.as_bytes(),
            operation_id.as_bytes(),
            &verified_byte,
        ],
    )
}

/// Canonical domain-separated signing payload for `Evidence::Approval`.
pub fn approval_signing_payload(
    record_hash: &ContentHash,
    operation_id: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        "ARKHE/JULES/APPROVAL/SIG/v1",
        &[record_hash.as_bytes(), operation_id.as_bytes()],
    )
}

/// Explicit cryptographic signer role enforced by `TrustedKeyRegistry` and `ContainmentGate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignerRole {
    Approver,
    Verifier,
    Worker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKeyEntry {
    pub role: SignerRole,
    pub verifying_key: VerifyingKey,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyVerificationError {
    MissingSignature,
    UntrustedSigner {
        key_id: String,
    },
    UnauthorizedRole {
        key_id: String,
        expected: SignerRole,
        actual: SignerRole,
    },
    InvalidSignature {
        key_id: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct TrustedKeyRegistry {
    keys: HashMap<String, TrustedKeyEntry>,
}

impl TrustedKeyRegistry {
    pub fn new() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }

    pub fn register(
        &mut self,
        key_id: impl Into<String>,
        role: SignerRole,
        verifying_key: VerifyingKey,
    ) {
        self.keys.insert(
            key_id.into(),
            TrustedKeyEntry {
                role,
                verifying_key,
            },
        );
    }

    pub fn get(&self, key_id: &str) -> Option<&TrustedKeyEntry> {
        self.keys.get(key_id)
    }

    pub fn verifying_key(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.keys.get(key_id).map(|entry| &entry.verifying_key)
    }

    pub fn role_of(&self, key_id: &str) -> Option<SignerRole> {
        self.keys.get(key_id).map(|entry| entry.role)
    }

    pub fn verify_strict(
        &self,
        key_id: &str,
        expected_role: SignerRole,
        message: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), KeyVerificationError> {
        if signature_bytes.is_empty() {
            return Err(KeyVerificationError::MissingSignature);
        }
        let entry = self
            .keys
            .get(key_id)
            .ok_or_else(|| KeyVerificationError::UntrustedSigner {
                key_id: key_id.to_string(),
            })?;
        if entry.role != expected_role {
            return Err(KeyVerificationError::UnauthorizedRole {
                key_id: key_id.to_string(),
                expected: expected_role,
                actual: entry.role,
            });
        }
        let sig_array: [u8; 64] =
            signature_bytes
                .try_into()
                .map_err(|_| KeyVerificationError::InvalidSignature {
                    key_id: key_id.to_string(),
                })?;
        let signature = Signature::from_bytes(&sig_array);
        entry
            .verifying_key
            .verify_strict(message, &signature)
            .map_err(|_| KeyVerificationError::InvalidSignature {
                key_id: key_id.to_string(),
            })
    }
}

pub trait EvidenceStore: Send + Sync {
    fn get(&self, hash: &ContentHash) -> Option<Evidence>;
}

impl<T: EvidenceStore + ?Sized> EvidenceStore for Arc<T> {
    fn get(&self, hash: &ContentHash) -> Option<Evidence> {
        (**self).get(hash)
    }
}

pub struct InMemoryEvidenceStore {
    inner: std::sync::Mutex<HashMap<ContentHash, Evidence>>,
}

impl InMemoryEvidenceStore {
    pub fn new() -> Self {
        Self {
            inner: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub fn insert(&self, hash: ContentHash, ev: Evidence) {
        self.inner.lock().unwrap().insert(hash, ev);
    }
}

impl Default for InMemoryEvidenceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceStore for InMemoryEvidenceStore {
    fn get(&self, hash: &ContentHash) -> Option<Evidence> {
        self.inner.lock().unwrap().get(hash).cloned()
    }
}
