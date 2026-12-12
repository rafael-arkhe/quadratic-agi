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

pub type TrustedKey = TrustedKeyEntry;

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

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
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

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn trusted_key_registry_enforces_signer_roles() {
        let approver_key = SigningKey::from_bytes(&[11u8; 32]);
        let verifier_key = SigningKey::from_bytes(&[22u8; 32]);
        let worker_key = SigningKey::from_bytes(&[33u8; 32]);

        let mut registry = TrustedKeyRegistry::new();
        assert!(registry.is_empty());

        registry.register(
            "approver-1",
            SignerRole::Approver,
            approver_key.verifying_key(),
        );
        registry.register(
            "verifier-1",
            SignerRole::Verifier,
            verifier_key.verifying_key(),
        );
        registry.register("worker-1", SignerRole::Worker, worker_key.verifying_key());
        assert_eq!(registry.len(), 3);
        assert_eq!(
            registry.get("approver-1").unwrap().role,
            SignerRole::Approver
        );
        assert_eq!(
            registry.get("verifier-1").unwrap().role,
            SignerRole::Verifier
        );
        assert_eq!(registry.get("worker-1").unwrap().role, SignerRole::Worker);

        let msg = b"canonical-payload";
        let approver_sig = approver_key.sign(msg).to_bytes();
        let verifier_sig = verifier_key.sign(msg).to_bytes();
        let worker_sig = worker_key.sign(msg).to_bytes();

        assert!(registry
            .verify_strict("approver-1", SignerRole::Approver, msg, &approver_sig)
            .is_ok());
        assert!(registry
            .verify_strict("verifier-1", SignerRole::Verifier, msg, &verifier_sig)
            .is_ok());
        assert!(registry
            .verify_strict("worker-1", SignerRole::Worker, msg, &worker_sig)
            .is_ok());

        // Cross-role signatures must be rejected with UnauthorizedRole
        assert_eq!(
            registry.verify_strict("worker-1", SignerRole::Approver, msg, &worker_sig),
            Err(KeyVerificationError::UnauthorizedRole {
                key_id: "worker-1".into(),
                expected: SignerRole::Approver,
                actual: SignerRole::Worker,
            })
        );
        assert_eq!(
            registry.verify_strict("approver-1", SignerRole::Verifier, msg, &approver_sig),
            Err(KeyVerificationError::UnauthorizedRole {
                key_id: "approver-1".into(),
                expected: SignerRole::Verifier,
                actual: SignerRole::Approver,
            })
        );
        assert_eq!(
            registry.verify_strict("verifier-1", SignerRole::Worker, msg, &verifier_sig),
            Err(KeyVerificationError::UnauthorizedRole {
                key_id: "verifier-1".into(),
                expected: SignerRole::Worker,
                actual: SignerRole::Verifier,
            })
        );
    }
}
