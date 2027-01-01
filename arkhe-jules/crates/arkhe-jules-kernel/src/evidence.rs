use arkhe_jules_core::{
    cbor, ArkheError, ContentHash, PqcCryptoError, PqcSignaturePolicy, PqcVerifyingKeyMaterial,
    SessionAttestationQuote, SignatureProfile, Timestamp, WorkerExecutionRecord,
    JULES_PQC_HYBRID_CONTEXT,
};
pub use arkhe_jules_core::{
    SafetyClearance, MAX_SAFETY_CLEARANCE_TTL_SECS, SAFETY_CLEARANCE_DOMAIN,
    SAFETY_CLEARANCE_HASH_DOMAIN,
};
pub use arkhe_jules_journal::{
    ContentAddressedEvidenceStore, EvidenceChainHead, EvidenceReceipt, EvidenceStoreError,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

pub const SAFETY_REJECTION_DOMAIN: &str = "ARKHE/JULES/SAFETY_REJECTION/v1";
pub const EVIDENCE_CONTENT_DOMAIN: &str = "ARKHE/JULES/EVIDENCE_CONTENT/v1";
pub const EVIDENCE_CHAIN_DOMAIN: &str = "ARKHE/JULES/EVIDENCE_CHAIN/v1";

/// Cryptographically signed rejection receipt issued by the semantic safety-plane sidecar
/// when a `WorkIntent` fails schema validation or semantic safety classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyRejectionReceipt {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub policy_digest: ContentHash,
    pub model_weights_hash: ContentHash,
    /// Identificador criptográfico do workload do sidecar atestado (binário + configuração).
    pub workload_id: ContentHash,
    pub reason: String,
    pub risk_score_bps: u32,
    pub issued_at: Timestamp,
    pub signer_key_id: String,
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct UnsignedSafetyRejection<'a> {
    operation_id: &'a ContentHash,
    parameters_digest: &'a ContentHash,
    policy_digest: &'a ContentHash,
    model_weights_hash: &'a ContentHash,
    workload_id: &'a ContentHash,
    reason: &'a str,
    risk_score_bps: u32,
    issued_at: Timestamp,
    signer_key_id: &'a str,
}

impl SafetyRejectionReceipt {
    pub fn signing_payload(&self) -> Result<ContentHash, ArkheError> {
        let unsigned = UnsignedSafetyRejection {
            operation_id: &self.operation_id,
            parameters_digest: &self.parameters_digest,
            policy_digest: &self.policy_digest,
            model_weights_hash: &self.model_weights_hash,
            workload_id: &self.workload_id,
            reason: &self.reason,
            risk_score_bps: self.risk_score_bps,
            issued_at: self.issued_at,
            signer_key_id: &self.signer_key_id,
        };
        let bytes = cbor::canonical(&unsigned)?;
        Ok(ContentHash::domain(SAFETY_REJECTION_DOMAIN, &[&bytes]))
    }
}

/// Deterministic store key for `Evidence::SafetyClearance`.
pub fn safety_clearance_evidence_hash(
    operation_id: &ContentHash,
    parameters_digest: &ContentHash,
    policy_digest: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        "ARKHE/JULES/SAFETY_CLEARANCE_REF/v1",
        &[
            operation_id.as_bytes(),
            parameters_digest.as_bytes(),
            policy_digest.as_bytes(),
        ],
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerAttestation {
    pub key_id: String,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    SafetyClearance(SafetyClearance),
}

fn sort_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: std::collections::BTreeMap<String, serde_json::Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), sort_json_value(v)))
                .collect();
            serde_json::Value::Object(sorted.into_iter().collect())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(sort_json_value).collect())
        }
        other => other.clone(),
    }
}

impl Evidence {
    /// Deterministic canonical serialization for content-addressed evidence storage.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ArkheError> {
        let value = serde_json::to_value(self)?;
        let sorted = sort_json_value(&value);
        Ok(serde_json::to_vec(&sorted)?)
    }

    /// Deserializes an `Evidence` record from canonical bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ArkheError> {
        Ok(serde_json::from_slice(bytes)?)
    }

    /// Domain-separated content hash over canonical evidence bytes.
    pub fn content_hash(&self) -> Result<ContentHash, ArkheError> {
        let bytes = self.canonical_bytes()?;
        Ok(ContentHash::domain(EVIDENCE_CONTENT_DOMAIN, &[&bytes]))
    }
}

/// Computes the cryptographic hash-chain link binding `(prev_chain_hash, lookup_key, content_hash)`.
pub fn evidence_chain_hash(
    prev_chain_hash: &ContentHash,
    lookup_key: &ContentHash,
    content_hash: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        EVIDENCE_CHAIN_DOMAIN,
        &[
            prev_chain_hash.as_bytes(),
            lookup_key.as_bytes(),
            content_hash.as_bytes(),
        ],
    )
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignerRole {
    Approver,
    Verifier,
    Worker,
    SafetyPlane,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    pub role: SignerRole,
    pub verifying_key: Option<VerifyingKey>,
    pub key_material: PqcVerifyingKeyMaterial,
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
    ClassicDowngradeRejected {
        key_id: String,
        profile: SignatureProfile,
    },
    PartialHybridSignature {
        key_id: String,
    },
    InvalidFips204Context {
        key_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("pinned_model_weights_hash must be non-zero")]
pub struct ZeroModelWeightsHashError;

#[derive(Debug, Clone)]
pub struct TrustedKeyRegistry {
    keys: HashMap<String, TrustedKey>,
    pinned_model_weights_hash: ContentHash,
    pinned_workload_id: Option<ContentHash>,
    pqc_policy: PqcSignaturePolicy,
}

impl TrustedKeyRegistry {
    /// Creates a new `TrustedKeyRegistry` pinned to a mandatory non-zero semantic
    /// safety-plane model weights hash.
    pub fn try_new(
        pinned_model_weights_hash: ContentHash,
    ) -> Result<Self, ZeroModelWeightsHashError> {
        if pinned_model_weights_hash == ContentHash::ZERO {
            return Err(ZeroModelWeightsHashError);
        }
        Ok(Self {
            keys: HashMap::new(),
            pinned_model_weights_hash,
            pinned_workload_id: None,
            pqc_policy: PqcSignaturePolicy::Transitional,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_zero_weights_hash_for_test() -> Self {
        Self {
            keys: HashMap::new(),
            pinned_model_weights_hash: ContentHash::ZERO,
            pinned_workload_id: None,
            pqc_policy: PqcSignaturePolicy::Transitional,
        }
    }

    /// Configura a política PQC (`Transitional` ou `PqcStrict` pós-2028) no registro.
    #[must_use]
    pub fn with_pqc_policy(mut self, policy: PqcSignaturePolicy) -> Self {
        self.pqc_policy = policy;
        self
    }

    /// Atualiza a política PQC (`Transitional` ou `PqcStrict` pós-2028) no registro.
    pub fn set_pqc_policy(&mut self, policy: PqcSignaturePolicy) {
        self.pqc_policy = policy;
    }

    /// Retorna a política PQC ativa no registro.
    #[must_use]
    pub fn pqc_policy(&self) -> PqcSignaturePolicy {
        self.pqc_policy
    }

    /// Fixa um `workload_id` esperado não-nulo para validação fail-closed no consumidor.
    pub fn set_pinned_workload_id(&mut self, workload_id: ContentHash) -> Result<(), ArkheError> {
        if workload_id == ContentHash::ZERO {
            return Err(ArkheError::InvalidInput(
                "pinned_workload_id must be non-zero".into(),
            ));
        }
        self.pinned_workload_id = Some(workload_id);
        Ok(())
    }

    /// Retorna o `workload_id` fixado no registro, se configurado.
    pub fn pinned_workload_id(&self) -> Option<ContentHash> {
        self.pinned_workload_id
    }

    pub fn set_pinned_model_weights_hash(
        &mut self,
        hash: ContentHash,
    ) -> Result<(), ZeroModelWeightsHashError> {
        if hash == ContentHash::ZERO {
            return Err(ZeroModelWeightsHashError);
        }
        self.pinned_model_weights_hash = hash;
        Ok(())
    }

    pub fn pinned_model_weights_hash(&self) -> ContentHash {
        self.pinned_model_weights_hash
    }

    pub fn register(
        &mut self,
        key_id: impl Into<String>,
        role: SignerRole,
        verifying_key: VerifyingKey,
    ) {
        self.register_pqc(
            key_id,
            role,
            PqcVerifyingKeyMaterial::ed25519_legacy(verifying_key),
        );
    }

    /// Registra uma chave confiável com perfil criptográfico explícito (`Ed25519Legacy`,
    /// `HybridEd25519MlDsa65` ou `MlDsa65`).
    pub fn register_pqc(
        &mut self,
        key_id: impl Into<String>,
        role: SignerRole,
        key_material: PqcVerifyingKeyMaterial,
    ) {
        let verifying_key = key_material.ed25519;
        self.keys.insert(
            key_id.into(),
            TrustedKey {
                role,
                verifying_key,
                key_material,
            },
        );
    }

    pub fn get(&self, key_id: &str) -> Option<&TrustedKey> {
        self.keys.get(key_id)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    pub fn has_role(&self, role: SignerRole) -> bool {
        self.keys.values().any(|k| k.role == role)
    }

    pub fn verify_strict(
        &self,
        key_id: &str,
        expected_role: SignerRole,
        message: &[u8],
        signature_bytes: &[u8],
    ) -> Result<(), KeyVerificationError> {
        self.verify_strict_with_context(
            key_id,
            expected_role,
            message,
            signature_bytes,
            JULES_PQC_HYBRID_CONTEXT,
        )
    }

    /// Verifica estritamente `signature_bytes` contra a chave registrada para `key_id` e
    /// `expected_role`, aplicando `self.pqc_policy` e separação de domínio `fips204_context`.
    pub fn verify_strict_with_context(
        &self,
        key_id: &str,
        expected_role: SignerRole,
        message: &[u8],
        signature_bytes: &[u8],
        fips204_context: &[u8],
    ) -> Result<(), KeyVerificationError> {
        if signature_bytes.is_empty() {
            return Err(KeyVerificationError::MissingSignature);
        }
        let trusted =
            self.keys
                .get(key_id)
                .ok_or_else(|| KeyVerificationError::UntrustedSigner {
                    key_id: key_id.to_string(),
                })?;
        if trusted.role != expected_role {
            return Err(KeyVerificationError::UnauthorizedRole {
                key_id: key_id.to_string(),
                expected: expected_role,
                actual: trusted.role,
            });
        }
        trusted
            .key_material
            .verify_bytes(message, signature_bytes, fips204_context, self.pqc_policy)
            .map_err(|err| match err {
                PqcCryptoError::ClassicDowngradeRejected { profile } => {
                    KeyVerificationError::ClassicDowngradeRejected {
                        key_id: key_id.to_string(),
                        profile,
                    }
                }
                PqcCryptoError::EmptyFips204Context => {
                    KeyVerificationError::InvalidFips204Context {
                        key_id: key_id.to_string(),
                    }
                }
                PqcCryptoError::MissingEd25519Signature
                | PqcCryptoError::MissingMlDsa65Signature => {
                    KeyVerificationError::PartialHybridSignature {
                        key_id: key_id.to_string(),
                    }
                }
                _ => KeyVerificationError::InvalidSignature {
                    key_id: key_id.to_string(),
                },
            })
    }
}

pub use arkhe_jules_journal::SqliteEvidenceStore;

pub trait EvidenceStore: Send + Sync {
    fn get(&self, hash: &ContentHash) -> Option<Evidence>;
}

impl<T: EvidenceStore + ?Sized> EvidenceStore for Arc<T> {
    fn get(&self, hash: &ContentHash) -> Option<Evidence> {
        (**self).get(hash)
    }
}

/// Persists a typed `Evidence` record into a SQLite `ContentAddressedEvidenceStore`.
pub fn put_evidence(
    store: &ContentAddressedEvidenceStore,
    lookup_key: ContentHash,
    evidence: &Evidence,
) -> Result<EvidenceReceipt, EvidenceStoreError> {
    let bytes = evidence
        .canonical_bytes()
        .map_err(|err| EvidenceStoreError::Serialization(err.to_string()))?;
    store.put_raw(lookup_key, &bytes)
}

impl EvidenceStore for ContentAddressedEvidenceStore {
    fn get(&self, hash: &ContentHash) -> Option<Evidence> {
        let bytes = self.get_raw(hash).ok()??;
        Evidence::from_canonical_bytes(&bytes).ok()
    }
}

/// Typed append-only persistence extension for `SqliteEvidenceStore`.
pub trait SqliteEvidenceStoreExt {
    fn insert_evidence(
        &self,
        hash: ContentHash,
        ev: &Evidence,
    ) -> Result<bool, arkhe_jules_journal::JournalError>;
}

impl SqliteEvidenceStoreExt for SqliteEvidenceStore {
    fn insert_evidence(
        &self,
        hash: ContentHash,
        ev: &Evidence,
    ) -> Result<bool, arkhe_jules_journal::JournalError> {
        let bytes = serde_json::to_vec(ev)?;
        self.insert_raw(&hash, &bytes)
    }
}

impl EvidenceStore for SqliteEvidenceStore {
    fn get(&self, hash: &ContentHash) -> Option<Evidence> {
        let raw = self.get_raw(hash).ok().flatten()?;
        serde_json::from_slice(&raw).ok()
    }
}

#[cfg(any(test, feature = "test-support"))]
pub struct InMemoryEvidenceStore {
    inner: std::sync::Mutex<HashMap<ContentHash, Evidence>>,
}

#[cfg(any(test, feature = "test-support"))]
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

#[cfg(any(test, feature = "test-support"))]
impl Default for InMemoryEvidenceStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl EvidenceStore for InMemoryEvidenceStore {
    fn get(&self, hash: &ContentHash) -> Option<Evidence> {
        self.inner.lock().unwrap().get(hash).cloned()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AttestationVerificationError {
    #[error("session attestation quote parse/metadata error: {0}")]
    InvalidQuote(#[from] ArkheError),
    #[error("session attestation quote signature verification failed: {0:?}")]
    KeyVerification(KeyVerificationError),
}

/// Parses and cryptographically verifies a `SessionAttestationQuote` against
/// `expected_session_name`, `expected_diff_digest`, `now`, and a `SignerRole::Verifier`
/// key in `TrustedKeyRegistry`.
pub fn verify_session_attestation_quote(
    quote: &SessionAttestationQuote,
    expected_session_name: &str,
    expected_diff_digest: ContentHash,
    keys: &TrustedKeyRegistry,
    now: Timestamp,
) -> Result<(), AttestationVerificationError> {
    quote.verify(
        expected_session_name,
        expected_diff_digest,
        now,
        |key_id, payload, sig| {
            keys.verify_strict(key_id, SignerRole::Verifier, payload, sig)
                .map_err(AttestationVerificationError::KeyVerification)
        },
    )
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

        let mut registry =
            TrustedKeyRegistry::try_new(ContentHash::hash(b"test-weights-v1")).unwrap();
        assert!(registry.is_empty());
        assert_eq!(
            TrustedKeyRegistry::try_new(ContentHash::ZERO).unwrap_err(),
            ZeroModelWeightsHashError
        );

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

    #[test]
    fn trusted_key_registry_rejects_zero_pinned_model_weights_hash() {
        assert_eq!(
            TrustedKeyRegistry::try_new(ContentHash::ZERO).unwrap_err(),
            ZeroModelWeightsHashError
        );
        let initial = ContentHash::hash(b"model-weights-v1");
        let mut registry = TrustedKeyRegistry::try_new(initial).unwrap();
        assert_eq!(registry.pinned_model_weights_hash(), initial);

        assert_eq!(
            registry.set_pinned_model_weights_hash(ContentHash::ZERO),
            Err(ZeroModelWeightsHashError)
        );
        assert_eq!(registry.pinned_model_weights_hash(), initial);

        let valid = ContentHash::hash(b"model-weights-v2");
        registry.set_pinned_model_weights_hash(valid).unwrap();
        assert_eq!(registry.pinned_model_weights_hash(), valid);
    }

    #[test]
    fn evidence_store_hash_chain_contract_detects_tampering_and_preserves_round_trip() {
        let op_id = ContentHash::hash(b"contract-op-1");
        let rec_hash_1 = ContentHash::hash(b"contract-rec-1");
        let rec_hash_2 = ContentHash::hash(b"contract-rec-2");

        let ev_approval = Evidence::Approval {
            record_hash: rec_hash_1,
            operation_id: op_id,
            approvals: vec![SignerAttestation {
                key_id: "approver-1".into(),
                signature: vec![0xAA; 64],
            }],
        };
        let ev_verification = Evidence::Verification {
            record_hash: rec_hash_2,
            operation_id: op_id,
            verified: true,
            signer_key_id: "verifier-1".into(),
            signature: vec![0xBB; 64],
        };

        // 1. Canonical serialization and content hashing must be deterministic and round-trip.
        let bytes_1 = ev_approval.canonical_bytes().unwrap();
        let bytes_1_repeat = ev_approval.canonical_bytes().unwrap();
        assert_eq!(bytes_1, bytes_1_repeat);
        assert_eq!(
            Evidence::from_canonical_bytes(&bytes_1)
                .unwrap()
                .canonical_bytes()
                .unwrap(),
            bytes_1
        );

        let content_1 = ev_approval.content_hash().unwrap();
        let content_2 = ev_verification.content_hash().unwrap();
        assert_ne!(content_1, content_2);

        // 2. Hash-chain contract binds genesis -> link1 -> link2.
        let link_1 = evidence_chain_hash(&ContentHash::ZERO, &rec_hash_1, &content_1);
        let link_2 = evidence_chain_hash(&link_1, &rec_hash_2, &content_2);
        assert_ne!(link_1, ContentHash::ZERO);
        assert_ne!(link_2, link_1);

        // Tampering with any payload byte or previous link must break downstream chain hashes.
        let mut tampered_approval = ev_approval.clone();
        if let Evidence::Approval { approvals, .. } = &mut tampered_approval {
            approvals[0].signature[0] ^= 0x01;
        }
        let tampered_content_1 = tampered_approval.content_hash().unwrap();
        assert_ne!(tampered_content_1, content_1);
        let tampered_link_1 =
            evidence_chain_hash(&ContentHash::ZERO, &rec_hash_1, &tampered_content_1);
        let tampered_link_2 = evidence_chain_hash(&tampered_link_1, &rec_hash_2, &content_2);
        assert_ne!(tampered_link_1, link_1);
        assert_ne!(tampered_link_2, link_2);

        // 3. EvidenceStore lookup contract preserves exact evidence payloads.
        let store = InMemoryEvidenceStore::new();
        store.insert(rec_hash_1, ev_approval.clone());
        store.insert(rec_hash_2, ev_verification.clone());
        assert_eq!(
            store.get(&rec_hash_1).unwrap().canonical_bytes().unwrap(),
            bytes_1
        );
        assert_eq!(
            store.get(&rec_hash_2).unwrap().canonical_bytes().unwrap(),
            ev_verification.canonical_bytes().unwrap()
        );
        assert!(store.get(&ContentHash::hash(b"missing")).is_none());
    }

    #[test]
    fn sqlite_evidence_store_durability_and_append_only_contract() {
        let db_path = std::env::temp_dir().join(format!(
            "arkhe-jules-evidence-contract-{}-{}.db",
            std::process::id(),
            Timestamp::now().0
        ));
        let _ = std::fs::remove_file(&db_path);

        let op_id = ContentHash::hash(b"contract-op-1");
        let approval_hash = ContentHash::hash(b"contract-approval-1");
        let approval_ev = Evidence::Approval {
            record_hash: approval_hash,
            operation_id: op_id,
            approvals: vec![SignerAttestation {
                key_id: "approver-1".into(),
                signature: vec![0xAB; 64],
            }],
        };

        // Write evidence in first process instance
        {
            let store = SqliteEvidenceStore::open(&db_path).expect("open sqlite evidence store");
            assert!(store
                .insert_evidence(approval_hash, &approval_ev)
                .expect("insert approval evidence"));
            // Idempotent re-insert returns false and preserves original record
            let replacement = Evidence::Approval {
                record_hash: approval_hash,
                operation_id: op_id,
                approvals: vec![SignerAttestation {
                    key_id: "attacker-1".into(),
                    signature: vec![0xCD; 64],
                }],
            };
            assert!(!store
                .insert_evidence(approval_hash, &replacement)
                .expect("idempotent re-insert"));
            match store.get(&approval_hash) {
                Some(Evidence::Approval {
                    record_hash,
                    operation_id,
                    approvals,
                }) => {
                    assert_eq!(record_hash, approval_hash);
                    assert_eq!(operation_id, op_id);
                    assert_eq!(approvals.len(), 1);
                    assert_eq!(approvals[0].key_id, "approver-1");
                }
                other => panic!("expected original Approval evidence, got {other:?}"),
            }
        }

        // Reopen in fresh instance (simulating daemon restart) -> evidence persists verbatim
        {
            let reopened =
                SqliteEvidenceStore::open(&db_path).expect("reopen sqlite evidence store");
            match reopened.get(&approval_hash) {
                Some(Evidence::Approval {
                    record_hash,
                    operation_id,
                    approvals,
                }) => {
                    assert_eq!(record_hash, approval_hash);
                    assert_eq!(operation_id, op_id);
                    assert_eq!(approvals.len(), 1);
                    assert_eq!(approvals[0].key_id, "approver-1");
                }
                other => panic!("expected persisted Approval evidence after reopen, got {other:?}"),
            }
            assert!(reopened.get(&ContentHash::hash(b"missing")).is_none());

            // Corrupted payload fails closed returning None
            let corrupt_hash = ContentHash::hash(b"corrupt-evidence");
            assert!(reopened
                .insert_raw(&corrupt_hash, b"{not valid json")
                .expect("insert raw corrupt bytes"));
            assert!(reopened.get(&corrupt_hash).is_none());
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
