use crate::evidence::{KeyVerificationError, SignerRole, TrustedKeyRegistry};
use arkhe_jules_core::{cbor, ContentHash, Timestamp, WorkerExecutionRecord};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;

pub const TRUST_ROOT_MANIFEST_DOMAIN: &str = "ARKHE/JULES/TRUST_ROOT/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRootKeyEntry {
    pub key_id: String,
    pub role: SignerRole,
    /// Hex-encoded 32-byte Ed25519 verifying key.
    pub verifying_key_hex: String,
    /// Optional KMS/HSM key version identifier for hardware-backed keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key_version: Option<String>,
}

/// Signed, versioned trust root manifest verified against a compiled or host-pinned root key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRootManifest {
    pub version: u64,
    pub issued_at: Timestamp,
    pub keys: Vec<TrustRootKeyEntry>,
    /// Mandatory non-zero content-hash pin for the semantic safety-plane classifier weights.
    pub pinned_model_weights_hash: ContentHash,
    /// Pin criptográfico opcional (obrigatório no bootstrap do daemon) para o `workload_id`
    /// do sidecar do plano de segurança.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_workload_id: Option<ContentHash>,
    /// Hex-encoded 64-byte Ed25519 signature by the pinned root key over `self.digest()`.
    pub signature_hex: String,
}

#[derive(Serialize)]
struct UnsignedTrustRootManifest<'a> {
    version: u64,
    issued_at: Timestamp,
    keys: &'a [TrustRootKeyEntry],
    pinned_model_weights_hash: &'a ContentHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pinned_workload_id: Option<&'a ContentHash>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TrustRootError {
    #[error("trust root manifest version must be >= 1")]
    InvalidVersion,
    #[error("trust root manifest contains no keys")]
    EmptyKeys,
    #[error("trust root manifest pinned_model_weights_hash must be non-zero")]
    ZeroPinnedModelWeightsHash,
    #[error("trust root manifest pinned_workload_id must be non-zero")]
    ZeroPinnedWorkloadId,
    #[error("trust root manifest must pin a non-zero pinned_workload_id")]
    MissingPinnedWorkloadId,
    #[error("duplicate key_id '{key_id}' in trust root manifest")]
    DuplicateKeyId { key_id: String },
    #[error("invalid hex encoding for {field}: {reason}")]
    InvalidHex { field: String, reason: String },
    #[error("invalid byte length for {field}: expected {expected}, got {actual}")]
    InvalidLength {
        field: String,
        expected: usize,
        actual: usize,
    },
    #[error("invalid Ed25519 verifying key for '{key_id}'")]
    InvalidVerifyingKey { key_id: String },
    #[error("trust root manifest signature verification failed")]
    InvalidManifestSignature,
    #[error("trust root manifest must register at least one SafetyPlane key")]
    MissingSafetyPlaneKey,
    #[error("trust root manifest must pin a non-zero pinned_model_weights_hash")]
    MissingPinnedModelWeightsHash,
    #[error("canonical encoding error: {0}")]
    CanonicalEncoding(String),
    #[error("trust root manifest JSON parse error: {0}")]
    Json(String),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum OfflineAuditError {
    #[error("trust root verification failed: {0}")]
    TrustRoot(#[from] TrustRootError),
    #[error("trust root digest mismatch: expected {expected}, computed {computed}")]
    TrustRootDigestMismatch {
        expected: ContentHash,
        computed: ContentHash,
    },
    #[error("worker record hash mismatch: declared {declared}, computed {computed}")]
    RecordHashMismatch {
        declared: ContentHash,
        computed: ContentHash,
    },
    #[error("worker record missing signature")]
    MissingSignature,
    #[error("worker record signature verification failed: {0:?}")]
    SignatureVerification(KeyVerificationError),
    #[error("KMS key version mismatch for '{key_id}': manifest has '{expected}', record claims '{actual}'")]
    KmsKeyVersionMismatch {
        key_id: String,
        expected: String,
        actual: String,
    },
}

fn decode_fixed_hex<const N: usize>(input: &str, field: &str) -> Result<[u8; N], TrustRootError> {
    let bytes = hex::decode(input).map_err(|e| TrustRootError::InvalidHex {
        field: field.to_string(),
        reason: e.to_string(),
    })?;
    if bytes.len() != N {
        return Err(TrustRootError::InvalidLength {
            field: field.to_string(),
            expected: N,
            actual: bytes.len(),
        });
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

impl TrustRootManifest {
    /// Computes the canonical domain-separated digest of the unsigned manifest body.
    pub fn digest(&self) -> Result<ContentHash, TrustRootError> {
        let unsigned = UnsignedTrustRootManifest {
            version: self.version,
            issued_at: self.issued_at,
            keys: &self.keys,
            pinned_model_weights_hash: &self.pinned_model_weights_hash,
            pinned_workload_id: self.pinned_workload_id.as_ref(),
        };
        let bytes = cbor::canonical(&unsigned)
            .map_err(|e| TrustRootError::CanonicalEncoding(e.to_string()))?;
        Ok(ContentHash::domain(TRUST_ROOT_MANIFEST_DOMAIN, &[&bytes]))
    }

    /// Creates and signs a new `TrustRootManifest` using the root signing key
    /// and a mandatory non-zero pinned safety classifier model weights hash.
    pub fn sign(
        version: u64,
        issued_at: Timestamp,
        keys: Vec<TrustRootKeyEntry>,
        pinned_model_weights_hash: ContentHash,
        root_signing_key: &SigningKey,
    ) -> Result<Self, TrustRootError> {
        Self::sign_with_model_weights_hash(
            version,
            issued_at,
            keys,
            pinned_model_weights_hash,
            root_signing_key,
        )
    }

    /// Creates and signs a new `TrustRootManifest` with a mandatory non-zero pinned
    /// safety classifier model weights content hash.
    pub fn sign_with_model_weights_hash(
        version: u64,
        issued_at: Timestamp,
        keys: Vec<TrustRootKeyEntry>,
        pinned_model_weights_hash: ContentHash,
        root_signing_key: &SigningKey,
    ) -> Result<Self, TrustRootError> {
        if pinned_model_weights_hash == ContentHash::ZERO {
            return Err(TrustRootError::ZeroPinnedModelWeightsHash);
        }
        let mut manifest = Self {
            version,
            issued_at,
            keys,
            pinned_model_weights_hash,
            pinned_workload_id: None,
            signature_hex: String::new(),
        };
        let digest = manifest.digest()?;
        let sig = root_signing_key.sign(digest.as_bytes());
        manifest.signature_hex = hex::encode(sig.to_bytes());
        Ok(manifest)
    }

    /// Cria e assina um novo `TrustRootManifest` fixando `pinned_model_weights_hash` e
    /// `pinned_workload_id` obrigatórios não-nulos (fail-closed para `ContentHash::ZERO`).
    pub fn sign_with_workload_id(
        version: u64,
        issued_at: Timestamp,
        keys: Vec<TrustRootKeyEntry>,
        pinned_model_weights_hash: ContentHash,
        pinned_workload_id: ContentHash,
        root_signing_key: &SigningKey,
    ) -> Result<Self, TrustRootError> {
        if pinned_model_weights_hash == ContentHash::ZERO {
            return Err(TrustRootError::ZeroPinnedModelWeightsHash);
        }
        if pinned_workload_id == ContentHash::ZERO {
            return Err(TrustRootError::ZeroPinnedWorkloadId);
        }
        let mut manifest = Self {
            version,
            issued_at,
            keys,
            pinned_model_weights_hash,
            pinned_workload_id: Some(pinned_workload_id),
            signature_hex: String::new(),
        };
        let digest = manifest.digest()?;
        let sig = root_signing_key.sign(digest.as_bytes());
        manifest.signature_hex = hex::encode(sig.to_bytes());
        Ok(manifest)
    }

    /// Retorna o `pinned_workload_id` não-nulo do manifesto ou falha fechado.
    pub fn require_pinned_workload_id(&self) -> Result<ContentHash, TrustRootError> {
        match self.pinned_workload_id {
            None => Err(TrustRootError::MissingPinnedWorkloadId),
            Some(wid) if wid == ContentHash::ZERO => Err(TrustRootError::ZeroPinnedWorkloadId),
            Some(wid) => Ok(wid),
        }
    }

    /// Parses a JSON-encoded `TrustRootManifest`.
    pub fn from_json_str(json: &str) -> Result<Self, TrustRootError> {
        serde_json::from_str(json).map_err(|e| TrustRootError::Json(e.to_string()))
    }

    /// Verifies the manifest signature against `pinned_root_key` and constructs
    /// a role-scoped `TrustedKeyRegistry` alongside the verified manifest digest.
    /// Fails closed on any structural or cryptographic error.
    pub fn verify_and_build_registry(
        &self,
        pinned_root_key: &VerifyingKey,
    ) -> Result<(TrustedKeyRegistry, ContentHash), TrustRootError> {
        if self.version == 0 {
            return Err(TrustRootError::InvalidVersion);
        }
        if self.keys.is_empty() {
            return Err(TrustRootError::EmptyKeys);
        }
        if self.pinned_model_weights_hash == ContentHash::ZERO {
            return Err(TrustRootError::ZeroPinnedModelWeightsHash);
        }

        let digest = self.digest()?;
        let sig_bytes = decode_fixed_hex::<64>(&self.signature_hex, "signature_hex")?;
        let signature = Signature::from_bytes(&sig_bytes);
        pinned_root_key
            .verify_strict(digest.as_bytes(), &signature)
            .map_err(|_| TrustRootError::InvalidManifestSignature)?;

        let mut seen = HashSet::with_capacity(self.keys.len());
        let mut registry = TrustedKeyRegistry::try_new(self.pinned_model_weights_hash)
            .map_err(|_| TrustRootError::ZeroPinnedModelWeightsHash)?;
        for entry in &self.keys {
            if !seen.insert(entry.key_id.as_str()) {
                return Err(TrustRootError::DuplicateKeyId {
                    key_id: entry.key_id.clone(),
                });
            }
            let vk_bytes = decode_fixed_hex::<32>(&entry.verifying_key_hex, "verifying_key_hex")?;
            let vk = VerifyingKey::from_bytes(&vk_bytes).map_err(|_| {
                TrustRootError::InvalidVerifyingKey {
                    key_id: entry.key_id.clone(),
                }
            })?;
            registry.register(entry.key_id.clone(), entry.role, vk);
        }

        if !registry.has_role(SignerRole::SafetyPlane) {
            return Err(TrustRootError::MissingSafetyPlaneKey);
        }

        Ok((registry, digest))
    }

    /// Returns the manifest entry for `key_id`, if present.
    pub fn entry_for(&self, key_id: &str) -> Option<&TrustRootKeyEntry> {
        self.keys.iter().find(|entry| entry.key_id == key_id)
    }
}

/// Independently verifies a `WorkerExecutionRecord` offline against a signed
/// `TrustRootManifest` and a host-pinned root verifying key without contacting the daemon.
pub fn verify_worker_record_offline(
    record: &WorkerExecutionRecord,
    manifest: &TrustRootManifest,
    pinned_root_key: &VerifyingKey,
    expected_trust_root_digest: &ContentHash,
    claimed_kms_key_version: Option<&str>,
) -> Result<(), OfflineAuditError> {
    let (registry, computed_trust_root_digest) =
        manifest.verify_and_build_registry(pinned_root_key)?;

    if &computed_trust_root_digest != expected_trust_root_digest {
        return Err(OfflineAuditError::TrustRootDigestMismatch {
            expected: *expected_trust_root_digest,
            computed: computed_trust_root_digest,
        });
    }

    let computed_record_hash =
        record
            .compute_hash()
            .map_err(|_| OfflineAuditError::RecordHashMismatch {
                declared: record.record_hash,
                computed: ContentHash::ZERO,
            })?;
    if computed_record_hash != record.record_hash {
        return Err(OfflineAuditError::RecordHashMismatch {
            declared: record.record_hash,
            computed: computed_record_hash,
        });
    }

    let sig_bytes = record
        .signature
        .as_deref()
        .ok_or(OfflineAuditError::MissingSignature)?;

    registry
        .verify_strict(
            &record.module_id,
            SignerRole::Worker,
            record.record_hash.as_bytes(),
            sig_bytes,
        )
        .map_err(OfflineAuditError::SignatureVerification)?;

    if let (Some(claimed), Some(entry)) = (
        claimed_kms_key_version,
        manifest.entry_for(&record.module_id),
    ) {
        if let Some(expected) = entry.kms_key_version.as_deref() {
            if expected != claimed {
                return Err(OfflineAuditError::KmsKeyVersionMismatch {
                    key_id: record.module_id.clone(),
                    expected: expected.to_string(),
                    actual: claimed.to_string(),
                });
            }
        }
    }

    Ok(())
}
