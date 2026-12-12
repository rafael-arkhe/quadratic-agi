use arkhe_jules_core::{cbor, ContentHash, Timestamp, WorkerExecutionRecord};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const JULES_MODULE_ID: &str = "jules-adapter-v1";
pub const JULES_MODULE_VERSION: &str = "0.1.0";

/// Error returned when delegating worker record signing to an external KMS/HSM backend.
#[derive(Debug, Error)]
pub enum WorkerSignerError {
    #[error("KMS backend unreachable: {0}")]
    BackendUnreachable(String),
    #[error("KMS signing failed: {0}")]
    SigningFailed(String),
    #[error("invalid public key returned by KMS: {0}")]
    InvalidPublicKey(String),
    #[error("invalid signature returned by KMS: {0}")]
    InvalidSignature(String),
    #[error("worker record canonicalization error: {0}")]
    Core(#[from] arkhe_jules_core::ArkheError),
}

/// Signature payload returned by an external KMS/HSM signer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDigest {
    pub signature: Vec<u8>,
    pub key_version: String,
}

/// Signed `WorkerExecutionRecord` paired with the KMS key version used for signing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedWorkerExecutionRecord {
    pub record: WorkerExecutionRecord,
    pub kms_key_version: String,
}

/// Asynchronous external KMS/HSM signing interface for `WorkerExecutionRecord` payloads.
/// Implementations must never expose raw worker private keys to untrusted callers.
#[async_trait]
pub trait WorkerSigner: Send + Sync {
    /// Returns the KMS/HSM key version identifier associated with this signer.
    fn key_version(&self) -> &str;

    /// Fetches the Ed25519 verifying key published by the KMS/HSM backend.
    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError>;

    /// Signs a canonical digest using the remote KMS/HSM key.
    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JulesTestResult {
    pub command: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

impl From<arkhe_jules_client::activity::TestResult> for JulesTestResult {
    fn from(t: arkhe_jules_client::activity::TestResult) -> Self {
        Self {
            command: t.command,
            stdout: t.stdout,
            stderr: t.stderr,
            exit_code: t.exit_code,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JulesWorkerRecord {
    pub session_id: String,
    pub plan_digest: ContentHash,
    pub diff_digest: ContentHash,
    pub test_results_digest: ContentHash,
    pub vm_attestation_digest: ContentHash,
    pub completed_at: Timestamp,
    pub record_hash: ContentHash,
}

#[derive(Serialize)]
struct Unsigned<'a> {
    session_id: &'a str,
    plan_digest: &'a ContentHash,
    diff_digest: &'a ContentHash,
    test_results_digest: &'a ContentHash,
    vm_attestation_digest: &'a ContentHash,
    completed_at: Timestamp,
    operation_id: &'a ContentHash, // NEW — known before dispatch
}

impl JulesWorkerRecord {
    pub fn from_session(
        session_id: String,
        plan: &serde_json::Value,
        diff: &str,
        tests: &[JulesTestResult],
        vm_attestation: &str,
        completed_at: Timestamp,
        operation_id: ContentHash, // NEW — known before dispatch
    ) -> Result<Self, arkhe_jules_core::ArkheError> {
        let plan_digest = ContentHash::hash(&serde_json::to_vec(plan).unwrap_or_default());
        let diff_digest = ContentHash::hash(diff.as_bytes());
        let test_digest = ContentHash::hash(&serde_json::to_vec(tests).unwrap_or_default());
        let vm_digest = ContentHash::hash(vm_attestation.as_bytes());

        let unsigned = Unsigned {
            session_id: &session_id,
            plan_digest: &plan_digest,
            diff_digest: &diff_digest,
            test_results_digest: &test_digest,
            vm_attestation_digest: &vm_digest,
            completed_at,
            operation_id: &operation_id,
        };
        let cbor_bytes = cbor::canonical(&unsigned)?;
        let record_hash = ContentHash::hash(&cbor_bytes);

        Ok(Self {
            session_id,
            plan_digest,
            diff_digest,
            test_results_digest: test_digest,
            vm_attestation_digest: vm_digest,
            completed_at,
            record_hash,
        })
    }

    /// Finalizes and signs a `WorkerExecutionRecord` by delegating signing to an external
    /// `WorkerSigner` (KMS/HSM backend). Fails closed if signing fails or returns a malformed
    /// Ed25519 signature.
    pub async fn as_worker_execution_record(
        &self,
        operation_id: ContentHash,
        tests: &[JulesTestResult],
        signer: &dyn WorkerSigner,
    ) -> Result<SignedWorkerExecutionRecord, WorkerSignerError> {
        let self_check = if tests.is_empty() {
            arkhe_jules_core::SelfCheckResult::Skipped
        } else if tests.iter().all(|t| t.exit_code == 0) {
            arkhe_jules_core::SelfCheckResult::Pass
        } else {
            arkhe_jules_core::SelfCheckResult::Fail
        };

        let mut wer = WorkerExecutionRecord {
            prev_hash: None,
            module_id: JULES_MODULE_ID.into(),
            module_version: JULES_MODULE_VERSION.into(),
            operation: arkhe_jules_core::CognitiveOperation::Decide,
            inputs: vec![operation_id, self.plan_digest, self.diff_digest],
            output: self.record_hash,
            self_check,
            completed_at: self.completed_at,
            signature: None,
            record_hash: ContentHash::ZERO,
        }
        .finalized()?;

        let signed = signer.sign_digest(wer.record_hash.as_bytes()).await?;
        if signed.signature.len() != 64 {
            return Err(WorkerSignerError::InvalidSignature(format!(
                "expected 64-byte Ed25519 signature, got {} bytes",
                signed.signature.len()
            )));
        }
        wer.signature = Some(signed.signature);

        Ok(SignedWorkerExecutionRecord {
            record: wer,
            kms_key_version: signed.key_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Signer, SigningKey};

    struct TestKmsSigner {
        key: SigningKey,
        version: String,
        fail_unreachable: bool,
        corrupt_signature_len: bool,
    }

    #[async_trait]
    impl WorkerSigner for TestKmsSigner {
        fn key_version(&self) -> &str {
            &self.version
        }

        async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
            if self.fail_unreachable {
                return Err(WorkerSignerError::BackendUnreachable(
                    "mock KMS offline".into(),
                ));
            }
            Ok(self.key.verifying_key())
        }

        async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
            if self.fail_unreachable {
                return Err(WorkerSignerError::BackendUnreachable(
                    "mock KMS offline".into(),
                ));
            }
            if self.corrupt_signature_len {
                return Ok(SignedDigest {
                    signature: vec![0xAB; 12],
                    key_version: self.version.clone(),
                });
            }
            let sig = self.key.sign(digest);
            Ok(SignedDigest {
                signature: sig.to_bytes().to_vec(),
                key_version: self.version.clone(),
            })
        }
    }

    #[tokio::test]
    async fn worker_record_delegates_signing_to_async_kms_signer() {
        let op_id = ContentHash::hash(b"op-kms");
        let tests = vec![JulesTestResult {
            command: "cargo test".into(),
            stdout: "ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }];
        let record = JulesWorkerRecord::from_session(
            "sessions/kms-1".into(),
            &serde_json::json!({"step": "plan"}),
            "diff --git a/a.rs b/a.rs",
            &tests,
            "vm-attestation",
            Timestamp::from_secs(1_700_000_000),
            op_id,
        )
        .unwrap();

        let signer = TestKmsSigner {
            key: SigningKey::from_bytes(&[11u8; 32]),
            version: "kms/worker/v1".into(),
            fail_unreachable: false,
            corrupt_signature_len: false,
        };

        let signed = record
            .as_worker_execution_record(op_id, &tests, &signer)
            .await
            .unwrap();
        assert_eq!(signed.kms_key_version, "kms/worker/v1");
        let sig_bytes: [u8; 64] = signed
            .record
            .signature
            .as_deref()
            .unwrap()
            .try_into()
            .unwrap();
        let vk = signer.verifying_key().await.unwrap();
        vk.verify_strict(
            signed.record.record_hash.as_bytes(),
            &Signature::from_bytes(&sig_bytes),
        )
        .unwrap();

        // Unreachable KMS fails closed.
        let offline = TestKmsSigner {
            key: SigningKey::from_bytes(&[11u8; 32]),
            version: "kms/worker/v1".into(),
            fail_unreachable: true,
            corrupt_signature_len: false,
        };
        assert!(matches!(
            record
                .as_worker_execution_record(op_id, &tests, &offline)
                .await,
            Err(WorkerSignerError::BackendUnreachable(_))
        ));

        // Malformed KMS signature fails closed.
        let malformed = TestKmsSigner {
            key: SigningKey::from_bytes(&[11u8; 32]),
            version: "kms/worker/v1".into(),
            fail_unreachable: false,
            corrupt_signature_len: true,
        };
        assert!(matches!(
            record
                .as_worker_execution_record(op_id, &tests, &malformed)
                .await,
            Err(WorkerSignerError::InvalidSignature(_))
        ));
    }
}
