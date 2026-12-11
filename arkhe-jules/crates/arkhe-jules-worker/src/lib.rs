use arkhe_jules_core::{cbor, ContentHash, Timestamp, WorkerExecutionRecord};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};

pub const JULES_MODULE_ID: &str = "jules-adapter-v1";
pub const JULES_MODULE_VERSION: &str = "0.1.0";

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

    pub fn as_worker_execution_record(
        &self,
        operation_id: ContentHash,
        tests: &[JulesTestResult],
        signing_key: &SigningKey,
    ) -> Result<WorkerExecutionRecord, arkhe_jules_core::ArkheError> {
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
        let sig = signing_key.sign(wer.record_hash.as_bytes());
        wer.signature = Some(sig.to_bytes().to_vec());
        Ok(wer)
    }
}
