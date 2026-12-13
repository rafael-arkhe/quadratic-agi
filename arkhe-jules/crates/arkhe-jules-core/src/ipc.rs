use crate::hash::ContentHash;
use crate::wer::WorkerExecutionRecord;
use serde::{Deserialize, Serialize};

/// Maximum allowed IPC message frame size in bytes (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Default restricted Unix domain socket path for `arkhe-jules-daemon`.
pub const DEFAULT_DAEMON_SOCKET_PATH: &str = "/run/arkhe-jules/daemon.sock";

/// Approval attestation submitted by an untrusted CLI caller.
/// Note: Public keys are NEVER accepted from callers; the daemon resolves
/// `key_id` exclusively against its verified `TrustRootManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalSubmission {
    pub key_id: String,
    pub signature_hex: String,
}

/// Session execution request sent from the thin CLI to `arkhe-jules-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunSessionRequest {
    pub repo: String,
    pub branch: String,
    pub prompt: String,
    #[serde(default)]
    pub approvals: Vec<ApprovalSubmission>,
}

/// Top-level IPC request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonRequest {
    RunSession(RunSessionRequest),
    Health,
    Reconcile,
}

/// Structured outcome for a single operation evaluated during reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReconcileOutcome {
    Completed {
        operation_id: String,
        session_name: String,
    },
    AwaitingReview {
        operation_id: String,
        session_name: String,
    },
    Failed {
        operation_id: String,
        session_name: String,
        reason: String,
    },
    StillRunning {
        operation_id: String,
        session_name: String,
        state: String,
    },
    RequiresOperatorResolution {
        operation_id: String,
        reason: String,
    },
}

/// Structured daemon readiness and journal status returned for `DaemonRequest::Health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub ready: bool,
    pub shutting_down: bool,
    pub state: String,
    pub journal_mode: String,
    pub trust_root_digest: ContentHash,
    pub active_requests: usize,
    pub in_flight_count: usize,
    pub pending_reconciliation_count: usize,
    pub manual_reconciliation_required_count: usize,
    pub manual_reconciliation_operations: Vec<String>,
}

/// Summary returned by an on-demand `Reconcile` IPC command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileResult {
    pub outcomes: Vec<ReconcileOutcome>,
}

/// Verified execution result returned by `arkhe-jules-daemon`, including
/// KMS key version and trust root digest for independent offline auditing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSessionResult {
    pub review_decision: String,
    pub record: serde_json::Value,
    pub wer: WorkerExecutionRecord,
    pub mmr_root: ContentHash,
    pub kms_key_version: String,
    pub trust_root_digest: ContentHash,
}

/// Top-level IPC response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonResponse {
    Ok(Box<RunSessionResult>),
    Health(HealthStatus),
    Reconcile(ReconcileResult),
    Error { code: String, message: String },
}
