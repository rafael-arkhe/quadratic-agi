use arkhe_jules_core::{ContentHash, WorkIntent};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatePhase {
    PreDispatch,
    PostExecution,
    Promotion,
}

#[derive(Debug, Clone)]
pub enum EvidenceKindRequirement {
    WorkerExecution {
        allowed_modules: Vec<String>,
        allowed_operations: Vec<arkhe_jules_core::CognitiveOperation>,
        binding: Binding,
    },
    Verification,
    Approval {
        min_signers: usize,
    },
}

#[derive(Debug, Clone)]
pub enum Binding {
    /// The record has the intent's operation_id in its hashed inputs.
    OperationId,
    /// The record is the analysis_record referenced in intent.context.
    /// Used ONLY when the record is constructed BEFORE the intent.
    /// (e.g., pre-analysis that the intent references). DO NOT use in Jules flow.
    AnalysisRecord,
}

#[derive(Debug, Clone)]
pub struct RequiredEvidence {
    pub evidence_kind: EvidenceKindRequirement,
    /// Exact required evidence hash when deterministically known from the intent and policy.
    /// Required (`Some`) for `Approval`, `Verification`, and pinned `WorkerExecution`.
    /// May be `None` for dynamic post-execution `WorkerExecution` records verified via
    /// canonical `compute_hash()`, store lookup, signature, and intent binding.
    pub evidence_hash: Option<ContentHash>,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("intent type not mapped in policy")]
    UnmappedIntent,
    #[error("policy digest mismatch")]
    DigestMismatch,
}

pub trait PolicyEvaluator: Send + Sync {
    fn policy_digest(&self) -> ContentHash;

    fn required_evidence(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<Vec<RequiredEvidence>, PolicyError>;
}
