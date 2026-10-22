use arkhe_jules_core::{ContentHash, WorkIntent};
use thiserror::Error;

#[derive(Debug, Clone)]
pub enum EvidenceKindRequirement {
    WorkerExecution {
        allowed_modules: Vec<String>,
        allowed_operations: Vec<arkhe_jules_core::CognitiveOperation>,
        binding: Binding,
    },
    Verification,
    Approval { min_signers: usize },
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
    pub evidence_hash: ContentHash,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("intent type not mapped in policy")]
    UnmappedIntent,
    #[error("policy digest mismatch")]
    DigestMismatch,
}

pub trait PolicyEvaluator: Send + Sync {
    fn required_evidence(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
    ) -> Result<Vec<RequiredEvidence>, PolicyError>;
}
