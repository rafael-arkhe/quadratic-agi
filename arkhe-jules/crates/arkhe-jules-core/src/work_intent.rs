use crate::hash::ContentHash;
use crate::types::{Did, RequestIdentity, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkIntentType {
    TriageReport,
    RegisterAgent,
    MergeToProtectedBranch,
    RunJulesSession,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContextKind {
    SourceReport,
    AnalysisRecord,
    Policy,
    Named(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextEntry {
    pub kind: ContextKind,
    pub hash: ContentHash,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkIntent {
    pub requested_by: Did,
    pub intent_type: WorkIntentType,
    pub target: ContentHash,
    pub parameters: Vec<u8>, // canonical parameters (DO NOT enter OperationId)
    pub context: Vec<ContextEntry>,
    pub request_identity: RequestIdentity,
    pub created_at: Timestamp,
}

impl WorkIntent {
    /// OperationId = H(Domain || Type || Target || RequestIdentity) — WITHOUT parameters.
    pub fn operation_id(&self) -> ContentHash {
        let type_bytes = serde_json::to_vec(&self.intent_type).expect("serialize type");
        ContentHash::domain(
            "ARKHE/JULES/OPERATION/v1",
            &[
                &type_bytes,
                self.target.as_bytes(),
                self.request_identity.0.as_bytes(),
            ],
        )
    }

    /// parameters_digest = H(canonical(parameters)) — separate from OperationId.
    pub fn parameters_digest(&self) -> ContentHash {
        ContentHash::hash(&self.parameters)
    }

    pub fn analysis_record(&self) -> Option<ContentHash> {
        self.context
            .iter()
            .find(|e| matches!(e.kind, ContextKind::AnalysisRecord))
            .map(|e| e.hash)
    }
}

#[derive(Serialize)]
struct CanonicalSessionParameters<'a> {
    branch: &'a str,
    prompt: &'a str,
    repo: &'a str,
}

/// Serializes `(repo, branch, prompt)` into deterministic canonical JSON bytes
/// with alphabetically sorted field keys (`branch`, `prompt`, `repo`).
pub fn canonical_session_parameters(repo: &str, branch: &str, prompt: &str) -> Vec<u8> {
    serde_json::to_vec(&CanonicalSessionParameters {
        branch,
        prompt,
        repo,
    })
    .expect("canonical session parameters serialization cannot fail")
}

/// Computes the canonical `ContentHash` digest for `(repo, branch, prompt)`.
pub fn canonical_session_parameters_digest(repo: &str, branch: &str, prompt: &str) -> ContentHash {
    ContentHash::hash(&canonical_session_parameters(repo, branch, prompt))
}
