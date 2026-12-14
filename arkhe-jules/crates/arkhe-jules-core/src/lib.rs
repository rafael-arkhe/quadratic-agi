pub mod attestation;
pub mod cbor;
pub mod error;
pub mod hash;
pub mod ipc;
pub mod types;
pub mod wer;
pub mod work_intent;

pub use attestation::{
    ExecutedTestSummary, SessionAttestationQuote, VerificationBundle, SESSION_ATTESTATION_DOMAIN,
    VERIFICATION_BUNDLE_DOMAIN,
};
pub use error::ArkheError;
pub use hash::ContentHash;
pub use ipc::{
    ApprovalSubmission, DaemonRequest, DaemonResponse, HealthStatus, PromoteRequest,
    ReconcileOutcome, RunSessionRequest, RunSessionResult, DEFAULT_DAEMON_SOCKET_PATH,
    MAX_IPC_FRAME_BYTES,
};
pub use types::{Did, RequestIdentity, Timestamp};
pub use wer::{CognitiveOperation, SelfCheckResult, WorkerExecutionRecord};
pub use work_intent::{
    canonical_framed_session_parameters, canonical_framed_session_parameters_digest,
    canonical_session_parameters, canonical_session_parameters_digest, extract_user_task,
    frame_user_prompt, is_framed_prompt, prompt_envelope_hash, wrap_untrusted_prompt, ContextEntry,
    ContextKind, FramedPromptEnvelope, IntentSchemaError, MergeToProtectedBranchParametersV1,
    RegisterAgentParametersV1, RunJulesSessionParametersV1, TriageReportParametersV1,
    ValidatedIntentParameters, WorkIntent, WorkIntentType, FRAMED_PROMPT_SCHEMA_V1,
    FRAMED_PROMPT_SYSTEM_CONSTRAINTS, INTENT_PARAMETERS_SCHEMA_VERSION_V1, PROMPT_ENVELOPE_FOOTER,
    PROMPT_ENVELOPE_HEADER, PROMPT_ENVELOPE_VERSION,
};
