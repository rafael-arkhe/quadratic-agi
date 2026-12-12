pub mod gate;
pub mod ipc;
pub mod lease;
pub mod ledger;
pub mod quorum;

pub use gate::{
    evaluate_teleological_constraints, GateAction, GateDecision, InterruptAuthority,
    InterruptSignal, MetacognitiveGate, MetacognitiveProfile, TeleologicalVerdict,
    VerificationOutcome,
};
pub use ipc::{dispatch_request, IpcRequest, IpcResponse, SidecarIpcClient, SidecarServer};
pub use lease::{
    verify_ed25519_hex, verifying_key_from_hex, GateDecisionLease, HumanQuorumCertificate,
    HumanQuorumSignature, LeaseError, SidecarVerifier, GATE_LEASE_DOMAIN, HUMAN_QUORUM_CERT_DOMAIN,
    HUMAN_QUORUM_SIG_DOMAIN,
};
pub use ledger::{AuditEventType, AuditLedger, AuditLedgerEntry, LedgerError};
pub use quorum::{
    current_unix_timestamp, GovernanceConfig, GovernanceEngine, GovernanceError,
    ProposalEvaluationResult, ProposalRecord,
};
