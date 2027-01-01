pub mod containment;
mod containment_desktop;
pub mod desktop;
pub mod desktop_mcp;
pub mod evidence;
pub mod journal_store;
pub mod policy;
pub mod safety_plane;
pub mod trust_root;
pub mod uds_ipc;

pub use arkhe_jules_core::{
    PqcCryptoError, PqcSignatureEnvelope, PqcSignaturePolicy, PqcSigningKeyMaterial,
    PqcVerifyingKeyMaterial, SignatureProfile, JULES_L10_QUARANTINE_FIPS204_CONTEXT,
    JULES_PQC_HYBRID_CONTEXT, JULES_SAFETY_PLANE_FIPS204_CONTEXT, JULES_TRUST_ROOT_FIPS204_CONTEXT,
};
pub use arkhe_jules_journal::{
    LeaseToken, ReconciliationCommitProof, ReviewPromotionProof, SessionPromotionProof,
};
pub use containment::{ContainmentGate, ContainmentGateInitError};
pub use desktop::{
    DesktopAction, DesktopActionOutcome, DesktopDriver, DesktopDriverError, DesktopWindowPolicy,
    DryRunDesktopDriver, DESKTOP_ACTION_DOMAIN,
};
pub use desktop_mcp::{
    desktop_approval_evidence_hash, desktop_mcp_tool_schemas, desktop_sandbox_target_hash,
    A11yNode, DesktopActionKind, DesktopDispatchActionRequest, DesktopDispatchActionResponse,
    DesktopDisplayBackend, DesktopMcpAdapter, DesktopMcpToolSchema, DesktopSandboxBackend,
    DesktopSandboxContainerSpec, DesktopSandboxError, DesktopSandboxPolicy,
    DesktopSnapshotA11yRequest, DesktopSnapshotA11yResponse, CANONICAL_SANDBOX_CONTAINERFILE,
    DESKTOP_APPROVAL_EVIDENCE_DOMAIN, DESKTOP_MCP_SCHEMA_VERSION_V1, DESKTOP_SANDBOX_TARGET_DOMAIN,
    MCP_TOOL_DESKTOP_DISPATCH_ACTION, MCP_TOOL_DESKTOP_SNAPSHOT_A11Y,
};
#[cfg(any(test, feature = "test-support"))]
pub use evidence::InMemoryEvidenceStore;
pub use evidence::{
    approval_signing_payload, evidence_chain_hash, put_evidence, safety_clearance_evidence_hash,
    verification_signing_payload, verify_session_attestation_quote, AttestationVerificationError,
    ContentAddressedEvidenceStore, Evidence, EvidenceChainHead, EvidenceReceipt, EvidenceStore,
    EvidenceStoreError, KeyVerificationError, SafetyClearance, SafetyRejectionReceipt,
    SignerAttestation, SignerRole, SqliteEvidenceStore, SqliteEvidenceStoreExt, TrustedKey,
    TrustedKeyRegistry, ZeroModelWeightsHashError, EVIDENCE_CHAIN_DOMAIN, EVIDENCE_CONTENT_DOMAIN,
    MAX_SAFETY_CLEARANCE_TTL_SECS, SAFETY_CLEARANCE_DOMAIN, SAFETY_REJECTION_DOMAIN,
};
pub use journal_store::{
    pre_dispatch_evidence_digest, JournalLookup, JournalStatus, JournalStore,
    PRE_DISPATCH_EVIDENCE_DIGEST_DOMAIN,
};
pub use policy::{
    Binding, EvidenceKindRequirement, GatePhase, PolicyError, PolicyEvaluator, RequiredEvidence,
};
pub use safety_plane::{
    normalize_intent_text, targets_safety_plane_override, ContainmentRejection,
    DesktopExecutionReceipt, DispatchPermit, GateDecision, IndependentSafetyPlane,
};
pub use trust_root::{
    verify_worker_record_offline, OfflineAuditError, TrustRootError, TrustRootKeyEntry,
    TrustRootManifest, TRUST_ROOT_MANIFEST_DOMAIN,
};
pub use uds_ipc::{
    authenticate_unix_peer, bind_hardened_unix_listener, run_hardened_unix_server,
    AuthenticatedUnixPeer, HardenedUnixConnectionHandler, HardenedUnixIpcError,
    HardenedUnixServerConfig, HardenedUnixServerReport, PeerAuthPolicy, SocketCleanupGuard,
    DEFAULT_IPC_DRAIN_TIMEOUT, DEFAULT_IPC_IO_TIMEOUT, DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS,
};
