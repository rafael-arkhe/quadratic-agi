pub mod containment;
pub mod evidence;
pub mod policy;
pub mod trust_root;

pub use containment::{
    normalize_intent_text, targets_safety_plane_override, ContainmentGate, ContainmentRejection,
    DispatchPermit, GateDecision, IndependentSafetyPlane, JournalLookup, JournalStatus,
    JournalStore,
};
pub use evidence::{
    approval_signing_payload, verification_signing_payload, Evidence, EvidenceStore,
    InMemoryEvidenceStore, KeyVerificationError, SignerAttestation, SignerRole, TrustedKey,
    TrustedKeyRegistry,
};
pub use policy::{
    Binding, EvidenceKindRequirement, GatePhase, PolicyError, PolicyEvaluator, RequiredEvidence,
};
pub use trust_root::{
    verify_worker_record_offline, OfflineAuditError, TrustRootError, TrustRootKeyEntry,
    TrustRootManifest, TRUST_ROOT_MANIFEST_DOMAIN,
};
