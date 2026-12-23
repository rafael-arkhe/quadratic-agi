use crate::safety_plane::ContainmentRejection;
use arkhe_jules_core::{ContentHash, Timestamp};
use arkhe_jules_journal::{LeaseToken, ReconciliationCommitProof};

pub const PRE_DISPATCH_EVIDENCE_DIGEST_DOMAIN: &str = "ARKHE/JULES/PRE_DISPATCH_EVIDENCE_DIGEST/v1";

/// Computes a deterministic, order-independent canonical digest over the verified
/// pre-dispatch evidence references.
pub fn pre_dispatch_evidence_digest(evidence_refs: &[ContentHash]) -> ContentHash {
    let mut sorted = evidence_refs.to_vec();
    sorted.sort_unstable();
    let parts: Vec<&[u8]> = sorted.iter().map(|h| h.as_bytes().as_slice()).collect();
    ContentHash::domain(PRE_DISPATCH_EVIDENCE_DIGEST_DOMAIN, &parts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalStatus {
    New,
    Leased,
    Pending,
    AwaitingReview,
    Completed,
    Failed,
    ManualReconciliationRequired,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalLookup {
    Missing,
    Admitted {
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        status: JournalStatus,
    },
    Conflict,
    Error(String),
}

/// Durable journal store contract enforced by `ContainmentGate`.
///
/// Every implementation must explicitly enforce `acquire_dispatch_lease` and
/// `verify_dispatch_lease` (no fail-open defaults):
///
/// ```compile_fail
/// use arkhe_jules_core::ContentHash;
/// use arkhe_jules_kernel::{JournalLookup, JournalStore};
///
/// struct IncompleteStore;
///
/// impl JournalStore for IncompleteStore {
///     fn lookup(&self, _operation_id: &ContentHash) -> JournalLookup {
///         JournalLookup::Missing
///     }
/// }
/// ```
pub trait JournalStore: Send + Sync {
    fn lookup(&self, operation_id: &ContentHash) -> JournalLookup;

    #[allow(clippy::too_many_arguments)]
    fn acquire_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        lease_expires_at: Timestamp,
    ) -> Result<(), ContainmentRejection>;

    #[allow(clippy::too_many_arguments)]
    fn verify_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<(), ContainmentRejection>;

    #[allow(clippy::too_many_arguments)]
    fn resume_reconciliation_lease(
        &self,
        _operation_id: &ContentHash,
        _parameters_digest: &ContentHash,
        _lease: &LeaseToken,
        _policy_digest: &ContentHash,
        _safety_clearance_hash: &ContentHash,
        _pre_dispatch_evidence_digest: &ContentHash,
        _expected_fencing_epoch: u64,
    ) -> Result<u64, ContainmentRejection> {
        Err(ContainmentRejection::JournalError(
            "reconciliation lease resume not supported by journal store".into(),
        ))
    }

    fn pre_dispatch_safety_clearance_hash(
        &self,
        _operation_id: &ContentHash,
    ) -> Result<Option<ContentHash>, ContainmentRejection> {
        Err(ContainmentRejection::JournalError(
            "pre-dispatch safety clearance lookup not supported by journal store".into(),
        ))
    }

    /// Retorna a época de fencing atual persistida no journal para `operation_id`.
    fn dispatch_fencing_epoch(
        &self,
        _operation_id: &ContentHash,
    ) -> Result<u64, ContainmentRejection> {
        Err(ContainmentRejection::JournalError(
            "dispatch fencing epoch lookup not supported by journal store".into(),
        ))
    }

    /// Aborta um lease ativo (`Leased` ou `InFlight`) transicionando-o para `Failed`
    /// com prova selada `abort_commit_proof` e `expected_fencing_epoch`.
    fn abort_dispatch_lease(
        &self,
        _operation_id: &ContentHash,
        _proof: &ReconciliationCommitProof,
        _expected_fencing_epoch: u64,
        _reason: &str,
    ) -> Result<(), ContainmentRejection> {
        Err(ContainmentRejection::JournalError(
            "dispatch lease abort not supported by journal store".into(),
        ))
    }
}
