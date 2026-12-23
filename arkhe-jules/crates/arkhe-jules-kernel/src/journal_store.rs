use crate::safety_plane::ContainmentRejection;
use arkhe_jules_core::{ContentHash, Timestamp};
#[cfg(any(test, feature = "test-utils"))]
use arkhe_jules_journal::InMemoryJournal;
use arkhe_jules_journal::{
    FileJournal, JournalEntry, JournalError, LeaseToken, ReconciliationCommitProof, SqliteJournal,
    Status as JournalEntryStatus,
};
use std::sync::Arc;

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

impl<T: JournalStore + ?Sized> JournalStore for Arc<T> {
    fn lookup(&self, operation_id: &ContentHash) -> JournalLookup {
        (**self).lookup(operation_id)
    }

    fn acquire_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        lease_expires_at: Timestamp,
    ) -> Result<(), ContainmentRejection> {
        (**self).acquire_dispatch_lease(
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            lease_expires_at,
        )
    }

    fn verify_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<(), ContainmentRejection> {
        (**self).verify_dispatch_lease(
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
    }

    fn resume_reconciliation_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, ContainmentRejection> {
        (**self).resume_reconciliation_lease(
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
    }

    fn pre_dispatch_safety_clearance_hash(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<ContentHash>, ContainmentRejection> {
        (**self).pre_dispatch_safety_clearance_hash(operation_id)
    }

    fn dispatch_fencing_epoch(
        &self,
        operation_id: &ContentHash,
    ) -> Result<u64, ContainmentRejection> {
        (**self).dispatch_fencing_epoch(operation_id)
    }

    fn abort_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), ContainmentRejection> {
        (**self).abort_dispatch_lease(operation_id, proof, expected_fencing_epoch, reason)
    }
}

fn lookup_from_entry(result: Result<Option<JournalEntry>, JournalError>) -> JournalLookup {
    match result {
        Err(err) => JournalLookup::Error(err.to_string()),
        Ok(None) => JournalLookup::Missing,
        Ok(Some(entry)) if entry.conflicted => JournalLookup::Conflict,
        Ok(Some(entry)) => {
            let status = match entry.status {
                JournalEntryStatus::Admitted => JournalStatus::New,
                JournalEntryStatus::Leased => JournalStatus::Leased,
                JournalEntryStatus::InFlight => JournalStatus::Pending,
                JournalEntryStatus::AwaitingReview => JournalStatus::AwaitingReview,
                JournalEntryStatus::Completed => JournalStatus::Completed,
                JournalEntryStatus::Failed => JournalStatus::Failed,
                JournalEntryStatus::ManualReconciliationRequired => {
                    JournalStatus::ManualReconciliationRequired
                }
            };
            JournalLookup::Admitted {
                operation_id: entry.operation_id,
                parameters_digest: entry.parameters_digest,
                status,
            }
        }
    }
}

fn pre_dispatch_clearance_from_entry(
    result: Result<Option<JournalEntry>, JournalError>,
) -> Result<Option<ContentHash>, ContainmentRejection> {
    match result {
        Err(err) => Err(ContainmentRejection::JournalError(err.to_string())),
        Ok(None) => Err(ContainmentRejection::JournalOperationMissing),
        Ok(Some(entry)) if entry.conflicted => Err(ContainmentRejection::JournalConflict),
        Ok(Some(entry)) => Ok(entry.safety_clearance_hash),
    }
}

fn fencing_epoch_from_entry(
    result: Result<Option<JournalEntry>, JournalError>,
) -> Result<u64, ContainmentRejection> {
    match result {
        Err(err) => Err(ContainmentRejection::JournalError(err.to_string())),
        Ok(None) => Err(ContainmentRejection::JournalOperationMissing),
        Ok(Some(entry)) if entry.conflicted => Err(ContainmentRejection::JournalConflict),
        Ok(Some(entry)) => Ok(entry.fencing_epoch),
    }
}

fn map_journal_lease_error(err: JournalError) -> ContainmentRejection {
    match err {
        JournalError::OperationNotFound { .. } => ContainmentRejection::JournalOperationMissing,
        JournalError::Conflict { .. } => ContainmentRejection::JournalConflict,
        JournalError::LeaseMismatch { .. } => ContainmentRejection::LeaseMismatch,
        JournalError::LeaseExpired { .. } => ContainmentRejection::LeaseExpired,
        JournalError::FencingEpochMismatch {
            expected, found, ..
        } => ContainmentRejection::FencingEpochMismatch { expected, found },
        JournalError::PolicyDigestMismatch {
            expected, found, ..
        } => ContainmentRejection::PolicyDigestMismatch { expected, found },
        JournalError::SafetyClearanceMismatch { .. } => {
            ContainmentRejection::SafetyClearanceMismatch {
                field: "safety_clearance_hash".into(),
            }
        }
        JournalError::PreDispatchEvidenceDigestMismatch {
            expected, found, ..
        } => ContainmentRejection::PreDispatchEvidenceDigestMismatch { expected, found },
        JournalError::MissingSessionName { .. } => {
            ContainmentRejection::JournalManualReconciliationRequired
        }
        JournalError::InvalidTransition { from, .. } => match from {
            JournalEntryStatus::Leased | JournalEntryStatus::InFlight => {
                ContainmentRejection::JournalInFlight
            }
            JournalEntryStatus::AwaitingReview => ContainmentRejection::JournalAwaitingReview,
            JournalEntryStatus::Completed => ContainmentRejection::JournalAlreadyCompleted,
            JournalEntryStatus::Failed => ContainmentRejection::JournalPriorFailure,
            JournalEntryStatus::ManualReconciliationRequired => {
                ContainmentRejection::JournalManualReconciliationRequired
            }
            JournalEntryStatus::Admitted => ContainmentRejection::JournalError(err.to_string()),
        },
        other => ContainmentRejection::JournalError(other.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_lease_from_entry(
    result: Result<Option<JournalEntry>, JournalError>,
    op_id: &ContentHash,
    params_digest: &ContentHash,
    lease: &LeaseToken,
    policy_digest: &ContentHash,
    safety_clearance_hash: &ContentHash,
    pre_dispatch_evidence_digest: &ContentHash,
    expected_fencing_epoch: u64,
) -> Result<(), ContainmentRejection> {
    let entry = match result {
        Err(err) => return Err(ContainmentRejection::JournalError(err.to_string())),
        Ok(None) => return Err(ContainmentRejection::JournalOperationMissing),
        Ok(Some(entry)) if entry.conflicted => return Err(ContainmentRejection::JournalConflict),
        Ok(Some(entry)) => entry,
    };

    if entry.operation_id != *op_id {
        return Err(ContainmentRejection::JournalOperationIdMismatch);
    }
    if entry.parameters_digest != *params_digest {
        return Err(ContainmentRejection::JournalParametersMismatch);
    }
    match entry.policy_digest {
        Some(stored) if stored == *policy_digest => {}
        Some(found) => {
            return Err(ContainmentRejection::PolicyDigestMismatch {
                expected: *policy_digest,
                found,
            });
        }
        None => {
            return Err(ContainmentRejection::PolicyDigestMismatch {
                expected: *policy_digest,
                found: ContentHash::ZERO,
            });
        }
    }
    if matches!(
        entry.status,
        JournalEntryStatus::Leased | JournalEntryStatus::InFlight
    ) && entry.fencing_epoch != expected_fencing_epoch
    {
        return Err(ContainmentRejection::FencingEpochMismatch {
            expected: entry.fencing_epoch,
            found: expected_fencing_epoch,
        });
    }
    if entry.safety_clearance_hash != Some(*safety_clearance_hash) {
        return Err(ContainmentRejection::SafetyClearanceMismatch {
            field: "safety_clearance_hash".into(),
        });
    }
    match entry.pre_dispatch_evidence_digest {
        Some(stored) if stored == *pre_dispatch_evidence_digest => {}
        Some(found) => {
            return Err(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
                expected: *pre_dispatch_evidence_digest,
                found,
            });
        }
        None => {
            return Err(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
                expected: *pre_dispatch_evidence_digest,
                found: ContentHash::ZERO,
            });
        }
    }

    match entry.status {
        JournalEntryStatus::Leased => {
            if entry
                .lease_expires_at
                .is_none_or(|exp| exp <= Timestamp::now().0)
            {
                return Err(ContainmentRejection::LeaseExpired);
            }
            if entry.lease_id.as_deref() == Some(lease.as_str()) {
                Ok(())
            } else {
                Err(ContainmentRejection::LeaseMismatch)
            }
        }
        JournalEntryStatus::InFlight => {
            if entry.lease_id.as_deref() == Some(lease.as_str()) {
                Ok(())
            } else {
                Err(ContainmentRejection::LeaseMismatch)
            }
        }
        JournalEntryStatus::Admitted => Err(ContainmentRejection::LeaseMismatch),
        JournalEntryStatus::AwaitingReview => Err(ContainmentRejection::JournalAwaitingReview),
        JournalEntryStatus::Completed => Err(ContainmentRejection::JournalAlreadyCompleted),
        JournalEntryStatus::Failed => Err(ContainmentRejection::JournalPriorFailure),
        JournalEntryStatus::ManualReconciliationRequired => {
            Err(ContainmentRejection::JournalManualReconciliationRequired)
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl JournalStore for InMemoryJournal {
    fn lookup(&self, operation_id: &ContentHash) -> JournalLookup {
        lookup_from_entry(self.get_entry(operation_id))
    }

    fn acquire_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        lease_expires_at: Timestamp,
    ) -> Result<(), ContainmentRejection> {
        self.acquire_lease(
            *operation_id,
            *parameters_digest,
            lease,
            *policy_digest,
            *safety_clearance_hash,
            *pre_dispatch_evidence_digest,
            lease_expires_at.0,
        )
        .map_err(map_journal_lease_error)
    }

    fn verify_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<(), ContainmentRejection> {
        verify_lease_from_entry(
            self.get_entry(operation_id),
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
    }

    fn resume_reconciliation_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, ContainmentRejection> {
        self.resume_for_reconciliation(
            *operation_id,
            *parameters_digest,
            lease,
            *policy_digest,
            *safety_clearance_hash,
            *pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
        .map_err(map_journal_lease_error)
    }

    fn pre_dispatch_safety_clearance_hash(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<ContentHash>, ContainmentRejection> {
        pre_dispatch_clearance_from_entry(self.get_entry(operation_id))
    }

    fn dispatch_fencing_epoch(
        &self,
        operation_id: &ContentHash,
    ) -> Result<u64, ContainmentRejection> {
        fencing_epoch_from_entry(self.get_entry(operation_id))
    }

    fn abort_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), ContainmentRejection> {
        self.mark_failed_with_reason(*operation_id, proof, expected_fencing_epoch, reason)
            .map_err(map_journal_lease_error)
    }
}

impl JournalStore for FileJournal {
    fn lookup(&self, operation_id: &ContentHash) -> JournalLookup {
        lookup_from_entry(self.get_entry(operation_id))
    }

    fn acquire_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        lease_expires_at: Timestamp,
    ) -> Result<(), ContainmentRejection> {
        self.acquire_lease(
            *operation_id,
            *parameters_digest,
            lease,
            *policy_digest,
            *safety_clearance_hash,
            *pre_dispatch_evidence_digest,
            lease_expires_at.0,
        )
        .map_err(map_journal_lease_error)
    }

    fn verify_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<(), ContainmentRejection> {
        verify_lease_from_entry(
            self.get_entry(operation_id),
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
    }

    fn resume_reconciliation_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, ContainmentRejection> {
        self.resume_for_reconciliation(
            *operation_id,
            *parameters_digest,
            lease,
            *policy_digest,
            *safety_clearance_hash,
            *pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
        .map_err(map_journal_lease_error)
    }

    fn pre_dispatch_safety_clearance_hash(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<ContentHash>, ContainmentRejection> {
        pre_dispatch_clearance_from_entry(self.get_entry(operation_id))
    }

    fn dispatch_fencing_epoch(
        &self,
        operation_id: &ContentHash,
    ) -> Result<u64, ContainmentRejection> {
        fencing_epoch_from_entry(self.get_entry(operation_id))
    }

    fn abort_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), ContainmentRejection> {
        self.mark_failed_with_reason(*operation_id, proof, expected_fencing_epoch, reason)
            .map_err(map_journal_lease_error)
    }
}

impl JournalStore for SqliteJournal {
    fn lookup(&self, operation_id: &ContentHash) -> JournalLookup {
        lookup_from_entry(self.get_entry(operation_id))
    }

    fn acquire_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        lease_expires_at: Timestamp,
    ) -> Result<(), ContainmentRejection> {
        self.acquire_lease(
            *operation_id,
            *parameters_digest,
            lease,
            *policy_digest,
            *safety_clearance_hash,
            *pre_dispatch_evidence_digest,
            lease_expires_at.0,
        )
        .map_err(map_journal_lease_error)
    }

    fn verify_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<(), ContainmentRejection> {
        verify_lease_from_entry(
            self.get_entry(operation_id),
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
    }

    fn resume_reconciliation_lease(
        &self,
        operation_id: &ContentHash,
        parameters_digest: &ContentHash,
        lease: &LeaseToken,
        policy_digest: &ContentHash,
        safety_clearance_hash: &ContentHash,
        pre_dispatch_evidence_digest: &ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, ContainmentRejection> {
        self.resume_for_reconciliation(
            *operation_id,
            *parameters_digest,
            lease,
            *policy_digest,
            *safety_clearance_hash,
            *pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
        .map_err(map_journal_lease_error)
    }

    fn pre_dispatch_safety_clearance_hash(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<ContentHash>, ContainmentRejection> {
        pre_dispatch_clearance_from_entry(self.get_entry(operation_id))
    }

    fn dispatch_fencing_epoch(
        &self,
        operation_id: &ContentHash,
    ) -> Result<u64, ContainmentRejection> {
        fencing_epoch_from_entry(self.get_entry(operation_id))
    }

    fn abort_dispatch_lease(
        &self,
        operation_id: &ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), ContainmentRejection> {
        self.mark_failed_with_reason(*operation_id, proof, expected_fencing_epoch, reason)
            .map_err(map_journal_lease_error)
    }
}
