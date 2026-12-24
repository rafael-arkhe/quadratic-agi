use crate::{
    state_machine, AdmissionResult, EffectReversibility, JournalEntry, JournalError, LeaseToken,
    ReconciliationCommitProof, ReconciliationMetadata, ReviewPromotionProof, SessionPromotionProof,
    Status, DEFAULT_ADMITTED_TTL_SECS,
};
use arkhe_jules_core::ContentHash;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub(crate) parameters_digest: ContentHash,
    pub(crate) status: Status,
    #[serde(default)]
    pub(crate) conflicted: bool,
    #[serde(default)]
    pub(crate) response: Option<Vec<u8>>,
    #[serde(default)]
    pub(crate) lease_id: Option<String>,
    #[serde(default)]
    pub(crate) lease_expires_at: Option<i64>,
    #[serde(default)]
    pub(crate) policy_digest: Option<ContentHash>,
    #[serde(default)]
    pub(crate) safety_clearance_hash: Option<ContentHash>,
    #[serde(default)]
    pub(crate) pre_dispatch_evidence_digest: Option<ContentHash>,
    #[serde(default)]
    pub(crate) session_name: Option<String>,
    #[serde(default)]
    pub(crate) session_url: Option<String>,
    #[serde(default)]
    pub(crate) failure_reason: Option<String>,
    #[serde(default)]
    pub(crate) request_payload: Option<Vec<u8>>,
    #[serde(default)]
    pub(crate) admitted_expires_at: Option<i64>,
    #[serde(default)]
    pub(crate) reconcile_owner_id: Option<String>,
    #[serde(default)]
    pub(crate) reconcile_lease_expires_at: Option<i64>,
    #[serde(default)]
    pub(crate) fencing_epoch: u64,
    #[serde(default)]
    pub(crate) effect_reversibility: EffectReversibility,
}

impl Entry {
    pub(crate) fn as_snapshot(
        &self,
        operation_id: ContentHash,
    ) -> state_machine::EntrySnapshot<'_> {
        state_machine::EntrySnapshot {
            operation_id,
            parameters_digest: self.parameters_digest,
            status: self.status,
            conflicted: self.conflicted,
            lease_id: self.lease_id.as_deref(),
            lease_expires_at: self.lease_expires_at,
            policy_digest: self.policy_digest,
            safety_clearance_hash: self.safety_clearance_hash,
            pre_dispatch_evidence_digest: self.pre_dispatch_evidence_digest,
            session_name: self.session_name.as_deref(),
            effect_reversibility: self.effect_reversibility,
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
pub struct InMemoryJournal {
    pub(crate) inner: Mutex<HashMap<ContentHash, Entry>>,
}

pub(crate) fn admit_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    effect_reversibility: EffectReversibility,
) -> (AdmissionResult, bool) {
    match map.get_mut(&operation_id) {
        None => {
            let now = Utc::now().timestamp();
            map.insert(
                operation_id,
                Entry {
                    parameters_digest,
                    status: Status::Admitted,
                    conflicted: false,
                    response: None,
                    lease_id: None,
                    lease_expires_at: None,
                    policy_digest: None,
                    safety_clearance_hash: None,
                    pre_dispatch_evidence_digest: None,
                    session_name: None,
                    session_url: None,
                    failure_reason: None,
                    request_payload: None,
                    admitted_expires_at: Some(now.saturating_add(DEFAULT_ADMITTED_TTL_SECS)),
                    reconcile_owner_id: None,
                    reconcile_lease_expires_at: None,
                    fencing_epoch: 0,
                    effect_reversibility,
                },
            );
            (AdmissionResult::New, true)
        }
        Some(e) if e.conflicted => (AdmissionResult::Conflict { operation_id }, false),
        Some(e) if e.parameters_digest != parameters_digest => {
            e.conflicted = true;
            (AdmissionResult::Conflict { operation_id }, true)
        }
        Some(e) => {
            let result = match e.status {
                Status::Admitted | Status::Leased | Status::InFlight => AdmissionResult::InFlight {
                    operation_id,
                    parameters_digest,
                },
                Status::AwaitingReview => AdmissionResult::AwaitingReview {
                    operation_id,
                    parameters_digest,
                    response: e.response.clone().unwrap_or_default(),
                },
                Status::Completed => AdmissionResult::AlreadyCompleted {
                    operation_id,
                    parameters_digest,
                    response: e.response.clone().unwrap_or_default(),
                },
                Status::Failed => AdmissionResult::PriorFailure {
                    operation_id,
                    parameters_digest,
                },
                Status::ManualReconciliationRequired => {
                    AdmissionResult::ManualReconciliationRequired {
                        operation_id,
                        parameters_digest,
                    }
                }
            };
            (result, false)
        }
    }
}

pub(crate) fn fail_admitted_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    reason: Option<String>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.status != Status::Admitted {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::Failed,
        });
    }
    entry.status = Status::Failed;
    if let Some(reason) = reason {
        entry.failure_reason = Some(reason);
    }
    Ok(())
}

pub(crate) fn set_request_payload_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    payload: Vec<u8>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.status != Status::Admitted || entry.request_payload.is_some() {
        return Err(JournalError::RequestPayloadImmutable { operation_id });
    }
    entry.request_payload = Some(payload);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn acquire_lease_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    lease: &LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
    pre_dispatch_evidence_digest: ContentHash,
    lease_expires_at: i64,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.parameters_digest != parameters_digest {
        return Err(JournalError::Conflict { operation_id });
    }
    if entry.status != Status::Admitted {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::Leased,
        });
    }
    entry.status = Status::Leased;
    entry.lease_id = Some(lease.as_str().to_owned());
    entry.lease_expires_at = Some(lease_expires_at);
    entry.admitted_expires_at = None;
    entry.policy_digest = Some(policy_digest);
    entry.safety_clearance_hash = Some(safety_clearance_hash);
    entry.pre_dispatch_evidence_digest = Some(pre_dispatch_evidence_digest);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resume_for_reconciliation_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    parameters_digest: ContentHash,
    lease: &LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
    pre_dispatch_evidence_digest: ContentHash,
    expected_fencing_epoch: u64,
) -> Result<u64, JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_resume_for_reconciliation(
        entry.as_snapshot(operation_id),
        parameters_digest,
        lease,
        policy_digest,
        safety_clearance_hash,
        pre_dispatch_evidence_digest,
    )?;
    if entry.fencing_epoch != expected_fencing_epoch {
        return Err(JournalError::FencingEpochMismatch {
            operation_id,
            expected: entry.fencing_epoch,
            found: expected_fencing_epoch,
        });
    }
    let next_epoch = entry.fencing_epoch.saturating_add(1);
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    entry.policy_digest = Some(mutation.policy_digest);
    entry.safety_clearance_hash = Some(mutation.safety_clearance_hash);
    entry.fencing_epoch = next_epoch;
    Ok(next_epoch)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn transition_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &ReconciliationCommitProof,
    expected_fencing_epoch: u64,
    target: Status,
    response: Option<Vec<u8>>,
    metadata: Option<ReconciliationMetadata>,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation =
        state_machine::validate_transition(entry.as_snapshot(operation_id), proof, target)?;
    if entry.fencing_epoch != expected_fencing_epoch {
        return Err(JournalError::FencingEpochMismatch {
            operation_id,
            expected: entry.fencing_epoch,
            found: expected_fencing_epoch,
        });
    }
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    if mutation.to_status != Status::InFlight {
        entry.reconcile_owner_id = None;
        entry.reconcile_lease_expires_at = None;
    }
    if let Some(resp) = response {
        entry.response = Some(resp);
    }
    if let Some(meta) = metadata {
        if let Some(name) = meta.session_name {
            entry.session_name = Some(name);
        }
        if let Some(url) = meta.session_url {
            entry.session_url = Some(url);
        }
        if let Some(reason) = meta.failure_reason {
            entry.failure_reason = Some(reason);
        }
    }
    Ok(())
}

pub(crate) fn record_session_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &SessionPromotionProof,
    session_name: String,
    session_url: Option<String>,
    now_unix_secs: i64,
) -> Result<(), JournalError> {
    if proof.operation_id() != operation_id {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_record_session(
        entry.as_snapshot(operation_id),
        proof.lease_token(),
        session_name,
        session_url,
        now_unix_secs,
    )?;
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    entry.session_name = Some(mutation.session_name);
    if let Some(url) = mutation.session_url {
        entry.session_url = Some(url);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_transition_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &ReconciliationCommitProof,
    expected_fencing_epoch: u64,
    target: Status,
    response: Option<Vec<u8>>,
    failure_reason: Option<&str>,
) -> Result<(), JournalError> {
    if proof.operation_id() != operation_id {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_reconcile_transition(
        entry.as_snapshot(operation_id),
        proof,
        target,
    )?;
    if entry.fencing_epoch != expected_fencing_epoch {
        return Err(JournalError::FencingEpochMismatch {
            operation_id,
            expected: entry.fencing_epoch,
            found: expected_fencing_epoch,
        });
    }
    entry.status = mutation.to_status;
    entry.lease_expires_at = mutation.lease_expires_at;
    entry.reconcile_owner_id = None;
    entry.reconcile_lease_expires_at = None;
    if let Some(resp) = response {
        entry.response = Some(resp);
    }
    if let Some(reason) = failure_reason {
        entry.failure_reason = Some(reason.to_owned());
    }
    Ok(())
}

pub(crate) fn promote_to_completed_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    proof: &ReviewPromotionProof,
    response: Vec<u8>,
) -> Result<(), JournalError> {
    if proof.operation_id() != operation_id {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    if proof.promotion_clearance_payload().is_empty() {
        return Err(JournalError::Serialization(
            "promotion clearance payload must be non-empty".into(),
        ));
    }
    let promotion_clearance_hash = proof.promotion_clearance_hash();
    if promotion_clearance_hash == ContentHash::ZERO {
        return Err(JournalError::SafetyClearanceMismatch {
            operation_id,
            expected: ContentHash::ZERO,
            found: ContentHash::ZERO,
        });
    }
    if proof.promotion_approval_hash() == ContentHash::ZERO {
        return Err(JournalError::Serialization(
            "promotion approval hash must be non-zero".into(),
        ));
    }
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    if entry.conflicted || entry.status != Status::AwaitingReview {
        return Err(JournalError::InvalidTransition {
            operation_id,
            from: entry.status,
            to: Status::Completed,
        });
    }
    let lease_id = proof.lease_token().as_str();
    if entry.lease_id.as_deref() != Some(lease_id) {
        return Err(JournalError::LeaseMismatch { operation_id });
    }
    let expected_policy_digest = proof.policy_digest();
    if entry.policy_digest != Some(expected_policy_digest) {
        return Err(JournalError::PolicyDigestMismatch {
            operation_id,
            expected: expected_policy_digest,
            found: entry.policy_digest.unwrap_or(ContentHash::ZERO),
        });
    }
    if entry.safety_clearance_hash == Some(promotion_clearance_hash) {
        return Err(JournalError::SafetyClearanceMismatch {
            operation_id,
            expected: promotion_clearance_hash,
            found: promotion_clearance_hash,
        });
    }
    entry.status = Status::Completed;
    entry.response = Some(response);
    Ok(())
}

pub(crate) fn expire_stale_leases_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    now_unix_secs: i64,
    exclude: &HashSet<ContentHash>,
) -> Vec<ContentHash> {
    let mut expired = Vec::new();
    for (&op_id, entry) in map.iter_mut() {
        if entry.conflicted || exclude.contains(&op_id) {
            continue;
        }
        if entry.status == Status::Leased
            && entry
                .lease_expires_at
                .is_some_and(|exp| exp <= now_unix_secs)
        {
            entry.status = Status::Failed;
            entry.lease_expires_at = None;
            entry.reconcile_owner_id = None;
            entry.reconcile_lease_expires_at = None;
            entry.failure_reason = Some("pre-session lease expired before session creation".into());
            expired.push(op_id);
        } else if entry.status == Status::Admitted
            && entry
                .admitted_expires_at
                .is_some_and(|exp| exp <= now_unix_secs)
        {
            entry.status = Status::Failed;
            entry.admitted_expires_at = None;
            entry.reconcile_owner_id = None;
            entry.reconcile_lease_expires_at = None;
            entry.failure_reason =
                Some("admitted operation expired before lease acquisition".into());
            expired.push(op_id);
        } else if entry.reconcile_owner_id.is_some()
            && entry
                .reconcile_lease_expires_at
                .is_some_and(|exp| exp <= now_unix_secs)
        {
            entry.reconcile_owner_id = None;
            entry.reconcile_lease_expires_at = None;
            entry.fencing_epoch = entry.fencing_epoch.saturating_add(1);
        }
    }
    expired.sort_by_key(|id| id.to_hex());
    expired
}

pub(crate) fn get_entry_in_map(
    map: &HashMap<ContentHash, Entry>,
    operation_id: &ContentHash,
) -> Option<JournalEntry> {
    map.get(operation_id).map(|e| JournalEntry {
        operation_id: *operation_id,
        parameters_digest: e.parameters_digest,
        status: e.status,
        conflicted: e.conflicted,
        lease_id: e.lease_id.clone(),
        lease_expires_at: e.lease_expires_at,
        policy_digest: e.policy_digest,
        safety_clearance_hash: e.safety_clearance_hash,
        pre_dispatch_evidence_digest: e.pre_dispatch_evidence_digest,
        session_name: e.session_name.clone(),
        session_url: e.session_url.clone(),
        failure_reason: e.failure_reason.clone(),
        request_payload: e.request_payload.clone(),
        admitted_expires_at: e.admitted_expires_at,
        reconcile_owner_id: e.reconcile_owner_id.clone(),
        reconcile_lease_expires_at: e.reconcile_lease_expires_at,
        fencing_epoch: e.fencing_epoch,
        effect_reversibility: e.effect_reversibility,
    })
}

pub(crate) fn rollback_in_memory_in_map(
    map: &mut HashMap<ContentHash, Entry>,
    operation_id: ContentHash,
    reason: String,
) -> Result<(), JournalError> {
    let entry = map
        .get_mut(&operation_id)
        .ok_or(JournalError::OperationNotFound { operation_id })?;
    let mutation = state_machine::validate_in_memory_rollback(entry.as_snapshot(operation_id))?;
    let now = Utc::now().timestamp();
    entry.status = mutation.to_status;
    entry.lease_id = None;
    entry.lease_expires_at = None;
    entry.admitted_expires_at = Some(now.saturating_add(DEFAULT_ADMITTED_TTL_SECS));
    entry.reconcile_owner_id = None;
    entry.reconcile_lease_expires_at = None;
    entry.failure_reason = Some(reason);
    Ok(())
}

#[cfg(any(test, feature = "test-utils"))]
impl InMemoryJournal {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn admit_operation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
    ) -> Result<AdmissionResult, JournalError> {
        self.admit_operation_with_reversibility(
            operation_id,
            parameters_digest,
            EffectReversibility::Irreversible,
        )
    }

    pub fn admit_operation_with_reversibility(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        effect_reversibility: EffectReversibility,
    ) -> Result<AdmissionResult, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let (result, _) = admit_in_map(
            &mut g,
            operation_id,
            parameters_digest,
            effect_reversibility,
        );
        Ok(result)
    }

    pub fn validate_in_memory_rollback(
        &self,
        operation_id: &ContentHash,
    ) -> Result<EffectReversibility, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        let entry = g.get(operation_id).ok_or(JournalError::OperationNotFound {
            operation_id: *operation_id,
        })?;
        state_machine::validate_in_memory_rollback(entry.as_snapshot(*operation_id))?;
        Ok(entry.effect_reversibility)
    }

    pub fn rollback_in_memory(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        rollback_in_memory_in_map(&mut g, operation_id, reason.into())
    }

    pub fn get_entry(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<JournalEntry>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(get_entry_in_map(&g, operation_id))
    }

    pub fn get_status(&self, operation_id: &ContentHash) -> Result<Option<Status>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).map(|e| e.status))
    }

    pub fn get_response(
        &self,
        operation_id: &ContentHash,
    ) -> Result<Option<Vec<u8>>, JournalError> {
        let g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(g.get(operation_id).and_then(|e| e.response.clone()))
    }

    pub fn set_request_payload(
        &self,
        operation_id: ContentHash,
        payload: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        set_request_payload_in_map(&mut g, operation_id, payload)
    }

    pub fn fail_admitted(
        &self,
        operation_id: ContentHash,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        fail_admitted_in_map(&mut g, operation_id, Some(reason.into()))
    }

    pub fn record_session(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
    ) -> Result<(), JournalError> {
        self.record_session_at(
            operation_id,
            proof,
            session_name,
            session_url,
            Utc::now().timestamp(),
        )
    }

    pub fn record_session_at(
        &self,
        operation_id: ContentHash,
        proof: &SessionPromotionProof,
        session_name: &str,
        session_url: Option<&str>,
        now_unix_secs: i64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        record_session_in_map(
            &mut g,
            operation_id,
            proof,
            session_name.to_owned(),
            session_url.map(ToOwned::to_owned),
            now_unix_secs,
        )
    }

    pub fn mark_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    pub fn mark_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn mark_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            None,
        )
    }

    pub fn mark_failed_with_reason(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: impl Into<String>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(ReconciliationMetadata {
                session_name: None,
                session_url: None,
                failure_reason: Some(reason.into()),
            }),
        )
    }

    pub fn mark_manual_reconciliation(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            None,
        )
    }

    pub fn mark_manual_reconciliation_with_metadata(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        metadata: ReconciliationMetadata,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::ManualReconciliationRequired,
            None,
            Some(metadata),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn acquire_lease(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        lease_expires_at: i64,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        acquire_lease_in_map(
            &mut g,
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            lease_expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resume_for_reconciliation(
        &self,
        operation_id: ContentHash,
        parameters_digest: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        pre_dispatch_evidence_digest: ContentHash,
        expected_fencing_epoch: u64,
    ) -> Result<u64, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        resume_for_reconciliation_in_map(
            &mut g,
            operation_id,
            parameters_digest,
            lease,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
            expected_fencing_epoch,
        )
    }

    pub fn expire_stale_leases(
        &self,
        now_unix_secs: i64,
    ) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases_excluding(now_unix_secs, &HashSet::new())
    }

    pub fn expire_stale_leases_excluding(
        &self,
        now_unix_secs: i64,
        exclude: &HashSet<ContentHash>,
    ) -> Result<Vec<ContentHash>, JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        Ok(expire_stale_leases_in_map(&mut g, now_unix_secs, exclude))
    }

    pub fn expire_stale_leases_now(&self) -> Result<Vec<ContentHash>, JournalError> {
        self.expire_stale_leases(Utc::now().timestamp())
    }

    pub fn reconcile_to_awaiting_review(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        reconcile_transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::AwaitingReview,
            Some(response),
            None,
        )
    }

    /// Transiciona uma operação `InFlight` para `Completed` usando uma
    /// `ReconciliationCommitProof` selada emitida por `ContainmentGate`.
    ///
    /// Chamar este método sem prova selada (ou com `LeaseToken` cru) não compila:
    /// ```compile_fail
    /// use arkhe_jules_core::ContentHash;
    /// use arkhe_jules_journal::{InMemoryJournal, LeaseToken};
    /// fn bypass(journal: &InMemoryJournal, op: ContentHash, lease: &LeaseToken) {
    ///     let _ = journal.reconcile_to_completed(op, lease, 0, Vec::new());
    /// }
    /// ```
    pub fn reconcile_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        reconcile_transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Completed,
            Some(response),
            None,
        )
    }

    pub fn reconcile_to_failed(
        &self,
        operation_id: ContentHash,
        proof: &ReconciliationCommitProof,
        expected_fencing_epoch: u64,
        reason: &str,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        reconcile_transition_in_map(
            &mut g,
            operation_id,
            proof,
            expected_fencing_epoch,
            Status::Failed,
            None,
            Some(reason),
        )
    }

    pub fn promote_to_completed(
        &self,
        operation_id: ContentHash,
        proof: &ReviewPromotionProof,
        response: Vec<u8>,
    ) -> Result<(), JournalError> {
        let mut g = self.inner.lock().map_err(|_| JournalError::LockPoisoned)?;
        promote_to_completed_in_map(&mut g, operation_id, proof, response)
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl Default for InMemoryJournal {
    fn default() -> Self {
        Self::new()
    }
}
