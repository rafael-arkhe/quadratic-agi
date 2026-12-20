use crate::{
    EffectReversibility, JournalEntry, JournalError, LeaseToken, ReconciliationCommitProof, Status,
};
use arkhe_jules_core::ContentHash;

/// Backend-neutral read-only snapshot of a persisted journal row used by the
/// shared fail-closed state-transition validator.
#[derive(Debug, Clone, Copy)]
pub struct EntrySnapshot<'a> {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub status: Status,
    pub conflicted: bool,
    pub lease_id: Option<&'a str>,
    pub lease_expires_at: Option<i64>,
    pub policy_digest: Option<ContentHash>,
    pub safety_clearance_hash: Option<ContentHash>,
    pub pre_dispatch_evidence_digest: Option<ContentHash>,
    pub session_name: Option<&'a str>,
    pub effect_reversibility: EffectReversibility,
}

impl<'a> From<&'a JournalEntry> for EntrySnapshot<'a> {
    fn from(entry: &'a JournalEntry) -> Self {
        Self {
            operation_id: entry.operation_id,
            parameters_digest: entry.parameters_digest,
            status: entry.status,
            conflicted: entry.conflicted,
            lease_id: entry.lease_id.as_deref(),
            lease_expires_at: entry.lease_expires_at,
            policy_digest: entry.policy_digest,
            safety_clearance_hash: entry.safety_clearance_hash,
            pre_dispatch_evidence_digest: entry.pre_dispatch_evidence_digest,
            session_name: entry.session_name.as_deref(),
            effect_reversibility: entry.effect_reversibility,
        }
    }
}

/// Mutação validada para rollback em memória de volta para `Status::Admitted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RollbackMutation {
    pub from_status: Status,
    pub to_status: Status,
}

/// Valida uma tentativa de rollback em memória para `Status::Admitted` conforme o
/// contrato explícito [`EffectReversibility`].
pub fn validate_in_memory_rollback(
    entry: EntrySnapshot<'_>,
) -> Result<RollbackMutation, JournalError> {
    if entry.conflicted {
        return Err(JournalError::Conflict {
            operation_id: entry.operation_id,
        });
    }
    match entry.effect_reversibility {
        EffectReversibility::Irreversible | EffectReversibility::Compensatable => {
            Err(JournalError::IrreversibleRollbackForbidden {
                operation_id: entry.operation_id,
                reversibility: entry.effect_reversibility,
                required_status: Status::ManualReconciliationRequired,
            })
        }
        EffectReversibility::ReversibleLocal => {
            if entry.status == Status::Leased
                || (entry.status == Status::InFlight && entry.session_name.is_none())
            {
                Ok(RollbackMutation {
                    from_status: entry.status,
                    to_status: Status::Admitted,
                })
            } else {
                Err(JournalError::InvalidTransition {
                    operation_id: entry.operation_id,
                    from: entry.status,
                    to: Status::Admitted,
                })
            }
        }
    }
}

/// Validated post-state mutation for `record_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSessionMutation {
    pub from_status: Status,
    pub to_status: Status,
    pub lease_expires_at: Option<i64>,
    pub session_name: String,
    pub session_url: Option<String>,
}

/// Validated post-state mutation for `transition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionMutation {
    pub from_status: Status,
    pub to_status: Status,
    pub lease_expires_at: Option<i64>,
}

/// Validated post-state mutation for `resume_for_reconciliation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeReconciliationMutation {
    pub from_status: Status,
    pub to_status: Status,
    pub lease_expires_at: Option<i64>,
    pub policy_digest: ContentHash,
    pub safety_clearance_hash: ContentHash,
    pub pre_dispatch_evidence_digest: ContentHash,
}

/// Validated post-state mutation for `reconcile_transition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileTransitionMutation {
    pub from_status: Status,
    pub to_status: Status,
    pub lease_expires_at: Option<i64>,
}

/// Returns whether a standard lease-holder transition from `from` to `to` is allowed.
pub fn is_valid_transition(from: Status, to: Status) -> bool {
    matches!(
        (from, to),
        (
            Status::Leased,
            Status::InFlight | Status::Failed | Status::ManualReconciliationRequired,
        ) | (
            Status::InFlight,
            Status::AwaitingReview
                | Status::Completed
                | Status::Failed
                | Status::ManualReconciliationRequired,
        )
    )
}

/// Validates promoting `Leased -> InFlight` when recording a newly created remote session.
///
/// Fails closed if:
/// - the entry is conflicted or not in `Status::Leased`,
/// - the lease token does not match the active lease, or
/// - `lease_expires_at` is missing (`None`) or expired (`<= now_unix_secs`).
///
/// Clears `lease_expires_at` to `None` upon transition out of `Status::Leased`.
pub fn validate_record_session(
    entry: EntrySnapshot<'_>,
    lease: &LeaseToken,
    session_name: String,
    session_url: Option<String>,
    now_unix_secs: i64,
) -> Result<RecordSessionMutation, JournalError> {
    if entry.conflicted {
        return Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: entry.status,
            to: Status::InFlight,
        });
    }
    if entry.status == Status::Admitted {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    if entry.status != Status::Leased {
        return Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: entry.status,
            to: Status::InFlight,
        });
    }
    if entry.lease_id != Some(lease.as_str()) {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    match entry.lease_expires_at {
        Some(expires_at) if expires_at > now_unix_secs => {}
        _ => {
            return Err(JournalError::LeaseExpired {
                operation_id: entry.operation_id,
            });
        }
    }

    Ok(RecordSessionMutation {
        from_status: Status::Leased,
        to_status: Status::InFlight,
        lease_expires_at: None,
        session_name,
        session_url,
    })
}

/// Valida uma transição de estado vinculada à prova selada (`mark_awaiting_review`,
/// `mark_completed`, `mark_failed*`, `mark_manual_reconciliation*`).
///
/// Falha de modo fail-closed se `proof.operation_id()`, `lease_id`, `policy_digest` ou
/// `safety_clearance_hash` não corresponderem, ou se uma prova restrita a abort/quarentena
/// tentar promover para `Completed` ou `AwaitingReview`.
/// Limpa `lease_expires_at` para `None` sempre que sai de `Status::Leased`.
pub fn validate_transition(
    entry: EntrySnapshot<'_>,
    proof: &ReconciliationCommitProof,
    target: Status,
) -> Result<TransitionMutation, JournalError> {
    if entry.conflicted {
        return Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: entry.status,
            to: target,
        });
    }
    if entry.status == Status::Admitted {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    if !is_valid_transition(entry.status, target) {
        return Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: entry.status,
            to: target,
        });
    }
    if proof.operation_id() != entry.operation_id {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    if matches!(target, Status::AwaitingReview | Status::Completed) {
        if !proof.allows_positive_commit() {
            return Err(JournalError::InvalidTransition {
                operation_id: entry.operation_id,
                from: entry.status,
                to: target,
            });
        }
        if entry.session_name.is_none() {
            return Err(JournalError::MissingSessionName {
                operation_id: entry.operation_id,
            });
        }
    }
    if entry.lease_id != Some(proof.lease_token().as_str()) {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    match entry.policy_digest {
        Some(persisted_policy) if persisted_policy == proof.policy_digest() => {}
        Some(persisted_policy) => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id: entry.operation_id,
                expected: persisted_policy,
                found: proof.policy_digest(),
            });
        }
        None => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id: entry.operation_id,
                expected: proof.policy_digest(),
                found: ContentHash::ZERO,
            });
        }
    }
    match entry.safety_clearance_hash {
        Some(persisted_clearance) if persisted_clearance == proof.safety_clearance_hash() => {}
        Some(persisted_clearance) => {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id: entry.operation_id,
                expected: persisted_clearance,
                found: proof.safety_clearance_hash(),
            });
        }
        None => {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id: entry.operation_id,
                expected: proof.safety_clearance_hash(),
                found: ContentHash::ZERO,
            });
        }
    }

    Ok(TransitionMutation {
        from_status: entry.status,
        to_status: target,
        lease_expires_at: None,
    })
}

/// Validates resuming a `ManualReconciliationRequired` entry into `InFlight`
/// for reconciliation verification.
///
/// Fails closed if:
/// - the entry is conflicted or `parameters_digest` differs,
/// - `session_name` is missing,
/// - `lease` does not match the persisted `lease_id`,
/// - persisted `policy_digest` is `None` (reporting `ContentHash::ZERO` as `found`) or differs
///   from `policy_digest`,
/// - persisted `pre_dispatch_evidence_digest` is `None` (reporting `ContentHash::ZERO` as
///   `expected`) or differs from `pre_dispatch_evidence_digest`, or
/// - `status` is not `ManualReconciliationRequired` (including already-`InFlight` rows, to fence
///   concurrent reconcilers).
pub fn validate_resume_for_reconciliation(
    entry: EntrySnapshot<'_>,
    parameters_digest: ContentHash,
    lease: &LeaseToken,
    policy_digest: ContentHash,
    safety_clearance_hash: ContentHash,
    pre_dispatch_evidence_digest: ContentHash,
) -> Result<ResumeReconciliationMutation, JournalError> {
    if entry.conflicted || entry.parameters_digest != parameters_digest {
        return Err(JournalError::Conflict {
            operation_id: entry.operation_id,
        });
    }
    if entry.session_name.is_none() {
        return Err(JournalError::MissingSessionName {
            operation_id: entry.operation_id,
        });
    }
    if entry.lease_id != Some(lease.as_str()) {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    match entry.policy_digest {
        Some(persisted_policy) if persisted_policy == policy_digest => {}
        Some(persisted_policy) => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id: entry.operation_id,
                expected: persisted_policy,
                found: policy_digest,
            });
        }
        None => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id: entry.operation_id,
                expected: policy_digest,
                found: ContentHash::ZERO,
            });
        }
    }
    match entry.pre_dispatch_evidence_digest {
        Some(persisted) if persisted == pre_dispatch_evidence_digest => {}
        Some(persisted) => {
            return Err(JournalError::PreDispatchEvidenceDigestMismatch {
                operation_id: entry.operation_id,
                expected: persisted,
                found: pre_dispatch_evidence_digest,
            });
        }
        None => {
            return Err(JournalError::PreDispatchEvidenceDigestMismatch {
                operation_id: entry.operation_id,
                expected: ContentHash::ZERO,
                found: pre_dispatch_evidence_digest,
            });
        }
    }
    match entry.status {
        Status::ManualReconciliationRequired => Ok(ResumeReconciliationMutation {
            from_status: entry.status,
            to_status: Status::InFlight,
            lease_expires_at: None,
            policy_digest,
            safety_clearance_hash,
            pre_dispatch_evidence_digest,
        }),
        other => Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: other,
            to: Status::InFlight,
        }),
    }
}

/// Validates finalizing a reconciled entry (`reconcile_to_awaiting_review`,
/// `reconcile_to_completed`, `reconcile_to_failed`) using a sealed `ReconciliationCommitProof`.
///
/// Fails closed unless the row is currently `Status::InFlight` (not
/// `ManualReconciliationRequired`), non-conflicted, has a non-null `session_name`,
/// matches `proof.operation_id()` and `proof.lease_token()`, and matches the persisted
/// `policy_digest` and `safety_clearance_hash`.
pub fn validate_reconcile_transition(
    entry: EntrySnapshot<'_>,
    proof: &ReconciliationCommitProof,
    target: Status,
) -> Result<ReconcileTransitionMutation, JournalError> {
    if proof.operation_id() != entry.operation_id {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    if !matches!(
        target,
        Status::AwaitingReview | Status::Completed | Status::Failed
    ) {
        return Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: entry.status,
            to: target,
        });
    }
    if matches!(target, Status::AwaitingReview | Status::Completed)
        && !proof.allows_positive_commit()
    {
        return Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: entry.status,
            to: target,
        });
    }
    if entry.conflicted || entry.status != Status::InFlight {
        return Err(JournalError::InvalidTransition {
            operation_id: entry.operation_id,
            from: entry.status,
            to: target,
        });
    }
    if entry.session_name.is_none() {
        return Err(JournalError::MissingSessionName {
            operation_id: entry.operation_id,
        });
    }
    if entry.lease_id != Some(proof.lease_token().as_str()) {
        return Err(JournalError::LeaseMismatch {
            operation_id: entry.operation_id,
        });
    }
    match entry.policy_digest {
        Some(persisted_policy) if persisted_policy == proof.policy_digest() => {}
        Some(persisted_policy) => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id: entry.operation_id,
                expected: persisted_policy,
                found: proof.policy_digest(),
            });
        }
        None => {
            return Err(JournalError::PolicyDigestMismatch {
                operation_id: entry.operation_id,
                expected: proof.policy_digest(),
                found: ContentHash::ZERO,
            });
        }
    }
    match entry.safety_clearance_hash {
        Some(persisted_clearance) if persisted_clearance == proof.safety_clearance_hash() => {}
        Some(persisted_clearance) => {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id: entry.operation_id,
                expected: persisted_clearance,
                found: proof.safety_clearance_hash(),
            });
        }
        None => {
            return Err(JournalError::SafetyClearanceMismatch {
                operation_id: entry.operation_id,
                expected: proof.safety_clearance_hash(),
                found: ContentHash::ZERO,
            });
        }
    }

    Ok(ReconcileTransitionMutation {
        from_status: Status::InFlight,
        to_status: target,
        lease_expires_at: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op_id() -> ContentHash {
        ContentHash::hash(b"sm-op")
    }

    fn params_digest() -> ContentHash {
        ContentHash::hash(b"sm-params")
    }

    fn policy_digest() -> ContentHash {
        ContentHash::hash(b"sm-policy")
    }

    fn clearance_hash() -> ContentHash {
        ContentHash::hash(b"sm-clearance")
    }

    fn evidence_digest() -> ContentHash {
        ContentHash::hash(b"sm-evidence")
    }

    fn lease_ok() -> LeaseToken {
        LeaseToken::from_persisted("lease-ok").unwrap()
    }

    fn base_leased() -> EntrySnapshot<'static> {
        EntrySnapshot {
            operation_id: op_id(),
            parameters_digest: params_digest(),
            status: Status::Leased,
            conflicted: false,
            lease_id: Some("lease-ok"),
            lease_expires_at: Some(2_000),
            policy_digest: Some(policy_digest()),
            safety_clearance_hash: Some(clearance_hash()),
            pre_dispatch_evidence_digest: Some(evidence_digest()),
            session_name: None,
            effect_reversibility: EffectReversibility::Irreversible,
        }
    }

    #[test]
    fn record_session_rejects_expired_and_missing_lease_expiry() {
        let mut snap = base_leased();
        // Exact boundary (expires_at == now) must fail closed.
        assert!(matches!(
            validate_record_session(snap, &lease_ok(), "sessions/1".into(), None, 2_000),
            Err(JournalError::LeaseExpired { .. })
        ));
        // Past expiry must fail closed.
        assert!(matches!(
            validate_record_session(snap, &lease_ok(), "sessions/1".into(), None, 2_500),
            Err(JournalError::LeaseExpired { .. })
        ));
        // Missing expiry must fail closed.
        snap.lease_expires_at = None;
        assert!(matches!(
            validate_record_session(snap, &lease_ok(), "sessions/1".into(), None, 1_000),
            Err(JournalError::LeaseExpired { .. })
        ));

        // Active lease succeeds and clears lease_expires_at.
        snap.lease_expires_at = Some(2_000);
        let mutation =
            validate_record_session(snap, &lease_ok(), "sessions/1".into(), None, 1_999).unwrap();
        assert_eq!(mutation.from_status, Status::Leased);
        assert_eq!(mutation.to_status, Status::InFlight);
        assert_eq!(mutation.lease_expires_at, None);
    }

    #[test]
    fn resume_for_reconciliation_rejects_none_policy_digest_fail_closed() {
        let snap = EntrySnapshot {
            operation_id: op_id(),
            parameters_digest: params_digest(),
            status: Status::ManualReconciliationRequired,
            conflicted: false,
            lease_id: Some("lease-ok"),
            lease_expires_at: None,
            policy_digest: None,
            safety_clearance_hash: Some(clearance_hash()),
            pre_dispatch_evidence_digest: Some(evidence_digest()),
            session_name: Some("sessions/legacy"),
            effect_reversibility: EffectReversibility::Irreversible,
        };

        let err = validate_resume_for_reconciliation(
            snap,
            params_digest(),
            &lease_ok(),
            policy_digest(),
            clearance_hash(),
            evidence_digest(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            JournalError::PolicyDigestMismatch {
                expected,
                found,
                ..
            } if expected == policy_digest() && found == ContentHash::ZERO
        ));
    }

    #[test]
    fn resume_for_reconciliation_rejects_none_or_mismatched_evidence_digest_fail_closed() {
        let snap_none = EntrySnapshot {
            operation_id: op_id(),
            parameters_digest: params_digest(),
            status: Status::ManualReconciliationRequired,
            conflicted: false,
            lease_id: Some("lease-ok"),
            lease_expires_at: None,
            policy_digest: Some(policy_digest()),
            safety_clearance_hash: Some(clearance_hash()),
            pre_dispatch_evidence_digest: None,
            session_name: Some("sessions/legacy-v2"),
            effect_reversibility: EffectReversibility::Irreversible,
        };

        let err = validate_resume_for_reconciliation(
            snap_none,
            params_digest(),
            &lease_ok(),
            policy_digest(),
            clearance_hash(),
            evidence_digest(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            JournalError::PreDispatchEvidenceDigestMismatch {
                expected,
                found,
                ..
            } if expected == ContentHash::ZERO && found == evidence_digest()
        ));

        let other_evidence = ContentHash::hash(b"sm-other-evidence");
        let snap_mismatch = EntrySnapshot {
            pre_dispatch_evidence_digest: Some(evidence_digest()),
            ..snap_none
        };
        let err = validate_resume_for_reconciliation(
            snap_mismatch,
            params_digest(),
            &lease_ok(),
            policy_digest(),
            clearance_hash(),
            other_evidence,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            JournalError::PreDispatchEvidenceDigestMismatch {
                expected,
                found,
                ..
            } if expected == evidence_digest() && found == other_evidence
        ));
    }

    #[test]
    fn reconcile_transition_requires_inflight_and_pinned_hashes() {
        let proof = ReconciliationCommitProof::for_test(
            op_id(),
            lease_ok(),
            policy_digest(),
            clearance_hash(),
        );
        let manual = EntrySnapshot {
            operation_id: op_id(),
            parameters_digest: params_digest(),
            status: Status::ManualReconciliationRequired,
            conflicted: false,
            lease_id: Some("lease-ok"),
            lease_expires_at: None,
            policy_digest: Some(policy_digest()),
            safety_clearance_hash: Some(clearance_hash()),
            pre_dispatch_evidence_digest: Some(evidence_digest()),
            session_name: Some("sessions/1"),
            effect_reversibility: EffectReversibility::Irreversible,
        };
        assert!(matches!(
            validate_reconcile_transition(manual, &proof, Status::Failed),
            Err(JournalError::InvalidTransition {
                from: Status::ManualReconciliationRequired,
                to: Status::Failed,
                ..
            })
        ));

        let mut inflight = manual;
        inflight.status = Status::InFlight;

        let mut missing_policy = inflight;
        missing_policy.policy_digest = None;
        assert!(matches!(
            validate_reconcile_transition(missing_policy, &proof, Status::Completed),
            Err(JournalError::PolicyDigestMismatch {
                expected,
                found,
                ..
            }) if expected == policy_digest() && found == ContentHash::ZERO
        ));

        let mut missing_clearance = inflight;
        missing_clearance.safety_clearance_hash = None;
        assert!(matches!(
            validate_reconcile_transition(missing_clearance, &proof, Status::AwaitingReview),
            Err(JournalError::SafetyClearanceMismatch {
                expected,
                found,
                ..
            }) if expected == clearance_hash() && found == ContentHash::ZERO
        ));

        let mutation = validate_reconcile_transition(inflight, &proof, Status::Completed).unwrap();
        assert_eq!(mutation.from_status, Status::InFlight);
        assert_eq!(mutation.to_status, Status::Completed);
        assert_eq!(mutation.lease_expires_at, None);

        let abort_proof = crate::__containment_internal::mint_abort_commit_proof(
            op_id(),
            lease_ok(),
            policy_digest(),
            clearance_hash(),
        );
        assert!(matches!(
            validate_transition(inflight, &abort_proof, Status::Completed),
            Err(JournalError::InvalidTransition {
                from: Status::InFlight,
                to: Status::Completed,
                ..
            })
        ));
        assert!(matches!(
            validate_transition(inflight, &abort_proof, Status::AwaitingReview),
            Err(JournalError::InvalidTransition {
                from: Status::InFlight,
                to: Status::AwaitingReview,
                ..
            })
        ));
        assert!(matches!(
            validate_reconcile_transition(inflight, &abort_proof, Status::Completed),
            Err(JournalError::InvalidTransition {
                from: Status::InFlight,
                to: Status::Completed,
                ..
            })
        ));
        let fail_mutation = validate_transition(inflight, &abort_proof, Status::Failed).unwrap();
        assert_eq!(fail_mutation.to_status, Status::Failed);
    }
}
