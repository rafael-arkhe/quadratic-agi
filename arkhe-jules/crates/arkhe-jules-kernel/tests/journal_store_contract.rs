use arkhe_jules_core::{ContentHash, Timestamp};
use arkhe_jules_journal::{
    FileJournal, InMemoryJournal, JournalEntry, JournalError, LeaseToken, SessionPromotionProof,
    SqliteJournal,
};
use arkhe_jules_kernel::{ContainmentRejection, JournalLookup, JournalStatus, JournalStore};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(prefix: &str, ext: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "arkhe-jules-{prefix}-{}-{seq}.{ext}",
            std::process::id()
        ));
        Self::cleanup_path(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup_path(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        Self::cleanup_path(&self.path);
    }
}

trait ContractJournalHarness: JournalStore {
    fn admit(&self, op_id: ContentHash, params_digest: ContentHash);
    fn get_entry_for(&self, op_id: &ContentHash) -> Option<JournalEntry>;
    fn record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    );
    fn try_record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    ) -> Result<(), JournalError>;
    fn lease_expires_at_for(&self, op_id: &ContentHash) -> Option<i64>;
    fn mark_awaiting_review_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    );
    fn mark_completed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    );
    fn mark_failed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    );
    fn mark_manual_reconciliation_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    );
}

impl ContractJournalHarness for InMemoryJournal {
    fn admit(&self, op_id: ContentHash, params_digest: ContentHash) {
        self.admit_operation(op_id, params_digest).unwrap();
    }

    fn get_entry_for(&self, op_id: &ContentHash) -> Option<JournalEntry> {
        self.get_entry(op_id).unwrap()
    }

    fn record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    ) {
        self.try_record_session_for(
            op_id,
            lease,
            policy_digest,
            safety_clearance_hash,
            session_name,
        )
        .unwrap();
    }

    fn try_record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    ) -> Result<(), JournalError> {
        let proof = SessionPromotionProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.record_session(op_id, &proof, session_name, None)
    }

    fn lease_expires_at_for(&self, op_id: &ContentHash) -> Option<i64> {
        self.get_entry(op_id)
            .unwrap()
            .and_then(|e| e.lease_expires_at)
    }

    fn mark_awaiting_review_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_awaiting_review(op_id, &proof, expected_fencing_epoch, response)
            .unwrap();
    }

    fn mark_completed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_completed(op_id, &proof, expected_fencing_epoch, response)
            .unwrap();
    }

    fn mark_failed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_failed(op_id, &proof, expected_fencing_epoch)
            .unwrap();
    }

    fn mark_manual_reconciliation_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_manual_reconciliation(op_id, &proof, expected_fencing_epoch)
            .unwrap();
    }
}

impl ContractJournalHarness for SqliteJournal {
    fn admit(&self, op_id: ContentHash, params_digest: ContentHash) {
        self.admit_operation(op_id, params_digest).unwrap();
    }

    fn get_entry_for(&self, op_id: &ContentHash) -> Option<JournalEntry> {
        self.get_entry(op_id).unwrap()
    }

    fn record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    ) {
        self.try_record_session_for(
            op_id,
            lease,
            policy_digest,
            safety_clearance_hash,
            session_name,
        )
        .unwrap();
    }

    fn try_record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    ) -> Result<(), JournalError> {
        let proof = SessionPromotionProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.record_session(op_id, &proof, session_name, None)
    }

    fn lease_expires_at_for(&self, op_id: &ContentHash) -> Option<i64> {
        self.get_entry(op_id)
            .unwrap()
            .and_then(|e| e.lease_expires_at)
    }

    fn mark_awaiting_review_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_awaiting_review(op_id, &proof, expected_fencing_epoch, response)
            .unwrap();
    }

    fn mark_completed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_completed(op_id, &proof, expected_fencing_epoch, response)
            .unwrap();
    }

    fn mark_failed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_failed(op_id, &proof, expected_fencing_epoch)
            .unwrap();
    }

    fn mark_manual_reconciliation_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_manual_reconciliation(op_id, &proof, expected_fencing_epoch)
            .unwrap();
    }
}

impl ContractJournalHarness for FileJournal {
    fn admit(&self, op_id: ContentHash, params_digest: ContentHash) {
        self.admit_operation(op_id, params_digest).unwrap();
    }

    fn get_entry_for(&self, op_id: &ContentHash) -> Option<JournalEntry> {
        self.get_entry(op_id).unwrap()
    }

    fn record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    ) {
        self.try_record_session_for(
            op_id,
            lease,
            policy_digest,
            safety_clearance_hash,
            session_name,
        )
        .unwrap();
    }

    fn try_record_session_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        session_name: &str,
    ) -> Result<(), JournalError> {
        let proof = SessionPromotionProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.record_session(op_id, &proof, session_name, None)
    }

    fn lease_expires_at_for(&self, op_id: &ContentHash) -> Option<i64> {
        self.get_entry(op_id)
            .unwrap()
            .and_then(|e| e.lease_expires_at)
    }

    fn mark_awaiting_review_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_awaiting_review(op_id, &proof, expected_fencing_epoch, response)
            .unwrap();
    }

    fn mark_completed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
        response: Vec<u8>,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_completed(op_id, &proof, expected_fencing_epoch, response)
            .unwrap();
    }

    fn mark_failed_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_failed(op_id, &proof, expected_fencing_epoch)
            .unwrap();
    }

    fn mark_manual_reconciliation_for(
        &self,
        op_id: ContentHash,
        lease: &LeaseToken,
        policy_digest: ContentHash,
        safety_clearance_hash: ContentHash,
        expected_fencing_epoch: u64,
    ) {
        let proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
            op_id,
            lease.clone(),
            policy_digest,
            safety_clearance_hash,
        );
        self.mark_manual_reconciliation(op_id, &proof, expected_fencing_epoch)
            .unwrap();
    }
}

fn future_expiry() -> Timestamp {
    Timestamp::from_secs(Timestamp::now().0.saturating_add(300))
}

fn past_expiry() -> Timestamp {
    Timestamp::from_secs(Timestamp::now().0.saturating_sub(60))
}

fn run_journal_store_contract<J: ContractJournalHarness>(journal: &J) {
    let policy_digest = ContentHash::hash(b"contract-policy-v1");
    let wrong_policy = ContentHash::hash(b"contract-policy-wrong");
    let clearance_1 = ContentHash::hash(b"contract-clearance-1");
    let clearance_2 = ContentHash::hash(b"contract-clearance-2");
    let clearance_3 = ContentHash::hash(b"contract-clearance-3");
    let evidence_digest = ContentHash::hash(b"contract-pre-dispatch-evidence-v1");
    let wrong_evidence_digest = ContentHash::hash(b"contract-pre-dispatch-evidence-wrong");

    // 1. Missing operation behavior across all JournalStore methods.
    let missing_op = ContentHash::hash(b"contract-missing-op");
    let params = ContentHash::hash(b"contract-params");
    let lease_missing = LeaseToken::generate();
    assert_eq!(journal.lookup(&missing_op), JournalLookup::Missing);
    assert_eq!(
        journal.acquire_dispatch_lease(
            &missing_op,
            &params,
            &lease_missing,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        ),
        Err(ContainmentRejection::JournalOperationMissing)
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &missing_op,
            &params,
            &lease_missing,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalOperationMissing)
    );
    assert_eq!(
        journal.resume_reconciliation_lease(
            &missing_op,
            &params,
            &lease_missing,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalOperationMissing)
    );

    // 2. Admitted -> Leased -> InFlight -> Completed lifecycle & mismatch rejections.
    let op_happy = ContentHash::hash(b"contract-op-happy");
    let wrong_params = ContentHash::hash(b"contract-params-wrong");
    let lease_1 = LeaseToken::generate();
    let wrong_lease = LeaseToken::generate();

    journal.admit(op_happy, params);
    assert_eq!(
        journal.lookup(&op_happy),
        JournalLookup::Admitted {
            operation_id: op_happy,
            parameters_digest: params,
            status: JournalStatus::New,
        }
    );

    // Cannot verify a lease before acquiring one.
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PolicyDigestMismatch {
            expected: policy_digest,
            found: ContentHash::ZERO,
        })
    );

    // Acquire fails on parameter mismatch.
    assert_eq!(
        journal.acquire_dispatch_lease(
            &op_happy,
            &wrong_params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        ),
        Err(ContainmentRejection::JournalConflict)
    );

    // Acquire succeeds on Admitted.
    journal
        .acquire_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        )
        .unwrap();
    assert_eq!(
        journal.lookup(&op_happy),
        JournalLookup::Admitted {
            operation_id: op_happy,
            parameters_digest: params,
            status: JournalStatus::Leased,
        }
    );

    // Double acquire fails with JournalInFlight.
    assert_eq!(
        journal.acquire_dispatch_lease(
            &op_happy,
            &params,
            &wrong_lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        ),
        Err(ContainmentRejection::JournalInFlight)
    );

    // verify_dispatch_lease succeeds for matching tuple and fails for any mismatch.
    journal
        .verify_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        )
        .unwrap();
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &wrong_params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalParametersMismatch)
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &params,
            &wrong_lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::LeaseMismatch)
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &wrong_policy,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PolicyDigestMismatch {
            expected: wrong_policy,
            found: policy_digest,
        })
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::SafetyClearanceMismatch {
            field: "safety_clearance_hash".into(),
        })
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &wrong_evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
            expected: wrong_evidence_digest,
            found: evidence_digest,
        })
    );

    // Cannot resume reconciliation before a session_name is recorded.
    assert_eq!(
        journal.resume_reconciliation_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalManualReconciliationRequired)
    );

    // Record session transitions Leased -> InFlight (JournalStatus::Pending) and clears lease_expires_at.
    assert!(journal.lease_expires_at_for(&op_happy).is_some());
    journal.record_session_for(
        op_happy,
        &lease_1,
        policy_digest,
        clearance_1,
        "sessions/contract-1",
    );
    assert_eq!(journal.lease_expires_at_for(&op_happy), None);
    assert_eq!(
        journal.get_entry_for(&op_happy).unwrap().lease_expires_at,
        None
    );
    assert_eq!(
        journal.lookup(&op_happy),
        JournalLookup::Admitted {
            operation_id: op_happy,
            parameters_digest: params,
            status: JournalStatus::Pending,
        }
    );
    journal
        .verify_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        )
        .unwrap();
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &params,
            &wrong_lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::LeaseMismatch)
    );

    // Complete operation and verify terminal state rejections.
    journal.mark_completed_for(
        op_happy,
        &lease_1,
        policy_digest,
        clearance_1,
        0,
        b"{\"ok\":true}".to_vec(),
    );
    assert_eq!(
        journal.lookup(&op_happy),
        JournalLookup::Admitted {
            operation_id: op_happy,
            parameters_digest: params,
            status: JournalStatus::Completed,
        }
    );
    assert_eq!(
        journal.acquire_dispatch_lease(
            &op_happy,
            &params,
            &wrong_lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        ),
        Err(ContainmentRejection::JournalAlreadyCompleted)
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_happy,
            &params,
            &lease_1,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalAlreadyCompleted)
    );

    // 3. Expired lease rejection on verify_dispatch_lease AND record_session (cannot promote expired lease).
    let op_expired = ContentHash::hash(b"contract-op-expired");
    let lease_expired = LeaseToken::generate();
    journal.admit(op_expired, params);
    journal
        .acquire_dispatch_lease(
            &op_expired,
            &params,
            &lease_expired,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            past_expiry(),
        )
        .unwrap();
    assert!(matches!(
        journal.try_record_session_for(
            op_expired,
            &lease_expired,
            policy_digest,
            clearance_1,
            "sessions/expired-bypass",
        ),
        Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_expired
    ));
    assert_eq!(
        journal.lookup(&op_expired),
        JournalLookup::Admitted {
            operation_id: op_expired,
            parameters_digest: params,
            status: JournalStatus::Leased,
        }
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_expired,
            &params,
            &lease_expired,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::LeaseExpired)
    );
    // Expired lease cannot be promoted to InFlight via record_session.
    assert!(matches!(
        journal.try_record_session_for(
            op_expired,
            &lease_expired,
            policy_digest,
            clearance_1,
            "sessions/expired-bypass",
        ),
        Err(JournalError::LeaseExpired { operation_id }) if operation_id == op_expired
    ));
    assert_eq!(
        journal.lookup(&op_expired),
        JournalLookup::Admitted {
            operation_id: op_expired,
            parameters_digest: params,
            status: JournalStatus::Leased,
        }
    );

    // 4. Reconciliation lease resume from ManualReconciliationRequired and InFlight.
    let op_rec = ContentHash::hash(b"contract-op-reconcile");
    let lease_rec = LeaseToken::generate();
    journal.admit(op_rec, params);
    journal
        .acquire_dispatch_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        )
        .unwrap();
    journal.record_session_for(
        op_rec,
        &lease_rec,
        policy_digest,
        clearance_1,
        "sessions/contract-rec-1",
    );
    journal.mark_manual_reconciliation_for(op_rec, &lease_rec, policy_digest, clearance_1, 0);
    assert_eq!(
        journal.lookup(&op_rec),
        JournalLookup::Admitted {
            operation_id: op_rec,
            parameters_digest: params,
            status: JournalStatus::ManualReconciliationRequired,
        }
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalManualReconciliationRequired)
    );
    assert_eq!(
        journal.resume_reconciliation_lease(
            &op_rec,
            &wrong_params,
            &lease_rec,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalConflict)
    );
    assert_eq!(
        journal.resume_reconciliation_lease(
            &op_rec,
            &params,
            &wrong_lease,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::LeaseMismatch)
    );
    assert_eq!(
        journal.resume_reconciliation_lease(
            &op_rec,
            &params,
            &lease_rec,
            &wrong_policy,
            &clearance_2,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PolicyDigestMismatch {
            expected: policy_digest,
            found: wrong_policy,
        })
    );
    assert_eq!(
        journal.resume_reconciliation_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_2,
            &wrong_evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
            expected: evidence_digest,
            found: wrong_evidence_digest,
        })
    );

    // Valid resume transitions ManualReconciliationRequired -> InFlight with new clearance hash and incremented epoch.
    let epoch_1 = journal
        .resume_reconciliation_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        )
        .unwrap();
    assert_eq!(epoch_1, 1);
    assert_eq!(
        journal.lookup(&op_rec),
        JournalLookup::Admitted {
            operation_id: op_rec,
            parameters_digest: params,
            status: JournalStatus::Pending,
        }
    );
    journal
        .verify_dispatch_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            epoch_1,
        )
        .unwrap();
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::FencingEpochMismatch {
            expected: 1,
            found: 0,
        })
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            epoch_1,
        ),
        Err(ContainmentRejection::SafetyClearanceMismatch {
            field: "safety_clearance_hash".into(),
        })
    );

    // Duplicate resume while already InFlight is rejected as defense in depth.
    assert_eq!(
        journal.resume_reconciliation_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_3,
            &evidence_digest,
            epoch_1,
        ),
        Err(ContainmentRejection::JournalInFlight)
    );
    // Stale fencing epoch fails closed on verify_dispatch_lease.
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::FencingEpochMismatch {
            expected: epoch_1,
            found: 0,
        })
    );
    journal
        .verify_dispatch_lease(
            &op_rec,
            &params,
            &lease_rec,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            epoch_1,
        )
        .unwrap();

    // 5. AwaitingReview and Failed states.
    let op_review = ContentHash::hash(b"contract-op-review");
    let lease_review = LeaseToken::generate();
    journal.admit(op_review, params);
    journal
        .acquire_dispatch_lease(
            &op_review,
            &params,
            &lease_review,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        )
        .unwrap();
    journal.record_session_for(
        op_review,
        &lease_review,
        policy_digest,
        clearance_1,
        "sessions/contract-review",
    );
    journal.mark_awaiting_review_for(
        op_review,
        &lease_review,
        policy_digest,
        clearance_1,
        0,
        b"{\"review\":true}".to_vec(),
    );
    assert_eq!(
        journal.lookup(&op_review),
        JournalLookup::Admitted {
            operation_id: op_review,
            parameters_digest: params,
            status: JournalStatus::AwaitingReview,
        }
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_review,
            &params,
            &lease_review,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalAwaitingReview)
    );

    let op_failed = ContentHash::hash(b"contract-op-failed");
    let lease_failed = LeaseToken::generate();
    journal.admit(op_failed, params);
    journal
        .acquire_dispatch_lease(
            &op_failed,
            &params,
            &lease_failed,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        )
        .unwrap();
    journal.mark_failed_for(op_failed, &lease_failed, policy_digest, clearance_1, 0);
    assert_eq!(
        journal.get_entry_for(&op_failed).unwrap().lease_expires_at,
        None
    );
    assert_eq!(
        journal.lookup(&op_failed),
        JournalLookup::Admitted {
            operation_id: op_failed,
            parameters_digest: params,
            status: JournalStatus::Failed,
        }
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_failed,
            &params,
            &lease_failed,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalPriorFailure)
    );

    // 6. Conflicted entry behavior.
    let op_conflict = ContentHash::hash(b"contract-op-conflict");
    journal.admit(op_conflict, params);
    journal.admit(op_conflict, wrong_params);
    assert_eq!(journal.lookup(&op_conflict), JournalLookup::Conflict);
    assert_eq!(
        journal.acquire_dispatch_lease(
            &op_conflict,
            &params,
            &LeaseToken::generate(),
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        ),
        Err(ContainmentRejection::JournalConflict)
    );
    assert_eq!(
        journal.verify_dispatch_lease(
            &op_conflict,
            &params,
            &LeaseToken::generate(),
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        ),
        Err(ContainmentRejection::JournalConflict)
    );
}

#[test]
fn contract_in_memory() {
    let journal = InMemoryJournal::new();
    run_journal_store_contract(&journal);
}

#[test]
fn contract_sqlite() {
    let guard = TempFileGuard::new("contract-sqlite", "db");
    let journal = SqliteJournal::open(guard.path()).unwrap();
    run_journal_store_contract(&journal);

    // Persistence across reopen for SqliteJournal.
    let op_persist = ContentHash::hash(b"contract-sqlite-persist");
    let params = ContentHash::hash(b"contract-sqlite-persist-params");
    let policy_digest = ContentHash::hash(b"contract-sqlite-persist-policy");
    let clearance_1 = ContentHash::hash(b"contract-sqlite-persist-clearance-1");
    let clearance_2 = ContentHash::hash(b"contract-sqlite-persist-clearance-2");
    let evidence_digest = ContentHash::hash(b"contract-sqlite-persist-evidence-1");
    let wrong_evidence_digest = ContentHash::hash(b"contract-sqlite-persist-evidence-wrong");
    let lease = LeaseToken::generate();

    journal.admit_operation(op_persist, params).unwrap();
    journal
        .acquire_dispatch_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        )
        .unwrap();
    drop(journal);

    let reopened = SqliteJournal::open(guard.path()).unwrap();
    assert_eq!(
        reopened.lookup(&op_persist),
        JournalLookup::Admitted {
            operation_id: op_persist,
            parameters_digest: params,
            status: JournalStatus::Leased,
        }
    );
    reopened
        .verify_dispatch_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        )
        .unwrap();
    assert_eq!(
        reopened.verify_dispatch_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_1,
            &wrong_evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
            expected: wrong_evidence_digest,
            found: evidence_digest,
        })
    );
    assert_eq!(
        reopened.acquire_dispatch_lease(
            &op_persist,
            &params,
            &LeaseToken::generate(),
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        ),
        Err(ContainmentRejection::JournalInFlight)
    );

    let persist_proof =
        SessionPromotionProof::for_test(op_persist, lease.clone(), policy_digest, clearance_1);
    reopened
        .record_session(
            op_persist,
            &persist_proof,
            "sessions/sqlite-persist-1",
            None,
        )
        .unwrap();
    let persist_commit = arkhe_jules_journal::ReconciliationCommitProof::for_test(
        op_persist,
        lease.clone(),
        policy_digest,
        clearance_1,
    );
    reopened
        .mark_manual_reconciliation(op_persist, &persist_commit, 0)
        .unwrap();
    drop(reopened);

    let reopened_again = SqliteJournal::open(guard.path()).unwrap();
    assert_eq!(
        reopened_again.lookup(&op_persist),
        JournalLookup::Admitted {
            operation_id: op_persist,
            parameters_digest: params,
            status: JournalStatus::ManualReconciliationRequired,
        }
    );
    assert_eq!(
        reopened_again.resume_reconciliation_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_2,
            &wrong_evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
            expected: evidence_digest,
            found: wrong_evidence_digest,
        })
    );
    let next_epoch = reopened_again
        .resume_reconciliation_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            0,
        )
        .unwrap();
    assert_eq!(next_epoch, 1);
    reopened_again
        .verify_dispatch_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_2,
            &evidence_digest,
            next_epoch,
        )
        .unwrap();
}

#[test]
fn contract_file() {
    let guard = TempFileGuard::new("contract-file", "json");
    let journal = FileJournal::open(guard.path()).unwrap();
    run_journal_store_contract(&journal);

    // Persistence across reopen for FileJournal.
    let op_persist = ContentHash::hash(b"contract-file-persist");
    let params = ContentHash::hash(b"contract-file-persist-params");
    let policy_digest = ContentHash::hash(b"contract-file-persist-policy");
    let clearance_1 = ContentHash::hash(b"contract-file-persist-clearance-1");
    let evidence_digest = ContentHash::hash(b"contract-file-persist-evidence-1");
    let wrong_evidence_digest = ContentHash::hash(b"contract-file-persist-evidence-wrong");
    let lease = LeaseToken::generate();

    journal.admit_operation(op_persist, params).unwrap();
    journal
        .acquire_dispatch_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            future_expiry(),
        )
        .unwrap();
    drop(journal);

    let reopened = FileJournal::open(guard.path()).unwrap();
    assert_eq!(
        reopened.lookup(&op_persist),
        JournalLookup::Admitted {
            operation_id: op_persist,
            parameters_digest: params,
            status: JournalStatus::Leased,
        }
    );
    reopened
        .verify_dispatch_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_1,
            &evidence_digest,
            0,
        )
        .unwrap();
    assert_eq!(
        reopened.verify_dispatch_lease(
            &op_persist,
            &params,
            &lease,
            &policy_digest,
            &clearance_1,
            &wrong_evidence_digest,
            0,
        ),
        Err(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
            expected: wrong_evidence_digest,
            found: evidence_digest,
        })
    );
}
