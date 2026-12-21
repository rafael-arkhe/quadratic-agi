use arkhe_jules_core::{
    CognitiveOperation, ContentHash, Did, RequestIdentity, SelfCheckResult, Timestamp, WorkIntent,
    WorkIntentType, WorkerExecutionRecord,
};
use arkhe_jules_journal::{
    ContentAddressedEvidenceStore, EvidenceStoreError, SqliteJournal, Status as JournalEntryStatus,
};
use arkhe_jules_kernel::{
    approval_signing_payload, pre_dispatch_evidence_digest, put_evidence,
    safety_clearance_evidence_hash, Binding, ContainmentGate, ContainmentRejection, Evidence,
    EvidenceKindRequirement, EvidenceStore, GateDecision, GatePhase, InMemoryEvidenceStore,
    PolicyError, PolicyEvaluator, RequiredEvidence, SafetyClearance, SignerAttestation, SignerRole,
    SqliteEvidenceStore, SqliteEvidenceStoreExt, TrustedKeyRegistry,
};
use ed25519_dalek::{Signer, SigningKey};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static SEAM_COUNTER: AtomicU64 = AtomicU64::new(0);

const WORKER_MODULE: &str = "jules-seam-worker-v1";
const APPROVER_ID: &str = "seam-approver-1";
const SAFETY_PLANE_ID: &str = "seam-safety-plane-1";

struct TempSqliteGuard {
    path: PathBuf,
}

impl TempSqliteGuard {
    fn new(name: &str) -> Self {
        let seq = SEAM_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "arkhe-jules-seam-{name}-{}-{seq}.db",
            std::process::id()
        ));
        Self::cleanup(&path);
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
    }
}

impl Drop for TempSqliteGuard {
    fn drop(&mut self) {
        Self::cleanup(&self.path);
    }
}

struct SeamPolicy {
    digest: ContentHash,
    approval_hash: ContentHash,
}

impl PolicyEvaluator for SeamPolicy {
    fn policy_digest(&self) -> ContentHash {
        self.digest
    }

    fn required_evidence(
        &self,
        _intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<Vec<RequiredEvidence>, PolicyError> {
        if policy_digest != &self.digest {
            return Err(PolicyError::DigestMismatch);
        }
        match phase {
            GatePhase::PreDispatch => Ok(vec![RequiredEvidence {
                evidence_kind: EvidenceKindRequirement::Approval { min_signers: 1 },
                evidence_hash: Some(self.approval_hash),
            }]),
            GatePhase::PostExecution => Ok(vec![RequiredEvidence {
                evidence_kind: EvidenceKindRequirement::WorkerExecution {
                    allowed_modules: vec![WORKER_MODULE.into()],
                    allowed_operations: vec![CognitiveOperation::Decide],
                    binding: Binding::OperationId,
                },
                evidence_hash: None,
            }]),
            GatePhase::Promotion => Ok(vec![
                RequiredEvidence {
                    evidence_kind: EvidenceKindRequirement::WorkerExecution {
                        allowed_modules: vec![WORKER_MODULE.into()],
                        allowed_operations: vec![CognitiveOperation::Decide],
                        binding: Binding::OperationId,
                    },
                    evidence_hash: None,
                },
                RequiredEvidence {
                    evidence_kind: EvidenceKindRequirement::Approval { min_signers: 1 },
                    evidence_hash: None,
                },
            ]),
        }
    }
}

fn sign_clearance(
    intent: &WorkIntent,
    policy_digest: ContentHash,
    model_weights_hash: ContentHash,
    safety_key: &SigningKey,
    ttl_secs: i64,
) -> SafetyClearance {
    let now = Timestamp::now();
    let mut clearance = SafetyClearance {
        operation_id: intent.operation_id(),
        parameters_digest: intent.parameters_digest(),
        policy_digest,
        model_weights_hash,
        workload_id: ContentHash::hash(b"containment-seam-workload-v1"),
        phase: GatePhase::PreDispatch,
        issued_at: now,
        expires_at: Timestamp::from_secs(now.0.saturating_add(ttl_secs)),
        signer_key_id: SAFETY_PLANE_ID.into(),
        signature: vec![],
    };
    let payload = clearance.signing_payload().unwrap();
    clearance.signature = safety_key.sign(payload.as_bytes()).to_bytes().to_vec();
    clearance
}

fn make_signed_wer(intent: &WorkIntent, worker_key: &SigningKey) -> WorkerExecutionRecord {
    let mut record = WorkerExecutionRecord {
        prev_hash: None,
        record_hash: ContentHash::ZERO,
        module_id: WORKER_MODULE.into(),
        module_version: "1.0.0".into(),
        operation: CognitiveOperation::Decide,
        inputs: vec![intent.operation_id()],
        output: ContentHash::hash(b"seam-output"),
        self_check: SelfCheckResult::Pass,
        completed_at: Timestamp::from_secs(1_700_000_005),
        signature: None,
    }
    .finalized()
    .unwrap();
    let sig = worker_key.sign(record.record_hash.as_bytes());
    record.signature = Some(sig.to_bytes().to_vec());
    record
}

fn build_gate(
    policy_digest: ContentHash,
    approval_hash: ContentHash,
    evidence: Arc<dyn EvidenceStore>,
    journal: Arc<SqliteJournal>,
    keys: TrustedKeyRegistry,
) -> ContainmentGate {
    ContainmentGate::try_new(
        policy_digest,
        Box::new(SeamPolicy {
            digest: policy_digest,
            approval_hash,
        }),
        evidence,
        journal,
        keys,
    )
    .expect("valid seam containment gate")
}

#[test]
fn containment_gate_sqlite_lease_acquisition_verification_and_restart_durability() {
    let guard = TempSqliteGuard::new("containment-durability");
    let policy_digest = ContentHash::hash(b"seam-policy-v1");
    let weights_hash = ContentHash::hash(b"seam-weights-v1");
    let intent = WorkIntent {
        requested_by: Did("did:arkhe:seam-tester".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(b"owner/repo"),
        parameters: b"{\"prompt\":\"verify sqlite seam\"}".to_vec(),
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(b"seam-req-1")),
        created_at: Timestamp::from_secs(1_700_000_000),
    };
    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    let approval_hash = ContentHash::hash(b"seam-approval-1");

    let approver_key = SigningKey::from_bytes(&[31u8; 32]);
    let worker_key = SigningKey::from_bytes(&[32u8; 32]);
    let safety_key = SigningKey::from_bytes(&[33u8; 32]);

    let mut keys = TrustedKeyRegistry::try_new(weights_hash).unwrap();
    keys.register(
        APPROVER_ID,
        SignerRole::Approver,
        approver_key.verifying_key(),
    );
    keys.register(
        WORKER_MODULE,
        SignerRole::Worker,
        worker_key.verifying_key(),
    );
    keys.register(
        SAFETY_PLANE_ID,
        SignerRole::SafetyPlane,
        safety_key.verifying_key(),
    );

    let store = Arc::new(InMemoryEvidenceStore::new());
    let approval_sig =
        approver_key.sign(approval_signing_payload(&approval_hash, &op_id).as_bytes());
    store.insert(
        approval_hash,
        Evidence::Approval {
            record_hash: approval_hash,
            operation_id: op_id,
            approvals: vec![SignerAttestation {
                key_id: APPROVER_ID.into(),
                signature: approval_sig.to_bytes().to_vec(),
            }],
        },
    );
    let initial_clearance = sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
    store.insert(
        safety_clearance_evidence_hash(&op_id, &params_digest, &policy_digest),
        Evidence::SafetyClearance(initial_clearance.clone()),
    );
    let wer = make_signed_wer(&intent, &worker_key);
    store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

    // Phase 1: Admit and acquire lease through ContainmentGate backed by SqliteJournal.
    let permit = {
        let journal = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        journal.admit_operation(op_id, params_digest).unwrap();
        let gate = build_gate(
            policy_digest,
            approval_hash,
            store.clone(),
            journal.clone(),
            keys.clone(),
        );

        let permit = match gate.authorize_dispatch_with_clearance(&intent, &initial_clearance) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        };

        // Immediate double-dispatch must fail closed.
        assert_eq!(
            gate.authorize_dispatch_with_clearance(&intent, &initial_clearance),
            GateDecision::Reject(ContainmentRejection::JournalInFlight)
        );
        permit
    };

    // Phase 2: Simulate daemon restart — reopen SqliteJournal and rebuild ContainmentGate.
    {
        let reopened = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let restarted_gate = build_gate(
            policy_digest,
            approval_hash,
            store.clone(),
            reopened.clone(),
            keys.clone(),
        );

        // Lease survived restart: double-dispatch is still rejected.
        assert_eq!(
            restarted_gate.authorize_dispatch_with_clearance(&intent, &initial_clearance),
            GateDecision::Reject(ContainmentRejection::JournalInFlight)
        );

        // Post-execution verification succeeds against the reopened SQLite lease.
        assert!(matches!(
            restarted_gate.verify_execution(&intent, &permit, Some(&wer)),
            GateDecision::Allow { .. }
        ));

        // Persist session using the sealed SessionPromotionProof and move to ManualReconciliationRequired.
        let promo_proof = permit
            .session_promotion_proof()
            .expect("dispatch permit must carry SessionPromotionProof");
        assert!(permit.reconciliation_commit_proof().is_none());
        reopened
            .record_session(op_id, promo_proof, "sessions/seam-1", None)
            .unwrap();
        assert!(
            reopened
                .get_entry(&op_id)
                .unwrap()
                .unwrap()
                .lease_expires_at
                .is_none(),
            "lease_expires_at must be cleared on InFlight promotion"
        );
        // Abort-scoped proof from pre-dispatch permit must never allow positive completion.
        assert!(matches!(
            reopened.mark_completed(
                op_id,
                permit.abort_commit_proof(),
                permit.fencing_epoch(),
                b"{\"bypass\":true}".to_vec(),
            ),
            Err(arkhe_jules_journal::JournalError::InvalidTransition { .. })
        ));
        reopened
            .mark_manual_reconciliation(op_id, permit.abort_commit_proof(), permit.fencing_epoch())
            .unwrap();
    }

    // Phase 3: Second restart — reconcile through ContainmentGate and complete.
    let rec_permit = {
        let reopened = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let reconciled_gate = build_gate(
            policy_digest,
            approval_hash,
            store.clone(),
            reopened.clone(),
            keys.clone(),
        );

        let fresh_clearance =
            sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);

        // Missing pre-dispatch approval evidence must fail closed without mutating journal status.
        let empty_store = Arc::new(InMemoryEvidenceStore::new());
        let missing_approval_gate = build_gate(
            policy_digest,
            approval_hash,
            empty_store,
            reopened.clone(),
            keys.clone(),
        );
        assert_eq!(
            missing_approval_gate.authorize_reconciliation(
                &intent,
                permit.lease_token(),
                &fresh_clearance,
                0,
            ),
            GateDecision::Reject(ContainmentRejection::MissingEvidence {
                hash: approval_hash,
            })
        );
        assert_eq!(
            reopened.get_entry(&op_id).unwrap().unwrap().status,
            JournalEntryStatus::ManualReconciliationRequired
        );

        let rec_permit = match reconciled_gate.authorize_reconciliation(
            &intent,
            permit.lease_token(),
            &fresh_clearance,
            0,
        ) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit on reconciliation, got {other:?}"),
        };
        assert_eq!(rec_permit.fencing_epoch(), 1);
        assert_eq!(rec_permit.evidence_refs(), &[approval_hash]);
        assert!(rec_permit.session_promotion_proof().is_none());
        assert!(rec_permit.reconciliation_commit_proof().is_some());

        // Replaying reconciliation while already InFlight must fail closed as defense in depth.
        assert_eq!(
            reconciled_gate.authorize_reconciliation(
                &intent,
                permit.lease_token(),
                &fresh_clearance,
                0,
            ),
            GateDecision::Reject(ContainmentRejection::JournalInFlight)
        );

        let commit_proof = match reconciled_gate.verify_execution(&intent, &rec_permit, Some(&wer))
        {
            GateDecision::Allow {
                evidence_refs,
                policy_digest: pd,
                commit_proof,
            } => {
                assert_eq!(evidence_refs, vec![approval_hash, wer.record_hash]);
                assert_eq!(pd, policy_digest);
                commit_proof
            }
            other => panic!("expected Allow on reconciled verify_execution, got {other:?}"),
        };

        // Stale permit from initial dispatch (epoch 0) fails verify_execution after reconciliation bumped epoch to 1.
        assert_eq!(
            reconciled_gate.verify_execution(&intent, &permit, Some(&wer)),
            GateDecision::Reject(ContainmentRejection::FencingEpochMismatch {
                expected: 1,
                found: 0,
            })
        );

        reopened
            .reconcile_to_completed(
                op_id,
                &commit_proof,
                rec_permit.fencing_epoch(),
                b"{\"done\":true}".to_vec(),
            )
            .unwrap();
        rec_permit
    };

    // Phase 4: Third restart — completed status is durable and blocks replay.
    {
        let reopened = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let final_gate = build_gate(policy_digest, approval_hash, store.clone(), reopened, keys);

        assert_eq!(
            final_gate.authorize_dispatch_with_clearance(&intent, &initial_clearance),
            GateDecision::Reject(ContainmentRejection::JournalAlreadyCompleted)
        );
        assert_eq!(
            final_gate.verify_execution(&intent, &rec_permit, Some(&wer)),
            GateDecision::Reject(ContainmentRejection::JournalAlreadyCompleted)
        );
    }
}

#[test]
fn containment_gate_sqlite_restart_rejects_missing_or_substituted_reconciliation_approvals() {
    let guard = TempSqliteGuard::new("containment-rec-reject");
    let policy_digest = ContentHash::hash(b"seam-rec-policy-v1");
    let weights_hash = ContentHash::hash(b"seam-rec-weights-v1");
    let intent = WorkIntent {
        requested_by: Did("did:arkhe:seam-tester".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(b"owner/repo"),
        parameters: b"{\"prompt\":\"verify sqlite reconciliation digest pinning\"}".to_vec(),
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(b"seam-rec-req-1")),
        created_at: Timestamp::from_secs(1_700_000_000),
    };
    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    let original_approval_hash = ContentHash::hash(b"seam-approval-orig");
    let substituted_approval_hash = ContentHash::hash(b"seam-approval-substituted");

    let approver_key = SigningKey::from_bytes(&[41u8; 32]);
    let worker_key = SigningKey::from_bytes(&[42u8; 32]);
    let safety_key = SigningKey::from_bytes(&[43u8; 32]);

    let mut keys = TrustedKeyRegistry::try_new(weights_hash).unwrap();
    keys.register(
        APPROVER_ID,
        SignerRole::Approver,
        approver_key.verifying_key(),
    );
    keys.register(
        WORKER_MODULE,
        SignerRole::Worker,
        worker_key.verifying_key(),
    );
    keys.register(
        SAFETY_PLANE_ID,
        SignerRole::SafetyPlane,
        safety_key.verifying_key(),
    );

    let original_store = Arc::new(InMemoryEvidenceStore::new());
    let orig_sig =
        approver_key.sign(approval_signing_payload(&original_approval_hash, &op_id).as_bytes());
    original_store.insert(
        original_approval_hash,
        Evidence::Approval {
            record_hash: original_approval_hash,
            operation_id: op_id,
            approvals: vec![SignerAttestation {
                key_id: APPROVER_ID.into(),
                signature: orig_sig.to_bytes().to_vec(),
            }],
        },
    );
    let initial_clearance = sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
    original_store.insert(
        safety_clearance_evidence_hash(&op_id, &params_digest, &policy_digest),
        Evidence::SafetyClearance(initial_clearance),
    );

    // Phase 1: Dispatch and crash into ManualReconciliationRequired with persisted digest.
    let permit = {
        let journal = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        journal.admit_operation(op_id, params_digest).unwrap();
        let gate = build_gate(
            policy_digest,
            original_approval_hash,
            original_store.clone(),
            journal.clone(),
            keys.clone(),
        );
        let permit = match gate.authorize_dispatch(&intent) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        };
        journal
            .record_session(
                op_id,
                permit.session_promotion_proof().unwrap(),
                "sessions/seam-rec-1",
                None,
            )
            .unwrap();
        journal
            .mark_manual_reconciliation(op_id, permit.abort_commit_proof(), permit.fencing_epoch())
            .unwrap();
        permit
    };

    // Phase 2: Restart with empty EvidenceStore -> rejected with MissingEvidence.
    {
        let reopened = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let empty_store = Arc::new(InMemoryEvidenceStore::new());
        let gate = build_gate(
            policy_digest,
            original_approval_hash,
            empty_store,
            reopened.clone(),
            keys.clone(),
        );
        let fresh_clearance =
            sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
        assert_eq!(
            gate.authorize_reconciliation(&intent, permit.lease_token(), &fresh_clearance, 0),
            GateDecision::Reject(ContainmentRejection::MissingEvidence {
                hash: original_approval_hash,
            })
        );
        assert_eq!(
            reopened.get_status(&op_id).unwrap(),
            Some(arkhe_jules_journal::Status::ManualReconciliationRequired)
        );
    }

    // Phase 3: Restart with a different validly signed approval -> rejected with PreDispatchEvidenceDigestMismatch.
    {
        let reopened = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let substituted_store = Arc::new(InMemoryEvidenceStore::new());
        let sub_sig = approver_key
            .sign(approval_signing_payload(&substituted_approval_hash, &op_id).as_bytes());
        substituted_store.insert(
            substituted_approval_hash,
            Evidence::Approval {
                record_hash: substituted_approval_hash,
                operation_id: op_id,
                approvals: vec![SignerAttestation {
                    key_id: APPROVER_ID.into(),
                    signature: sub_sig.to_bytes().to_vec(),
                }],
            },
        );
        let gate = build_gate(
            policy_digest,
            substituted_approval_hash,
            substituted_store,
            reopened.clone(),
            keys,
        );
        let fresh_clearance =
            sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
        assert_eq!(
            gate.authorize_reconciliation(&intent, permit.lease_token(), &fresh_clearance, 0),
            GateDecision::Reject(ContainmentRejection::PreDispatchEvidenceDigestMismatch {
                expected: pre_dispatch_evidence_digest(&[original_approval_hash]),
                found: pre_dispatch_evidence_digest(&[substituted_approval_hash]),
            })
        );
        assert_eq!(
            reopened.get_status(&op_id).unwrap(),
            Some(arkhe_jules_journal::Status::ManualReconciliationRequired)
        );
    }
}

#[test]
fn content_addressed_evidence_store_persists_across_sqlite_restart_and_fails_closed_on_tamper() {
    let journal_guard = TempSqliteGuard::new("evidence-seam-journal");
    let evidence_guard = TempSqliteGuard::new("evidence-seam-store");
    let policy_digest = ContentHash::hash(b"seam-evidence-policy-v1");
    let weights_hash = ContentHash::hash(b"seam-evidence-weights-v1");
    let intent = WorkIntent {
        requested_by: Did("did:arkhe:seam-evidence".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(b"rafael-arkhe/quadratic-agi"),
        parameters: b"{\"prompt\":\"verify sqlite content-addressed evidence store\"}".to_vec(),
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(b"seam-evidence-restart-1")),
        created_at: Timestamp::from_secs(1_700_000_000),
    };
    let op_id = intent.operation_id();
    let approval_hash = ContentHash::hash(b"seam-evidence-approval-v1");

    let approver_key = SigningKey::from_bytes(&[71u8; 32]);
    let safety_key = SigningKey::from_bytes(&[72u8; 32]);
    let worker_key = SigningKey::from_bytes(&[73u8; 32]);
    let mut keys = TrustedKeyRegistry::try_new(weights_hash).unwrap();
    keys.register(
        APPROVER_ID,
        SignerRole::Approver,
        approver_key.verifying_key(),
    );
    keys.register(
        SAFETY_PLANE_ID,
        SignerRole::SafetyPlane,
        safety_key.verifying_key(),
    );
    keys.register(
        WORKER_MODULE,
        SignerRole::Worker,
        worker_key.verifying_key(),
    );

    let approval_sig =
        approver_key.sign(approval_signing_payload(&approval_hash, &op_id).as_bytes());
    let approval_ev = Evidence::Approval {
        record_hash: approval_hash,
        operation_id: op_id,
        approvals: vec![SignerAttestation {
            key_id: APPROVER_ID.into(),
            signature: approval_sig.to_bytes().to_vec(),
        }],
    };
    let clearance = sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
    let clearance_key =
        safety_clearance_evidence_hash(&op_id, &intent.parameters_digest(), &policy_digest);
    let worker_record = make_signed_wer(&intent, &worker_key);
    let worker_key_hash = worker_record.record_hash;

    // Phase 1: Persist evidence into ContentAddressedEvidenceStore, dispatch, and crash into ManualReconciliationRequired.
    let (permit, receipt_count) = {
        let journal = Arc::new(SqliteJournal::open(journal_guard.path()).unwrap());
        journal
            .admit_operation(op_id, intent.parameters_digest())
            .unwrap();
        let evidence =
            Arc::new(ContentAddressedEvidenceStore::open(evidence_guard.path()).unwrap());
        put_evidence(&evidence, approval_hash, &approval_ev).unwrap();
        put_evidence(
            &evidence,
            clearance_key,
            &Evidence::SafetyClearance(clearance),
        )
        .unwrap();
        put_evidence(
            &evidence,
            worker_key_hash,
            &Evidence::WorkerExecution(worker_record),
        )
        .unwrap();

        let head = evidence.verify_integrity().unwrap();
        let gate = ContainmentGate::try_new(
            policy_digest,
            Box::new(SeamPolicy {
                digest: policy_digest,
                approval_hash,
            }),
            evidence.clone(),
            journal.clone(),
            keys.clone(),
        )
        .unwrap();

        let permit = match gate.authorize_dispatch(&intent) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit with ContentAddressedEvidenceStore, got {other:?}"),
        };
        journal
            .record_session(
                op_id,
                permit
                    .session_promotion_proof()
                    .expect("dispatch permit must carry session promotion proof"),
                "sessions/seam-ev-1",
                None,
            )
            .unwrap();
        journal
            .mark_manual_reconciliation(op_id, permit.abort_commit_proof(), permit.fencing_epoch())
            .unwrap();
        (permit, head.count)
    };
    assert_eq!(receipt_count, 3);

    // Phase 2: Reopen both SQLite stores after simulated restart — reconciliation must succeed without re-inserting approval!
    {
        let reopened_journal = Arc::new(SqliteJournal::open(journal_guard.path()).unwrap());
        let reopened_evidence =
            Arc::new(ContentAddressedEvidenceStore::open(evidence_guard.path()).unwrap());
        assert_eq!(reopened_evidence.verify_integrity().unwrap().count, 3);
        assert!(reopened_evidence.get(&approval_hash).is_some());
        assert!(reopened_evidence.get(&worker_key_hash).is_some());

        let gate = ContainmentGate::try_new(
            policy_digest,
            Box::new(SeamPolicy {
                digest: policy_digest,
                approval_hash,
            }),
            reopened_evidence,
            reopened_journal.clone(),
            keys,
        )
        .unwrap();
        let fresh_clearance =
            sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
        match gate.authorize_reconciliation(&intent, permit.lease_token(), &fresh_clearance, 0) {
            GateDecision::Permit(resumed) => {
                assert_eq!(resumed.lease_token(), permit.lease_token());
            }
            other => panic!("expected Permit after restart with persisted evidence, got {other:?}"),
        }
        assert_eq!(
            reopened_journal.get_status(&op_id).unwrap(),
            Some(JournalEntryStatus::InFlight)
        );
    }

    // Phase 3: Tamper with persisted evidence row -> reopen must fail closed with IntegrityViolation.
    {
        let raw_conn = rusqlite::Connection::open(evidence_guard.path()).unwrap();
        raw_conn
            .execute_batch("DROP TRIGGER evidence_records_no_update;")
            .unwrap();
        raw_conn
            .execute(
                "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                rusqlite::params![b"corrupted-json".as_slice(), approval_hash.to_hex()],
            )
            .unwrap();
    }
    assert!(matches!(
        ContentAddressedEvidenceStore::open(evidence_guard.path()),
        Err(EvidenceStoreError::IntegrityViolation { .. })
    ));
}

#[test]
fn containment_gate_sqlite_evidence_store_survives_restart_for_reconciliation() {
    let guard = TempSqliteGuard::new("containment-sqlite-evidence-restart");
    let policy_digest = ContentHash::hash(b"seam-durable-policy-v1");
    let weights_hash = ContentHash::hash(b"seam-durable-weights-v1");
    let intent = WorkIntent {
        requested_by: Did("did:arkhe:seam-durable-tester".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(b"owner/repo"),
        parameters: b"{\"prompt\":\"verify durable sqlite evidence store across restart\"}"
            .to_vec(),
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(b"seam-durable-req-1")),
        created_at: Timestamp::from_secs(1_700_000_000),
    };
    let op_id = intent.operation_id();
    let params_digest = intent.parameters_digest();
    let approval_hash = ContentHash::hash(b"seam-durable-approval-1");

    let approver_key = SigningKey::from_bytes(&[51u8; 32]);
    let worker_key = SigningKey::from_bytes(&[52u8; 32]);
    let safety_key = SigningKey::from_bytes(&[53u8; 32]);

    let mut keys = TrustedKeyRegistry::try_new(weights_hash).unwrap();
    keys.register(
        APPROVER_ID,
        SignerRole::Approver,
        approver_key.verifying_key(),
    );
    keys.register(
        WORKER_MODULE,
        SignerRole::Worker,
        worker_key.verifying_key(),
    );
    keys.register(
        SAFETY_PLANE_ID,
        SignerRole::SafetyPlane,
        safety_key.verifying_key(),
    );

    let approval_sig =
        approver_key.sign(approval_signing_payload(&approval_hash, &op_id).as_bytes());
    let approval = Evidence::Approval {
        record_hash: approval_hash,
        operation_id: op_id,
        approvals: vec![SignerAttestation {
            key_id: APPROVER_ID.into(),
            signature: approval_sig.to_bytes().to_vec(),
        }],
    };
    let initial_clearance = sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
    let wer = make_signed_wer(&intent, &worker_key);

    // Phase 1: Persist evidence solely in SqliteEvidenceStore, dispatch, and crash into ManualReconciliationRequired.
    let permit = {
        let journal = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let evidence_store = Arc::new(SqliteEvidenceStore::from_journal(journal.clone()));
        evidence_store
            .insert_evidence(approval_hash, &approval)
            .unwrap();
        evidence_store
            .insert_evidence(
                safety_clearance_evidence_hash(&op_id, &params_digest, &policy_digest),
                &Evidence::SafetyClearance(initial_clearance.clone()),
            )
            .unwrap();
        evidence_store
            .insert_evidence(wer.record_hash, &Evidence::WorkerExecution(wer.clone()))
            .unwrap();

        journal.admit_operation(op_id, params_digest).unwrap();
        let gate = build_gate(
            policy_digest,
            approval_hash,
            evidence_store,
            journal.clone(),
            keys.clone(),
        );
        let permit = match gate.authorize_dispatch_with_clearance(&intent, &initial_clearance) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        };
        journal
            .record_session(
                op_id,
                permit
                    .session_promotion_proof()
                    .expect("dispatch permit must carry session promotion proof"),
                "sessions/durable-1",
                None,
            )
            .unwrap();
        journal
            .mark_manual_reconciliation(op_id, permit.abort_commit_proof(), permit.fencing_epoch())
            .unwrap();
        permit
    };

    // Phase 2: Simulated process restart — fresh SqliteJournal and SqliteEvidenceStore
    // without re-inserting any approval or worker evidence into memory.
    {
        let reopened = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let reopened_store = Arc::new(SqliteEvidenceStore::from_journal(reopened.clone()));
        assert!(
            reopened_store.get(&approval_hash).is_some(),
            "persisted approval must be readable from SqliteEvidenceStore after restart"
        );

        let gate = build_gate(
            policy_digest,
            approval_hash,
            reopened_store.clone(),
            reopened.clone(),
            keys.clone(),
        );
        let fresh_clearance =
            sign_clearance(&intent, policy_digest, weights_hash, &safety_key, 120);
        let rec_permit =
            match gate.authorize_reconciliation(&intent, permit.lease_token(), &fresh_clearance, 0)
            {
                GateDecision::Permit(p) => p,
                other => {
                    panic!("expected Permit after restart with durable evidence, got {other:?}")
                }
            };
        assert_eq!(rec_permit.evidence_refs(), &[approval_hash]);
        let commit_proof = match gate.verify_execution(&intent, &rec_permit, Some(&wer)) {
            GateDecision::Allow {
                evidence_refs,
                policy_digest: pd,
                commit_proof,
            } => {
                assert_eq!(evidence_refs, vec![approval_hash, wer.record_hash]);
                assert_eq!(pd, policy_digest);
                commit_proof
            }
            other => panic!("expected Allow on verify_execution, got {other:?}"),
        };
        reopened
            .mark_completed(
                op_id,
                &commit_proof,
                rec_permit.fencing_epoch(),
                b"{\"done\":true}".to_vec(),
            )
            .unwrap();
    }

    // Phase 3: Second restart — completed status and durable approval remain intact.
    {
        let reopened = Arc::new(SqliteJournal::open(guard.path()).unwrap());
        let reopened_store = Arc::new(SqliteEvidenceStore::from_journal(reopened.clone()));
        match reopened_store.get(&approval_hash) {
            Some(Evidence::Approval {
                record_hash,
                operation_id,
                approvals,
            }) => {
                assert_eq!(record_hash, approval_hash);
                assert_eq!(operation_id, op_id);
                assert_eq!(approvals.len(), 1);
                assert_eq!(approvals[0].key_id, APPROVER_ID);
            }
            other => panic!("expected persisted Approval evidence, got {other:?}"),
        }
        let gate = build_gate(policy_digest, approval_hash, reopened_store, reopened, keys);
        assert_eq!(
            gate.authorize_dispatch_with_clearance(&intent, &initial_clearance),
            GateDecision::Reject(ContainmentRejection::JournalAlreadyCompleted)
        );
    }
}

#[test]
fn content_addressed_evidence_store_avoids_full_table_rescan_on_hot_reads_and_appends() {
    let evidence_guard = TempSqliteGuard::new("evidence-incremental-hotpath");
    let store = ContentAddressedEvidenceStore::open(evidence_guard.path()).unwrap();
    assert_eq!(
        store.full_scan_count(),
        1,
        "abertura inicial deve executar exatamente uma varredura completa"
    );

    const TOTAL_RECORDS: usize = 64;
    let mut keys = Vec::with_capacity(TOTAL_RECORDS);
    let mut receipts = Vec::with_capacity(TOTAL_RECORDS);
    for idx in 0..TOTAL_RECORDS {
        let key = ContentHash::hash(format!("hotpath-evidence-key-{idx}").as_bytes());
        let payload = format!("{{\"seq_hint\":{idx},\"kind\":\"hotpath-evidence\"}}").into_bytes();
        let receipt = store.put_raw(key, &payload).unwrap();
        keys.push(key);
        receipts.push((receipt, payload));
    }
    assert_eq!(
        store.full_scan_count(),
        1,
        "put_raw em caminho quente não deve reexecutar verify_chain_and_build_mmr"
    );

    // Leituras quentes devem retornar os bytes íntegros sem varredura completa.
    for (idx, key) in keys.iter().enumerate() {
        let fetched = store.get_raw(key).unwrap().expect("evidence must exist");
        assert_eq!(fetched, receipts[idx].1);
    }
    assert_eq!(
        store.full_scan_count(),
        1,
        "get_raw em caminho quente não deve reexecutar verify_chain_and_build_mmr"
    );

    // Provas de inclusão devem resolver leaf_index em O(1) e prova em O(log N) sem full scan.
    let latest_root = receipts.last().unwrap().0.mmr_root;
    for &idx in &[0usize, TOTAL_RECORDS / 2, TOTAL_RECORDS - 1] {
        let (leaf, proof, root) = store
            .generate_inclusion_proof(&keys[idx])
            .unwrap()
            .expect("inclusion proof must exist");
        assert_eq!(leaf, receipts[idx].0.chain_hash);
        assert_eq!(root, latest_root);
        assert_eq!(proof.leaf_index, idx as u64);
        assert_eq!(proof.total_leaves, TOTAL_RECORDS as u64);
    }
    assert_eq!(
        store.full_scan_count(),
        1,
        "generate_inclusion_proof não deve reexecutar verify_chain_and_build_mmr"
    );

    // Adultera diretamente no SQLite o registro #0 via outra conexão:
    // `PRAGMA data_version` detecta o commit externo e todas as operações falham fechado.
    {
        let raw_conn = rusqlite::Connection::open(evidence_guard.path()).unwrap();
        raw_conn
            .execute_batch("DROP TRIGGER evidence_records_no_update;")
            .unwrap();
        raw_conn
            .execute(
                "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                rusqlite::params![b"tampered-cold-row-0".as_slice(), keys[0].to_hex()],
            )
            .unwrap();
    }

    // 1) Leituras, append e provas detectam o commit externo via `PRAGMA data_version` e
    //    falham fechado com `IntegrityViolation`.
    assert!(matches!(
        store.get_raw(&keys[0]),
        Err(EvidenceStoreError::IntegrityViolation { .. })
    ));
    let intact_idx = TOTAL_RECORDS - 1;
    assert!(matches!(
        store.get_raw(&keys[intact_idx]),
        Err(EvidenceStoreError::IntegrityViolation { .. })
    ));
    let extra_key = ContentHash::hash(b"hotpath-evidence-key-extra");
    assert!(matches!(
        store.put_raw(
            extra_key,
            b"{\"kind\":\"hotpath-append-after-cold-tamper\"}",
        ),
        Err(EvidenceStoreError::IntegrityViolation { .. })
    ));
    assert!(matches!(
        store.generate_inclusion_proof(&keys[intact_idx]),
        Err(EvidenceStoreError::IntegrityViolation { .. })
    ));

    // 2) Auditoria explícita (`verify_integrity`) e reabertura (`open`) continuam fail-closed.
    assert!(matches!(
        store.verify_integrity(),
        Err(EvidenceStoreError::IntegrityViolation { .. })
    ));
    assert!(
        store.full_scan_count() >= 2,
        "refresh via PRAGMA data_version e verify_integrity devem registrar varredura completa"
    );
    assert!(matches!(
        ContentAddressedEvidenceStore::open(evidence_guard.path()),
        Err(EvidenceStoreError::IntegrityViolation { .. })
    ));
}

#[test]
fn content_addressed_evidence_store_decouples_hot_paths_from_full_payload_scan() {
    let evidence_guard = TempSqliteGuard::new("evidence-hot-path-decouple");
    let store = ContentAddressedEvidenceStore::open(evidence_guard.path()).unwrap();
    assert_eq!(store.full_scan_count(), 1);

    let key_corrupted = ContentHash::hash(b"seam-hot-path-corrupted-row");
    let key_intact = ContentHash::hash(b"seam-hot-path-intact-row");
    let key_appended = ContentHash::hash(b"seam-hot-path-appended-row");

    let payload_corrupted = b"{\"kind\":\"historical\",\"seq\":1}";
    let payload_intact = b"{\"kind\":\"active\",\"seq\":2}";
    let payload_appended = b"{\"kind\":\"appended\",\"seq\":3}";

    let r1 = store.put_raw(key_corrupted, payload_corrupted).unwrap();
    let r2 = store.put_raw(key_intact, payload_intact).unwrap();
    assert_eq!(r2.prev_chain_hash, r1.chain_hash);

    // 1. No caminho quente single-handle, `get_raw`, `put_raw` (incluindo ramo idempotente e
    //    conflito) e `generate_inclusion_proof` operam sem varredura completa adicional.
    assert_eq!(
        store.get_raw(&key_intact).unwrap().as_deref(),
        Some(&payload_intact[..])
    );
    let r3 = store.put_raw(key_appended, payload_appended).unwrap();
    assert_eq!(r3.prev_chain_hash, r2.chain_hash);
    assert_eq!(store.put_raw(key_appended, payload_appended).unwrap(), r3);
    assert!(matches!(
        store.put_raw(key_appended, b"conflicting-appended-payload"),
        Err(EvidenceStoreError::ContentConflict { .. })
    ));
    let (leaf, _proof, root) = store
        .generate_inclusion_proof(&key_appended)
        .unwrap()
        .expect("registro recém-inserido deve possuir prova de inclusão MMR");
    assert_eq!(leaf, r3.chain_hash);
    assert_eq!(root, r3.mmr_root);
    assert!(store
        .generate_inclusion_proof(&ContentHash::hash(b"seam-hot-path-missing-key"))
        .unwrap()
        .is_none());
    assert_eq!(
        store.full_scan_count(),
        1,
        "caminho quente single-handle deve permanecer em 1 varredura completa"
    );

    // 2. Simula corrupção isolada no blob `payload` da linha histórica via outra conexão:
    //    `PRAGMA data_version` invalida o cache e toda operação subsequente falha fechado.
    {
        let raw_conn = rusqlite::Connection::open(evidence_guard.path()).unwrap();
        raw_conn
            .execute_batch("DROP TRIGGER evidence_records_no_update;")
            .unwrap();
        raw_conn
            .execute(
                "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                rusqlite::params![
                    b"corrupted-historical-blob".as_slice(),
                    key_corrupted.to_hex()
                ],
            )
            .unwrap();
    }

    assert!(matches!(
        store.get_raw(&key_corrupted),
        Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
    ));
    assert!(matches!(
        store.get_raw(&key_intact),
        Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
    ));
    assert!(matches!(
        store.put_raw(key_corrupted, payload_corrupted),
        Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
    ));
    assert!(matches!(
        store.verify_integrity(),
        Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
    ));
    assert!(matches!(
        ContentAddressedEvidenceStore::open(evidence_guard.path()),
        Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r1.seq
    ));
}

#[test]
fn content_addressed_evidence_store_stays_consistent_across_two_concurrent_handles_and_rejects_idempotent_tamper(
) {
    let evidence_guard = TempSqliteGuard::new("evidence-two-handles-sync");
    let store_a = ContentAddressedEvidenceStore::open(evidence_guard.path()).unwrap();
    let store_b = ContentAddressedEvidenceStore::open(evidence_guard.path()).unwrap();

    let key_a1 = ContentHash::hash(b"concurrent-handle-a-1");
    let key_b1 = ContentHash::hash(b"concurrent-handle-b-1");
    let key_a2 = ContentHash::hash(b"concurrent-handle-a-2");
    let key_b2 = ContentHash::hash(b"concurrent-handle-b-2");

    let payload_a1 = b"{\"writer\":\"store_a\",\"seq\":1}";
    let payload_b1 = b"{\"writer\":\"store_b\",\"seq\":2}";
    let payload_a2 = b"{\"writer\":\"store_a\",\"seq\":3}";
    let payload_b2 = b"{\"writer\":\"store_b\",\"seq\":4}";

    // 1. Intercala escritas entre dois handles abertos no mesmo arquivo SQLite WAL:
    //    `PRAGMA data_version` sincroniza o estado incremental sem bifurcar `prev_chain_hash`
    //    nem corromper `mmr_root`.
    let r_a1 = store_a.put_raw(key_a1, payload_a1).unwrap();
    assert_eq!(r_a1.prev_chain_hash, ContentHash::ZERO);

    let r_b1 = store_b.put_raw(key_b1, payload_b1).unwrap();
    assert_eq!(r_b1.prev_chain_hash, r_a1.chain_hash);
    assert_ne!(r_b1.mmr_root, r_a1.mmr_root);

    let r_a2 = store_a.put_raw(key_a2, payload_a2).unwrap();
    assert_eq!(r_a2.prev_chain_hash, r_b1.chain_hash);

    let r_b2 = store_b.put_raw(key_b2, payload_b2).unwrap();
    assert_eq!(r_b2.prev_chain_hash, r_a2.chain_hash);

    // Leituras cruzadas entre handles retornam os blobs íntegros.
    assert_eq!(
        store_a.get_raw(&key_b2).unwrap().as_deref(),
        Some(&payload_b2[..])
    );
    assert_eq!(
        store_b.get_raw(&key_a1).unwrap().as_deref(),
        Some(&payload_a1[..])
    );

    // Provas de inclusão MMR funcionam em ambos os handles, inclusive para chaves gravadas
    // pelo handle oposto, convergindo para a mesma raiz `r_b2.mmr_root`.
    for (idx, (key, receipt)) in [
        (key_a1, &r_a1),
        (key_b1, &r_b1),
        (key_a2, &r_a2),
        (key_b2, &r_b2),
    ]
    .into_iter()
    .enumerate()
    {
        let (leaf_a, proof_a, root_a) = store_a
            .generate_inclusion_proof(&key)
            .unwrap()
            .expect("store_a deve gerar prova MMR para todas as chaves");
        let (leaf_b, proof_b, root_b) = store_b
            .generate_inclusion_proof(&key)
            .unwrap()
            .expect("store_b deve gerar prova MMR para todas as chaves");
        assert_eq!(leaf_a, receipt.chain_hash);
        assert_eq!(leaf_b, receipt.chain_hash);
        assert_eq!(root_a, r_b2.mmr_root);
        assert_eq!(root_b, r_b2.mmr_root);
        assert_eq!(proof_a.leaf_index, idx as u64);
        assert_eq!(proof_b.leaf_index, idx as u64);
        assert_eq!(proof_a.total_leaves, 4);
        assert_eq!(proof_b.total_leaves, 4);
    }

    // Re-put idempotente em ambos os handles retorna o mesmo recibo.
    assert_eq!(store_a.put_raw(key_b1, payload_b1).unwrap(), r_b1);
    assert_eq!(store_b.put_raw(key_a2, payload_a2).unwrap(), r_a2);

    // Auditoria completa passa em ambos os handles e em nova abertura independente.
    let head_a = store_a.verify_integrity().unwrap();
    let head_b = store_b.verify_integrity().unwrap();
    assert_eq!(head_a, head_b);
    assert_eq!(head_a.count, 4);
    assert_eq!(head_a.chain_hash, r_b2.chain_hash);
    assert_eq!(head_a.mmr_root, r_b2.mmr_root);

    let reopened = ContentAddressedEvidenceStore::open(evidence_guard.path()).unwrap();
    assert_eq!(reopened.verify_integrity().unwrap(), head_a);

    // 2. Adulterar o `payload` de uma linha existente faz o re-`put_raw` idempotente falhar
    //    fechado com `EvidenceStoreError::IntegrityViolation`.
    {
        let raw_conn = rusqlite::Connection::open(evidence_guard.path()).unwrap();
        raw_conn
            .execute_batch("DROP TRIGGER evidence_records_no_update;")
            .unwrap();
        raw_conn
            .execute(
                "UPDATE evidence_records SET payload = ?1 WHERE lookup_key = ?2",
                rusqlite::params![b"tampered-idempotent-blob".as_slice(), key_a1.to_hex()],
            )
            .unwrap();
    }

    assert!(matches!(
        store_a.put_raw(key_a1, payload_a1),
        Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r_a1.seq
    ));
    assert!(matches!(
        store_b.put_raw(key_a1, payload_a1),
        Err(EvidenceStoreError::IntegrityViolation { seq, .. }) if seq == r_a1.seq
    ));
}
