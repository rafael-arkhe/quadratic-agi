use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    AdmissionResult, EffectReversibility, JournalError, LeaseToken, PreSessionReclaimMode,
    ReconciliationCommitProof, ReviewPromotionProof, SessionPromotionProof, SqliteJournal, Status,
};
use std::collections::HashMap;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_db_path(label: &str) -> std::path::PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "arkhe-jules-sqlite-{label}-{}-{seq}.db",
        std::process::id()
    ))
}

fn cleanup_db(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(format!("{}-wal", path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", path.display()));
}

#[test]
fn sqlite_journal_uses_wal_mode_and_applies_forward_migrations() {
    let path = unique_db_path("wal-migrations");
    cleanup_db(&path);

    let journal = SqliteJournal::open(&path).unwrap();
    assert_eq!(journal.journal_mode().unwrap().to_lowercase(), "wal");
    assert_eq!(journal.schema_version().unwrap(), 6);

    let op = ContentHash::hash(b"op-wal-1");
    let params = ContentHash::hash(b"params-wal-1");
    let policy = ContentHash::hash(b"policy-wal-1");
    let clearance = ContentHash::hash(b"clearance-wal-1");
    let evidence = ContentHash::hash(b"evidence-wal-1");
    let lease_1 = LeaseToken::from_persisted("lease-1").unwrap();
    let lease_2 = LeaseToken::from_persisted("lease-2").unwrap();
    let expiry = i64::MAX / 2;

    assert_eq!(
        journal.admit_operation(op, params).unwrap(),
        AdmissionResult::New
    );
    journal
        .acquire_lease(op, params, &lease_1, policy, clearance, evidence, expiry)
        .unwrap();
    assert_eq!(journal.get_status(&op).unwrap(), Some(Status::Leased));
    let proof_1 = SessionPromotionProof::for_test(op, lease_1.clone(), policy, clearance);
    journal
        .record_session(
            op,
            &proof_1,
            "sessions/wal-1",
            Some("https://jules.example/sessions/wal-1"),
        )
        .unwrap();

    // Re-open to verify durability and idempotent migrations.
    drop(journal);
    let reopened = SqliteJournal::open(&path).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), 6);
    let entry = reopened.get_entry(&op).unwrap().unwrap();
    assert_eq!(entry.status, Status::InFlight);
    assert_eq!(entry.lease_id.as_deref(), Some("lease-1"));
    assert_eq!(entry.policy_digest, Some(policy));
    assert_eq!(entry.safety_clearance_hash, Some(clearance));
    assert_eq!(entry.pre_dispatch_evidence_digest, Some(evidence));
    assert_eq!(entry.session_name.as_deref(), Some("sessions/wal-1"));
    assert_eq!(
        entry.session_url.as_deref(),
        Some("https://jules.example/sessions/wal-1")
    );

    // Second acquire_lease on InFlight fails closed.
    assert!(matches!(
        reopened.acquire_lease(op, params, &lease_2, policy, clearance, evidence, expiry),
        Err(JournalError::InvalidTransition {
            from: Status::InFlight,
            to: Status::Leased,
            ..
        })
    ));

    // Mismatched lease_id fails closed with LeaseMismatch.
    let wrong_lease = LeaseToken::from_persisted("wrong-lease").unwrap();
    let wrong_commit =
        ReconciliationCommitProof::for_test(op, wrong_lease.clone(), policy, clearance);
    let ok_commit = ReconciliationCommitProof::for_test(op, lease_1.clone(), policy, clearance);
    assert!(matches!(
        reopened.mark_awaiting_review(op, &wrong_commit, 0, b"{\"diff\":\"ok\"}".to_vec()),
        Err(JournalError::LeaseMismatch { .. })
    ));

    // AwaitingReview -> Completed promotion lifecycle.
    reopened
        .mark_awaiting_review(op, &ok_commit, 0, b"{\"diff\":\"ok\"}".to_vec())
        .unwrap();
    assert!(matches!(
        reopened.admit_operation(op, params).unwrap(),
        AdmissionResult::AwaitingReview { .. }
    ));
    let promo_clearance_obj = arkhe_jules_core::SafetyClearance {
        operation_id: op,
        parameters_digest: params,
        policy_digest: policy,
        model_weights_hash: ContentHash::hash(b"weights-mp-1"),
        workload_id: ContentHash::hash(b"workload-mp-1"),
        phase: arkhe_jules_core::GatePhase::Promotion,
        issued_at: arkhe_jules_core::Timestamp::from_secs(1_700_000_000),
        expires_at: arkhe_jules_core::Timestamp::from_secs(1_700_000_120),
        signer_key_id: "safety-plane-mp-1".into(),
        signature: vec![0x33; 64],
    };
    let promo_clearance = promo_clearance_obj.content_hash().unwrap();
    let promo_payload =
        serde_json::to_vec(&serde_json::json!({ "SafetyClearance": promo_clearance_obj })).unwrap();
    let promo_approval = ContentHash::hash(b"promo-approval-mp-1");
    let wrong_promo_proof = ReviewPromotionProof::for_test(
        op,
        wrong_lease.clone(),
        policy,
        promo_clearance,
        promo_payload.clone(),
        promo_approval,
    );
    let tampered_promo_proof = ReviewPromotionProof::for_test(
        op,
        lease_1.clone(),
        policy,
        promo_clearance,
        br#"{"SafetyClearance":{"mp":1}}"#.to_vec(),
        promo_approval,
    );
    let ok_promo_proof = ReviewPromotionProof::for_test(
        op,
        lease_1.clone(),
        policy,
        promo_clearance,
        promo_payload,
        promo_approval,
    );
    assert!(matches!(
        reopened.promote_to_completed(op, &wrong_promo_proof, b"{\"promoted\":true}".to_vec()),
        Err(JournalError::LeaseMismatch { .. })
    ));
    assert!(matches!(
        reopened.promote_to_completed(op, &tampered_promo_proof, b"{\"promoted\":true}".to_vec()),
        Err(JournalError::SafetyClearanceMismatch { .. })
    ));
    reopened
        .promote_to_completed(op, &ok_promo_proof, b"{\"promoted\":true}".to_vec())
        .unwrap();
    assert_eq!(reopened.get_status(&op).unwrap(), Some(Status::Completed));
    assert_eq!(
        reopened.get_response(&op).unwrap(),
        Some(b"{\"promoted\":true}".to_vec())
    );

    cleanup_db(&path);
}

/// Worker entry point spawned by `sqlite_multiprocess_stress_zero_duplicate_admissions_or_lost_updates`.
#[test]
fn multiprocess_worker_entry() {
    let Ok(db_path) = std::env::var("ARKHE_STRESS_DB") else {
        return;
    };
    let worker_id: usize = std::env::var("ARKHE_STRESS_WORKER_ID")
        .unwrap()
        .parse()
        .unwrap();
    let shared_ops: usize = std::env::var("ARKHE_STRESS_SHARED_OPS")
        .unwrap()
        .parse()
        .unwrap();
    let unique_ops: usize = std::env::var("ARKHE_STRESS_UNIQUE_OPS")
        .unwrap()
        .parse()
        .unwrap();

    let journal = SqliteJournal::open_with_busy_timeout(&db_path, 15_000).unwrap();
    let policy = ContentHash::hash(b"stress-policy");
    let clearance = ContentHash::hash(b"stress-clearance");
    let evidence = ContentHash::hash(b"stress-evidence");
    let expiry = i64::MAX / 2;

    for i in 0..shared_ops {
        let op = ContentHash::hash(format!("shared-op-{i}").as_bytes());
        let params = ContentHash::hash(format!("shared-params-{i}").as_bytes());
        match journal.admit_operation(op, params).unwrap() {
            AdmissionResult::New => {
                let lease = LeaseToken::from_persisted(format!("lease-w{worker_id}-s{i}")).unwrap();
                let proof = SessionPromotionProof::for_test(op, lease.clone(), policy, clearance);
                journal
                    .acquire_lease(op, params, &lease, policy, clearance, evidence, expiry)
                    .unwrap();
                journal
                    .record_session(op, &proof, &format!("sessions/shared-{i}"), None)
                    .unwrap();
                println!("SHARED_NEW:{i}:{worker_id}");
            }
            AdmissionResult::InFlight { .. } => {
                println!("SHARED_INFLIGHT:{i}:{worker_id}");
            }
            other => {
                panic!("unexpected admission result for shared-op-{i}: {other:?}");
            }
        }
    }

    for j in 0..unique_ops {
        let op = ContentHash::hash(format!("unique-w{worker_id}-op-{j}").as_bytes());
        let params = ContentHash::hash(format!("unique-w{worker_id}-params-{j}").as_bytes());
        assert_eq!(
            journal.admit_operation(op, params).unwrap(),
            AdmissionResult::New
        );
        let lease = LeaseToken::from_persisted(format!("lease-w{worker_id}-u{j}")).unwrap();
        let proof = SessionPromotionProof::for_test(op, lease.clone(), policy, clearance);
        journal
            .acquire_lease(op, params, &lease, policy, clearance, evidence, expiry)
            .unwrap();
        journal
            .record_session(op, &proof, &format!("sessions/u-{worker_id}-{j}"), None)
            .unwrap();
        let commit_proof =
            ReconciliationCommitProof::for_test(op, lease.clone(), policy, clearance);
        journal
            .mark_completed(
                op,
                &commit_proof,
                0,
                format!("done-{worker_id}-{j}").into_bytes(),
            )
            .unwrap();
    }
}

#[test]
fn sqlite_multiprocess_stress_zero_duplicate_admissions_or_lost_updates() {
    if std::env::var("ARKHE_STRESS_DB").is_ok() {
        return;
    }

    let db_path = unique_db_path("multiprocess-concurrent");
    cleanup_db(&db_path);

    // Pre-initialize schema so all child processes contend on the same WAL database.
    let _init = SqliteJournal::open_with_busy_timeout(&db_path, 15_000).unwrap();
    drop(_init);

    let workers = 8usize;
    let shared_ops = 10usize;
    let unique_ops = 4usize;
    let exe = std::env::current_exe().unwrap();

    let mut concurrent_handles = Vec::with_capacity(workers);
    for worker_id in 0..workers {
        let exe_clone = exe.clone();
        let db_clone = db_path.clone();
        concurrent_handles.push(std::thread::spawn(move || {
            Command::new(&exe_clone)
                .arg("--exact")
                .arg("multiprocess_worker_entry")
                .arg("--nocapture")
                .env("ARKHE_STRESS_DB", &db_clone)
                .env("ARKHE_STRESS_WORKER_ID", worker_id.to_string())
                .env("ARKHE_STRESS_SHARED_OPS", shared_ops.to_string())
                .env("ARKHE_STRESS_UNIQUE_OPS", unique_ops.to_string())
                .output()
                .expect("spawn concurrent worker process")
        }));
    }

    let mut new_counts: HashMap<usize, usize> = HashMap::new();
    let mut inflight_counts: HashMap<usize, usize> = HashMap::new();

    for h in concurrent_handles {
        let output = h.join().expect("worker thread panicked");
        assert!(
            output.status.success(),
            "worker failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some(rest) = line.strip_prefix("SHARED_NEW:") {
                let idx: usize = rest.split(':').next().unwrap().parse().unwrap();
                *new_counts.entry(idx).or_default() += 1;
            } else if let Some(rest) = line.strip_prefix("SHARED_INFLIGHT:") {
                let idx: usize = rest.split(':').next().unwrap().parse().unwrap();
                *inflight_counts.entry(idx).or_default() += 1;
            }
        }
    }

    // Zero duplicate New admissions: every shared op admitted New by EXACTLY 1 OS process.
    for i in 0..shared_ops {
        assert_eq!(
            new_counts.get(&i).copied().unwrap_or(0),
            1,
            "shared op {i} must have exactly 1 New admission"
        );
        assert_eq!(
            inflight_counts.get(&i).copied().unwrap_or(0),
            workers - 1,
            "shared op {i} must have {} InFlight rejections",
            workers - 1
        );
    }

    // Zero lost updates: every unique per-process operation is Completed with its exact payload.
    let journal = SqliteJournal::open(&db_path).unwrap();
    for worker_id in 0..workers {
        for j in 0..unique_ops {
            let op = ContentHash::hash(format!("unique-w{worker_id}-op-{j}").as_bytes());
            assert_eq!(journal.get_status(&op).unwrap(), Some(Status::Completed));
            assert_eq!(
                journal.get_response(&op).unwrap(),
                Some(format!("done-{worker_id}-{j}").into_bytes())
            );
        }
    }

    cleanup_db(&db_path);
}

#[test]
fn sqlite_enforces_lease_mismatch_write_once_payload_and_pre_session_lease_reclamation() {
    let path = unique_db_path("lease-hardening");
    cleanup_db(&path);

    let journal = SqliteJournal::open(&path).unwrap();
    let params = ContentHash::hash(b"params-hardening");
    let policy = ContentHash::hash(b"policy-hardening");
    let clearance = ContentHash::hash(b"clearance-hardening");
    let evidence = ContentHash::hash(b"evidence-hardening");
    let no_lease = LeaseToken::from_persisted("no-lease").unwrap();
    let lease_ok = LeaseToken::from_persisted("lease-ok").unwrap();
    let lease_bad = LeaseToken::from_persisted("lease-bad").unwrap();
    let future_expiry = i64::MAX / 2;

    // 1. Write-once set_request_payload in Admitted state, and forbidden direct Admitted -> Completed/AwaitingReview.
    let op_abort = ContentHash::hash(b"op-abort");
    journal.admit_operation(op_abort, params).unwrap();
    journal
        .set_request_payload(op_abort, b"{\"prompt\":\"first\"}".to_vec())
        .unwrap();
    assert!(matches!(
        journal.set_request_payload(op_abort, b"{\"prompt\":\"overwrite\"}".to_vec()),
        Err(JournalError::RequestPayloadImmutable { .. })
    ));
    let no_lease_proof =
        ReconciliationCommitProof::for_test(op_abort, no_lease.clone(), policy, clearance);
    assert!(matches!(
        journal.mark_completed(op_abort, &no_lease_proof, 0, b"x".to_vec()),
        Err(JournalError::LeaseMismatch { .. })
    ));
    assert!(matches!(
        journal.mark_awaiting_review(op_abort, &no_lease_proof, 0, b"x".to_vec()),
        Err(JournalError::LeaseMismatch { .. })
    ));
    journal
        .fail_admitted(op_abort, "rejected before lease")
        .unwrap();
    assert_eq!(journal.get_status(&op_abort).unwrap(), Some(Status::Failed));

    // 2. Mismatched lease_id rejected on all Leased, InFlight, and reconciliation transitions.
    let op_lease = ContentHash::hash(b"op-lease");
    journal.admit_operation(op_lease, params).unwrap();
    journal
        .acquire_lease(
            op_lease,
            params,
            &lease_ok,
            policy,
            clearance,
            evidence,
            future_expiry,
        )
        .unwrap();
    assert!(matches!(
        journal.set_request_payload(op_lease, b"late-payload".to_vec()),
        Err(JournalError::RequestPayloadImmutable { .. })
    ));
    let rec_bad =
        ReconciliationCommitProof::for_test(op_lease, lease_bad.clone(), policy, clearance);
    let rec_ok = ReconciliationCommitProof::for_test(op_lease, lease_ok.clone(), policy, clearance);
    assert!(matches!(
        journal.mark_completed(op_lease, &rec_bad, 0, b"done".to_vec()),
        Err(JournalError::InvalidTransition {
            from: Status::Leased,
            to: Status::Completed,
            ..
        })
    ));
    assert!(matches!(
        journal.mark_failed(op_lease, &rec_bad, 0),
        Err(JournalError::LeaseMismatch { .. })
    ));
    assert!(matches!(
        journal.mark_failed_with_reason(op_lease, &rec_bad, 0, "err"),
        Err(JournalError::LeaseMismatch { .. })
    ));
    assert!(matches!(
        journal.mark_manual_reconciliation(op_lease, &rec_bad, 0),
        Err(JournalError::LeaseMismatch { .. })
    ));
    let promo_ok = SessionPromotionProof::for_test(op_lease, lease_ok.clone(), policy, clearance);
    journal
        .record_session(op_lease, &promo_ok, "sessions/s1", None)
        .unwrap();
    assert!(matches!(
        journal.mark_completed(op_lease, &rec_bad, 0, b"done".to_vec()),
        Err(JournalError::LeaseMismatch { .. })
    ));
    assert!(matches!(
        journal.reconcile_to_completed(op_lease, &rec_bad, 0, b"done".to_vec()),
        Err(JournalError::LeaseMismatch { .. })
    ));
    assert!(matches!(
        journal.reconcile_to_awaiting_review(op_lease, &rec_bad, 0, b"rev".to_vec()),
        Err(JournalError::LeaseMismatch { .. })
    ));
    assert!(matches!(
        journal.reconcile_to_failed(op_lease, &rec_bad, 0, "fail"),
        Err(JournalError::LeaseMismatch { .. })
    ));
    journal
        .reconcile_to_completed(op_lease, &rec_ok, 0, b"done".to_vec())
        .unwrap();
    assert_eq!(
        journal.get_status(&op_lease).unwrap(),
        Some(Status::Completed)
    );

    // 3. Pre-session crash (Leased with session_name IS NULL) recovers cleanly once lease expires.
    let op_crash_admitted = ContentHash::hash(b"op-crash-admitted");
    let lease_crash_1 = LeaseToken::from_persisted("lease-crash-1").unwrap();
    let lease_recovered_2 = LeaseToken::from_persisted("lease-recovered-2").unwrap();
    journal
        .admit_operation_with_reversibility(
            op_crash_admitted,
            params,
            EffectReversibility::ReversibleLocal,
        )
        .unwrap();
    let exp = 10_000;
    journal
        .acquire_lease(
            op_crash_admitted,
            params,
            &lease_crash_1,
            policy,
            clearance,
            evidence,
            exp,
        )
        .unwrap();
    let entry = journal.get_entry(&op_crash_admitted).unwrap().unwrap();
    assert_eq!(entry.lease_expires_at, Some(exp));

    // Not yet expired -> returns Ok(false) and stays Leased.
    assert!(!journal
        .reclaim_expired_pre_session_lease(
            op_crash_admitted,
            exp - 1,
            PreSessionReclaimMode::RollbackToAdmitted,
            "expired"
        )
        .unwrap());
    assert_eq!(
        journal.get_status(&op_crash_admitted).unwrap(),
        Some(Status::Leased)
    );

    // Expired -> rolls back to Admitted with cleared lease_id so it can be re-leased without MissingSessionName.
    assert!(journal
        .reclaim_expired_pre_session_lease(
            op_crash_admitted,
            exp,
            PreSessionReclaimMode::RollbackToAdmitted,
            "pre-session lease expired"
        )
        .unwrap());
    let reclaimed = journal.get_entry(&op_crash_admitted).unwrap().unwrap();
    assert_eq!(reclaimed.status, Status::Admitted);
    assert!(reclaimed.lease_id.is_none());
    assert!(reclaimed.lease_expires_at.is_none());
    journal
        .acquire_lease(
            op_crash_admitted,
            params,
            &lease_recovered_2,
            policy,
            clearance,
            evidence,
            future_expiry,
        )
        .unwrap();

    // Expired pre-session lease rolled back to Failed.
    let op_crash_failed = ContentHash::hash(b"op-crash-failed");
    let lease_crash_2 = LeaseToken::from_persisted("lease-crash-2").unwrap();
    journal.admit_operation(op_crash_failed, params).unwrap();
    let exp2 = 20_000;
    journal
        .acquire_lease(
            op_crash_failed,
            params,
            &lease_crash_2,
            policy,
            clearance,
            evidence,
            exp2,
        )
        .unwrap();
    assert!(journal
        .reclaim_expired_pre_session_lease(
            op_crash_failed,
            exp2 + 1,
            PreSessionReclaimMode::MarkFailed,
            "pre-session crash"
        )
        .unwrap());
    assert_eq!(
        journal.get_status(&op_crash_failed).unwrap(),
        Some(Status::Failed)
    );

    cleanup_db(&path);
}
