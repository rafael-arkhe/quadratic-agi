use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{AdmissionResult, JournalError, LeaseToken, SqliteJournal, Status};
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
    assert_eq!(journal.schema_version().unwrap(), 2);

    let op = ContentHash::hash(b"op-wal-1");
    let params = ContentHash::hash(b"params-wal-1");
    let policy = ContentHash::hash(b"policy-wal-1");
    let clearance = ContentHash::hash(b"clearance-wal-1");
    let lease_1 = LeaseToken::from_persisted("lease-1").unwrap();
    let lease_2 = LeaseToken::from_persisted("lease-2").unwrap();
    let expiry = i64::MAX / 2;

    assert_eq!(
        journal.admit_operation(op, params).unwrap(),
        AdmissionResult::New
    );
    journal
        .acquire_lease(op, params, &lease_1, policy, clearance, expiry)
        .unwrap();
    assert_eq!(journal.get_status(&op).unwrap(), Some(Status::Leased));
    journal
        .record_session(
            op,
            &lease_1,
            "sessions/wal-1",
            Some("https://jules.example/sessions/wal-1"),
        )
        .unwrap();

    // Re-open to verify durability and idempotent migrations.
    drop(journal);
    let reopened = SqliteJournal::open(&path).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), 2);
    let entry = reopened.get_entry(&op).unwrap().unwrap();
    assert_eq!(entry.status, Status::InFlight);
    assert_eq!(entry.lease_id.as_deref(), Some("lease-1"));
    assert_eq!(entry.policy_digest, Some(policy));
    assert_eq!(entry.safety_clearance_hash, Some(clearance));
    assert_eq!(entry.session_name.as_deref(), Some("sessions/wal-1"));
    assert_eq!(
        entry.session_url.as_deref(),
        Some("https://jules.example/sessions/wal-1")
    );

    // Second acquire_lease on InFlight fails closed.
    assert!(matches!(
        reopened.acquire_lease(op, params, &lease_2, policy, clearance, expiry),
        Err(JournalError::InvalidTransition {
            from: Status::InFlight,
            to: Status::Leased,
            ..
        })
    ));

    // AwaitingReview -> Completed promotion lifecycle.
    reopened
        .mark_awaiting_review(op, &lease_1, b"{\"diff\":\"ok\"}".to_vec())
        .unwrap();
    assert!(matches!(
        reopened.admit_operation(op, params).unwrap(),
        AdmissionResult::AwaitingReview { .. }
    ));
    reopened
        .promote_to_completed(op, b"{\"promoted\":true}".to_vec())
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
    let expiry = i64::MAX / 2;

    for i in 0..shared_ops {
        let op = ContentHash::hash(format!("shared-op-{i}").as_bytes());
        let params = ContentHash::hash(format!("shared-params-{i}").as_bytes());
        match journal.admit_operation(op, params).unwrap() {
            AdmissionResult::New => {
                let lease = LeaseToken::from_persisted(format!("lease-w{worker_id}-s{i}")).unwrap();
                journal
                    .acquire_lease(op, params, &lease, policy, clearance, expiry)
                    .unwrap();
                journal
                    .record_session(op, &lease, &format!("sessions/shared-{i}"), None)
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
        journal
            .acquire_lease(op, params, &lease, policy, clearance, expiry)
            .unwrap();
        journal
            .record_session(op, &lease, &format!("sessions/u-{worker_id}-{j}"), None)
            .unwrap();
        journal
            .mark_completed(op, &lease, format!("done-{worker_id}-{j}").into_bytes())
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
