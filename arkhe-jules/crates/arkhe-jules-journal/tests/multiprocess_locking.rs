use arkhe_jules_core::ContentHash;
use arkhe_jules_journal::{
    AdmissionResult, FileJournal, LeaseToken, SessionPromotionProof, Status,
};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const WORKER_ENV_JOURNAL: &str = "ARKHE_JOURNAL_TEST_PATH";
const WORKER_ENV_OP_LABEL: &str = "ARKHE_JOURNAL_TEST_OP";
const WORKER_ENV_EXTRA_OP: &str = "ARKHE_JOURNAL_TEST_EXTRA_OP";

fn unique_test_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "arkhe-jules-mp-{label}-{}-{nanos}.json",
        std::process::id()
    ))
}

#[test]
fn multiprocess_worker_entry() {
    let Ok(journal_path) = std::env::var(WORKER_ENV_JOURNAL) else {
        // Not running in child worker mode; skip when invoked normally by cargo test.
        return;
    };
    let op_label = std::env::var(WORKER_ENV_OP_LABEL).expect("missing op label");
    let extra_label = std::env::var(WORKER_ENV_EXTRA_OP).expect("missing extra op label");

    let op_id = ContentHash::hash(op_label.as_bytes());
    let params = ContentHash::hash(b"shared-params");
    let extra_op = ContentHash::hash(extra_label.as_bytes());
    let policy = ContentHash::hash(b"mp-policy");
    let clearance = ContentHash::hash(b"mp-clearance");
    let evidence = ContentHash::hash(b"mp-evidence");
    let expiry = i64::MAX / 2;

    let journal = FileJournal::open(&journal_path).expect("open file journal in worker");
    let shared_res = journal
        .admit_operation(op_id, params)
        .expect("admit shared operation");
    match shared_res {
        AdmissionResult::New => {
            let shared_lease = LeaseToken::generate();
            let shared_proof =
                SessionPromotionProof::for_test(op_id, shared_lease.clone(), policy, clearance);
            journal
                .acquire_lease(
                    op_id,
                    params,
                    &shared_lease,
                    policy,
                    clearance,
                    evidence,
                    expiry,
                )
                .expect("acquire lease for shared op");
            journal
                .record_session(op_id, &shared_proof, "sessions/shared", None)
                .expect("record shared session");
            println!("SHARED=NEW");
        }
        AdmissionResult::InFlight { .. } => {
            println!("SHARED=IN_FLIGHT");
        }
        other => panic!("unexpected shared admission result: {other:?}"),
    }

    // Also admit a process-unique operation to verify no lost updates under concurrency.
    let extra_res = journal
        .admit_operation(extra_op, params)
        .expect("admit extra operation");
    assert_eq!(extra_res, AdmissionResult::New);
    let extra_lease = LeaseToken::generate();
    let extra_proof =
        SessionPromotionProof::for_test(extra_op, extra_lease.clone(), policy, clearance);
    journal
        .acquire_lease(
            extra_op,
            params,
            &extra_lease,
            policy,
            clearance,
            evidence,
            expiry,
        )
        .expect("acquire lease for extra op");
    journal
        .record_session(
            extra_op,
            &extra_proof,
            &format!("sessions/{extra_label}"),
            None,
        )
        .expect("record extra session");
    let extra_commit_proof = arkhe_jules_journal::ReconciliationCommitProof::for_test(
        extra_op,
        extra_lease.clone(),
        policy,
        clearance,
    );
    journal
        .mark_completed(
            extra_op,
            &extra_commit_proof,
            0,
            extra_label.as_bytes().to_vec(),
        )
        .expect("mark extra operation completed");
    println!("EXTRA=OK");
}

#[test]
fn concurrent_processes_admit_only_once_and_preserve_all_updates() {
    let path = unique_test_path("concurrent-admit");
    let lock_path = {
        let mut os = path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    };
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&lock_path);

    let exe = std::env::current_exe().expect("current test binary path");

    let p1 = Command::new(&exe)
        .arg("--exact")
        .arg("multiprocess_worker_entry")
        .arg("--nocapture")
        .env(WORKER_ENV_JOURNAL, &path)
        .env(WORKER_ENV_OP_LABEL, "shared-op")
        .env(WORKER_ENV_EXTRA_OP, "extra-op-1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child 1");

    let p2 = Command::new(&exe)
        .arg("--exact")
        .arg("multiprocess_worker_entry")
        .arg("--nocapture")
        .env(WORKER_ENV_JOURNAL, &path)
        .env(WORKER_ENV_OP_LABEL, "shared-op")
        .env(WORKER_ENV_EXTRA_OP, "extra-op-2")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child 2");

    let out1 = p1.wait_with_output().expect("wait child 1");
    let out2 = p2.wait_with_output().expect("wait child 2");

    assert!(
        out1.status.success(),
        "child 1 failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        out2.status.success(),
        "child 2 failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let s1 = String::from_utf8_lossy(&out1.stdout);
    let s2 = String::from_utf8_lossy(&out2.stdout);

    let new_count = [&s1, &s2]
        .iter()
        .filter(|s| s.contains("SHARED=NEW"))
        .count();
    let inflight_count = [&s1, &s2]
        .iter()
        .filter(|s| s.contains("SHARED=IN_FLIGHT"))
        .count();

    assert_eq!(
        new_count, 1,
        "expected exactly 1 NEW, got stdout1={s1} stdout2={s2}"
    );
    assert_eq!(
        inflight_count, 1,
        "expected exactly 1 IN_FLIGHT, got stdout1={s1} stdout2={s2}"
    );
    assert!(s1.contains("EXTRA=OK"));
    assert!(s2.contains("EXTRA=OK"));

    // Verify all 3 entries are durably present on disk with zero lost updates.
    let journal = FileJournal::open(&path).expect("reopen journal after concurrent workers");
    assert_eq!(
        journal
            .get_status(&ContentHash::hash(b"shared-op"))
            .unwrap(),
        Some(Status::InFlight)
    );
    assert_eq!(
        journal
            .get_status(&ContentHash::hash(b"extra-op-1"))
            .unwrap(),
        Some(Status::Completed)
    );
    assert_eq!(
        journal
            .get_status(&ContentHash::hash(b"extra-op-2"))
            .unwrap(),
        Some(Status::Completed)
    );
    assert_eq!(
        journal
            .get_response(&ContentHash::hash(b"extra-op-1"))
            .unwrap(),
        Some(b"extra-op-1".to_vec())
    );
    assert_eq!(
        journal
            .get_response(&ContentHash::hash(b"extra-op-2"))
            .unwrap(),
        Some(b"extra-op-2".to_vec())
    );

    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&lock_path);
}
