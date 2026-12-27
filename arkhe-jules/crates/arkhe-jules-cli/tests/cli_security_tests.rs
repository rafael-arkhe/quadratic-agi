use arkhe_jules_core::{
    ContentHash, DaemonRequest, DaemonResponse, HealthStatus, MAX_IPC_FRAME_BYTES,
};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe-jules")
}

fn unique_temp_path(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "arkhe-jules-cli-it-{label}-{}-{seq}",
        std::process::id()
    ))
}

fn read_frame<R: Read>(reader: &mut R) -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!(len > 0 && len <= MAX_IPC_FRAME_BYTES);
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).unwrap();
    buf
}

fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) {
    let len = u32::try_from(payload.len()).unwrap();
    writer.write_all(&len.to_be_bytes()).unwrap();
    writer.write_all(payload).unwrap();
    writer.flush().unwrap();
}

#[test]
fn cli_binary_rejects_removed_local_execution_and_key_flags() {
    let removed_cases: &[&[&str]] = &[
        &[
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--approval-pubkey",
            "00",
        ],
        &[
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--worker-signing-key",
            "00",
        ],
        &[
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--trust-bundle",
            "/tmp/bundle.json",
        ],
        &[
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--journal-path",
            "/tmp/journal.db",
        ],
    ];

    for args in removed_cases {
        let out = Command::new(bin_path()).args(*args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected removed flag invocation {args:?} to fail"
        );
    }
}

#[test]
fn cli_binary_fails_closed_when_daemon_socket_is_unreachable() {
    let missing_sock = unique_temp_path("missing.sock");
    let sock_str = missing_sock.to_str().unwrap();

    for args in [
        vec![
            "run",
            "--socket",
            sock_str,
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
        ],
        vec!["reconcile", "--socket", sock_str],
        vec!["reconcile-journal-hold", "--socket", sock_str],
        vec![
            "promote",
            "--socket",
            sock_str,
            "--operation-id",
            &"aa".repeat(32),
            "--approval-signer",
            "approver-1",
            "--approval-signature",
            &"bb".repeat(64),
        ],
        vec!["health", "--socket", sock_str],
        vec!["status", "--socket", sock_str],
    ] {
        let out = Command::new(bin_path())
            .env_remove("JULES_API_KEY")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "expected unreachable daemon to fail closed for {args:?}"
        );
        assert!(
            out.stdout.is_empty(),
            "expected no partial stdout on unreachable daemon for {args:?}, got: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn cli_delegates_run_reconcile_and_promote_exclusively_over_unix_ipc() {
    let sock_path = unique_temp_path("ipc.sock");
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = std::thread::spawn(move || {
        let mut received = Vec::new();
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let raw = read_frame(&mut stream);
            let req: DaemonRequest = serde_json::from_slice(&raw).unwrap();
            let resp = match &req {
                DaemonRequest::RunSession(_) => DaemonResponse::Error {
                    code: "pre_dispatch_rejected".into(),
                    message: "expected Approver".into(),
                },
                DaemonRequest::Reconcile | DaemonRequest::ReconcileJournalHold => {
                    DaemonResponse::Reconciled { outcomes: vec![] }
                }
                DaemonRequest::Promote(_) => DaemonResponse::Error {
                    code: "promotion_rejected".into(),
                    message: "invalid signature".into(),
                },
                other => panic!("unexpected request: {other:?}"),
            };
            received.push(req);
            write_frame(&mut stream, &serde_json::to_vec(&resp).unwrap());
        }
        received
    });

    let sock_str = sock_path.to_str().unwrap();

    let run_out = Command::new(bin_path())
        .env_remove("JULES_API_KEY")
        .args([
            "run",
            "--socket",
            sock_str,
            "--repo",
            "owner/repo",
            "--branch",
            "main",
            "--prompt",
            "delegated prompt",
            "--idempotency-key",
            "idem-1",
        ])
        .output()
        .unwrap();
    assert!(!run_out.status.success());

    let reconcile_out = Command::new(bin_path())
        .env_remove("JULES_API_KEY")
        .args(["reconcile", "--socket", sock_str])
        .output()
        .unwrap();
    assert!(
        reconcile_out.status.success(),
        "reconcile failed: {}",
        String::from_utf8_lossy(&reconcile_out.stderr)
    );

    let promote_out = Command::new(bin_path())
        .env_remove("JULES_API_KEY")
        .args([
            "promote",
            "--socket",
            sock_str,
            "--operation-id",
            &"11".repeat(32),
            "--approval-signer",
            "approver-1",
            "--approval-signature",
            &"22".repeat(64),
        ])
        .output()
        .unwrap();
    assert!(!promote_out.status.success());

    let hold_out = Command::new(bin_path())
        .env_remove("JULES_API_KEY")
        .args(["reconcile-journal-hold", "--socket", sock_str])
        .output()
        .unwrap();
    assert!(
        hold_out.status.success(),
        "reconcile-journal-hold failed: {}",
        String::from_utf8_lossy(&hold_out.stderr)
    );

    let received = server.join().unwrap();
    assert_eq!(received.len(), 4);
    assert!(matches!(
        &received[0],
        DaemonRequest::RunSession(r)
            if r.repo == "owner/repo" && r.idempotency_key.as_deref() == Some("idem-1")
    ));
    assert!(matches!(&received[1], DaemonRequest::Reconcile));
    assert!(matches!(
        &received[2],
        DaemonRequest::Promote(p) if p.approvals.len() == 1 && p.approvals[0].key_id == "approver-1"
    ));
    assert!(matches!(&received[3], DaemonRequest::ReconcileJournalHold));

    let _ = std::fs::remove_file(&sock_path);
}

#[test]
fn cli_binary_rejects_partial_approval_flags() {
    let missing_sig = Command::new(bin_path())
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--approval-signer",
            "approver-1",
        ])
        .output()
        .unwrap();
    assert!(!missing_sig.status.success());
    let stderr = String::from_utf8_lossy(&missing_sig.stderr);
    assert!(
        stderr.contains("--approval-signer"),
        "expected paired approval flag error, got: {stderr}"
    );

    let sig_hex = "ab".repeat(64);
    let missing_signer = Command::new(bin_path())
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--approval-signature",
            &sig_hex,
        ])
        .output()
        .unwrap();
    assert!(!missing_signer.status.success());
    let stderr = String::from_utf8_lossy(&missing_signer.stderr);
    assert!(
        stderr.contains("--approval-signer"),
        "expected paired approval flag error, got: {stderr}"
    );
}

#[test]
fn cli_binary_fails_closed_on_oversized_ipc_payload() {
    let socket_path = unique_temp_path("oversized.sock");
    let oversized_prompt = "x".repeat(MAX_IPC_FRAME_BYTES + 1);

    let out = Command::new(bin_path())
        .env_remove("JULES_API_KEY")
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            &oversized_prompt,
            "--socket",
            socket_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("fora do limite permitido"),
        "expected oversized IPC frame error, got: {stderr}"
    );
}

#[test]
fn cli_binary_mmr_subcommand_computes_root() {
    let hash_hex = "11".repeat(32);
    let out = Command::new(bin_path())
        .args(["mmr", "--hashes", &hash_hex])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "expected mmr subcommand to succeed, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.trim().is_empty());
}

fn mock_health_response(
    ready: bool,
    shutting_down: bool,
    trust_root_digest: ContentHash,
) -> DaemonResponse {
    let component_status = if ready { "ready" } else { "unavailable" };
    serde_json::from_value(serde_json::json!({
        "status": "health",
        "ready": ready,
        "shutting_down": shutting_down,
        "journal_mode": "sqlite_wal",
        "trust_root_digest": trust_root_digest,
        "active_requests": 2,
        "pending_reconciliation_count": 1,
        "health": {
            "service": "arkhe-jules-daemon",
            "alive": true,
            "ready": ready,
            "status": component_status,
            "components": {
                "journal": component_status,
                "safety_plane": component_status
            }
        }
    }))
    .unwrap()
}

#[test]
fn cli_binary_health_and_status_probe_daemon_readiness() {
    let sock_path = unique_temp_path("health.sock");
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let trust_root_digest = ContentHash::hash(b"trust-root-health-test");
    let trust_root_hex = trust_root_digest.to_hex();

    let server = std::thread::spawn(move || {
        let responses = vec![
            mock_health_response(true, false, trust_root_digest),
            mock_health_response(true, false, trust_root_digest),
            mock_health_response(false, true, trust_root_digest),
            mock_health_response(false, true, trust_root_digest),
            DaemonResponse::Error {
                code: "journal_error".into(),
                message: "sqlite locked".into(),
            },
        ];
        let mut received = Vec::with_capacity(responses.len());
        for resp in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let raw = read_frame(&mut stream);
            let req: DaemonRequest = serde_json::from_slice(&raw).unwrap();
            assert_eq!(req, DaemonRequest::Health);
            received.push(req);
            write_frame(&mut stream, &serde_json::to_vec(&resp).unwrap());
        }
        received
    });

    let sock_str = sock_path.to_str().unwrap();

    // 1. health --json when ready: true -> exit 0, parsed JSON on stdout
    let ready_json = Command::new(bin_path())
        .args(["health", "--socket", sock_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(
        ready_json.status.code(),
        Some(0),
        "expected exit 0 for ready daemon, stderr: {}",
        String::from_utf8_lossy(&ready_json.stderr)
    );
    assert!(ready_json.stderr.is_empty());
    let parsed_ready: HealthStatus = serde_json::from_slice(&ready_json.stdout).unwrap();
    assert!(parsed_ready.ready);
    assert!(!parsed_ready.shutting_down);
    assert_eq!(parsed_ready.journal_mode, "sqlite_wal");
    assert_eq!(parsed_ready.trust_root_digest.to_hex(), trust_root_hex);
    assert_eq!(parsed_ready.active_requests, 2);
    assert_eq!(parsed_ready.pending_reconciliation_count, 1);

    // 2. status (human summary) when ready: true -> exit 0, pt-BR summary on stdout
    let ready_status = Command::new(bin_path())
        .args(["status", "--socket", sock_str])
        .output()
        .unwrap();
    assert_eq!(
        ready_status.status.code(),
        Some(0),
        "expected exit 0 for status when ready, stderr: {}",
        String::from_utf8_lossy(&ready_status.stderr)
    );
    assert!(ready_status.stderr.is_empty());
    let ready_stdout = String::from_utf8_lossy(&ready_status.stdout);
    assert!(ready_stdout.contains("arkhe-jules-daemon: pronto"));
    assert!(ready_stdout.contains("ready: true"));
    assert!(ready_stdout.contains("shutting_down: false"));
    assert!(ready_stdout.contains("journal_mode: sqlite_wal"));
    assert!(ready_stdout.contains(&trust_root_hex));
    assert!(ready_stdout.contains("active_requests: 2"));
    assert!(ready_stdout.contains("pending_reconciliation_count: 1"));

    // 3. health --json when ready: false -> exit 1, full JSON on stderr, empty stdout
    let unready_json = Command::new(bin_path())
        .args(["health", "--socket", sock_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(unready_json.status.code(), Some(1));
    assert!(unready_json.stdout.is_empty());
    let parsed_unready: HealthStatus = serde_json::from_slice(&unready_json.stderr).unwrap();
    assert!(!parsed_unready.ready);
    assert!(parsed_unready.shutting_down);
    assert_eq!(parsed_unready.journal_mode, "sqlite_wal");

    // 4. status when ready: false -> exit 1, pt-BR diagnostic summary on stderr, empty stdout
    let unready_status = Command::new(bin_path())
        .args(["status", "--socket", sock_str])
        .output()
        .unwrap();
    assert_eq!(unready_status.status.code(), Some(1));
    assert!(unready_status.stdout.is_empty());
    let unready_stderr = String::from_utf8_lossy(&unready_status.stderr);
    assert!(unready_stderr.contains("arkhe-jules-daemon: indisponível"));
    assert!(unready_stderr.contains("ready: false"));
    assert!(unready_stderr.contains("shutting_down: true"));

    // 5. DaemonResponse::Error -> exit 1, pt-BR error on stderr, empty stdout
    let daemon_err = Command::new(bin_path())
        .args(["health", "--socket", sock_str, "--json"])
        .output()
        .unwrap();
    assert_eq!(daemon_err.status.code(), Some(1));
    assert!(daemon_err.stdout.is_empty());
    let err_stderr = String::from_utf8_lossy(&daemon_err.stderr);
    assert!(
        err_stderr.contains("journal_error") && err_stderr.contains("sqlite locked"),
        "expected daemon error diagnostics on stderr, got: {err_stderr}"
    );

    let received = server.join().unwrap();
    assert_eq!(received.len(), 5);
    let _ = std::fs::remove_file(&sock_path);
}
