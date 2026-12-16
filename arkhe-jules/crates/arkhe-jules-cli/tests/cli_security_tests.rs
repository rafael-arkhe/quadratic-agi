use arkhe_jules_core::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};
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
    }
}

#[test]
fn cli_delegates_run_reconcile_and_promote_exclusively_over_unix_ipc() {
    let sock_path = unique_temp_path("ipc.sock");
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = std::thread::spawn(move || {
        let mut received = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let raw = read_frame(&mut stream);
            let req: DaemonRequest = serde_json::from_slice(&raw).unwrap();
            let resp = match &req {
                DaemonRequest::RunSession(_) => DaemonResponse::Error {
                    code: "pre_dispatch_rejected".into(),
                    message: "expected Approver".into(),
                },
                DaemonRequest::Reconcile => DaemonResponse::Reconciled { outcomes: vec![] },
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

    let received = server.join().unwrap();
    assert_eq!(received.len(), 3);
    assert!(matches!(
        &received[0],
        DaemonRequest::RunSession(r)
            if r.repo == "owner/repo" && r.idempotency_key.as_deref() == Some("idem-1")
    ));
    assert!(matches!(&received[1], DaemonRequest::Reconcile));
    assert!(matches!(
        &received[2],
        DaemonRequest::Promote(p)
            if p.approvals.len() == 1 && p.approvals[0].key_id == "approver-1"
    ));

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
