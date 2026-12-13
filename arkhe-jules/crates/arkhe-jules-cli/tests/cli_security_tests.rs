use arkhe_jules_core::MAX_IPC_FRAME_BYTES;
use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe-jules")
}

fn unique_missing_socket_path(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "arkhe-jules-cli-missing-{label}-{}-{seq}.sock",
        std::process::id()
    ))
}

#[test]
fn cli_binary_rejects_removed_key_flags() {
    let out1 = Command::new(bin_path())
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--approval-pubkey",
            &"00".repeat(32),
        ])
        .output()
        .unwrap();
    assert!(!out1.status.success());

    let out2 = Command::new(bin_path())
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--worker-signing-key",
            &"00".repeat(32),
        ])
        .output()
        .unwrap();
    assert!(!out2.status.success());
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
fn cli_binary_fails_closed_when_daemon_socket_unavailable() {
    let socket_path = unique_missing_socket_path("unavailable");
    let _ = std::fs::remove_file(&socket_path);

    let out = Command::new(bin_path())
        .env_remove("JULES_API_KEY")
        .env_remove("ARKHE_JULES_SOCKET")
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--branch",
            "main",
            "--prompt",
            "fix",
            "--socket",
            socket_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("falha ao conectar ao arkhe-jules-daemon"),
        "expected daemon socket connection error, got: {stderr}"
    );
}

#[test]
fn cli_binary_fails_closed_on_oversized_ipc_payload() {
    let socket_path = unique_missing_socket_path("oversized");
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
        stderr.contains("excede o limite"),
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
