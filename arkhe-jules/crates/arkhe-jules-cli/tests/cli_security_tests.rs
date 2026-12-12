use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe-jules")
}

#[test]
fn cli_binary_rejects_removed_key_and_trust_bundle_flags() {
    for (flag, value) in [
        ("--approval-pubkey", "00".repeat(32)),
        ("--worker-signing-key", "11".repeat(32)),
        ("--trust-bundle", "/tmp/trust-bundle.json".to_string()),
    ] {
        let out = Command::new(bin_path())
            .args([
                "run",
                "--repo",
                "owner/repo",
                "--prompt",
                "fix",
                flag,
                &value,
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "thin CLI must reject privileged flag {flag}"
        );
    }
}

#[test]
fn cli_binary_fails_closed_when_daemon_socket_is_unavailable() {
    let missing_socket = std::env::temp_dir().join(format!(
        "arkhe-jules-missing-daemon-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&missing_socket);

    let out = Command::new(bin_path())
        .env_remove("ARKHE_JULES_SOCKET")
        .env_remove("JULES_API_KEY")
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--socket",
            missing_socket.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("arkhe-jules-daemon"),
        "expected daemon connection error, got: {stderr}"
    );
}
