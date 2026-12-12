use arkhe_jules_worker::JULES_MODULE_ID;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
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

fn write_trust_bundle(approver: &SigningKey, worker: &SigningKey) -> (PathBuf, String) {
    let path = unique_temp_path("trust-bundle.json");
    let json = serde_json::json!({
        "version": 1,
        "keys": [
            {
                "key_id": "operator-1",
                "role": "approver",
                "public_key": hex::encode(approver.verifying_key().to_bytes()),
            },
            {
                "key_id": JULES_MODULE_ID,
                "role": "worker",
                "public_key": hex::encode(worker.verifying_key().to_bytes()),
            }
        ]
    });
    let bytes = serde_json::to_vec_pretty(&json).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let digest = hex::encode(Sha256::digest(&bytes));
    (path, digest)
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
fn cli_binary_fails_closed_without_trust_bundle_or_worker_key_or_matching_worker_key() {
    let approver = SigningKey::from_bytes(&[1u8; 32]);
    let worker = SigningKey::from_bytes(&[2u8; 32]);
    let wrong_worker = SigningKey::from_bytes(&[3u8; 32]);
    let (bundle_path, bundle_digest) = write_trust_bundle(&approver, &worker);
    let journal_path = unique_temp_path("journal.json");

    // 1. Missing trust bundle fails closed.
    let no_bundle = Command::new(bin_path())
        .env_remove("ARKHE_TRUST_BUNDLE")
        .env_remove("ARKHE_TRUST_BUNDLE_DIGEST")
        .env_remove("ARKHE_WORKER_KEY_PATH")
        .env_remove("ARKHE_WORKER_SIGNING_KEY")
        .env_remove("JULES_API_KEY")
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--journal-path",
            journal_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_bundle.status.success());
    let stderr = String::from_utf8_lossy(&no_bundle.stderr);
    assert!(
        stderr.contains("trust bundle"),
        "expected trust bundle error, got: {stderr}"
    );

    // 2. Missing worker key fails closed (no ephemeral key generation).
    let no_worker = Command::new(bin_path())
        .env_remove("ARKHE_TRUST_BUNDLE")
        .env_remove("ARKHE_TRUST_BUNDLE_DIGEST")
        .env_remove("ARKHE_WORKER_KEY_PATH")
        .env_remove("ARKHE_WORKER_SIGNING_KEY")
        .env_remove("JULES_API_KEY")
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--trust-bundle",
            bundle_path.to_str().unwrap(),
            "--journal-path",
            journal_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_worker.status.success());
    let stderr = String::from_utf8_lossy(&no_worker.stderr);
    assert!(
        stderr.contains("worker signing key"),
        "expected worker key error, got: {stderr}"
    );

    // 3. Mismatched worker key fails closed at startup.
    let wrong_worker_out = Command::new(bin_path())
        .env_remove("ARKHE_WORKER_KEY_PATH")
        .env_remove("JULES_API_KEY")
        .env("ARKHE_TRUST_BUNDLE_DIGEST", &bundle_digest)
        .env(
            "ARKHE_WORKER_SIGNING_KEY",
            hex::encode(wrong_worker.to_bytes()),
        )
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix",
            "--trust-bundle",
            bundle_path.to_str().unwrap(),
            "--journal-path",
            journal_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!wrong_worker_out.status.success());
    let stderr = String::from_utf8_lossy(&wrong_worker_out.stderr);
    assert!(
        stderr.contains("does not match registered Worker public key"),
        "expected worker key mismatch error, got: {stderr}"
    );

    // 4. Untrusted approval signer rejected before JULES_API_KEY is read.
    let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
    let fake_sig = hex::encode(rogue_key.sign(b"forged").to_bytes());
    let untrusted_out = Command::new(bin_path())
        .env_remove("ARKHE_WORKER_KEY_PATH")
        .env_remove("JULES_API_KEY")
        .env("ARKHE_TRUST_BUNDLE_DIGEST", &bundle_digest)
        .env("ARKHE_WORKER_SIGNING_KEY", hex::encode(worker.to_bytes()))
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix-untrusted",
            "--trust-bundle",
            bundle_path.to_str().unwrap(),
            "--approval-signer",
            "rogue-caller",
            "--approval-signature",
            &fake_sig,
            "--journal-path",
            journal_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!untrusted_out.status.success());
    let stderr = String::from_utf8_lossy(&untrusted_out.stderr);
    assert!(
        stderr.contains("untrusted signer 'rogue-caller'"),
        "expected untrusted signer rejection before JULES_API_KEY, got: {stderr}"
    );

    // 5. Worker key attempting to sign approval rejected with unauthorized role before JULES_API_KEY.
    let journal_path_role = unique_temp_path("journal-role.json");
    let worker_sig = hex::encode(worker.sign(b"any-payload").to_bytes());
    let role_mismatch_out = Command::new(bin_path())
        .env_remove("ARKHE_WORKER_KEY_PATH")
        .env_remove("JULES_API_KEY")
        .env("ARKHE_TRUST_BUNDLE_DIGEST", &bundle_digest)
        .env("ARKHE_WORKER_SIGNING_KEY", hex::encode(worker.to_bytes()))
        .args([
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix-wrong-role",
            "--trust-bundle",
            bundle_path.to_str().unwrap(),
            "--approval-signer",
            JULES_MODULE_ID,
            "--approval-signature",
            &worker_sig,
            "--journal-path",
            journal_path_role.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!role_mismatch_out.status.success());
    let stderr = String::from_utf8_lossy(&role_mismatch_out.stderr);
    assert!(
        stderr.contains("unauthorized role Worker, expected Approver"),
        "expected unauthorized role rejection before JULES_API_KEY, got: {stderr}"
    );

    let _ = std::fs::remove_file(bundle_path);
    let _ = std::fs::remove_file(journal_path);
    let _ = std::fs::remove_file(journal_path_role);
}
