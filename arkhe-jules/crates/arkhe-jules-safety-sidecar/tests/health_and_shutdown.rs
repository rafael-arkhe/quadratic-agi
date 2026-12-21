use arkhe_health::ComponentStatus;
use arkhe_jules_core::{
    canonical_session_parameters, frame_user_prompt, ContentHash, Did, RequestIdentity, Timestamp,
    WorkIntent, WorkIntentType,
};
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{
    bind_sidecar_unix_listener, default_model_weights_hash, run_sidecar_unix_server_with_shutdown,
    AsyncSafetyPlane, PeerAuthPolicy, SafetyEpochLease, SafetyEpochLeaseVerifier,
    SafetyPlaneSidecar, SharedMemoryLeaseBus, SidecarEvalRequest, SidecarEvalResponse,
    UnixSafetyPlaneClient, DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use ed25519_dalek::SigningKey;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

fn build_benign_intent(seed: &[u8]) -> WorkIntent {
    let framed = frame_user_prompt(
        "owner/repo",
        "main",
        "Add unit tests for health probes in arkhe-jules-safety-sidecar.",
    );
    WorkIntent {
        requested_by: Did("did:arkhe:dev".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(b"owner/repo"),
        parameters: canonical_session_parameters("owner/repo", "main", &framed),
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(seed)),
        created_at: Timestamp::now(),
    }
}

fn write_nominal_lease(lease_path: &std::path::Path, key_id: &str, lease_key: &SigningKey) {
    let now = Timestamp::now().0 as u64;
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 1_000,
        juno_block_time_secs: now,
        juno_block_hash: "juno_hash_health_test".into(),
        evm_proof_hash: hex::encode(arkhe_jules_safety_sidecar::derive_evm_proof_hash(
            1_000,
            now,
            "juno_hash_health_test",
        )),
        global_estop: false,
        safety_veto_active: false,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: now,
        ttl_secs: 120,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: Vec::new(),
    };
    lease.sign_with(key_id, lease_key);
    SharedMemoryLeaseBus::new(lease_path)
        .write_lease(&lease)
        .expect("write signed safety epoch lease");
}

#[tokio::test]
async fn sidecar_ipc_health_probe_backward_compat_eval_and_graceful_drain() {
    let dir = std::env::temp_dir().join(format!("arkhe-sidecar-health-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("safety.sock");
    let lease_path = dir.join("lease.json");
    let lease_key = SigningKey::from_bytes(&[0x62u8; 32]);
    write_nominal_lease(&lease_path, "health-lease-v1", &lease_key);
    let lease_verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("health-lease-v1", lease_key.verifying_key())
            .with_bus(SharedMemoryLeaseBus::new(&lease_path)),
    );

    let sidecar = Arc::new(SafetyPlaneSidecar::new(
        "safety-plane-health-v1",
        SigningKey::from_bytes(&[0x61u8; 32]),
        PinnedSemanticClassifier::load_default().unwrap(),
        60,
        lease_verifier,
    ));
    let listener = bind_sidecar_unix_listener(&socket_path).unwrap();
    let mode = std::fs::metadata(&socket_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
    let (shutdown_trigger, shutdown) = arkhe_supervisor::ShutdownToken::pair();
    let expected_workload_id = sidecar.workload_id();
    let server_handle = tokio::spawn(run_sidecar_unix_server_with_shutdown(
        listener,
        sidecar,
        auth,
        shutdown,
        Duration::from_secs(5),
    ));

    let client = UnixSafetyPlaneClient::new(&socket_path, Duration::from_secs(2))
        .with_expected_workload_id(expected_workload_id)
        .unwrap();

    // 1. Health probe over IPC returns coarse arkhe-health payload.
    let health = client.health().await.expect("sidecar health response");
    assert_eq!(health.service, "arkhe-jules-safety-sidecar");
    assert!(health.alive);
    assert!(health.ready);
    assert_eq!(health.status, ComponentStatus::Ready);
    assert_eq!(
        health.components.get("classifier"),
        Some(&ComponentStatus::Ready)
    );
    assert_eq!(
        health.components.get("lifecycle"),
        Some(&ComponentStatus::Ready)
    );

    // 2. Legacy SidecarEvalRequest remains 100% backward compatible.
    let intent = build_benign_intent(b"health-compat-1");
    let policy_digest = ContentHash::hash(b"policy-v1");
    let clearance = client
        .evaluate_intent(
            &intent,
            &policy_digest,
            arkhe_jules_core::GatePhase::PreDispatch,
        )
        .await
        .expect("benign intent cleared");
    assert_eq!(clearance.operation_id, intent.operation_id());

    // 3. Open an in-flight connection before triggering shutdown and verify it drains cleanly.
    let mut inflight = UnixStream::connect(&socket_path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    shutdown_trigger.trigger();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let req = SidecarEvalRequest {
        intent: build_benign_intent(b"health-drain-2"),
        policy_digest,
        phase: arkhe_jules_core::GatePhase::PreDispatch,
        authority_token: None,
        required_capability: None,
        requested_stage: None,
        acal_signal: None,
        traceparent: None,
    };
    let payload = encode_json_line(&req).unwrap();
    inflight.write_all(&payload).await.unwrap();
    inflight.flush().await.unwrap();

    let mut reader = BufReader::new(inflight);
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await.unwrap();
    assert!(n > 0);
    let eval_resp: SidecarEvalResponse = decode_json_line(&resp_line).unwrap();
    assert!(matches!(eval_resp, SidecarEvalResponse::Cleared(_)));

    let report = server_handle
        .await
        .unwrap()
        .expect("sidecar server drained cleanly");
    assert!(report.drained_cleanly);
    assert_eq!(report.aborted_tasks, 0);

    // 4. Socket file must be removed on exit.
    assert!(
        !socket_path.exists(),
        "sidecar Unix socket file must be deleted on clean exit"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn out_of_process_sidecar_answers_health_opens_zero_tcp_sockets_and_exits_zero_on_sigterm() {
    let dir = std::env::temp_dir().join(format!("arkhe-sidecar-sigterm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket_path = dir.join("safety.sock");

    let signing_key = SigningKey::from_bytes(&[0x77u8; 32]);
    let key_hex = hex::encode(signing_key.to_bytes());
    let lease_path = dir.join("lease.json");
    let lease_key = SigningKey::from_bytes(&[0x78u8; 32]);
    let lease_vk_hex = hex::encode(lease_key.verifying_key().to_bytes());
    write_nominal_lease(&lease_path, "sigterm-lease-v1", &lease_key);
    let weights_hash = default_model_weights_hash();

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-jules-safety-sidecar"))
        .arg("--socket")
        .arg(&socket_path)
        .arg("--key-id")
        .arg("safety-plane-sigterm-v1")
        .arg("--signing-key-hex")
        .arg(&key_hex)
        .arg("--expected-weights-hash")
        .arg(weights_hash.to_string())
        .arg("--lease-path")
        .arg(&lease_path)
        .arg("--lease-key-id")
        .arg("sigterm-lease-v1")
        .arg("--lease-verifying-key-hex")
        .arg(&lease_vk_hex)
        .spawn()
        .expect("spawn arkhe-jules-safety-sidecar binary");

    let client = UnixSafetyPlaneClient::new(&socket_path, Duration::from_secs(2));
    let mut ready = false;
    for _ in 0..80 {
        if let Ok(resp) = client.health().await {
            if resp.ready {
                assert_eq!(
                    resp.components.get("classifier"),
                    Some(&ComponentStatus::Ready)
                );
                assert_eq!(
                    resp.components.get("lifecycle"),
                    Some(&ComponentStatus::Ready)
                );
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ready, "sidecar did not answer health probe in time");

    // Verify CG-7 network isolation: zero TCP/TCP6 listening sockets owned by child PID.
    let pid = child.id();
    let mut child_socket_inodes = std::collections::HashSet::new();
    if let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                let s = target.to_string_lossy();
                if let Some(inode) = s
                    .strip_prefix("socket:[")
                    .and_then(|rest| rest.strip_suffix(']'))
                {
                    child_socket_inodes.insert(inode.to_string());
                }
            }
        }
    }
    for proc_net in [
        "/proc/net/tcp",
        "/proc/net/tcp6",
        "/proc/net/udp",
        "/proc/net/udp6",
    ] {
        if let Ok(contents) = std::fs::read_to_string(proc_net) {
            for line in contents.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if let Some(inode) = cols.get(9) {
                    assert!(
                        !child_socket_inodes.contains(*inode),
                        "CG-7 violation: sidecar opened network socket inode {inode} in {proc_net}"
                    );
                }
            }
        }
    }

    // Send SIGTERM and verify exit status 0 + socket cleanup.
    let kill_status = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .expect("send SIGTERM to sidecar");
    assert!(kill_status.success());

    let exit_status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .unwrap()
        .expect("wait for sidecar exit");
    assert!(
        exit_status.success(),
        "sidecar must exit with code 0 on SIGTERM, got {exit_status:?}"
    );
    assert!(
        !socket_path.exists(),
        "sidecar must delete its Unix socket file on SIGTERM exit"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
