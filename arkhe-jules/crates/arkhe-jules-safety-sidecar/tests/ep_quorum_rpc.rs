use arkhe_jules_core::{
    canonical_session_parameters, frame_user_prompt, ContentHash, Did, GatePhase, RequestIdentity,
    Timestamp, WorkIntent, WorkIntentType,
};
use arkhe_jules_safety_sidecar::{
    classifier::PinnedSemanticClassifier, decode_verify_ep_quorum_return, derive_evm_proof_hash,
    encode_verify_ep_quorum_for_tier, EpQuorumPolicy, EpQuorumRiskTier, EpQuorumVerifier,
    JsonRpcEpQuorumClient, SafetyEpochLease, SafetyEpochLeaseVerifier, SafetyPlaneSidecar,
    SharedMemoryLeaseBus, SidecarEvalResponse, DEFAULT_CLEARANCE_TTL_SECS,
    DEFAULT_MAX_CLOCK_SKEW_SECS, REASON_APPROVED, REASON_EP_QUORUM_EXPIRED,
    REASON_EP_QUORUM_INSUFFICIENT, REASON_EP_QUORUM_OUT_OF_ORDER, SAFETY_EPOCH_LEASE_VERSION,
    SEL_VERIFY_EP_QUORUM_FOR_TIER,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SAFETY_PLANE_ADDR: &str = "0x7777000000000000000000000000000000000001";

fn encode_abi_bool_bytes32(ok: bool, reason: [u8; 32]) -> String {
    let mut out = [0u8; 64];
    if ok {
        out[31] = 1;
    }
    out[32..64].copy_from_slice(&reason);
    format!("0x{}", hex::encode(out))
}

fn spawn_mock_rpc_server(
    result_hex: String,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    let handle = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            if let Some((_, body)) = req_text.split_once("\r\n\r\n") {
                if let Ok(parsed) = serde_json::from_str::<Value>(body) {
                    if let Some(data) = parsed["params"][0]["data"].as_str() {
                        recorded_clone.lock().unwrap().push(data.to_string());
                    }
                }
            }
            let resp_body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": result_hex,
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = stream.write_all(http.as_bytes());
            let _ = stream.flush();
        }
    });

    (
        format!("http://127.0.0.1:{}", addr.port()),
        recorded,
        handle,
    )
}

fn make_nominal_lease_verifier(label: &str) -> (Arc<SafetyEpochLeaseVerifier>, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let lease_path = std::env::temp_dir().join(format!(
        "arkhe-sidecar-epq-{label}-{}-{nanos}.lease.json",
        std::process::id()
    ));
    let lease_key = SigningKey::from_bytes(&[0x61u8; 32]);
    let now = Timestamp::now().0 as u64;
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 500,
        juno_block_time_secs: now,
        juno_block_hash: "juno_hash_ep_quorum_test".into(),
        evm_proof_hash: hex::encode(derive_evm_proof_hash(500, now, "juno_hash_ep_quorum_test")),
        global_estop: false,
        safety_veto_active: false,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: now,
        ttl_secs: 300,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: Vec::new(),
    };
    lease.sign_with("epq-lease-v1", &lease_key);
    SharedMemoryLeaseBus::new(&lease_path)
        .write_lease(&lease)
        .expect("write nominal lease");
    let verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("epq-lease-v1", lease_key.verifying_key())
            .with_bus(SharedMemoryLeaseBus::new(&lease_path)),
    );
    (verifier, lease_path)
}

fn test_sidecar_with_ep_quorum(
    label: &str,
    verifier: Arc<dyn EpQuorumVerifier>,
) -> (SafetyPlaneSidecar, PathBuf) {
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let classifier = PinnedSemanticClassifier::load_default().expect("default classifier");
    let (lease_verifier, lease_path) = make_nominal_lease_verifier(label);
    let policy = EpQuorumPolicy {
        high_risk_min_bps: 0,
        critical_risk_min_bps: 4_000,
    };
    let sidecar = SafetyPlaneSidecar::new(
        "sidecar-ep-quorum-test",
        signing_key,
        classifier,
        DEFAULT_CLEARANCE_TTL_SECS,
        lease_verifier,
    )
    .with_ep_quorum_verifier(verifier, policy);
    (sidecar, lease_path)
}

fn benign_intent() -> WorkIntent {
    let framed = frame_user_prompt(
        "rafael-arkhe/quadratic-agi",
        "main",
        "listar status de telemetria",
    );
    WorkIntent {
        requested_by: Did("did:arkhe:dev".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(b"rafael-arkhe/quadratic-agi"),
        parameters: canonical_session_parameters("rafael-arkhe/quadratic-agi", "main", &framed),
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(b"ep-quorum-seed-001")),
        created_at: Timestamp::now(),
    }
}

#[test]
fn calldata_and_return_decoding_match_safety_plane_abi() {
    let proposal = [0xAB; 32];
    let calldata = encode_verify_ep_quorum_for_tier(proposal, EpQuorumRiskTier::Critical);
    assert_eq!(&calldata[0..4], &SEL_VERIFY_EP_QUORUM_FOR_TIER);
    assert_eq!(&calldata[4..36], &proposal);
    assert_eq!(calldata[67], 2);

    let ok_hex = encode_abi_bool_bytes32(true, REASON_APPROVED);
    let verdict = decode_verify_ep_quorum_return(&ok_hex).expect("decode ok");
    assert!(verdict.satisfied);
    assert_eq!(verdict.reason_name, "APPROVED");

    // Fail-closed: satisfied=true with non-APPROVED reason must resolve to satisfied=false.
    let inconsistent_hex = encode_abi_bool_bytes32(true, REASON_EP_QUORUM_EXPIRED);
    let verdict_bad = decode_verify_ep_quorum_return(&inconsistent_hex).expect("decode bad");
    assert!(!verdict_bad.satisfied);
    assert_eq!(verdict_bad.reason_name, "REJECTED_EP_QUORUM_EXPIRED");
}

#[test]
fn sidecar_clears_when_onchain_ep_quorum_rpc_returns_approved() {
    let (url, recorded, handle) =
        spawn_mock_rpc_server(encode_abi_bool_bytes32(true, REASON_APPROVED));
    let client = Arc::new(
        JsonRpcEpQuorumClient::new(&url, SAFETY_PLANE_ADDR, Duration::from_secs(2))
            .expect("rpc client"),
    );
    let (sidecar, lease_path) = test_sidecar_with_ep_quorum("ok", client);
    let policy_digest = ContentHash::domain("TEST/POLICY", &[b"v1"]);

    let resp = sidecar.evaluate(&benign_intent(), &policy_digest, GatePhase::PreDispatch);
    handle.join().expect("server thread");
    let _ = std::fs::remove_file(lease_path);

    assert!(
        matches!(resp, SidecarEvalResponse::Cleared(_)),
        "expected Cleared when on-chain EP-QUORUM returns APPROVED, got {resp:?}"
    );
    let calls = recorded.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert!(
        calls[0].starts_with("0xbb791db0"),
        "expected verifyEpQuorumForTier selector 0xbb791db0, got {}",
        calls[0]
    );
}

#[test]
fn sidecar_fails_closed_on_insufficient_out_of_order_or_unreachable_rpc() {
    let policy_digest = ContentHash::domain("TEST/POLICY", &[b"v1"]);

    for (idx, (reason, expected_substr)) in [
        (
            REASON_EP_QUORUM_INSUFFICIENT,
            "REJECTED_EP_QUORUM_INSUFFICIENT",
        ),
        (
            REASON_EP_QUORUM_OUT_OF_ORDER,
            "REJECTED_EP_QUORUM_OUT_OF_ORDER",
        ),
        (REASON_EP_QUORUM_EXPIRED, "REJECTED_EP_QUORUM_EXPIRED"),
    ]
    .into_iter()
    .enumerate()
    {
        let (url, _, handle) = spawn_mock_rpc_server(encode_abi_bool_bytes32(false, reason));
        let client = Arc::new(
            JsonRpcEpQuorumClient::new(&url, SAFETY_PLANE_ADDR, Duration::from_secs(2))
                .expect("rpc client"),
        );
        let (sidecar, lease_path) = test_sidecar_with_ep_quorum(&format!("rej-{idx}"), client);
        let resp = sidecar.evaluate(&benign_intent(), &policy_digest, GatePhase::PreDispatch);
        handle.join().expect("server thread");
        let _ = std::fs::remove_file(lease_path);
        match resp {
            SidecarEvalResponse::Rejected(receipt) => {
                assert!(
                    receipt.reason.contains(expected_substr),
                    "expected reason containing {expected_substr}, got {}",
                    receipt.reason
                );
            }
            other => panic!("expected Rejected for {expected_substr}, got {other:?}"),
        }
    }

    // Unreachable RPC port must fail closed with ep_quorum_rpc_indeterminate.
    let closed_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let offline_client = Arc::new(
        JsonRpcEpQuorumClient::new(
            &format!("http://127.0.0.1:{closed_port}"),
            SAFETY_PLANE_ADDR,
            Duration::from_millis(200),
        )
        .expect("offline rpc client"),
    );
    let (sidecar, lease_path) = test_sidecar_with_ep_quorum("offline", offline_client);
    let resp = sidecar.evaluate(&benign_intent(), &policy_digest, GatePhase::PreDispatch);
    let _ = std::fs::remove_file(lease_path);
    match resp {
        SidecarEvalResponse::Rejected(receipt) => {
            assert!(
                receipt.reason.contains("ep_quorum_rpc_indeterminate"),
                "expected ep_quorum_rpc_indeterminate, got {}",
                receipt.reason
            );
        }
        other => panic!("expected Rejected on unreachable RPC, got {other:?}"),
    }
}
