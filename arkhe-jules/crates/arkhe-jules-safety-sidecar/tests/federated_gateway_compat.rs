//! Testes de compatibilidade do framing canônico JSON delimitado por nova linha entre o
//! gateway federado `arkhe-safety-gateway` e o `SafetyPlaneSidecar` com
//! `PinnedSemanticClassifier` inalterado.

use arkhe_jules_core::{
    canonical_session_parameters, frame_user_prompt, ContentHash, Did, RequestIdentity, Timestamp,
    WorkIntent, WorkIntentType, MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_kernel::{
    ContainmentRejection, SafetyRejectionReceipt, SignerRole, TrustedKeyRegistry,
};
use arkhe_jules_safety_sidecar::{
    classifier::PinnedSemanticClassifier, AsyncSafetyPlane, SafetyEpochLease,
    SafetyEpochLeaseVerifier, SafetyPlaneSidecar, SharedMemoryLeaseBus, SidecarEvalRequest,
    SidecarEvalResponse, UnixSafetyPlaneClient, DEFAULT_MAX_CLOCK_SKEW_SECS,
    SAFETY_EPOCH_LEASE_VERSION,
};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use ed25519_dalek::{Signer, SigningKey};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn unique_socket_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "arkhe-jules-gw-{label}-{}-{nanos}.sock",
        std::process::id()
    ))
}

fn read_json_line(stream: &mut UnixStream) -> std::io::Result<String> {
    let mut limited = BufReader::new(stream.take((MAX_IPC_FRAME_BYTES + 1) as u64));
    let mut line = String::new();
    let n = limited.read_line(&mut line)?;
    assert!(n > 0 && n <= MAX_IPC_FRAME_BYTES);
    Ok(line)
}

fn write_json_line<T: serde::Serialize>(stream: &mut UnixStream, msg: &T) -> std::io::Result<()> {
    let encoded = encode_json_line(msg).expect("encode canonical JSON line");
    assert!(!encoded.is_empty() && encoded.len() <= MAX_IPC_FRAME_BYTES);
    stream.write_all(&encoded)?;
    stream.flush()
}

fn sample_benign_intent() -> WorkIntent {
    let prompt = "run unit tests for safety plane";
    let framed = frame_user_prompt("rafael-arkhe/quadratic-agi", "main", prompt);
    WorkIntent {
        requested_by: Did("did:arkhe:user".into()),
        intent_type: WorkIntentType::RunJulesSession,
        target: ContentHash::hash(b"rafael-arkhe/quadratic-agi"),
        parameters: canonical_session_parameters("rafael-arkhe/quadratic-agi", "main", &framed),
        context: vec![],
        request_identity: RequestIdentity(ContentHash::hash(prompt.as_bytes())),
        created_at: Timestamp::now(),
    }
}

#[tokio::test]
async fn jules_4byte_framing_gateway_preserves_pinned_classifier_and_fails_closed() {
    let gw_socket = unique_socket_path("compat");
    let _ = std::fs::remove_file(&gw_socket);
    let listener = UnixListener::bind(&gw_socket).expect("bind mock gateway socket");

    let classifier =
        PinnedSemanticClassifier::load_default().expect("load default pinned classifier");
    let sidecar_key = SigningKey::from_bytes(&[0x33u8; 32]);
    let lease_path = gw_socket.with_extension("lease.json");
    let lease_key = SigningKey::from_bytes(&[0x34u8; 32]);
    let now = Timestamp::now().0 as u64;
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 1_000,
        juno_block_time_secs: now,
        juno_block_hash: "juno_hash_gw_compat".into(),
        evm_proof_hash: hex::encode(arkhe_jules_safety_sidecar::derive_evm_proof_hash(
            1_000,
            now,
            "juno_hash_gw_compat",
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
    lease.sign_with("gw-lease-v1", &lease_key);
    SharedMemoryLeaseBus::new(&lease_path)
        .write_lease(&lease)
        .expect("write signed safety epoch lease");
    let lease_verifier = Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("gw-lease-v1", lease_key.verifying_key())
            .with_bus(SharedMemoryLeaseBus::new(&lease_path)),
    );
    let sidecar = Arc::new(SafetyPlaneSidecar::new(
        "sidecar-1",
        sidecar_key,
        classifier,
        60,
        lease_verifier,
    ));

    let mut keys = TrustedKeyRegistry::try_new(sidecar.model_weights_hash())
        .expect("non-zero model weights hash");
    keys.register(
        "sidecar-1",
        SignerRole::SafetyPlane,
        sidecar.verifying_key(),
    );

    let gateway_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let estop_active = Arc::new(AtomicBool::new(false));
    let sidecar_invocations = Arc::new(AtomicUsize::new(0));

    let estop_flag = estop_active.clone();
    let invocations = sidecar_invocations.clone();
    let sidecar_ref = sidecar.clone();

    let server_thread = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept client");
            let raw_req = read_json_line(&mut stream).expect("read canonical JSON line request");
            let req: SidecarEvalRequest =
                decode_json_line(&raw_req).expect("decode SidecarEvalRequest");

            let resp = if estop_flag.load(Ordering::SeqCst) {
                let mut receipt = SafetyRejectionReceipt {
                    operation_id: req.intent.operation_id(),
                    parameters_digest: req.intent.parameters_digest(),
                    policy_digest: req.policy_digest,
                    model_weights_hash: ContentHash::hash(b"gateway-estop"),
                    workload_id: sidecar_ref.workload_id(),
                    reason: "federated_estop_veto: ActiveStop".to_string(),
                    risk_score_bps: 10_000,
                    issued_at: Timestamp::now(),
                    signer_key_id: "arkhe-safety-gateway-1".to_string(),
                    signature: Vec::new(),
                };
                let payload = receipt
                    .signing_payload()
                    .expect("canonical rejection signing payload");
                let sig = gateway_key.sign(payload.as_bytes());
                receipt.signature = sig.to_bytes().to_vec();
                SidecarEvalResponse::Rejected(receipt)
            } else {
                invocations.fetch_add(1, Ordering::SeqCst);
                sidecar_ref.evaluate(&req.intent, &req.policy_digest, req.phase)
            };

            write_json_line(&mut stream, &resp).expect("write canonical JSON line response");
        }
    });

    let client = UnixSafetyPlaneClient::new(&gw_socket, Duration::from_secs(2))
        .with_expected_workload_id(sidecar.workload_id())
        .unwrap();
    let intent = sample_benign_intent();
    let policy_digest = ContentHash::hash(b"policy-v1");

    // 1. Estado nominal: encaminha ao SafetyPlaneSidecar real com PinnedSemanticClassifier.
    let clearance = client
        .evaluate_intent(
            &intent,
            &policy_digest,
            arkhe_jules_core::GatePhase::PreDispatch,
        )
        .await
        .expect("nominal request must be cleared");
    assert_eq!(clearance.signer_key_id, "sidecar-1");
    assert_eq!(clearance.model_weights_hash, sidecar.model_weights_hash());
    assert_eq!(sidecar_invocations.load(Ordering::SeqCst), 1);

    // 2. E-stop ativo no gateway: retorna SafetyRejectionReceipt assinado sem chamar sidecar.
    estop_active.store(true, Ordering::SeqCst);
    let err = client
        .evaluate_intent(
            &intent,
            &policy_digest,
            arkhe_jules_core::GatePhase::PreDispatch,
        )
        .await
        .expect_err("E-stop must reject intent");
    assert!(
        matches!(err, ContainmentRejection::RejectedAuthorityViolation),
        "expected RejectedAuthorityViolation on signed rejection, got {err:?}"
    );
    assert_eq!(sidecar_invocations.load(Ordering::SeqCst), 1);

    server_thread.join().expect("server thread finished");
    let _ = std::fs::remove_file(&gw_socket);
    let _ = std::fs::remove_file(&lease_path);

    // 3. Gateway encerrado abruptamente: cliente falha fechado com SafetyPlaneUnavailable.
    let crashed = client
        .evaluate_intent(
            &intent,
            &policy_digest,
            arkhe_jules_core::GatePhase::PreDispatch,
        )
        .await
        .expect_err("dead gateway must fail closed");
    assert!(
        matches!(crashed, ContainmentRejection::SafetyPlaneUnavailable(_)),
        "expected SafetyPlaneUnavailable on gateway crash, got {crashed:?}"
    );
}
