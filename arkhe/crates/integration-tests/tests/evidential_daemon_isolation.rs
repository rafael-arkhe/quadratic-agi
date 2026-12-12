//! Integration tests for out-of-process `arkhe-evidential-daemon`, `SO_PEERCRED`
//! enforcement, pinned `ML-DSA-65` keys, anchor-before-WAL rollback, and shared
//! operational chain across `ArkheKernel`, `Executor`, and `AgentOrchestrator`.

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_agents::agent::{
    AgentContext, AgentVerdict, FalsifierPair, Family, InvariantAgent, InvariantId, Poc, Severity,
    Tool,
};
use arkhe_agents::orchestrator::{AgentOrchestrator, Budget};
use arkhe_core::autonomy::{Action, AutonomyLimits, DefaultPolicy, Operation};
use arkhe_core::capabilities::{Capability, CapabilityNamespace};
use arkhe_core::enforcement::{FailClosedGate, Verifier};
use arkhe_core::executor::{Effect, Executor};
use arkhe_core::registry::{ArkheInvariant, VerificationOutcome};
use arkhe_core::ArkheKernel;
use arkhe_wormgraph::{
    generate_and_save_keypair, spawn_isolated_daemon, verify_records_against_anchor,
    EvidentialError, EvidentialLogClient, ExternalCheckpointAnchor, FileCheckpointAnchor,
    MemoryCheckpointAnchor, PeerCredPolicy, SignedCheckpoint, UnixEvidentialClient,
};

fn unique_test_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("arkhe-qagi-{tag}-{nonce}"));
    std::fs::create_dir_all(&dir).expect("create test dir");
    dir
}

fn daemon_binary_path() -> PathBuf {
    let current_exe = std::env::current_exe().expect("current_exe");
    for ancestor in current_exe.ancestors().skip(1) {
        let candidate = ancestor.join("arkhe-evidential-daemon");
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "arkhe-evidential-daemon binary must be built (cargo build -p arkhe-wormgraph --bin arkhe-evidential-daemon) before running integration tests; searched ancestors of {}",
        current_exe.display()
    );
}

fn wait_for_socket(socket_path: &Path, timeout: Duration) {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if socket_path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    panic!(
        "timed out waiting for daemon socket at {}",
        socket_path.display()
    );
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct AllowAllVerifier;
impl Verifier for AllowAllVerifier {
    fn name(&self) -> &str {
        "allow-all"
    }
    fn covered_invariants(&self) -> &[ArkheInvariant] {
        &[
            ArkheInvariant::InvArkhe01,
            ArkheInvariant::InvArkhe02,
            ArkheInvariant::InvArkhe03,
        ]
    }
    fn verify(&self, _: &Action) -> VerificationOutcome {
        VerificationOutcome::Pass
    }
}

struct NoopEffect;
impl Effect for NoopEffect {
    fn apply(&self, _: &Action) -> Result<(), String> {
        Ok(())
    }
}

struct DummyAgent {
    pair: FalsifierPair,
}
impl DummyAgent {
    fn new() -> Self {
        let poc = Poc {
            input: vec![1, 2, 3],
            pre_state: "pre".into(),
            action: "act".into(),
            expected: "ok".into(),
            poc_hash: arkhe_core::ContentHash([0u8; 32]),
        };
        Self {
            pair: FalsifierPair {
                valid_poc: poc.clone(),
                invalid_poc: poc,
            },
        }
    }
}
impl InvariantAgent for DummyAgent {
    fn id(&self) -> InvariantId {
        InvariantId(1)
    }
    fn family(&self) -> Family {
        Family::AiAgentSecurity
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn primary_tool(&self) -> Tool {
        Tool::Foundry
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.pair
    }
    fn decay_review(&self) -> u64 {
        10_000
    }
    fn evaluate(&self, _ctx: &AgentContext) -> AgentVerdict {
        AgentVerdict::Clean {
            invariant_id: InvariantId(1),
            evidence: vec![],
            tool_used: Tool::Foundry,
            evaluated_at: 100,
        }
    }
}

#[test]
fn out_of_process_daemon_shares_continuous_chain_and_survives_restart() {
    let dir = unique_test_dir("oop-daemon");
    let sock_dir = dir.join("run");
    let socket_path = sock_dir.join("evidential.sock");
    let wal_path = dir.join("evidential.wal.jsonl");
    let anchor_path = dir.join("anchor.jsonl");
    let key_path = dir.join("ml-dsa-65.key.json");

    let current_uid = std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata("/proc/self").expect("stat /proc/self"),
    );

    let bin = daemon_binary_path();
    let child = Command::new(&bin)
        .args([
            "--socket",
            socket_path.to_str().unwrap(),
            "--wal",
            wal_path.to_str().unwrap(),
            "--anchor",
            anchor_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--anchor-every",
            "1",
            "--allowed-uid",
            &current_uid.to_string(),
            "--init-key",
        ])
        .spawn()
        .expect("spawn arkhe-evidential-daemon");
    let guard = ChildGuard(child);
    wait_for_socket(&socket_path, Duration::from_secs(5));

    // Verify POSIX permissions on socket dir (0750), socket (0660), and key (0600).
    let dir_mode = std::fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
    let sock_mode = std::fs::metadata(&socket_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let key_mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o750, "socket directory must be 0750");
    assert_eq!(sock_mode, 0o660, "socket must be 0660");
    assert_eq!(key_mode, 0o600, "signing key file must be 0600");

    let client: Arc<dyn EvidentialLogClient> = Arc::new(UnixEvidentialClient::new(&socket_path));
    let pinned_pk = client.public_key_hex().expect("public_key_hex");

    let mut gate = FailClosedGate::new();
    gate.register(Box::new(AllowAllVerifier));
    let mut caps = CapabilityNamespace::new();
    caps.grant(Capability("write".into()));
    let limits = AutonomyLimits {
        policy: DefaultPolicy,
        allow_consequential: true,
    };

    let kernel = ArkheKernel::with_evidential_client(gate, limits, caps, Arc::clone(&client));
    let executor = Executor::with_evidential_client(NoopEffect, Arc::clone(&client));
    let orchestrator = AgentOrchestrator::with_evidential_client(
        vec![Box::new(DummyAgent::new())],
        vec![],
        Budget {
            max_wall_time: Duration::from_secs(5),
            per_archetype: HashMap::from([(Tool::Foundry, Duration::from_secs(5))]),
        },
        Arc::clone(&client),
    );

    // 1. Kernel authorize -> record 0
    let auth = kernel
        .authorize(&Action::new(Operation::WriteFile))
        .expect("authorize");
    // 2. Executor run -> records 1 (intent) and 2 (completed)
    executor
        .run(auth, &Capability("write".into()))
        .expect("execute");
    // 3. Executor capability denial -> record 3 (capability_denied)
    let auth_no_admin = kernel
        .authorize(&Action::new(Operation::WriteFile))
        .expect("authorize second");
    assert!(executor
        .run(auth_no_admin, &Capability("admin".into()))
        .is_err());
    // 4. Orchestrator run -> record 5 (orchestrator.run)
    let ctx = AgentContext {
        chain_id: 1,
        block_number: 42,
        block_timestamp: 100,
        target_address: [0u8; 20],
        calldata: &[],
        storage_snapshot: &[],
    };
    let report = orchestrator.run(&ctx, 100).expect("orchestrator run");
    assert_eq!(report.verdicts.len(), 1);

    // Confirm all 3 operational components share a single continuous chain of 6 records.
    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 6);
    let kinds: Vec<String> = records
        .iter()
        .map(|r| {
            let v: serde_json::Value = serde_json::from_slice(&r.payload).unwrap();
            v["kind"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(
        kinds,
        vec![
            "kernel.authorize",
            "executor.intent",
            "executor.completed",
            "kernel.authorize",
            "executor.capability_denied",
            "orchestrator.run",
        ]
    );

    // Restart daemon and confirm WAL + pinned cryptographic identity are preserved.
    drop(guard);
    let _ = std::fs::remove_file(&socket_path);
    let child2 = Command::new(&bin)
        .args([
            "--socket",
            socket_path.to_str().unwrap(),
            "--wal",
            wal_path.to_str().unwrap(),
            "--anchor",
            anchor_path.to_str().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
            "--anchor-every",
            "1",
            "--allowed-uid",
            &current_uid.to_string(),
        ])
        .spawn()
        .expect("restart arkhe-evidential-daemon");
    let _guard2 = ChildGuard(child2);
    wait_for_socket(&socket_path, Duration::from_secs(5));

    assert_eq!(
        client.public_key_hex().expect("pk after restart"),
        pinned_pk,
        "pinned ML-DSA-65 public key must remain identical across restarts"
    );
    assert_eq!(client.len().expect("len after restart"), 6);

    let cp = client
        .latest_checkpoint()
        .expect("latest_checkpoint")
        .expect("checkpoint restored");
    let after_restart = client.all_records().expect("records after restart");
    verify_records_against_anchor(&after_restart, &cp, None, &pinned_pk)
        .expect("restarted daemon chain verifies against pinned key");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn daemon_rejects_unauthorized_uid_via_so_peercred() {
    let dir = unique_test_dir("peercred-reject");
    let wal_path = dir.join("evidential.wal.jsonl");
    let key_path = dir.join("ml-dsa-65.key.json");
    let anchor_path = dir.join("anchor.jsonl");
    let socket_path = dir.join("run").join("evidential.sock");

    let pinned_pk = generate_and_save_keypair(&key_path).expect("generate key");
    let anchor: Arc<dyn ExternalCheckpointAnchor> =
        Arc::new(FileCheckpointAnchor::new(&anchor_path, pinned_pk));

    let current_uid = std::os::unix::fs::MetadataExt::uid(
        &std::fs::metadata("/proc/self").expect("stat /proc/self"),
    );
    let other_uid = current_uid.wrapping_add(1);

    let handle = spawn_isolated_daemon(
        wal_path,
        key_path,
        socket_path.clone(),
        anchor,
        1,
        PeerCredPolicy::allow_uids([other_uid]),
    )
    .expect("spawn daemon");

    let client = handle.client();
    let res = client.append(b"unauthorized".to_vec(), 1_700_000_000);
    assert!(
        matches!(res, Err(EvidentialError::Unavailable(_))),
        "daemon must reject connection from unauthorized UID via SO_PEERCRED, got {res:?}"
    );

    drop(handle);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn signed_checkpoint_rejects_valid_signature_from_unpinned_key() {
    let dir = unique_test_dir("pinned-key");
    let key_a = dir.join("key-a.json");
    let key_b = dir.join("key-b.json");
    let wal_path = dir.join("wal.jsonl");
    let socket_path = dir.join("run").join("evidential.sock");

    let pk_a = generate_and_save_keypair(&key_a).expect("key a");
    let pk_b = generate_and_save_keypair(&key_b).expect("key b");
    assert_ne!(pk_a, pk_b);

    let anchor: Arc<dyn ExternalCheckpointAnchor> = Arc::new(MemoryCheckpointAnchor::new(&pk_a));
    let handle = spawn_isolated_daemon(
        wal_path,
        key_a,
        socket_path,
        anchor,
        1,
        PeerCredPolicy::current_uid(),
    )
    .expect("spawn daemon");

    let client = handle.client();
    let receipt = client
        .append(b"event-0".to_vec(), 1_700_000_001)
        .expect("append");

    // Valid under pinned key A...
    receipt
        .checkpoint
        .verify_signature(&pk_a)
        .expect("signature must verify under pinned key A");

    // ...but rejected when verifier pins key B!
    let err = receipt
        .checkpoint
        .verify_signature(&pk_b)
        .expect_err("checkpoint signed by key A must fail when verifier pins key B");
    assert!(matches!(err, EvidentialError::Crypto(_)));

    let records = client.all_records().expect("all_records");
    assert!(verify_records_against_anchor(&records, &receipt.checkpoint, None, &pk_b).is_err());

    drop(handle);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn anchor_failure_leaves_no_orphan_wal_record_and_does_not_advance_mmr() {
    struct FaultyAnchor {
        fail: AtomicBool,
        checkpoints: Mutex<Vec<SignedCheckpoint>>,
        pinned_pk: String,
    }
    impl ExternalCheckpointAnchor for FaultyAnchor {
        fn anchor_checkpoint(&self, checkpoint: &SignedCheckpoint) -> Result<(), EvidentialError> {
            checkpoint.verify_signature(&self.pinned_pk)?;
            if self.fail.load(Ordering::SeqCst) {
                return Err(EvidentialError::AnchorMismatch(
                    "injected external anchor outage".to_string(),
                ));
            }
            self.checkpoints.lock().unwrap().push(checkpoint.clone());
            Ok(())
        }
        fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
            Ok(self.checkpoints.lock().unwrap().last().cloned())
        }
    }

    let dir = unique_test_dir("anchor-rollback");
    let wal_path = dir.join("evidential.wal.jsonl");
    let key_path = dir.join("ml-dsa-65.key.json");
    let socket_path = dir.join("run").join("evidential.sock");
    let pinned_pk = generate_and_save_keypair(&key_path).expect("key");

    let faulty_anchor = Arc::new(FaultyAnchor {
        fail: AtomicBool::new(false),
        checkpoints: Mutex::new(Vec::new()),
        pinned_pk: pinned_pk.clone(),
    });

    let handle = spawn_isolated_daemon(
        wal_path.clone(),
        key_path,
        socket_path,
        faulty_anchor.clone(),
        1,
        PeerCredPolicy::current_uid(),
    )
    .expect("spawn daemon");
    let client = handle.client();

    // First append succeeds (tree_size = 1).
    let r0 = client.append(b"ok-0".to_vec(), 100).expect("append 0");
    assert_eq!(r0.tree_size, 1);

    // Inject anchor failure: second append MUST fail without touching WAL or MMR.
    faulty_anchor.fail.store(true, Ordering::SeqCst);
    let err = client
        .append(b"should-rollback".to_vec(), 101)
        .expect_err("append must fail when anchor fails");
    assert!(matches!(err, EvidentialError::Rejected(_)));

    // Confirm WAL still has only 1 line and in-memory len/MMR stayed at 1.
    let wal_lines = std::fs::read_to_string(&wal_path)
        .expect("read wal")
        .lines()
        .count();
    assert_eq!(wal_lines, 1, "WAL must not contain orphan record");
    assert_eq!(client.len().expect("len"), 1);

    // Recover anchor: next append succeeds at index 1 / tree_size 2 and verifies cleanly!
    faulty_anchor.fail.store(false, Ordering::SeqCst);
    let r1 = client
        .append(b"ok-1-after-recovery".to_vec(), 102)
        .expect("append 1 after recovery");
    assert_eq!(r1.record.index, 1);
    assert_eq!(r1.tree_size, 2);

    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 2);
    let proof = client.consistency_proof(1, 2).expect("consistency proof");
    verify_records_against_anchor(&records, &r0.checkpoint, Some(&proof), &pinned_pk)
        .expect("recovered MMR must remain strictly consistent with prior checkpoint");

    drop(handle);
    let _ = std::fs::remove_dir_all(&dir);
}
