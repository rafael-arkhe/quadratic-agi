use arkhe_jules_core::{
    canonical_framed_session_parameters, wrap_untrusted_prompt, ApprovalSubmission, ContentHash,
    DaemonResponse, Did, ExecutedTestSummary, PromoteRequest, RequestIdentity, RunSessionRequest,
    SessionAttestationQuote, Timestamp, VerificationBundle, WorkIntent, WorkIntentType,
    MAX_IPC_FRAME_BYTES,
};
use arkhe_jules_daemon::{
    approval_evidence_hash, derive_request_identity, AsyncSafetyPlane, AsyncSqliteJournal,
    CreatedSession, DaemonService, ExecutedSession, JournalActorConfig, RemoteSessionStatus,
    SessionExecutionError, SessionExecutor, UnixSafetyPlaneClient, DEFAULT_SAFETY_PLANE_TIMEOUT,
};
use arkhe_jules_kernel::{
    approval_signing_payload, DispatchPermit, SignerRole, TrustRootKeyEntry, TrustRootManifest,
};
use arkhe_jules_router::ReviewPolicy;
use arkhe_jules_safety_sidecar::classifier::PinnedSemanticClassifier;
use arkhe_jules_safety_sidecar::{
    default_model_weights_hash, SafetyEpochLease, SafetyEpochLeaseVerifier, SafetyPlaneSidecar,
    SharedMemoryLeaseBus, DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
};
use arkhe_jules_verifier::{DiffVerifier, VerificationRequest, VerifierError};
use arkhe_jules_worker::{
    JulesTestResult, SignedDigest, WorkerSigner, WorkerSignerError, JULES_MODULE_ID,
};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;

fn serial_guard() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

const APPROVER_ID: &str = "approver-async-reg-1";
const VERIFIER_ID: &str = "verifier-async-reg-1";
const SAFETY_PLANE_ID: &str = "safety-plane-async-reg-1";
const KMS_KEY_VERSION: &str =
    "projects/arkhe/locations/global/keyRings/jules/cryptoKeys/worker/cryptoKeyVersions/1";

/// Orçamento explícito e auditável de latência sob rajada concorrente por perfil de build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BurstLatencyBudget {
    profile: &'static str,
    max_heartbeat_gap: Duration,
    max_health_p99: Duration,
}

impl BurstLatencyBudget {
    /// Retorna os limiares calibrados conforme o perfil de compilação (`debug` vs `release`).
    const fn for_build_profile() -> Self {
        if cfg!(debug_assertions) {
            Self {
                profile: "debug",
                max_heartbeat_gap: Duration::from_millis(2500),
                max_health_p99: Duration::from_millis(500),
            }
        } else {
            Self {
                profile: "release",
                max_heartbeat_gap: Duration::from_millis(1500),
                max_health_p99: Duration::from_millis(250),
            }
        }
    }
}

/// Contrato do observador isolado de pico de threads OS fora do worker Tokio.
trait OsThreadPeakObserver {
    fn baseline_threads(&self) -> usize;
    fn finish(self) -> usize;
}

/// Observador que amostra `/proc/self/status` em thread OS dedicada, evitando I/O síncrono no worker Tokio.
struct BackgroundOsThreadObserver {
    baseline: usize,
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicUsize>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl BackgroundOsThreadObserver {
    fn start(poll_interval: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let peak_bg = Arc::clone(&peak);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("os-thread-observer".into())
            .spawn(move || {
                let initial = current_os_thread_count();
                peak_bg.fetch_max(initial, Ordering::Relaxed);
                let _ = ready_tx.send(initial);
                while !stop_bg.load(Ordering::Relaxed) {
                    std::thread::sleep(poll_interval);
                    peak_bg.fetch_max(current_os_thread_count(), Ordering::Relaxed);
                }
            })
            .unwrap();
        let baseline = ready_rx.recv().unwrap();
        Self {
            baseline,
            stop,
            peak,
            handle: Some(handle),
        }
    }
}

impl OsThreadPeakObserver for BackgroundOsThreadObserver {
    fn baseline_threads(&self) -> usize {
        self.baseline
    }

    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        self.peak
            .fetch_max(current_os_thread_count(), Ordering::Relaxed);
        self.peak.load(Ordering::Relaxed)
    }
}

impl Drop for BackgroundOsThreadObserver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn current_os_thread_count() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Threads:") {
            if let Ok(n) = rest.trim().parse::<usize>() {
                return n;
            }
        }
    }
    0
}

fn count_sqlite_actor_threads() -> usize {
    let Ok(entries) = std::fs::read_dir("/proc/self/task") else {
        return 0;
    };
    entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            std::fs::read_to_string(entry.path().join("comm"))
                .map(|comm| comm.trim().starts_with("arkhe-jules-sql"))
                .unwrap_or(false)
        })
        .count()
}

/// Contrato estrutural determinístico de liveness e não-starvation para rajadas
/// concorrentes em um único worker Tokio (executado em CI `debug`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BurstLivenessContract {
    min_health_during_burst: usize,
    min_heartbeat_ticks: usize,
    max_thread_delta: usize,
    deadlock_ceiling: Duration,
}

impl BurstLivenessContract {
    /// Contrato padrão para CI em build `debug`: elimina limiares frágeis de
    /// wall-clock por latência e exige provas estruturais de interleaving,
    /// progresso do heartbeat, teto de threads OS e timeout global fail-closed.
    const fn debug_ci() -> Self {
        Self {
            min_health_during_burst: 1,
            min_heartbeat_ticks: 2,
            max_thread_delta: 4,
            // Em build debug, 100 transações WAL + verificações Ed25519 levam ~8s em
            // DevBox ocioso; 30s absorve jitter de runners compartilhados mantendo
            // detecção fail-closed de deadlocks reais.
            deadlock_ceiling: Duration::from_secs(30),
        }
    }

    /// Contrato de liveness usado em conjunto com o perfil estrito `--release`.
    const fn release_profile() -> Self {
        Self {
            min_health_during_burst: 1,
            min_heartbeat_ticks: 2,
            max_thread_delta: 4,
            deadlock_ceiling: Duration::from_secs(10),
        }
    }

    fn verify(&self, obs: &BurstLivenessObservation) -> Result<(), String> {
        let mut violations = Vec::new();
        if obs.timed_out || obs.elapsed > self.deadlock_ceiling {
            violations.push(format!(
                "deadlock_ceiling excedido (timed_out={}, elapsed={:?}, ceiling={:?})",
                obs.timed_out, obs.elapsed, self.deadlock_ceiling
            ));
        }
        if obs.completed_sessions != obs.expected_sessions {
            violations.push(format!(
                "sessões incompletas ({}/{})",
                obs.completed_sessions, obs.expected_sessions
            ));
        }
        if obs.health_completed_while_sessions_active < self.min_health_during_burst {
            violations.push(format!(
                "starvation detectado: health_completed_while_sessions_active={} < {}",
                obs.health_completed_while_sessions_active, self.min_health_during_burst
            ));
        }
        if obs.heartbeat_ticks < self.min_heartbeat_ticks {
            violations.push(format!(
                "progresso insuficiente no worker único: heartbeat_ticks={} < {}",
                obs.heartbeat_ticks, self.min_heartbeat_ticks
            ));
        }
        let max_allowed_threads = obs.threads_before.saturating_add(self.max_thread_delta);
        if obs.peak_threads > max_allowed_threads {
            violations.push(format!(
                "explosão de threads OS (before={}, peak={}, max_allowed={})",
                obs.threads_before, obs.peak_threads, max_allowed_threads
            ));
        }
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations.join("; "))
        }
    }
}

/// Métricas estruturais coletadas durante uma rajada concorrente.
#[derive(Debug, Clone, Copy)]
struct BurstLivenessObservation {
    completed_sessions: usize,
    expected_sessions: usize,
    health_completed_while_sessions_active: usize,
    heartbeat_ticks: usize,
    threads_before: usize,
    peak_threads: usize,
    elapsed: Duration,
    timed_out: bool,
}

/// Perfil estrito de latência wall-clock isolado para execuções `--release` (`#[ignore]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReleaseLatencyProfile {
    liveness: BurstLivenessContract,
    max_heartbeat_gap: Duration,
    max_health_p99: Duration,
}

impl ReleaseLatencyProfile {
    const fn release_default() -> Self {
        Self {
            liveness: BurstLivenessContract::release_profile(),
            max_heartbeat_gap: Duration::from_millis(1500),
            max_health_p99: Duration::from_millis(250),
        }
    }

    fn verify(
        &self,
        obs: &BurstLivenessObservation,
        observed_max_heartbeat_gap: Duration,
        observed_health_p99: Duration,
    ) -> Result<(), String> {
        let mut violations = Vec::new();
        if let Err(err) = self.liveness.verify(obs) {
            violations.push(err);
        }
        if observed_max_heartbeat_gap >= self.max_heartbeat_gap {
            violations.push(format!(
                "heartbeat_max_gap excedido ({:?} >= {:?})",
                observed_max_heartbeat_gap, self.max_heartbeat_gap
            ));
        }
        if observed_health_p99 >= self.max_health_p99 {
            violations.push(format!(
                "health_p99 excedido ({:?} >= {:?})",
                observed_health_p99, self.max_health_p99
            ));
        }
        if violations.is_empty() {
            Ok(())
        } else {
            Err(violations.join("; "))
        }
    }
}

#[test]
fn burst_liveness_contract_accepts_healthy_interleaved_burst() {
    let contract = BurstLivenessContract::debug_ci();
    let obs = BurstLivenessObservation {
        completed_sessions: 100,
        expected_sessions: 100,
        health_completed_while_sessions_active: 12,
        heartbeat_ticks: 8,
        threads_before: 10,
        peak_threads: 11,
        elapsed: Duration::from_secs(4),
        timed_out: false,
    };
    assert_eq!(contract.verify(&obs), Ok(()));
}

#[test]
fn burst_liveness_contract_rejects_starvation_thread_explosion_and_deadlock() {
    let contract = BurstLivenessContract::debug_ci();

    let starved = BurstLivenessObservation {
        completed_sessions: 100,
        expected_sessions: 100,
        health_completed_while_sessions_active: 0,
        heartbeat_ticks: 0,
        threads_before: 10,
        peak_threads: 11,
        elapsed: Duration::from_secs(2),
        timed_out: false,
    };
    let err = contract.verify(&starved).unwrap_err();
    assert!(err.contains("starvation"), "erro inesperado: {err}");
    assert!(err.contains("heartbeat_ticks"), "erro inesperado: {err}");

    let exploded = BurstLivenessObservation {
        completed_sessions: 100,
        expected_sessions: 100,
        health_completed_while_sessions_active: 5,
        heartbeat_ticks: 5,
        threads_before: 10,
        peak_threads: 15,
        elapsed: Duration::from_secs(2),
        timed_out: false,
    };
    let err = contract.verify(&exploded).unwrap_err();
    assert!(
        err.contains("explosão de threads"),
        "erro inesperado: {err}"
    );

    let deadlocked = BurstLivenessObservation {
        completed_sessions: 40,
        expected_sessions: 100,
        health_completed_while_sessions_active: 5,
        heartbeat_ticks: 5,
        threads_before: 10,
        peak_threads: 11,
        elapsed: Duration::from_secs(31),
        timed_out: true,
    };
    let err = contract.verify(&deadlocked).unwrap_err();
    assert!(err.contains("deadlock_ceiling"), "erro inesperado: {err}");
    assert!(
        err.contains("sessões incompletas"),
        "erro inesperado: {err}"
    );
}

#[test]
fn release_latency_profile_rejects_wall_clock_regression() {
    let profile = ReleaseLatencyProfile::release_default();
    let healthy = BurstLivenessObservation {
        completed_sessions: 100,
        expected_sessions: 100,
        health_completed_while_sessions_active: 50,
        heartbeat_ticks: 10,
        threads_before: 10,
        peak_threads: 11,
        elapsed: Duration::from_secs(1),
        timed_out: false,
    };
    assert_eq!(
        profile.verify(
            &healthy,
            Duration::from_millis(120),
            Duration::from_millis(45),
        ),
        Ok(())
    );

    let err = profile
        .verify(
            &healthy,
            Duration::from_millis(1600),
            Duration::from_millis(300),
        )
        .unwrap_err();
    assert!(err.contains("heartbeat_max_gap"), "erro inesperado: {err}");
    assert!(err.contains("health_p99"), "erro inesperado: {err}");
}

struct MockKmsSigner {
    key: SigningKey,
}

#[async_trait]
impl WorkerSigner for MockKmsSigner {
    fn key_version(&self) -> &str {
        KMS_KEY_VERSION
    }

    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
        Ok(self.key.verifying_key())
    }

    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
        let sig = self.key.sign(digest);
        #[cfg(debug_assertions)]
        tokio::task::yield_now().await;
        Ok(SignedDigest {
            signature: sig.to_bytes().to_vec(),
            key_version: KMS_KEY_VERSION.to_string(),
        })
    }
}

struct FastMockVerifier {
    verifier_key: SigningKey,
}

#[async_trait]
impl DiffVerifier for FastMockVerifier {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            workload_id: ContentHash::hash(b"async-verifier-workload-v1"),
            diff_digest: ContentHash::hash(req.diff.as_bytes()),
            modified_paths: vec!["src/lib.rs".into()],
            disallowed_paths: vec![],
            executed_tests: vec![ExecutedTestSummary {
                command: "cargo test".into(),
                exit_code: 0,
                stdout_digest: ContentHash::hash(b"ok"),
                stderr_digest: ContentHash::hash(b""),
            }],
            passed: true,
            verified_at: Timestamp::now(),
            signer_key_id: VERIFIER_ID.into(),
            signature: vec![],
        };
        let payload = bundle.signing_payload().unwrap();
        bundle.signature = self
            .verifier_key
            .sign(payload.as_bytes())
            .to_bytes()
            .to_vec();
        #[cfg(debug_assertions)]
        tokio::task::yield_now().await;
        Ok(bundle)
    }
}

struct FastMockExecutor {
    counter: AtomicUsize,
    verifier_key: SigningKey,
}

fn signed_attestation(session_name: &str, diff: &str, verifier_key: &SigningKey) -> String {
    let mut quote = SessionAttestationQuote {
        session_name: session_name.to_string(),
        provider: "jules-mock-tee".into(),
        workload_id: ContentHash::hash(b"async-session-workload-v1"),
        quote_digest: ContentHash::hash(format!("quote:{session_name}").as_bytes()),
        diff_digest: ContentHash::hash(diff.as_bytes()),
        issued_at: Timestamp::now(),
        signer_key_id: VERIFIER_ID.into(),
        signature_hex: String::new(),
    };
    let payload = quote.signing_payload().unwrap();
    let sig = verifier_key.sign(payload.as_bytes());
    quote.signature_hex = hex::encode(sig.to_bytes());
    quote.canonical_json().unwrap()
}

#[async_trait]
impl SessionExecutor for FastMockExecutor {
    async fn create_session(
        &self,
        _permit: &DispatchPermit,
        _prompt: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<CreatedSession, SessionExecutionError> {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        Ok(CreatedSession {
            session_name: format!("sessions/async-reg-{n}"),
            session_url: Some(format!("https://jules.example/sessions/async-reg-{n}")),
        })
    }

    async fn wait_for_completion(
        &self,
        session_name: &str,
    ) -> Result<ExecutedSession, SessionExecutionError> {
        let diff = "diff --git a/src/lib.rs b/src/lib.rs\n+pub fn ok() {}\n".to_string();
        let attestation = signed_attestation(session_name, &diff, &self.verifier_key);
        #[cfg(debug_assertions)]
        tokio::task::yield_now().await;
        Ok(ExecutedSession {
            session_name: session_name.to_string(),
            plan: serde_json::json!({"plan": "ok"}),
            diff,
            diff_source: "mock".into(),
            tests: vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }],
            vm_attestation: Some(attestation),
            completed_at: Timestamp::now(),
        })
    }

    async fn poll_session(
        &self,
        session_name: &str,
    ) -> Result<RemoteSessionStatus, SessionExecutionError> {
        Ok(RemoteSessionStatus::Completed(
            self.wait_for_completion(session_name).await?,
        ))
    }
}

struct AsyncTestHarness {
    journal_path: PathBuf,
    safety_plane_socket_path: PathBuf,
    lease_path: PathBuf,
    approver_key: SigningKey,
    policy_digest: ContentHash,
    journal: Arc<AsyncSqliteJournal>,
    service: Arc<DaemonService>,
    sidecar_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    sidecar_thread: Option<std::thread::JoinHandle<()>>,
}

fn write_test_lease(lease_path: &std::path::Path) -> Arc<SafetyEpochLeaseVerifier> {
    let lease_key = SigningKey::from_bytes(&[0x91u8; 32]);
    let bus = SharedMemoryLeaseBus::new(lease_path);
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut lease = SafetyEpochLease {
        version: SAFETY_EPOCH_LEASE_VERSION,
        epoch_id: 1,
        juno_block_height: 100,
        juno_block_time_secs: now_secs,
        juno_block_hash: "0x1111111111111111111111111111111111111111111111111111111111111111"
            .into(),
        evm_proof_hash: hex::encode(arkhe_jules_safety_sidecar::derive_evm_proof_hash(
            100,
            now_secs,
            "0x1111111111111111111111111111111111111111111111111111111111111111",
        )),
        global_estop: false,
        safety_veto_active: false,
        local_estop_revoked: false,
        revocation_reason: None,
        issued_at_unix_secs: now_secs,
        ttl_secs: 600,
        max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold: 1,
        signatures: vec![],
    };
    lease.sign_with("lease-signer-v1", &lease_key);
    bus.write_lease(&lease).unwrap();
    Arc::new(
        SafetyEpochLeaseVerifier::with_single_key("lease-signer-v1", lease_key.verifying_key())
            .with_bus(bus),
    )
}

impl AsyncTestHarness {
    async fn new(tag: &str, safety_plane_delay: Duration, config: JournalActorConfig) -> Self {
        let unique = format!(
            "arkhe-jules-async-reg-{tag}-{}-{}",
            std::process::id(),
            Timestamp::now().0
        );
        let journal_path = std::env::temp_dir().join(format!("{unique}.db"));
        let safety_plane_socket_path = std::env::temp_dir().join(format!("{unique}-sp.sock"));
        let lease_path = std::env::temp_dir().join(format!("{unique}-lease.json"));
        let _ = std::fs::remove_file(&safety_plane_socket_path);
        let _ = std::fs::remove_file(&lease_path);

        let root_key = SigningKey::from_bytes(&[11u8; 32]);
        let approver_key = SigningKey::from_bytes(&[22u8; 32]);
        let worker_key = SigningKey::from_bytes(&[33u8; 32]);
        let verifier_key = SigningKey::from_bytes(&[44u8; 32]);
        let safety_plane_key = SigningKey::from_bytes(&[55u8; 32]);
        let policy_digest = ContentHash::hash(b"v1");
        let lease_verifier = write_test_lease(&lease_path);

        let sidecar = Arc::new(SafetyPlaneSidecar::new(
            SAFETY_PLANE_ID,
            safety_plane_key.clone(),
            PinnedSemanticClassifier::load_default().unwrap(),
            60,
            lease_verifier,
        ));

        let sidecar_clone = sidecar.clone();
        let sock_for_sidecar = safety_plane_socket_path.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let sidecar_thread = std::thread::Builder::new()
            .name("mock-safety-sidecar".into())
            .spawn(move || {
                // Isola Evaluate em pool bloqueante limitado (<= 2 threads) para que Health
                // responda em O(1) no event loop sem fila atrás de Evaluate (sem head-of-line blocking).
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .max_blocking_threads(2)
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = UnixListener::bind(&sock_for_sidecar).unwrap();
                    let mock_health_resp = arkhe_jules_safety_sidecar::HealthIpcResponse::from_report(
                        arkhe_jules_safety_sidecar::build_sidecar_health_registry(&sidecar_clone)
                            .readiness()
                            .await,
                    );
                    let _ = ready_tx.send(());
                    tokio::pin!(shutdown_rx);
                    loop {
                        tokio::select! {
                            _ = &mut shutdown_rx => break,
                            accepted = listener.accept() => {
                                let Ok((mut stream, _)) = accepted else { break };
                                let sc = sidecar_clone.clone();
                                let health_resp = mock_health_resp.clone();
                                tokio::spawn(async move {
                                    let mut limited = BufReader::new(
                                        (&mut stream).take((MAX_IPC_FRAME_BYTES + 1) as u64),
                                    );
                                    let mut line = String::new();
                                    let Ok(n) = limited.read_line(&mut line).await else {
                                        return;
                                    };
                                    if n == 0 || n > MAX_IPC_FRAME_BYTES {
                                        return;
                                    }
                                    let Ok(ipc_req) =
                                        decode_json_line::<arkhe_jules_safety_sidecar::SidecarIpcRequest>(&line)
                                    else {
                                        return;
                                    };
                                    match ipc_req {
                                        arkhe_jules_safety_sidecar::SidecarIpcRequest::Health(
                                            arkhe_jules_safety_sidecar::HealthIpcRequest::Health,
                                        ) => {
                                            if let Ok(encoded) = encode_json_line(&health_resp) {
                                                if !encoded.is_empty()
                                                    && encoded.len() <= MAX_IPC_FRAME_BYTES
                                                {
                                                    let _ = stream.write_all(&encoded).await;
                                                    let _ = stream.flush().await;
                                                }
                                            }
                                        }
                                        arkhe_jules_safety_sidecar::SidecarIpcRequest::Evaluate(
                                            req,
                                        ) => {
                                            if !safety_plane_delay.is_zero() {
                                                tokio::time::sleep(safety_plane_delay).await;
                                            }
                                            let Ok(resp) = tokio::task::spawn_blocking(move || {
                                                sc.evaluate(
                                                    &req.intent,
                                                    &req.policy_digest,
                                                    req.phase,
                                                )
                                            })
                                            .await
                                            else {
                                                return;
                                            };
                                            if let Ok(encoded) = encode_json_line(&resp) {
                                                if !encoded.is_empty()
                                                    && encoded.len() <= MAX_IPC_FRAME_BYTES
                                                {
                                                    let _ = stream.write_all(&encoded).await;
                                                    let _ = stream.flush().await;
                                                }
                                            }
                                        }
                                    }
                                });
                            }
                        }
                    }
                });
            })
            .unwrap();
        ready_rx.recv().unwrap();

        let expected_workload_id = sidecar.workload_id();
        let safety_plane: Arc<dyn AsyncSafetyPlane> = Arc::new(
            UnixSafetyPlaneClient::new(&safety_plane_socket_path, DEFAULT_SAFETY_PLANE_TIMEOUT)
                .with_expected_workload_id(expected_workload_id)
                .unwrap(),
        );

        let manifest = TrustRootManifest::sign_with_workload_id(
            1,
            Timestamp::from_secs(1_700_000_000),
            vec![
                TrustRootKeyEntry {
                    key_id: APPROVER_ID.into(),
                    role: SignerRole::Approver,
                    verifying_key_hex: hex::encode(approver_key.verifying_key().as_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: VERIFIER_ID.into(),
                    role: SignerRole::Verifier,
                    verifying_key_hex: hex::encode(verifier_key.verifying_key().as_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: SAFETY_PLANE_ID.into(),
                    role: SignerRole::SafetyPlane,
                    verifying_key_hex: hex::encode(safety_plane_key.verifying_key().as_bytes()),
                    kms_key_version: None,
                },
                TrustRootKeyEntry {
                    key_id: JULES_MODULE_ID.into(),
                    role: SignerRole::Worker,
                    verifying_key_hex: hex::encode(worker_key.verifying_key().as_bytes()),
                    kms_key_version: Some(KMS_KEY_VERSION.into()),
                },
            ],
            default_model_weights_hash(),
            expected_workload_id,
            &root_key,
        )
        .unwrap();

        let journal =
            Arc::new(AsyncSqliteJournal::open_with_config(&journal_path, config).unwrap());
        let service = Arc::new(
            DaemonService::try_new(
                &manifest,
                &root_key.verifying_key(),
                policy_digest,
                journal.clone(),
                Arc::new(MockKmsSigner { key: worker_key }),
                Arc::new(FastMockExecutor {
                    counter: AtomicUsize::new(0),
                    verifier_key: verifier_key.clone(),
                }),
                Some(safety_plane),
            )
            .await
            .unwrap()
            .with_diff_verifier(Arc::new(FastMockVerifier { verifier_key }))
            .with_review_policy(ReviewPolicy {
                max_diff_digest_allowed_to_autaccept: true,
                ..Default::default()
            }),
        );

        Self {
            journal_path,
            safety_plane_socket_path,
            lease_path,
            approver_key,
            policy_digest,
            journal,
            service,
            sidecar_shutdown: Some(shutdown_tx),
            sidecar_thread: Some(sidecar_thread),
        }
    }

    fn build_request(&self, repo: &str, branch: &str, prompt: &str) -> RunSessionRequest {
        let envelope = wrap_untrusted_prompt(prompt);
        let parameters = canonical_framed_session_parameters(
            repo,
            branch,
            &envelope.framed_prompt,
            &envelope.envelope_hash,
        );
        let request_identity = derive_request_identity(None, &parameters);
        let intent = WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(repo.as_bytes()),
            parameters,
            context: vec![],
            request_identity: RequestIdentity(request_identity),
            created_at: Timestamp::from_secs(1_700_000_000),
        };
        let op_id = intent.operation_id();
        let approval_hash =
            approval_evidence_hash(&op_id, &intent.parameters_digest(), &self.policy_digest);
        let payload = approval_signing_payload(&approval_hash, &op_id);
        let sig = self.approver_key.sign(payload.as_bytes());
        RunSessionRequest {
            repo: repo.into(),
            branch: branch.into(),
            prompt: prompt.into(),
            idempotency_key: None,
            approvals: vec![ApprovalSubmission {
                key_id: APPROVER_ID.into(),
                signature_hex: hex::encode(sig.to_bytes()),
            }],
        }
    }
    async fn shutdown(self) {
        let _ = self
            .service
            .shutdown_reconciler(Duration::from_secs(2))
            .await;
        tokio::task::yield_now().await;
        drop(self);
    }
}

impl Drop for AsyncTestHarness {
    fn drop(&mut self) {
        self.journal.close();
        if let Some(tx) = self.sidecar_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.sidecar_thread.take() {
            let _ = handle.join();
        }
        // Aguarda encerramento das threads do ator SQLite já fechadas antes de liberar
        // o `serial_guard`, evitando corrida com `dropping_async_sqlite_journal_leaks_zero_os_threads`.
        let deadline = Instant::now() + Duration::from_secs(2);
        while count_sqlite_actor_threads() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = std::fs::remove_file(&self.safety_plane_socket_path);
        let _ = std::fs::remove_file(&self.lease_path);
        let _ = std::fs::remove_file(&self.journal_path);
        let _ = std::fs::remove_file(format!("{}-wal", self.journal_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.journal_path.display()));
    }
}

struct ActiveSessionGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveSessionGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct BurstMeasurement {
    observation: BurstLivenessObservation,
    max_heartbeat_gap: Duration,
    health_p50: Duration,
    health_p95: Duration,
    health_p99: Duration,
    health_max: Duration,
}

async fn run_concurrent_burst(
    tag: &str,
    n_sessions: usize,
    n_health: usize,
    deadlock_ceiling: Duration,
) -> BurstMeasurement {
    let harness = AsyncTestHarness::new(
        tag,
        Duration::from_millis(15),
        JournalActorConfig::default(),
    )
    .await;

    assert_eq!(harness.service.journal_mode(), "wal");

    let requests: Vec<RunSessionRequest> = (0..n_sessions)
        .map(|i| harness.build_request("owner/repo", "main", &format!("implement feature {i}")))
        .collect();

    let budget = BurstLatencyBudget::for_build_profile();
    let thread_observer = BackgroundOsThreadObserver::start(Duration::from_millis(10));
    let threads_before = thread_observer.baseline_threads();

    let done_flag = Arc::new(AtomicBool::new(false));
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let health_during_burst = Arc::new(AtomicUsize::new(0));
    let heartbeat_ticks = Arc::new(AtomicUsize::new(0));

    // Heartbeat cooperativo puro (sem I/O síncrono) no único worker Tokio.
    let done_hb = Arc::clone(&done_flag);
    let ticks_hb = Arc::clone(&heartbeat_ticks);
    let heartbeat = tokio::spawn(async move {
        let mut last = Instant::now();
        let mut max_gap = Duration::ZERO;
        while !done_hb.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let now = Instant::now();
            let gap = now.duration_since(last);
            if gap > max_gap {
                max_gap = gap;
            }
            last = now;
            ticks_hb.fetch_add(1, Ordering::Relaxed);
        }
        max_gap
    });

    let start = Instant::now();
    let mut session_handles = Vec::with_capacity(n_sessions);
    for req in requests {
        let svc = harness.service.clone();
        let active = Arc::clone(&active_sessions);
        session_handles.push(tokio::spawn(async move {
            let _active_guard = ActiveSessionGuard::enter(active);
            svc.handle_run_session(req).await
        }));
    }

    let mut health_handles = Vec::with_capacity(n_health);
    for _ in 0..n_health {
        let svc = harness.service.clone();
        let active = Arc::clone(&active_sessions);
        let during_burst = Arc::clone(&health_during_burst);
        health_handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let resp = svc.handle_health().await;
            let elapsed = t0.elapsed();
            if active.load(Ordering::Acquire) > 0 {
                during_burst.fetch_add(1, Ordering::Relaxed);
            }
            assert!(
                matches!(resp, DaemonResponse::Health(_)),
                "expected Health response, got {resp:?}"
            );
            elapsed
        }));
    }

    let completed_sessions = Arc::new(AtomicUsize::new(0));
    let completed_for_wait = Arc::clone(&completed_sessions);
    let burst_result = tokio::time::timeout(deadlock_ceiling, async {
        for h in &mut session_handles {
            let resp = h.await.unwrap();
            assert!(
                matches!(resp, DaemonResponse::Ok(_)),
                "expected Ok response, got {resp:?}"
            );
            completed_for_wait.fetch_add(1, Ordering::Relaxed);
        }

        let mut health_latencies = Vec::with_capacity(n_health);
        for h in &mut health_handles {
            health_latencies.push(h.await.unwrap());
        }
        health_latencies
    })
    .await;

    let total_elapsed = start.elapsed();
    let (timed_out, mut health_latencies) = match burst_result {
        Ok(latencies) => (false, latencies),
        Err(_) => {
            for h in &session_handles {
                h.abort();
            }
            for h in &health_handles {
                h.abort();
            }
            (true, Vec::new())
        }
    };

    done_flag.store(true, Ordering::Release);
    let max_heartbeat_gap = match tokio::time::timeout(Duration::from_secs(2), heartbeat).await {
        Ok(Ok(gap)) => gap,
        _ => total_elapsed,
    };
    let peak_threads = thread_observer.finish();

    let (health_p50, health_p95, health_p99, health_max) = if health_latencies.is_empty() {
        (
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
        )
    } else {
        health_latencies.sort();
        (
            health_latencies[health_latencies.len() / 2],
            health_latencies[(health_latencies.len() * 95) / 100],
            health_latencies[(health_latencies.len() * 99) / 100],
            *health_latencies.last().unwrap(),
        )
    };

    let ok_count = completed_sessions.load(Ordering::Acquire);
    let health_while_active = health_during_burst.load(Ordering::Acquire);
    let ticks = heartbeat_ticks.load(Ordering::Acquire);
    let throughput = (ok_count as f64) / total_elapsed.as_secs_f64().max(f64::EPSILON);

    eprintln!(
        "ASYNC_ACTOR({tag})[{}]: ok={ok_count}/{n_sessions} elapsed={:.1}ms throughput={:.1} req/s \
         health_during_burst={health_while_active}/{n_health} heartbeat_ticks={ticks} \
         health_p50={:.2}ms health_p95={:.2}ms health_p99={:.2}ms (budget={:?}) health_max={:.2}ms \
         heartbeat_max_gap={:.2}ms (budget={:?}) threads_before={threads_before} peak_threads={peak_threads} \
         timed_out={timed_out}",
        budget.profile,
        total_elapsed.as_secs_f64() * 1000.0,
        throughput,
        health_p50.as_secs_f64() * 1000.0,
        health_p95.as_secs_f64() * 1000.0,
        health_p99.as_secs_f64() * 1000.0,
        budget.max_health_p99,
        health_max.as_secs_f64() * 1000.0,
        max_heartbeat_gap.as_secs_f64() * 1000.0,
        budget.max_heartbeat_gap,
    );

    harness.shutdown().await;

    BurstMeasurement {
        observation: BurstLivenessObservation {
            completed_sessions: ok_count,
            expected_sessions: n_sessions,
            health_completed_while_sessions_active: health_while_active,
            heartbeat_ticks: ticks,
            threads_before,
            peak_threads,
            elapsed: total_elapsed,
            timed_out,
        },
        max_heartbeat_gap,
        health_p50,
        health_p95,
        health_p99,
        health_max,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn concurrent_burst_does_not_stall_single_worker_or_explode_threads() {
    let _guard = serial_guard().lock().await;
    let contract = BurstLivenessContract::debug_ci();
    let budget = BurstLatencyBudget::for_build_profile();
    let measurement = run_concurrent_burst("burst", 100, 100, contract.deadlock_ceiling).await;

    assert_eq!(
        contract.verify(&measurement.observation),
        Ok(()),
        "violação do contrato determinístico de liveness em rajada concorrente"
    );
    assert!(
        measurement.max_heartbeat_gap < budget.max_heartbeat_gap,
        "single Tokio worker stalled ({}): heartbeat max gap was {:?} (budget {:?})",
        budget.profile,
        measurement.max_heartbeat_gap,
        budget.max_heartbeat_gap
    );
    assert!(
        measurement.health_p99 < budget.max_health_p99,
        "Health p99 latency should stay low under write burst ({}), got {:?} (budget {:?})",
        budget.profile,
        measurement.health_p99,
        budget.max_health_p99
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn single_worker_starvation_detector_catches_blocking_burst() {
    let _guard = serial_guard().lock().await;
    let contract = BurstLivenessContract {
        min_health_during_burst: 1,
        min_heartbeat_ticks: 2,
        max_thread_delta: 4,
        deadlock_ceiling: Duration::from_secs(5),
    };

    let n_blocking = 6usize;
    let n_health = 6usize;
    let observer = BackgroundOsThreadObserver::start(Duration::from_millis(10));
    let threads_before = observer.baseline_threads();
    let done_flag = Arc::new(AtomicBool::new(false));
    let active_sessions = Arc::new(AtomicUsize::new(0));
    let health_during_burst = Arc::new(AtomicUsize::new(0));
    let heartbeat_ticks = Arc::new(AtomicUsize::new(0));

    let done_hb = Arc::clone(&done_flag);
    let ticks_hb = Arc::clone(&heartbeat_ticks);
    let heartbeat = tokio::spawn(async move {
        while !done_hb.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(25)).await;
            ticks_hb.fetch_add(1, Ordering::Relaxed);
        }
    });

    let start = Instant::now();
    // Simula regressão em que o worker único fica bloqueado de forma síncrona
    // (ex.: chamada bloqueante sem offload para ator dedicado), impedindo
    // qualquer interleaving de probes de health durante sessões ativas.
    let mut blocking_handles = Vec::with_capacity(n_blocking);
    for _ in 0..n_blocking {
        let active = Arc::clone(&active_sessions);
        blocking_handles.push(tokio::spawn(async move {
            let _active_guard = ActiveSessionGuard::enter(active);
            std::thread::sleep(Duration::from_millis(35));
        }));
    }

    let mut health_handles = Vec::with_capacity(n_health);
    for _ in 0..n_health {
        let active = Arc::clone(&active_sessions);
        let during_burst = Arc::clone(&health_during_burst);
        health_handles.push(tokio::spawn(async move {
            tokio::task::yield_now().await;
            if active.load(Ordering::Acquire) > 0 {
                during_burst.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    for h in blocking_handles {
        h.await.unwrap();
    }
    for h in health_handles {
        h.await.unwrap();
    }
    let elapsed = start.elapsed();

    done_flag.store(true, Ordering::Release);
    let _ = heartbeat.await;
    let peak_threads = observer.finish();

    let obs = BurstLivenessObservation {
        completed_sessions: n_blocking,
        expected_sessions: n_blocking,
        health_completed_while_sessions_active: health_during_burst.load(Ordering::Acquire),
        heartbeat_ticks: heartbeat_ticks.load(Ordering::Acquire),
        threads_before,
        peak_threads,
        elapsed,
        timed_out: false,
    };

    let err = contract.verify(&obs).expect_err(
        "bloqueio síncrono artificial no worker único deve falhar o contrato de liveness",
    );
    assert!(
        err.contains("starvation"),
        "esperado diagnóstico de starvation para bloqueio síncrono no worker único, obtido: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "perfil estrito de latência wall-clock voltado para --release"]
async fn concurrent_burst_release_latency_profile() {
    let _guard = serial_guard().lock().await;
    let profile = ReleaseLatencyProfile::release_default();
    let measurement =
        run_concurrent_burst("burst-release", 100, 100, profile.liveness.deadlock_ceiling).await;

    assert!(
        measurement.health_p50 <= measurement.health_p95
            && measurement.health_p95 <= measurement.health_p99
            && measurement.health_p99 <= measurement.health_max,
        "percentis de latência de health devem ser monotônicos"
    );
    assert_eq!(
        profile.verify(
            &measurement.observation,
            measurement.max_heartbeat_gap,
            measurement.health_p99,
        ),
        Ok(()),
        "violação do perfil estrito de latência em --release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bounded_queue_backpressure_and_fail_closed_channel_closure() {
    let _guard = serial_guard().lock().await;
    let small_config = JournalActorConfig {
        write_queue_capacity: 4,
        read_queue_capacity: 4,
        reader_threads: 2,
        ..JournalActorConfig::default()
    };
    let harness = AsyncTestHarness::new("backpressure", Duration::ZERO, small_config).await;

    // 1. Apply 6x queue-capacity burst to verify bounded channel backpressure completes cleanly.
    let mut session_handles = Vec::with_capacity(24);
    for i in 0..24 {
        let req = harness.build_request("owner/repo", "main", &format!("backpressure task {i}"));
        let svc = harness.service.clone();
        session_handles.push(tokio::spawn(
            async move { svc.handle_run_session(req).await },
        ));
    }
    let mut health_handles = Vec::with_capacity(24);
    for _ in 0..24 {
        let svc = harness.service.clone();
        health_handles.push(tokio::spawn(async move { svc.handle_health().await }));
    }

    for h in session_handles {
        let resp = h.await.unwrap();
        assert!(
            matches!(resp, DaemonResponse::Ok(_)),
            "backpressure request should succeed, got {resp:?}"
        );
    }
    for h in health_handles {
        let resp = h.await.unwrap();
        assert!(
            matches!(resp, DaemonResponse::Health(_)),
            "backpressure health should succeed, got {resp:?}"
        );
    }

    // 2. Close actor channels and verify every handler fails closed with code "journal_error".
    harness.journal.close();

    let health_resp = harness.service.handle_health().await;
    assert!(
        matches!(
            health_resp,
            DaemonResponse::Error { ref code, .. } if code == "journal_error"
        ),
        "expected journal_error on closed health channel, got {health_resp:?}"
    );

    let run_req = harness.build_request("owner/repo", "main", "after actor close");
    let run_resp = harness.service.handle_run_session(run_req).await;
    assert!(
        matches!(
            run_resp,
            DaemonResponse::Error { ref code, .. } if code == "journal_error"
        ),
        "expected journal_error on closed run_session channel, got {run_resp:?}"
    );

    let reconcile_resp = harness.service.handle_reconcile().await;
    assert!(
        matches!(
            reconcile_resp,
            DaemonResponse::Error { ref code, .. } if code == "journal_error"
        ),
        "expected journal_error on closed reconcile channel, got {reconcile_resp:?}"
    );

    let promote_resp = harness
        .service
        .handle_promote(PromoteRequest {
            operation_id: ContentHash::hash(b"closed-op").to_hex(),
            approvals: vec![ApprovalSubmission {
                key_id: APPROVER_ID.into(),
                signature_hex: "00".repeat(64),
            }],
        })
        .await;
    assert!(
        matches!(
            promote_resp,
            DaemonResponse::Error { ref code, .. } if code == "journal_error"
        ),
        "expected journal_error on closed promote channel, got {promote_resp:?}"
    );
    harness.shutdown().await;
}

#[tokio::test]
async fn dropping_async_sqlite_journal_leaks_zero_os_threads() {
    let _guard = serial_guard().lock().await;
    let baseline = count_sqlite_actor_threads();
    assert_eq!(
        baseline, 0,
        "expected 0 sqlite actor threads before test, got {baseline}"
    );
    let unique = format!(
        "arkhe-jules-thread-leak-{}-{}",
        std::process::id(),
        Timestamp::now().0
    );

    for i in 0..10 {
        let db_path = std::env::temp_dir().join(format!("{unique}-{i}.db"));
        {
            let journal = AsyncSqliteJournal::open(&db_path).unwrap();
            assert_eq!(journal.journal_mode().await.unwrap(), "wal");
            assert!(
                count_sqlite_actor_threads() >= 3,
                "expected active writer + reader actor threads while AsyncSqliteJournal is open"
            );
            // Drop joins writer + reader OS threads synchronously.
        }
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    let after = count_sqlite_actor_threads();
    assert_eq!(
        after, 0,
        "OS threads leaked after dropping 10 AsyncSqliteJournal instances: baseline={baseline}, after={after}"
    );
}

#[test]
fn burst_latency_budget_and_thread_observer_contract_match_build_profile() {
    let budget = BurstLatencyBudget::for_build_profile();
    if cfg!(debug_assertions) {
        assert_eq!(budget.profile, "debug");
        assert_eq!(budget.max_heartbeat_gap, Duration::from_millis(2500));
        assert_eq!(budget.max_health_p99, Duration::from_millis(500));
    } else {
        assert_eq!(budget.profile, "release");
        assert_eq!(budget.max_heartbeat_gap, Duration::from_millis(1500));
        assert_eq!(budget.max_health_p99, Duration::from_millis(250));
    }

    let observer = BackgroundOsThreadObserver::start(Duration::from_millis(5));
    let baseline = observer.baseline_threads();
    assert!(baseline >= 1, "esperado ao menos 1 thread OS no baseline");
    let peak = observer.finish();
    assert!(
        peak >= baseline,
        "pico de threads OS ({peak}) não pode ser menor que o baseline ({baseline})"
    );
}
