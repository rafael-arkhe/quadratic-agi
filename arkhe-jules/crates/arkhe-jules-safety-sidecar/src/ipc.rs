use crate::{
    AsyncSafetyPlane, HealthIpcRequest, HealthIpcResponse, SafetyPlaneSidecar, SidecarError,
    SidecarEvalRequest, SidecarEvalResponse, SidecarIpcRequest, DEFAULT_MAX_CONCURRENT_EVALS,
};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_jules_core::{ContentHash, WorkIntent, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{ContainmentRejection, SafetyClearance};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use arkhe_supervisor::{serve_unix_ipc_with_lifecycle, ShutdownToken, UnixIpcLifecycleReport};
use async_trait::async_trait;
use std::collections::HashSet;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

pub const DEFAULT_SIDECAR_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_SIDECAR_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Política de autenticação de peers Unix via `SO_PEERCRED`.
#[derive(Debug, Clone)]
pub struct PeerAuthPolicy {
    allowed_uids: HashSet<u32>,
}

impl PeerAuthPolicy {
    pub fn from_uids(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
        }
    }

    pub fn current_process_uid() -> Result<Self, std::io::Error> {
        let uid = std::fs::metadata("/proc/self")?.uid();
        Ok(Self::from_uids([uid]))
    }

    pub fn is_allowed(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }
}

async fn read_json_line<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<String, SidecarError> {
    let mut limited = BufReader::new(reader.take((max_bytes + 1) as u64));
    let mut line = String::new();
    let n = tokio::time::timeout(timeout, limited.read_line(&mut line))
        .await
        .map_err(|_| SidecarError::Timeout)??;
    if n == 0 || n > max_bytes {
        return Err(SidecarError::InvalidFrame(n));
    }
    Ok(line)
}

async fn write_json_line<W: AsyncWrite + Unpin, T: serde::Serialize>(
    writer: &mut W,
    msg: &T,
    max_bytes: usize,
    timeout: Duration,
) -> Result<(), SidecarError> {
    let encoded = encode_json_line(msg).map_err(|e| SidecarError::Protocol(e.to_string()))?;
    if encoded.is_empty() || encoded.len() > max_bytes {
        return Err(SidecarError::InvalidFrame(encoded.len()));
    }
    tokio::time::timeout(timeout, async {
        writer.write_all(&encoded).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| SidecarError::Timeout)??;
    Ok(())
}

/// Binds a restricted (`0o600`) Unix domain socket for the out-of-process safety sidecar,
/// securing the socket parent directory with mode `0o700` prior to `bind`.
/// No network sockets are ever opened (CG-7 isolation).
pub fn bind_sidecar_unix_listener(socket_path: &Path) -> Result<UnixListener, SidecarError> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            if !parent.exists() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            let current_uid = std::fs::metadata("/proc/self")?.uid();
            if std::fs::metadata(parent)?.uid() == current_uid {
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Constrói o `HealthRegistry` fail-closed do sidecar semântico (somente IPC Unix, sem TCP),
/// exigindo explicitamente o portão obrigatório `safety_epoch_lease`.
pub fn build_sidecar_health_registry(sidecar: &Arc<SafetyPlaneSidecar>) -> HealthRegistry {
    let classifier_sidecar = Arc::clone(sidecar);
    let lease_sidecar = Arc::clone(sidecar);
    HealthRegistry::fail_closed("arkhe-jules-safety-sidecar")
        .require_gates(["safety_epoch_lease"])
        .with_mandatory_check(SyncHealthCheck::new("safety_epoch_lease", move || {
            lease_sidecar.is_lease_ready()
        }))
        .with_auxiliary_check(SyncHealthCheck::new("classifier", move || {
            classifier_sidecar.is_classifier_ready() && !classifier_sidecar.key_id().is_empty()
        }))
        .build()
        .expect("portão obrigatório safety_epoch_lease registrado no sidecar")
}

async fn handle_sidecar_connection(
    mut stream: UnixStream,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
    health: Arc<HealthRegistry>,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) {
    let cred = match stream.peer_cred() {
        Ok(cred) => cred,
        Err(err) => {
            tracing::warn!(error = %err, "failed to read SO_PEERCRED on sidecar Unix socket");
            return;
        }
    };
    let peer_uid = cred.uid();
    if !auth.is_allowed(peer_uid) {
        tracing::warn!(
            peer_uid,
            peer_pid = ?cred.pid(),
            "rejected unauthorized IPC peer on arkhe-jules-safety-sidecar"
        );
        return;
    }

    let req_line = match read_json_line(&mut stream, MAX_IPC_FRAME_BYTES, io_timeout).await {
        Ok(line) => line,
        Err(_) => return,
    };

    let req: SidecarIpcRequest = match decode_json_line(&req_line) {
        Ok(r) => r,
        Err(_) => return,
    };

    match req {
        SidecarIpcRequest::Health(HealthIpcRequest::Health) => {
            let report = health.readiness().await;
            let resp = HealthIpcResponse::from_report(report);
            let _ = write_json_line(&mut stream, &resp, MAX_IPC_FRAME_BYTES, io_timeout).await;
        }
        SidecarIpcRequest::Evaluate(eval_req) => {
            let permit =
                match tokio::time::timeout(io_timeout, eval_semaphore.acquire_owned()).await {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(err)) => {
                        tracing::error!(error = %err, "sidecar evaluation semaphore closed");
                        return;
                    }
                    Err(_) => {
                        tracing::error!(
                            timeout_ms = io_timeout.as_millis() as u64,
                            "timed out waiting for sidecar evaluation semaphore permit"
                        );
                        return;
                    }
                };
            let resp = match sidecar
                .evaluate_blocking(eval_req.intent, eval_req.policy_digest)
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::error!(error = %err, "sidecar blocking evaluation task failed");
                    return;
                }
            };
            drop(permit);
            let _ = write_json_line(&mut stream, &resp, MAX_IPC_FRAME_BYTES, io_timeout).await;
        }
    }
}

async fn run_sidecar_unix_server_with_shutdown_and_semaphore(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) -> Result<UnixIpcLifecycleReport, SidecarError> {
    let health = build_sidecar_health_registry(&sidecar);
    let report = serve_unix_ipc_with_lifecycle(
        listener,
        health,
        shutdown,
        drain_timeout,
        move |stream, health| {
            let sidecar = Arc::clone(&sidecar);
            let auth = Arc::clone(&auth);
            let eval_semaphore = Arc::clone(&eval_semaphore);
            async move {
                handle_sidecar_connection(
                    stream,
                    sidecar,
                    auth,
                    health,
                    eval_semaphore,
                    io_timeout,
                )
                .await;
            }
        },
        || async {},
    )
    .await?;
    Ok(report)
}

#[cfg(test)]
pub(crate) async fn run_sidecar_unix_server_with_semaphore(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) -> Result<(), SidecarError> {
    let (_trigger, shutdown) = ShutdownToken::pair();
    let _report = run_sidecar_unix_server_with_shutdown_and_semaphore(
        listener,
        sidecar,
        auth,
        shutdown,
        DEFAULT_SIDECAR_DRAIN_TIMEOUT,
        eval_semaphore,
        io_timeout,
    )
    .await?;
    drop(_trigger);
    Ok(())
}

/// Executa o servidor IPC Unix do sidecar sob `arkhe_supervisor::serve_unix_ipc_with_lifecycle`,
/// garantindo rastreamento `JoinSet`, drenagem limitada, limpeza de socket verificada por inode
/// e isolamento completo sem sockets TCP (CG-7).
pub async fn run_sidecar_unix_server_with_shutdown(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
) -> Result<UnixIpcLifecycleReport, SidecarError> {
    let eval_semaphore = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_EVALS));
    run_sidecar_unix_server_with_shutdown_and_semaphore(
        listener,
        sidecar,
        auth,
        shutdown,
        drain_timeout,
        eval_semaphore,
        Duration::from_secs(5),
    )
    .await
}

/// Runs the Unix domain socket accept loop for the out-of-process safety-plane sidecar
/// using OS shutdown signals (`SIGTERM`/`SIGINT`) and bounded drain via `arkhe-supervisor`.
pub async fn run_sidecar_unix_server(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
) -> Result<(), SidecarError> {
    let _report = run_sidecar_unix_server_with_shutdown(
        listener,
        sidecar,
        auth,
        ShutdownToken::with_os_signals(),
        DEFAULT_SIDECAR_DRAIN_TIMEOUT,
    )
    .await?;
    Ok(())
}

/// Fail-closed Unix domain socket client communicating with the isolated out-of-process
/// `arkhe-jules-safety-sidecar` binary using canonical newline-delimited JSON framing
/// (`arkhe-safety-protocol`) and a strict request timeout.
#[derive(Debug, Clone)]
pub struct UnixSafetyPlaneClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UnixSafetyPlaneClient {
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    /// Consulta a prontidão do sidecar via comando IPC `{"command":"health"}` sobre UDS.
    pub async fn check_health(&self) -> Result<HealthIpcResponse, SidecarError> {
        let mut stream = tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| SidecarError::Timeout)??;
        write_json_line(
            &mut stream,
            &HealthIpcRequest::Health,
            MAX_IPC_FRAME_BYTES,
            self.timeout,
        )
        .await?;
        let resp_line = read_json_line(&mut stream, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp: HealthIpcResponse =
            decode_json_line(&resp_line).map_err(|e| SidecarError::Protocol(e.to_string()))?;
        Ok(resp)
    }

    /// Queries the sidecar's live readiness and classifier health over its Unix socket.
    pub async fn health(&self) -> Result<HealthIpcResponse, SidecarError> {
        self.check_health().await
    }

    pub async fn evaluate_raw(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
    ) -> Result<SidecarEvalResponse, SidecarError> {
        let mut stream = tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| SidecarError::Timeout)??;
        let req = SidecarEvalRequest {
            intent: intent.clone(),
            policy_digest: *policy_digest,
        };
        write_json_line(&mut stream, &req, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp_line = read_json_line(&mut stream, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp: SidecarEvalResponse =
            decode_json_line(&resp_line).map_err(|e| SidecarError::Protocol(e.to_string()))?;
        Ok(resp)
    }
}

#[async_trait]
impl AsyncSafetyPlane for UnixSafetyPlaneClient {
    async fn evaluate_intent(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
    ) -> Result<SafetyClearance, ContainmentRejection> {
        let resp = self
            .evaluate_raw(intent, policy_digest)
            .await
            .map_err(|e| ContainmentRejection::SafetyPlaneUnavailable(e.to_string()))?;
        match resp {
            SidecarEvalResponse::Cleared(clearance) => Ok(clearance),
            SidecarEvalResponse::Rejected(_receipt) => {
                Err(ContainmentRejection::RejectedAuthorityViolation)
            }
        }
    }

    async fn check_health(&self) -> Result<HealthIpcResponse, SidecarError> {
        UnixSafetyPlaneClient::check_health(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::PinnedSemanticClassifier;
    use crate::lease::{
        SafetyEpochLease, SafetyEpochLeaseVerifier, SharedMemoryLeaseBus,
        DEFAULT_MAX_CLOCK_SKEW_SECS, SAFETY_EPOCH_LEASE_VERSION,
    };
    use arkhe_health::ComponentStatus;
    use arkhe_jules_core::Timestamp;
    use ed25519_dalek::SigningKey;

    fn write_lease(
        lease_path: &Path,
        key_id: &str,
        lease_key: &SigningKey,
        issued_at_unix_secs: u64,
        ttl_secs: u64,
    ) {
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 1,
            juno_block_height: 1_000,
            juno_block_time_secs: issued_at_unix_secs,
            juno_block_hash: "juno_hash_ipc_test".into(),
            evm_proof_hash: "ab".repeat(32),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs,
            ttl_secs,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        lease.sign_with(key_id, lease_key);
        SharedMemoryLeaseBus::new(lease_path)
            .write_lease(&lease)
            .expect("gravar lease assinado no barramento");
    }

    #[tokio::test]
    async fn ipc_health_returns_not_ready_when_lease_missing_or_expired() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-sidecar-ipc-lease-gate-{}-{}",
            std::process::id(),
            Timestamp::now().0
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());

        // 1. Sem verificador de lease configurado: deve falhar fechado (ready = false).
        let missing_socket = dir.join("missing-lease.sock");
        let missing_sidecar = Arc::new(SafetyPlaneSidecar::new(
            "safety-plane-missing-lease",
            SigningKey::from_bytes(&[0x31u8; 32]),
            PinnedSemanticClassifier::load_default().unwrap(),
            60,
        ));
        let missing_listener = bind_sidecar_unix_listener(&missing_socket).unwrap();
        let (missing_trigger, missing_shutdown) = ShutdownToken::pair();
        let missing_handle = tokio::spawn(run_sidecar_unix_server_with_shutdown(
            missing_listener,
            missing_sidecar,
            Arc::clone(&auth),
            missing_shutdown,
            Duration::from_secs(2),
        ));

        let missing_client = UnixSafetyPlaneClient::new(&missing_socket, Duration::from_secs(2));
        let missing_resp = missing_client.check_health().await.unwrap();
        assert!(!missing_resp.ready);
        assert_eq!(missing_resp.status, ComponentStatus::Unavailable);
        assert_eq!(
            missing_resp.components.get("safety_epoch_lease"),
            Some(&ComponentStatus::Unavailable)
        );
        missing_trigger.trigger();
        let _ = missing_handle.await;

        // 2. Com verificador configurado, mas lease expirado no barramento: deve falhar fechado.
        let lease_path = dir.join("lease.json");
        let lease_key = SigningKey::from_bytes(&[0x32u8; 32]);
        let now = Timestamp::now().0 as u64;
        write_lease(
            &lease_path,
            "ipc-lease-key-1",
            &lease_key,
            now.saturating_sub(600),
            60,
        );
        let verifier = Arc::new(
            SafetyEpochLeaseVerifier::with_single_key("ipc-lease-key-1", lease_key.verifying_key())
                .with_bus(SharedMemoryLeaseBus::new(&lease_path)),
        );
        let lease_socket = dir.join("expired-lease.sock");
        let lease_sidecar = Arc::new(
            SafetyPlaneSidecar::new(
                "safety-plane-expired-lease",
                SigningKey::from_bytes(&[0x33u8; 32]),
                PinnedSemanticClassifier::load_default().unwrap(),
                60,
            )
            .with_lease_verifier(verifier),
        );
        let lease_listener = bind_sidecar_unix_listener(&lease_socket).unwrap();
        let (lease_trigger, lease_shutdown) = ShutdownToken::pair();
        let lease_handle = tokio::spawn(run_sidecar_unix_server_with_shutdown(
            lease_listener,
            lease_sidecar,
            auth,
            lease_shutdown,
            Duration::from_secs(2),
        ));

        let lease_client = UnixSafetyPlaneClient::new(&lease_socket, Duration::from_secs(2));
        let expired_resp = lease_client.check_health().await.unwrap();
        assert!(!expired_resp.ready);
        assert_eq!(expired_resp.status, ComponentStatus::Unavailable);
        assert_eq!(
            expired_resp.components.get("safety_epoch_lease"),
            Some(&ComponentStatus::Unavailable)
        );

        // 3. Após renovação com lease nominal válido, readiness deve voltar para ready = true.
        write_lease(&lease_path, "ipc-lease-key-1", &lease_key, now, 120);
        let ready_resp = lease_client.check_health().await.unwrap();
        assert!(ready_resp.ready);
        assert_eq!(ready_resp.status, ComponentStatus::Ready);
        assert_eq!(
            ready_resp.components.get("safety_epoch_lease"),
            Some(&ComponentStatus::Ready)
        );

        lease_trigger.trigger();
        let _ = lease_handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
