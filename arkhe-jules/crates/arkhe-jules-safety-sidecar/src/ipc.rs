use crate::{
    AsyncSafetyPlane, HealthIpcRequest, HealthIpcResponse, SafetyPlaneSidecar, SidecarError,
    SidecarEvalRequest, SidecarEvalResponse, SidecarIpcRequest, DEFAULT_MAX_CONCURRENT_EVALS,
};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_jules_core::{ContentHash, WorkIntent, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{ContainmentRejection, SafetyClearance};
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

async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, SidecarError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(timeout, reader.read_exact(&mut len_buf))
        .await
        .map_err(|_| SidecarError::Timeout)??;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_bytes {
        return Err(SidecarError::InvalidFrame(len));
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout(timeout, reader.read_exact(&mut payload))
        .await
        .map_err(|_| SidecarError::Timeout)??;
    Ok(payload)
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
    timeout: Duration,
) -> Result<(), SidecarError> {
    if payload.is_empty() || payload.len() > max_bytes {
        return Err(SidecarError::InvalidFrame(payload.len()));
    }
    let len =
        u32::try_from(payload.len()).map_err(|_| SidecarError::InvalidFrame(payload.len()))?;
    tokio::time::timeout(timeout, async {
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| SidecarError::Timeout)??;
    Ok(())
}

/// Binds a restricted (`0o600`) Unix domain socket inside a `0o700` parent directory
/// for the out-of-process safety sidecar. No network sockets are ever opened (CG-7 isolation).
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
            let mode = std::fs::metadata(parent)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(SidecarError::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "sidecar socket parent directory {} has insecure permissions {:o} (expected 0o700)",
                        parent.display(),
                        mode
                    ),
                )));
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

/// Constrói o `HealthRegistry` padrão do sidecar semântico (somente IPC Unix, sem TCP).
pub fn build_sidecar_health_registry(sidecar: &Arc<SafetyPlaneSidecar>) -> HealthRegistry {
    let sidecar_check = Arc::clone(sidecar);
    HealthRegistry::new("arkhe-jules-safety-sidecar")
        .with_check(SyncHealthCheck::new("classifier", move || {
            sidecar_check.is_classifier_ready() && !sidecar_check.key_id().is_empty()
        }))
}

async fn handle_sidecar_connection(
    mut stream: UnixStream,
    sidecar: Arc<SafetyPlaneSidecar>,
    health: Arc<HealthRegistry>,
    peer_auth: Arc<PeerAuthPolicy>,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) {
    let cred = match stream.peer_cred() {
        Ok(cred) => cred,
        Err(err) => {
            tracing::warn!(error = %err, "failed to read SO_PEERCRED for sidecar IPC peer");
            return;
        }
    };
    let peer_uid = cred.uid();
    if !peer_auth.is_allowed(peer_uid) {
        tracing::warn!(
            peer_uid,
            peer_pid = ?cred.pid(),
            "rejected unauthorized sidecar IPC peer"
        );
        return;
    }
    let mut first = [0u8; 1];
    let read_first = tokio::time::timeout(io_timeout, stream.read_exact(&mut first)).await;
    if !matches!(read_first, Ok(Ok(_))) {
        return;
    }

    // Sonda NDJSON (ex.: `arkhe-health-agent` via `UnixProber`: `{"command":"health"}\n`).
    if first[0] == b'{' {
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut rest = Vec::new();
        let read_line = tokio::time::timeout(io_timeout, reader.read_until(b'\n', &mut rest)).await;
        if !matches!(read_line, Ok(Ok(_))) || rest.len() >= MAX_IPC_FRAME_BYTES {
            return;
        }
        let mut line = Vec::with_capacity(1 + rest.len());
        line.push(first[0]);
        line.extend_from_slice(&rest);
        if let Ok(HealthIpcRequest::Health) = serde_json::from_slice(&line) {
            let report = health.readiness().await;
            let resp = HealthIpcResponse::from_report(report);
            if let Ok(mut payload) = serde_json::to_vec(&resp) {
                payload.push(b'\n');
                let _ = tokio::time::timeout(io_timeout, async {
                    write_half.write_all(&payload).await?;
                    write_half.flush().await
                })
                .await;
            }
        }
        return;
    }

    // Quadro binário com prefixo de comprimento u32 big-endian (cliente `UnixSafetyPlaneClient`).
    let mut rest_len = [0u8; 3];
    if !matches!(
        tokio::time::timeout(io_timeout, stream.read_exact(&mut rest_len)).await,
        Ok(Ok(_))
    ) {
        return;
    }
    let len = u32::from_be_bytes([first[0], rest_len[0], rest_len[1], rest_len[2]]) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return;
    }
    let mut req_bytes = vec![0u8; len];
    if !matches!(
        tokio::time::timeout(io_timeout, stream.read_exact(&mut req_bytes)).await,
        Ok(Ok(_))
    ) {
        return;
    }

    let req: SidecarIpcRequest = match serde_json::from_slice(&req_bytes) {
        Ok(r) => r,
        Err(_) => return,
    };

    match req {
        SidecarIpcRequest::Health(HealthIpcRequest::Health) => {
            let report = health.readiness().await;
            let resp = HealthIpcResponse::from_report(report);
            if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                let _ =
                    write_frame(&mut stream, &resp_bytes, MAX_IPC_FRAME_BYTES, io_timeout).await;
            }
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
            if let Ok(resp_bytes) = serde_json::to_vec(&resp) {
                let _ =
                    write_frame(&mut stream, &resp_bytes, MAX_IPC_FRAME_BYTES, io_timeout).await;
            }
        }
    }
}

async fn run_sidecar_unix_server_with_shutdown_and_semaphore(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    peer_auth: Arc<PeerAuthPolicy>,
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
            let peer_auth = Arc::clone(&peer_auth);
            let eval_semaphore = Arc::clone(&eval_semaphore);
            async move {
                handle_sidecar_connection(
                    stream,
                    sidecar,
                    health,
                    peer_auth,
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
    peer_auth: Arc<PeerAuthPolicy>,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) -> Result<(), SidecarError> {
    let (_trigger, shutdown) = ShutdownToken::pair();
    let _report = run_sidecar_unix_server_with_shutdown_and_semaphore(
        listener,
        sidecar,
        peer_auth,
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
/// impondo autenticação explícita de peer (`SO_PEERCRED`), drenagem limitada e isolamento UDS (CG-7).
pub async fn run_sidecar_unix_server_with_peer_auth(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    peer_auth: Arc<PeerAuthPolicy>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
) -> Result<UnixIpcLifecycleReport, SidecarError> {
    let eval_semaphore = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_EVALS));
    run_sidecar_unix_server_with_shutdown_and_semaphore(
        listener,
        sidecar,
        peer_auth,
        shutdown,
        drain_timeout,
        eval_semaphore,
        Duration::from_secs(5),
    )
    .await
}

/// Executa o servidor IPC Unix do sidecar sob `arkhe_supervisor::serve_unix_ipc_with_lifecycle`,
/// garantindo autenticação `SO_PEERCRED`, rastreamento `JoinSet`, drenagem limitada,
/// limpeza de socket verificada por inode e isolamento completo sem TCP (CG-7).
pub async fn run_sidecar_unix_server_with_shutdown(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    auth: Arc<PeerAuthPolicy>,
    shutdown: ShutdownToken,
    drain_timeout: Duration,
) -> Result<UnixIpcLifecycleReport, SidecarError> {
    run_sidecar_unix_server_with_peer_auth(listener, sidecar, auth, shutdown, drain_timeout).await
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
/// `arkhe-jules-safety-sidecar` binary with a strict request timeout.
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
        let req_bytes = serde_json::to_vec(&HealthIpcRequest::Health)?;
        write_frame(&mut stream, &req_bytes, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp_bytes = read_frame(&mut stream, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp: HealthIpcResponse = serde_json::from_slice(&resp_bytes)?;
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
        let req_bytes = serde_json::to_vec(&req)?;
        write_frame(&mut stream, &req_bytes, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp_bytes = read_frame(&mut stream, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp: SidecarEvalResponse = serde_json::from_slice(&resp_bytes)?;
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
}
