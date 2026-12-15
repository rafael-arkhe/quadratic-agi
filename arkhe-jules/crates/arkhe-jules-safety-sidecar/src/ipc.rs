use crate::{
    AsyncSafetyPlane, SafetyPlaneSidecar, SidecarError, SidecarEvalRequest, SidecarEvalResponse,
    SidecarIpcRequest,
};
use arkhe_health::ipc::{HealthIpcRequest, HealthIpcResponse};
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_jules_core::{ContentHash, WorkIntent, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{ContainmentRejection, SafetyClearance};
use async_trait::async_trait;
use std::future::Future;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;

pub const DEFAULT_SIDECAR_TIMEOUT: Duration = Duration::from_secs(2);
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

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

/// RAII cleanup guard that removes the sidecar's Unix domain socket on drop
/// only when the path still points to the same inode bound by this process.
struct SocketCleanupGuard {
    path: PathBuf,
    owned_inode: Option<(u64, u64)>,
}

impl SocketCleanupGuard {
    fn capture(path: PathBuf) -> Self {
        let owned_inode = std::fs::metadata(&path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()));
        Self { path, owned_inode }
    }
}

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        let Some((dev, ino)) = self.owned_inode else {
            return;
        };
        if let Ok(meta) = std::fs::metadata(&self.path) {
            if meta.dev() == dev && meta.ino() == ino {
                if let Err(err) = std::fs::remove_file(&self.path) {
                    tracing::warn!(
                        socket = %self.path.display(),
                        error = %err,
                        "failed to remove sidecar Unix socket during shutdown cleanup"
                    );
                }
            }
        }
    }
}

/// Builds an `arkhe-health` registry probing classifier readiness and draining state.
pub fn build_health_registry(
    sidecar: Arc<SafetyPlaneSidecar>,
    draining: Arc<AtomicBool>,
) -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-jules-safety-sidecar")
            .with_check(SyncHealthCheck::new("classifier", move || {
                sidecar.is_classifier_ready()
            }))
            .with_check(SyncHealthCheck::new("draining", move || {
                !draining.load(Ordering::SeqCst)
            })),
    )
}

/// Resolves when the process receives `SIGTERM` or `SIGINT`.
pub async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};

    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::error!(error = %err, "failed to install SIGTERM handler");
            None
        }
    };
    let mut sigint = match signal(SignalKind::interrupt()) {
        Ok(s) => Some(s),
        Err(err) => {
            tracing::error!(error = %err, "failed to install SIGINT handler");
            None
        }
    };

    match (sigterm.as_mut(), sigint.as_mut()) {
        (Some(term), Some(int)) => {
            tokio::select! {
                _ = term.recv() => {
                    tracing::info!("received SIGTERM");
                }
                _ = int.recv() => {
                    tracing::info!("received SIGINT");
                }
            }
        }
        (Some(term), None) => {
            term.recv().await;
            tracing::info!("received SIGTERM");
        }
        (None, Some(int)) => {
            int.recv().await;
            tracing::info!("received SIGINT");
        }
        (None, None) => {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("received Ctrl-C");
        }
    }
}

/// Binds a restricted (`0o600`) Unix domain socket for the out-of-process safety sidecar.
/// No network sockets are ever opened (CG-7 isolation).
pub fn bind_sidecar_unix_listener(socket_path: &Path) -> Result<UnixListener, SidecarError> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

async fn handle_sidecar_connection(
    mut stream: UnixStream,
    sidecar: Arc<SafetyPlaneSidecar>,
    health_registry: Arc<HealthRegistry>,
) {
    let io_timeout = Duration::from_secs(5);
    let req_bytes = match read_frame(&mut stream, MAX_IPC_FRAME_BYTES, io_timeout).await {
        Ok(b) => b,
        Err(_) => return,
    };
    let req: SidecarIpcRequest = match serde_json::from_slice(&req_bytes) {
        Ok(r) => r,
        Err(_) => return,
    };
    let resp_bytes = match req {
        SidecarIpcRequest::Health(HealthIpcRequest::Health) => {
            let report = health_registry.readiness().await;
            let resp = HealthIpcResponse::from_report(report);
            serde_json::to_vec(&resp)
        }
        SidecarIpcRequest::Eval(eval_req) => {
            let resp = sidecar.evaluate(&eval_req.intent, &eval_req.policy_digest);
            serde_json::to_vec(&resp)
        }
    };
    if let Ok(bytes) = resp_bytes {
        let _ = write_frame(&mut stream, &bytes, MAX_IPC_FRAME_BYTES, io_timeout).await;
    }
}

/// Runs the Unix domain socket accept loop until `shutdown` resolves, then stops accepting new
/// connections, drains active evaluation/health tasks up to `shutdown_timeout`, and removes the
/// owned Unix socket file on exit.
pub async fn run_sidecar_unix_server_with_shutdown<F>(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    shutdown: F,
    shutdown_timeout: Duration,
) -> Result<(), SidecarError>
where
    F: Future<Output = ()>,
{
    let _socket_guard = listener
        .local_addr()
        .ok()
        .and_then(|addr| addr.as_pathname().map(Path::to_path_buf))
        .map(SocketCleanupGuard::capture);

    let draining = Arc::new(AtomicBool::new(false));
    let health_registry = build_health_registry(Arc::clone(&sidecar), Arc::clone(&draining));
    let mut tasks = JoinSet::new();
    let mut accept_err: Option<std::io::Error> = None;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("shutdown signal received; stopping new sidecar IPC accepts");
                draining.store(true, Ordering::SeqCst);
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let sidecar = Arc::clone(&sidecar);
                        let health_registry = Arc::clone(&health_registry);
                        tasks.spawn(async move {
                            handle_sidecar_connection(stream, sidecar, health_registry).await;
                        });
                    }
                    Err(err) => {
                        draining.store(true, Ordering::SeqCst);
                        accept_err = Some(err);
                        break;
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    drop(listener);

    if !tasks.is_empty() {
        tracing::info!(
            active_tasks = tasks.len(),
            timeout_secs = shutdown_timeout.as_secs(),
            "draining active sidecar IPC connections"
        );
        let drained = tokio::time::timeout(shutdown_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;

        if drained.is_err() {
            tracing::warn!(
                remaining_tasks = tasks.len(),
                timeout_secs = shutdown_timeout.as_secs(),
                "sidecar shutdown drain timeout expired; aborting remaining IPC tasks"
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    if let Some(err) = accept_err {
        return Err(SidecarError::Io(err));
    }

    Ok(())
}

/// Runs the Unix domain socket accept loop for the out-of-process safety-plane sidecar
/// using OS `SIGTERM`/`SIGINT` handling and the default drain timeout.
pub async fn run_sidecar_unix_server(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
) -> Result<(), SidecarError> {
    run_sidecar_unix_server_with_shutdown(
        listener,
        sidecar,
        shutdown_signal(),
        DEFAULT_SHUTDOWN_TIMEOUT,
    )
    .await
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

    /// Queries the sidecar's live readiness and classifier health over its Unix socket.
    pub async fn health(&self) -> Result<HealthIpcResponse, SidecarError> {
        let mut stream = tokio::time::timeout(self.timeout, UnixStream::connect(&self.socket_path))
            .await
            .map_err(|_| SidecarError::Timeout)??;
        let req_bytes = serde_json::to_vec(&HealthIpcRequest::Health)?;
        write_frame(&mut stream, &req_bytes, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp_bytes = read_frame(&mut stream, MAX_IPC_FRAME_BYTES, self.timeout).await?;
        let resp: HealthIpcResponse = serde_json::from_slice(&resp_bytes)?;
        Ok(resp)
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
