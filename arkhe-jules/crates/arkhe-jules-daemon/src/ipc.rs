use crate::service::DaemonService;
use arkhe_jules_core::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};
use std::collections::HashSet;
use std::future::Future;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

const IPC_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Default graceful shutdown drain timeout for active IPC tasks and background reconciliation.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("peer authentication failed: {0}")]
    PeerAuthFailed(String),
    #[error("IPC frame size {size} exceeds limit {limit} bytes")]
    FrameTooLarge { size: usize, limit: usize },
    #[error("IPC frame cannot be empty")]
    EmptyFrame,
    #[error("IPC operation timed out")]
    Timeout,
    #[error("IPC JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration for the daemon's Unix socket server lifecycle.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Explicit socket path to unlink on shutdown. When `None`, derived from `listener.local_addr()`.
    pub socket_path: Option<PathBuf>,
    /// Maximum duration to wait for active IPC tasks and background reconciliation to drain.
    pub shutdown_timeout: Duration,
    /// Maximum allowed IPC frame payload size in bytes.
    pub max_frame_bytes: usize,
    /// Whether to run an asynchronous startup reconciliation pass after the server begins listening.
    pub run_startup_reconciliation: bool,
    /// Optional interval for periodic background reconciliation passes.
    pub reconciliation_interval: Option<Duration>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            socket_path: None,
            shutdown_timeout: DEFAULT_SHUTDOWN_TIMEOUT,
            max_frame_bytes: MAX_IPC_FRAME_BYTES,
            run_startup_reconciliation: true,
            reconciliation_interval: None,
        }
    }
}

/// RAII guard that removes the bound Unix domain socket file when the server exits.
struct SocketCleanupGuard {
    path: Option<PathBuf>,
}

impl SocketCleanupGuard {
    fn new(path: Option<PathBuf>) -> Self {
        Self { path }
    }
}

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref path) = self.path {
            if path.exists() {
                if let Err(err) = std::fs::remove_file(path) {
                    tracing::warn!(
                        socket = %path.display(),
                        error = %err,
                        "failed to unlink Unix socket on shutdown"
                    );
                } else {
                    tracing::info!(socket = %path.display(), "unlinked Unix socket");
                }
            }
        }
    }
}

/// Peer authentication policy enforced on Unix domain socket connections via `SO_PEERCRED`.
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

/// Reads a single length-prefixed frame (`u32` big-endian length + payload) enforcing `max_bytes`.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, IpcError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(IPC_IO_TIMEOUT, reader.read_exact(&mut len_buf))
        .await
        .map_err(|_| IpcError::Timeout)??;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(IpcError::EmptyFrame);
    }
    if len > max_bytes {
        return Err(IpcError::FrameTooLarge {
            size: len,
            limit: max_bytes,
        });
    }
    let mut payload = vec![0u8; len];
    tokio::time::timeout(IPC_IO_TIMEOUT, reader.read_exact(&mut payload))
        .await
        .map_err(|_| IpcError::Timeout)??;
    Ok(payload)
}

/// Writes a single length-prefixed frame (`u32` big-endian length + payload) enforcing `max_bytes`.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), IpcError> {
    if payload.is_empty() {
        return Err(IpcError::EmptyFrame);
    }
    if payload.len() > max_bytes {
        return Err(IpcError::FrameTooLarge {
            size: payload.len(),
            limit: max_bytes,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| IpcError::FrameTooLarge {
        size: payload.len(),
        limit: max_bytes,
    })?;
    tokio::time::timeout(IPC_IO_TIMEOUT, async {
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| IpcError::Timeout)??;
    Ok(())
}

/// Binds a Unix domain socket with restrictive `0o600` file permissions.
pub fn bind_restricted_unix_listener(socket_path: &Path) -> Result<UnixListener, IpcError> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    if socket_path.exists() {
        std::fs::remove_file(socket_path)?;
    }
    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Handles a single Unix socket client connection with `SO_PEERCRED` peer authentication
/// and strict request/response size limits.
pub async fn serve_connection(
    mut stream: UnixStream,
    service: Arc<DaemonService>,
    auth: Arc<PeerAuthPolicy>,
    max_frame_bytes: usize,
) -> Result<(), IpcError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| IpcError::PeerAuthFailed(e.to_string()))?;
    let peer_uid = cred.uid();
    if !auth.is_allowed(peer_uid) {
        tracing::warn!(peer_uid, peer_pid = ?cred.pid(), "rejected unauthorized IPC peer");
        let resp = DaemonResponse::Error {
            code: "unauthorized_peer".into(),
            message: format!("peer UID {peer_uid} is not authorized to call arkhe-jules-daemon"),
        };
        let encoded = serde_json::to_vec(&resp)?;
        let _ = write_frame(&mut stream, &encoded, max_frame_bytes).await;
        return Err(IpcError::PeerAuthFailed(format!(
            "unauthorized peer UID {peer_uid}"
        )));
    }

    tracing::debug!(peer_uid, peer_pid = ?cred.pid(), "authenticated IPC peer");

    let raw_request = match read_frame(&mut stream, max_frame_bytes).await {
        Ok(buf) => buf,
        Err(err) => {
            let resp = DaemonResponse::Error {
                code: "ipc_frame_rejected".into(),
                message: err.to_string(),
            };
            if let Ok(encoded) = serde_json::to_vec(&resp) {
                let _ = write_frame(&mut stream, &encoded, max_frame_bytes).await;
            }
            return Err(err);
        }
    };

    let response = match serde_json::from_slice::<DaemonRequest>(&raw_request) {
        Ok(DaemonRequest::RunSession(req)) => service.handle_run_session(req).await,
        Ok(DaemonRequest::Health) => service.handle_health(),
        Ok(DaemonRequest::Reconcile) => service.handle_reconcile().await,
        Err(err) => DaemonResponse::Error {
            code: "invalid_request".into(),
            message: format!("malformed IPC request JSON: {err}"),
        },
    };

    let encoded_response = serde_json::to_vec(&response)?;
    write_frame(&mut stream, &encoded_response, max_frame_bytes).await?;
    Ok(())
}

/// Waits for either `SIGINT` (Ctrl-C) or `SIGTERM`.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("received SIGINT, initiating graceful shutdown");
        }
        _ = terminate => {
            tracing::info!("received SIGTERM, initiating graceful shutdown");
        }
    }
}

fn spawn_background_reconciliation(
    service: Arc<DaemonService>,
    interval: Option<Duration>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if *shutdown_rx.borrow() {
            return;
        }

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                tracing::info!("cancelled startup reconciliation due to shutdown");
                return;
            }
            res = service.reconcile_all() => {
                match res {
                    Ok(report) => {
                        tracing::info!(
                            outcomes = report.outcomes.len(),
                            "startup reconciliation pass finished"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "startup reconciliation pass failed");
                    }
                }
            }
        }

        let Some(interval) = interval else {
            return;
        };

        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    tracing::info!("stopped background reconciliation loop due to shutdown");
                    break;
                }
                _ = tokio::time::sleep(interval) => {
                    tokio::select! {
                        biased;
                        _ = shutdown_rx.changed() => {
                            tracing::info!("cancelled periodic reconciliation pass due to shutdown");
                            break;
                        }
                        res = service.reconcile_all() => {
                            match res {
                                Ok(report) => {
                                    tracing::debug!(
                                        outcomes = report.outcomes.len(),
                                        "periodic reconciliation pass finished"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(error = %err, "periodic reconciliation pass failed");
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

async fn drain_server_tasks(
    active_tasks: &mut JoinSet<()>,
    mut reconcile_handle: Option<tokio::task::JoinHandle<()>>,
    shutdown_timeout: Duration,
) {
    let drain_result = tokio::time::timeout(shutdown_timeout, async {
        while let Some(res) = active_tasks.join_next().await {
            if let Err(err) = res {
                tracing::warn!(error = %err, "IPC connection task failed during drain");
            }
        }
        if let Some(handle) = reconcile_handle.take() {
            if let Err(err) = handle.await {
                tracing::warn!(error = %err, "background reconciliation task failed during drain");
            }
        }
    })
    .await;

    if drain_result.is_err() {
        tracing::warn!(
            timeout_ms = shutdown_timeout.as_millis(),
            remaining_ipc_tasks = active_tasks.len(),
            "shutdown drain timed out; aborting remaining tasks"
        );
        active_tasks.abort_all();
        while active_tasks.join_next().await.is_some() {}
        if let Some(handle) = reconcile_handle {
            handle.abort();
            let _ = handle.await;
        }
    }
}

/// Runs the Unix socket server until `shutdown` resolves, then stops accepting new connections,
/// cancels any background reconciliation loop, drains active IPC tasks within `config.shutdown_timeout`,
/// and removes the Unix socket file.
pub async fn run_unix_server_with_shutdown<F>(
    listener: UnixListener,
    service: Arc<DaemonService>,
    auth: Arc<PeerAuthPolicy>,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), IpcError>
where
    F: Future<Output = ()> + Send,
{
    let socket_path = config.socket_path.clone().or_else(|| {
        listener
            .local_addr()
            .ok()
            .and_then(|addr| addr.as_pathname().map(Path::to_path_buf))
    });
    let _socket_guard = SocketCleanupGuard::new(socket_path);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let reconcile_handle = if config.run_startup_reconciliation {
        Some(spawn_background_reconciliation(
            service.clone(),
            config.reconciliation_interval,
            shutdown_rx,
        ))
    } else {
        None
    };

    let mut active_tasks: JoinSet<()> = JoinSet::new();
    tokio::pin!(shutdown);

    let accept_error = loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                tracing::info!("shutdown signal received; stopping new IPC accepts");
                break None;
            }
            Some(res) = active_tasks.join_next(), if !active_tasks.is_empty() => {
                if let Err(err) = res {
                    tracing::warn!(error = %err, "IPC connection task panicked");
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        let service = service.clone();
                        let auth = auth.clone();
                        let max_frame_bytes = config.max_frame_bytes;
                        active_tasks.spawn(async move {
                            if let Err(err) = serve_connection(stream, service, auth, max_frame_bytes).await {
                                tracing::warn!(error = %err, "IPC connection failed");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "IPC accept error");
                        break Some(err);
                    }
                }
            }
        }
    };

    drop(listener);
    let _ = shutdown_tx.send(true);
    drain_server_tasks(&mut active_tasks, reconcile_handle, config.shutdown_timeout).await;

    if let Some(err) = accept_error {
        return Err(IpcError::Io(err));
    }
    Ok(())
}

/// Runs the Unix socket server with default lifecycle settings and OS `SIGTERM`/`SIGINT` handling.
pub async fn run_unix_server(
    listener: UnixListener,
    service: Arc<DaemonService>,
    auth: Arc<PeerAuthPolicy>,
) -> Result<(), IpcError> {
    run_unix_server_with_shutdown(
        listener,
        service,
        auth,
        ServerConfig::default(),
        shutdown_signal(),
    )
    .await
}
