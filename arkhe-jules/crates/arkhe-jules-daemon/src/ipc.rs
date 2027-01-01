use crate::service::DaemonService;
use arkhe_jules_core::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};
use std::collections::HashSet;
use std::future::Future;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const IPC_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 30;
/// Maximum number of concurrent IPC client connections permitted by the daemon.
pub const MAX_CONCURRENT_IPC_CONNECTIONS: usize = 64;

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
    #[error("FAIL_CLOSED: unsafe Unix socket path: {0}")]
    UnsafeSocketPath(String),
    #[error("FAIL_CLOSED: IPC connection limit ({max_connections}) exceeded")]
    ConnectionLimitExceeded { max_connections: usize },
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
    /// Maximum concurrent IPC client connections allowed before fail-closed saturation rejection.
    pub max_concurrent_connections: usize,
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
            max_concurrent_connections: MAX_CONCURRENT_IPC_CONNECTIONS,
            run_startup_reconciliation: true,
            reconciliation_interval: None,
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

/// Binds a Unix domain socket with restrictive `0o600` file permissions inside a
/// verified `0o700` parent directory owned by the current UID, refusing symlinks
/// and non-socket paths fail-closed without a TOCTOU exposure window for other UIDs.
pub fn bind_restricted_unix_listener(socket_path: &Path) -> Result<UnixListener, IpcError> {
    let parent = socket_path.parent().ok_or_else(|| {
        IpcError::UnsafeSocketPath(format!(
            "socket path {} must have a dedicated parent directory",
            socket_path.display()
        ))
    })?;
    if parent.as_os_str().is_empty() {
        return Err(IpcError::UnsafeSocketPath(format!(
            "socket path {} must have a non-empty parent directory",
            socket_path.display()
        )));
    }

    match std::fs::symlink_metadata(parent) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        Err(err) => return Err(IpcError::Io(err)),
    }

    let current_uid = std::fs::metadata("/proc/self")?.uid();
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() {
        return Err(IpcError::UnsafeSocketPath(format!(
            "socket parent directory {} must not be a symlink",
            parent.display()
        )));
    }
    if !parent_meta.file_type().is_dir() {
        return Err(IpcError::UnsafeSocketPath(format!(
            "socket parent path {} is not a directory",
            parent.display()
        )));
    }
    if parent_meta.uid() != current_uid {
        return Err(IpcError::UnsafeSocketPath(format!(
            "socket parent directory {} is owned by UID {}, expected UID {current_uid}",
            parent.display(),
            parent_meta.uid()
        )));
    }

    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;

    let verified_parent = std::fs::symlink_metadata(parent)?;
    if verified_parent.file_type().is_symlink()
        || !verified_parent.file_type().is_dir()
        || verified_parent.uid() != current_uid
        || (verified_parent.permissions().mode() & 0o077) != 0
    {
        return Err(IpcError::UnsafeSocketPath(format!(
            "socket parent directory {} failed 0o700 security verification (mode={:o})",
            parent.display(),
            verified_parent.permissions().mode() & 0o777
        )));
    }

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(IpcError::UnsafeSocketPath(format!(
                    "refusing to bind over symlink {}",
                    socket_path.display()
                )));
            }
            if !meta.file_type().is_socket() {
                return Err(IpcError::UnsafeSocketPath(format!(
                    "refusing to unlink non-socket path {}",
                    socket_path.display()
                )));
            }
            std::fs::remove_file(socket_path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(IpcError::Io(err)),
    }

    // Parent directory is already verified 0o700 and owned by current_uid, eliminating
    // any TOCTOU window for other UIDs between bind() and set_permissions(0o600).
    let listener = UnixListener::bind(socket_path)?;
    if let Err(err) = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
    {
        let _ = std::fs::remove_file(socket_path);
        return Err(IpcError::Io(err));
    }

    let bound_meta = std::fs::symlink_metadata(socket_path)?;
    if bound_meta.file_type().is_symlink()
        || !bound_meta.file_type().is_socket()
        || (bound_meta.permissions().mode() & 0o777) != 0o600
    {
        let _ = std::fs::remove_file(socket_path);
        return Err(IpcError::UnsafeSocketPath(format!(
            "bound Unix socket {} failed post-bind 0o600 verification",
            socket_path.display()
        )));
    }

    Ok(listener)
}

/// RAII cleanup guard that removes the daemon's Unix domain socket on drop
/// only when the path still points to the same inode bound by this daemon.
pub struct SocketCleanupGuard {
    path: PathBuf,
    owned_inode: Option<(u64, u64)>,
}

impl SocketCleanupGuard {
    pub fn capture(path: PathBuf) -> Self {
        let owned_inode = std::fs::metadata(&path)
            .ok()
            .map(|meta| (meta.dev(), meta.ino()));
        Self { path, owned_inode }
    }

    pub fn path(&self) -> &Path {
        &self.path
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
                        "failed to remove Unix socket during shutdown cleanup"
                    );
                }
            }
        }
    }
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

    let (command, response) = match serde_json::from_slice::<DaemonRequest>(&raw_request) {
        Ok(DaemonRequest::RunSession(req)) => {
            ("run_session", service.handle_run_session(req).await)
        }
        Ok(DaemonRequest::Reconcile) => ("reconcile", service.handle_reconcile().await),
        Ok(DaemonRequest::Promote(req)) => ("promote", service.handle_promote(req).await),
        Ok(DaemonRequest::Health) => ("health", service.handle_health().await),
        Ok(DaemonRequest::ReconcileJournalHold) => (
            "reconcile_journal_hold",
            service.handle_reconcile_journal_hold().await,
        ),
        Err(err) => (
            "invalid",
            DaemonResponse::Error {
                code: "invalid_request".into(),
                message: format!("malformed IPC request JSON: {err}"),
            },
        ),
    };
    let ok = !matches!(response, DaemonResponse::Error { .. });
    service.metrics().record_ipc_request(command, ok);

    let encoded_response = serde_json::to_vec(&response)?;
    write_frame(&mut stream, &encoded_response, max_frame_bytes).await?;
    Ok(())
}

/// Sends a local `health` IPC request over the Unix domain socket with a bounded timeout.
pub async fn check_daemon_health(socket_path: &Path) -> Result<DaemonResponse, IpcError> {
    let mut stream = tokio::time::timeout(IPC_IO_TIMEOUT, UnixStream::connect(socket_path))
        .await
        .map_err(|_| IpcError::Timeout)??;
    let payload = serde_json::to_vec(&DaemonRequest::Health)?;
    write_frame(&mut stream, &payload, MAX_IPC_FRAME_BYTES).await?;
    let raw = read_frame(&mut stream, MAX_IPC_FRAME_BYTES).await?;
    Ok(serde_json::from_slice(&raw)?)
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

/// Runs the Unix socket accept loop until `shutdown` resolves, then stops accepting new
/// connections, drains active connection tasks up to `shutdown_timeout` (aborting any
/// remaining tasks afterward), and removes the owned Unix socket file on exit.
pub async fn run_unix_server_with_shutdown<F>(
    listener: UnixListener,
    service: Arc<DaemonService>,
    auth: Arc<PeerAuthPolicy>,
    shutdown: F,
    shutdown_timeout: Duration,
) -> Result<(), IpcError>
where
    F: Future<Output = ()>,
{
    run_unix_server_with_shutdown_and_limit(
        listener,
        service,
        auth,
        shutdown,
        shutdown_timeout,
        MAX_CONCURRENT_IPC_CONNECTIONS,
    )
    .await
}

/// Runs the Unix socket accept loop with an explicit maximum concurrent connection limit.
pub async fn run_unix_server_with_shutdown_and_limit<F>(
    listener: UnixListener,
    service: Arc<DaemonService>,
    auth: Arc<PeerAuthPolicy>,
    shutdown: F,
    shutdown_timeout: Duration,
    max_concurrent_connections: usize,
) -> Result<(), IpcError>
where
    F: Future<Output = ()>,
{
    let _socket_guard = listener
        .local_addr()
        .ok()
        .and_then(|addr| addr.as_pathname().map(Path::to_path_buf))
        .map(SocketCleanupGuard::capture);

    let connection_semaphore = Arc::new(Semaphore::new(max_concurrent_connections));
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);

    let mut accept_err: Option<std::io::Error> = None;
    let mut ticker = tokio::time::interval(Duration::from_secs(5));

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                tracing::info!("shutdown signal received; stopping new IPC accepts");
                service.begin_shutdown();
                break;
            }
            _ = ticker.tick() => {
                service.heartbeat_lease().beat();
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((mut stream, _)) => {
                        service.heartbeat_lease().beat();
                        match connection_semaphore.clone().try_acquire_owned() {
                            Ok(permit) => {
                                let service = service.clone();
                                let auth = auth.clone();
                                tasks.spawn(async move {
                                    let _permit = permit;
                                    if let Err(err) =
                                        serve_connection(stream, service, auth, MAX_IPC_FRAME_BYTES)
                                            .await
                                    {
                                        tracing::warn!(error = %err, "IPC connection failed");
                                    }
                                });
                            }
                            Err(_) => {
                                tracing::warn!(
                                    max_concurrent_connections,
                                    "FAIL_CLOSED: IPC connection limit exceeded; rejecting connection without spawning task"
                                );
                                service.metrics().record_ipc_request("saturated", false);
                                let resp = DaemonResponse::Error {
                                    code: "ipc_saturated".into(),
                                    message: IpcError::ConnectionLimitExceeded {
                                        max_connections: max_concurrent_connections,
                                    }
                                    .to_string(),
                                };
                                if let Ok(encoded) = serde_json::to_vec(&resp) {
                                    if let Ok(len) = u32::try_from(encoded.len()) {
                                        let mut frame = Vec::with_capacity(4 + encoded.len());
                                        frame.extend_from_slice(&len.to_be_bytes());
                                        frame.extend_from_slice(&encoded);
                                        let _ = tokio::time::timeout(
                                            Duration::from_millis(50),
                                            async {
                                                stream.write_all(&frame).await?;
                                                stream.flush().await
                                            },
                                        )
                                        .await;
                                    }
                                }
                                drop(stream);
                            }
                        }
                    }
                    Err(err) => {
                        service.begin_shutdown();
                        accept_err = Some(err);
                        break;
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }

    drop(listener);

    let drain_started = tokio::time::Instant::now();
    if !tasks.is_empty() {
        tracing::info!(
            active_tasks = tasks.len(),
            timeout_secs = shutdown_timeout.as_secs(),
            "draining active IPC connections"
        );
        let drained = tokio::time::timeout(shutdown_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;

        if drained.is_err() {
            tracing::warn!(
                remaining_tasks = tasks.len(),
                timeout_secs = shutdown_timeout.as_secs(),
                "shutdown drain timeout expired; aborting remaining IPC tasks"
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    let remaining_timeout = shutdown_timeout.saturating_sub(drain_started.elapsed());
    if !service.shutdown_reconciler(remaining_timeout).await {
        tracing::warn!(
            timeout_secs = shutdown_timeout.as_secs(),
            "reconciliation actor did not finish draining within shutdown timeout"
        );
    }

    if let Some(err) = accept_err {
        return Err(IpcError::Io(err));
    }

    Ok(())
}

/// Runs the Unix socket accept loop using OS `SIGTERM`/`SIGINT` handling and the default drain timeout.
pub async fn run_unix_server(
    listener: UnixListener,
    service: Arc<DaemonService>,
    auth: Arc<PeerAuthPolicy>,
) -> Result<(), IpcError> {
    run_unix_server_with_shutdown(
        listener,
        service,
        auth,
        shutdown_signal(),
        Duration::from_secs(DEFAULT_SHUTDOWN_TIMEOUT_SECS),
    )
    .await
}
