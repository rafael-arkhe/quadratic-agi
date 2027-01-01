use crate::service::DaemonService;
use arkhe_jules_core::{
    parse_strict_json_slice, DaemonRequest, DaemonResponse, StrictJsonError, MAX_IPC_FRAME_BYTES,
};
pub use arkhe_jules_kernel::uds_ipc::{
    authenticate_unix_peer, bind_hardened_unix_listener, run_hardened_unix_server,
    AuthenticatedUnixPeer, HardenedUnixConnectionHandler, HardenedUnixIpcError,
    HardenedUnixServerConfig, PeerAuthPolicy, SocketCleanupGuard,
    DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS,
};
use async_trait::async_trait;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const IPC_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_SHUTDOWN_TIMEOUT_SECS: u64 = 30;
/// Maximum number of concurrent IPC client connections permitted by the daemon.
pub const MAX_CONCURRENT_IPC_CONNECTIONS: usize = DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS;

/// Default graceful shutdown drain timeout for active IPC tasks and background reconciliation.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Transport(#[from] HardenedUnixIpcError),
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

/// Reads a single length-prefixed frame (`u32` big-endian length + payload) enforcing `max_bytes`
/// and `io_timeout`.
pub async fn read_frame_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    io_timeout: Duration,
) -> Result<Vec<u8>, IpcError> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(io_timeout, reader.read_exact(&mut len_buf))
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
    tokio::time::timeout(io_timeout, reader.read_exact(&mut payload))
        .await
        .map_err(|_| IpcError::Timeout)??;
    Ok(payload)
}

/// Reads a single length-prefixed frame (`u32` big-endian length + payload) enforcing `max_bytes`.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, IpcError> {
    read_frame_with_timeout(reader, max_bytes, IPC_IO_TIMEOUT).await
}

/// Writes a single length-prefixed frame (`u32` big-endian length + payload) enforcing `max_bytes`
/// and `io_timeout`.
pub async fn write_frame_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
    io_timeout: Duration,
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
    tokio::time::timeout(io_timeout, async {
        writer.write_all(&len.to_be_bytes()).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| IpcError::Timeout)??;
    Ok(())
}

/// Writes a single length-prefixed frame (`u32` big-endian length + payload) enforcing `max_bytes`.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), IpcError> {
    write_frame_with_timeout(writer, payload, max_bytes, IPC_IO_TIMEOUT).await
}

/// Binds a hardened Unix domain socket (`0o700` parent dir, `0o600` socket, symlink-safe)
/// delegating to `arkhe_jules_kernel::uds_ipc::bind_hardened_unix_listener`.
pub fn bind_restricted_unix_listener(socket_path: &Path) -> Result<UnixListener, IpcError> {
    bind_hardened_unix_listener(socket_path).map_err(IpcError::from)
}

async fn write_unauthorized_peer_response(
    stream: &mut UnixStream,
    peer_uid: u32,
    max_frame_bytes: usize,
    io_timeout: Duration,
) {
    let resp = DaemonResponse::Error {
        code: "unauthorized_peer".into(),
        message: format!("peer UID {peer_uid} is not authorized to call arkhe-jules-daemon"),
    };
    if let Ok(encoded) = serde_json::to_vec(&resp) {
        let _ = write_frame_with_timeout(stream, &encoded, max_frame_bytes, io_timeout).await;
    }
}

/// Decodifica um frame JSON bruto de requisição IPC sob semântica fechada F0.1.
pub fn decode_ipc_request(raw_request: &[u8]) -> Result<DaemonRequest, StrictJsonError> {
    parse_strict_json_slice(raw_request)
}

async fn serve_authenticated_connection(
    mut stream: UnixStream,
    service: Arc<DaemonService>,
    max_frame_bytes: usize,
    io_timeout: Duration,
) -> Result<(), IpcError> {
    let raw_request = match read_frame_with_timeout(&mut stream, max_frame_bytes, io_timeout).await
    {
        Ok(buf) => buf,
        Err(err) => {
            let resp = DaemonResponse::Error {
                code: "ipc_frame_rejected".into(),
                message: err.to_string(),
            };
            if let Ok(encoded) = serde_json::to_vec(&resp) {
                let _ =
                    write_frame_with_timeout(&mut stream, &encoded, max_frame_bytes, io_timeout)
                        .await;
            }
            return Err(err);
        }
    };

    let (command, response) = match decode_ipc_request(&raw_request) {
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
    write_frame_with_timeout(&mut stream, &encoded_response, max_frame_bytes, io_timeout).await?;
    Ok(())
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
        write_unauthorized_peer_response(&mut stream, peer_uid, max_frame_bytes, IPC_IO_TIMEOUT)
            .await;
        return Err(IpcError::PeerAuthFailed(format!(
            "unauthorized peer UID {peer_uid}"
        )));
    }

    tracing::debug!(peer_uid, peer_pid = ?cred.pid(), "authenticated IPC peer");
    serve_authenticated_connection(stream, service, max_frame_bytes, IPC_IO_TIMEOUT).await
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

struct DaemonIpcHandler {
    service: Arc<DaemonService>,
    max_frame_bytes: usize,
    max_concurrent_connections: usize,
    shutdown_timeout: Duration,
}

#[async_trait]
impl HardenedUnixConnectionHandler for DaemonIpcHandler {
    async fn handle(&self, stream: UnixStream, _peer: AuthenticatedUnixPeer, io_timeout: Duration) {
        if let Err(err) = serve_authenticated_connection(
            stream,
            Arc::clone(&self.service),
            self.max_frame_bytes,
            io_timeout,
        )
        .await
        {
            tracing::warn!(error = %err, "IPC connection failed");
        }
    }

    async fn on_unauthorized_peer(
        &self,
        mut stream: UnixStream,
        peer_uid: u32,
        io_timeout: Duration,
    ) {
        write_unauthorized_peer_response(&mut stream, peer_uid, self.max_frame_bytes, io_timeout)
            .await;
    }

    async fn on_overload(&self, mut stream: UnixStream) {
        self.service
            .metrics()
            .record_ipc_request("saturated", false);
        let resp = DaemonResponse::Error {
            code: "ipc_saturated".into(),
            message: IpcError::ConnectionLimitExceeded {
                max_connections: self.max_concurrent_connections,
            }
            .to_string(),
        };
        if let Ok(encoded) = serde_json::to_vec(&resp) {
            let _ = write_frame_with_timeout(
                &mut stream,
                &encoded,
                self.max_frame_bytes,
                Duration::from_millis(50),
            )
            .await;
        }
        drop(stream);
    }

    fn on_heartbeat(&self) {
        self.service.heartbeat_lease().beat();
    }

    fn on_shutdown_start(&self) {
        self.service.begin_shutdown();
    }

    async fn on_drain_complete(&self, remaining_timeout: Duration) {
        if !self.service.shutdown_reconciler(remaining_timeout).await {
            tracing::warn!(
                timeout_secs = self.shutdown_timeout.as_secs(),
                "reconciliation actor did not finish draining within shutdown timeout"
            );
        }
    }
}

/// Runs the hardened Unix socket accept loop using an explicit [`HardenedUnixServerConfig`]
/// (enforcing pre-spawn semaphore, `SO_PEERCRED`, bounded `io_timeout`, drain timeout, and
/// inode-verified socket cleanup).
pub async fn run_unix_server_with_config<F>(
    listener: UnixListener,
    service: Arc<DaemonService>,
    config: HardenedUnixServerConfig,
    max_frame_bytes: usize,
    shutdown: F,
) -> Result<(), IpcError>
where
    F: Future<Output = ()>,
{
    let handler = Arc::new(DaemonIpcHandler {
        service,
        max_frame_bytes,
        max_concurrent_connections: config.max_concurrent_connections,
        shutdown_timeout: config.drain_timeout,
    });
    run_hardened_unix_server(listener, config, handler, shutdown).await?;
    Ok(())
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
    let config = HardenedUnixServerConfig::new("arkhe-jules-daemon", auth)
        .with_max_concurrent_connections(max_concurrent_connections)
        .with_io_timeout(IPC_IO_TIMEOUT)
        .with_drain_timeout(shutdown_timeout)
        .with_heartbeat_interval(Duration::from_secs(5));
    run_unix_server_with_config(listener, service, config, MAX_IPC_FRAME_BYTES, shutdown).await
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

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_jules_core::{parse_strict_json_str, SafetyPlaneTraceContext};

    #[test]
    fn ipc_request_rejects_unknown_fields_and_duplicate_keys() {
        // 1. Requisições válidas continuam aceitas.
        let valid_run = br#"{"type":"run_session","repo":"rafael-arkhe/quadratic-agi","branch":"main","prompt":"ok","approvals":[{"key_id":"k1","signature_hex":"aa"}]}"#;
        assert!(decode_ipc_request(valid_run).is_ok());
        assert!(decode_ipc_request(br#"{"type":"health"}"#).is_ok());
        assert!(decode_ipc_request(br#"{"type":"reconcile"}"#).is_ok());

        // 2. Campos desconhecidos em DaemonRequest / RunSessionRequest / PromoteRequest /
        // ApprovalSubmission / SafetyPlaneTraceContext devem ser rejeitados fail-closed.
        let unknown_cases: &[&[u8]] = &[
            br#"{"type":"run_session","repo":"a/b","branch":"main","prompt":"ok","rogue":true}"#,
            br#"{"type":"promote","operation_id":"op-1","extra":123}"#,
            br#"{"type":"health","extra":1}"#,
            br#"{"type":"reconcile","extra":"x"}"#,
            br#"{"type":"run_session","repo":"a/b","branch":"main","prompt":"ok","approvals":[{"key_id":"k1","signature_hex":"aa","injected":"y"}]}"#,
        ];
        for payload in unknown_cases {
            assert!(
                decode_ipc_request(payload).is_err(),
                "campo desconhecido em IPC deve falhar fechado: {}",
                String::from_utf8_lossy(payload)
            );
        }
        assert!(
            parse_strict_json_str::<SafetyPlaneTraceContext>(
                r#"{"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01","extra":"bad"}"#
            )
            .is_err(),
            "campo desconhecido em SafetyPlaneTraceContext deve falhar fechado"
        );

        // 3. Chaves duplicadas em requisições IPC e em SafetyPlaneTraceContext devem falhar fechado.
        let duplicate_cases: &[&[u8]] = &[
            br#"{"type":"run_session","repo":"a/b","repo":"evil/repo","branch":"main","prompt":"ok"}"#,
            br#"{"type":"promote","operation_id":"op-1","operation_id":"op-2"}"#,
            br#"{"type":"run_session","repo":"a/b","branch":"main","prompt":"ok","approvals":[{"key_id":"k1","key_id":"k2","signature_hex":"aa"}]}"#,
        ];
        for payload in duplicate_cases {
            assert!(
                decode_ipc_request(payload).is_err(),
                "chave duplicada em IPC deve falhar fechado: {}",
                String::from_utf8_lossy(payload)
            );
        }
        assert!(
            parse_strict_json_str::<SafetyPlaneTraceContext>(
                r#"{"traceparent":"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01","traceparent":"00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"}"#
            )
            .is_err(),
            "chave duplicada em SafetyPlaneTraceContext deve falhar fechado"
        );
    }
}
