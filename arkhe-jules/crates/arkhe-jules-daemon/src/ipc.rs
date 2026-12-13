use crate::service::DaemonService;
use arkhe_jules_core::{DaemonRequest, DaemonResponse, MAX_IPC_FRAME_BYTES};
use std::collections::HashSet;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

const IPC_IO_TIMEOUT: Duration = Duration::from_secs(10);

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
        Ok(DaemonRequest::Health) => DaemonResponse::Health {
            ready: true,
            trust_root_digest: service.trust_root_digest(),
        },
        Ok(DaemonRequest::RunSession(req)) => service.handle_run_session(req).await,
        Err(err) => DaemonResponse::Error {
            code: "invalid_request".into(),
            message: format!("malformed IPC request JSON: {err}"),
        },
    };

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

/// Runs the Unix socket accept loop until the listener errors or task is cancelled.
pub async fn run_unix_server(
    listener: UnixListener,
    service: Arc<DaemonService>,
    auth: Arc<PeerAuthPolicy>,
) -> Result<(), IpcError> {
    loop {
        let (stream, _) = listener.accept().await?;
        let service = service.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            if let Err(err) = serve_connection(stream, service, auth, MAX_IPC_FRAME_BYTES).await {
                tracing::warn!(error = %err, "IPC connection failed");
            }
        });
    }
}
