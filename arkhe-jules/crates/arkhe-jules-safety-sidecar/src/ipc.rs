use crate::{
    AsyncSafetyPlane, SafetyPlaneSidecar, SidecarError, SidecarEvalRequest, SidecarEvalResponse,
    DEFAULT_MAX_CONCURRENT_EVALS,
};
use arkhe_jules_core::{ContentHash, WorkIntent, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{ContainmentRejection, SafetyClearance};
use async_trait::async_trait;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

pub const DEFAULT_SIDECAR_TIMEOUT: Duration = Duration::from_secs(2);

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

/// Runs the Unix domain socket accept loop for the out-of-process safety-plane sidecar.
pub async fn run_sidecar_unix_server(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
) -> Result<(), SidecarError> {
    let eval_semaphore = Arc::new(Semaphore::new(DEFAULT_MAX_CONCURRENT_EVALS));
    run_sidecar_unix_server_with_semaphore(
        listener,
        sidecar,
        eval_semaphore,
        Duration::from_secs(5),
    )
    .await
}

pub(crate) async fn run_sidecar_unix_server_with_semaphore(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
    eval_semaphore: Arc<Semaphore>,
    io_timeout: Duration,
) -> Result<(), SidecarError> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let sidecar = sidecar.clone();
        let semaphore = eval_semaphore.clone();
        tokio::spawn(async move {
            let req_bytes = match read_frame(&mut stream, MAX_IPC_FRAME_BYTES, io_timeout).await {
                Ok(b) => b,
                Err(_) => return,
            };
            let req: SidecarEvalRequest = match serde_json::from_slice(&req_bytes) {
                Ok(r) => r,
                Err(_) => return,
            };
            let permit = match tokio::time::timeout(io_timeout, semaphore.acquire_owned()).await {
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
                .evaluate_blocking(req.intent, req.policy_digest)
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
        });
    }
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
