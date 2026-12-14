use crate::{
    AsyncSafetyPlane, SafetyPlaneSidecar, SidecarError, SidecarEvalRequest, SidecarEvalResponse,
};
use arkhe_jules_core::{ContentHash, WorkIntent, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{ContainmentRejection, SafetyClearance};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use async_trait::async_trait;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

pub const DEFAULT_SIDECAR_TIMEOUT: Duration = Duration::from_secs(2);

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
    let encoded =
        encode_json_line(msg).map_err(|e| SidecarError::Protocol(e.to_string()))?;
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

/// Runs the Unix domain socket accept loop for the out-of-process safety-plane sidecar
/// using canonical newline-delimited JSON framing (`arkhe-safety-protocol`).
pub async fn run_sidecar_unix_server(
    listener: UnixListener,
    sidecar: Arc<SafetyPlaneSidecar>,
) -> Result<(), SidecarError> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let sidecar = sidecar.clone();
        tokio::spawn(async move {
            let io_timeout = Duration::from_secs(5);
            let req_line = match read_json_line(&mut stream, MAX_IPC_FRAME_BYTES, io_timeout).await
            {
                Ok(l) => l,
                Err(_) => return,
            };
            let req: SidecarEvalRequest = match decode_json_line(&req_line) {
                Ok(r) => r,
                Err(_) => return,
            };
            let resp = tokio::task::spawn_blocking(move || {
                sidecar.evaluate(&req.intent, &req.policy_digest)
            })
            .await;
            if let Ok(resp) = resp {
                let _ = write_json_line(&mut stream, &resp, MAX_IPC_FRAME_BYTES, io_timeout).await;
            }
        });
    }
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
}
