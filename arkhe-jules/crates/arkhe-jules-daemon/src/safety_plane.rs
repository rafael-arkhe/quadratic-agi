use arkhe_jules_core::{ContentHash, Timestamp, WorkIntent, WorkIntentType, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{
    targets_safety_plane_override, ContainmentGate, ContainmentRejection, IndependentSafetyPlane,
    SafetyClearance,
};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_SAFETY_PLANE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyPlaneRequest {
    pub operation_id: ContentHash,
    pub parameters_digest: ContentHash,
    pub intent_type: WorkIntentType,
    pub parameters_utf8: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyPlaneResponse {
    pub allowed: bool,
    pub rejection_code: Option<String>,
    pub reason: Option<String>,
}

/// Fail-closed Unix-socket IPC client for an out-of-process `IndependentSafetyPlane`.
#[derive(Debug, Clone)]
pub struct UnixSocketSafetyPlane {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UnixSocketSafetyPlane {
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

fn write_sync_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), String> {
    if payload.is_empty() || payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "invalid safety plane frame size: {}",
            payload.len()
        ));
    }
    let len = u32::try_from(payload.len()).map_err(|_| "frame length overflow".to_string())?;
    writer
        .write_all(&len.to_be_bytes())
        .map_err(|e| format!("failed to write frame length: {e}"))?;
    writer
        .write_all(payload)
        .map_err(|e| format!("failed to write frame payload: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("failed to flush safety plane socket: {e}"))?;
    Ok(())
}

fn read_sync_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| format!("failed to read safety plane response length: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(format!("invalid safety plane response frame size: {len}"));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| format!("failed to read safety plane response payload: {e}"))?;
    Ok(buf)
}

impl IndependentSafetyPlane for UnixSocketSafetyPlane {
    fn verify_safety_plane(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
    ) -> Result<SafetyClearance, ContainmentRejection> {
        if targets_safety_plane_override(intent) {
            return Err(ContainmentRejection::RejectedAuthorityViolation);
        }

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            ContainmentRejection::SafetyPlaneUnavailable(format!(
                "failed to connect to safety plane socket '{}': {e}",
                self.socket_path.display()
            ))
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| ContainmentRejection::SafetyPlaneUnavailable(e.to_string()))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| ContainmentRejection::SafetyPlaneUnavailable(e.to_string()))?;

        let req = SafetyPlaneRequest {
            operation_id: intent.operation_id(),
            parameters_digest: intent.parameters_digest(),
            intent_type: intent.intent_type.clone(),
            parameters_utf8: String::from_utf8_lossy(&intent.parameters).into_owned(),
        };
        let encoded = serde_json::to_vec(&req)
            .map_err(|e| ContainmentRejection::SafetyPlaneUnavailable(e.to_string()))?;
        write_sync_frame(&mut stream, &encoded)
            .map_err(ContainmentRejection::SafetyPlaneUnavailable)?;

        let raw_resp =
            read_sync_frame(&mut stream).map_err(ContainmentRejection::SafetyPlaneUnavailable)?;
        let resp: SafetyPlaneResponse = serde_json::from_slice(&raw_resp).map_err(|e| {
            ContainmentRejection::SafetyPlaneUnavailable(format!(
                "invalid safety plane response JSON: {e}"
            ))
        })?;

        if resp.allowed {
            let now = Timestamp::now();
            Ok(SafetyClearance {
                operation_id: intent.operation_id(),
                parameters_digest: intent.parameters_digest(),
                policy_digest: *policy_digest,
                model_weights_hash: ContentHash::ZERO,
                issued_at: now,
                expires_at: Timestamp::from_secs(now.0 + 60),
                signer_key_id: "unix-socket-safety-plane".to_string(),
                signature: vec![0u8; 64],
            })
        } else if resp.rejection_code.as_deref()
            == Some(ContainmentGate::REJECTED_AUTHORITY_VIOLATION)
        {
            Err(ContainmentRejection::RejectedAuthorityViolation)
        } else {
            Err(ContainmentRejection::SafetyPlaneUnavailable(
                resp.reason
                    .unwrap_or_else(|| "safety plane denied dispatch".to_string()),
            ))
        }
    }
}

/// Evaluates a single `SafetyPlaneRequest` over a Unix socket stream using the supplied
/// deterministic policy callback.
pub fn serve_safety_plane_connection<F>(mut stream: UnixStream, evaluator: F) -> Result<(), String>
where
    F: FnOnce(&SafetyPlaneRequest) -> SafetyPlaneResponse,
{
    let raw_req = read_sync_frame(&mut stream)?;
    let req: SafetyPlaneRequest =
        serde_json::from_slice(&raw_req).map_err(|e| format!("invalid request JSON: {e}"))?;
    let resp = evaluator(&req);
    let encoded = serde_json::to_vec(&resp).map_err(|e| format!("serialize response: {e}"))?;
    write_sync_frame(&mut stream, &encoded)?;
    Ok(())
}
