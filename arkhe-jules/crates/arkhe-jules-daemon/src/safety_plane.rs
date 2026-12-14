use arkhe_jules_core::{ContentHash, WorkIntent, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{
    targets_safety_plane_override, ContainmentRejection, IndependentSafetyPlane, SafetyClearance,
};
use arkhe_jules_safety_sidecar::{SidecarEvalRequest, SidecarEvalResponse};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_SAFETY_PLANE_TIMEOUT: Duration = Duration::from_secs(2);

/// Fail-closed Unix-socket IPC client for an out-of-process `IndependentSafetyPlane`.
/// Speaks canonical newline-delimited JSON framing (`arkhe-safety-protocol`) over
/// `SidecarEvalRequest` / `SidecarEvalResponse` with strict timeouts and
/// `MAX_IPC_FRAME_BYTES` bounds.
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

fn write_sync_json_line<W: Write, T: serde::Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), String> {
    let encoded =
        encode_json_line(msg).map_err(|e| format!("failed to encode safety plane JSON: {e}"))?;
    if encoded.is_empty() || encoded.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!(
            "invalid safety plane frame size: {}",
            encoded.len()
        ));
    }
    writer
        .write_all(&encoded)
        .map_err(|e| format!("failed to write safety plane JSON line: {e}"))?;
    writer
        .flush()
        .map_err(|e| format!("failed to flush safety plane socket: {e}"))?;
    Ok(())
}

fn read_sync_json_line<R: Read>(reader: &mut R) -> Result<String, String> {
    let mut limited = BufReader::new(reader.take((MAX_IPC_FRAME_BYTES + 1) as u64));
    let mut line = String::new();
    let n = limited
        .read_line(&mut line)
        .map_err(|e| format!("failed to read safety plane JSON line: {e}"))?;
    if n == 0 || n > MAX_IPC_FRAME_BYTES {
        return Err(format!("invalid safety plane response frame size: {n}"));
    }
    Ok(line)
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

        let req = SidecarEvalRequest {
            intent: intent.clone(),
            policy_digest: *policy_digest,
        };
        write_sync_json_line(&mut stream, &req)
            .map_err(ContainmentRejection::SafetyPlaneUnavailable)?;

        let raw_resp = read_sync_json_line(&mut stream)
            .map_err(ContainmentRejection::SafetyPlaneUnavailable)?;
        let resp: SidecarEvalResponse = decode_json_line(&raw_resp).map_err(|e| {
            ContainmentRejection::SafetyPlaneUnavailable(format!(
                "invalid safety plane response JSON: {e}"
            ))
        })?;

        match resp {
            SidecarEvalResponse::Cleared(clearance) => Ok(clearance),
            SidecarEvalResponse::Rejected(_receipt) => {
                Err(ContainmentRejection::RejectedAuthorityViolation)
            }
        }
    }
}

/// Evaluates a single `SidecarEvalRequest` over a Unix socket stream using canonical
/// newline-delimited JSON framing and the supplied deterministic policy callback.
pub fn serve_safety_plane_connection<F>(mut stream: UnixStream, evaluator: F) -> Result<(), String>
where
    F: FnOnce(&SidecarEvalRequest) -> SidecarEvalResponse,
{
    let raw_req = read_sync_json_line(&mut stream)?;
    let req: SidecarEvalRequest =
        decode_json_line(&raw_req).map_err(|e| format!("invalid request JSON: {e}"))?;
    let resp = evaluator(&req);
    write_sync_json_line(&mut stream, &resp)?;
    Ok(())
}
