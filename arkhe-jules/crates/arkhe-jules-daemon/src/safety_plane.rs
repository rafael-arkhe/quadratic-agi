use arkhe_jules_core::MAX_IPC_FRAME_BYTES;
pub use arkhe_jules_safety_sidecar::{
    AsyncSafetyPlane, SidecarEvalRequest, SidecarEvalResponse, UnixSafetyPlaneClient,
    DEFAULT_SIDECAR_TIMEOUT,
};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub const DEFAULT_SAFETY_PLANE_TIMEOUT: Duration = DEFAULT_SIDECAR_TIMEOUT;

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

/// Evaluates a single `SidecarEvalRequest` over a Unix socket stream using the supplied
/// deterministic policy callback. Intended for synchronous mock servers in tests.
pub fn serve_safety_plane_connection<F>(mut stream: UnixStream, evaluator: F) -> Result<(), String>
where
    F: FnOnce(&SidecarEvalRequest) -> SidecarEvalResponse,
{
    let raw_req = read_sync_frame(&mut stream)?;
    let req: SidecarEvalRequest =
        serde_json::from_slice(&raw_req).map_err(|e| format!("invalid request JSON: {e}"))?;
    let resp = evaluator(&req);
    let encoded = serde_json::to_vec(&resp).map_err(|e| format!("serialize response: {e}"))?;
    write_sync_frame(&mut stream, &encoded)?;
    Ok(())
}
