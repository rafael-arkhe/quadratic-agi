use arkhe_jules_core::MAX_IPC_FRAME_BYTES;
pub use arkhe_jules_safety_sidecar::{
    AsyncSafetyPlane, SidecarEvalRequest, SidecarEvalResponse, UnixSafetyPlaneClient,
    DEFAULT_SIDECAR_TIMEOUT,
};
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

pub const DEFAULT_SAFETY_PLANE_TIMEOUT: Duration = DEFAULT_SIDECAR_TIMEOUT;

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

/// Evaluates a single `SidecarEvalRequest` over a Unix socket stream using canonical
/// newline-delimited JSON framing and the supplied deterministic policy callback.
/// Intended for synchronous mock servers in tests.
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
