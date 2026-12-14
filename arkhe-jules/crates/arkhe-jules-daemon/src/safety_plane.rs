use arkhe_jules_core::{ContentHash, WorkIntent, MAX_IPC_FRAME_BYTES};
use arkhe_jules_kernel::{
    targets_safety_plane_override, ContainmentRejection, IndependentSafetyPlane, SafetyClearance,
};
use arkhe_jules_safety_sidecar::{SidecarEvalRequest, SidecarEvalResponse};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_SAFETY_PLANE_TIMEOUT: Duration = Duration::from_secs(2);

/// Variável de ambiente que aponta para o socket Unix do `arkhe-safety-gateway`
/// federado, responsável por validar o estado nominal ao vivo do
/// `arkhe-safety-daemon` antes de encaminhar requisições ao `SafetyPlaneSidecar`.
pub const SAFETY_GATEWAY_SOCKET_ENV: &str = "ARKHE_SAFETY_GATEWAY_SOCKET";

/// Timeout em milissegundos para chamadas ao `arkhe-safety-gateway`.
pub const SAFETY_GATEWAY_TIMEOUT_MS_ENV: &str = "ARKHE_SAFETY_GATEWAY_TIMEOUT_MS";

/// Cliente IPC Unix-socket fail-closed para um `IndependentSafetyPlane` fora de processo
/// (seja o `arkhe-safety-gateway` federado ou diretamente o `arkhe-jules-safety-sidecar`).
/// Fala o protocolo com prefixo de 4 bytes big-endian (`SidecarEvalRequest` / `SidecarEvalResponse`)
/// com timeouts estritos de leitura/escrita e limite `MAX_IPC_FRAME_BYTES`.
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

    /// Constrói o cliente a partir da variável `ARKHE_SAFETY_GATEWAY_SOCKET`
    /// (e opcionalmente `ARKHE_SAFETY_GATEWAY_TIMEOUT_MS`). Falha fechado se
    /// a variável estiver ausente ou vazia.
    pub fn from_gateway_env() -> Result<Self, String> {
        let raw_path = std::env::var(SAFETY_GATEWAY_SOCKET_ENV).map_err(|_| {
            format!("FAIL_CLOSED: variável de ambiente {SAFETY_GATEWAY_SOCKET_ENV} não configurada")
        })?;
        if raw_path.trim().is_empty() {
            return Err(format!(
                "FAIL_CLOSED: variável de ambiente {SAFETY_GATEWAY_SOCKET_ENV} está vazia"
            ));
        }
        let timeout = std::env::var(SAFETY_GATEWAY_TIMEOUT_MS_ENV)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_SAFETY_PLANE_TIMEOUT);
        Ok(Self::new(raw_path, timeout))
    }

    /// Constrói o cliente preferindo `ARKHE_SAFETY_GATEWAY_SOCKET` quando definida
    /// e não vazia, ou usando `fallback_socket` caso contrário.
    pub fn from_gateway_env_or(fallback_socket: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self::from_gateway_env().unwrap_or_else(|_| Self::new(fallback_socket, timeout))
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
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

        let req = SidecarEvalRequest {
            intent: intent.clone(),
            policy_digest: *policy_digest,
        };
        let encoded = serde_json::to_vec(&req)
            .map_err(|e| ContainmentRejection::SafetyPlaneUnavailable(e.to_string()))?;
        write_sync_frame(&mut stream, &encoded)
            .map_err(ContainmentRejection::SafetyPlaneUnavailable)?;

        let raw_resp =
            read_sync_frame(&mut stream).map_err(ContainmentRejection::SafetyPlaneUnavailable)?;
        let resp: SidecarEvalResponse = serde_json::from_slice(&raw_resp).map_err(|e| {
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

/// Evaluates a single `SidecarEvalRequest` over a Unix socket stream using the supplied
/// deterministic policy callback.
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
