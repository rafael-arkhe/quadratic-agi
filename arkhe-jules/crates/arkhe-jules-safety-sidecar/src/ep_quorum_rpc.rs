//! Cliente JSON-RPC fail-closed (sem dependências extras) para verificação on-chain `EP-QUORUM`
//! em `SafetyPlane.sol` (`ISafetyPlaneV4.verifyEpQuorumForTier(bytes32,uint8)`).
//!
//! Consumido opcionalmente pelo `SafetyPlaneSidecar` como ancoragem on-chain de quórum
//! multiparte (`2-HIGH` / `3-CRITICAL`, janela `approval_window` de 24h a 72h e `requires_order`).

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;
use thiserror::Error;

/// Limiar mínimo de aprovações distintas para risco `HIGH` (EP-QUORUM).
pub const EP_QUORUM_HIGH_THRESHOLD: u8 = 2;
/// Limiar mínimo de aprovações distintas para risco `CRITICAL` (EP-QUORUM).
pub const EP_QUORUM_CRITICAL_THRESHOLD: u8 = 3;
/// Janela mínima permitida de aprovação (`24 hours` em segundos).
pub const EP_QUORUM_MIN_WINDOW_SECS: u64 = 24 * 3_600;
/// Janela máxima permitida de aprovação (`72 hours` em segundos).
pub const EP_QUORUM_MAX_WINDOW_SECS: u64 = 72 * 3_600;

/// Seletor ABI canônico de `SafetyPlane.verifyEpQuorumForTier(bytes32,uint8)`.
pub const SEL_VERIFY_EP_QUORUM_FOR_TIER: [u8; 4] = [0xbb, 0x79, 0x1d, 0xb0];

/// `keccak256("APPROVED")` — idêntico a `ReasonCodes.APPROVED` em `arkhe-chain`.
pub const REASON_APPROVED: [u8; 32] = [
    0xe3, 0x21, 0x06, 0x9d, 0x1a, 0xc4, 0x1c, 0xdf, 0xb1, 0x42, 0x1f, 0xfa, 0x23, 0x1c, 0xd2, 0xdc,
    0x5e, 0x3a, 0x33, 0x47, 0x03, 0xa9, 0x98, 0xa5, 0xf8, 0x45, 0x66, 0xb6, 0xfb, 0xf3, 0xf7, 0xbd,
];
/// `keccak256("REJECTED_EP_QUORUM_NOT_FOUND")`
pub const REASON_EP_QUORUM_NOT_FOUND: [u8; 32] = [
    0x1b, 0x43, 0x54, 0xb8, 0x23, 0xe6, 0x35, 0x64, 0x20, 0xd9, 0x0a, 0xc9, 0xc9, 0xfd, 0xa6, 0xc6,
    0x72, 0x88, 0x2a, 0xaf, 0xd5, 0xe1, 0x09, 0x42, 0xbe, 0xf5, 0x00, 0x34, 0x9a, 0xd7, 0xf6, 0x49,
];
/// `keccak256("REJECTED_EP_QUORUM_REVOKED")`
pub const REASON_EP_QUORUM_REVOKED: [u8; 32] = [
    0x41, 0x24, 0xb5, 0x08, 0x43, 0x70, 0xf4, 0xd2, 0xe1, 0x59, 0xac, 0x9e, 0x0f, 0x07, 0x34, 0x46,
    0x84, 0x48, 0x29, 0xd4, 0xfe, 0x8e, 0x26, 0x83, 0x6a, 0x46, 0xd7, 0xa6, 0x4d, 0x3a, 0x14, 0x95,
];
/// `keccak256("REJECTED_EP_QUORUM_EXPIRED")`
pub const REASON_EP_QUORUM_EXPIRED: [u8; 32] = [
    0xef, 0x91, 0xc8, 0x3f, 0x87, 0xac, 0x3f, 0x68, 0xb1, 0xe7, 0x03, 0x37, 0x3e, 0x72, 0x53, 0x91,
    0x87, 0x82, 0x4e, 0xda, 0x9f, 0x86, 0x19, 0xdc, 0x2c, 0x4c, 0x14, 0x9f, 0x51, 0xca, 0x85, 0x02,
];
/// `keccak256("REJECTED_EP_QUORUM_INSUFFICIENT")`
pub const REASON_EP_QUORUM_INSUFFICIENT: [u8; 32] = [
    0x0f, 0x68, 0xf7, 0x89, 0x0d, 0x2e, 0x9d, 0x96, 0x5c, 0x1d, 0xc0, 0xf8, 0x05, 0x1f, 0x06, 0x53,
    0x90, 0xdf, 0x92, 0xab, 0x88, 0x7e, 0xab, 0xed, 0x77, 0x85, 0x30, 0xfc, 0x79, 0x64, 0xc3, 0xdf,
];
/// `keccak256("REJECTED_EP_QUORUM_OUT_OF_ORDER")`
pub const REASON_EP_QUORUM_OUT_OF_ORDER: [u8; 32] = [
    0xc3, 0xe3, 0xb9, 0xc1, 0x7c, 0x1c, 0x54, 0xca, 0x43, 0x30, 0x3c, 0xfe, 0x1c, 0xa8, 0x2c, 0x30,
    0xef, 0x18, 0xe0, 0x8f, 0xd2, 0x69, 0x0a, 0x14, 0xf0, 0xe6, 0x76, 0xfb, 0xcb, 0x1a, 0x5e, 0x2e,
];
/// `keccak256("REJECTED_EP_QUORUM_RISK_MISMATCH")`
pub const REASON_EP_QUORUM_RISK_MISMATCH: [u8; 32] = [
    0x32, 0xbd, 0xd5, 0x4d, 0x7d, 0xd9, 0x2d, 0x07, 0x2f, 0x21, 0xfc, 0x39, 0xc8, 0xf4, 0x6f, 0x04,
    0x94, 0xe1, 0x04, 0xa1, 0xb3, 0x68, 0x44, 0x47, 0xf3, 0x35, 0x40, 0xe5, 0x56, 0xef, 0x86, 0x7f,
];

/// Limite máximo de resposta HTTP do nó RPC (64 KiB) para proteção contra OOM/slowloris.
const MAX_RPC_RESPONSE_BYTES: usize = 64 * 1024;

/// Nível de risco EP-QUORUM alinhado a `ISafetyPlaneV4.EpQuorumRiskTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EpQuorumRiskTier {
    High = 1,
    Critical = 2,
}

impl EpQuorumRiskTier {
    pub const fn required_approvals(self) -> u8 {
        match self {
            Self::High => EP_QUORUM_HIGH_THRESHOLD,
            Self::Critical => EP_QUORUM_CRITICAL_THRESHOLD,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Resultado da verificação EP-QUORUM on-chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpQuorumVerdict {
    pub satisfied: bool,
    pub reason_code: [u8; 32],
    pub reason_name: &'static str,
}

#[derive(Debug, Error)]
pub enum EpQuorumRpcError {
    #[error("configuração EP-QUORUM RPC inválida: {0}")]
    InvalidConfig(String),
    #[error("falha de transporte RPC EP-QUORUM: {0}")]
    Transport(String),
    #[error("resposta HTTP/JSON-RPC EP-QUORUM inválida: {0}")]
    Protocol(String),
}

/// Abstração para verificação EP-QUORUM on-chain (implementada via JSON-RPC ou fake em testes).
pub trait EpQuorumVerifier: Send + Sync {
    fn verify_ep_quorum(
        &self,
        proposal_hash: [u8; 32],
        min_risk_tier: EpQuorumRiskTier,
    ) -> Result<EpQuorumVerdict, EpQuorumRpcError>;
}

/// Política de acionamento do verificador EP-QUORUM no sidecar off-chain.
#[derive(Debug, Clone)]
pub struct EpQuorumPolicy {
    /// Pontuação de risco mínima (bps) que exige quórum `HIGH` (2 aprovações).
    pub high_risk_min_bps: u32,
    /// Pontuação de risco mínima (bps) que exige quórum `CRITICAL` (3 aprovações).
    pub critical_risk_min_bps: u32,
}

impl Default for EpQuorumPolicy {
    fn default() -> Self {
        Self {
            high_risk_min_bps: 2_500,
            critical_risk_min_bps: 4_000,
        }
    }
}

impl EpQuorumPolicy {
    /// Classifica a pontuação de risco do classificador no nível EP-QUORUM exigido (`None` = dispensado).
    pub fn required_tier_for_score(&self, risk_score_bps: u32) -> Option<EpQuorumRiskTier> {
        if risk_score_bps >= self.critical_risk_min_bps {
            Some(EpQuorumRiskTier::Critical)
        } else if risk_score_bps >= self.high_risk_min_bps {
            Some(EpQuorumRiskTier::High)
        } else {
            None
        }
    }
}

/// Codifica calldata ABI canônico para `SafetyPlane.verifyEpQuorumForTier(bytes32,uint8)`.
pub fn encode_verify_ep_quorum_for_tier(
    proposal_hash: [u8; 32],
    min_risk_tier: EpQuorumRiskTier,
) -> [u8; 68] {
    let mut calldata = [0u8; 68];
    calldata[0..4].copy_from_slice(&SEL_VERIFY_EP_QUORUM_FOR_TIER);
    calldata[4..36].copy_from_slice(&proposal_hash);
    calldata[67] = min_risk_tier.as_u8();
    calldata
}

/// Decodifica o retorno ABI `(bool satisfied, bytes32 reasonCode)` de `verifyEpQuorumForTier` em modo fail-closed.
pub fn decode_verify_ep_quorum_return(raw_hex: &str) -> Result<EpQuorumVerdict, EpQuorumRpcError> {
    let cleaned = raw_hex
        .strip_prefix("0x")
        .or_else(|| raw_hex.strip_prefix("0X"))
        .unwrap_or(raw_hex);
    let bytes = hex::decode(cleaned)
        .map_err(|err| EpQuorumRpcError::Protocol(format!("hex inválido no retorno ABI: {err}")))?;
    if bytes.len() != 64 {
        return Err(EpQuorumRpcError::Protocol(format!(
            "retorno ABI esperado de 64 bytes, recebido {}",
            bytes.len()
        )));
    }
    if bytes[0..31].iter().any(|&b| b != 0) || (bytes[31] != 0 && bytes[31] != 1) {
        return Err(EpQuorumRpcError::Protocol(
            "palavra ABI booleana não canônica (fail-closed)".into(),
        ));
    }
    let satisfied_flag = bytes[31] == 1;
    let mut reason_code = [0u8; 32];
    reason_code.copy_from_slice(&bytes[32..64]);

    let reason_name = decode_ep_quorum_reason_name(&reason_code);
    // Fail-closed: `satisfied` só é verdadeiro quando o código de razão também é `APPROVED`.
    let satisfied = satisfied_flag && reason_code == REASON_APPROVED;
    Ok(EpQuorumVerdict {
        satisfied,
        reason_code,
        reason_name,
    })
}

pub fn decode_ep_quorum_reason_name(reason_code: &[u8; 32]) -> &'static str {
    match *reason_code {
        REASON_APPROVED => "APPROVED",
        REASON_EP_QUORUM_NOT_FOUND => "REJECTED_EP_QUORUM_NOT_FOUND",
        REASON_EP_QUORUM_REVOKED => "REJECTED_EP_QUORUM_REVOKED",
        REASON_EP_QUORUM_EXPIRED => "REJECTED_EP_QUORUM_EXPIRED",
        REASON_EP_QUORUM_INSUFFICIENT => "REJECTED_EP_QUORUM_INSUFFICIENT",
        REASON_EP_QUORUM_OUT_OF_ORDER => "REJECTED_EP_QUORUM_OUT_OF_ORDER",
        REASON_EP_QUORUM_RISK_MISMATCH => "REJECTED_EP_QUORUM_RISK_MISMATCH",
        _ => "REJECTED_UNKNOWN_REASON",
    }
}

/// Cliente JSON-RPC HTTP/1.1 direto para `SafetyPlane.verifyEpQuorumForTier(bytes32,uint8)`.
#[derive(Debug, Clone)]
pub struct JsonRpcEpQuorumClient {
    host: String,
    port: u16,
    path: String,
    safety_plane_address: String,
    timeout: Duration,
}

impl JsonRpcEpQuorumClient {
    /// Cria um cliente JSON-RPC para `http://<host>:<port><path>` apontando para `SafetyPlane.sol`.
    pub fn new(
        rpc_url: &str,
        safety_plane_address: &str,
        timeout: Duration,
    ) -> Result<Self, EpQuorumRpcError> {
        let stripped = rpc_url.strip_prefix("http://").ok_or_else(|| {
            EpQuorumRpcError::InvalidConfig(
                "rpc_url deve iniciar com 'http://' para transporte TCP direto".into(),
            )
        })?;
        let (authority, path) = match stripped.find('/') {
            Some(idx) => (&stripped[..idx], stripped[idx..].to_string()),
            None => (stripped, "/".to_string()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => {
                let port: u16 = p.parse().map_err(|_| {
                    EpQuorumRpcError::InvalidConfig(format!("porta inválida em rpc_url: {p}"))
                })?;
                (h.to_string(), port)
            }
            None => (authority.to_string(), 80),
        };
        if host.is_empty() {
            return Err(EpQuorumRpcError::InvalidConfig("host RPC vazio".into()));
        }
        let addr_hex = safety_plane_address
            .strip_prefix("0x")
            .or_else(|| safety_plane_address.strip_prefix("0X"))
            .ok_or_else(|| {
                EpQuorumRpcError::InvalidConfig("safety_plane_address deve iniciar com 0x".into())
            })?;
        if addr_hex.len() != 40 || !addr_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(EpQuorumRpcError::InvalidConfig(
                "safety_plane_address deve ter 40 dígitos hexadecimais".into(),
            ));
        }

        Ok(Self {
            host,
            port,
            path,
            safety_plane_address: format!("0x{}", addr_hex.to_ascii_lowercase()),
            timeout,
        })
    }

    fn resolve_addr(&self) -> Result<SocketAddr, EpQuorumRpcError> {
        let mut addrs = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|err| EpQuorumRpcError::Transport(format!("falha DNS: {err}")))?;
        addrs
            .next()
            .ok_or_else(|| EpQuorumRpcError::Transport("nenhum endereço IP resolvido".into()))
    }
}

impl EpQuorumVerifier for JsonRpcEpQuorumClient {
    fn verify_ep_quorum(
        &self,
        proposal_hash: [u8; 32],
        min_risk_tier: EpQuorumRiskTier,
    ) -> Result<EpQuorumVerdict, EpQuorumRpcError> {
        let calldata = encode_verify_ep_quorum_for_tier(proposal_hash, min_risk_tier);
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [
                {
                    "to": self.safety_plane_address,
                    "data": format!("0x{}", hex::encode(calldata)),
                },
                "latest"
            ]
        })
        .to_string();

        let addr = self.resolve_addr()?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)
            .map_err(|err| EpQuorumRpcError::Transport(format!("connect falhou: {err}")))?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|err| EpQuorumRpcError::Transport(err.to_string()))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|err| EpQuorumRpcError::Transport(err.to_string()))?;

        let request = format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.path,
            self.host,
            self.port,
            body.len(),
            body
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|err| EpQuorumRpcError::Transport(format!("write falhou: {err}")))?;
        stream
            .flush()
            .map_err(|err| EpQuorumRpcError::Transport(format!("flush falhou: {err}")))?;

        let mut raw = Vec::new();
        stream
            .take((MAX_RPC_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|err| EpQuorumRpcError::Transport(format!("read falhou: {err}")))?;
        if raw.len() > MAX_RPC_RESPONSE_BYTES {
            return Err(EpQuorumRpcError::Protocol(
                "resposta HTTP RPC excedeu limite de 64 KiB".into(),
            ));
        }

        let response_str = String::from_utf8(raw)
            .map_err(|err| EpQuorumRpcError::Protocol(format!("UTF-8 inválido: {err}")))?;
        let (headers, resp_body) = response_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| EpQuorumRpcError::Protocol("separador HTTP ausente".into()))?;
        let status_line = headers.lines().next().unwrap_or("");
        if !status_line.contains(" 200 ") {
            return Err(EpQuorumRpcError::Protocol(format!(
                "status HTTP não-200: {status_line}"
            )));
        }

        let json_payload = if headers
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked_body(resp_body)?
        } else {
            resp_body.to_string()
        };

        let parsed: Value = serde_json::from_str(&json_payload)
            .map_err(|err| EpQuorumRpcError::Protocol(format!("JSON-RPC inválido: {err}")))?;
        if let Some(rpc_err) = parsed.get("error") {
            return Err(EpQuorumRpcError::Protocol(format!(
                "erro JSON-RPC retornado pelo nó: {rpc_err}"
            )));
        }
        let result_hex = parsed
            .get("result")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                EpQuorumRpcError::Protocol("campo 'result' ausente na resposta JSON-RPC".into())
            })?;
        decode_verify_ep_quorum_return(result_hex)
    }
}

fn decode_chunked_body(body: &str) -> Result<String, EpQuorumRpcError> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, after_size) = rest
            .split_once("\r\n")
            .ok_or_else(|| EpQuorumRpcError::Protocol("chunk HTTP malformado".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            EpQuorumRpcError::Protocol(format!("tamanho de chunk inválido: {size_hex}"))
        })?;
        if size == 0 {
            break;
        }
        if after_size.len() < size + 2 {
            return Err(EpQuorumRpcError::Protocol("chunk HTTP truncado".into()));
        }
        out.push_str(&after_size[..size]);
        rest = &after_size[size + 2..];
    }
    Ok(out)
}
