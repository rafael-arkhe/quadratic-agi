use crate::hash::ContentHash;
use crate::wer::WorkerExecutionRecord;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use thiserror::Error;

/// Maximum allowed IPC message frame size in bytes (64 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 64 * 1024;

/// Default restricted Unix domain socket path for `arkhe-jules-daemon`.
pub const DEFAULT_DAEMON_SOCKET_PATH: &str = "/run/arkhe-jules/daemon.sock";

/// Variável de ambiente para configurar o endereço loopback de métricas Prometheus do `arkhe-jules-daemon`.
pub const ARKHE_JULES_METRICS_BIND_ENV: &str = "ARKHE_JULES_METRICS_BIND";

/// Variável de ambiente para configurar o endereço loopback de métricas Prometheus do `arkhe-jules-safety-sidecar`.
pub const ARKHE_SAFETY_SIDECAR_METRICS_BIND_ENV: &str = "ARKHE_SAFETY_SIDECAR_METRICS_BIND";

/// Lista completa de variáveis de ambiente OTLP validadas fail-closed para preservar CG-7
/// (zero egress externo) no `arkhe-jules-safety-sidecar`.
pub const SIDECAR_OTLP_ENDPOINT_ENV_VARS: [&str; 4] = [
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
];

/// Comprimento máximo permitido para cabeçalhos W3C `traceparent` propagados via IPC local.
pub const MAX_W3C_TRACEPARENT_BYTES: usize = 512;

/// Erro fail-closed ao validar configuração de bind loopback para exposição de `/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LoopbackBindError {
    #[error("FAIL_CLOSED: endereço de métricas inválido '{raw}': {reason}")]
    InvalidAddress { raw: String, reason: String },
    #[error(
        "FAIL_CLOSED: endereço de métricas '{addr}' não é loopback (CG-7 exige 127.0.0.1 ou [::1])"
    )]
    NonLoopbackAddress { addr: SocketAddr },
}

/// Erro fail-closed ao validar endpoint OTLP loopback sob o invariante CG-7 (zero egress externo).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LoopbackOtlpEndpointError {
    #[error("FAIL_CLOSED: endpoint OTLP inválido '{raw}': {reason} (CG-7)")]
    InvalidEndpoint { raw: String, reason: String },
    #[error(
        "FAIL_CLOSED: host '{host}' em endpoint OTLP '{raw}' não é loopback (CG-7 exige localhost, 127.0.0.0/8 ou [::1])"
    )]
    NonLoopbackHost { raw: String, host: String },
}

/// Endpoint OTLP validado fail-closed como exclusivamente loopback (`localhost`, `127.0.0.0/8` ou `[::1]`)
/// com scheme explícito (`http://` ou `https://`), garantindo o invariante CG-7 (zero egress externo).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackOtlpEndpoint {
    raw: String,
    host: String,
    port: Option<u16>,
}

impl LoopbackOtlpEndpoint {
    /// Valida e constrói um `LoopbackOtlpEndpoint` rejeitando schemes ausentes/inválidos,
    /// caracteres de controle, whitespace interno, userinfo (`@`), backslash (`\`) e hosts não-loopback.
    pub fn parse(raw: &str) -> Result<Self, LoopbackOtlpEndpointError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                raw: trimmed.to_string(),
                reason: "endpoint vazio".to_string(),
            });
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                raw: trimmed.to_string(),
                reason: "contém caractere de controle ou whitespace interno".to_string(),
            });
        }
        if trimmed.contains('@') {
            return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                raw: trimmed.to_string(),
                reason: "userinfo ('@') é proibido em endpoint OTLP".to_string(),
            });
        }
        if trimmed.contains('\\') {
            return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                raw: trimmed.to_string(),
                reason: "backslash ('\\') é proibido em endpoint OTLP".to_string(),
            });
        }

        let rest = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
            &trimmed[7..]
        } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
            &trimmed[8..]
        } else {
            return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                raw: trimmed.to_string(),
                reason: "scheme explícito obrigatório ('http://' ou 'https://')".to_string(),
            });
        };

        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                raw: trimmed.to_string(),
                reason: "autoridade ausente".to_string(),
            });
        }

        let parse_port = |port_str: &str| -> Result<u16, LoopbackOtlpEndpointError> {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                    raw: trimmed.to_string(),
                    reason: format!("porta inválida '{port_str}'"),
                });
            }
            port_str
                .parse::<u16>()
                .map_err(|_| LoopbackOtlpEndpointError::InvalidEndpoint {
                    raw: trimmed.to_string(),
                    reason: format!("porta fora do intervalo u16 '{port_str}'"),
                })
        };

        let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
            let Some(close_idx) = after_open.find(']') else {
                return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                    raw: trimmed.to_string(),
                    reason: "literal IPv6 sem ']' de fechamento".to_string(),
                });
            };
            let host_str = &after_open[..close_idx];
            let after_close = &after_open[close_idx + 1..];
            let port = if after_close.is_empty() {
                None
            } else if let Some(port_str) = after_close.strip_prefix(':') {
                Some(parse_port(port_str)?)
            } else {
                return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                    raw: trimmed.to_string(),
                    reason: format!("sufixo inválido após literal IPv6: '{after_close}'"),
                });
            };
            let ipv6 = host_str.parse::<Ipv6Addr>().map_err(|_| {
                LoopbackOtlpEndpointError::InvalidEndpoint {
                    raw: trimmed.to_string(),
                    reason: format!("endereço IPv6 inválido '{host_str}'"),
                }
            })?;
            if !ipv6.is_loopback() {
                return Err(LoopbackOtlpEndpointError::NonLoopbackHost {
                    raw: trimmed.to_string(),
                    host: host_str.to_string(),
                });
            }
            (ipv6.to_string(), port)
        } else {
            if authority.contains('[') || authority.contains(']') {
                return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                    raw: trimmed.to_string(),
                    reason: "colchetes inválidos na autoridade".to_string(),
                });
            }
            let (host_str, port) = match authority.split_once(':') {
                Some((h, p)) => {
                    if p.contains(':') {
                        return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                            raw: trimmed.to_string(),
                            reason: "múltiplos ':' na autoridade (use colchetes para IPv6)"
                                .to_string(),
                        });
                    }
                    (h, Some(parse_port(p)?))
                }
                None => (authority, None),
            };
            if host_str.is_empty() {
                return Err(LoopbackOtlpEndpointError::InvalidEndpoint {
                    raw: trimmed.to_string(),
                    reason: "host ausente".to_string(),
                });
            }
            if host_str.eq_ignore_ascii_case("localhost") {
                ("localhost".to_string(), port)
            } else if let Ok(ip) = host_str.parse::<IpAddr>() {
                if !ip.is_loopback() {
                    return Err(LoopbackOtlpEndpointError::NonLoopbackHost {
                        raw: trimmed.to_string(),
                        host: host_str.to_string(),
                    });
                }
                (ip.to_string(), port)
            } else {
                return Err(LoopbackOtlpEndpointError::NonLoopbackHost {
                    raw: trimmed.to_string(),
                    host: host_str.to_string(),
                });
            }
        };

        Ok(Self {
            raw: trimmed.to_string(),
            host,
            port,
        })
    }

    /// Retorna o endpoint OTLP normalizado (sem whitespace externo).
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Retorna o host loopback validado (`localhost`, IPv4 loopback ou `::1`).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Retorna a porta TCP opcional validada.
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

/// Endereço de bind validado fail-closed como exclusivamente loopback (`127.0.0.1` ou `::1`),
/// garantindo o invariante CG-7 (sem exposição em interfaces externas nem `0.0.0.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoopbackMetricsBind(SocketAddr);

impl LoopbackMetricsBind {
    /// Valida e constrói um `LoopbackMetricsBind` rejeitando endereços inválidos ou não-loopback.
    pub fn parse(raw: &str) -> Result<Self, LoopbackBindError> {
        let trimmed = raw.trim();
        let addr =
            trimmed
                .parse::<SocketAddr>()
                .map_err(|err| LoopbackBindError::InvalidAddress {
                    raw: trimmed.to_string(),
                    reason: err.to_string(),
                })?;
        if !addr.ip().is_loopback() {
            return Err(LoopbackBindError::NonLoopbackAddress { addr });
        }
        Ok(Self(addr))
    }

    /// Resolve a configuração opcional de bind loopback a partir de flag CLI ou variável de ambiente.
    /// Retorna `Ok(None)` quando ambos estiverem ausentes/vazios e falha fechado para endereços não-loopback.
    pub fn resolve(
        cli_arg: Option<&str>,
        env_var: &str,
    ) -> Result<Option<Self>, LoopbackBindError> {
        let raw = cli_arg
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var(env_var)
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        match raw {
            Some(val) => Self::parse(&val).map(Some),
            None => Ok(None),
        }
    }

    /// Retorna o `SocketAddr` loopback validado.
    pub fn addr(&self) -> SocketAddr {
        self.0
    }
}

/// Contexto W3C opcional propagado no envelope IPC de avaliação do plano de segurança.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetyPlaneTraceContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Valida e sanitiza um valor W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>` com IDs não-nulos).
/// Retorna `None` para entradas ausentes, excessivas ou malformadas, evitando injeção de cabeçalhos/logs.
pub fn sanitize_w3c_traceparent(raw: Option<&str>) -> Option<String> {
    let value = raw?.trim();
    if value.is_empty() || value.len() > MAX_W3C_TRACEPARENT_BYTES {
        return None;
    }
    let mut parts = value.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let is_lower_hex = |s: &str, expected_len: usize| {
        s.len() == expected_len
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if !is_lower_hex(version, 2)
        || version == "ff"
        || !is_lower_hex(trace_id, 32)
        || trace_id.bytes().all(|b| b == b'0')
        || !is_lower_hex(parent_id, 16)
        || parent_id.bytes().all(|b| b == b'0')
        || !is_lower_hex(flags, 2)
    {
        return None;
    }
    Some(value.to_string())
}

/// Approval attestation submitted by an untrusted CLI caller.
/// Note: Public keys are NEVER accepted from callers; the daemon resolves
/// `key_id` exclusively against its verified `TrustRootManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalSubmission {
    pub key_id: String,
    pub signature_hex: String,
}

/// Session execution request sent from the thin CLI to `arkhe-jules-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSessionRequest {
    pub repo: String,
    pub branch: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub approvals: Vec<ApprovalSubmission>,
}

/// Request to promote an `AwaitingReview` operation to `Completed` using verified approver signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteRequest {
    pub operation_id: String,
    #[serde(default)]
    pub approvals: Vec<ApprovalSubmission>,
}

/// Outcome for a single journal entry processed during `DaemonRequest::Reconcile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReconcileOutcome {
    AwaitingReview {
        operation_id: String,
        session_name: String,
    },
    Completed {
        operation_id: String,
        session_name: String,
    },
    Failed {
        operation_id: String,
        session_name: String,
        reason: String,
    },
    StillRunning {
        operation_id: String,
        session_name: String,
        state: String,
    },
    RequiresOperatorResolution {
        operation_id: String,
        reason: String,
    },
}

/// Top-level IPC request envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonRequest {
    RunSession(RunSessionRequest),
    Reconcile,
    Promote(PromoteRequest),
    /// Consulta estruturada de prontidão e liveness do daemon.
    Health,
    /// Recuperação explícita de `JournalRecoveryState::HoldOnFault` com quarentena atômica de linhas `InFlight`.
    ReconcileJournalHold,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyIpcPayload {}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum DaemonRequestWire {
    RunSession(RunSessionRequest),
    Reconcile(EmptyIpcPayload),
    Promote(PromoteRequest),
    Health(EmptyIpcPayload),
    ReconcileJournalHold(EmptyIpcPayload),
}

impl<'de> Deserialize<'de> for DaemonRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match DaemonRequestWire::deserialize(deserializer)? {
            DaemonRequestWire::RunSession(req) => Ok(Self::RunSession(req)),
            DaemonRequestWire::Reconcile(_) => Ok(Self::Reconcile),
            DaemonRequestWire::Promote(req) => Ok(Self::Promote(req)),
            DaemonRequestWire::Health(_) => Ok(Self::Health),
            DaemonRequestWire::ReconcileJournalHold(_) => Ok(Self::ReconcileJournalHold),
        }
    }
}

/// Structured daemon readiness and journal status returned for `DaemonRequest::Health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub ready: bool,
    pub shutting_down: bool,
    pub journal_mode: String,
    pub trust_root_digest: ContentHash,
    pub active_requests: usize,
    pub pending_reconciliation_count: usize,
    pub health: arkhe_health::ipc::HealthIpcResponse,
}

/// Verified execution result returned by `arkhe-jules-daemon`, including
/// KMS key version and trust root digest for independent offline auditing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSessionResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<ContentHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<ContentHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_status: Option<String>,
    pub review_decision: String,
    pub record: serde_json::Value,
    pub wer: WorkerExecutionRecord,
    pub mmr_root: ContentHash,
    pub kms_key_version: String,
    pub trust_root_digest: ContentHash,
    #[serde(default)]
    pub promoted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotion_approval_hash: Option<ContentHash>,
}

/// Top-level IPC response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DaemonResponse {
    Ok(Box<RunSessionResult>),
    Reconciled { outcomes: Vec<ReconcileOutcome> },
    Health(HealthStatus),
    Error { code: String, message: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_metrics_bind_accepts_loopback_and_rejects_external_fail_closed() {
        let v4 = LoopbackMetricsBind::parse("127.0.0.1:9108").expect("IPv4 loopback válido");
        assert_eq!(v4.addr().to_string(), "127.0.0.1:9108");

        let v4_ephemeral = LoopbackMetricsBind::parse("127.0.0.1:0").expect("porta efêmera válida");
        assert_eq!(v4_ephemeral.addr().port(), 0);

        let v6 = LoopbackMetricsBind::parse("[::1]:9108").expect("IPv6 loopback válido");
        assert!(v6.addr().ip().is_loopback());

        for bad in [
            "0.0.0.0:9108",
            "192.168.1.50:9108",
            "[::]:9108",
            "10.0.0.1:9108",
        ] {
            let err = LoopbackMetricsBind::parse(bad)
                .expect_err("endereço não-loopback deve falhar fechado (CG-7)");
            assert!(
                err.to_string().contains("FAIL_CLOSED"),
                "erro deve conter FAIL_CLOSED: {err}"
            );
            assert!(matches!(err, LoopbackBindError::NonLoopbackAddress { .. }));
        }

        let invalid = LoopbackMetricsBind::parse("nao-e-endereco").unwrap_err();
        assert!(matches!(invalid, LoopbackBindError::InvalidAddress { .. }));
    }

    #[test]
    fn loopback_otlp_endpoint_accepts_strict_loopback_and_rejects_bypasses_fail_closed() {
        let valid_cases = [
            ("http://localhost:4318/v1/traces", "localhost", Some(4318)),
            ("https://LOCALHOST/v1/metrics", "localhost", None),
            ("http://127.0.0.1:4318/v1/traces", "127.0.0.1", Some(4318)),
            ("http://127.0.1.1:4318/v1/logs", "127.0.1.1", Some(4318)),
            ("http://[::1]:4318/v1/traces", "::1", Some(4318)),
            ("https://[::1]", "::1", None),
        ];
        for (raw, expected_host, expected_port) in valid_cases {
            let parsed = LoopbackOtlpEndpoint::parse(raw)
                .unwrap_or_else(|err| panic!("endpoint loopback válido '{raw}' falhou: {err}"));
            assert_eq!(parsed.as_str(), raw);
            assert_eq!(parsed.host(), expected_host);
            assert_eq!(parsed.port(), expected_port);
        }

        let bypass_cases = [
            "https://evil.example.com/v1/metrics",
            "https://evil.example.com/v1/logs",
            "http://localhost:80@evil.example.com:4318/v1/traces",
            "http://[::1]@evil.example.com:4318",
            "http://127.0.0.1.evil.example.com:4318",
            r"http://localhost\@evil.example.com:4318",
            r"http://localhost\evil.example.com:4318",
            "localhost:4318",
            "127.0.0.1:4318",
            "//127.0.0.1:4318/v1/traces",
            "ftp://127.0.0.1:4318",
            "http://0.0.0.0:4318",
            "http://[::]:4318",
            "http://[::ffff:127.0.0.1]:4318",
            "http://[::1]evil.example.com:4318",
            "http://127.0.0.1:99999/v1/traces",
            "http://127.0.0.1:+4318/v1/traces",
            "http://127.0.0.1:4318/v1/traces\r\nX-Injected: 1",
            "http://127.0.0.1:4318/v1/traces extra",
            "",
        ];
        for bad in bypass_cases {
            let err = LoopbackOtlpEndpoint::parse(bad).expect_err(&format!(
                "endpoint inválido/bypass '{bad}' deve falhar fechado"
            ));
            assert!(
                err.to_string().contains("FAIL_CLOSED"),
                "erro deve conter FAIL_CLOSED para '{bad}': {err}"
            );
        }
    }

    #[test]
    fn sanitize_w3c_traceparent_accepts_valid_and_rejects_malformed() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        assert_eq!(
            sanitize_w3c_traceparent(Some(valid)).as_deref(),
            Some(valid)
        );
        assert_eq!(sanitize_w3c_traceparent(None), None);
        assert_eq!(sanitize_w3c_traceparent(Some("")), None);
        assert_eq!(
            sanitize_w3c_traceparent(Some(
                "00-00000000000000000000000000000000-00f067aa0ba902b7-01"
            )),
            None
        );
        assert_eq!(
            sanitize_w3c_traceparent(Some(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"
            )),
            None
        );
        assert_eq!(
            sanitize_w3c_traceparent(Some(
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Injected: 1"
            )),
            None
        );
    }

    #[test]
    fn daemon_request_reconcile_journal_hold_serializes_with_snake_case_tag() {
        let json = serde_json::to_string(&DaemonRequest::ReconcileJournalHold).unwrap();
        assert_eq!(json, r#"{"type":"reconcile_journal_hold"}"#);
        let parsed: DaemonRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, DaemonRequest::ReconcileJournalHold);
    }
}
