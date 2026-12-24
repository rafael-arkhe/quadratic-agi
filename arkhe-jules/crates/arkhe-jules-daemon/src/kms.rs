use arkhe_jules_core::sanitize_w3c_traceparent;
use arkhe_jules_worker::{SignedDigest, WorkerSigner, WorkerSignerError};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use reqwest::{Certificate, Client, Identity};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

const MAX_W3C_TRACESTATE_BYTES: usize = 512;

#[derive(Debug, Serialize)]
struct KmsSignRequest<'a> {
    key_version: &'a str,
    digest_hex: String,
}

#[derive(Debug, Deserialize)]
struct KmsSignResponse {
    signature_hex: String,
    key_version: String,
}

#[derive(Debug, Deserialize)]
struct KmsPublicKeyResponse {
    verifying_key_hex: String,
}

/// TLS and mTLS client authentication configuration for `HttpKmsSigner`.
#[derive(Debug, Clone, Default)]
pub struct KmsTlsConfig {
    /// Optional PEM-encoded CA certificate to pin for the KMS server (disables system roots when set).
    pub ca_cert_pem: Option<Vec<u8>>,
    /// Optional PEM-encoded mTLS client identity (client certificate chain + private key).
    pub client_identity_pem: Option<Vec<u8>>,
}

impl KmsTlsConfig {
    /// Loads optional pinned CA certificate and mTLS client certificate/key PEM files from disk.
    /// Fails closed if only one of `client_cert_path` / `client_key_path` is provided or if any file cannot be read.
    pub fn from_files(
        ca_cert_path: Option<&Path>,
        client_cert_path: Option<&Path>,
        client_key_path: Option<&Path>,
    ) -> Result<Self, WorkerSignerError> {
        let ca_cert_pem = match ca_cert_path {
            Some(path) => Some(std::fs::read(path).map_err(|e| {
                WorkerSignerError::BackendUnreachable(format!(
                    "failed to read KMS CA certificate '{}': {e}",
                    path.display()
                ))
            })?),
            None => None,
        };

        let client_identity_pem = match (client_cert_path, client_key_path) {
            (Some(cert_path), Some(key_path)) => {
                let mut combined = std::fs::read(cert_path).map_err(|e| {
                    WorkerSignerError::BackendUnreachable(format!(
                        "failed to read KMS client certificate '{}': {e}",
                        cert_path.display()
                    ))
                })?;
                if !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                let key_bytes = std::fs::read(key_path).map_err(|e| {
                    WorkerSignerError::BackendUnreachable(format!(
                        "failed to read KMS client key '{}': {e}",
                        key_path.display()
                    ))
                })?;
                combined.extend_from_slice(&key_bytes);
                Some(combined)
            }
            (None, None) => None,
            _ => {
                return Err(WorkerSignerError::BackendUnreachable(
                    "both KMS client certificate and client private key must be provided for mTLS"
                        .into(),
                ));
            }
        };

        Ok(Self {
            ca_cert_pem,
            client_identity_pem,
        })
    }
}

/// External HTTPS/mTLS KMS/HSM client implementing `WorkerSigner`.
/// Fails closed on plaintext `http://` URLs, invalid mTLS certificates, unreachable KMS endpoints,
/// or mismatched `key_version` responses.
pub struct HttpKmsSigner {
    http: Client,
    endpoint: String,
    key_version: String,
    bearer_token: Option<String>,
}

impl HttpKmsSigner {
    pub fn new(
        endpoint: impl Into<String>,
        key_version: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, WorkerSignerError> {
        Self::new_with_tls(endpoint, key_version, bearer_token, KmsTlsConfig::default())
    }

    fn base_http_client_builder() -> reqwest::ClientBuilder {
        Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
    }

    pub fn new_with_tls(
        endpoint: impl Into<String>,
        key_version: impl Into<String>,
        bearer_token: Option<String>,
        tls: KmsTlsConfig,
    ) -> Result<Self, WorkerSignerError> {
        let raw_endpoint = endpoint.into();
        let trimmed = raw_endpoint.trim().trim_end_matches('/');
        if !trimmed.starts_with("https://") || trimmed.len() <= "https://".len() {
            return Err(WorkerSignerError::BackendUnreachable(format!(
                "KMS endpoint must use https:// (plaintext HTTP is forbidden): '{trimmed}'"
            )));
        }

        let key_version = key_version.into();
        if key_version.trim().is_empty() {
            return Err(WorkerSignerError::BackendUnreachable(
                "KMS key_version must be non-empty".into(),
            ));
        }

        let mut builder = Self::base_http_client_builder().https_only(true);

        if let Some(ca_pem) = tls.ca_cert_pem {
            let certs = Certificate::from_pem_bundle(&ca_pem).map_err(|e| {
                WorkerSignerError::BackendUnreachable(format!(
                    "invalid KMS pinned CA certificate PEM: {e}"
                ))
            })?;
            if certs.is_empty() {
                return Err(WorkerSignerError::BackendUnreachable(
                    "invalid KMS pinned CA certificate PEM: no certificates found".into(),
                ));
            }
            builder = builder.tls_built_in_root_certs(false);
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        if let Some(identity_pem) = tls.client_identity_pem {
            let identity = Identity::from_pem(&identity_pem).map_err(|e| {
                WorkerSignerError::BackendUnreachable(format!(
                    "invalid KMS mTLS client identity PEM: {e}"
                ))
            })?;
            builder = builder.identity(identity);
        }

        let http = builder
            .build()
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;

        Ok(Self {
            http,
            endpoint: trimmed.to_string(),
            key_version,
            bearer_token,
        })
    }

    fn sanitize_w3c_tracestate(raw: Option<&str>) -> Option<String> {
        let raw = raw?;
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_W3C_TRACESTATE_BYTES {
            return None;
        }
        if trimmed.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
            return None;
        }
        Some(trimmed.to_string())
    }

    /// Aplica cabeçalhos W3C `traceparent` e `tracestate` sanitizados a uma requisição HTTP de saída.
    fn apply_w3c_trace_headers(
        req: reqwest::RequestBuilder,
        context: &HashMap<String, String>,
    ) -> reqwest::RequestBuilder {
        let Some(raw_tp) = context.get("traceparent").map(String::as_str) else {
            return req;
        };
        if raw_tp.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return req;
        }
        let Some(traceparent) = sanitize_w3c_traceparent(Some(raw_tp)) else {
            return req;
        };
        let req = req.header("traceparent", traceparent);
        if let Some(tracestate) =
            Self::sanitize_w3c_tracestate(context.get("tracestate").map(String::as_str))
        {
            req.header("tracestate", tracestate)
        } else {
            req
        }
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let req = if let Some(token) = &self.bearer_token {
            req.bearer_auth(token)
        } else {
            req
        };
        let trace_context = crate::telemetry::capture_context();
        Self::apply_w3c_trace_headers(req, &trace_context)
    }

    fn verify_sign_response(
        &self,
        resp: KmsSignResponse,
    ) -> Result<SignedDigest, WorkerSignerError> {
        if resp.key_version != self.key_version {
            return Err(WorkerSignerError::SigningFailed(format!(
                "KMS response key_version '{}' does not match pinned key_version '{}'",
                resp.key_version, self.key_version
            )));
        }

        let signature = hex::decode(&resp.signature_hex)
            .map_err(|e| WorkerSignerError::InvalidSignature(e.to_string()))?;
        if signature.len() != 64 {
            return Err(WorkerSignerError::InvalidSignature(format!(
                "expected 64-byte signature, got {} bytes",
                signature.len()
            )));
        }

        Ok(SignedDigest {
            signature,
            key_version: resp.key_version,
        })
    }
}

#[async_trait]
impl WorkerSigner for HttpKmsSigner {
    fn key_version(&self) -> &str {
        &self.key_version
    }

    async fn verifying_key(&self) -> Result<VerifyingKey, WorkerSignerError> {
        let url = format!(
            "{}/v1/public-key?key_version={}",
            self.endpoint, self.key_version
        );
        let resp = self
            .apply_auth(self.http.get(url))
            .send()
            .await
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;
        if resp.status().is_redirection() {
            return Err(WorkerSignerError::BackendUnreachable(format!(
                "endpoint KMS retornou redirecionamento HTTP inesperado: {}",
                resp.status()
            )));
        }
        let resp = resp
            .error_for_status()
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?
            .json::<KmsPublicKeyResponse>()
            .await
            .map_err(|e| WorkerSignerError::InvalidPublicKey(e.to_string()))?;

        let bytes = hex::decode(&resp.verifying_key_hex)
            .map_err(|e| WorkerSignerError::InvalidPublicKey(e.to_string()))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
            WorkerSignerError::InvalidPublicKey(format!(
                "expected 32-byte verifying key, got {} bytes",
                v.len()
            ))
        })?;
        VerifyingKey::from_bytes(&arr)
            .map_err(|e| WorkerSignerError::InvalidPublicKey(e.to_string()))
    }

    async fn sign_digest(&self, digest: &[u8]) -> Result<SignedDigest, WorkerSignerError> {
        let url = format!("{}/v1/sign", self.endpoint);
        let body = KmsSignRequest {
            key_version: &self.key_version,
            digest_hex: hex::encode(digest),
        };
        let resp = self
            .apply_auth(self.http.post(url).json(&body))
            .send()
            .await
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;
        if resp.status().is_redirection() {
            return Err(WorkerSignerError::SigningFailed(format!(
                "endpoint KMS retornou redirecionamento HTTP inesperado: {}",
                resp.status()
            )));
        }
        let resp = resp
            .error_for_status()
            .map_err(|e| WorkerSignerError::SigningFailed(e.to_string()))?
            .json::<KmsSignResponse>()
            .await
            .map_err(|e| WorkerSignerError::InvalidSignature(e.to_string()))?;

        self.verify_sign_response(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plaintext_http_endpoint() {
        let err = match HttpKmsSigner::new("http://kms.internal:8443", "v1", None) {
            Ok(_) => panic!("plaintext http:// endpoint must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, WorkerSignerError::BackendUnreachable(_)));
        assert!(err.to_string().contains("https://"));
    }

    #[test]
    fn rejects_invalid_ca_and_mtls_client_identity_pems() {
        let bad_ca = HttpKmsSigner::new_with_tls(
            "https://kms.internal:8443",
            "v1",
            None,
            KmsTlsConfig {
                ca_cert_pem: Some(b"not-a-valid-ca-pem".to_vec()),
                client_identity_pem: None,
            },
        );
        assert!(matches!(
            bad_ca,
            Err(WorkerSignerError::BackendUnreachable(_))
        ));

        let bad_identity = HttpKmsSigner::new_with_tls(
            "https://kms.internal:8443",
            "v1",
            None,
            KmsTlsConfig {
                ca_cert_pem: None,
                client_identity_pem: Some(b"not-a-valid-client-identity".to_vec()),
            },
        );
        assert!(matches!(
            bad_identity,
            Err(WorkerSignerError::BackendUnreachable(_))
        ));
    }

    #[test]
    fn rejects_mismatched_key_version_in_sign_response() {
        let signer = HttpKmsSigner::new("https://kms.internal:8443", "v1", None).unwrap();
        let valid_sig_hex = hex::encode([0xABu8; 64]);

        let err = signer
            .verify_sign_response(KmsSignResponse {
                signature_hex: valid_sig_hex.clone(),
                key_version: "v2".into(),
            })
            .unwrap_err();
        assert!(matches!(err, WorkerSignerError::SigningFailed(_)));
        assert!(err
            .to_string()
            .contains("does not match pinned key_version"));

        let ok = signer
            .verify_sign_response(KmsSignResponse {
                signature_hex: valid_sig_hex,
                key_version: "v1".into(),
            })
            .unwrap();
        assert_eq!(ok.key_version, "v1");
        assert_eq!(ok.signature.len(), 64);
    }

    #[test]
    fn apply_w3c_trace_headers_drops_malformed_traceparent_and_tracestate() {
        let client = Client::new();
        let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        let mut valid_ctx = HashMap::new();
        valid_ctx.insert("traceparent".to_string(), valid_tp.to_string());
        valid_ctx.insert("tracestate".to_string(), "arkhe=kms".to_string());
        let valid_req =
            HttpKmsSigner::apply_w3c_trace_headers(client.get("https://kms.internal"), &valid_ctx)
                .build()
                .unwrap();
        assert_eq!(
            valid_req
                .headers()
                .get("traceparent")
                .and_then(|v| v.to_str().ok()),
            Some(valid_tp)
        );
        assert_eq!(
            valid_req
                .headers()
                .get("tracestate")
                .and_then(|v| v.to_str().ok()),
            Some("arkhe=kms")
        );

        for bad_tp in [
            "not-a-traceparent",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Injected: 1",
        ] {
            let mut bad_ctx = HashMap::new();
            bad_ctx.insert("traceparent".to_string(), bad_tp.to_string());
            bad_ctx.insert("tracestate".to_string(), "arkhe=kms".to_string());
            let req = HttpKmsSigner::apply_w3c_trace_headers(
                client.get("https://kms.internal"),
                &bad_ctx,
            )
            .build()
            .unwrap();
            assert!(
                req.headers().get("traceparent").is_none(),
                "traceparent malformado não deve ser propagado: {bad_tp:?}"
            );
            assert!(
                req.headers().get("tracestate").is_none(),
                "tracestate não deve ser propagado sem traceparent válido"
            );
        }

        for bad_ts in ["arkhe=ok\r\nX-Evil: 1".to_string(), "a".repeat(513)] {
            let mut bad_ts_ctx = HashMap::new();
            bad_ts_ctx.insert("traceparent".to_string(), valid_tp.to_string());
            bad_ts_ctx.insert("tracestate".to_string(), bad_ts);
            let req_bad_ts = HttpKmsSigner::apply_w3c_trace_headers(
                client.get("https://kms.internal"),
                &bad_ts_ctx,
            )
            .build()
            .unwrap();
            assert_eq!(
                req_bad_ts
                    .headers()
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok()),
                Some(valid_tp)
            );
            assert!(req_bad_ts.headers().get("tracestate").is_none());
        }
    }

    #[tokio::test]
    async fn propagates_w3c_traceparent_on_verifying_key_and_sign_digest() {
        use ed25519_dalek::SigningKey;
        use opentelemetry::{global, trace::TracerProvider};
        use opentelemetry_sdk::{
            propagation::TraceContextPropagator,
            trace::{InMemorySpanExporter, SdkTracerProvider},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tracing::Instrument;
        use tracing_subscriber::layer::SubscriberExt;

        global::set_text_map_propagator(TraceContextPropagator::new());
        let exporter = InMemorySpanExporter::default();
        let provider = SdkTracerProvider::builder()
            .with_simple_exporter(exporter)
            .build();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("kms-trace-test")));

        let verifying_key_hex = hex::encode(
            SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let signature_hex = hex::encode([0xCDu8; 64]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_vk_hex = verifying_key_hex.clone();
        let server_sig_hex = signature_hex.clone();
        let server_handle = tokio::spawn(async move {
            let mut captured: Vec<(String, HashMap<String, String>)> = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let mut read_len = 0usize;
                loop {
                    let n = stream.read(&mut buf[read_len..]).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    read_len += n;
                    if let Some(header_end) =
                        buf[..read_len].windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                        let content_len = headers_str
                            .lines()
                            .skip(1)
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if read_len >= header_end + 4 + content_len {
                            break;
                        }
                    }
                }
                let raw_req = String::from_utf8_lossy(&buf[..read_len]);
                let mut lines = raw_req.split("\r\n");
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let body = if request_line.starts_with("GET /v1/public-key") {
                    format!(r#"{{"verifying_key_hex":"{server_vk_hex}"}}"#)
                } else {
                    format!(r#"{{"signature_hex":"{server_sig_hex}","key_version":"v1"}}"#)
                };
                captured.push((request_line, headers));
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
            captured
        });

        let signer = HttpKmsSigner {
            http: Client::new(),
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            key_version: "v1".into(),
            bearer_token: Some("kms-test-token".into()),
        };

        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let _default_guard = tracing::subscriber::set_default(subscriber);
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), "arkhe=kms".to_string());
        let span = tracing::info_span!("kms.sign.rpc");
        crate::telemetry::restore_parent(&span, &incoming);

        async {
            let vk = signer.verifying_key().await.unwrap();
            assert_eq!(hex::encode(vk.to_bytes()), verifying_key_hex);
            let signed = signer.sign_digest(&[0x42u8; 32]).await.unwrap();
            assert_eq!(signed.key_version, "v1");
            assert_eq!(signed.signature.len(), 64);
        }
        .instrument(span)
        .await;

        let captured = server_handle.await.unwrap();
        assert_eq!(captured.len(), 2);
        assert!(captured[0]
            .0
            .starts_with("GET /v1/public-key?key_version=v1 "));
        assert!(captured[1].0.starts_with("POST /v1/sign "));

        for (req_line, headers) in &captured {
            assert_eq!(
                headers.get("authorization").map(String::as_str),
                Some("Bearer kms-test-token"),
                "Authorization ausente em {req_line}"
            );
            let tp = headers
                .get("traceparent")
                .unwrap_or_else(|| panic!("cabeçalho W3C traceparent ausente em {req_line}"));
            assert_eq!(
                sanitize_w3c_traceparent(Some(tp)).as_deref(),
                Some(tp.as_str()),
                "traceparent inválido propagado em {req_line}: {tp}"
            );
            assert!(
                tp.starts_with(&format!("00-{expected_trace_id}-")),
                "trace_id divergente em {req_line}: {tp}"
            );
            assert_eq!(
                headers.get("tracestate").map(String::as_str),
                Some("arkhe=kms"),
                "tracestate divergente em {req_line}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_http_302_redirect_without_forwarding_authorization() {
        use ed25519_dalek::SigningKey;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        let verifying_key_hex = hex::encode(
            SigningKey::from_bytes(&[9u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let signature_hex = hex::encode([0xEFu8; 64]);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stolen_hits = Arc::new(AtomicUsize::new(0));
        let leaked_auth_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let server_stolen_hits = Arc::clone(&stolen_hits);
        let server_leaked_auth = Arc::clone(&leaked_auth_headers);
        let server_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw_req = String::from_utf8_lossy(&buf[..n]);
                let mut lines = raw_req.split("\r\n");
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut headers = HashMap::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }

                if request_line.starts_with("GET /stolen")
                    || request_line.starts_with("POST /stolen")
                {
                    server_stolen_hits.fetch_add(1, Ordering::SeqCst);
                    if let Some(auth) = headers.get("authorization") {
                        server_leaked_auth.lock().await.push(auth.clone());
                    }
                    let body = if request_line.contains("kind=sign") {
                        format!(r#"{{"signature_hex":"{signature_hex}","key_version":"v1"}}"#)
                    } else {
                        format!(r#"{{"verifying_key_hex":"{verifying_key_hex}"}}"#)
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                } else {
                    let kind = if request_line.starts_with("POST /v1/sign") {
                        "sign"
                    } else {
                        "vk"
                    };
                    let response = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/stolen?kind={kind}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        addr.port()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                }
            }
        });

        let signer = HttpKmsSigner {
            http: HttpKmsSigner::base_http_client_builder().build().unwrap(),
            endpoint: format!("http://127.0.0.1:{}", addr.port()),
            key_version: "v1".into(),
            bearer_token: Some("kms-secret-token".into()),
        };

        let vk_err = signer
            .verifying_key()
            .await
            .expect_err("HTTP 302 em verifying_key deve falhar fechado");
        assert!(
            matches!(vk_err, WorkerSignerError::BackendUnreachable(_)),
            "erro inesperado em verifying_key sob 302: {vk_err:?}"
        );

        let sign_err = signer
            .sign_digest(&[0x42u8; 32])
            .await
            .expect_err("HTTP 302 em sign_digest deve falhar fechado");
        assert!(
            matches!(sign_err, WorkerSignerError::SigningFailed(_)),
            "erro inesperado em sign_digest sob 302: {sign_err:?}"
        );

        server_handle.abort();

        assert_eq!(
            stolen_hits.load(Ordering::SeqCst),
            0,
            "cliente KMS não deve seguir redirecionamento HTTP 302"
        );
        assert!(
            leaked_auth_headers.lock().await.is_empty(),
            "cabeçalho Authorization não deve ser encaminhado em redirecionamento HTTP 302"
        );
    }
}
