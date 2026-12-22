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

/// Valida e sanitiza um valor W3C `tracestate` (ASCII imprimível, <= 512 bytes, sem CR/LF).
fn sanitize_w3c_tracestate(raw: Option<&str>) -> Option<String> {
    let raw = raw?;
    if raw.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return None;
    }
    let value = raw.trim();
    if value.is_empty() || value.len() > MAX_W3C_TRACESTATE_BYTES {
        return None;
    }
    if value.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
        return None;
    }
    Some(value.to_string())
}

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

        let mut builder = Client::builder()
            .timeout(Duration::from_secs(15))
            .https_only(true);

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

    /// Aplica cabeçalhos W3C `traceparent`/`tracestate` previamente sanitizados à requisição KMS.
    fn apply_trace_context(
        mut req: reqwest::RequestBuilder,
        trace_context: &HashMap<String, String>,
    ) -> reqwest::RequestBuilder {
        let Some(traceparent) =
            sanitize_w3c_traceparent(trace_context.get("traceparent").map(String::as_str))
        else {
            return req;
        };
        req = req.header("traceparent", traceparent);
        if let Some(tracestate) =
            sanitize_w3c_tracestate(trace_context.get("tracestate").map(String::as_str))
        {
            req = req.header("tracestate", tracestate);
        }
        req
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let req = if let Some(token) = &self.bearer_token {
            req.bearer_auth(token)
        } else {
            req
        };
        let trace_context = crate::telemetry::capture_context();
        Self::apply_trace_context(req, &trace_context)
    }

    #[cfg(test)]
    fn new_for_loopback_test(
        endpoint: impl Into<String>,
        key_version: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Self {
        let endpoint = endpoint.into();
        assert!(
            endpoint.starts_with("http://127.0.0.1:"),
            "construtor de teste aceita apenas loopback 127.0.0.1"
        );
        let http = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("client HTTP de teste deve inicializar");
        Self {
            http,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            key_version: key_version.into(),
            bearer_token,
        }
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
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?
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
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?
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
    fn apply_trace_context_sanitizes_malformed_w3c_headers() {
        let client = Client::new();
        let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        let mut valid_ctx = HashMap::new();
        valid_ctx.insert("traceparent".to_string(), valid_tp.to_string());
        valid_ctx.insert("tracestate".to_string(), "arkhe=kms-v1".to_string());
        let valid_req = HttpKmsSigner::apply_trace_context(
            client.get("https://kms.internal/v1/public-key"),
            &valid_ctx,
        )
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
            Some("arkhe=kms-v1")
        );

        for malformed in [
            "not-a-valid-traceparent",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Injected: 1",
        ] {
            let mut bad_ctx = HashMap::new();
            bad_ctx.insert("traceparent".to_string(), malformed.to_string());
            bad_ctx.insert(
                "tracestate".to_string(),
                "arkhe=should-not-leak".to_string(),
            );
            let req = HttpKmsSigner::apply_trace_context(
                client.get("https://kms.internal/v1/public-key"),
                &bad_ctx,
            )
            .build()
            .unwrap();
            assert!(
                req.headers().get("traceparent").is_none(),
                "traceparent malformado não pode ser enviado: {malformed:?}"
            );
            assert!(
                req.headers().get("tracestate").is_none(),
                "tracestate não pode ser enviado sem traceparent válido"
            );
        }

        // tracestate malformado (CRLF ou >512 bytes) deve ser descartado mantendo traceparent válido
        for bad_ts in ["arkhe=ok\r\nX-Evil: 1".to_string(), "a".repeat(513)] {
            let mut ctx = HashMap::new();
            ctx.insert("traceparent".to_string(), valid_tp.to_string());
            ctx.insert("tracestate".to_string(), bad_ts);
            let req = HttpKmsSigner::apply_trace_context(
                client.get("https://kms.internal/v1/public-key"),
                &ctx,
            )
            .build()
            .unwrap();
            assert_eq!(
                req.headers()
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok()),
                Some(valid_tp)
            );
            assert!(req.headers().get("tracestate").is_none());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn propagates_w3c_traceparent_on_verifying_key_and_sign_digest() {
        use ed25519_dalek::SigningKey;
        use opentelemetry::global;
        use opentelemetry::trace::TracerProvider as _;
        use opentelemetry_sdk::propagation::TraceContextPropagator;
        use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
        use std::sync::{Arc, Mutex};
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
            .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("kms-w3c-test")));
        let _sub_guard = tracing::subscriber::set_default(subscriber);

        let verifying_key_hex = hex::encode(
            SigningKey::from_bytes(&[7u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let verifying_key_hex_srv = verifying_key_hex.clone();
        let signature_hex = hex::encode([0x5Au8; 64]);

        #[derive(Debug, Clone)]
        struct CapturedKmsReq {
            request_line: String,
            traceparent: Option<String>,
            tracestate: Option<String>,
            authorization: Option<String>,
        }

        let captured: Arc<Mutex<Vec<CapturedKmsReq>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let raw = String::from_utf8_lossy(&buf);
                let mut lines = raw.split("\r\n");
                let request_line = lines.next().unwrap_or_default().to_string();
                let mut traceparent = None;
                let mut tracestate = None;
                let mut authorization = None;
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        match key.as_str() {
                            "traceparent" => traceparent = Some(val),
                            "tracestate" => tracestate = Some(val),
                            "authorization" => authorization = Some(val),
                            _ => {}
                        }
                    }
                }
                captured_srv.lock().unwrap().push(CapturedKmsReq {
                    request_line: request_line.clone(),
                    traceparent,
                    tracestate,
                    authorization,
                });

                let body = if request_line.starts_with("GET /v1/public-key") {
                    format!(r#"{{"verifying_key_hex":"{verifying_key_hex_srv}"}}"#)
                } else if request_line.starts_with("POST /v1/sign") {
                    format!(r#"{{"signature_hex":"{signature_hex}","key_version":"v1"}}"#)
                } else {
                    panic!("rota inesperada no servidor KMS loopback: {request_line}");
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });

        let signer = HttpKmsSigner::new_for_loopback_test(
            format!("http://{addr}"),
            "v1",
            Some("kms-test-token".to_string()),
        );

        let expected_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let mut incoming = HashMap::new();
        incoming.insert(
            "traceparent".to_string(),
            format!("00-{expected_trace_id}-00f067aa0ba902b7-01"),
        );
        incoming.insert("tracestate".to_string(), "arkhe=kms-loopback".to_string());

        let span = tracing::info_span!("kms.w3c.propagation.test");
        crate::telemetry::restore_parent(&span, &incoming);

        async {
            let vk = signer.verifying_key().await.unwrap();
            assert_eq!(hex::encode(vk.to_bytes()), verifying_key_hex);
            let signed = signer.sign_digest(b"arkhe-digest").await.unwrap();
            assert_eq!(signed.key_version, "v1");
            assert_eq!(signed.signature.len(), 64);
        }
        .instrument(span)
        .await;

        server_task.await.unwrap();

        let requests = captured.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0]
            .request_line
            .starts_with("GET /v1/public-key?key_version=v1"));
        assert!(requests[1].request_line.starts_with("POST /v1/sign"));
        for req in requests.iter() {
            assert_eq!(req.authorization.as_deref(), Some("Bearer kms-test-token"));
            let tp = req
                .traceparent
                .as_deref()
                .expect("cabeçalho W3C traceparent deve ser propagado ao KMS");
            assert_eq!(
                sanitize_w3c_traceparent(Some(tp)).as_deref(),
                Some(tp),
                "traceparent enviado ao KMS deve ser W3C válido: {tp}"
            );
            assert!(
                tp.starts_with(&format!("00-{expected_trace_id}-")),
                "trace_id deve corresponder ao span ativo; obtido: {tp}"
            );
            assert_eq!(req.tracestate.as_deref(), Some("arkhe=kms-loopback"));
        }
    }
}
