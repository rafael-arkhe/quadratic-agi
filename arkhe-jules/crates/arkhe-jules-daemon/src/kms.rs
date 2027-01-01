use arkhe_jules_core::{
    build_pqc_tls_client_config, hardened_http_client_builder, sanitize_w3c_traceparent,
    EgressPolicy, TlsPqcProfile,
};
use arkhe_jules_worker::{SignedDigest, WorkerSigner, WorkerSignerError};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use reqwest::{Client, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

const MAX_W3C_TRACESTATE_BYTES: usize = 512;
/// Limite máximo de bytes aceito em respostas HTTP do serviço KMS (512 KiB).
pub const MAX_KMS_RESPONSE_BYTES: usize = 512 * 1024;

/// Valida e normaliza a URL base do endpoint KMS.
///
/// Rejeita esquemas diferentes de `https://`, credenciais embutidas (`user:pass@`),
/// query/fragment e hosts proibidos pela [`EgressPolicy::strict`] (loopback, RFC1918,
/// CGNAT, link-local, ULA, unspecified, multicast/reservados e metadados em nuvem).
pub fn validate_kms_endpoint_url(endpoint: &str) -> Result<String, WorkerSignerError> {
    let trimmed = endpoint.trim();
    let parsed = Url::parse(trimmed).map_err(|e| {
        WorkerSignerError::BackendUnreachable(format!(
            "invalid KMS endpoint URL (must use https://): '{trimmed}': {e}"
        ))
    })?;

    if parsed.scheme() != "https" {
        return Err(WorkerSignerError::BackendUnreachable(format!(
            "KMS endpoint must use https:// (plaintext HTTP is forbidden): '{trimmed}'"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(WorkerSignerError::BackendUnreachable(
            "KMS endpoint URL must not contain embedded credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(WorkerSignerError::BackendUnreachable(
            "KMS endpoint URL must not contain query or fragment".into(),
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(WorkerSignerError::BackendUnreachable(format!(
            "KMS endpoint URL must contain a valid host: '{trimmed}'"
        )));
    };
    if EgressPolicy::strict().is_forbidden_host(host) {
        return Err(WorkerSignerError::BackendUnreachable(format!(
            "KMS endpoint host '{host}' is forbidden by strict egress policy"
        )));
    }

    Ok(parsed.as_str().trim_end_matches('/').to_string())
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
    /// Perfil TLS/mTLS pós-quântico (`X25519MLKEM768` híbrido por padrão, ou `PqcStrictX25519MlKem768Only`).
    pub pqc_profile: TlsPqcProfile,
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
            pqc_profile: TlsPqcProfile::HybridX25519MlKem768,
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
        hardened_http_client_builder(
            EgressPolicy::strict(),
            Duration::from_secs(5),
            Duration::from_secs(15),
        )
    }

    pub fn new_with_tls(
        endpoint: impl Into<String>,
        key_version: impl Into<String>,
        bearer_token: Option<String>,
        tls: KmsTlsConfig,
    ) -> Result<Self, WorkerSignerError> {
        let raw_endpoint = endpoint.into();
        let validated_endpoint = validate_kms_endpoint_url(&raw_endpoint)?;

        let key_version = key_version.into();
        if key_version.trim().is_empty() {
            return Err(WorkerSignerError::BackendUnreachable(
                "KMS key_version must be non-empty".into(),
            ));
        }

        let tls_config = build_pqc_tls_client_config(
            tls.pqc_profile,
            tls.ca_cert_pem.as_deref(),
            tls.client_identity_pem.as_deref(),
        )
        .map_err(|e| {
            WorkerSignerError::BackendUnreachable(format!(
                "invalid KMS TLS/mTLS PQC configuration: {e}"
            ))
        })?;

        let builder = Self::base_http_client_builder()
            .https_only(true)
            .use_preconfigured_tls(tls_config);

        let http = builder
            .build()
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;

        Ok(Self {
            http,
            endpoint: validated_endpoint,
            key_version,
            bearer_token,
        })
    }

    async fn read_bounded_json<T: DeserializeOwned>(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<T, String> {
        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err(format!(
                    "KMS response body exceeded maximum allowed size of {max_bytes} bytes"
                ));
            }
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!(
                    "KMS response body exceeded maximum allowed size of {max_bytes} bytes"
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&buf).map_err(|e| e.to_string())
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
        let raw_resp = self
            .apply_auth(self.http.get(url))
            .send()
            .await
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;
        if raw_resp.status().is_redirection() {
            return Err(WorkerSignerError::BackendUnreachable(format!(
                "endpoint KMS retornou redirecionamento HTTP inesperado: {}",
                raw_resp.status()
            )));
        }
        let ok_resp = raw_resp
            .error_for_status()
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;
        let resp: KmsPublicKeyResponse = Self::read_bounded_json(ok_resp, MAX_KMS_RESPONSE_BYTES)
            .await
            .map_err(WorkerSignerError::InvalidPublicKey)?;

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
        let raw_resp = self
            .apply_auth(self.http.post(url).json(&body))
            .send()
            .await
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;
        if raw_resp.status().is_redirection() {
            return Err(WorkerSignerError::SigningFailed(format!(
                "endpoint KMS retornou redirecionamento HTTP inesperado: {}",
                raw_resp.status()
            )));
        }
        let ok_resp = raw_resp
            .error_for_status()
            .map_err(|e| WorkerSignerError::SigningFailed(e.to_string()))?;
        let resp: KmsSignResponse = Self::read_bounded_json(ok_resp, MAX_KMS_RESPONSE_BYTES)
            .await
            .map_err(WorkerSignerError::InvalidSignature)?;

        self.verify_sign_response(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_PROXY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct ProxyEnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
    }

    impl ProxyEnvGuard {
        fn set_proxy(proxy_url: &str) -> Self {
            const KEYS: [&str; 8] = [
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ];
            let saved = KEYS
                .iter()
                .map(|&k| (k, std::env::var(k).ok()))
                .collect::<Vec<_>>();
            for k in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
                std::env::set_var(k, proxy_url);
            }
            for k in ["NO_PROXY", "no_proxy"] {
                std::env::remove_var(k);
            }
            Self { saved }
        }
    }

    impl Drop for ProxyEnvGuard {
        fn drop(&mut self) {
            for (k, val) in &self.saved {
                match val {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[tokio::test]
    async fn rejects_plaintext_http_endpoint() {
        use ed25519_dalek::SigningKey;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::Mutex;

        let err = match HttpKmsSigner::new("http://kms.internal:8443", "v1", None) {
            Ok(_) => panic!("plaintext http:// endpoint must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, WorkerSignerError::BackendUnreachable(_)));
        assert!(err.to_string().contains("https://"));

        // Faixas privadas RFC1918, CGNAT (100.64/10), ULA (fc00::/7) e IPv4-mapped IPv6.
        for forbidden_endpoint in [
            "https://10.0.0.1",
            "https://10.255.255.255:8443",
            "https://172.16.0.1:8443",
            "https://172.31.255.255:8443",
            "https://192.168.1.1:8443",
            "https://100.64.0.1:8443",
            "https://100.127.255.255:8443",
            "https://[fc00::1]:8443",
            "https://[fd12:3456:789a::1]:8443",
            "https://[::ffff:10.0.0.1]:8443",
            "https://[::ffff:172.16.0.1]:8443",
            "https://[::ffff:192.168.1.1]:8443",
            "https://[::ffff:100.64.0.1]:8443",
        ] {
            let err = match HttpKmsSigner::new(forbidden_endpoint, "v1", None) {
                Ok(_) => panic!(
                    "endpoint KMS em faixa privada/CGNAT/ULA deveria ser rejeitado: {forbidden_endpoint}"
                ),
                Err(err) => err,
            };
            assert!(
                matches!(err, WorkerSignerError::BackendUnreachable(_)),
                "erro inesperado para {forbidden_endpoint}: {err:?}"
            );
        }

        // Fronteiras públicas fora de RFC1918/CGNAT/ULA permanecem válidas.
        for allowed_endpoint in [
            "https://1.1.1.1:8443",
            "https://172.15.255.255:8443",
            "https://172.32.0.0:8443",
            "https://100.63.255.255:8443",
            "https://100.128.0.0:8443",
            "https://[fbff::1]:8443",
            "https://[fe00::1]:8443",
        ] {
            assert!(
                validate_kms_endpoint_url(allowed_endpoint).is_ok(),
                "endpoint KMS público de fronteira deveria ser aceito: {allowed_endpoint}"
            );
        }

        // Regressão .no_proxy(): proxy de ambiente não deve interceptar nem receber Authorization.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let leaked_proxy_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let server_proxy_hits = Arc::clone(&proxy_hits);
        let server_proxy_auth = Arc::clone(&leaked_proxy_auth);
        let proxy_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = proxy_listener.accept().await else {
                    break;
                };
                server_proxy_hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                for line in raw.split("\r\n").skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("authorization") {
                            server_proxy_auth.lock().await.push(v.trim().to_string());
                        }
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let verifying_key_hex = hex::encode(
            SigningKey::from_bytes(&[5u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let kms_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kms_addr = kms_listener.local_addr().unwrap();
        let server_vk_hex = verifying_key_hex.clone();
        let kms_handle = tokio::spawn(async move {
            let (mut stream, _) = kms_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let body = format!(r#"{{"verifying_key_hex":"{server_vk_hex}"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });

        let http = {
            let _lock = ENV_PROXY_LOCK.lock().unwrap();
            let _proxy_guard = ProxyEnvGuard::set_proxy(&format!("http://{proxy_addr}"));
            HttpKmsSigner::base_http_client_builder().build().unwrap()
        };
        let signer = HttpKmsSigner {
            http,
            endpoint: format!("http://{kms_addr}"),
            key_version: "v1".into(),
            bearer_token: Some("kms-proxy-secret".into()),
        };

        let vk = signer
            .verifying_key()
            .await
            .expect("HttpKmsSigner deve ignorar HTTP_PROXY/ALL_PROXY via .no_proxy()");
        assert_eq!(hex::encode(vk.to_bytes()), verifying_key_hex);

        kms_handle.await.unwrap();
        proxy_handle.abort();

        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "HttpKmsSigner não deve rotear requisições pelo proxy de ambiente"
        );
        assert!(
            leaked_proxy_auth.lock().await.is_empty(),
            "cabeçalho Authorization não deve vazar para proxy de ambiente"
        );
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
                pqc_profile: TlsPqcProfile::HybridX25519MlKem768,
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
                pqc_profile: TlsPqcProfile::HybridX25519MlKem768,
            },
        );
        assert!(matches!(
            bad_identity,
            Err(WorkerSignerError::BackendUnreachable(_))
        ));
    }

    #[test]
    fn kms_tls_config_supports_hybrid_and_pqc_strict_x25519mlkem768_profiles() {
        let default_tls = KmsTlsConfig::default();
        assert_eq!(default_tls.pqc_profile, TlsPqcProfile::HybridX25519MlKem768);
        HttpKmsSigner::new_with_tls("https://kms.internal:8443", "v1", None, default_tls)
            .expect("KMS com perfil TLS híbrido X25519MLKEM768 deve inicializar");

        let strict_tls = KmsTlsConfig {
            ca_cert_pem: None,
            client_identity_pem: None,
            pqc_profile: TlsPqcProfile::PqcStrictX25519MlKem768Only,
        };
        HttpKmsSigner::new_with_tls("https://kms.internal:8443", "v1", None, strict_tls)
            .expect("KMS com perfil TLS pqc_strict X25519MLKEM768 deve inicializar");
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

        // Regressão SSRF e credenciais embutidas no endpoint KMS.
        for bad_endpoint in [
            "https://169.254.169.254",
            "https://169.254.169.254/latest/meta-data",
            "https://[fe80::1]:8443",
            "https://0.0.0.0:8443",
            "https://[::]:8443",
            "https://metadata.google.internal",
            "https://user:pass@kms.internal:8443",
        ] {
            let err = match HttpKmsSigner::new(bad_endpoint, "v1", None) {
                Ok(_) => panic!("endpoint KMS inseguro deveria ser rejeitado: {bad_endpoint}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, WorkerSignerError::BackendUnreachable(_)),
                "erro inesperado para {bad_endpoint}: {err:?}"
            );
        }

        // Regressão HTTP 302: nunca seguir redirecionamento nem vazar Authorization.
        {
            use std::sync::{
                atomic::{AtomicBool, Ordering},
                Arc,
            };

            let leak_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let leak_addr = leak_listener.local_addr().unwrap();
            let leaked = Arc::new(AtomicBool::new(false));
            let leaked_flag = Arc::clone(&leaked);
            let leak_handle = tokio::spawn(async move {
                if let Ok((mut s, _)) = leak_listener.accept().await {
                    leaked_flag.store(true, Ordering::SeqCst);
                    let mut buf = vec![0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                }
            });

            let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let redirect_addr = redirect_listener.local_addr().unwrap();
            let redirect_handle = tokio::spawn(async move {
                let (mut s, _) = redirect_listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{leak_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });

            let redirect_signer = HttpKmsSigner {
                http: HttpKmsSigner::base_http_client_builder().build().unwrap(),
                endpoint: format!("http://127.0.0.1:{}", redirect_addr.port()),
                key_version: "v1".into(),
                bearer_token: Some("kms-secret-token".into()),
            };
            let err = redirect_signer.verifying_key().await.unwrap_err();
            assert!(
                matches!(
                    err,
                    WorkerSignerError::BackendUnreachable(_)
                        | WorkerSignerError::InvalidPublicKey(_)
                ),
                "redirecionamento 302 deveria falhar fechado: {err:?}"
            );
            redirect_handle.await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !leaked.load(Ordering::SeqCst),
                "redirecionamento HTTP 302 não pode contatar destino nem vazar Authorization"
            );
            leak_handle.abort();
        }

        // Regressão payload > MAX_KMS_RESPONSE_BYTES (512 KiB).
        {
            let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let big_addr = big_listener.local_addr().unwrap();
            let big_handle = tokio::spawn(async move {
                let (mut s, _) = big_listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                if s.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let prefix = format!(r#"{{"verifying_key_hex":"{verifying_key_hex}","pad":""#);
                if s.write_all(prefix.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = vec![b'A'; 16 * 1024];
                let mut sent = prefix.len();
                while sent <= MAX_KMS_RESPONSE_BYTES + 16 * 1024 {
                    if s.write_all(&chunk).await.is_err() {
                        return;
                    }
                    sent += chunk.len();
                }
                let _ = s.write_all(br#""}"#).await;
            });

            let big_signer = HttpKmsSigner {
                http: HttpKmsSigner::base_http_client_builder().build().unwrap(),
                endpoint: format!("http://127.0.0.1:{}", big_addr.port()),
                key_version: "v1".into(),
                bearer_token: Some("kms-test-token".into()),
            };
            let err = big_signer.verifying_key().await.unwrap_err();
            assert!(
                err.to_string().contains("maximum") || err.to_string().contains("524288"),
                "payload KMS acima de 512 KiB deveria ser rejeitado por limite de tamanho, obtido: {err}"
            );
            big_handle.abort();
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

    #[tokio::test]
    async fn rejects_rfc1918_dns_rebinding_and_ignores_env_proxy() {
        use arkhe_jules_core::{hardened_http_client_builder_with_resolver, SafeEgressResolver};
        use ed25519_dalek::SigningKey;
        use reqwest::dns::{Addrs, Name, Resolve, Resolving};
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        struct EnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
        }

        impl EnvGuard {
            fn set_proxy(proxy_url: &str) -> Self {
                let vars = [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                ];
                let saved = vars.iter().map(|&k| (k, std::env::var(k).ok())).collect();
                for key in [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                ] {
                    std::env::set_var(key, proxy_url);
                }
                std::env::remove_var("NO_PROXY");
                std::env::remove_var("no_proxy");
                Self { saved }
            }
        }

        impl Drop for EnvGuard {
            fn drop(&mut self) {
                for (key, value) in &self.saved {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }

        struct RebindingResolver {
            addrs: Vec<SocketAddr>,
        }

        impl Resolve for RebindingResolver {
            fn resolve(&self, _name: Name) -> Resolving {
                let addrs = self.addrs.clone();
                Box::pin(async move {
                    let iter: Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                })
            }
        }

        // 1. Validação estática rejeita RFC1918, CGNAT, ULA, IPv4-mapped e loopback.
        for bad_endpoint in [
            "https://10.0.0.1:8443",
            "https://172.16.0.1:8443",
            "https://192.168.1.1:8443",
            "https://100.64.0.1:8443",
            "https://[fd00::1]:8443",
            "https://[fd00:ec2::254]:8443",
            "https://[::ffff:10.0.0.1]:8443",
            "https://127.0.0.1:8443",
            "https://localhost:8443",
        ] {
            let err = match HttpKmsSigner::new(bad_endpoint, "v1", None) {
                Ok(_) => panic!("endpoint KMS proibido deveria ser rejeitado: {bad_endpoint}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, WorkerSignerError::BackendUnreachable(_)),
                "erro inesperado para {bad_endpoint}: {err:?}"
            );
        }

        // 2. DNS rebinding em tempo de resolução: lista mista público + RFC1918/IMDS falha fechado.
        for (label, addrs) in [
            (
                "rfc1918",
                vec![
                    SocketAddr::from(([93, 184, 216, 34], 443)),
                    SocketAddr::from(([10, 0, 0, 1], 443)),
                ],
            ),
            (
                "imds",
                vec![
                    SocketAddr::from(([1, 1, 1, 1], 443)),
                    SocketAddr::from(([169, 254, 169, 254], 443)),
                ],
            ),
        ] {
            let resolver = Arc::new(SafeEgressResolver::with_inner(
                EgressPolicy::strict(),
                Arc::new(RebindingResolver { addrs }),
            ));
            let http = hardened_http_client_builder_with_resolver(
                resolver,
                Duration::from_secs(5),
                Duration::from_secs(15),
            )
            .https_only(true)
            .build()
            .unwrap();
            let signer = HttpKmsSigner {
                http,
                endpoint: format!("https://kms-rebind-{label}.example"),
                key_version: "v1".into(),
                bearer_token: Some("kms-secret-token".into()),
            };
            let err = signer
                .verifying_key()
                .await
                .expect_err("DNS rebinding deve falhar fechado antes de abrir conexão");
            assert!(
                matches!(err, WorkerSignerError::BackendUnreachable(_)),
                "erro inesperado para DNS rebinding ({label}): {err:?}"
            );
        }

        // 3. O builder de produção rejeita resolução DNS para loopback (`localhost`) fail-closed.
        let localhost_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let localhost_port = localhost_listener.local_addr().unwrap().port();
        let localhost_hits = Arc::new(AtomicUsize::new(0));
        let localhost_hits_srv = Arc::clone(&localhost_hits);
        let localhost_handle = tokio::spawn(async move {
            if let Ok((mut s, _)) = localhost_listener.accept().await {
                localhost_hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            }
        });
        let localhost_signer = HttpKmsSigner {
            http: HttpKmsSigner::base_http_client_builder().build().unwrap(),
            endpoint: format!("http://localhost:{localhost_port}"),
            key_version: "v1".into(),
            bearer_token: Some("kms-secret-token".into()),
        };
        let localhost_err = localhost_signer.verifying_key().await.expect_err(
            "base_http_client_builder deve rejeitar resolução de localhost via SafeEgressResolver",
        );
        assert!(matches!(
            localhost_err,
            WorkerSignerError::BackendUnreachable(_)
        ));
        assert_eq!(
            localhost_hits.load(Ordering::SeqCst),
            0,
            "SafeEgressResolver não deve abrir conexão TCP quando o host é rejeitado"
        );
        localhost_handle.abort();

        // 4. Ignora HTTP_PROXY / HTTPS_PROXY / ALL_PROXY (`.no_proxy()`).
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_srv = Arc::clone(&proxy_hits);
        let proxy_handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = proxy_listener.accept().await {
                proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let verifying_key_hex = hex::encode(
            SigningKey::from_bytes(&[13u8; 32])
                .verifying_key()
                .to_bytes(),
        );
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let server_vk_hex = verifying_key_hex.clone();
        let target_handle = tokio::spawn(async move {
            let (mut s, _) = target_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let body = format!(r#"{{"verifying_key_hex":"{server_vk_hex}"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let http = {
            let _lock = ENV_PROXY_LOCK.lock().unwrap();
            let _env = EnvGuard::set_proxy(&format!("http://{proxy_addr}"));
            HttpKmsSigner::base_http_client_builder().build().unwrap()
        };

        let signer = HttpKmsSigner {
            http,
            endpoint: format!("http://127.0.0.1:{}", target_addr.port()),
            key_version: "v1".into(),
            bearer_token: Some("kms-secret-token".into()),
        };

        let vk = signer.verifying_key().await.expect(
            "cliente KMS com .no_proxy() deve ignorar HTTP_PROXY e alcançar o destino direto",
        );
        assert_eq!(hex::encode(vk.to_bytes()), verifying_key_hex);
        target_handle.await.unwrap();
        proxy_handle.abort();

        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "HttpKmsSigner não deve encaminhar requisições ou bearer_token para HTTP_PROXY/HTTPS_PROXY/ALL_PROXY"
        );
    }
}
