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

    fn sanitize_w3c_tracestate(raw: Option<&str>) -> Option<String> {
        let raw = raw?;
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_W3C_TRACESTATE_BYTES {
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
        let trace_context: HashMap<String, String> = HashMap::new();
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
}
