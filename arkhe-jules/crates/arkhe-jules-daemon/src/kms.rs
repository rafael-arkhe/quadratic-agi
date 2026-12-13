use arkhe_jules_worker::{SignedDigest, WorkerSigner, WorkerSignerError};
use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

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

/// External HTTP/TLS KMS/HSM client implementing `WorkerSigner`.
/// Fails closed if the KMS endpoint is unreachable or returns malformed key/signature material.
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
        let raw_endpoint = endpoint.into();
        let trimmed = raw_endpoint.trim().trim_end_matches('/');
        let parsed = reqwest::Url::parse(trimmed).map_err(|e| {
            WorkerSignerError::BackendUnreachable(format!("invalid KMS endpoint URL: {e}"))
        })?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            return Err(WorkerSignerError::BackendUnreachable(format!(
                "KMS endpoint must use https:// (got '{}')",
                parsed.scheme()
            )));
        }
        Self::build(trimmed.to_string(), key_version.into(), bearer_token)
    }

    /// Test-only constructor allowing plaintext HTTP exclusively for local loopback mock servers.
    #[cfg(test)]
    pub fn new_loopback_for_test(
        endpoint: impl Into<String>,
        key_version: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, WorkerSignerError> {
        let raw_endpoint = endpoint.into();
        let trimmed = raw_endpoint.trim().trim_end_matches('/');
        let parsed = reqwest::Url::parse(trimmed).map_err(|e| {
            WorkerSignerError::BackendUnreachable(format!("invalid KMS endpoint URL: {e}"))
        })?;
        let is_loopback = matches!(
            parsed.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
        );
        if parsed.scheme() != "http" || !is_loopback {
            return Err(WorkerSignerError::BackendUnreachable(
                "test loopback constructor requires http:// on a loopback host".into(),
            ));
        }
        Self::build(trimmed.to_string(), key_version.into(), bearer_token)
    }

    fn build(
        endpoint: String,
        key_version: String,
        bearer_token: Option<String>,
    ) -> Result<Self, WorkerSignerError> {
        let http = Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| WorkerSignerError::BackendUnreachable(e.to_string()))?;
        Ok(Self {
            http,
            endpoint,
            key_version,
            bearer_token,
        })
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(token) = &self.bearer_token {
            req.bearer_auth(token)
        } else {
            req
        }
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

        if resp.key_version != self.key_version {
            return Err(WorkerSignerError::SigningFailed(format!(
                "KMS response key_version '{}' does not match configured '{}'",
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn new_rejects_plaintext_http_and_accepts_https() {
        let err = HttpKmsSigner::new("http://kms.example.internal", "v1", None);
        assert!(matches!(err, Err(WorkerSignerError::BackendUnreachable(_))));

        let err_loopback = HttpKmsSigner::new("http://127.0.0.1:8080", "v1", None);
        assert!(matches!(
            err_loopback,
            Err(WorkerSignerError::BackendUnreachable(_))
        ));

        let ok = HttpKmsSigner::new("https://kms.example.internal/", "v1", None);
        assert!(ok.is_ok());
    }

    async fn spawn_mock_kms_server(response_body: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    response_body.len(),
                    response_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn sign_digest_rejects_mismatched_key_version_and_accepts_matching() {
        let fake_sig = hex::encode([0xabu8; 64]);

        let mismatched_url = spawn_mock_kms_server(
            serde_json::json!({
                "signature_hex": fake_sig,
                "key_version": "v2-unexpected",
            })
            .to_string(),
        )
        .await;
        let signer = HttpKmsSigner::new_loopback_for_test(mismatched_url, "v1", None).unwrap();
        let err = signer.sign_digest(b"digest-bytes").await;
        assert!(
            matches!(err, Err(WorkerSignerError::SigningFailed(ref msg)) if msg.contains("v2-unexpected")),
            "expected SigningFailed on key_version mismatch, got {err:?}"
        );

        let matching_url = spawn_mock_kms_server(
            serde_json::json!({
                "signature_hex": fake_sig,
                "key_version": "v1",
            })
            .to_string(),
        )
        .await;
        let signer = HttpKmsSigner::new_loopback_for_test(matching_url, "v1", None).unwrap();
        let signed = signer.sign_digest(b"digest-bytes").await.unwrap();
        assert_eq!(signed.key_version, "v1");
        assert_eq!(signed.signature, vec![0xabu8; 64]);
    }
}
