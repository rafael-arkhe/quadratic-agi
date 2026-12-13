//! Remote mTLS + SPIFFE/SPIRE client for `EvidentialLogClient` (fail-closed).

use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::mmr::MmrConsistencyProof;
use crate::spiffe::{extract_spiffe_ids_from_cert_der, SpiffeIdentity};
use crate::types::{
    EvidentialError, EvidentialReceipt, EvidentialRecord, PinnedEnclaveTrust, RpcRequest,
    RpcResponse, SignedCheckpoint,
};

/// Append-only client trait used by operational runtimes (`ArkheKernel`,
/// `Executor`, `AgentOrchestrator`).
///
/// Timestamps are NEVER supplied by the untrusted operational host; they are
/// issued monotonically by the remote TEE enclave upon receipt.
#[allow(clippy::len_without_is_empty)]
pub trait EvidentialLogClient: Send + Sync {
    fn append(&self, payload: Vec<u8>) -> Result<EvidentialReceipt, EvidentialError>;
    fn len(&self) -> Result<usize, EvidentialError>;
    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError>;
    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError>;
    fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidentialError>;
    fn public_key_hex(&self) -> Result<String, EvidentialError>;
}

/// Client that always fails closed with [`EvidentialError::Unavailable`].
#[derive(Debug, Clone)]
pub struct FailClosedErrorClient {
    reason: String,
}

impl FailClosedErrorClient {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl EvidentialLogClient for FailClosedErrorClient {
    fn append(&self, _payload: Vec<u8>) -> Result<EvidentialReceipt, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn len(&self) -> Result<usize, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn consistency_proof(
        &self,
        _first_size: u64,
        _second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
    fn public_key_hex(&self) -> Result<String, EvidentialError> {
        Err(EvidentialError::Unavailable(self.reason.clone()))
    }
}

/// Configuration for [`MtlsEvidentialLogClient`] authenticated with SPIFFE/SPIRE
/// workload certificates and pinned TEE enclave trust.
#[derive(Debug, Clone)]
pub struct MtlsClientConfig {
    pub endpoint: String,
    pub server_name: String,
    pub workload_spiffe_id: SpiffeIdentity,
    pub expected_server_spiffe_id: SpiffeIdentity,
    pub client_cert_pem: Vec<u8>,
    pub client_key_pem: Vec<u8>,
    pub ca_bundle_pem: Vec<u8>,
    pub pinned_trust: PinnedEnclaveTrust,
    pub connect_timeout: Duration,
    pub rpc_timeout: Duration,
}

/// Synchronous mTLS + SPIFFE/SPIRE client to the remote TEE evidential service.
///
/// Holds NO signing keys, NO WAL file handles, and verifies every returned
/// [`SignedCheckpoint`] against [`PinnedEnclaveTrust`] (hardware attestation +
/// pinned `ML-DSA-65` public key + remote witness quorum).
pub struct MtlsEvidentialLogClient {
    endpoint: String,
    server_name: ServerName<'static>,
    expected_server_spiffe_id: SpiffeIdentity,
    pinned_trust: PinnedEnclaveTrust,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    rpc_timeout: Duration,
}

impl MtlsEvidentialLogClient {
    pub fn new(cfg: MtlsClientConfig) -> Result<Self, EvidentialError> {
        let mut root_store = RootCertStore::empty();
        let mut ca_cursor = Cursor::new(&cfg.ca_bundle_pem);
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| EvidentialError::Crypto(format!("invalid CA bundle PEM: {e}")))?;
        if ca_certs.is_empty() {
            return Err(EvidentialError::Crypto(
                "CA bundle PEM contains no certificates".to_string(),
            ));
        }
        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|e| EvidentialError::Crypto(format!("failed to add CA cert: {e}")))?;
        }

        let mut cert_cursor = Cursor::new(&cfg.client_cert_pem);
        let client_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| EvidentialError::Crypto(format!("invalid client cert PEM: {e}")))?;
        if client_certs.is_empty() {
            return Err(EvidentialError::Crypto(
                "client cert PEM contains no certificates".to_string(),
            ));
        }
        // Verify that our own workload certificate matches the declared SPIFFE ID.
        let local_spiffe_ids = extract_spiffe_ids_from_cert_der(client_certs[0].as_ref());
        if !local_spiffe_ids
            .iter()
            .any(|id| id == cfg.workload_spiffe_id.as_str())
        {
            return Err(EvidentialError::SpiffeIdentityMismatch(format!(
                "workload certificate does not carry declared SPIFFE ID `{}` (found {:?})",
                cfg.workload_spiffe_id.as_str(),
                local_spiffe_ids
            )));
        }

        let mut key_cursor = Cursor::new(&cfg.client_key_pem);
        let client_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
            .map_err(|e| EvidentialError::Crypto(format!("invalid client key PEM: {e}")))?
            .ok_or_else(|| {
                EvidentialError::Crypto("client key PEM contains no private key".to_string())
            })?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| EvidentialError::Crypto(format!("TLS protocol config error: {e}")))?
            .with_root_certificates(root_store)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| EvidentialError::Crypto(format!("mTLS client auth config error: {e}")))?;

        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| EvidentialError::Crypto(format!("invalid TLS server name: {e}")))?;

        Ok(Self {
            endpoint: cfg.endpoint,
            server_name,
            expected_server_spiffe_id: cfg.expected_server_spiffe_id,
            pinned_trust: cfg.pinned_trust,
            tls_config: Arc::new(tls_config),
            connect_timeout: cfg.connect_timeout,
            rpc_timeout: cfg.rpc_timeout,
        })
    }

    pub fn pinned_trust(&self) -> &PinnedEnclaveTrust {
        &self.pinned_trust
    }

    fn resolve_addr(&self) -> Result<SocketAddr, EvidentialError> {
        self.endpoint
            .to_socket_addrs()
            .map_err(|e| {
                EvidentialError::Unavailable(format!(
                    "cannot resolve evidential endpoint `{}`: {e}",
                    self.endpoint
                ))
            })?
            .next()
            .ok_or_else(|| {
                EvidentialError::Unavailable(format!(
                    "evidential endpoint `{}` resolved to no addresses",
                    self.endpoint
                ))
            })
    }

    fn rpc(&self, req: RpcRequest) -> Result<RpcResponse, EvidentialError> {
        let addr = self.resolve_addr()?;
        let tcp = TcpStream::connect_timeout(&addr, self.connect_timeout).map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                EvidentialError::Timeout(format!("connect to `{}` timed out: {e}", self.endpoint))
            } else {
                EvidentialError::Unavailable(format!(
                    "cannot connect to evidential service at `{}`: {e}",
                    self.endpoint
                ))
            }
        })?;
        tcp.set_read_timeout(Some(self.rpc_timeout))
            .map_err(|e| EvidentialError::Io(e.to_string()))?;
        tcp.set_write_timeout(Some(self.rpc_timeout))
            .map_err(|e| EvidentialError::Io(e.to_string()))?;

        let mut conn =
            ClientConnection::new(Arc::clone(&self.tls_config), self.server_name.clone())
                .map_err(|e| EvidentialError::Crypto(format!("TLS client init failed: {e}")))?;

        let mut tcp = tcp;
        // Complete TLS handshake before verifying peer SPIFFE identity.
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)
                .map_err(|e| map_io_error("mTLS handshake", e))?;
        }

        let peer_certs = conn.peer_certificates().ok_or_else(|| {
            EvidentialError::SpiffeIdentityMismatch(
                "remote evidential service presented no TLS certificate".to_string(),
            )
        })?;
        let leaf = peer_certs.first().ok_or_else(|| {
            EvidentialError::SpiffeIdentityMismatch(
                "remote evidential service certificate chain is empty".to_string(),
            )
        })?;
        let peer_spiffe_ids = extract_spiffe_ids_from_cert_der(leaf.as_ref());
        if !peer_spiffe_ids
            .iter()
            .any(|id| id == self.expected_server_spiffe_id.as_str())
        {
            return Err(EvidentialError::SpiffeIdentityMismatch(format!(
                "remote server SPIFFE ID mismatch: expected `{}`, got {:?}",
                self.expected_server_spiffe_id.as_str(),
                peer_spiffe_ids
            )));
        }

        let mut tls_stream = StreamOwned::new(conn, tcp);
        let mut encoded = serde_json::to_string(&req)
            .map_err(|e| EvidentialError::Serialization(e.to_string()))?;
        encoded.push('\n');
        tls_stream
            .write_all(encoded.as_bytes())
            .map_err(|e| map_io_error("mTLS write", e))?;
        tls_stream
            .flush()
            .map_err(|e| map_io_error("mTLS flush", e))?;

        let mut reader = BufReader::new(tls_stream);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| map_io_error("mTLS read", e))?;
        if n == 0 {
            return Err(EvidentialError::Unavailable(
                "evidential service closed connection without response".to_string(),
            ));
        }
        serde_json::from_str(line.trim()).map_err(|e| EvidentialError::Serialization(e.to_string()))
    }
}

fn map_io_error(phase: &str, err: std::io::Error) -> EvidentialError {
    if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        EvidentialError::Timeout(format!("{phase} timed out: {err}"))
    } else {
        EvidentialError::Unavailable(format!("{phase} failed: {err}"))
    }
}

impl EvidentialLogClient for MtlsEvidentialLogClient {
    fn append(&self, payload: Vec<u8>) -> Result<EvidentialReceipt, EvidentialError> {
        let expected_payload = payload.clone();
        match self.rpc(RpcRequest::Append { payload })? {
            RpcResponse::Receipt(receipt) => {
                receipt.verify(&expected_payload, &self.pinned_trust)?;
                Ok(receipt)
            }
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn len(&self) -> Result<usize, EvidentialError> {
        match self.rpc(RpcRequest::Len)? {
            RpcResponse::Len(n) => Ok(n),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn all_records(&self) -> Result<Vec<EvidentialRecord>, EvidentialError> {
        match self.rpc(RpcRequest::AllRecords)? {
            RpcResponse::Records(r) => Ok(r),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidentialError> {
        match self.rpc(RpcRequest::LatestCheckpoint)? {
            RpcResponse::Checkpoint(Some(cp)) => {
                cp.verify_pinned(&self.pinned_trust)?;
                Ok(Some(cp))
            }
            RpcResponse::Checkpoint(None) => Ok(None),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidentialError> {
        match self.rpc(RpcRequest::ConsistencyProof {
            first_size,
            second_size,
        })? {
            RpcResponse::ConsistencyProof(p) => Ok(p),
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }

    fn public_key_hex(&self) -> Result<String, EvidentialError> {
        match self.rpc(RpcRequest::PublicKeyHex)? {
            RpcResponse::PublicKeyHex(pk) => {
                if pk != self.pinned_trust.pinned_public_key_hex {
                    return Err(EvidentialError::Crypto(
                        "remote public key does not match pinned enclave key".to_string(),
                    ));
                }
                Ok(pk)
            }
            RpcResponse::Err(e) => Err(EvidentialError::Rejected(e)),
            _ => Err(EvidentialError::Rejected("unexpected response".to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::simulator::LocalDevSimulatorClient;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use rustls::server::WebPkiClientVerifier;
    use rustls::{ServerConfig, ServerConnection};
    use std::net::TcpListener;

    struct TestMtlsPki {
        ca_pem: Vec<u8>,
        server_cert: Vec<u8>,
        server_key: Vec<u8>,
        client_cert: Vec<u8>,
        client_key: Vec<u8>,
    }

    fn generate_mtls_pki(server_spiffe: &str, client_spiffe: &str) -> TestMtlsPki {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Arkhe Test CA");
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");

        let sign_leaf = |cn: &str, uri: &str| -> (Vec<u8>, Vec<u8>) {
            let mut params = CertificateParams::default();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.subject_alt_names = vec![
                SanType::DnsName("localhost".try_into().unwrap()),
                SanType::URI(uri.try_into().unwrap()),
            ];
            let key = KeyPair::generate().expect("leaf key");
            let cert = params
                .signed_by(&key, &ca_cert, &ca_key)
                .expect("leaf cert");
            (cert.pem().into_bytes(), key.serialize_pem().into_bytes())
        };

        let (server_cert, server_key) = sign_leaf("tee-server", server_spiffe);
        let (client_cert, client_key) = sign_leaf("ops-client", client_spiffe);
        TestMtlsPki {
            ca_pem: ca_cert.pem().into_bytes(),
            server_cert,
            server_key,
            client_cert,
            client_key,
        }
    }

    fn build_mock_server_config(
        ca_pem: &[u8],
        server_cert_pem: &[u8],
        server_key_pem: &[u8],
    ) -> Arc<ServerConfig> {
        let mut roots = RootCertStore::empty();
        let mut ca_cur = Cursor::new(ca_pem);
        for cert in rustls_pemfile::certs(&mut ca_cur) {
            roots.add(cert.unwrap()).unwrap();
        }
        let mut cert_cur = Cursor::new(server_cert_pem);
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cur)
            .collect::<Result<_, _>>()
            .unwrap();
        let mut key_cur = Cursor::new(server_key_pem);
        let key: PrivateKeyDer<'static> =
            rustls_pemfile::private_key(&mut key_cur).unwrap().unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .unwrap(),
        )
    }

    #[test]
    fn mtls_log_client_append_accepts_valid_and_rejects_tampered_mock_receipts() {
        let server_id = "spiffe://arkhe.local/ns/evidence/sa/tee-log";
        let client_id = "spiffe://arkhe.local/ns/ops/sa/arkhe-agi";
        let TestMtlsPki {
            ca_pem,
            server_cert,
            server_key,
            client_cert,
            client_key,
        } = generate_mtls_pki(server_id, client_id);
        let server_cfg = build_mock_server_config(&ca_pem, &server_cert, &server_key);

        let sim = LocalDevSimulatorClient::new();
        let trust = sim.pinned_trust().clone();
        let _ = sim.append(b"first-entry".to_vec()).expect("sim append 1");
        let payload = b"quadratic-agi-intent-payload".to_vec();
        let valid_receipt = sim.append(payload.clone()).expect("sim append 2");

        let mut mutated_payload = valid_receipt.clone();
        mutated_payload.record.payload = b"forged-by-mock".to_vec();

        let mut mutated_hash = valid_receipt.clone();
        mutated_hash.record.hash[0] ^= 0xFF;

        let mut mutated_record_hash = valid_receipt.clone();
        mutated_record_hash.record.record_hash[0] ^= 0xFF;

        let mut mutated_tree_size = valid_receipt.clone();
        mutated_tree_size.tree_size += 1;

        let mut mutated_root = valid_receipt.clone();
        mutated_root.mmr_root_hex = hex::encode([0x77u8; 32]);

        let mut mutated_proof_index = valid_receipt.clone();
        mutated_proof_index.inclusion_proof.leaf_index = 42;

        let mut mutated_proof_hash = valid_receipt.clone();
        assert!(!mutated_proof_hash.inclusion_proof.hashes.is_empty());
        mutated_proof_hash.inclusion_proof.hashes[0][0] ^= 0x01;

        let cases: Vec<(&str, EvidentialReceipt, bool)> = vec![
            ("valid", valid_receipt, true),
            ("record.payload", mutated_payload, false),
            ("record.hash", mutated_hash, false),
            ("record.record_hash", mutated_record_hash, false),
            ("tree_size", mutated_tree_size, false),
            ("mmr_root_hex", mutated_root, false),
            ("inclusion_proof.leaf_index", mutated_proof_index, false),
            ("inclusion_proof.hashes", mutated_proof_hash, false),
        ];

        for (label, receipt, expect_ok) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
            let addr = listener.local_addr().expect("mock addr");
            let cfg_clone = Arc::clone(&server_cfg);
            let handle = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("accept");
                let conn = ServerConnection::new(cfg_clone).expect("server conn");
                let mut tls = StreamOwned::new(conn, stream);
                let mut line = String::new();
                {
                    let mut reader = BufReader::new(&mut tls);
                    reader.read_line(&mut line).expect("read req");
                }
                let req: RpcRequest = serde_json::from_str(line.trim()).expect("parse req");
                assert!(matches!(req, RpcRequest::Append { .. }));
                let mut out = serde_json::to_string(&RpcResponse::Receipt(receipt)).unwrap();
                out.push('\n');
                tls.write_all(out.as_bytes()).expect("write resp");
                tls.flush().expect("flush resp");
            });

            let client = MtlsEvidentialLogClient::new(MtlsClientConfig {
                endpoint: addr.to_string(),
                server_name: "localhost".to_string(),
                workload_spiffe_id: SpiffeIdentity::parse(client_id).unwrap(),
                expected_server_spiffe_id: SpiffeIdentity::parse(server_id).unwrap(),
                client_cert_pem: client_cert.clone(),
                client_key_pem: client_key.clone(),
                ca_bundle_pem: ca_pem.clone(),
                pinned_trust: trust.clone(),
                connect_timeout: Duration::from_secs(5),
                rpc_timeout: Duration::from_secs(5),
            })
            .expect("client");

            let res = client.append(payload.clone());
            handle.join().expect("mock server thread");
            if expect_ok {
                res.expect("valid receipt should pass");
            } else {
                let err = res.expect_err(&format!("expected error for mutated {label}"));
                assert!(
                    matches!(err, EvidentialError::ChainIntegrity(_)),
                    "expected ChainIntegrity error for {label}, got {err:?}"
                );
            }
        }
    }
}
