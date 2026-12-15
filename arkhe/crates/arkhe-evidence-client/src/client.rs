//! Remote mTLS + SPIFFE/SPIRE client for `EvidentialLogClient` (fail-closed).

use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::mmr::{record_leaf_digest, verify_inclusion_proof_checked, MmrConsistencyProof};
use crate::spiffe::{extract_spiffe_ids_from_cert_der, SpiffeIdentity};
use crate::types::{
    decode_32, EvidentialError, EvidentialReceipt, EvidentialRecord, PinnedEnclaveTrust,
    RpcRequest, RpcResponse, SignedCheckpoint,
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

fn verify_append_receipt(
    expected_payload_hash: &blake3::Hash,
    receipt: &EvidentialReceipt,
    pinned_trust: &PinnedEnclaveTrust,
) -> Result<(), EvidentialError> {
    // Verify hardware attestation + pinned ML-DSA-65 key + witness quorum.
    receipt.checkpoint.verify_pinned(pinned_trust)?;

    let rec = &receipt.record;
    if rec.timestamp == 0 {
        return Err(EvidentialError::ChainIntegrity(
            "enclave returned zero timestamp".to_string(),
        ));
    }
    if blake3::hash(&rec.payload) != *expected_payload_hash {
        return Err(EvidentialError::ChainIntegrity(
            "receipt payload does not match submitted payload".to_string(),
        ));
    }
    if EvidentialRecord::compute_hash(&rec.prev_hash, &rec.payload) != rec.hash {
        return Err(EvidentialError::ChainIntegrity(
            "receipt record hash does not match computed hash".to_string(),
        ));
    }
    if EvidentialRecord::compute_record_hash(rec.index, rec.timestamp, &rec.prev_hash, &rec.payload)
        != rec.record_hash
    {
        return Err(EvidentialError::ChainIntegrity(
            "receipt record_hash does not match computed record_hash".to_string(),
        ));
    }
    if receipt.tree_size != receipt.checkpoint.tree_size {
        return Err(EvidentialError::ChainIntegrity(format!(
            "receipt tree_size ({}) does not match checkpoint tree_size ({})",
            receipt.tree_size, receipt.checkpoint.tree_size
        )));
    }
    if receipt.mmr_root_hex != receipt.checkpoint.mmr_root_hex {
        return Err(EvidentialError::ChainIntegrity(
            "receipt mmr_root_hex does not match checkpoint mmr_root_hex".to_string(),
        ));
    }
    if rec.index >= receipt.tree_size {
        return Err(EvidentialError::ChainIntegrity(format!(
            "receipt record index ({}) is out of bounds for tree_size ({})",
            rec.index, receipt.tree_size
        )));
    }
    if receipt.inclusion_proof.leaf_index != rec.index {
        return Err(EvidentialError::ChainIntegrity(format!(
            "inclusion proof leaf_index ({}) does not match record index ({})",
            receipt.inclusion_proof.leaf_index, rec.index
        )));
    }
    if receipt.inclusion_proof.total_leaves != receipt.tree_size {
        return Err(EvidentialError::ChainIntegrity(format!(
            "inclusion proof total_leaves ({}) does not match tree_size ({})",
            receipt.inclusion_proof.total_leaves, receipt.tree_size
        )));
    }

    let leaf_digest = record_leaf_digest(&rec.mmr_leaf_bytes());
    let mmr_root = decode_32(&receipt.checkpoint.mmr_root_hex)?;
    verify_inclusion_proof_checked(&leaf_digest, &receipt.inclusion_proof, &mmr_root).map_err(
        |e| {
            EvidentialError::ChainIntegrity(format!("MMR inclusion proof verification failed: {e}"))
        },
    )?;

    Ok(())
}

impl EvidentialLogClient for MtlsEvidentialLogClient {
    fn append(&self, payload: Vec<u8>) -> Result<EvidentialReceipt, EvidentialError> {
        let expected_payload_hash = blake3::hash(&payload);
        match self.rpc(RpcRequest::Append { payload })? {
            RpcResponse::Receipt(receipt) => {
                verify_append_receipt(&expected_payload_hash, &receipt, &self.pinned_trust)?;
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

#[cfg(all(test, feature = "local-dev-simulator", debug_assertions))]
mod tests {
    use super::*;
    use crate::simulator::LocalDevSimulatorClient;

    fn sample_receipt() -> (blake3::Hash, EvidentialReceipt, PinnedEnclaveTrust) {
        let sim = LocalDevSimulatorClient::new();
        let _ = sim.append(b"first-entry".to_vec()).expect("append 1");
        let payload = b"second-entry-payload".to_vec();
        let expected_hash = blake3::hash(&payload);
        let receipt = sim.append(payload).expect("append 2");
        (expected_hash, receipt, sim.pinned_trust().clone())
    }

    #[test]
    fn accepts_valid_append_receipt() {
        let (expected_hash, receipt, trust) = sample_receipt();
        assert!(verify_append_receipt(&expected_hash, &receipt, &trust).is_ok());
    }

    #[test]
    fn rejects_tampered_payload() {
        let (_expected_hash, receipt, trust) = sample_receipt();
        let different_hash = blake3::hash(b"different-submitted-payload");
        assert!(matches!(
            verify_append_receipt(&different_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));
    }

    #[test]
    fn rejects_mutated_record_hashes() {
        let (expected_hash, mut receipt, trust) = sample_receipt();
        receipt.record.hash[0] ^= 0xFF;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt();
        receipt.record.record_hash[0] ^= 0xFF;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));
    }

    #[test]
    fn rejects_mismatched_checkpoint_metadata() {
        let (expected_hash, mut receipt, trust) = sample_receipt();
        receipt.tree_size += 1;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt();
        receipt.mmr_root_hex = "00".repeat(32);
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt();
        receipt.inclusion_proof.leaf_index = 0;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));

        let (expected_hash, mut receipt, trust) = sample_receipt();
        receipt.inclusion_proof.total_leaves += 1;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));
    }

    #[test]
    fn rejects_invalid_inclusion_proof() {
        let (expected_hash, mut receipt, trust) = sample_receipt();
        assert!(!receipt.inclusion_proof.hashes.is_empty());
        receipt.inclusion_proof.hashes[0][0] ^= 0x01;
        assert!(matches!(
            verify_append_receipt(&expected_hash, &receipt, &trust),
            Err(EvidentialError::ChainIntegrity(_))
        ));
    }
}
