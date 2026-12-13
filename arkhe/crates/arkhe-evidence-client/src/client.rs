//! Cliente remoto mTLS + SPIFFE/SPIRE para [`EvidentialLogClient`] com falha fechada,
//! verificação de X.509-SVID durante o handshake TLS, recibos selados [`VerifiedReceipt`]
//! e rastreamento monotônico de âncora contra replay e rollback.

use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use arkhe_evidence_verify::{
    extract_spiffe_id_from_cert_der, AnchorSnapshot, EvidenceVerifyError, MmrConsistencyProof,
    MonotonicAnchorState, SpiffeIdentity, SpiffeServerCertVerifier, VerifiedReceipt,
};

use crate::types::{
    EvidentialError, EvidentialRecord, PinnedEnclaveTrust, RpcRequest, RpcResponse,
    SignedCheckpoint,
};

/// Trait de cliente append-only utilizada pelos runtimes operacionais.
///
/// Carimbos de tempo NUNCA são fornecidos pelo host operacional não confiável;
/// eles são emitidos monotonicamente pelo enclave TEE remoto no recebimento.
/// Todo `append` bem-sucedido retorna um [`VerifiedReceipt`] selado que já
/// passou por verificação de checkpoint fixado, vínculo de payload, integridade
/// do registro, prova de inclusão `AKG-MMR-v2` e monotonicidade de âncora.
#[allow(clippy::len_without_is_empty)]
pub trait EvidentialLogClient: Send + Sync {
    fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidentialError>;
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

/// Cliente que sempre falha fechado com [`EvidentialError::Unavailable`].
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
    fn append(&self, _payload: Vec<u8>) -> Result<VerifiedReceipt, EvidentialError> {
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

/// Configuração do [`MtlsEvidentialLogClient`] autenticado com certificados de
/// workload SPIFFE/SPIRE e confiança fixada no enclave TEE.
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

/// Cliente síncrono mTLS + SPIFFE/SPIRE para o serviço evidencial remoto em TEE.
///
/// Não detém chaves de assinatura nem descritores de WAL. Valida a identidade
/// SPIFFE X.509-SVID do servidor durante o handshake TLS via
/// [`SpiffeServerCertVerifier`], verifica integralmente cada recibo via
/// [`VerifiedReceipt::verify`] e rastreia estado monotônico de âncora via
/// [`MonotonicAnchorState`] para rejeitar replay ou rollback.
pub struct MtlsEvidentialLogClient {
    endpoint: String,
    server_name: ServerName<'static>,
    pinned_trust: PinnedEnclaveTrust,
    tls_config: Arc<ClientConfig>,
    anchor_state: MonotonicAnchorState,
    verify_consistency_on_advance: bool,
    connect_timeout: Duration,
    rpc_timeout: Duration,
}

impl MtlsEvidentialLogClient {
    pub fn new(cfg: MtlsClientConfig) -> Result<Self, EvidentialError> {
        let mut root_store = RootCertStore::empty();
        let mut ca_cursor = Cursor::new(&cfg.ca_bundle_pem);
        let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| EvidentialError::Crypto(format!("CA bundle PEM inválido: {e}")))?;
        if ca_certs.is_empty() {
            return Err(EvidentialError::Crypto(
                "CA bundle PEM não contém certificados".to_string(),
            ));
        }
        for cert in ca_certs {
            root_store
                .add(cert)
                .map_err(|e| EvidentialError::Crypto(format!("falha ao adicionar CA: {e}")))?;
        }

        let mut cert_cursor = Cursor::new(&cfg.client_cert_pem);
        let client_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_cursor)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                EvidentialError::Crypto(format!("certificado cliente PEM inválido: {e}"))
            })?;
        if client_certs.is_empty() {
            return Err(EvidentialError::Crypto(
                "certificado cliente PEM não contém certificados".to_string(),
            ));
        }

        // Valida que o certificado do próprio workload é um X.509-SVID SPIFFE único e compatível.
        let local_spiffe = extract_spiffe_id_from_cert_der(client_certs[0].as_ref())?;
        if local_spiffe != cfg.workload_spiffe_id {
            return Err(EvidentialError::SpiffeIdentityMismatch(format!(
                "certificado do workload possui SPIFFE ID `{}`, esperado `{}`",
                local_spiffe.as_str(),
                cfg.workload_spiffe_id.as_str()
            )));
        }

        let mut key_cursor = Cursor::new(&cfg.client_key_pem);
        let client_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_cursor)
            .map_err(|e| {
                EvidentialError::Crypto(format!("chave privada cliente PEM inválida: {e}"))
            })?
            .ok_or_else(|| {
                EvidentialError::Crypto("chave privada cliente PEM ausente".to_string())
            })?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let base_verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_store),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| EvidentialError::Crypto(format!("erro no verificador WebPKI: {e}")))?;

        let spiffe_verifier = Arc::new(SpiffeServerCertVerifier::new(
            base_verifier,
            cfg.expected_server_spiffe_id,
        ));

        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| EvidentialError::Crypto(format!("erro de protocolo TLS: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(spiffe_verifier)
            .with_client_auth_cert(client_certs, client_key)
            .map_err(|e| EvidentialError::Crypto(format!("erro de autenticação mTLS: {e}")))?;

        let server_name = ServerName::try_from(cfg.server_name.clone())
            .map_err(|e| EvidentialError::Crypto(format!("nome de servidor TLS inválido: {e}")))?;

        Ok(Self {
            endpoint: cfg.endpoint,
            server_name,
            pinned_trust: cfg.pinned_trust,
            tls_config: Arc::new(tls_config),
            anchor_state: MonotonicAnchorState::new(),
            verify_consistency_on_advance: false,
            connect_timeout: cfg.connect_timeout,
            rpc_timeout: cfg.rpc_timeout,
        })
    }

    pub fn pinned_trust(&self) -> &PinnedEnclaveTrust {
        &self.pinned_trust
    }

    /// Retorna um instantâneo do estado monotônico de âncora observado por este cliente.
    pub fn anchor_snapshot(&self) -> AnchorSnapshot {
        self.anchor_state.snapshot()
    }

    /// Habilita verificação automática de [`MmrConsistencyProof`] sempre que
    /// `tree_size` avançar em chamadas `append`.
    pub fn with_consistency_proof_verification(mut self, enabled: bool) -> Self {
        self.verify_consistency_on_advance = enabled;
        self
    }

    fn resolve_addr(&self) -> Result<SocketAddr, EvidentialError> {
        self.endpoint
            .to_socket_addrs()
            .map_err(|e| {
                EvidentialError::Unavailable(format!(
                    "não foi possível resolver o endpoint evidencial `{}`: {e}",
                    self.endpoint
                ))
            })?
            .next()
            .ok_or_else(|| {
                EvidentialError::Unavailable(format!(
                    "endpoint evidencial `{}` não resolveu nenhum endereço",
                    self.endpoint
                ))
            })
    }

    fn rpc(&self, req: RpcRequest) -> Result<RpcResponse, EvidentialError> {
        let addr = self.resolve_addr()?;
        let mut tcp = TcpStream::connect_timeout(&addr, self.connect_timeout).map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                EvidentialError::Timeout(format!("conexão a `{}` expirou: {e}", self.endpoint))
            } else {
                EvidentialError::Unavailable(format!(
                    "não foi possível conectar ao serviço evidencial em `{}`: {e}",
                    self.endpoint
                ))
            }
        })?;
        tcp.set_read_timeout(Some(self.rpc_timeout))
            .map_err(|e| EvidentialError::Io(e.to_string()))?;
        tcp.set_write_timeout(Some(self.rpc_timeout))
            .map_err(|e| EvidentialError::Io(e.to_string()))?;

        let mut conn =
            ClientConnection::new(Arc::clone(&self.tls_config), self.server_name.clone()).map_err(
                |e| EvidentialError::Crypto(format!("falha ao iniciar cliente TLS: {e}")),
            )?;

        // O verificador customizado `SpiffeServerCertVerifier` valida a cadeia WebPKI e
        // o URI SAN único SPIFFE X.509-SVID durante o handshake antes de qualquer byte RPC.
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp)
                .map_err(|e| map_io_error("mTLS handshake", e))?;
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
                "serviço evidencial encerrou a conexão sem resposta".to_string(),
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
        return EvidentialError::Timeout(format!("{phase} timed out: {err}"));
    }

    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(&err);
    while let Some(e) = cur {
        if let Some(verify_err) = e.downcast_ref::<EvidenceVerifyError>() {
            if matches!(verify_err, EvidenceVerifyError::SpiffeIdentityMismatch(_)) {
                return EvidentialError::SpiffeIdentityMismatch(verify_err.to_string());
            }
        }
        if let Some(rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))) =
            e.downcast_ref::<rustls::Error>()
        {
            if let Some(verify_err) = other.0.downcast_ref::<EvidenceVerifyError>() {
                if matches!(verify_err, EvidenceVerifyError::SpiffeIdentityMismatch(_)) {
                    return EvidentialError::SpiffeIdentityMismatch(verify_err.to_string());
                }
            }
        }
        cur = e.source();
    }

    EvidentialError::Unavailable(format!("{phase} failed: {err}"))
}

impl EvidentialLogClient for MtlsEvidentialLogClient {
    fn append(&self, payload: Vec<u8>) -> Result<VerifiedReceipt, EvidentialError> {
        let pre_append_snapshot = self.anchor_state.snapshot();
        match self.rpc(RpcRequest::Append {
            payload: payload.clone(),
        })? {
            RpcResponse::Receipt(receipt) => {
                let verified = VerifiedReceipt::verify(receipt, &payload, &self.pinned_trust)?;
                let consistency_proof = if self.verify_consistency_on_advance
                    && pre_append_snapshot.tree_size > 0
                    && verified.checkpoint.tree_size > pre_append_snapshot.tree_size
                {
                    Some(self.consistency_proof(
                        pre_append_snapshot.tree_size,
                        verified.checkpoint.tree_size,
                    )?)
                } else {
                    None
                };
                self.anchor_state.observe_receipt(
                    pre_append_snapshot,
                    &verified,
                    consistency_proof.as_ref(),
                )?;
                Ok(verified)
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
                self.anchor_state.observe_readonly_checkpoint(&cp)?;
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
                        "chave pública remota diverge da chave fixada do enclave".to_string(),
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
    use crate::types::EvidentialReceipt;

    fn sample_receipt() -> (Vec<u8>, EvidentialReceipt, PinnedEnclaveTrust) {
        let sim = LocalDevSimulatorClient::new();
        let _ = sim.append(b"first-entry".to_vec()).expect("append 1");
        let payload = b"second-entry-payload".to_vec();
        let receipt = sim.append(payload.clone()).expect("append 2").into_inner();
        (payload, receipt, sim.pinned_trust().clone())
    }

    #[test]
    fn accepts_valid_append_receipt() {
        let (payload, receipt, trust) = sample_receipt();
        assert!(VerifiedReceipt::verify(receipt, &payload, &trust).is_ok());
    }

    #[test]
    fn rejects_tampered_payload() {
        let (_payload, receipt, trust) = sample_receipt();
        assert!(matches!(
            VerifiedReceipt::verify(receipt, b"different-submitted-payload", &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }

    #[test]
    fn rejects_mutated_record_hashes() {
        let (payload, mut receipt, trust) = sample_receipt();
        receipt.record.hash[0] ^= 0xFF;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt();
        receipt.record.record_hash[0] ^= 0xFF;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::Chain(_))
        ));
    }

    #[test]
    fn rejects_mismatched_checkpoint_metadata() {
        let (payload, mut receipt, trust) = sample_receipt();
        receipt.tree_size += 1;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt();
        receipt.mmr_root_hex = "00".repeat(32);
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt();
        receipt.inclusion_proof.leaf_index = 0;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));

        let (payload, mut receipt, trust) = sample_receipt();
        receipt.inclusion_proof.total_leaves += 1;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }

    #[test]
    fn rejects_invalid_inclusion_proof() {
        let (payload, mut receipt, trust) = sample_receipt();
        assert!(!receipt.inclusion_proof.hashes.is_empty());
        receipt.inclusion_proof.hashes[0][0] ^= 0x01;
        assert!(matches!(
            VerifiedReceipt::verify(receipt, &payload, &trust),
            Err(EvidenceVerifyError::AnchorMismatch(_))
        ));
    }
}
