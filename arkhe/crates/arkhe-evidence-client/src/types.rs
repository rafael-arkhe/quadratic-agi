//! Tipos de protocolo e erro do cliente evidencial, delegando todos os tipos
//! criptográficos e de verificação à crate compartilhada [`arkhe_evidence_verify`].

use serde::{Deserialize, Serialize};

pub use arkhe_evidence_verify::{
    decode_32, derive_enclave_report_data, ChainError, EvidenceRecord, EvidenceVerifyError,
    EvidentialReceipt, MmrConsistencyProof, PinnedEnclaveTrust, SignedCheckpoint,
    TeeAttestationEvidence, TeePlatform, TrustedWitness, WitnessCosignature,
    ATTESTATION_CHAIN_DOMAIN, CHECKPOINT_DOMAIN, GENESIS_HASH, ML_DSA_65_CTX, RECORD_HASH_DOMAIN,
    REPORT_DATA_DOMAIN, WITNESS_COSIGN_DOMAIN,
};

/// Alias de compatibilidade para [`EvidenceRecord`] utilizado pelos serviços de `quadratic-agi`.
pub type EvidentialRecord = EvidenceRecord;

/// Erros operacionais e criptográficos retornados por [`EvidentialLogClient`](crate::EvidentialLogClient).
#[derive(Debug, thiserror::Error)]
pub enum EvidentialError {
    #[error("serviço evidencial indisponível: {0}")]
    Unavailable(String),
    #[error("serviço evidencial rejeitou a gravação: {0}")]
    Rejected(String),
    #[error("erro de E/S evidencial: {0}")]
    Io(String),
    #[error("erro de serialização: {0}")]
    Serialization(String),
    #[error("erro criptográfico: {0}")]
    Crypto(String),
    #[error("falha de integridade da cadeia: {0}")]
    ChainIntegrity(String),
    #[error("falha de verificação de âncora: {0}")]
    AnchorMismatch(String),
    #[error("falha de verificação de atestação TEE: {0}")]
    AttestationFailed(String),
    #[error("falha de verificação de quórum de testemunhas: {0}")]
    WitnessQuorumFailed(String),
    #[error("divergência de identidade SPIFFE do workload: {0}")]
    SpiffeIdentityMismatch(String),
    #[error("tempo limite excedido em RPC evidencial: {0}")]
    Timeout(String),
}

impl From<ChainError> for EvidentialError {
    fn from(err: ChainError) -> Self {
        Self::ChainIntegrity(err.to_string())
    }
}

impl From<EvidenceVerifyError> for EvidentialError {
    fn from(err: EvidenceVerifyError) -> Self {
        match err {
            EvidenceVerifyError::Crypto(m) => Self::Crypto(m),
            EvidenceVerifyError::Chain(c) => Self::ChainIntegrity(c.to_string()),
            EvidenceVerifyError::AnchorMismatch(m) => Self::AnchorMismatch(m),
            EvidenceVerifyError::AttestationFailed(m) => Self::AttestationFailed(m),
            EvidenceVerifyError::WitnessQuorumFailed(m) => Self::WitnessQuorumFailed(m),
            EvidenceVerifyError::SpiffeIdentityMismatch(m) => Self::SpiffeIdentityMismatch(m),
        }
    }
}

/// Requisições RPC enviadas ao serviço evidencial remoto sobre mTLS.
#[derive(Debug, Serialize, Deserialize)]
pub enum RpcRequest {
    /// Anexa payload; o carimbo de tempo monotônico é emitido exclusivamente pelo enclave TEE.
    Append {
        payload: Vec<u8>,
    },
    Len,
    AllRecords,
    LatestCheckpoint,
    ConsistencyProof {
        first_size: u64,
        second_size: u64,
    },
    PublicKeyHex,
}

/// Respostas RPC emitidas pelo serviço evidencial remoto sobre mTLS.
#[derive(Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum RpcResponse {
    Receipt(EvidentialReceipt),
    Len(usize),
    Records(Vec<EvidentialRecord>),
    Checkpoint(Option<SignedCheckpoint>),
    ConsistencyProof(MmrConsistencyProof),
    PublicKeyHex(String),
    Err(String),
}

/// Verifica uma fatia de registros contra um checkpoint ancorado utilizando a
/// implementação canônica de [`arkhe_evidence_verify::verify_records_against_anchor`].
pub fn verify_records_against_anchor(
    records: &[EvidentialRecord],
    anchored: &SignedCheckpoint,
    trust: &PinnedEnclaveTrust,
    consistency_proof: Option<&MmrConsistencyProof>,
) -> Result<(), EvidentialError> {
    arkhe_evidence_verify::verify_records_against_anchor(
        records,
        anchored,
        trust,
        consistency_proof,
    )
    .map_err(Into::into)
}
