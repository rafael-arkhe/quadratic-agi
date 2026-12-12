use crate::keystore::GatewayKeyProvider;
use crate::replay_store::{PersistentReplayStore, ReplayError};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, RsiEvidenceBundle, RsiEvidenceError,
    RsiVerificationPolicy,
};
use arkhe_crypto::{CryptoError, GatewayTrustRoot, RsiAdmissionCertificate};
use arkhe_openclaw::SelfImprovementProposal;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum GatewayError {
    #[error("falha na verificação da evidência RSI: {0}")]
    Evidence(#[from] RsiEvidenceError),
    #[error("bloqueio de repetição no gateway: {0}")]
    Replay(#[from] ReplayError),
    #[error("falha criptográfica ao emitir certificado de admissão: {0}")]
    Crypto(#[from] CryptoError),
    #[error("requisição inválida: {0}")]
    InvalidRequest(String),
    #[error("erro interno de sincronização do gateway")]
    LockPoisoned,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IngestRsiRequest {
    pub bundle: RsiEvidenceBundle,
    pub proposer_id: String,
    pub description: String,
    pub new_weights_cid: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IngestRsiResponse {
    pub proposal: SelfImprovementProposal,
    pub certificate: RsiAdmissionCertificate,
    pub final_accumulator_hash: String,
    pub delta_bundle_digest: String,
    pub bundle_header_digest: String,
    pub nostr_event_id: String,
}

/// Core L4 RSI verification gateway service.
///
/// Authenticates NIP-01 BIP-340 `kind:39000` bundles, enforces publisher allowlists,
/// validates top-level metadata and `ConvergenceBounds`, blocks replays across restarts,
/// and issues hybrid-signed [`RsiAdmissionCertificate`]s.
pub struct L4GatewayService<K: GatewayKeyProvider> {
    keystore: K,
    policy: RsiVerificationPolicy,
    replay_store: Mutex<PersistentReplayStore>,
}

impl<K: GatewayKeyProvider> L4GatewayService<K> {
    pub fn new(
        keystore: K,
        policy: RsiVerificationPolicy,
        replay_store_path: impl AsRef<Path>,
    ) -> Result<Self, GatewayError> {
        let replay_store = PersistentReplayStore::open(replay_store_path)?;
        Ok(Self {
            keystore,
            policy,
            replay_store: Mutex::new(replay_store),
        })
    }

    pub fn gateway_id(&self) -> &str {
        self.keystore.gateway_id()
    }

    pub fn trust_root(&self) -> GatewayTrustRoot {
        self.keystore.trust_root()
    }

    pub fn verified_event_count(&self) -> usize {
        self.replay_store
            .lock()
            .map(|s| s.verified_event_count())
            .unwrap_or(0)
    }

    /// Verifies a signed v2 RSI evidence bundle, persists replay watermarks, and issues a
    /// hybrid-signed `SelfImprovementProposal` admission certificate.
    pub fn ingest_and_certify(
        &self,
        req: IngestRsiRequest,
    ) -> Result<IngestRsiResponse, GatewayError> {
        if req.proposer_id.trim().is_empty() || req.new_weights_cid.trim().is_empty() {
            return Err(GatewayError::InvalidRequest(
                "proposer_id e new_weights_cid são obrigatórios".to_string(),
            ));
        }

        // 1. Full v2 NIP-01 BIP-340 + WindingAccumulator + ConvergenceBounds + metadata verification
        let verified = verify_rsi_evidence_bundle_with_policy(&req.bundle, &self.policy)?;

        // 2. Persistent replay protection (event_id, final_accumulator_hash, monotonic created_at)
        let event_id_hex = verified.nostr_event_id.to_hex();
        let final_acc_hex = verified.final_accumulator_hash.to_hex();
        {
            let mut store = self
                .replay_store
                .lock()
                .map_err(|_| GatewayError::LockPoisoned)?;
            store.check_and_record(
                &event_id_hex,
                &final_acc_hex,
                &verified.publisher_pubkey,
                verified.created_at,
            )?;
        }

        // 3. Construct canonical SelfImprovementProposal bound to final_accumulator_hash
        let proposal = SelfImprovementProposal::new(
            req.proposer_id,
            req.description,
            req.new_weights_cid,
            verified.final_accumulator_hash,
            verified.created_at,
        );

        // 4. Issue domain-separated DistributedHybridSignature admission certificate
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(verified.created_at);
        let certificate = self.keystore.issue_certificate(
            proposal.proposal_id,
            verified.final_accumulator_hash,
            verified.delta_bundle_digest,
            verified.nostr_event_id,
            issued_at,
        )?;

        Ok(IngestRsiResponse {
            proposal,
            certificate,
            final_accumulator_hash: final_acc_hex,
            delta_bundle_digest: verified.delta_bundle_digest.to_hex(),
            bundle_header_digest: verified.bundle_header_digest.to_hex(),
            nostr_event_id: event_id_hex,
        })
    }
}
