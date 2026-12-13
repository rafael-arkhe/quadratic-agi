use crate::keystore::GatewayKeyProvider;
use crate::replay_store::{PersistentReplayStore, ReplayError};
use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_policy, ConvergenceBounds, RsiEvidenceBundle,
    RsiEvidenceError, DEFAULT_MAX_GRAD_NORM_FP,
};
use arkhe_core::Digest32;
use arkhe_crypto::{CryptoError, GatewayTrustRoot, RsiAdmissionCertificate};
use arkhe_openclaw::SelfImprovementProposal;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Política de verificação RSI do gateway L4.
#[derive(Clone, Debug)]
pub struct RsiVerificationPolicy {
    pub policy_ceiling: ConvergenceBounds,
    pub max_grad_norm_fp: u64,
    pub trusted_pubkeys: Vec<String>,
}

impl RsiVerificationPolicy {
    pub fn with_training_defaults(trusted_pubkeys: Vec<String>) -> Self {
        Self {
            policy_ceiling: ConvergenceBounds::rsi_training_default(),
            max_grad_norm_fp: DEFAULT_MAX_GRAD_NORM_FP,
            trusted_pubkeys,
        }
    }
}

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

        // 1. Verificação completa v2 NIP-01 BIP-340 + WindingAccumulator + ConvergenceBounds
        let verified_acc = verify_rsi_evidence_bundle_with_policy(
            &req.bundle,
            self.policy.policy_ceiling,
            self.policy.max_grad_norm_fp,
            Some(&self.policy.trusted_pubkeys),
        )?;

        let final_accumulator_hash = verified_acc.accumulator_hash();
        let nostr_event_id =
            Digest32::from_hex(&req.bundle.nostr_event.id).map_err(|e| {
                RsiEvidenceError::InvalidDigest {
                    field: "nostr_event.id",
                    reason: e.to_string(),
                }
            })?;
        let nostr_content: serde_json::Value =
            serde_json::from_str(&req.bundle.nostr_event.content).map_err(|e| {
                RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                    "conteúdo JSON inválido em nostr_event.content: {e}"
                ))
            })?;
        let delta_bundle_digest_str = nostr_content
            .get("delta_bundle_digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "delta_bundle_digest ausente em nostr_event.content".to_string(),
                )
            })?;
        let bundle_header_digest_str = nostr_content
            .get("bundle_header_digest")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "bundle_header_digest ausente em nostr_event.content".to_string(),
                )
            })?;
        let delta_bundle_digest =
            Digest32::from_hex(delta_bundle_digest_str).map_err(|e| {
                RsiEvidenceError::InvalidDigest {
                    field: "delta_bundle_digest",
                    reason: e.to_string(),
                }
            })?;
        let bundle_header_digest =
            Digest32::from_hex(bundle_header_digest_str).map_err(|e| {
                RsiEvidenceError::InvalidDigest {
                    field: "bundle_header_digest",
                    reason: e.to_string(),
                }
            })?;
        let publisher_pubkey = req.bundle.nostr_event.pubkey.clone();
        let created_at = req.bundle.nostr_event.created_at;

        // 2. Proteção persistente contra replay (event_id, final_accumulator_hash, created_at monotônico)
        let event_id_hex = nostr_event_id.to_hex();
        let final_acc_hex = final_accumulator_hash.to_hex();
        {
            let mut store = self
                .replay_store
                .lock()
                .map_err(|_| GatewayError::LockPoisoned)?;
            store.check_and_record(
                &event_id_hex,
                &final_acc_hex,
                &publisher_pubkey,
                created_at,
            )?;
        }

        // 3. Constrói SelfImprovementProposal canônica vinculada a final_accumulator_hash
        let proposal = SelfImprovementProposal::new(
            req.proposer_id,
            req.description,
            req.new_weights_cid,
            final_accumulator_hash,
            created_at,
        );

        // 4. Emite certificado de admissão híbrido com separação de domínio
        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(created_at);
        let certificate = self.keystore.issue_certificate(
            proposal.proposal_id,
            final_accumulator_hash,
            delta_bundle_digest,
            nostr_event_id,
            issued_at,
        )?;

        Ok(IngestRsiResponse {
            proposal,
            certificate,
            final_accumulator_hash: final_acc_hex,
            delta_bundle_digest: delta_bundle_digest.to_hex(),
            bundle_header_digest: bundle_header_digest.to_hex(),
            nostr_event_id: event_id_hex,
        })
    }
}
