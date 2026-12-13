use crate::canonical_hash_domain;
use crate::registry::{
    verify_ed25519_quorum_over_digest, GovernanceRegistry, RegistryError, RegistryHumanSignature,
};
use arkhe_core::Digest32;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_REPUTATION_BPS: u32 = 10_000;
/// Cold-start baseline for newly admitted agent keys (25% of maximum reputation).
pub const COLD_START_REPUTATION_BPS: u32 = 2_500;
const COLD_START_SUCCESS_PRIOR: u128 = 1;
const COLD_START_TOTAL_PRIOR: u128 = 4;
const DISPUTE_LINEAR_WEIGHT: u128 = 5;
const DISPUTE_QUADRATIC_WEIGHT: u128 = 5;

pub const REPUTATION_CHECKPOINT_DOMAIN: &str = "ARKHE:OPENCLAW:REPUTATION_CHECKPOINT:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ReputationError {
    #[error("Agente não admitido no registro de governança ativo: '{0}'")]
    UnregisteredAgent(String),
    #[error("Chave Ed25519 do agente '{agent_id}' diverge do registro de governança ativo")]
    AgentKeyMismatch { agent_id: String },
    #[error("Erro no registro de governança: {0}")]
    Registry(#[from] RegistryError),
    #[error("Identificador de cadeia do checkpoint diverge do registro: esperado '{expected}', obtido '{actual}'")]
    CheckpointChainIdMismatch { expected: String, actual: String },
    #[error(
        "Época do checkpoint ({checkpoint_epoch}) excede a época do registro ativo ({registry_epoch})"
    )]
    CheckpointEpochAheadOfRegistry {
        checkpoint_epoch: u64,
        registry_epoch: u64,
    },
    #[error("Resumo canônico do checkpoint de reputação divergente: esperado {expected}, obtido {actual}")]
    CheckpointHashMismatch { expected: String, actual: String },
    #[error("Pontuação de reputação adulterada no checkpoint para o agente '{agent_id}': esperado {expected}, obtido {actual}")]
    TamperedReputationScore {
        agent_id: String,
        expected: u32,
        actual: u32,
    },
    #[error("Checkpoint de reputação não pode ser exportado sem registro assinado")]
    NoSignedRegistryForCheckpoint,
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReputation {
    agent_id: String,
    verifying_key: [u8; 32],
    successful_inferences: u64,
    disputed_inferences: u64,
    reputation_bps: u32, // bounded [0, 10_000]
}

impl AgentReputation {
    pub fn new(agent_id: String, verifying_key: [u8; 32]) -> Self {
        Self {
            agent_id,
            verifying_key,
            successful_inferences: 0,
            disputed_inferences: 0,
            reputation_bps: COLD_START_REPUTATION_BPS,
        }
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    pub fn verifying_key(&self) -> &[u8; 32] {
        &self.verifying_key
    }

    pub fn successful_inferences(&self) -> u64 {
        self.successful_inferences
    }

    pub fn disputed_inferences(&self) -> u64 {
        self.disputed_inferences
    }

    pub fn reputation_bps(&self) -> u32 {
        self.reputation_bps
    }

    pub fn reputation_score(&self) -> f64 {
        f64::from(self.reputation_bps) / f64::from(MAX_REPUTATION_BPS)
    }

    pub fn record_success(&mut self) {
        self.record_successes(1);
    }

    pub fn record_successes(&mut self, count: u64) {
        self.successful_inferences = self.successful_inferences.saturating_add(count);
        self.update_score();
    }

    pub fn record_dispute(&mut self) {
        self.record_disputes(1);
    }

    pub fn record_disputes(&mut self, count: u64) {
        self.disputed_inferences = self.disputed_inferences.saturating_add(count);
        self.update_score();
    }

    /// Computes deterministic integer-only reputation in basis points with cold-start
    /// prior (`2_500 bps` at `(0, 0)`) and super-linear quadratic dispute decay (`5*d + 5*d^2`).
    pub fn compute_reputation_bps(successful_inferences: u64, disputed_inferences: u64) -> u32 {
        let successes = u128::from(successful_inferences);
        let disputes = u128::from(disputed_inferences);
        let dispute_sq = disputes.saturating_mul(disputes);
        let non_linear_penalty = disputes
            .saturating_mul(DISPUTE_LINEAR_WEIGHT)
            .saturating_add(dispute_sq.saturating_mul(DISPUTE_QUADRATIC_WEIGHT));

        let numerator_base = successes.saturating_add(COLD_START_SUCCESS_PRIOR);
        let denominator = successes
            .saturating_add(COLD_START_TOTAL_PRIOR)
            .saturating_add(non_linear_penalty);

        if denominator == u128::MAX {
            return 0;
        }

        let scaled = numerator_base.saturating_mul(u128::from(MAX_REPUTATION_BPS));
        let bps = scaled
            .checked_div(denominator)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        bps.min(MAX_REPUTATION_BPS)
    }

    fn update_score(&mut self) {
        self.reputation_bps =
            Self::compute_reputation_bps(self.successful_inferences, self.disputed_inferences);
    }

    pub fn validate_score(&self) -> Result<(), ReputationError> {
        let expected =
            Self::compute_reputation_bps(self.successful_inferences, self.disputed_inferences);
        if self.reputation_bps != expected {
            return Err(ReputationError::TamperedReputationScore {
                agent_id: self.agent_id.clone(),
                expected,
                actual: self.reputation_bps,
            });
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct ReputationCheckpointHashPayload<'a> {
    chain_id: &'a str,
    epoch: u64,
    registry_hash: &'a Digest32,
    reputations: &'a BTreeMap<String, AgentReputation>,
}

/// Human-quorum-signed canonical CBOR reputation checkpoint persisted across restarts and epochs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationCheckpoint {
    pub chain_id: String,
    pub epoch: u64,
    pub registry_hash: Digest32,
    pub reputations: BTreeMap<String, AgentReputation>,
    pub checkpoint_hash: Digest32,
    pub human_signatures: Vec<RegistryHumanSignature>,
}

impl ReputationCheckpoint {
    pub fn compute_hash(&self) -> Result<Digest32, ReputationError> {
        let payload = ReputationCheckpointHashPayload {
            chain_id: &self.chain_id,
            epoch: self.epoch,
            registry_hash: &self.registry_hash,
            reputations: &self.reputations,
        };
        canonical_hash_domain(REPUTATION_CHECKPOINT_DOMAIN, &payload)
            .map_err(ReputationError::SerializationError)
    }

    /// Verifies canonical CBOR digest, per-agent score consistency, and Ed25519 human quorum
    /// signatures against `signing_registry`.
    pub fn verify(
        &self,
        signing_registry: &GovernanceRegistry,
    ) -> Result<Vec<String>, ReputationError> {
        signing_registry.validate_structure_and_hash()?;
        if self.chain_id != signing_registry.chain_id {
            return Err(ReputationError::CheckpointChainIdMismatch {
                expected: signing_registry.chain_id.clone(),
                actual: self.chain_id.clone(),
            });
        }
        if self.epoch > signing_registry.epoch {
            return Err(ReputationError::CheckpointEpochAheadOfRegistry {
                checkpoint_epoch: self.epoch,
                registry_epoch: signing_registry.epoch,
            });
        }
        let expected_hash = self.compute_hash()?;
        if self.checkpoint_hash != expected_hash {
            return Err(ReputationError::CheckpointHashMismatch {
                expected: expected_hash.to_hex(),
                actual: self.checkpoint_hash.to_hex(),
            });
        }
        for (agent_id, rep) in &self.reputations {
            if rep.agent_id() != agent_id {
                return Err(ReputationError::AgentKeyMismatch {
                    agent_id: agent_id.clone(),
                });
            }
            rep.validate_score()?;
        }
        let signers = verify_ed25519_quorum_over_digest(
            &self.checkpoint_hash,
            &self.human_signatures,
            &signing_registry.human_signers,
            signing_registry.human_quorum_threshold,
        )?;
        Ok(signers)
    }
}

/// Fail-closed reputation tracker admitting only Ed25519 keys registered in the active
/// `GovernanceRegistry`, with cold-start baselines, non-linear dispute decay, and
/// signed cross-epoch checkpointing.
#[derive(Clone, Debug)]
pub struct AgentReputationTracker {
    registry: Option<GovernanceRegistry>,
    admitted_agents: BTreeMap<String, [u8; 32]>,
    reputations: BTreeMap<String, AgentReputation>,
}

impl AgentReputationTracker {
    /// Initializes a tracker anchored to a verified genesis `GovernanceRegistry`.
    pub fn from_registry(registry: GovernanceRegistry) -> Result<Self, ReputationError> {
        registry.verify_genesis()?;
        let admitted_agents = registry.admitted_agents.clone();
        Ok(Self {
            registry: Some(registry),
            admitted_agents,
            reputations: BTreeMap::new(),
        })
    }

    /// Initializes a tracker anchored to an already-verified `GovernanceRegistry` snapshot
    /// (for example, a verified successor epoch).
    pub fn from_verified_registry(registry: GovernanceRegistry) -> Result<Self, ReputationError> {
        registry.validate_structure_and_hash()?;
        let admitted_agents = registry.admitted_agents.clone();
        Ok(Self {
            registry: Some(registry),
            admitted_agents,
            reputations: BTreeMap::new(),
        })
    }

    /// Crate-internal constructor for `BftConsensusSimulator::new(ValidatorSet)`, enforcing
    /// Ed25519 key admission against the validator set.
    pub(crate) fn from_admitted_keys(admitted_agents: BTreeMap<String, [u8; 32]>) -> Self {
        Self {
            registry: None,
            admitted_agents,
            reputations: BTreeMap::new(),
        }
    }

    /// Restores reputation state from a human-quorum-signed [`ReputationCheckpoint`],
    /// preserving historical dispute penalties across node restarts and epoch transitions.
    pub fn from_signed_checkpoint(
        active_registry: GovernanceRegistry,
        checkpoint_registry: &GovernanceRegistry,
        checkpoint: &ReputationCheckpoint,
    ) -> Result<Self, ReputationError> {
        active_registry.validate_structure_and_hash()?;
        checkpoint.verify(checkpoint_registry)?;
        if checkpoint.chain_id != active_registry.chain_id {
            return Err(ReputationError::CheckpointChainIdMismatch {
                expected: active_registry.chain_id.clone(),
                actual: checkpoint.chain_id.clone(),
            });
        }
        if checkpoint.epoch > active_registry.epoch {
            return Err(ReputationError::CheckpointEpochAheadOfRegistry {
                checkpoint_epoch: checkpoint.epoch,
                registry_epoch: active_registry.epoch,
            });
        }

        let admitted_agents = active_registry.admitted_agents.clone();
        let mut reputations = BTreeMap::new();
        for (agent_id, rep) in &checkpoint.reputations {
            if let Some(active_key) = admitted_agents.get(agent_id) {
                if rep.verifying_key() != active_key {
                    return Err(ReputationError::AgentKeyMismatch {
                        agent_id: agent_id.clone(),
                    });
                }
                reputations.insert(agent_id.clone(), rep.clone());
            }
        }

        Ok(Self {
            registry: Some(active_registry),
            admitted_agents,
            reputations,
        })
    }

    /// Rotates the active `GovernanceRegistry` to a strictly monotonic successor epoch,
    /// preserving reputation history for agents that remain admitted under the same Ed25519 key.
    pub fn rotate_registry(
        &mut self,
        next_registry: GovernanceRegistry,
    ) -> Result<(), ReputationError> {
        match &self.registry {
            Some(current) => {
                next_registry.verify_successor(current)?;
            }
            None => {
                next_registry.verify_genesis()?;
            }
        }
        let next_agents = next_registry.admitted_agents.clone();
        self.reputations
            .retain(|agent_id, rep| next_agents.get(agent_id) == Some(rep.verifying_key()));
        self.admitted_agents = next_agents;
        self.registry = Some(next_registry);
        Ok(())
    }

    /// Exports a human-quorum-signed canonical CBOR [`ReputationCheckpoint`] for persistence.
    pub fn export_signed_checkpoint(
        &self,
        human_co_signers: &[(&str, &SigningKey)],
    ) -> Result<ReputationCheckpoint, ReputationError> {
        let registry = self
            .registry
            .as_ref()
            .ok_or(ReputationError::NoSignedRegistryForCheckpoint)?;
        let mut checkpoint = ReputationCheckpoint {
            chain_id: registry.chain_id.clone(),
            epoch: registry.epoch,
            registry_hash: registry.registry_hash,
            reputations: self.reputations.clone(),
            checkpoint_hash: Digest32::ZERO,
            human_signatures: Vec::new(),
        };
        checkpoint.checkpoint_hash = checkpoint.compute_hash()?;
        checkpoint.human_signatures = human_co_signers
            .iter()
            .map(|(signer_id, sk)| RegistryHumanSignature {
                signer_id: (*signer_id).to_string(),
                signature: sk.sign(&checkpoint.checkpoint_hash.0).to_bytes().to_vec(),
            })
            .collect();
        checkpoint.verify(registry)?;
        Ok(checkpoint)
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentReputation> {
        self.reputations.get(agent_id)
    }

    pub fn get_mut(&mut self, agent_id: &str) -> Option<&mut AgentReputation> {
        self.reputations.get_mut(agent_id)
    }

    pub fn is_admitted(&self, agent_id: &str) -> bool {
        self.admitted_agents.contains_key(agent_id)
    }

    /// Internal helper used by BFT consensus slashing to record a dispute for a
    /// known validator in the active `ValidatorSet`.
    pub(crate) fn record_validator_dispute(&mut self, validator_id: &str) {
        if let Ok(rep) = self.get_or_register(validator_id) {
            rep.record_dispute();
        }
    }

    /// Returns a mutable handle to an admitted agent's reputation, initializing it at
    /// `COLD_START_REPUTATION_BPS` on first access. Rejects unregistered agent IDs fail-closed.
    pub fn get_or_register(
        &mut self,
        agent_id: &str,
    ) -> Result<&mut AgentReputation, ReputationError> {
        let key_bytes = self
            .admitted_agents
            .get(agent_id)
            .copied()
            .ok_or_else(|| ReputationError::UnregisteredAgent(agent_id.to_string()))?;

        let entry = self
            .reputations
            .entry(agent_id.to_string())
            .or_insert_with(|| AgentReputation::new(agent_id.to_string(), key_bytes));

        if entry.verifying_key() != &key_bytes {
            return Err(ReputationError::AgentKeyMismatch {
                agent_id: agent_id.to_string(),
            });
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::test_helpers::*;

    #[test]
    fn test_probe9_sybil_whitewashing_blocked_and_cold_start_enforced() {
        let (registry, _, _) = make_test_genesis_registry();
        let mut tracker = AgentReputationTracker::from_registry(registry).unwrap();

        // 1. Unregistered Sybil identity is strictly rejected
        assert_eq!(
            tracker.get_or_register("sybil-fresh-id"),
            Err(ReputationError::UnregisteredAgent(
                "sybil-fresh-id".to_string()
            ))
        );

        // 2. Admitted key starts at cold-start baseline strictly below MAX_REPUTATION_BPS
        let rep = tracker.get_or_register("agent_0").unwrap();
        assert_eq!(rep.agent_id(), "agent_0");
        assert_eq!(rep.reputation_bps(), COLD_START_REPUTATION_BPS);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);

        // 3. Successes gradually build reputation; disputes apply non-linear quadratic decay
        rep.record_successes(10);
        let after_10_successes = rep.reputation_bps();
        assert!(after_10_successes > COLD_START_REPUTATION_BPS);
        assert!(after_10_successes < MAX_REPUTATION_BPS);

        // A dispute immediately drops score
        rep.record_dispute();
        let after_1_dispute = rep.reputation_bps();
        assert!(after_1_dispute < after_10_successes);

        rep.record_dispute();
        let after_2_disputes = rep.reputation_bps();
        assert!(after_2_disputes < after_1_dispute);
        // Non-linear penalty: 2nd dispute imposes larger marginal weight (15 vs 10)
        assert_eq!(after_1_dispute, 4_583);
        assert_eq!(after_2_disputes, 2_500);
    }

    #[test]
    fn test_signed_checkpoint_preserves_penalties_across_restarts_and_epochs() {
        let (genesis, humans, _) = make_test_genesis_registry();
        let mut tracker = AgentReputationTracker::from_registry(genesis.clone()).unwrap();

        {
            let rep = tracker.get_or_register("agent_0").unwrap();
            rep.record_successes(10);
            rep.record_disputes(3);
        }
        let penalized_bps = tracker.get("agent_0").unwrap().reputation_bps();
        assert!(penalized_bps < COLD_START_REPUTATION_BPS);

        let signers: Vec<(&str, &SigningKey)> = humans[..2]
            .iter()
            .map(|(id, sk)| (id.as_str(), sk))
            .collect();
        let checkpoint = tracker.export_signed_checkpoint(&signers).unwrap();

        // Canonical CBOR roundtrip of signed checkpoint
        let cbor_bytes = crate::to_canonical_cbor(&checkpoint).unwrap();
        let decoded: ReputationCheckpoint = ciborium::from_reader(cbor_bytes.as_slice()).unwrap();
        assert_eq!(decoded, checkpoint);

        // Tampering with checkpoint score is rejected
        let mut tampered = checkpoint.clone();
        tampered
            .reputations
            .get_mut("agent_0")
            .unwrap()
            .reputation_bps = MAX_REPUTATION_BPS;
        assert!(matches!(
            tampered.verify(&genesis),
            Err(ReputationError::CheckpointHashMismatch { .. })
        ));

        // Rotate to epoch 2 keeping agent_0 and admitting agent_4
        let epoch2_agents = make_signing_keys("agent", 5, 200);
        let epoch2 = GovernanceRegistry::new_signed_successor(
            &genesis,
            2,
            2,
            humans
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            epoch2_agents
                .iter()
                .map(|(id, sk)| (id.clone(), sk.verifying_key())),
            vec![TEST_RSI_PUBKEY_EPOCH_2.to_string()],
            &signers,
        )
        .unwrap();

        // Reloading from signed checkpoint preserves agent_0's penalty while new agent_4 starts cold
        let mut restored =
            AgentReputationTracker::from_signed_checkpoint(epoch2, &genesis, &decoded).unwrap();
        assert_eq!(
            restored.get("agent_0").unwrap().reputation_bps(),
            penalized_bps
        );
        assert_eq!(restored.get("agent_0").unwrap().disputed_inferences(), 3);
        assert_eq!(
            restored
                .get_or_register("agent_4")
                .unwrap()
                .reputation_bps(),
            COLD_START_REPUTATION_BPS
        );
    }

    #[test]
    fn test_reputation_survives_u64_max_without_overflow_and_roundtrips_canonical_cbor() {
        let mut rep = AgentReputation::new("agent-extreme".to_string(), [0x11; 32]);
        rep.record_disputes(u64::MAX);
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);
        assert_eq!(rep.reputation_score(), 0.0);

        let encoded = crate::to_canonical_cbor(&rep)
            .expect("AgentReputation must serialize to canonical CBOR without floats");
        let decoded: AgentReputation = ciborium::from_reader(encoded.as_slice())
            .expect("AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded, rep);

        // Even u64::MAX successes cannot dilute u64::MAX non-linear disputes
        rep.record_successes(u64::MAX);
        rep.record_success();
        assert_eq!(rep.successful_inferences(), u64::MAX);
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);
    }
}
