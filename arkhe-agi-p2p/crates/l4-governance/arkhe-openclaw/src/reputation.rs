use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_REPUTATION_BPS: u32 = 10_000;
/// Cold-start baseline reputation for newly registered agents (10%).
/// Strictly below `MAX_REPUTATION_BPS` to prevent Sybil whitewashing.
pub const INITIAL_REPUTATION_BPS: u32 = 1_000;
/// Minimum number of verified inferences required to graduate from cold-start ramp.
pub const MIN_BURN_IN_INFERENCES: u64 = 20;

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ReputationError {
    #[error("Agente não registrado no rastreador de reputação: {0}")]
    UnregisteredAgent(String),
    #[error("Agente já registrado no rastreador de reputação: {0}")]
    DuplicateAgentId(String),
    #[error(
        "Chave pública Ed25519 duplicada para '{agent_id}' (já vinculada a '{existing_agent_id}')"
    )]
    DuplicateVerifyingKey {
        agent_id: String,
        existing_agent_id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReputation {
    agent_id: String,
    successful_inferences: u64,
    disputed_inferences: u64,
    reputation_bps: u32, // bounded [0, MAX_REPUTATION_BPS]
}

impl AgentReputation {
    pub fn new(agent_id: String) -> Self {
        Self {
            agent_id,
            successful_inferences: 0,
            disputed_inferences: 0,
            reputation_bps: INITIAL_REPUTATION_BPS,
        }
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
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

    pub fn is_burned_in(&self) -> bool {
        self.successful_inferences >= MIN_BURN_IN_INFERENCES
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

    /// Deterministic integer-only scoring with cold-start burn-in ramp and exponential
    /// multiplicative dispute decay (`base_bps >> disputed_inferences.min(31)`).
    ///
    /// Cheap successful inferences cannot linearly dilute recorded disputes.
    fn update_score(&mut self) {
        let ramp_range = u128::from(MAX_REPUTATION_BPS - INITIAL_REPUTATION_BPS);
        let burned_in_steps = u128::from(self.successful_inferences.min(MIN_BURN_IN_INFERENCES));
        let earned_ramp = burned_in_steps
            .saturating_mul(ramp_range)
            .checked_div(u128::from(MIN_BURN_IN_INFERENCES))
            .unwrap_or(0);
        let base_bps = u128::from(INITIAL_REPUTATION_BPS)
            .saturating_add(earned_ramp)
            .min(u128::from(MAX_REPUTATION_BPS));

        let shift = self.disputed_inferences.min(31) as u32;
        let decayed = base_bps >> shift;
        self.reputation_bps = u32::try_from(decayed).unwrap_or(0).min(MAX_REPUTATION_BPS);
    }
}

/// Authenticated reputation tracker requiring Ed25519 `VerifyingKey` registration
/// for every tracked agent ID.
#[derive(Clone, Debug)]
pub struct AgentReputationTracker {
    reputations: HashMap<String, AgentReputation>,
    registered_keys: HashMap<String, VerifyingKey>,
    key_owners: HashMap<[u8; 32], String>,
}

impl AgentReputationTracker {
    pub fn new() -> Self {
        Self {
            reputations: HashMap::new(),
            registered_keys: HashMap::new(),
            key_owners: HashMap::new(),
        }
    }

    /// Registers an agent with its authenticated Ed25519 `VerifyingKey` at cold-start reputation.
    ///
    /// Rejects duplicate agent IDs and Sybil aliases reusing an existing `VerifyingKey`.
    pub fn register_agent(
        &mut self,
        agent_id: impl Into<String>,
        verifying_key: VerifyingKey,
    ) -> Result<&mut AgentReputation, ReputationError> {
        let agent_id = agent_id.into();
        if self.reputations.contains_key(&agent_id) {
            return Err(ReputationError::DuplicateAgentId(agent_id));
        }
        let key_bytes = verifying_key.to_bytes();
        if let Some(existing_agent_id) = self.key_owners.get(&key_bytes) {
            return Err(ReputationError::DuplicateVerifyingKey {
                agent_id,
                existing_agent_id: existing_agent_id.clone(),
            });
        }
        self.registered_keys.insert(agent_id.clone(), verifying_key);
        self.key_owners.insert(key_bytes, agent_id.clone());
        self.reputations
            .insert(agent_id.clone(), AgentReputation::new(agent_id.clone()));
        Ok(self
            .reputations
            .get_mut(&agent_id)
            .expect("just inserted registered agent"))
    }

    pub fn is_registered(&self, agent_id: &str) -> bool {
        self.registered_keys.contains_key(agent_id)
    }

    pub fn verifying_key(&self, agent_id: &str) -> Option<&VerifyingKey> {
        self.registered_keys.get(agent_id)
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentReputation> {
        self.reputations.get(agent_id)
    }

    pub fn get_mut(&mut self, agent_id: &str) -> Result<&mut AgentReputation, ReputationError> {
        self.reputations
            .get_mut(agent_id)
            .ok_or_else(|| ReputationError::UnregisteredAgent(agent_id.to_string()))
    }

    pub fn record_success(&mut self, agent_id: &str) -> Result<u32, ReputationError> {
        let rep = self.get_mut(agent_id)?;
        rep.record_success();
        Ok(rep.reputation_bps())
    }

    pub fn record_dispute(&mut self, agent_id: &str) -> Result<u32, ReputationError> {
        let rep = self.get_mut(agent_id)?;
        rep.record_dispute();
        Ok(rep.reputation_bps())
    }
}

impl Default for AgentReputationTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_ann_spec::canonical_codec::{from_canonical_cbor, to_canonical_cbor};
    use ed25519_dalek::SigningKey;

    fn make_verifying_key(seed_id: u64) -> VerifyingKey {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&seed_id.to_le_bytes());
        SigningKey::from_bytes(&seed).verifying_key()
    }

    #[test]
    fn test_reputation_cold_start_burn_in_and_exponential_decay() {
        let mut tracker = AgentReputationTracker::new();
        let vk = make_verifying_key(7);
        let rep = tracker.register_agent("agent-007", vk).unwrap();
        assert_eq!(rep.agent_id(), "agent-007");
        assert_eq!(rep.reputation_bps(), INITIAL_REPUTATION_BPS);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);
        assert!(!rep.is_burned_in());

        // Single success moves up along the burn-in ramp, still far below MAX_REPUTATION_BPS
        rep.record_success();
        assert_eq!(rep.successful_inferences(), 1);
        assert_eq!(rep.disputed_inferences(), 0);
        assert_eq!(rep.reputation_bps(), 1_450);
        assert!(!rep.is_burned_in());

        // Complete burn-in to reach MAX_REPUTATION_BPS
        rep.record_successes(MIN_BURN_IN_INFERENCES - 1);
        assert!(rep.is_burned_in());
        assert_eq!(rep.reputation_bps(), MAX_REPUTATION_BPS);
        assert_eq!(rep.reputation_score(), 1.0);

        // One dispute halves the score (exponential decay)
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.reputation_bps(), 5_000);

        // Flooding cheap successes CANNOT dilute the dispute back up
        rep.record_successes(100_000);
        assert_eq!(rep.reputation_bps(), 5_000);

        // Additional disputes decay exponentially: 5000 -> 2500 -> 1250
        rep.record_dispute();
        assert_eq!(rep.reputation_bps(), 2_500);
        rep.record_dispute();
        assert_eq!(rep.reputation_bps(), 1_250);
    }

    #[test]
    fn test_tracker_rejects_unregistered_and_sybil_aliases() {
        let mut tracker = AgentReputationTracker::new();

        // Unregistered agent IDs are rejected fail-closed
        assert_eq!(
            tracker.get_mut("unregistered-sybil"),
            Err(ReputationError::UnregisteredAgent(
                "unregistered-sybil".into()
            ))
        );
        assert_eq!(
            tracker.record_success("unregistered-sybil"),
            Err(ReputationError::UnregisteredAgent(
                "unregistered-sybil".into()
            ))
        );
        assert_eq!(
            tracker.record_dispute("unregistered-sybil"),
            Err(ReputationError::UnregisteredAgent(
                "unregistered-sybil".into()
            ))
        );

        let vk1 = make_verifying_key(1);
        tracker.register_agent("agent-1", vk1).unwrap();

        // Duplicate agent_id rejected
        assert_eq!(
            tracker.register_agent("agent-1", make_verifying_key(2)),
            Err(ReputationError::DuplicateAgentId("agent-1".into()))
        );

        // Sybil alias reusing the same Ed25519 key rejected
        assert_eq!(
            tracker.register_agent("agent-1-sybil", vk1),
            Err(ReputationError::DuplicateVerifyingKey {
                agent_id: "agent-1-sybil".into(),
                existing_agent_id: "agent-1".into(),
            })
        );

        // Probe 9: Fresh key starts at cold-start baseline (1_000 bps), strictly below 10_000 bps
        let vk_fresh = make_verifying_key(99);
        let fresh = tracker.register_agent("agent-fresh", vk_fresh).unwrap();
        assert_eq!(fresh.reputation_bps(), INITIAL_REPUTATION_BPS);
        assert!(fresh.reputation_bps() < MAX_REPUTATION_BPS);
    }

    #[test]
    fn test_reputation_canonical_cbor_roundtrip() {
        let mut rep = AgentReputation::new("agent-cbor".into());
        rep.record_success();
        rep.record_success();
        rep.record_dispute();

        let encoded = to_canonical_cbor(&rep).unwrap();
        let decoded: AgentReputation = from_canonical_cbor(&encoded).unwrap();
        assert_eq!(rep, decoded);
        // base_bps = 1000 + (2 * 9000 / 20) = 1900; 1900 >> 1 = 950
        assert_eq!(decoded.reputation_bps(), 950);
    }

    #[test]
    fn test_reputation_survives_u64_max_without_overflow_and_roundtrips_canonical_cbor() {
        let mut rep = AgentReputation::new("agent-extreme".to_string());
        rep.record_disputes(u64::MAX);
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);
        assert_eq!(rep.reputation_score(), 0.0);

        let encoded = to_canonical_cbor(&rep)
            .expect("AgentReputation must serialize to canonical CBOR without floats");
        let decoded: AgentReputation =
            from_canonical_cbor(&encoded).expect("AgentReputation must deserialize from CBOR");
        assert_eq!(decoded, rep);

        // u64::MAX successes + u64::MAX disputes still decays to 0 (no dilution, no overflow)
        rep.record_successes(u64::MAX);
        rep.record_success();
        assert_eq!(rep.successful_inferences(), u64::MAX);
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);

        let encoded_max = to_canonical_cbor(&rep)
            .expect("maxed AgentReputation must serialize to canonical CBOR");
        let decoded_max: AgentReputation = from_canonical_cbor(&encoded_max)
            .expect("maxed AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded_max, rep);
    }
}
