pub use arkhe_consensus_core::CONSERVATIVE_INITIAL_REPUTATION_BPS;
use arkhe_consensus_core::{
    ConsensusCoreError, EquivocationEvidence, SlashRecord, ValidatorRegistry,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_REPUTATION_BPS: u32 = 10_000;
const DISPUTE_WEIGHT: u128 = 5;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentReputation {
    agent_id: String,
    successful_inferences: u64,
    disputed_inferences: u64,
    reputation_bps: u32, // bounded [0, 10_000]
    #[serde(default)]
    bonded: bool,
    #[serde(default)]
    bond_amount: u64,
    #[serde(default)]
    jailed: bool,
    #[serde(default)]
    slash_count: u32,
}

impl AgentReputation {
    pub fn new(agent_id: String) -> Self {
        Self {
            agent_id,
            successful_inferences: 0,
            disputed_inferences: 0,
            reputation_bps: MAX_REPUTATION_BPS,
            bonded: false,
            bond_amount: 0,
            jailed: false,
            slash_count: 0,
        }
    }

    /// Creates a newly bonded agent starting at the conservative baseline (`2_000` bps)
    /// to mitigate Sybil onboarding attacks.
    pub fn new_bonded(agent_id: String, bond_amount: u64) -> Result<Self, ConsensusCoreError> {
        if bond_amount == 0 {
            return Err(ConsensusCoreError::InvalidBond(agent_id));
        }
        Ok(Self {
            agent_id,
            successful_inferences: 0,
            disputed_inferences: 0,
            reputation_bps: CONSERVATIVE_INITIAL_REPUTATION_BPS,
            bonded: true,
            bond_amount,
            jailed: false,
            slash_count: 0,
        })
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

    pub fn reputation_score(&self) -> f64 {
        f64::from(self.reputation_bps) / f64::from(MAX_REPUTATION_BPS)
    }

    pub fn is_bonded(&self) -> bool {
        self.bonded
    }

    pub fn bond_amount(&self) -> u64 {
        self.bond_amount
    }

    pub fn is_jailed(&self) -> bool {
        self.jailed
    }

    pub fn slash_count(&self) -> u32 {
        self.slash_count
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

    /// Applies an immediate equivocation slash: zeros reputation and jails the agent.
    pub fn apply_equivocation_slash(&mut self) {
        self.jailed = true;
        self.reputation_bps = 0;
        self.slash_count = self.slash_count.saturating_add(1);
    }

    fn update_score(&mut self) {
        if self.jailed {
            self.reputation_bps = 0;
            return;
        }
        let successes = u128::from(self.successful_inferences);
        let weighted_disputes = u128::from(self.disputed_inferences).saturating_mul(DISPUTE_WEIGHT);
        let total = successes.saturating_add(weighted_disputes);
        let scaled = successes.saturating_mul(u128::from(MAX_REPUTATION_BPS));
        let bps = scaled
            .checked_div(total)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(if self.bonded {
                CONSERVATIVE_INITIAL_REPUTATION_BPS
            } else {
                MAX_REPUTATION_BPS
            });
        self.reputation_bps = bps.min(MAX_REPUTATION_BPS);
    }
}

pub struct AgentReputationTracker {
    reputations: HashMap<String, AgentReputation>,
    registry: ValidatorRegistry,
}

impl AgentReputationTracker {
    pub fn new() -> Self {
        Self {
            reputations: HashMap::new(),
            registry: ValidatorRegistry::new(),
        }
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentReputation> {
        self.reputations.get(agent_id)
    }

    pub fn get_or_register(&mut self, agent_id: &str) -> &mut AgentReputation {
        self.reputations
            .entry(agent_id.to_string())
            .or_insert_with(|| AgentReputation::new(agent_id.to_string()))
    }

    /// Registers a bonded agent with Ed25519 identity in the shared [`ValidatorRegistry`]
    /// starting at `CONSERVATIVE_INITIAL_REPUTATION_BPS` (`2_000` bps).
    pub fn register_bonded(
        &mut self,
        agent_id: &str,
        ed25519_pubkey: [u8; 32],
        bond_amount: u64,
    ) -> Result<&mut AgentReputation, ConsensusCoreError> {
        self.registry
            .onboard_bonded(agent_id, ed25519_pubkey, bond_amount)?;
        let rep = AgentReputation::new_bonded(agent_id.to_string(), bond_amount)?;
        self.reputations.insert(agent_id.to_string(), rep);
        Ok(self.reputations.get_mut(agent_id).expect("inserted"))
    }

    /// Registers a committee member (e.g. ML-DSA-65 DAG validator) in the shared [`ValidatorRegistry`]
    /// starting at `CONSERVATIVE_INITIAL_REPUTATION_BPS` (`2_000` bps).
    pub fn register_bonded_committee_member(
        &mut self,
        agent_id: &str,
        bond_amount: u64,
    ) -> Result<&mut AgentReputation, ConsensusCoreError> {
        self.registry
            .register_committee_member(agent_id, bond_amount)?;
        let rep = AgentReputation::new_bonded(agent_id.to_string(), bond_amount)?;
        self.reputations.insert(agent_id.to_string(), rep);
        Ok(self.reputations.get_mut(agent_id).expect("inserted"))
    }

    /// Slashes reputation to `0` bps and jails the offending agent upon verified [`EquivocationEvidence`].
    pub fn slash_for_equivocation(
        &mut self,
        evidence: &EquivocationEvidence,
    ) -> Result<SlashRecord, ConsensusCoreError> {
        let record = self.registry.record_equivocation(evidence)?;
        let entry = self
            .reputations
            .entry(evidence.author.clone())
            .or_insert_with(|| AgentReputation::new(evidence.author.clone()));
        entry.apply_equivocation_slash();
        Ok(record)
    }

    pub fn registry(&self) -> &ValidatorRegistry {
        &self.registry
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
    use ed25519_dalek::SigningKey;

    #[test]
    fn test_reputation() {
        let mut tracker = AgentReputationTracker::new();
        let rep = tracker.get_or_register("agent-007");
        assert_eq!(rep.agent_id(), "agent-007");
        assert_eq!(rep.reputation_bps(), MAX_REPUTATION_BPS);

        rep.record_success();
        assert_eq!(rep.successful_inferences(), 1);
        assert_eq!(rep.disputed_inferences(), 0);
        assert_eq!(rep.reputation_bps(), MAX_REPUTATION_BPS);
        assert_eq!(rep.reputation_score(), 1.0);

        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.reputation_bps(), 1_666);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);
        assert!(rep.reputation_score() < 1.0);
    }

    #[test]
    fn test_bonded_onboarding_starts_at_2000_bps_and_slashes_on_equivocation() {
        let mut tracker = AgentReputationTracker::new();
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let pk = sk.verifying_key().to_bytes();

        // Zero bond is rejected fail-closed
        assert!(tracker.register_bonded("agent-sybil", pk, 0).is_err());

        // Bonded onboarding starts at conservative 2_000 bps
        let rep = tracker.register_bonded("agent-bonded", pk, 500).unwrap();
        assert_eq!(rep.reputation_bps(), CONSERVATIVE_INITIAL_REPUTATION_BPS);
        assert_eq!(rep.reputation_bps(), 2_000);
        assert!(rep.is_bonded());
        assert!(!rep.is_jailed());

        // Verified equivocation evidence slashes reputation to 0 and jails the agent
        let evidence =
            EquivocationEvidence::new("agent-bonded", 2, [0x11; 32], [0x22; 32]).unwrap();
        let slash = tracker.slash_for_equivocation(&evidence).unwrap();
        assert_eq!(slash.previous_reputation_bps, 2_000);
        assert_eq!(slash.new_reputation_bps, 0);
        assert!(slash.jailed);

        let slashed = tracker.get("agent-bonded").unwrap();
        assert_eq!(slashed.reputation_bps(), 0);
        assert!(slashed.is_jailed());
        assert_eq!(slashed.slash_count(), 1);
        assert!(tracker.registry().is_jailed("agent-bonded"));

        // Subsequent successes cannot restore a jailed agent's reputation
        tracker.get_or_register("agent-bonded").record_successes(10);
        assert_eq!(tracker.get("agent-bonded").unwrap().reputation_bps(), 0);
    }

    #[test]
    fn test_reputation_canonical_cbor_roundtrip() {
        let mut rep = AgentReputation::new("agent-cbor".into());
        rep.record_success();
        rep.record_success();
        rep.record_dispute();

        let encoded = arkhe_core::to_canonical_cbor(&rep).unwrap();
        let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded).unwrap();
        assert_eq!(rep, decoded);
        assert_eq!(decoded.reputation_bps(), 2_857);
    }

    #[test]
    fn test_reputation_survives_u64_max_without_overflow_and_roundtrips_canonical_cbor() {
        let mut rep = AgentReputation::new("agent-extreme".to_string());
        rep.record_disputes(u64::MAX);
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);
        assert_eq!(rep.reputation_score(), 0.0);

        let encoded = arkhe_core::to_canonical_cbor(&rep)
            .expect("AgentReputation must serialize to canonical CBOR without floats");
        let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded)
            .expect("AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded, rep);

        // Also test u64::MAX successes + u64::MAX disputes
        rep.record_successes(u64::MAX);
        rep.record_success();
        assert_eq!(rep.successful_inferences(), u64::MAX);
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 1_666);

        let encoded_max = arkhe_core::to_canonical_cbor(&rep)
            .expect("maxed AgentReputation must serialize to canonical CBOR");
        let decoded_max: AgentReputation = arkhe_core::from_canonical_cbor(&encoded_max)
            .expect("maxed AgentReputation must deserialize from canonical CBOR");
        assert_eq!(decoded_max, rep);
    }
}
