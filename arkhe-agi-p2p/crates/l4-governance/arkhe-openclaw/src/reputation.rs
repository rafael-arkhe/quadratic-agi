pub use arkhe_consensus_core::CONSERVATIVE_INITIAL_REPUTATION_BPS;
use arkhe_consensus_core::{
    ConsensusCoreError, EquivocationEvidence, SlashRecord, ValidatorRegistry,
};
use arkhe_core::Digest32;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const MAX_REPUTATION_BPS: u32 = 10_000;
pub const INITIAL_REPUTATION_BPS: u32 = 2_000;
pub const DEFAULT_MIN_BOND: u64 = 1_000;

const PRIOR_SUCCESSES: u128 = 2;
const PRIOR_TOTAL: u128 = 10;
const DISPUTE_WEIGHT: u128 = 5;
const AGENT_REGISTRATION_DOMAIN: &str = "ARKHE:OPENCLAW:AGENT_REGISTRATION:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ReputationError {
    #[error("Caução insuficiente para registro do agente: fornecido {provided}, mínimo exigido {required}")]
    InsufficientBond { provided: u64, required: u64 },
    #[error("Hash da transação de caução não pode ser nulo")]
    ZeroBondTxHash,
    #[error("Chave pública Ed25519 inválida para registro de identidade")]
    InvalidPublicKey,
    #[error("Prova de registro sem assinatura Ed25519")]
    UnsignedRegistration,
    #[error(
        "Assinatura Ed25519 malformada no registro: esperado {expected} bytes, obtido {actual}"
    )]
    MalformedSignature { expected: usize, actual: usize },
    #[error("Assinatura Ed25519 inválida no registro do agente '{agent_id}'")]
    InvalidSignature { agent_id: String },
    #[error("Agente já registrado no rastreador de reputação: {0}")]
    AgentAlreadyRegistered(String),
    #[error("Chave pública divergente para o agente já registrado '{agent_id}'")]
    PublicKeyMismatch { agent_id: String },
    #[error("Erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
}

#[derive(Serialize)]
struct RegistrationSigningPayload<'a> {
    agent_id: &'a str,
    public_key: &'a [u8; 32],
    bond_amount: u64,
    bond_tx_hash: &'a Digest32,
}

/// Cryptographically signed identity and minimum-bond proof required to register
/// a new agent in [`AgentReputationTracker`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationProof {
    pub agent_id: String,
    pub public_key: [u8; 32],
    pub bond_amount: u64,
    pub bond_tx_hash: Digest32,
    pub signature: Vec<u8>,
}

impl RegistrationProof {
    pub fn signing_digest(&self) -> Result<Digest32, ReputationError> {
        let payload = RegistrationSigningPayload {
            agent_id: &self.agent_id,
            public_key: &self.public_key,
            bond_amount: self.bond_amount,
            bond_tx_hash: &self.bond_tx_hash,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| ReputationError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(AGENT_REGISTRATION_DOMAIN, &encoded))
    }

    pub fn new_signed(
        agent_id: impl Into<String>,
        bond_amount: u64,
        bond_tx_hash: Digest32,
        signing_key: &SigningKey,
    ) -> Result<Self, ReputationError> {
        let mut proof = Self {
            agent_id: agent_id.into(),
            public_key: signing_key.verifying_key().to_bytes(),
            bond_amount,
            bond_tx_hash,
            signature: Vec::new(),
        };
        let digest = proof.signing_digest()?;
        let sig = signing_key.sign(digest.as_bytes());
        proof.signature = sig.to_bytes().to_vec();
        Ok(proof)
    }

    pub fn verify(&self, min_bond: u64) -> Result<(), ReputationError> {
        if self.bond_amount < min_bond {
            return Err(ReputationError::InsufficientBond {
                provided: self.bond_amount,
                required: min_bond,
            });
        }
        if self.bond_tx_hash == Digest32::ZERO {
            return Err(ReputationError::ZeroBondTxHash);
        }
        let verifying_key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| ReputationError::InvalidPublicKey)?;
        if self.signature.is_empty() {
            return Err(ReputationError::UnsignedRegistration);
        }
        if self.signature.len() != 64 {
            return Err(ReputationError::MalformedSignature {
                expected: 64,
                actual: self.signature.len(),
            });
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.signature);
        let signature = Signature::from_bytes(&sig_bytes);
        let digest = self.signing_digest()?;
        verifying_key
            .verify_strict(digest.as_bytes(), &signature)
            .map_err(|_| ReputationError::InvalidSignature {
                agent_id: self.agent_id.clone(),
            })?;
        Ok(())
    }
}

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
            reputation_bps: INITIAL_REPUTATION_BPS,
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
        let damped_successes = successes.saturating_add(PRIOR_SUCCESSES);
        let weighted_disputes = u128::from(self.disputed_inferences).saturating_mul(DISPUTE_WEIGHT);
        let total = PRIOR_TOTAL
            .saturating_add(successes)
            .saturating_add(weighted_disputes);
        let scaled = damped_successes.saturating_mul(u128::from(MAX_REPUTATION_BPS));
        let bps = scaled
            .checked_div(total)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(INITIAL_REPUTATION_BPS);
        self.reputation_bps = bps.min(MAX_REPUTATION_BPS);
    }
}

pub struct AgentReputationTracker {
    reputations: HashMap<String, AgentReputation>,
    registered_keys: HashMap<String, [u8; 32]>,
    min_bond: u64,
    registry: ValidatorRegistry,
}

impl AgentReputationTracker {
    pub fn new() -> Self {
        Self::with_min_bond(DEFAULT_MIN_BOND)
    }

    pub fn with_min_bond(min_bond: u64) -> Self {
        Self {
            reputations: HashMap::new(),
            registered_keys: HashMap::new(),
            min_bond,
            registry: ValidatorRegistry::new(),
        }
    }

    pub fn min_bond(&self) -> u64 {
        self.min_bond
    }

    pub fn get(&self, agent_id: &str) -> Option<&AgentReputation> {
        self.reputations.get(agent_id)
    }

    pub fn get_mut(&mut self, agent_id: &str) -> Option<&mut AgentReputation> {
        self.reputations.get_mut(agent_id)
    }

    /// Registers a new agent only after verifying its Ed25519 identity signature
    /// and minimum bond proof.
    pub fn register(
        &mut self,
        proof: &RegistrationProof,
    ) -> Result<&mut AgentReputation, ReputationError> {
        if self.reputations.contains_key(&proof.agent_id) {
            return Err(ReputationError::AgentAlreadyRegistered(
                proof.agent_id.clone(),
            ));
        }
        proof.verify(self.min_bond)?;
        self.registered_keys
            .insert(proof.agent_id.clone(), proof.public_key);
        Ok(self
            .reputations
            .entry(proof.agent_id.clone())
            .or_insert_with(|| AgentReputation::new(proof.agent_id.clone())))
    }

    /// Returns an existing agent's reputation (verifying public key ownership)
    /// or registers the agent after verifying its identity signature and minimum bond proof.
    pub fn get_or_register(
        &mut self,
        proof: &RegistrationProof,
    ) -> Result<&mut AgentReputation, ReputationError> {
        proof.verify(self.min_bond)?;
        if let Some(existing_key) = self.registered_keys.get(&proof.agent_id) {
            if existing_key != &proof.public_key {
                return Err(ReputationError::PublicKeyMismatch {
                    agent_id: proof.agent_id.clone(),
                });
            }
        } else {
            self.registered_keys
                .insert(proof.agent_id.clone(), proof.public_key);
        }
        Ok(self
            .reputations
            .entry(proof.agent_id.clone())
            .or_insert_with(|| AgentReputation::new(proof.agent_id.clone())))
    }

    /// Internal helper used by BFT consensus slashing to record a dispute for a
    /// known validator in the active `ValidatorSet`.
    pub(crate) fn record_validator_dispute(&mut self, validator_id: &str) {
        self.reputations
            .entry(validator_id.to_string())
            .or_insert_with(|| AgentReputation::new(validator_id.to_string()))
            .record_dispute();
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
        self.registered_keys
            .insert(agent_id.to_string(), ed25519_pubkey);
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

    fn make_signing_key(seed_byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed_byte; 32])
    }

    fn make_valid_proof(agent_id: &str, seed_byte: u8, bond_amount: u64) -> RegistrationProof {
        let sk = make_signing_key(seed_byte);
        let bond_tx = arkhe_core::hash_blake3(format!("bond-{agent_id}-{bond_amount}").as_bytes());
        RegistrationProof::new_signed(agent_id, bond_amount, bond_tx, &sk).unwrap()
    }

    #[test]
    fn test_reputation_starts_at_2000_bps_with_prior_damping() {
        let mut tracker = AgentReputationTracker::new();
        let proof = make_valid_proof("agent-007", 7, DEFAULT_MIN_BOND);
        let rep = tracker.register(&proof).unwrap();
        assert_eq!(rep.agent_id(), "agent-007");
        assert_eq!(rep.reputation_bps(), INITIAL_REPUTATION_BPS);
        assert_eq!(rep.reputation_score(), 0.2);

        // One success ramps up gradually instead of jumping to 10_000 bps
        rep.record_success();
        assert_eq!(rep.successful_inferences(), 1);
        assert_eq!(rep.disputed_inferences(), 0);
        assert_eq!(rep.reputation_bps(), 2_727); // (2 + 1) * 10_000 / (10 + 1)
        assert!(rep.reputation_bps() > INITIAL_REPUTATION_BPS);
        assert!(rep.reputation_bps() < MAX_REPUTATION_BPS);

        // A dispute immediately drops score below initial prior
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), 1);
        assert_eq!(rep.reputation_bps(), 1_875); // (2 + 1) * 10_000 / (10 + 1 + 5)
        assert!(rep.reputation_bps() < INITIAL_REPUTATION_BPS);
    }

    #[test]
    fn test_registration_requires_valid_signature_and_minimum_bond() {
        let mut tracker = AgentReputationTracker::with_min_bond(5_000);

        // Insufficient bond rejected
        let low_bond = make_valid_proof("agent-low", 1, 4_999);
        assert_eq!(
            tracker.register(&low_bond).unwrap_err(),
            ReputationError::InsufficientBond {
                provided: 4_999,
                required: 5_000,
            }
        );

        // Zero bond tx hash rejected
        let sk = make_signing_key(2);
        let zero_tx =
            RegistrationProof::new_signed("agent-zero-tx", 5_000, Digest32::ZERO, &sk).unwrap();
        assert_eq!(
            tracker.register(&zero_tx).unwrap_err(),
            ReputationError::ZeroBondTxHash
        );

        // Forged signature rejected
        let mut forged = make_valid_proof("agent-forged", 3, 5_000);
        forged.signature[0] ^= 0xFF;
        assert_eq!(
            tracker.register(&forged).unwrap_err(),
            ReputationError::InvalidSignature {
                agent_id: "agent-forged".into(),
            }
        );

        // Valid proof succeeds, duplicate registration rejected
        let valid = make_valid_proof("agent-ok", 4, 5_000);
        assert!(tracker.register(&valid).is_ok());
        assert_eq!(
            tracker.register(&valid).unwrap_err(),
            ReputationError::AgentAlreadyRegistered("agent-ok".into())
        );

        // get_or_register with mismatched pubkey rejected
        let imposter = make_valid_proof("agent-ok", 9, 5_000);
        assert_eq!(
            tracker.get_or_register(&imposter).unwrap_err(),
            ReputationError::PublicKeyMismatch {
                agent_id: "agent-ok".into(),
            }
        );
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
        tracker
            .get_mut("agent-bonded")
            .unwrap()
            .record_successes(10);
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
        // (2 + 2) * 10_000 / (10 + 2 + 5) = 40_000 / 17 = 2_352
        assert_eq!(decoded.reputation_bps(), 2_352);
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
