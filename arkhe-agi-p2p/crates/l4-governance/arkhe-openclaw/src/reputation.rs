use arkhe_core::Digest32;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

/// Chave pública Ed25519 canônica de 32 bytes que identifica um validador no `ValidatorSet`.
pub type ValidatorPubkey = [u8; 32];

pub const MAX_REPUTATION_BPS: u32 = 10_000;
/// Garantia mínima padrão (stake em unidades base) exigida para inscrição de validador.
pub const DEFAULT_MIN_VALIDATOR_BOND: u64 = 100_000;
/// Número padrão de épocas probatórias antes que o validador tenha reputação efetiva para votação.
pub const DEFAULT_PROBATION_EPOCHS: u64 = 3;

const DISPUTE_WEIGHT: u128 = 5;
const REPUTATION_SNAPSHOT_DOMAIN: &str = "ARKHE:OPENCLAW:REPUTATION_SNAPSHOT:v1";

#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum ReputationError {
    #[error("chave pública Ed25519 inválida para o validador")]
    InvalidValidatorPubkey,
    #[error(
        "garantia insuficiente para inscrição: fornecido {provided}, mínimo exigido {minimum}"
    )]
    InsufficientBond { provided: u64, minimum: u64 },
    #[error("validador já inscrito no rastreador de reputação")]
    ValidatorAlreadyEnrolled,
    #[error("validador não inscrito no rastreador de reputação")]
    ValidatorNotEnrolled,
    #[error("erro de serialização CBOR canônica: {0}")]
    SerializationError(String),
    #[error("resumo criptográfico do snapshot de reputação divergente: esperado {expected}, obtido {actual}")]
    SnapshotDigestMismatch {
        expected: Digest32,
        actual: Digest32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AgentReputation {
    pubkey: ValidatorPubkey,
    bonded_stake: u64,
    enrolled_epoch: u64,
    successful_inferences: u64,
    disputed_inferences: u64,
    equivocation_slashes: u64,
    reputation_bps: u32, // bounded [0, 10_000], deterministically derived
}

#[derive(Deserialize)]
struct AgentReputationRaw {
    pubkey: ValidatorPubkey,
    bonded_stake: u64,
    enrolled_epoch: u64,
    successful_inferences: u64,
    disputed_inferences: u64,
    equivocation_slashes: u64,
    #[serde(default)]
    #[allow(dead_code)]
    reputation_bps: u32,
}

impl<'de> Deserialize<'de> for AgentReputation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = AgentReputationRaw::deserialize(deserializer)?;
        VerifyingKey::from_bytes(&raw.pubkey)
            .map_err(|_| serde::de::Error::custom("invalid Ed25519 ValidatorPubkey"))?;
        let mut rep = Self {
            pubkey: raw.pubkey,
            bonded_stake: raw.bonded_stake,
            enrolled_epoch: raw.enrolled_epoch,
            successful_inferences: raw.successful_inferences,
            disputed_inferences: raw.disputed_inferences,
            equivocation_slashes: raw.equivocation_slashes,
            reputation_bps: 0,
        };
        rep.update_score();
        Ok(rep)
    }
}

impl AgentReputation {
    pub fn new(
        pubkey: ValidatorPubkey,
        bonded_stake: u64,
        enrolled_epoch: u64,
    ) -> Result<Self, ReputationError> {
        VerifyingKey::from_bytes(&pubkey).map_err(|_| ReputationError::InvalidValidatorPubkey)?;
        let mut rep = Self {
            pubkey,
            bonded_stake,
            enrolled_epoch,
            successful_inferences: 0,
            disputed_inferences: 0,
            equivocation_slashes: 0,
            reputation_bps: MAX_REPUTATION_BPS,
        };
        rep.update_score();
        Ok(rep)
    }

    pub fn pubkey(&self) -> &ValidatorPubkey {
        &self.pubkey
    }

    pub fn bonded_stake(&self) -> u64 {
        self.bonded_stake
    }

    pub fn enrolled_epoch(&self) -> u64 {
        self.enrolled_epoch
    }

    pub fn successful_inferences(&self) -> u64 {
        self.successful_inferences
    }

    pub fn disputed_inferences(&self) -> u64 {
        self.disputed_inferences
    }

    pub fn equivocation_slashes(&self) -> u64 {
        self.equivocation_slashes
    }

    pub fn reputation_bps(&self) -> u32 {
        self.reputation_bps
    }

    /// Retorna a reputação efetiva em bps considerando garantia mínima, período probatório
    /// de épocas e penalidades de equivocação (fail-closed: `0` bps se inelegível).
    pub fn effective_reputation_bps(
        &self,
        current_epoch: u64,
        min_bond: u64,
        probation_epochs: u64,
    ) -> u32 {
        if self.bonded_stake < min_bond || self.equivocation_slashes > 0 {
            return 0;
        }
        let eligible_epoch = self.enrolled_epoch.saturating_add(probation_epochs);
        if current_epoch < eligible_epoch {
            return 0;
        }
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

    pub fn record_equivocation_slash(&mut self) {
        self.equivocation_slashes = self.equivocation_slashes.saturating_add(1);
        self.update_score();
    }

    fn update_score(&mut self) {
        if self.equivocation_slashes > 0 {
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
            .unwrap_or(MAX_REPUTATION_BPS);
        self.reputation_bps = bps.min(MAX_REPUTATION_BPS);
    }
}

#[derive(Serialize)]
struct ReputationSnapshotPayload<'a> {
    epoch: u64,
    min_bond: u64,
    probation_epochs: u64,
    validators: &'a [AgentReputation],
}

/// Snapshot determinístico por época do estado de reputação com resumo BLAKE3 sobre CBOR canônico.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReputationSnapshot {
    pub epoch: u64,
    pub min_bond: u64,
    pub probation_epochs: u64,
    pub validators: Vec<AgentReputation>,
    pub snapshot_digest: Digest32,
}

impl ReputationSnapshot {
    pub fn compute_digest(&self) -> Result<Digest32, ReputationError> {
        let mut sorted = self.validators.clone();
        sorted.sort_by_key(|v| v.pubkey);
        let payload = ReputationSnapshotPayload {
            epoch: self.epoch,
            min_bond: self.min_bond,
            probation_epochs: self.probation_epochs,
            validators: &sorted,
        };
        let encoded = arkhe_core::to_canonical_cbor(&payload)
            .map_err(|e| ReputationError::SerializationError(e.to_string()))?;
        Ok(arkhe_core::hash_domain(
            REPUTATION_SNAPSHOT_DOMAIN,
            &encoded,
        ))
    }

    /// Valida o resumo criptográfico BLAKE3 do snapshot contra os registros canônicos.
    pub fn verify_digest(&self) -> Result<(), ReputationError> {
        let expected = self.compute_digest()?;
        if self.snapshot_digest != expected {
            return Err(ReputationError::SnapshotDigestMismatch {
                expected,
                actual: self.snapshot_digest,
            });
        }
        Ok(())
    }
}

/// Rastreador de reputação indexado por chave pública Ed25519 (`ValidatorPubkey`),
/// sem cadastro implícito (`get_or_register`) e com exigência de garantia mínima e período probatório.
#[derive(Clone, Debug)]
pub struct AgentReputationTracker {
    reputations: BTreeMap<ValidatorPubkey, AgentReputation>,
    min_bond: u64,
    probation_epochs: u64,
}

impl AgentReputationTracker {
    pub fn new() -> Self {
        Self::with_policy(DEFAULT_MIN_VALIDATOR_BOND, DEFAULT_PROBATION_EPOCHS)
    }

    pub fn with_policy(min_bond: u64, probation_epochs: u64) -> Self {
        Self {
            reputations: BTreeMap::new(),
            min_bond,
            probation_epochs,
        }
    }

    pub fn min_bond(&self) -> u64 {
        self.min_bond
    }

    pub fn probation_epochs(&self) -> u64 {
        self.probation_epochs
    }

    /// Inscreve explicitamente um validador com chave Ed25519 válida e garantia >= `min_bond`.
    pub fn enroll_validator(
        &mut self,
        pubkey: ValidatorPubkey,
        bonded_stake: u64,
        enrolled_epoch: u64,
    ) -> Result<&mut AgentReputation, ReputationError> {
        if bonded_stake < self.min_bond {
            return Err(ReputationError::InsufficientBond {
                provided: bonded_stake,
                minimum: self.min_bond,
            });
        }
        if self.reputations.contains_key(&pubkey) {
            return Err(ReputationError::ValidatorAlreadyEnrolled);
        }
        let rep = AgentReputation::new(pubkey, bonded_stake, enrolled_epoch)?;
        self.reputations.insert(pubkey, rep);
        Ok(self
            .reputations
            .get_mut(&pubkey)
            .expect("inserted validator must exist"))
    }

    pub fn get(&self, pubkey: &ValidatorPubkey) -> Option<&AgentReputation> {
        self.reputations.get(pubkey)
    }

    pub fn get_mut(&mut self, pubkey: &ValidatorPubkey) -> Option<&mut AgentReputation> {
        self.reputations.get_mut(pubkey)
    }

    /// Retorna `0` bps (fail-closed) para chaves desconhecidas ou não inscritas.
    pub fn reputation_bps_or_default(&self, pubkey: &ValidatorPubkey) -> u32 {
        self.reputations
            .get(pubkey)
            .map(AgentReputation::reputation_bps)
            .unwrap_or(0)
    }

    /// Retorna a reputação efetiva em bps na época `current_epoch` (`0` bps para chaves
    /// desconhecidas, garantia insuficiente, período probatório ou validadores penalizados).
    pub fn effective_reputation_bps(&self, pubkey: &ValidatorPubkey, current_epoch: u64) -> u32 {
        self.reputations
            .get(pubkey)
            .map(|rep| {
                rep.effective_reputation_bps(current_epoch, self.min_bond, self.probation_epochs)
            })
            .unwrap_or(0)
    }

    pub fn record_success(&mut self, pubkey: &ValidatorPubkey) -> Result<(), ReputationError> {
        let rep = self
            .reputations
            .get_mut(pubkey)
            .ok_or(ReputationError::ValidatorNotEnrolled)?;
        rep.record_success();
        Ok(())
    }

    pub fn record_dispute(&mut self, pubkey: &ValidatorPubkey) -> Result<(), ReputationError> {
        let rep = self
            .reputations
            .get_mut(pubkey)
            .ok_or(ReputationError::ValidatorNotEnrolled)?;
        rep.record_dispute();
        Ok(())
    }

    pub fn record_equivocation_slash(
        &mut self,
        pubkey: &ValidatorPubkey,
    ) -> Result<(), ReputationError> {
        let rep = self
            .reputations
            .get_mut(pubkey)
            .ok_or(ReputationError::ValidatorNotEnrolled)?;
        rep.record_equivocation_slash();
        Ok(())
    }

    /// Gera um [`ReputationSnapshot`] determinístico para `epoch` com resumo BLAKE3 sobre CBOR canônico.
    pub fn snapshot(&self, epoch: u64) -> Result<ReputationSnapshot, ReputationError> {
        let validators: Vec<AgentReputation> = self.reputations.values().cloned().collect();
        let mut snap = ReputationSnapshot {
            epoch,
            min_bond: self.min_bond,
            probation_epochs: self.probation_epochs,
            validators,
            snapshot_digest: Digest32::ZERO,
        };
        snap.snapshot_digest = snap.compute_digest()?;
        Ok(snap)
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

    fn pubkey_from_seed(seed: u8) -> ValidatorPubkey {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    #[test]
    fn test_unknown_key_defaults_to_zero_bps() {
        let tracker = AgentReputationTracker::new();
        let unknown = pubkey_from_seed(99);
        assert_eq!(tracker.reputation_bps_or_default(&unknown), 0);
        assert_eq!(tracker.effective_reputation_bps(&unknown, 100), 0);
    }

    #[test]
    fn test_bonded_enrollment_and_probation_epochs() {
        let mut tracker = AgentReputationTracker::new();
        let pk = pubkey_from_seed(7);

        // Under-bonded validator is rejected
        assert_eq!(
            tracker.enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND - 1, 10),
            Err(ReputationError::InsufficientBond {
                provided: DEFAULT_MIN_VALIDATOR_BOND - 1,
                minimum: DEFAULT_MIN_VALIDATOR_BOND,
            })
        );

        // Properly bonded validator enrolled at epoch 10
        tracker
            .enroll_validator(pk, DEFAULT_MIN_VALIDATOR_BOND, 10)
            .unwrap();
        assert_eq!(tracker.reputation_bps_or_default(&pk), MAX_REPUTATION_BPS);

        // During probation epochs (10, 11, 12), effective reputation is 0 bps
        for epoch in 10..(10 + DEFAULT_PROBATION_EPOCHS) {
            assert_eq!(tracker.effective_reputation_bps(&pk, epoch), 0);
        }

        // After probation passes, effective reputation becomes active
        assert_eq!(
            tracker.effective_reputation_bps(&pk, 10 + DEFAULT_PROBATION_EPOCHS),
            MAX_REPUTATION_BPS
        );

        // Dispute reduces score; equivocation slash zeroes reputation
        tracker.record_success(&pk).unwrap();
        tracker.record_dispute(&pk).unwrap();
        assert_eq!(tracker.reputation_bps_or_default(&pk), 1_666);

        tracker.record_equivocation_slash(&pk).unwrap();
        assert_eq!(tracker.reputation_bps_or_default(&pk), 0);
        assert_eq!(
            tracker.effective_reputation_bps(&pk, 10 + DEFAULT_PROBATION_EPOCHS),
            0
        );
    }

    #[test]
    fn test_deserialize_recomputes_reputation_bps_blocking_tampering() {
        let pk = pubkey_from_seed(11);
        let mut rep = AgentReputation::new(pk, DEFAULT_MIN_VALIDATOR_BOND, 1).unwrap();
        rep.record_success();
        rep.record_dispute();
        assert_eq!(rep.reputation_bps(), 1_666);

        // Tamper serialized JSON reputation_bps to MAX_REPUTATION_BPS
        let mut json_val: serde_json::Value = serde_json::to_value(&rep).unwrap();
        json_val["reputation_bps"] = serde_json::json!(MAX_REPUTATION_BPS);
        let decoded: AgentReputation = serde_json::from_value(json_val).unwrap();
        assert_eq!(decoded.reputation_bps(), 1_666);

        // Tamper slashed validator's serialized score
        rep.record_equivocation_slash();
        let mut slashed_json: serde_json::Value = serde_json::to_value(&rep).unwrap();
        slashed_json["reputation_bps"] = serde_json::json!(MAX_REPUTATION_BPS);
        let decoded_slashed: AgentReputation = serde_json::from_value(slashed_json).unwrap();
        assert_eq!(decoded_slashed.reputation_bps(), 0);
    }

    #[test]
    fn test_reputation_snapshot_deterministic_digest_and_tamper_detection() {
        let mut tracker_a = AgentReputationTracker::new();
        let mut tracker_b = AgentReputationTracker::new();
        let pk1 = pubkey_from_seed(1);
        let pk2 = pubkey_from_seed(2);

        // Enroll in opposite order -> deterministic digest must match
        tracker_a
            .enroll_validator(pk1, DEFAULT_MIN_VALIDATOR_BOND, 1)
            .unwrap();
        tracker_a
            .enroll_validator(pk2, DEFAULT_MIN_VALIDATOR_BOND * 2, 1)
            .unwrap();
        tracker_a.record_success(&pk1).unwrap();

        tracker_b
            .enroll_validator(pk2, DEFAULT_MIN_VALIDATOR_BOND * 2, 1)
            .unwrap();
        tracker_b
            .enroll_validator(pk1, DEFAULT_MIN_VALIDATOR_BOND, 1)
            .unwrap();
        tracker_b.record_success(&pk1).unwrap();

        let snap_a = tracker_a.snapshot(5).unwrap();
        let snap_b = tracker_b.snapshot(5).unwrap();
        assert_eq!(snap_a.snapshot_digest, snap_b.snapshot_digest);
        snap_a.verify_digest().unwrap();

        // Canonical CBOR roundtrip
        let cbor = arkhe_core::to_canonical_cbor(&snap_a).unwrap();
        let decoded: ReputationSnapshot = arkhe_core::from_canonical_cbor(&cbor).unwrap();
        decoded.verify_digest().unwrap();
        assert_eq!(decoded, snap_a);

        // Tampering snapshot epoch invalidates digest
        let mut tampered = snap_a.clone();
        tampered.epoch = 6;
        assert!(matches!(
            tampered.verify_digest(),
            Err(ReputationError::SnapshotDigestMismatch { .. })
        ));
    }

    #[test]
    fn test_reputation_survives_u64_max_without_overflow() {
        let pk = pubkey_from_seed(21);
        let mut rep = AgentReputation::new(pk, DEFAULT_MIN_VALIDATOR_BOND, 0).unwrap();
        rep.record_disputes(u64::MAX);
        rep.record_dispute();
        assert_eq!(rep.disputed_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 0);

        let encoded = arkhe_core::to_canonical_cbor(&rep).unwrap();
        let decoded: AgentReputation = arkhe_core::from_canonical_cbor(&encoded).unwrap();
        assert_eq!(decoded, rep);

        rep.record_successes(u64::MAX);
        rep.record_success();
        assert_eq!(rep.successful_inferences(), u64::MAX);
        assert_eq!(rep.reputation_bps(), 1_666);
    }
}
