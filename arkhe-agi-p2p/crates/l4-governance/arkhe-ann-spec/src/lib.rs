use std::collections::VecDeque;

use arkhe_core::Digest32;
use serde::{Deserialize, Deserializer, Serialize};

pub mod rsi_evidence;
pub use rsi_evidence::{
    compute_bundle_header_digest, compute_nostr_state_digest, compute_policy_digest,
    extract_step_metrics, verify_rsi_evidence_bundle, verify_rsi_evidence_bundle_with_bounds,
    verify_rsi_evidence_bundle_with_policy, RsiEvidenceBundle, RsiEvidenceError, RsiNostrContent,
    RsiNostrEvent, RsiStepDeltaPayload, RsiStepDeltaRecord, DEFAULT_MAX_GRAD_NORM_FP,
    NOSTR_KIND_RSI_EVIDENCE, RSI_STEP_DELTA_SCHEMA_VERSION,
};

/// Fixed-point scaling factor (10^6, micro-units) used for deterministic
/// integer-only convergence metrics and bounds (AKG-CBOR-v1 / INV-ARKHE-01).
pub const FIXED_POINT_SCALE: u64 = 1_000_000;

const CHECKPOINT_DOMAIN: &str = "arkhe-ann-spec:checkpoint:v1";
const U64_UPPER_BOUND_F64: f64 = 18_446_744_073_709_551_616.0; // 2^64
const I64_UPPER_BOUND_F64: f64 = 9_223_372_036_854_775_808.0; // 2^63

/// Error types for A.N.N. winding accumulator and convergence verification.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum AnnSpecError {
    #[error("o módulo quase-periódico deve ser diferente de zero")]
    ZeroModulus,
    #[error("estouro aritmético")]
    Overflow,
    #[error("passo de enrolamento inválido ou divergência de resumo")]
    InvalidStep,
    #[error("hash do acumulador anterior desconhecido")]
    UnknownPreviousHash,
    #[error("limites de convergência violados")]
    ConvergenceViolation,
    #[error("métrica de ponto flutuante não finita")]
    NonFiniteMetric,
    #[error("capacidade de histórico inválida ou contagem de raízes retidas excede o limite")]
    InvalidHistoryLimit,
}

/// Deterministic fixed-point convergence bounds for per-step neural weight updates.
///
/// Field declaration order is strictly lexicographical so `serde_json::to_vec`
/// produces byte-for-byte identical UTF-8 JSON to Python's
/// `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
///
/// All values are represented as fixed-point integers scaled by [`FIXED_POINT_SCALE`]
/// so serialized states contain zero floating-point values (`AKG-CBOR-v1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConvergenceBounds {
    /// Maximum permissible entropy (scaled by [`FIXED_POINT_SCALE`]).
    pub max_entropy_fp: u64,
    /// Maximum permissible per-step loss delta (scaled by [`FIXED_POINT_SCALE`]).
    /// Negative or zero enforces strict monotonic loss reduction; positive allows bounded noise.
    pub max_loss_delta_fp: i64,
    /// Maximum permissible weight norm (scaled by [`FIXED_POINT_SCALE`]).
    pub max_weight_norm_fp: u64,
    /// Minimum permissible entropy (scaled by [`FIXED_POINT_SCALE`]).
    pub min_entropy_fp: u64,
}

impl ConvergenceBounds {
    /// Constructs validated fixed-point convergence bounds.
    pub fn try_new(
        max_weight_norm_fp: u64,
        max_loss_delta_fp: i64,
        min_entropy_fp: u64,
        max_entropy_fp: u64,
    ) -> Result<Self, AnnSpecError> {
        let bounds = Self {
            max_entropy_fp,
            max_loss_delta_fp,
            max_weight_norm_fp,
            min_entropy_fp,
        };
        bounds.validate()?;
        Ok(bounds)
    }

    /// Validates internal consistency of the convergence bounds.
    pub fn validate(&self) -> Result<(), AnnSpecError> {
        if self.min_entropy_fp > self.max_entropy_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        Ok(())
    }

    /// Validates that these committed bounds are at least as strict as `policy_ceiling`.
    pub fn is_within_policy(&self, policy_ceiling: &ConvergenceBounds) -> Result<(), AnnSpecError> {
        self.validate()?;
        policy_ceiling.validate()?;
        if self.max_weight_norm_fp > policy_ceiling.max_weight_norm_fp
            || self.max_loss_delta_fp > policy_ceiling.max_loss_delta_fp
            || self.min_entropy_fp < policy_ceiling.min_entropy_fp
            || self.max_entropy_fp > policy_ceiling.max_entropy_fp
        {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        Ok(())
    }

    /// Validates a step's fixed-point metrics against these bounds.
    pub fn validate_metrics(&self, metrics: &StepMetrics) -> Result<(), AnnSpecError> {
        self.validate()?;
        if metrics.weight_norm_fp > self.max_weight_norm_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        if metrics.loss_delta_fp > self.max_loss_delta_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        if metrics.entropy_fp < self.min_entropy_fp || metrics.entropy_fp > self.max_entropy_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        Ok(())
    }

    /// Ensures these convergence bounds do not weaken a node's policy ceiling.
    ///
    /// Bounds may be equal to or stricter than `policy`, but any looser ceiling
    /// (higher `max_weight_norm_fp`, higher `max_loss_delta_fp`, lower `min_entropy_fp`,
    /// or higher `max_entropy_fp`) is rejected with [`AnnSpecError::ConvergenceViolation`].
    pub fn validate_against_policy(&self, policy: &ConvergenceBounds) -> Result<(), AnnSpecError> {
        self.validate()?;
        policy.validate()?;
        if self.max_weight_norm_fp > policy.max_weight_norm_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        if self.max_loss_delta_fp > policy.max_loss_delta_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        if self.min_entropy_fp < policy.min_entropy_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        if self.max_entropy_fp > policy.max_entropy_fp {
            return Err(AnnSpecError::ConvergenceViolation);
        }
        Ok(())
    }
}

impl Default for ConvergenceBounds {
    fn default() -> Self {
        Self {
            max_entropy_fp: 100 * FIXED_POINT_SCALE,
            max_loss_delta_fp: 100_000, // +0.100000
            max_weight_norm_fp: 100 * FIXED_POINT_SCALE,
            min_entropy_fp: 0,
        }
    }
}

impl ConvergenceBounds {
    /// Default convergence bounds calibrated for `arkhe-rsi-jax` training runs whose
    /// initial pre-clipping gradient norm can spike before Adam warmup stabilizes.
    pub fn rsi_training_default() -> Self {
        Self {
            max_weight_norm_fp: 10_000 * FIXED_POINT_SCALE,
            max_loss_delta_fp: 100_000, // +0.100000
            min_entropy_fp: 0,
            max_entropy_fp: 100 * FIXED_POINT_SCALE,
        }
    }
}

/// Deterministic fixed-point metrics reported for a single neural weight update step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepMetrics {
    /// Weight norm scaled by [`FIXED_POINT_SCALE`].
    pub weight_norm_fp: u64,
    /// Loss delta (`loss_t - loss_{t-1}`) scaled by [`FIXED_POINT_SCALE`].
    pub loss_delta_fp: i64,
    /// Entropy scaled by [`FIXED_POINT_SCALE`].
    pub entropy_fp: u64,
}

impl StepMetrics {
    /// Constructs [`StepMetrics`] directly from fixed-point integer values.
    pub const fn new(weight_norm_fp: u64, loss_delta_fp: i64, entropy_fp: u64) -> Self {
        Self {
            weight_norm_fp,
            loss_delta_fp,
            entropy_fp,
        }
    }

    /// Converts boundary `f64` observations into deterministic fixed-point integers.
    ///
    /// Rejects `NaN` and infinite inputs with [`AnnSpecError::NonFiniteMetric`],
    /// negative unsigned metrics with [`AnnSpecError::ConvergenceViolation`],
    /// and out-of-range magnitudes with [`AnnSpecError::Overflow`].
    pub fn try_from_f64(
        weight_norm: f64,
        loss_delta: f64,
        entropy: f64,
    ) -> Result<Self, AnnSpecError> {
        Ok(Self {
            weight_norm_fp: f64_to_fixed_u64(weight_norm)?,
            loss_delta_fp: f64_to_fixed_i64(loss_delta)?,
            entropy_fp: f64_to_fixed_u64(entropy)?,
        })
    }
}

/// Converts a finite, non-negative `f64` into a fixed-point `u64` scaled by [`FIXED_POINT_SCALE`].
pub fn f64_to_fixed_u64(value: f64) -> Result<u64, AnnSpecError> {
    if !value.is_finite() {
        return Err(AnnSpecError::NonFiniteMetric);
    }
    if value < 0.0 {
        return Err(AnnSpecError::ConvergenceViolation);
    }
    let scaled = (value * FIXED_POINT_SCALE as f64).round();
    if !scaled.is_finite() || scaled >= U64_UPPER_BOUND_F64 {
        return Err(AnnSpecError::Overflow);
    }
    Ok(scaled as u64)
}

/// Converts a finite `f64` into a fixed-point `i64` scaled by [`FIXED_POINT_SCALE`].
pub fn f64_to_fixed_i64(value: f64) -> Result<i64, AnnSpecError> {
    if !value.is_finite() {
        return Err(AnnSpecError::NonFiniteMetric);
    }
    let scaled = (value * FIXED_POINT_SCALE as f64).round();
    if !scaled.is_finite() || scaled < i64::MIN as f64 || scaled >= I64_UPPER_BOUND_F64 {
        return Err(AnnSpecError::Overflow);
    }
    Ok(scaled as i64)
}

/// Formal specification types for A.N.N. (Autonomous Neural Network).
/// Represents the formal model with no central weight authority, where trust
/// is established strictly through cryptographic verification against a quasi-periodic
/// winding accumulator state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WindingAccumulatorState {
    winding_index: u64,
    accumulator_hash: Digest32,
    quasi_periodic_modulus: u64,
    max_history: usize,
    invariant_roots: VecDeque<Digest32>,
    checkpoint_root: Digest32,
    convergence_bounds: ConvergenceBounds,
}

#[derive(Deserialize)]
struct RawWindingAccumulatorState {
    winding_index: u64,
    accumulator_hash: Digest32,
    quasi_periodic_modulus: u64,
    max_history: usize,
    invariant_roots: VecDeque<Digest32>,
    checkpoint_root: Digest32,
    convergence_bounds: ConvergenceBounds,
}

impl<'de> Deserialize<'de> for WindingAccumulatorState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawWindingAccumulatorState::deserialize(deserializer)?;
        let state = Self {
            winding_index: raw.winding_index,
            accumulator_hash: raw.accumulator_hash,
            quasi_periodic_modulus: raw.quasi_periodic_modulus,
            max_history: raw.max_history,
            invariant_roots: raw.invariant_roots,
            checkpoint_root: raw.checkpoint_root,
            convergence_bounds: raw.convergence_bounds,
        };
        state.validate().map_err(serde::de::Error::custom)?;
        Ok(state)
    }
}

#[derive(Deserialize)]
struct WindingAccumulatorStateRaw {
    winding_index: u64,
    accumulator_hash: Digest32,
    quasi_periodic_modulus: u64,
    max_history: usize,
    invariant_roots: VecDeque<Digest32>,
    checkpoint_root: Digest32,
    convergence_bounds: ConvergenceBounds,
}

impl<'de> Deserialize<'de> for WindingAccumulatorState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = WindingAccumulatorStateRaw::deserialize(deserializer)?;
        let state = Self {
            winding_index: raw.winding_index,
            accumulator_hash: raw.accumulator_hash,
            quasi_periodic_modulus: raw.quasi_periodic_modulus,
            max_history: raw.max_history,
            invariant_roots: raw.invariant_roots,
            checkpoint_root: raw.checkpoint_root,
            convergence_bounds: raw.convergence_bounds,
        };
        state.validate().map_err(serde::de::Error::custom)?;
        Ok(state)
    }
}

#[derive(Deserialize)]
struct WindingAccumulatorStateUnchecked {
    winding_index: u64,
    accumulator_hash: Digest32,
    quasi_periodic_modulus: u64,
    max_history: usize,
    invariant_roots: VecDeque<Digest32>,
    checkpoint_root: Digest32,
    convergence_bounds: ConvergenceBounds,
}

impl<'de> Deserialize<'de> for WindingAccumulatorState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = WindingAccumulatorStateUnchecked::deserialize(deserializer)?;
        let state = Self {
            winding_index: raw.winding_index,
            accumulator_hash: raw.accumulator_hash,
            quasi_periodic_modulus: raw.quasi_periodic_modulus,
            max_history: raw.max_history,
            invariant_roots: raw.invariant_roots,
            checkpoint_root: raw.checkpoint_root,
            convergence_bounds: raw.convergence_bounds,
        };
        state.validate().map_err(serde::de::Error::custom)?;
        Ok(state)
    }
}

impl WindingAccumulatorState {
    /// Creates a new accumulator state after validating modulus, history bound, and convergence bounds.
    pub fn try_new(
        modulus: u64,
        max_history: usize,
        bounds: ConvergenceBounds,
    ) -> Result<Self, AnnSpecError> {
        if modulus == 0 {
            return Err(AnnSpecError::ZeroModulus);
        }
        if max_history == 0 {
            return Err(AnnSpecError::InvalidHistoryLimit);
        }
        bounds.validate()?;

        Ok(Self {
            winding_index: 0,
            accumulator_hash: Digest32::ZERO,
            quasi_periodic_modulus: modulus,
            max_history,
            invariant_roots: VecDeque::with_capacity(max_history.min(1024)),
            checkpoint_root: Digest32::ZERO,
            convergence_bounds: bounds,
        })
    }

    /// Current quasi-periodic winding index (`< quasi_periodic_modulus`).
    pub const fn winding_index(&self) -> u64 {
        self.winding_index
    }

    /// Current head BLAKE3 accumulator digest.
    pub const fn accumulator_hash(&self) -> Digest32 {
        self.accumulator_hash
    }

    /// Quasi-periodic modulus bounding `winding_index`.
    pub const fn quasi_periodic_modulus(&self) -> u64 {
        self.quasi_periodic_modulus
    }

    /// Maximum number of retained invariant roots before checkpoint folding.
    pub const fn max_history(&self) -> usize {
        self.max_history
    }

    /// Retained invariant root digests (head is `back()`).
    pub fn invariant_roots(&self) -> &VecDeque<Digest32> {
        &self.invariant_roots
    }

    /// Folded checkpoint root over evicted invariant roots.
    pub const fn checkpoint_root(&self) -> Digest32 {
        self.checkpoint_root
    }

    /// Committed convergence bounds enforced by this accumulator.
    pub const fn convergence_bounds(&self) -> ConvergenceBounds {
        self.convergence_bounds
    }

    /// Re-validates all structural invariants on `self` (including after deserialization).
    pub fn validate(&self) -> Result<(), AnnSpecError> {
        if self.quasi_periodic_modulus == 0 {
            return Err(AnnSpecError::ZeroModulus);
        }
        if self.winding_index >= self.quasi_periodic_modulus {
            return Err(AnnSpecError::InvalidStep);
        }
        if self.max_history == 0 || self.invariant_roots.len() > self.max_history {
            return Err(AnnSpecError::InvalidHistoryLimit);
        }
        if self.invariant_roots.is_empty() {
            if self.winding_index != 0
                || self.accumulator_hash != Digest32::ZERO
                || self.checkpoint_root != Digest32::ZERO
            {
                return Err(AnnSpecError::InvalidStep);
            }
        } else if self.invariant_roots.back() != Some(&self.accumulator_hash) {
            return Err(AnnSpecError::InvalidStep);
        }
        self.convergence_bounds.validate()?;
        Ok(())
    }

    /// Re-validates structural invariants and ensures `self.convergence_bounds`
    /// does not weaken the node's `policy` ceiling.
    pub fn validate_with_policy(&self, policy: &ConvergenceBounds) -> Result<(), AnnSpecError> {
        self.validate()?;
        self.convergence_bounds.validate_against_policy(policy)?;
        Ok(())
    }

    /// Advances the winding accumulator by one step after validating state invariants
    /// and deterministic convergence bounds.
    ///
    /// Uses `u128` arithmetic to prevent `u64::MAX` overflow, and caps `invariant_roots`
    /// at `max_history`, folding evicted digests into `checkpoint_root`.
    pub fn wind_step(
        &mut self,
        state_delta: &[u8],
        metrics: &StepMetrics,
    ) -> Result<Digest32, AnnSpecError> {
        self.validate()?;
        self.convergence_bounds.validate_metrics(metrics)?;

        let next_index = Self::next_winding_index(self.winding_index, self.quasi_periodic_modulus)?;
        let next_hash =
            Self::compute_transition_hash(&self.accumulator_hash, next_index, state_delta);

        self.winding_index = next_index;
        self.accumulator_hash = next_hash;

        if self.invariant_roots.len() == self.max_history {
            if let Some(evicted) = self.invariant_roots.pop_front() {
                self.checkpoint_root = Self::fold_checkpoint(&self.checkpoint_root, &evicted);
            }
        }
        self.invariant_roots.push_back(next_hash);

        Ok(next_hash)
    }

    /// Verifies a state transition against `self`, enforcing structural invariants,
    /// convergence bounds on `metrics`, modulus bounds, consecutive winding index progression,
    /// `previous_hash` provenance, and BLAKE3 digest equality.
    pub fn verify_state_transition(
        &self,
        previous_hash: &Digest32,
        delta: &[u8],
        expected_hash: &Digest32,
        step: u64,
        metrics: &StepMetrics,
    ) -> Result<(), AnnSpecError> {
        self.validate()?;
        self.convergence_bounds.validate_metrics(metrics)?;

        if step >= self.quasi_periodic_modulus {
            return Err(AnnSpecError::InvalidStep);
        }

        let computed = Self::compute_transition_hash(previous_hash, step, delta);

        // Case 1: Candidate next transition from the current head (`self.accumulator_hash`).
        if previous_hash == &self.accumulator_hash {
            let expected_next =
                Self::next_winding_index(self.winding_index, self.quasi_periodic_modulus)?;
            if step == expected_next && computed == *expected_hash {
                return Ok(());
            }
            // Fall through only if `previous_hash` is also an earlier retained root;
            // otherwise fail closed with `InvalidStep`.
            if !self
                .invariant_roots
                .iter()
                .take(self.invariant_roots.len().saturating_sub(1))
                .any(|root| root == previous_hash)
            {
                return Err(AnnSpecError::InvalidStep);
            }
        }

        // Case 2: Post-step verification of step 1 from genesis (`Digest32::ZERO` -> first root).
        if previous_hash == &Digest32::ZERO
            && self.invariant_roots.len() == 1
            && self.checkpoint_root == Digest32::ZERO
        {
            if step != self.winding_index
                || computed != *expected_hash
                || *expected_hash != self.accumulator_hash
            {
                return Err(AnnSpecError::InvalidStep);
            }
            return Ok(());
        }

        // Case 3: Historical transition whose `previous_hash` is retained in `self.invariant_roots`.
        let len = self.invariant_roots.len();
        let mut matched_previous = false;
        let modulus = self.quasi_periodic_modulus as u128;
        let head_mod = (self.winding_index as u128) % modulus;

        for pos in 0..len.saturating_sub(1) {
            if &self.invariant_roots[pos] == previous_hash {
                matched_previous = true;
                let steps_back = (len - 2 - pos) as u128;
                let expected_step =
                    ((head_mod + modulus - (steps_back % modulus)) % modulus) as u64;
                if step == expected_step
                    && computed == *expected_hash
                    && *expected_hash == self.invariant_roots[pos + 1]
                {
                    return Ok(());
                }
            }
        }

        if matched_previous {
            Err(AnnSpecError::InvalidStep)
        } else {
            Err(AnnSpecError::UnknownPreviousHash)
        }
    }

    fn next_winding_index(current: u64, modulus: u64) -> Result<u64, AnnSpecError> {
        if modulus == 0 {
            return Err(AnnSpecError::ZeroModulus);
        }
        let next = ((current as u128) + 1) % (modulus as u128);
        u64::try_from(next).map_err(|_| AnnSpecError::Overflow)
    }

    fn compute_transition_hash(previous_hash: &Digest32, step: u64, delta: &[u8]) -> Digest32 {
        let mut data = Vec::with_capacity(32 + 8 + delta.len());
        data.extend_from_slice(previous_hash.as_bytes());
        data.extend_from_slice(&step.to_be_bytes());
        data.extend_from_slice(delta);
        arkhe_core::hash_blake3(&data)
    }

    fn fold_checkpoint(checkpoint_root: &Digest32, evicted: &Digest32) -> Digest32 {
        let mut data = [0u8; 64];
        data[..32].copy_from_slice(checkpoint_root.as_bytes());
        data[32..].copy_from_slice(evicted.as_bytes());
        arkhe_core::hash_domain(CHECKPOINT_DOMAIN, &data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_metrics() -> StepMetrics {
        StepMetrics::new(
            10 * FIXED_POINT_SCALE, // weight_norm = 10.0
            -50_000,                // loss_delta = -0.05
            2 * FIXED_POINT_SCALE,  // entropy = 2.0
        )
    }

    #[test]
    fn test_ann_accumulator_winding() {
        let mut state =
            WindingAccumulatorState::try_new(1000, 16, ConvergenceBounds::default()).unwrap();
        let h0 = state.accumulator_hash();
        let m = valid_metrics();
        let h1 = state.wind_step(b"delta1", &m).unwrap();
        assert_ne!(h0, h1);
        assert_eq!(state.winding_index(), 1);
        assert_eq!(state.invariant_roots().len(), 1);
        assert_eq!(
            state.verify_state_transition(&h0, b"delta1", &h1, 1, &m),
            Ok(())
        );
    }

    #[test]
    fn test_try_new_rejects_zero_modulus_and_zero_history() {
        let bounds = ConvergenceBounds::default();
        assert_eq!(
            WindingAccumulatorState::try_new(0, 16, bounds),
            Err(AnnSpecError::ZeroModulus)
        );
        assert_eq!(
            WindingAccumulatorState::try_new(1000, 0, bounds),
            Err(AnnSpecError::InvalidHistoryLimit)
        );

        let bad_bounds = ConvergenceBounds {
            min_entropy_fp: 10,
            max_entropy_fp: 5,
            ..ConvergenceBounds::default()
        };
        assert_eq!(
            WindingAccumulatorState::try_new(1000, 16, bad_bounds),
            Err(AnnSpecError::ConvergenceViolation)
        );
    }

    #[test]
    fn test_u64_max_winding_index_no_overflow() {
        // Direct u128 overflow check: ((2^64 - 1) + 1) % (2^64 - 1) == 1
        assert_eq!(
            WindingAccumulatorState::next_winding_index(u64::MAX, u64::MAX),
            Ok(1)
        );

        // Highest valid winding_index (< u64::MAX) wraps cleanly to 0 without overflowing u64
        let mut state =
            WindingAccumulatorState::try_new(u64::MAX, 8, ConvergenceBounds::default()).unwrap();
        let seed_hash = arkhe_core::hash_blake3(b"pre-wrap-head");
        state.winding_index = u64::MAX - 1;
        state.accumulator_hash = seed_hash;
        state.invariant_roots.push_back(seed_hash);

        let h2 = state
            .wind_step(b"max-index-delta", &valid_metrics())
            .unwrap();
        // ((2^64 - 2) + 1) % (2^64 - 1) == 0 without u64 overflow
        assert_eq!(state.winding_index, 0);
        assert_eq!(state.accumulator_hash, h2);

        // Also verify internal u128 arithmetic directly at u64::MAX.
        assert_eq!(
            WindingAccumulatorState::next_winding_index(u64::MAX, u64::MAX),
            Ok(1)
        );
    }

    #[test]
    fn test_modulus_one_wraps_to_zero_without_failing_consecutive_checks() {
        let mut state =
            WindingAccumulatorState::try_new(1, 4, ConvergenceBounds::default()).unwrap();
        let h0 = state.accumulator_hash();
        let m = valid_metrics();
        assert_eq!(h0, Digest32::ZERO);

        // Pre-step verification from genesis with modulus 1 expects step 0.
        let expected_h1 = WindingAccumulatorState::compute_transition_hash(&h0, 0, b"d1");
        assert_eq!(
            state.verify_state_transition(&h0, b"d1", &expected_h1, 0, &m),
            Ok(())
        );

        let h1 = state.wind_step(b"d1", &m).unwrap();
        assert_eq!(h1, expected_h1);
        assert_eq!(state.winding_index(), 0);
        // Post-step verification of step 1 from genesis.
        assert_eq!(
            state.verify_state_transition(&h0, b"d1", &h1, 0, &m),
            Ok(())
        );

        // Next transition from h1 also wraps to step 0.
        let h2 = state.wind_step(b"d2", &m).unwrap();
        assert_eq!(state.winding_index(), 0);
        assert_eq!(
            state.verify_state_transition(&h1, b"d2", &h2, 0, &m),
            Ok(())
        );
        // Step 1 is out of range for modulus 1.
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &h2, 1, &m),
            Err(AnnSpecError::InvalidStep)
        );
    }

    #[test]
    fn test_ring_buffer_eviction_and_checkpoint_folding() {
        let mut state =
            WindingAccumulatorState::try_new(100, 3, ConvergenceBounds::default()).unwrap();
        let m = valid_metrics();
        assert_eq!(state.checkpoint_root(), Digest32::ZERO);

        let h1 = state.wind_step(b"d1", &m).unwrap();
        let h2 = state.wind_step(b"d2", &m).unwrap();
        let h3 = state.wind_step(b"d3", &m).unwrap();
        assert_eq!(state.invariant_roots().len(), 3);
        assert_eq!(state.checkpoint_root(), Digest32::ZERO);

        let h4 = state.wind_step(b"d4", &m).unwrap();
        assert_eq!(state.invariant_roots().len(), 3);
        assert_eq!(state.invariant_roots()[0], h2);
        assert_eq!(state.invariant_roots()[1], h3);
        assert_eq!(state.invariant_roots()[2], h4);

        let expected_checkpoint = WindingAccumulatorState::fold_checkpoint(&Digest32::ZERO, &h1);
        assert_eq!(state.checkpoint_root(), expected_checkpoint);

        // Retained transitions still verify.
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &h3, 3, &m),
            Ok(())
        );
        assert_eq!(
            state.verify_state_transition(&h3, b"d4", &h4, 4, &m),
            Ok(())
        );
        // Evicted root h1 is no longer accepted as a retained previous_hash.
        assert_eq!(
            state.verify_state_transition(&h1, b"d2", &h2, 2, &m),
            Err(AnnSpecError::UnknownPreviousHash)
        );
    }

    #[test]
    fn test_verify_rejects_forged_previous_hash_invalid_steps_and_bad_metrics() {
        let mut state =
            WindingAccumulatorState::try_new(10, 4, ConvergenceBounds::default()).unwrap();
        let m = valid_metrics();
        let h1 = state.wind_step(b"d1", &m).unwrap();
        let h2 = state.wind_step(b"d2", &m).unwrap();

        // Forged previous_hash with matching BLAKE3 digest must be rejected.
        let forged_prev = arkhe_core::hash_blake3(b"attacker-root");
        let forged_next = WindingAccumulatorState::compute_transition_hash(&forged_prev, 3, b"d3");
        assert_eq!(
            state.verify_state_transition(&forged_prev, b"d3", &forged_next, 3, &m),
            Err(AnnSpecError::UnknownPreviousHash)
        );

        // Out-of-range step (>= modulus) must be rejected.
        let oob_next = WindingAccumulatorState::compute_transition_hash(&h2, 10, b"d3");
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &oob_next, 10, &m),
            Err(AnnSpecError::InvalidStep)
        );

        // Skipped step (step 4 instead of 3) must be rejected.
        let skipped_next = WindingAccumulatorState::compute_transition_hash(&h2, 4, b"d3");
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &skipped_next, 4, &m),
            Err(AnnSpecError::InvalidStep)
        );

        // Tampered expected_hash for a valid next step must be rejected.
        let tampered_hash = arkhe_core::hash_blake3(b"wrong-digest");
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &tampered_hash, 3, &m),
            Err(AnnSpecError::InvalidStep)
        );

        // Valid candidate next step (step 3 from h2) passes with valid metrics.
        let valid_h3 = WindingAccumulatorState::compute_transition_hash(&h2, 3, b"d3");
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &valid_h3, 3, &m),
            Ok(())
        );
        // ...but is rejected when metrics violate convergence bounds.
        let bad_metrics = StepMetrics::new(101 * FIXED_POINT_SCALE, 0, FIXED_POINT_SCALE);
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &valid_h3, 3, &bad_metrics),
            Err(AnnSpecError::ConvergenceViolation)
        );

        // Valid hash transition with diverging metrics MUST fail closed with ConvergenceViolation.
        let diverging_metrics = StepMetrics::new(101 * FIXED_POINT_SCALE, 0, FIXED_POINT_SCALE);
        assert_eq!(
            state.verify_state_transition(&h2, b"d3", &valid_h3, 3, &diverging_metrics),
            Err(AnnSpecError::ConvergenceViolation)
        );

        // Genesis Digest32::ZERO is no longer accepted after step 2.
        assert_eq!(
            state.verify_state_transition(&Digest32::ZERO, b"d1", &h1, 1, &m),
            Err(AnnSpecError::UnknownPreviousHash)
        );
    }

    #[test]
    fn test_convergence_violations_leave_state_unchanged() {
        let bounds = ConvergenceBounds::try_new(
            50 * FIXED_POINT_SCALE, // max weight norm = 50.0
            0,                      // strict non-increasing loss
            FIXED_POINT_SCALE,      // min entropy = 1.0
            10 * FIXED_POINT_SCALE, // max entropy = 10.0
        )
        .unwrap();
        let mut state = WindingAccumulatorState::try_new(100, 8, bounds).unwrap();
        let snapshot = state.clone();

        // Excessive weight norm
        let high_norm = StepMetrics::new(51 * FIXED_POINT_SCALE, -1, 5 * FIXED_POINT_SCALE);
        assert_eq!(
            state.wind_step(b"d1", &high_norm),
            Err(AnnSpecError::ConvergenceViolation)
        );
        assert_eq!(state, snapshot);

        // Positive loss delta when max_loss_delta_fp == 0
        let diverging_loss = StepMetrics::new(10 * FIXED_POINT_SCALE, 1, 5 * FIXED_POINT_SCALE);
        assert_eq!(
            state.wind_step(b"d1", &diverging_loss),
            Err(AnnSpecError::ConvergenceViolation)
        );
        assert_eq!(state, snapshot);

        // Entropy below minimum
        let low_entropy = StepMetrics::new(10 * FIXED_POINT_SCALE, 0, FIXED_POINT_SCALE - 1);
        assert_eq!(
            state.wind_step(b"d1", &low_entropy),
            Err(AnnSpecError::ConvergenceViolation)
        );
        assert_eq!(state, snapshot);

        // Entropy above maximum
        let high_entropy = StepMetrics::new(10 * FIXED_POINT_SCALE, 0, 10 * FIXED_POINT_SCALE + 1);
        assert_eq!(
            state.wind_step(b"d1", &high_entropy),
            Err(AnnSpecError::ConvergenceViolation)
        );
        assert_eq!(state, snapshot);
    }

    #[test]
    fn test_non_finite_and_out_of_range_metric_conversions() {
        assert_eq!(
            StepMetrics::try_from_f64(f64::NAN, 0.0, 1.0),
            Err(AnnSpecError::NonFiniteMetric)
        );
        assert_eq!(
            StepMetrics::try_from_f64(1.0, f64::INFINITY, 1.0),
            Err(AnnSpecError::NonFiniteMetric)
        );
        assert_eq!(
            StepMetrics::try_from_f64(1.0, 0.0, f64::NEG_INFINITY),
            Err(AnnSpecError::NonFiniteMetric)
        );
        assert_eq!(
            StepMetrics::try_from_f64(-0.5, 0.0, 1.0),
            Err(AnnSpecError::ConvergenceViolation)
        );
        assert_eq!(
            StepMetrics::try_from_f64(f64::MAX, 0.0, 1.0),
            Err(AnnSpecError::Overflow)
        );
        assert_eq!(
            StepMetrics::try_from_f64(1.0, f64::MAX, 1.0),
            Err(AnnSpecError::Overflow)
        );

        let metrics = StepMetrics::try_from_f64(1.25, -0.5, 2.75).unwrap();
        assert_eq!(metrics.weight_norm_fp, 1_250_000);
        assert_eq!(metrics.loss_delta_fp, -500_000);
        assert_eq!(metrics.entropy_fp, 2_750_000);
    }

    #[test]
    fn test_deserialized_tampered_state_rejected() {
        let mut state =
            WindingAccumulatorState::try_new(10, 2, ConvergenceBounds::default()).unwrap();
        let h1 = state.wind_step(b"d1", &valid_metrics()).unwrap();

        // 1. Tamper modulus to 0: rejected directly and during JSON deserialization.
        let mut zero_mod_state = state.clone();
        zero_mod_state.quasi_periodic_modulus = 0;
        assert_eq!(zero_mod_state.validate(), Err(AnnSpecError::ZeroModulus));
        assert_eq!(
            zero_mod_state.wind_step(b"d2", &valid_metrics()),
            Err(AnnSpecError::ZeroModulus)
        );
        assert_eq!(
            zero_mod_state.verify_state_transition(&h1, b"d2", &h1, 0, &valid_metrics()),
            Err(AnnSpecError::ZeroModulus)
        );
        let json = serde_json::to_string(&zero_mod_state).unwrap();
        assert!(serde_json::from_str::<WindingAccumulatorState>(&json).is_err());

        // 2. Tamper invariant_roots to exceed max_history: rejected directly and during CBOR deserialization.
        let mut overfull_state = state.clone();
        overfull_state.invariant_roots.push_back(h1);
        overfull_state.invariant_roots.push_back(h1);
        assert_eq!(
            overfull_state.validate(),
            Err(AnnSpecError::InvalidHistoryLimit)
        );
        let cbor = arkhe_core::to_canonical_cbor(&overfull_state).unwrap();
        assert!(arkhe_core::from_canonical_cbor::<WindingAccumulatorState>(&cbor).is_err());

        // 3. Out-of-range winding_index (>= quasi_periodic_modulus) rejected on deserialize.
        let mut oob_index_state = state.clone();
        oob_index_state.winding_index = oob_index_state.quasi_periodic_modulus;
        assert_eq!(oob_index_state.validate(), Err(AnnSpecError::InvalidStep));
        let oob_json = serde_json::to_string(&oob_index_state).unwrap();
        let oob_err = serde_json::from_str::<WindingAccumulatorState>(&oob_json).unwrap_err();
        assert!(oob_err
            .to_string()
            .contains(&AnnSpecError::InvalidStep.to_string()));

        // 4. Mismatched head hash (invariant_roots.back() != Some(&accumulator_hash)) rejected.
        let mut head_mismatch = state.clone();
        head_mismatch.accumulator_hash = arkhe_core::hash_blake3(b"forged-head");
        assert_eq!(head_mismatch.validate(), Err(AnnSpecError::InvalidStep));
        let head_json = serde_json::to_string(&head_mismatch).unwrap();
        let head_err = serde_json::from_str::<WindingAccumulatorState>(&head_json).unwrap_err();
        assert!(head_err
            .to_string()
            .contains(&AnnSpecError::InvalidStep.to_string()));

        // 5. Non-zero genesis hash, index, or checkpoint_root with empty invariant_roots rejected.
        let mut bad_genesis =
            WindingAccumulatorState::try_new(10, 2, ConvergenceBounds::default()).unwrap();
        bad_genesis.accumulator_hash = arkhe_core::hash_blake3(b"non-zero-genesis");
        assert_eq!(bad_genesis.validate(), Err(AnnSpecError::InvalidStep));
        let genesis_json = serde_json::to_string(&bad_genesis).unwrap();
        assert!(serde_json::from_str::<WindingAccumulatorState>(&genesis_json).is_err());

        let mut bad_genesis_idx =
            WindingAccumulatorState::try_new(10, 2, ConvergenceBounds::default()).unwrap();
        bad_genesis_idx.winding_index = 1;
        assert_eq!(bad_genesis_idx.validate(), Err(AnnSpecError::InvalidStep));
        let genesis_idx_json = serde_json::to_string(&bad_genesis_idx).unwrap();
        assert!(serde_json::from_str::<WindingAccumulatorState>(&genesis_idx_json).is_err());

        let mut bad_genesis_ckpt =
            WindingAccumulatorState::try_new(10, 2, ConvergenceBounds::default()).unwrap();
        bad_genesis_ckpt.checkpoint_root = arkhe_core::hash_blake3(b"non-zero-ckpt");
        assert_eq!(bad_genesis_ckpt.validate(), Err(AnnSpecError::InvalidStep));
        let genesis_ckpt_json = serde_json::to_string(&bad_genesis_ckpt).unwrap();
        assert!(serde_json::from_str::<WindingAccumulatorState>(&genesis_ckpt_json).is_err());
    }

    #[test]
    fn test_validate_against_policy_rejects_weakened_bounds() {
        let policy = ConvergenceBounds::default();

        // State with weakened max_weight_norm_fp = u64::MAX
        let weak_norm_bounds = ConvergenceBounds {
            max_weight_norm_fp: u64::MAX,
            ..policy
        };
        let weak_norm_state = WindingAccumulatorState::try_new(100, 4, weak_norm_bounds).unwrap();
        let json = serde_json::to_string(&weak_norm_state).unwrap();
        let decoded: WindingAccumulatorState = serde_json::from_str(&json).unwrap();
        assert_eq!(
            decoded.validate_against_policy(&policy),
            Err(AnnSpecError::ConvergenceViolation)
        );

        // State with weakened max_loss_delta_fp = i64::MAX
        let weak_loss_bounds = ConvergenceBounds {
            max_loss_delta_fp: i64::MAX,
            ..policy
        };
        let weak_loss_state = WindingAccumulatorState::try_new(100, 4, weak_loss_bounds).unwrap();
        let json = serde_json::to_string(&weak_loss_state).unwrap();
        let decoded: WindingAccumulatorState = serde_json::from_str(&json).unwrap();
        assert_eq!(
            overfull_state.wind_step(b"d2", &valid_metrics()),
            Err(AnnSpecError::InvalidHistoryLimit)
        );
        let cbor = arkhe_core::to_canonical_cbor(&overfull_state).unwrap();
        assert!(arkhe_core::from_canonical_cbor::<WindingAccumulatorState>(&cbor).is_err());

        // 3. Tamper winding_index >= quasi_periodic_modulus: rejected directly and on deserialization.
        let mut oob_index = state.clone();
        oob_index.winding_index = oob_index.quasi_periodic_modulus;
        assert_eq!(oob_index.validate(), Err(AnnSpecError::InvalidStep));
        let oob_json = serde_json::to_string(&oob_index).unwrap();
        assert!(serde_json::from_str::<WindingAccumulatorState>(&oob_json).is_err());

        // 4. Tamper head accumulator_hash so it disagrees with invariant_roots.back().
        let mut head_mismatch = state.clone();
        head_mismatch.accumulator_hash = arkhe_core::hash_blake3(b"forged-head");
        assert_eq!(head_mismatch.validate(), Err(AnnSpecError::InvalidStep));
        let head_json = serde_json::to_string(&head_mismatch).unwrap();
        assert!(serde_json::from_str::<WindingAccumulatorState>(&head_json).is_err());

        // 5. Tamper genesis state with non-zero hashes or non-zero winding_index.
        let genesis =
            WindingAccumulatorState::try_new(10, 2, ConvergenceBounds::default()).unwrap();
        let mut bad_genesis_hash = genesis.clone();
        bad_genesis_hash.accumulator_hash = arkhe_core::hash_blake3(b"forged-genesis");
        assert_eq!(bad_genesis_hash.validate(), Err(AnnSpecError::InvalidStep));
        assert!(serde_json::from_str::<WindingAccumulatorState>(
            &serde_json::to_string(&bad_genesis_hash).unwrap()
        )
        .is_err());

        let mut bad_genesis_cp = genesis.clone();
        bad_genesis_cp.checkpoint_root = arkhe_core::hash_blake3(b"forged-checkpoint");
        assert_eq!(bad_genesis_cp.validate(), Err(AnnSpecError::InvalidStep));
        assert!(serde_json::from_str::<WindingAccumulatorState>(
            &serde_json::to_string(&bad_genesis_cp).unwrap()
        )
        .is_err());

        let mut bad_genesis_idx = genesis;
        bad_genesis_idx.winding_index = 1;
        assert_eq!(bad_genesis_idx.validate(), Err(AnnSpecError::InvalidStep));
        assert!(serde_json::from_str::<WindingAccumulatorState>(
            &serde_json::to_string(&bad_genesis_idx).unwrap()
        )
        .is_err());

        // 6. Weakened convergence_bounds rejected against node policy ceiling.
        let node_policy = ConvergenceBounds::try_new(
            50 * FIXED_POINT_SCALE,
            10_000,
            FIXED_POINT_SCALE,
            20 * FIXED_POINT_SCALE,
        )
        .unwrap();
        let strict_state = WindingAccumulatorState::try_new(
            10,
            2,
            ConvergenceBounds::try_new(
                40 * FIXED_POINT_SCALE,
                5_000,
                2 * FIXED_POINT_SCALE,
                15 * FIXED_POINT_SCALE,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(strict_state.validate_with_policy(&node_policy), Ok(()));

        let mut weakened_norm = strict_state.clone();
        weakened_norm.convergence_bounds.max_weight_norm_fp = 51 * FIXED_POINT_SCALE;
        assert_eq!(
            weakened_norm.validate_with_policy(&node_policy),
            Err(AnnSpecError::ConvergenceViolation)
        );

        let mut weakened_loss = strict_state.clone();
        weakened_loss.convergence_bounds.max_loss_delta_fp = 10_001;
        assert_eq!(
            weakened_loss.validate_with_policy(&node_policy),
            Err(AnnSpecError::ConvergenceViolation)
        );

        let mut weakened_min_entropy = strict_state.clone();
        weakened_min_entropy.convergence_bounds.min_entropy_fp = FIXED_POINT_SCALE - 1;
        assert_eq!(
            weakened_min_entropy.validate_with_policy(&node_policy),
            Err(AnnSpecError::ConvergenceViolation)
        );

        let mut weakened_max_entropy = strict_state;
        weakened_max_entropy.convergence_bounds.max_entropy_fp = 20 * FIXED_POINT_SCALE + 1;
        assert_eq!(
            weakened_max_entropy.validate_with_policy(&node_policy),
            Err(AnnSpecError::ConvergenceViolation)
        );
    }

    #[test]
    fn test_serde_json_and_cbor_roundtrips() {
        let mut state =
            WindingAccumulatorState::try_new(64, 2, ConvergenceBounds::default()).unwrap();
        state.wind_step(b"step-1", &valid_metrics()).unwrap();
        state.wind_step(b"step-2", &valid_metrics()).unwrap();
        state.wind_step(b"step-3", &valid_metrics()).unwrap();

        let json = serde_json::to_string(&state).unwrap();
        let from_json: WindingAccumulatorState = serde_json::from_str(&json).unwrap();
        assert_eq!(state, from_json);
        assert_eq!(from_json.validate(), Ok(()));

        let cbor = arkhe_core::to_canonical_cbor(&state).unwrap();
        let from_cbor: WindingAccumulatorState = arkhe_core::from_canonical_cbor(&cbor).unwrap();
        assert_eq!(state, from_cbor);
        assert_eq!(from_cbor.validate(), Ok(()));
    }
}
