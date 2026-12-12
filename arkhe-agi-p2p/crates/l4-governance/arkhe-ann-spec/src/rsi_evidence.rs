use crate::{
    AnnSpecError, ConvergenceBounds, StepMetrics, WindingAccumulatorState, FIXED_POINT_SCALE,
};
use arkhe_core::{hash_blake3, Digest32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versioned canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v1";

/// Fixed-point scaling factor (1e6) used to avoid cross-language float formatting drift.
pub const METRIC_SCALE: f64 = 1_000_000.0;

/// Default maximum gradient norm for v1 payloads (10,000.0 scaled by `FIXED_POINT_SCALE`).
///
/// Separated from `ConvergenceBounds::max_weight_norm_fp` because `arkhe.rsi.step_delta.v1`
/// reports `grad_norm_e6` rather than weight norm, and valid initial gradients in sharp-mode
/// fixtures reach ~3028.51.
pub const DEFAULT_MAX_GRAD_NORM_FP: u64 = 10_000 * FIXED_POINT_SCALE;

/// Caller-supplied L4 convergence policy for `arkhe.rsi.step_delta.v1` evidence verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiConvergencePolicy {
    /// Accumulator convergence bounds (`max_weight_norm_fp`, `max_loss_delta_fp`, entropy range).
    pub accumulator_bounds: ConvergenceBounds,
    /// Maximum permissible per-step gradient norm (scaled by [`FIXED_POINT_SCALE`]).
    pub max_grad_norm_fp: u64,
}

impl RsiConvergencePolicy {
    /// Constructs a validated v1 convergence policy.
    pub fn try_new(
        accumulator_bounds: ConvergenceBounds,
        max_grad_norm_fp: u64,
    ) -> Result<Self, AnnSpecError> {
        accumulator_bounds.validate()?;
        Ok(Self {
            accumulator_bounds,
            max_grad_norm_fp,
        })
    }

    /// Validates internal consistency of the policy bounds.
    pub fn validate(&self) -> Result<(), AnnSpecError> {
        self.accumulator_bounds.validate()
    }
}

impl Default for RsiConvergencePolicy {
    fn default() -> Self {
        Self {
            accumulator_bounds: ConvergenceBounds::default(),
            max_grad_norm_fp: DEFAULT_MAX_GRAD_NORM_FP,
        }
    }
}

impl From<ConvergenceBounds> for RsiConvergencePolicy {
    fn from(accumulator_bounds: ConvergenceBounds) -> Self {
        Self {
            accumulator_bounds,
            max_grad_norm_fp: DEFAULT_MAX_GRAD_NORM_FP,
        }
    }
}

#[derive(Error, Debug, PartialEq, Eq)]
pub enum RsiEvidenceError {
    #[error("versão de esquema não suportada: esperado {expected}, obtido {actual}")]
    UnsupportedSchemaVersion { expected: String, actual: String },
    #[error("quasi_periodic_modulus inválido: deve ser > 0")]
    InvalidModulus,
    #[error("o pacote de evidências não contém registros de passo")]
    EmptySteps,
    #[error("erro de serialização canônica: {0}")]
    Serialization(String),
    #[error("resumo hexadecimal inválido para {field}: {reason}")]
    InvalidDigest { field: &'static str, reason: String },
    #[error("o passo {step} tem step_index inválido: esperado {expected}, obtido {actual}")]
    StepIndexMismatch {
        step: u64,
        expected: u64,
        actual: u64,
    },
    #[error("divergência de metric_delta_hash no passo {step}")]
    MetricDeltaHashMismatch { step: u64 },
    #[error("divergência de delta_digest no passo {step}")]
    DeltaDigestMismatch { step: u64 },
    #[error("divergência de previous_accumulator_hash no passo {step}")]
    PreviousAccumulatorHashMismatch { step: u64 },
    #[error("divergência de winding_index no passo {step}: esperado {expected}, obtido {actual}")]
    WindingIndexMismatch {
        step: u64,
        expected: u64,
        actual: u64,
    },
    #[error("divergência de accumulator_hash no passo {step}")]
    AccumulatorHashMismatch { step: u64 },
    #[error("falha na verificação de transição de estado no passo {step}")]
    StateTransitionVerificationFailed { step: u64 },
    #[error("divergência de final_accumulator_hash no pacote")]
    FinalAccumulatorHashMismatch,
    #[error("tipo de nostr_event inválido: esperado 39000, obtido {0}")]
    InvalidNostrKind(u64),
    #[error("telemetria nostr não assinada ou inválida segundo o esquema: {0}")]
    UnsignedOrUnboundTelemetry(String),
    #[error("violação de convergência no passo {step}: {reason}")]
    ConvergenceViolation { step: u64, reason: String },
}

/// Canonical step-delta payload.
///
/// Field declaration order is strictly lexicographical so `serde_json::to_vec`
/// produces byte-for-byte identical UTF-8 JSON to Python's
/// `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiStepDeltaPayload {
    pub effective_rank_e6: i64,
    pub entropy_e6: i64,
    pub grad_norm_e6: i64,
    pub loss_e6: i64,
    pub metric_delta_hash: String,
    pub mode: String,
    pub optimizer: String,
    pub param_delta_hash: String,
    pub purity_e6: i64,
    pub schema_version: String,
    pub script_version: String,
    pub step_index: u64,
    pub visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalMetrics {
    effective_rank_e6: i64,
    entropy_e6: i64,
    grad_norm_e6: i64,
    loss_e6: i64,
    purity_e6: i64,
    visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalNostrState<'a> {
    dim: u64,
    effective_rank_e6: i64,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    version: &'a str,
    visibility_e6: i64,
}

impl RsiStepDeltaPayload {
    /// Serialize this payload to canonical compact UTF-8 JSON bytes.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, RsiEvidenceError> {
        serde_json::to_vec(self).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))
    }

    /// Recompute the canonical BLAKE3 digest of the scaled metric fields.
    pub fn compute_metric_delta_hash(&self) -> Result<Digest32, RsiEvidenceError> {
        let metrics = CanonicalMetrics {
            effective_rank_e6: self.effective_rank_e6,
            entropy_e6: self.entropy_e6,
            grad_norm_e6: self.grad_norm_e6,
            loss_e6: self.loss_e6,
            purity_e6: self.purity_e6,
            visibility_e6: self.visibility_e6,
        };
        let bytes = serde_json::to_vec(&metrics)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        Ok(hash_blake3(&bytes))
    }

    /// Validates v1 physical/convergence bounds and extracts fixed-point [`StepMetrics`]
    /// using integer-only comparisons scaled by [`FIXED_POINT_SCALE`].
    pub fn to_step_metrics(
        &self,
        prev_loss_e6: Option<i64>,
        dim: u64,
        policy: &RsiConvergencePolicy,
    ) -> Result<StepMetrics, RsiEvidenceError> {
        let step = self.step_index;
        let scale_i64 = FIXED_POINT_SCALE as i64;

        if dim == 0 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "dimensão do espaço de estados deve ser > 0".to_string(),
            });
        }
        if self.entropy_e6 < 0 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: format!("entropy_e6 negativo: {}", self.entropy_e6),
            });
        }
        if self.grad_norm_e6 < 0 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: format!("grad_norm_e6 negativo: {}", self.grad_norm_e6),
            });
        }
        let grad_norm_fp = self.grad_norm_e6 as u64;
        if grad_norm_fp > policy.max_grad_norm_fp {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: format!(
                    "grad_norm_e6 ({grad_norm_fp}) excede max_grad_norm_fp ({})",
                    policy.max_grad_norm_fp
                ),
            });
        }
        if self.purity_e6 < 0 || self.purity_e6 > scale_i64 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: format!(
                    "purity_e6 ({}) fora dos limites físicos [0, {}]",
                    self.purity_e6, scale_i64
                ),
            });
        }
        if self.visibility_e6 < 0 || self.visibility_e6 > scale_i64 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: format!(
                    "visibility_e6 ({}) fora dos limites físicos [0, {}]",
                    self.visibility_e6, scale_i64
                ),
            });
        }
        let max_rank_e6 = (dim as i128) * (FIXED_POINT_SCALE as i128);
        if (self.effective_rank_e6 as i128) < 1 || (self.effective_rank_e6 as i128) > max_rank_e6 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: format!(
                    "effective_rank_e6 ({}) fora dos limites físicos [1, {}]",
                    self.effective_rank_e6, max_rank_e6
                ),
            });
        }

        let loss_delta_fp = match prev_loss_e6 {
            None => 0,
            Some(prev) => self.loss_e6.checked_sub(prev).ok_or_else(|| {
                RsiEvidenceError::ConvergenceViolation {
                    step,
                    reason: format!(
                        "estouro ao calcular loss_delta_e6 ({} - {})",
                        self.loss_e6, prev
                    ),
                }
            })?,
        };

        let entropy_fp = self.entropy_e6 as u64;
        let metrics = StepMetrics::new(0, loss_delta_fp, entropy_fp);

        if let Err(AnnSpecError::ConvergenceViolation) =
            policy.accumulator_bounds.validate_metrics(&metrics)
        {
            let reason = if metrics.loss_delta_fp > policy.accumulator_bounds.max_loss_delta_fp {
                format!(
                    "loss_delta_e6 ({}) excede max_loss_delta_fp ({})",
                    metrics.loss_delta_fp, policy.accumulator_bounds.max_loss_delta_fp
                )
            } else if metrics.entropy_fp < policy.accumulator_bounds.min_entropy_fp
                || metrics.entropy_fp > policy.accumulator_bounds.max_entropy_fp
            {
                format!(
                    "entropy_e6 ({}) fora de [{}, {}]",
                    metrics.entropy_fp,
                    policy.accumulator_bounds.min_entropy_fp,
                    policy.accumulator_bounds.max_entropy_fp
                )
            } else {
                "métricas de passo violam os limites de convergência".to_string()
            };
            return Err(RsiEvidenceError::ConvergenceViolation { step, reason });
        }

        Ok(metrics)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiStepDeltaRecord {
    pub accumulator_hash: String,
    pub delta_digest: String,
    pub payload: RsiStepDeltaPayload,
    pub previous_accumulator_hash: String,
    pub winding_index: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiNostrContent {
    #[serde(default)]
    pub accumulator_hash: Option<String>,
    #[serde(default)]
    pub delta_bundle_digest: Option<String>,
    pub dim: u64,
    pub effective_rank: f64,
    #[serde(default)]
    pub lambda_ratio: Option<f64>,
    pub mode: String,
    pub purity: f64,
    pub s_measure: f64,
    #[serde(default)]
    pub schema_version: Option<String>,
    #[serde(default)]
    pub state_digest: Option<String>,
    pub timestamp: String,
    pub version: String,
    pub visibility: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiNostrEvent {
    pub content: RsiNostrContent,
    pub kind: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiEvidenceBundle {
    pub dim: u64,
    pub final_accumulator_hash: String,
    pub mode: String,
    pub n_samples: u64,
    pub nostr_event: RsiNostrEvent,
    pub optimizer: String,
    pub quasi_periodic_modulus: u64,
    pub schema_version: String,
    pub script_version: String,
    pub seed: u64,
    pub steps: Vec<RsiStepDeltaRecord>,
}

fn parse_digest(field: &'static str, hex_str: &str) -> Result<Digest32, RsiEvidenceError> {
    Digest32::from_hex(hex_str).map_err(|e| RsiEvidenceError::InvalidDigest {
        field,
        reason: e.to_string(),
    })
}

fn scale_metric(value: f64) -> Result<i64, RsiEvidenceError> {
    if !value.is_finite() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "non-finite metric in nostr_event".to_string(),
        ));
    }
    Ok((value * METRIC_SCALE).round() as i64)
}

pub fn compute_nostr_state_digest(content: &RsiNostrContent) -> Result<Digest32, RsiEvidenceError> {
    let canonical = CanonicalNostrState {
        dim: content.dim,
        effective_rank_e6: scale_metric(content.effective_rank)?,
        mode: &content.mode,
        purity_e6: scale_metric(content.purity)?,
        s_measure_e6: scale_metric(content.s_measure)?,
        version: &content.version,
        visibility_e6: scale_metric(content.visibility)?,
    };
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

/// Replay a canonical RSI step-delta evidence bundle through `WindingAccumulatorState`
/// using strict default L4 convergence bounds.
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_with_bounds(bundle, &RsiConvergencePolicy::default())
}

/// Replay a canonical RSI step-delta evidence bundle through `WindingAccumulatorState`,
/// enforcing caller-supplied convergence policy bounds, every step digest, state transition,
/// and `kind:39000` telemetry binding.
pub fn verify_rsi_evidence_bundle_with_bounds(
    bundle: &RsiEvidenceBundle,
    policy: &RsiConvergencePolicy,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    if bundle.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            actual: bundle.schema_version.clone(),
        });
    }
    if bundle.quasi_periodic_modulus == 0 {
        return Err(RsiEvidenceError::InvalidModulus);
    }
    if bundle.steps.is_empty() {
        return Err(RsiEvidenceError::EmptySteps);
    }
    if bundle.dim == 0 {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step: 0,
            reason: "dimensão do pacote deve ser > 0".to_string(),
        });
    }
    policy
        .validate()
        .map_err(|_| RsiEvidenceError::ConvergenceViolation {
            step: 0,
            reason: "limites de convergência inconsistentes na política".to_string(),
        })?;

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        policy.accumulator_bounds,
    )
    .map_err(|err| match err {
        AnnSpecError::ZeroModulus => RsiEvidenceError::InvalidModulus,
        AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
            step: 0,
            reason: "limites de convergência inválidos na política".to_string(),
        },
        _ => RsiEvidenceError::StateTransitionVerificationFailed { step: 0 },
    })?;
    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);
    let mut prev_loss_e6: Option<i64> = None;

    for (idx, record) in bundle.steps.iter().enumerate() {
        let expected_step = (idx + 1) as u64;
        if record.payload.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
            return Err(RsiEvidenceError::UnsupportedSchemaVersion {
                expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                actual: record.payload.schema_version.clone(),
            });
        }
        if record.payload.step_index != expected_step {
            return Err(RsiEvidenceError::StepIndexMismatch {
                step: expected_step,
                expected: expected_step,
                actual: record.payload.step_index,
            });
        }

        // Validate param_delta_hash format
        parse_digest("param_delta_hash", &record.payload.param_delta_hash)?;

        // Verify metric_delta_hash matches scaled metrics
        let declared_metric_hash =
            parse_digest("metric_delta_hash", &record.payload.metric_delta_hash)?;
        let computed_metric_hash = record.payload.compute_metric_delta_hash()?;
        if declared_metric_hash != computed_metric_hash {
            return Err(RsiEvidenceError::MetricDeltaHashMismatch {
                step: expected_step,
            });
        }

        // Verify canonical delta JSON digest
        let canonical_delta = record.payload.to_canonical_json_bytes()?;
        let computed_delta_digest = hash_blake3(&canonical_delta);
        let declared_delta_digest = parse_digest("delta_digest", &record.delta_digest)?;
        if declared_delta_digest != computed_delta_digest {
            return Err(RsiEvidenceError::DeltaDigestMismatch {
                step: expected_step,
            });
        }
        concatenated_delta_digests.extend_from_slice(computed_delta_digest.as_bytes());

        // Verify previous accumulator hash matches current state
        let declared_prev_hash = parse_digest(
            "previous_accumulator_hash",
            &record.previous_accumulator_hash,
        )?;
        if declared_prev_hash != acc.accumulator_hash {
            return Err(RsiEvidenceError::PreviousAccumulatorHashMismatch {
                step: expected_step,
            });
        }

        let step_metrics = record
            .payload
            .to_step_metrics(prev_loss_e6, bundle.dim, policy)?;

        let prev_hash = acc.accumulator_hash;
        let next_hash =
            acc.wind_step(&canonical_delta, &step_metrics)
                .map_err(|err| match err {
                    AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
                        step: expected_step,
                        reason: "wind_step rejeitou métricas fora dos limites de convergência"
                            .to_string(),
                    },
                    _ => RsiEvidenceError::StateTransitionVerificationFailed {
                        step: expected_step,
                    },
                })?;
        if record.winding_index != acc.winding_index {
            return Err(RsiEvidenceError::WindingIndexMismatch {
                step: expected_step,
                expected: acc.winding_index,
                actual: record.winding_index,
            });
        }

        let declared_acc_hash = parse_digest("accumulator_hash", &record.accumulator_hash)?;
        if declared_acc_hash != next_hash {
            return Err(RsiEvidenceError::AccumulatorHashMismatch {
                step: expected_step,
            });
        }

        if let Err(err) = acc.verify_state_transition(
            &prev_hash,
            &canonical_delta,
            &next_hash,
            record.winding_index,
            &step_metrics,
        ) {
            return Err(match err {
                AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
                    step: expected_step,
                    reason: "verify_state_transition rejeitou métricas fora dos limites"
                        .to_string(),
                },
                _ => RsiEvidenceError::StateTransitionVerificationFailed {
                    step: expected_step,
                },
            });
        }

        prev_loss_e6 = Some(record.payload.loss_e6);
    }

    let declared_final_hash =
        parse_digest("final_accumulator_hash", &bundle.final_accumulator_hash)?;
    if declared_final_hash != acc.accumulator_hash {
        return Err(RsiEvidenceError::FinalAccumulatorHashMismatch);
    }

    // Verify kind:39000 Nostr telemetry binding (reject unsigned/unbound payloads)
    if bundle.nostr_event.kind != 39000 {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }
    let content = &bundle.nostr_event.content;
    match content.schema_version.as_deref() {
        Some(v) if v == RSI_STEP_DELTA_SCHEMA_VERSION => {}
        other => {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "missing or invalid nostr schema_version: {other:?}"
            )));
        }
    }

    let declared_state_digest = content.state_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr state_digest".to_string())
    })?;
    let declared_state_digest = parse_digest("nostr_event.state_digest", declared_state_digest)?;
    let computed_state_digest = compute_nostr_state_digest(content)?;
    if declared_state_digest != computed_state_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr state_digest mismatch".to_string(),
        ));
    }

    let declared_nostr_acc = content.accumulator_hash.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr accumulator_hash".to_string())
    })?;
    let declared_nostr_acc = parse_digest("nostr_event.accumulator_hash", declared_nostr_acc)?;
    if declared_nostr_acc != acc.accumulator_hash {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr accumulator_hash does not match final accumulator hash".to_string(),
        ));
    }

    let declared_bundle_digest = content.delta_bundle_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "missing nostr delta_bundle_digest".to_string(),
        )
    })?;
    let declared_bundle_digest =
        parse_digest("nostr_event.delta_bundle_digest", declared_bundle_digest)?;
    let computed_bundle_digest = hash_blake3(&concatenated_delta_digests);
    if declared_bundle_digest != computed_bundle_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr delta_bundle_digest mismatch".to_string(),
        ));
    }

    Ok(acc)
}
