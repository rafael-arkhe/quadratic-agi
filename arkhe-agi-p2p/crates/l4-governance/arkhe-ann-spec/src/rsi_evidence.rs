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

/// Teto padrão v1 para `grad_norm_e6` em unidades de ponto fixo (`10_000 * 10^6`),
/// alinhado com `DEFAULT_MAX_GRAD_NORM_FP` em `arkhe-rsi-jax/rsi_evidence.py`.
pub const DEFAULT_V1_MAX_GRAD_NORM_FP: u64 = 10_000 * FIXED_POINT_SCALE;

/// Retorna os limites de convergência padrão para pacotes `arkhe.rsi.step_delta.v1`.
///
/// Usa [`DEFAULT_V1_MAX_GRAD_NORM_FP`] como teto de norma para acomodar picos válidos de
/// `grad_norm_e6` no esquema v1, preservando `max_loss_delta_fp`, `min_entropy_fp` e
/// `max_entropy_fp` de [`ConvergenceBounds::default`].
pub fn default_v1_convergence_bounds() -> ConvergenceBounds {
    let defaults = ConvergenceBounds::default();
    ConvergenceBounds {
        max_weight_norm_fp: DEFAULT_V1_MAX_GRAD_NORM_FP,
        max_loss_delta_fp: defaults.max_loss_delta_fp,
        min_entropy_fp: defaults.min_entropy_fp,
        max_entropy_fp: defaults.max_entropy_fp,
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
    #[error("violação dos limites de convergência no passo {step}: {source}")]
    ConvergenceViolation {
        step: u64,
        #[source]
        source: AnnSpecError,
    },
    #[error("falha na verificação de transição de estado no passo {step}")]
    StateTransitionVerificationFailed { step: u64 },
    #[error("divergência de final_accumulator_hash no pacote")]
    FinalAccumulatorHashMismatch,
    #[error("tipo de nostr_event inválido: esperado 39000, obtido {0}")]
    InvalidNostrKind(u64),
    #[error("telemetria nostr não assinada ou inválida segundo o esquema: {0}")]
    UnsignedOrUnboundTelemetry(String),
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

    /// Converte as métricas escaladas (`10^6`) do payload em [`StepMetrics`] determinístico.
    ///
    /// Rejeita valores negativos de `grad_norm_e6` ou `entropy_e6` com
    /// [`AnnSpecError::ConvergenceViolation`]. Para o primeiro passo (`prev_loss_e6 == None`),
    /// `loss_delta_fp` é `0`; para passos subsequentes, calcula `loss_e6.checked_sub(prev_loss_e6)`
    /// falhando de forma fechada em caso de estouro aritmético.
    pub fn to_step_metrics(&self, prev_loss_e6: Option<i64>) -> Result<StepMetrics, AnnSpecError> {
        let weight_norm_fp =
            u64::try_from(self.grad_norm_e6).map_err(|_| AnnSpecError::ConvergenceViolation)?;
        let entropy_fp =
            u64::try_from(self.entropy_e6).map_err(|_| AnnSpecError::ConvergenceViolation)?;
        let loss_delta_fp = match prev_loss_e6 {
            None => 0,
            Some(prev) => self
                .loss_e6
                .checked_sub(prev)
                .ok_or(AnnSpecError::ConvergenceViolation)?,
        };
        Ok(StepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp))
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

/// Replay a canonical RSI step-delta evidence bundle through `WindingAccumulatorState`,
/// verifying every step digest, convergence bounds, state transition, and `kind:39000` telemetry binding.
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_with_bounds(bundle, default_v1_convergence_bounds())
}

/// Reproduz um pacote canônico de evidências RSI aplicando os [`ConvergenceBounds`] informados
/// em cada passo durante o enrolamento no [`WindingAccumulatorState`].
pub fn verify_rsi_evidence_bundle_with_bounds(
    bundle: &RsiEvidenceBundle,
    bounds: ConvergenceBounds,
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

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        bounds,
    )
    .map_err(|err| match err {
        AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
            step: 0,
            source: err,
        },
        _ => RsiEvidenceError::InvalidModulus,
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
            .to_step_metrics(prev_loss_e6)
            .map_err(|source| RsiEvidenceError::ConvergenceViolation {
                step: expected_step,
                source,
            })?;

        let prev_hash = acc.accumulator_hash;
        let next_hash =
            acc.wind_step(&canonical_delta, &step_metrics)
                .map_err(|err| match err {
                    AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
                        step: expected_step,
                        source: err,
                    },
                    _ => RsiEvidenceError::StateTransitionVerificationFailed {
                        step: expected_step,
                    },
                })?;
        prev_loss_e6 = Some(record.payload.loss_e6);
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

        if acc
            .verify_state_transition(
                &prev_hash,
                &canonical_delta,
                &next_hash,
                record.winding_index,
            )
            .is_err()
        {
            return Err(RsiEvidenceError::StateTransitionVerificationFailed {
                step: expected_step,
            });
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn compute_transition_hash(previous_hash: &Digest32, step: u64, delta: &[u8]) -> Digest32 {
        let mut data = Vec::with_capacity(32 + 8 + delta.len());
        data.extend_from_slice(previous_hash.as_bytes());
        data.extend_from_slice(&step.to_be_bytes());
        data.extend_from_slice(delta);
        hash_blake3(&data)
    }

    fn build_valid_bundle(step_metrics: &[(i64, i64, i64)]) -> RsiEvidenceBundle {
        let modulus: u64 = 1000;
        let mut prev_hash = Digest32::ZERO;
        let mut winding_index: u64 = 0;
        let mut steps = Vec::with_capacity(step_metrics.len());
        let mut concatenated_delta_digests = Vec::with_capacity(step_metrics.len() * 32);

        for (idx, &(grad_norm_e6, loss_e6, entropy_e6)) in step_metrics.iter().enumerate() {
            let step_index = (idx + 1) as u64;
            let mut payload = RsiStepDeltaPayload {
                effective_rank_e6: 1_000_000,
                entropy_e6,
                grad_norm_e6,
                loss_e6,
                metric_delta_hash: String::new(),
                mode: "sharp".to_string(),
                optimizer: "adam".to_string(),
                param_delta_hash: "11".repeat(32),
                purity_e6: 999_000,
                schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                script_version: "RSI-v3.3".to_string(),
                step_index,
                visibility_e6: 750_000,
            };
            payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();

            let canonical_delta = payload.to_canonical_json_bytes().unwrap();
            let delta_digest = hash_blake3(&canonical_delta);
            concatenated_delta_digests.extend_from_slice(delta_digest.as_bytes());

            winding_index = (winding_index + 1) % modulus;
            let next_hash = compute_transition_hash(&prev_hash, winding_index, &canonical_delta);

            steps.push(RsiStepDeltaRecord {
                accumulator_hash: next_hash.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev_hash.to_hex(),
                winding_index,
            });
            prev_hash = next_hash;
        }

        let mut content = RsiNostrContent {
            accumulator_hash: Some(prev_hash.to_hex()),
            delta_bundle_digest: Some(hash_blake3(&concatenated_delta_digests).to_hex()),
            dim: 16,
            effective_rank: 1.0,
            lambda_ratio: None,
            mode: "sharp".to_string(),
            purity: 0.999,
            s_measure: 0.001,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.to_string()),
            state_digest: None,
            timestamp: "2026-12-11T03:17:18.083219Z".to_string(),
            version: "RSI-v3.3".to_string(),
            visibility: 0.75,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        RsiEvidenceBundle {
            dim: 16,
            final_accumulator_hash: prev_hash.to_hex(),
            mode: "sharp".to_string(),
            n_samples: 8,
            nostr_event: RsiNostrEvent {
                content,
                kind: 39000,
            },
            optimizer: "adam".to_string(),
            quasi_periodic_modulus: modulus,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            script_version: "RSI-v3.3".to_string(),
            seed: 42,
            steps,
        }
    }

    #[test]
    fn test_payload_to_step_metrics_step1_and_consecutive_deltas() {
        let bundle = build_valid_bundle(&[(3_028_509_766, 1_529_065, 7_187), (36_318, 386, 2_058)]);

        let m1 = bundle.steps[0].payload.to_step_metrics(None).unwrap();
        assert_eq!(m1, StepMetrics::new(3_028_509_766, 0, 7_187));

        let m2 = bundle.steps[1]
            .payload
            .to_step_metrics(Some(bundle.steps[0].payload.loss_e6))
            .unwrap();
        assert_eq!(m2, StepMetrics::new(36_318, 386 - 1_529_065, 2_058));
    }

    #[test]
    fn test_payload_to_step_metrics_rejects_negative_and_overflow() {
        let mut payload = build_valid_bundle(&[(1_000, 500, 100)]).steps[0]
            .payload
            .clone();

        payload.grad_norm_e6 = -1;
        assert_eq!(
            payload.to_step_metrics(None),
            Err(AnnSpecError::ConvergenceViolation)
        );

        payload.grad_norm_e6 = 1_000;
        payload.entropy_e6 = -1;
        assert_eq!(
            payload.to_step_metrics(None),
            Err(AnnSpecError::ConvergenceViolation)
        );

        payload.entropy_e6 = 100;
        payload.loss_e6 = i64::MAX;
        assert_eq!(
            payload.to_step_metrics(Some(-1)),
            Err(AnnSpecError::ConvergenceViolation)
        );

        payload.loss_e6 = i64::MIN;
        assert_eq!(
            payload.to_step_metrics(Some(1)),
            Err(AnnSpecError::ConvergenceViolation)
        );
    }

    #[test]
    fn test_verify_bundle_accepts_v1_grad_norm_spike_and_enforces_bounds() {
        let valid = build_valid_bundle(&[(3_028_509_766, 1_529_065, 7_187), (36_318, 386, 2_058)]);
        assert!(verify_rsi_evidence_bundle(&valid).is_ok());

        // Excesso de grad_norm_e6 acima do teto v1 (10_000 * 10^6)
        let high_grad = build_valid_bundle(&[(DEFAULT_V1_MAX_GRAD_NORM_FP as i64 + 1, 1_000, 500)]);
        assert_eq!(
            verify_rsi_evidence_bundle(&high_grad),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 1,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // Salto positivo excessivo em loss_e6 (> 100_000)
        let high_loss_jump = build_valid_bundle(&[(1_000, 500, 500), (1_000, 100_501, 500)]);
        assert_eq!(
            verify_rsi_evidence_bundle(&high_loss_jump),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 2,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // entropy_e6 acima do teto padrão (100 * 10^6)
        let high_entropy =
            build_valid_bundle(&[(1_000, 500, (100 * FIXED_POINT_SCALE + 1) as i64)]);
        assert_eq!(
            verify_rsi_evidence_bundle(&high_entropy),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 1,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // entropy_e6 abaixo do mínimo personalizado via verify_rsi_evidence_bundle_with_bounds
        let strict_bounds = ConvergenceBounds::try_new(
            DEFAULT_V1_MAX_GRAD_NORM_FP,
            100_000,
            10_000,
            100 * FIXED_POINT_SCALE,
        )
        .unwrap();
        let low_entropy = build_valid_bundle(&[(1_000, 500, 9_999)]);
        assert_eq!(
            verify_rsi_evidence_bundle_with_bounds(&low_entropy, strict_bounds),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 1,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // entropy_e6 negativo
        let neg_entropy = build_valid_bundle(&[(1_000, 500, -1)]);
        assert_eq!(
            verify_rsi_evidence_bundle(&neg_entropy),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 1,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // grad_norm_e6 negativo
        let neg_grad = build_valid_bundle(&[(-5, 500, 100)]);
        assert_eq!(
            verify_rsi_evidence_bundle(&neg_grad),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 1,
                source: AnnSpecError::ConvergenceViolation,
            })
        );

        // Limites inválidos (min_entropy_fp > max_entropy_fp)
        let invalid_bounds = ConvergenceBounds {
            min_entropy_fp: 200,
            max_entropy_fp: 100,
            ..default_v1_convergence_bounds()
        };
        assert_eq!(
            verify_rsi_evidence_bundle_with_bounds(&valid, invalid_bounds),
            Err(RsiEvidenceError::ConvergenceViolation {
                step: 0,
                source: AnnSpecError::ConvergenceViolation,
            })
        );
    }
}
