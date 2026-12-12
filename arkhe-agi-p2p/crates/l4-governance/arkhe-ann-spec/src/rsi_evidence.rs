use crate::{ConvergenceBounds, StepMetrics, WindingAccumulatorState};
use arkhe_core::{hash_blake3, Digest32};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versioned canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v1";

/// Fixed-point scaling factor (1e6) used to avoid cross-language float formatting drift.
pub const METRIC_SCALE: f64 = 1_000_000.0;
const I64_UPPER_BOUND_F64: f64 = 9_223_372_036_854_775_808.0; // 2^63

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
}

/// Canonical step-delta payload.
///
/// Field declaration order is strictly lexicographical so `serde_json::to_vec`
/// produces byte-for-byte identical UTF-8 JSON to Python's
/// `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiStepDeltaRecord {
    pub accumulator_hash: String,
    pub delta_digest: String,
    pub payload: RsiStepDeltaPayload,
    pub previous_accumulator_hash: String,
    pub winding_index: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct RsiNostrEvent {
    pub content: RsiNostrContent,
    pub kind: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    if hex_str.len() != 64
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RsiEvidenceError::InvalidDigest {
            field,
            reason: "expected 64 lowercase hex characters".to_string(),
        });
    }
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
    let scaled = (value * METRIC_SCALE).round_ties_even();
    if !scaled.is_finite() || scaled < (i64::MIN as f64) || scaled >= I64_UPPER_BOUND_F64 {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "metric out of i64 range in nostr_event".to_string(),
        ));
    }
    Ok(scaled as i64)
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
/// verifying every step digest, state transition, and `kind:39000` telemetry binding.
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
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
        ConvergenceBounds::default(),
    )
    .map_err(|_| RsiEvidenceError::InvalidModulus)?;
    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);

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

        let prev_hash = acc.accumulator_hash;
        let next_hash = acc
            .wind_step(&canonical_delta, &StepMetrics::new(0, 0, 0))
            .map_err(|_| RsiEvidenceError::StateTransitionVerificationFailed {
                step: expected_step,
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

    fn sample_nostr_content() -> RsiNostrContent {
        RsiNostrContent {
            accumulator_hash: Some("00".repeat(32)),
            delta_bundle_digest: Some("11".repeat(32)),
            dim: 16,
            effective_rank: 1.0000015,
            lambda_ratio: None,
            mode: "sharp".to_string(),
            purity: 0.9999985,
            s_measure: 5e-7,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.to_string()),
            state_digest: None,
            timestamp: "2026-12-12T00:00:00Z".to_string(),
            version: "RSI-v3.3".to_string(),
            visibility: 2.5e-6,
        }
    }

    #[test]
    fn test_scale_metric_round_half_to_even() {
        assert_eq!(scale_metric(5e-7).unwrap(), 0);
        assert_eq!(scale_metric(1.5e-6).unwrap(), 2);
        assert_eq!(scale_metric(2.5e-6).unwrap(), 2);
        assert_eq!(scale_metric(3.5e-6).unwrap(), 4);
        assert_eq!(scale_metric(0.9999985).unwrap(), 999_998);
        assert_eq!(scale_metric(1.0000015).unwrap(), 1_000_002);
        assert_eq!(scale_metric(-5e-7).unwrap(), 0);
        assert_eq!(scale_metric(-1.5e-6).unwrap(), -2);
        assert_eq!(scale_metric(-2.5e-6).unwrap(), -2);
    }

    #[test]
    fn test_scale_metric_rejects_non_finite_and_i64_overflow() {
        for invalid in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MAX,
            -f64::MAX,
            I64_UPPER_BOUND_F64 / METRIC_SCALE,
            9_223_372_036_854.776,
            -9_223_372_036_854.777,
        ] {
            assert!(
                matches!(
                    scale_metric(invalid),
                    Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
                ),
                "expected overflow/non-finite rejection for {invalid}"
            );
        }

        // Exact i64::MIN boundary (-2^63) and largest f64 below 2^63 remain representable.
        assert_eq!(
            scale_metric((i64::MIN as f64) / METRIC_SCALE).unwrap(),
            i64::MIN
        );
        assert_eq!(
            scale_metric(9_223_372_036_854.774).unwrap(),
            9_223_372_036_854_773_760
        );
    }

    #[test]
    fn test_parse_digest_enforces_lowercase_hex() {
        let valid = "0123456789abcdef".repeat(4);
        assert!(parse_digest("test", &valid).is_ok());

        let uppercase = "0123456789ABCDEF".repeat(4);
        assert!(matches!(
            parse_digest("test", &uppercase),
            Err(RsiEvidenceError::InvalidDigest { field: "test", .. })
        ));

        let mixed = format!("A{}", "0".repeat(63));
        assert!(matches!(
            parse_digest("test", &mixed),
            Err(RsiEvidenceError::InvalidDigest { field: "test", .. })
        ));

        let short = "aa".repeat(31);
        assert!(matches!(
            parse_digest("test", &short),
            Err(RsiEvidenceError::InvalidDigest { field: "test", .. })
        ));

        let non_hex = format!("g{}", "0".repeat(63));
        assert!(matches!(
            parse_digest("test", &non_hex),
            Err(RsiEvidenceError::InvalidDigest { field: "test", .. })
        ));
    }

    #[test]
    fn test_compute_nostr_state_digest_matches_python_halfway_vector() {
        // Must match Python `arkhe-rsi-jax/rsi_evidence.py::compute_nostr_state_digest`
        // for half-way floats rounded via IEEE round-half-to-even.
        let content = sample_nostr_content();
        let digest = compute_nostr_state_digest(&content).expect("valid nostr state digest");
        assert_eq!(
            digest.to_hex(),
            "51c7172271eb89fbbb39eaac0c1f8e31004d872444606f8091a422e19320e352"
        );
    }

    #[test]
    fn test_deny_unknown_fields_on_all_rsi_evidence_structs() {
        let zero_hex = "00".repeat(32);

        let payload_json = serde_json::json!({
            "effective_rank_e6": 1_000_000,
            "entropy_e6": 0,
            "grad_norm_e6": 0,
            "loss_e6": 0,
            "metric_delta_hash": zero_hex,
            "mode": "sharp",
            "optimizer": "adam",
            "param_delta_hash": zero_hex,
            "purity_e6": 1_000_000,
            "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
            "script_version": "RSI-v3.3",
            "step_index": 1,
            "visibility_e6": 0,
            "extra_field": true
        });
        assert!(serde_json::from_value::<RsiStepDeltaPayload>(payload_json).is_err());

        let record_json = serde_json::json!({
            "accumulator_hash": zero_hex,
            "delta_digest": zero_hex,
            "payload": {
                "effective_rank_e6": 1_000_000,
                "entropy_e6": 0,
                "grad_norm_e6": 0,
                "loss_e6": 0,
                "metric_delta_hash": zero_hex,
                "mode": "sharp",
                "optimizer": "adam",
                "param_delta_hash": zero_hex,
                "purity_e6": 1_000_000,
                "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
                "script_version": "RSI-v3.3",
                "step_index": 1,
                "visibility_e6": 0
            },
            "previous_accumulator_hash": zero_hex,
            "winding_index": 1,
            "unexpected": 123
        });
        assert!(serde_json::from_value::<RsiStepDeltaRecord>(record_json).is_err());

        let content_json = serde_json::json!({
            "dim": 16,
            "effective_rank": 1.0,
            "mode": "sharp",
            "purity": 1.0,
            "s_measure": 0.0,
            "timestamp": "2026-12-12T00:00:00Z",
            "version": "RSI-v3.3",
            "visibility": 0.5,
            "rogue_field": "nope"
        });
        assert!(serde_json::from_value::<RsiNostrContent>(content_json).is_err());

        let event_json = serde_json::json!({
            "content": {
                "dim": 16,
                "effective_rank": 1.0,
                "mode": "sharp",
                "purity": 1.0,
                "s_measure": 0.0,
                "timestamp": "2026-12-12T00:00:00Z",
                "version": "RSI-v3.3",
                "visibility": 0.5
            },
            "kind": 39000,
            "extra_event_field": 1
        });
        assert!(serde_json::from_value::<RsiNostrEvent>(event_json).is_err());

        let bundle_json = serde_json::json!({
            "dim": 16,
            "final_accumulator_hash": zero_hex,
            "mode": "sharp",
            "n_samples": 8,
            "nostr_event": {
                "content": {
                    "dim": 16,
                    "effective_rank": 1.0,
                    "mode": "sharp",
                    "purity": 1.0,
                    "s_measure": 0.0,
                    "timestamp": "2026-12-12T00:00:00Z",
                    "version": "RSI-v3.3",
                    "visibility": 0.5
                },
                "kind": 39000
            },
            "optimizer": "adam",
            "quasi_periodic_modulus": 1000,
            "schema_version": RSI_STEP_DELTA_SCHEMA_VERSION,
            "script_version": "RSI-v3.3",
            "seed": 42,
            "steps": [],
            "unknown_bundle_field": "reject"
        });
        assert!(serde_json::from_value::<RsiEvidenceBundle>(bundle_json).is_err());
    }
}
