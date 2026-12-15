use std::collections::HashSet;

use crate::primitives::{hash_blake3, Digest32};
use crate::{ConvergenceBounds, StepMetrics, WindingAccumulatorState, FIXED_POINT_SCALE};
use k256::schnorr::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Versioned canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v2";

/// Fixed-point scaling factor (1e6) used to avoid cross-language float formatting drift.
pub const METRIC_SCALE: f64 = FIXED_POINT_SCALE as f64;
const I64_UPPER_BOUND_F64: f64 = 9_223_372_036_854_775_808.0; // 2^63

/// Default maximum permitted fixed-point gradient norm (10_000 * 1e6).
pub const DEFAULT_MAX_GRAD_NORM_FP: u64 = 10_000 * FIXED_POINT_SCALE;

/// Canonical NIP-01 Nostr event kind for RSI telemetry bindings.
pub const NOSTR_KIND_RSI_EVIDENCE: u64 = 39000;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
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
    #[error("violação de teto de política: {reason}")]
    PolicyCeilingExceeded { reason: String },
    #[error("violação de convergência no passo {step}: {reason}")]
    ConvergenceViolation { step: u64, reason: String },
    #[error("divergência de metadados no passo {step}: {reason}")]
    StepMetadataMismatch { step: u64, reason: String },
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

/// Canonical v2 step-delta payload.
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
    pub loss_delta_e6: i64,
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
    pub weight_norm_e6: i64,
}

#[derive(Serialize)]
struct CanonicalMetrics {
    effective_rank_e6: i64,
    entropy_e6: i64,
    grad_norm_e6: i64,
    loss_delta_e6: i64,
    loss_e6: i64,
    purity_e6: i64,
    visibility_e6: i64,
    weight_norm_e6: i64,
}

#[derive(Serialize)]
struct CanonicalConvergenceBounds {
    max_entropy_fp: u64,
    max_loss_delta_fp: i64,
    max_weight_norm_fp: u64,
    min_entropy_fp: u64,
}

#[derive(Serialize)]
struct CanonicalBundleHeader<'a> {
    dim: u64,
    mode: &'a str,
    n_samples: u64,
    optimizer: &'a str,
    quasi_periodic_modulus: u64,
    schema_version: &'a str,
    script_version: &'a str,
    seed: u64,
    step_count: u64,
}

#[derive(Serialize)]
struct CanonicalNostrState<'a> {
    bundle_header_digest: &'a str,
    dim: u64,
    effective_rank_e6: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    lambda_ratio_e6: Option<i64>,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    timestamp: &'a str,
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
            loss_delta_e6: self.loss_delta_e6,
            loss_e6: self.loss_e6,
            purity_e6: self.purity_e6,
            visibility_e6: self.visibility_e6,
            weight_norm_e6: self.weight_norm_e6,
        };
        let bytes = serde_json::to_vec(&metrics)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        Ok(hash_blake3(&bytes))
    }

    /// Convert this v2 payload's exact fixed-point fields directly into [`StepMetrics`].
    pub fn to_step_metrics(&self, step: u64) -> Result<StepMetrics, RsiEvidenceError> {
        let weight_norm_fp = u64::try_from(self.weight_norm_e6).map_err(|_| {
            RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "weight_norm_e6_negative".to_string(),
            }
        })?;
        let entropy_fp =
            u64::try_from(self.entropy_e6).map_err(|_| RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "entropy_e6_negative".to_string(),
            })?;
        Ok(StepMetrics::new(
            weight_norm_fp,
            self.loss_delta_e6,
            entropy_fp,
        ))
    }
}

/// Extract fixed-point [`StepMetrics`] from a step payload, validating non-negativity
/// and computing checked loss deltas against `previous_loss_e6`.
pub fn extract_step_metrics(
    payload: &RsiStepDeltaPayload,
    previous_loss_e6: Option<i64>,
) -> Result<StepMetrics, RsiEvidenceError> {
    let step = payload.step_index;
    let weight_norm_fp = u64::try_from(payload.weight_norm_e6).map_err(|_| {
        RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "weight_norm_e6_negative".to_string(),
        }
    })?;
    let entropy_fp =
        u64::try_from(payload.entropy_e6).map_err(|_| RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "entropy_e6_negative".to_string(),
        })?;
    let loss_delta_fp = match previous_loss_e6 {
        None => payload.loss_delta_e6,
        Some(prev) => payload.loss_e6.checked_sub(prev).ok_or_else(|| {
            RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "loss_delta_overflow".to_string(),
            }
        })?,
    };
    Ok(StepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp))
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
    pub bundle_header_digest: String,
    #[serde(default)]
    pub delta_bundle_digest: Option<String>,
    pub dim: u64,
    pub effective_rank: f64,
    #[serde(default)]
    pub lambda_ratio: Option<f64>,
    pub mode: String,
    #[serde(default)]
    pub policy_digest: Option<String>,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiNostrEvent {
    pub content: String,
    pub created_at: u64,
    pub id: String,
    pub kind: u64,
    pub pubkey: String,
    pub sig: String,
    pub tags: Vec<Vec<String>>,
}

impl RsiNostrEvent {
    /// Desserializa o campo `content` JSON canônico em [`RsiNostrContent`].
    pub fn parsed_content(&self) -> Result<RsiNostrContent, RsiEvidenceError> {
        serde_json::from_str(&self.content)
            .map_err(|err| RsiEvidenceError::Serialization(err.to_string()))
    }

    /// Assina um evento NIP-01 `kind:39000` com BIP-340 Schnorr sobre o conteúdo canônico.
    pub fn sign_nip01(
        content: &RsiNostrContent,
        privkey_bytes: &[u8; 32],
        created_at: u64,
        tags: Vec<Vec<String>>,
    ) -> Result<Self, RsiEvidenceError> {
        use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey};

        let signing_key = SigningKey::from_bytes(privkey_bytes.into())
            .map_err(|err| RsiEvidenceError::UnsignedOrUnboundTelemetry(err.to_string()))?;
        let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
        let content_json = serde_json::to_string(content)
            .map_err(|err| RsiEvidenceError::Serialization(err.to_string()))?;
        let preimage = serde_json::to_string(&(
            0u8,
            &pubkey,
            created_at,
            NOSTR_KIND_RSI_EVIDENCE,
            &tags,
            &content_json,
        ))
        .map_err(|err| RsiEvidenceError::Serialization(err.to_string()))?;
        let id_bytes: [u8; 32] = Sha256::digest(preimage.as_bytes()).into();
        let id = hex::encode(id_bytes);
        let sig: Signature = signing_key
            .sign_prehash(&id_bytes)
            .map_err(|err| RsiEvidenceError::UnsignedOrUnboundTelemetry(err.to_string()))?;
        Ok(Self {
            content: content_json,
            created_at,
            id,
            kind: NOSTR_KIND_RSI_EVIDENCE,
            pubkey,
            sig: hex::encode(sig.to_bytes()),
            tags,
        })
    }
}

/// Política de verificação RSI para o L4 Governance Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsiVerificationPolicy {
    pub trusted_pubkeys: Vec<String>,
    pub policy_ceiling: ConvergenceBounds,
    pub max_grad_norm_fp: u64,
}

impl RsiVerificationPolicy {
    pub fn new(trusted_pubkeys: Vec<String>, policy_ceiling: ConvergenceBounds) -> Self {
        Self {
            trusted_pubkeys,
            policy_ceiling,
            max_grad_norm_fp: DEFAULT_MAX_GRAD_NORM_FP,
        }
    }

    pub fn with_training_defaults(trusted_pubkeys: Vec<String>) -> Self {
        Self::new(trusted_pubkeys, ConvergenceBounds::default())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiEvidenceBundle {
    pub convergence_bounds: ConvergenceBounds,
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

fn is_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_digest(field: &'static str, hex_str: &str) -> Result<Digest32, RsiEvidenceError> {
    if !is_lowercase_hex(hex_str, 64) {
        return Err(RsiEvidenceError::InvalidDigest {
            field,
            reason: "must be 64-char lowercase hex".to_string(),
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
            "non_finite_nostr_metric".to_string(),
        ));
    }
    let scaled = (value * METRIC_SCALE).round_ties_even();
    if !scaled.is_finite() || scaled < (i64::MIN as f64) || scaled >= I64_UPPER_BOUND_F64 {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_metric_overflow".to_string(),
        ));
    }
    Ok(scaled as i64)
}

/// Compute BLAKE3 digest over canonical `convergence_bounds` JSON (keys strictly sorted).
pub fn compute_policy_digest(bounds: &ConvergenceBounds) -> Result<Digest32, RsiEvidenceError> {
    let canonical = CanonicalConvergenceBounds {
        max_entropy_fp: bounds.max_entropy_fp,
        max_loss_delta_fp: bounds.max_loss_delta_fp,
        max_weight_norm_fp: bounds.max_weight_norm_fp,
        min_entropy_fp: bounds.min_entropy_fp,
    };
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

/// Compute BLAKE3 digest authenticating top-level metadata in `RsiEvidenceBundle`.
pub fn compute_bundle_header_digest(
    bundle: &RsiEvidenceBundle,
) -> Result<Digest32, RsiEvidenceError> {
    let header = CanonicalBundleHeader {
        dim: bundle.dim,
        mode: &bundle.mode,
        n_samples: bundle.n_samples,
        optimizer: &bundle.optimizer,
        quasi_periodic_modulus: bundle.quasi_periodic_modulus,
        schema_version: &bundle.schema_version,
        script_version: &bundle.script_version,
        seed: bundle.seed,
        step_count: bundle.steps.len() as u64,
    };
    let bytes =
        serde_json::to_vec(&header).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

/// Compute deterministic BLAKE3 digest over canonical kind:39000 telemetry state.
pub fn compute_nostr_state_digest(content: &RsiNostrContent) -> Result<Digest32, RsiEvidenceError> {
    parse_digest(
        "nostr_event.bundle_header_digest",
        &content.bundle_header_digest,
    )?;
    if content.timestamp.trim().is_empty() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "empty_nostr_timestamp".to_string(),
        ));
    }
    let lambda_ratio_e6 = match content.lambda_ratio {
        Some(v) => Some(scale_metric(v)?),
        None => None,
    };
    let canonical = CanonicalNostrState {
        bundle_header_digest: &content.bundle_header_digest,
        dim: content.dim,
        effective_rank_e6: scale_metric(content.effective_rank)?,
        lambda_ratio_e6,
        mode: &content.mode,
        purity_e6: scale_metric(content.purity)?,
        s_measure_e6: scale_metric(content.s_measure)?,
        timestamp: &content.timestamp,
        version: &content.version,
        visibility_e6: scale_metric(content.visibility)?,
    };
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

fn compute_nip01_event_id(event: &RsiNostrEvent) -> Result<String, RsiEvidenceError> {
    let payload = serde_json::json!([
        0,
        event.pubkey,
        event.created_at,
        event.kind,
        event.tags,
        event.content
    ]);
    let serialized =
        serde_json::to_vec(&payload).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    let digest = Sha256::digest(&serialized);
    Ok(hex::encode(digest))
}

fn verify_bip340_signature(
    event_id_hex: &str,
    pubkey_hex: &str,
    sig_hex: &str,
) -> Result<(), RsiEvidenceError> {
    if !is_lowercase_hex(event_id_hex, 64) {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "invalid_nostr_event_id".to_string(),
        ));
    }
    if !is_lowercase_hex(pubkey_hex, 64) {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "invalid_nostr_pubkey".to_string(),
        ));
    }
    if !is_lowercase_hex(sig_hex, 128) {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "invalid_nostr_signature".to_string(),
        ));
    }
    let msg_bytes = hex::decode(event_id_hex).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_event_id".to_string())
    })?;
    let pk_bytes = hex::decode(pubkey_hex).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_pubkey".to_string())
    })?;
    let sig_bytes = hex::decode(sig_hex).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_signature".to_string())
    })?;

    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_pubkey".to_string())
    })?;
    let verifying_key = VerifyingKey::from_bytes((&pk_arr).into()).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_pubkey".to_string())
    })?;
    let signature = Signature::try_from(sig_bytes.as_slice()).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_signature".to_string())
    })?;
    verifying_key
        .verify_prehash(&msg_bytes, &signature)
        .map_err(|_| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_signature".to_string())
        })
}

fn check_bounds_within_policy(
    committed: &ConvergenceBounds,
    policy_ceiling: &ConvergenceBounds,
) -> Result<(), RsiEvidenceError> {
    committed
        .validate()
        .map_err(|_| RsiEvidenceError::PolicyCeilingExceeded {
            reason: "invalid_convergence_bounds".to_string(),
        })?;
    policy_ceiling
        .validate()
        .map_err(|_| RsiEvidenceError::PolicyCeilingExceeded {
            reason: "invalid_policy_ceiling".to_string(),
        })?;
    if committed.max_weight_norm_fp > policy_ceiling.max_weight_norm_fp {
        return Err(RsiEvidenceError::PolicyCeilingExceeded {
            reason: "policy_ceiling_max_weight_norm_exceeded".to_string(),
        });
    }
    if committed.max_loss_delta_fp > policy_ceiling.max_loss_delta_fp {
        return Err(RsiEvidenceError::PolicyCeilingExceeded {
            reason: "policy_ceiling_max_loss_delta_exceeded".to_string(),
        });
    }
    if committed.min_entropy_fp < policy_ceiling.min_entropy_fp {
        return Err(RsiEvidenceError::PolicyCeilingExceeded {
            reason: "policy_ceiling_min_entropy_exceeded".to_string(),
        });
    }
    if committed.max_entropy_fp > policy_ceiling.max_entropy_fp {
        return Err(RsiEvidenceError::PolicyCeilingExceeded {
            reason: "policy_ceiling_max_entropy_exceeded".to_string(),
        });
    }
    Ok(())
}

fn validate_step_physical_bounds(
    payload: &RsiStepDeltaPayload,
    dim: u64,
    step: u64,
    max_grad_norm_fp: u64,
    prev_loss_e6: Option<i64>,
    bounds: &ConvergenceBounds,
) -> Result<(), RsiEvidenceError> {
    let metric_scale_i64 = FIXED_POINT_SCALE as i64;
    if payload.entropy_e6 < 0 {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "negative_entropy_e6".to_string(),
        });
    }
    if payload.weight_norm_e6 < 0 {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "negative_weight_norm_e6".to_string(),
        });
    }
    if payload.grad_norm_e6 < 0 {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "negative_grad_norm_e6".to_string(),
        });
    }
    if (payload.grad_norm_e6 as u64) > max_grad_norm_fp {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "grad_norm_exceeds_max".to_string(),
        });
    }
    if !(0..=metric_scale_i64).contains(&payload.purity_e6) {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "purity_out_of_bounds".to_string(),
        });
    }
    if !(0..=metric_scale_i64).contains(&payload.visibility_e6) {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "visibility_out_of_bounds".to_string(),
        });
    }
    let max_rank_e6 = (dim as i128) * (FIXED_POINT_SCALE as i128);
    let rank_i128 = payload.effective_rank_e6 as i128;
    if rank_i128 < 1 || rank_i128 > max_rank_e6 {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: "effective_rank_out_of_bounds".to_string(),
        });
    }
    if let Some(prev) = prev_loss_e6 {
        let delta = (payload.loss_e6 as i128) - (prev as i128);
        if delta > (bounds.max_loss_delta_fp as i128) + 1 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "consecutive_loss_delta_exceeds_max".to_string(),
            });
        }
        if ((payload.loss_delta_e6 as i128) - delta).abs() > 1 {
            return Err(RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "loss_delta_inconsistent".to_string(),
            });
        }
    }
    Ok(())
}

/// Replay a canonical v2 RSI step-delta evidence bundle through `WindingAccumulatorState`
/// using the default policy ceiling and default `max_grad_norm_fp`.
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_with_policy(
        bundle,
        ConvergenceBounds::default(),
        DEFAULT_MAX_GRAD_NORM_FP,
        None,
    )
}

/// Replay a canonical v2 RSI step-delta evidence bundle through `WindingAccumulatorState`
/// using an explicit [`ConvergenceBounds`] policy ceiling and default `max_grad_norm_fp`.
pub fn verify_rsi_evidence_bundle_with_bounds(
    bundle: &RsiEvidenceBundle,
    bounds: &ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_with_policy(bundle, *bounds, DEFAULT_MAX_GRAD_NORM_FP, None)
}

/// Replay a canonical v2 RSI step-delta evidence bundle through `WindingAccumulatorState`,
/// enforcing committed convergence bounds against `policy_ceiling`, physical & gradient bounds,
/// every step digest, state transition, and NIP-01/BIP-340 `kind:39000` telemetry binding.
pub fn verify_rsi_evidence_bundle_with_policy(
    bundle: &RsiEvidenceBundle,
    policy_ceiling: ConvergenceBounds,
    max_grad_norm_fp: u64,
    trusted_pubkeys: Option<&[String]>,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    let trusted_set: Option<HashSet<&str>> = match trusted_pubkeys {
        None => None,
        Some(keys) => {
            if keys.is_empty() {
                return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                    "empty_trusted_pubkeys".to_string(),
                ));
            }
            let mut set = HashSet::with_capacity(keys.len());
            for pk in keys {
                if !is_lowercase_hex(pk, 64) {
                    return Err(RsiEvidenceError::InvalidDigest {
                        field: "trusted_pubkeys",
                        reason: "must be 64-char lowercase hex".to_string(),
                    });
                }
                set.insert(pk.as_str());
            }
            Some(set)
        }
    };

    if bundle.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            actual: bundle.schema_version.clone(),
        });
    }
    if bundle.dim == 0 {
        return Err(RsiEvidenceError::Serialization("invalid_dim".to_string()));
    }
    if bundle.n_samples == 0 {
        return Err(RsiEvidenceError::Serialization(
            "invalid_n_samples".to_string(),
        ));
    }
    if bundle.quasi_periodic_modulus == 0 {
        return Err(RsiEvidenceError::InvalidModulus);
    }
    if bundle.steps.is_empty() {
        return Err(RsiEvidenceError::EmptySteps);
    }

    check_bounds_within_policy(&bundle.convergence_bounds, &policy_ceiling)?;

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        bundle.convergence_bounds,
    )
    .map_err(|_| RsiEvidenceError::InvalidModulus)?;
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
        if record.payload.mode != bundle.mode {
            return Err(RsiEvidenceError::StepMetadataMismatch {
                step: expected_step,
                reason: "step_mode_mismatch".to_string(),
            });
        }
        if record.payload.optimizer != bundle.optimizer {
            return Err(RsiEvidenceError::StepMetadataMismatch {
                step: expected_step,
                reason: "step_optimizer_mismatch".to_string(),
            });
        }
        if record.payload.script_version != bundle.script_version {
            return Err(RsiEvidenceError::StepMetadataMismatch {
                step: expected_step,
                reason: "step_script_version_mismatch".to_string(),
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

        // Validate integer-only physical bounds and consecutive loss delta
        validate_step_physical_bounds(
            &record.payload,
            bundle.dim,
            expected_step,
            max_grad_norm_fp,
            prev_loss_e6,
            &bundle.convergence_bounds,
        )?;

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
        if declared_prev_hash != acc.accumulator_hash() {
            return Err(RsiEvidenceError::PreviousAccumulatorHashMismatch {
                step: expected_step,
            });
        }

        let metrics = record.payload.to_step_metrics(expected_step)?;
        let prev_hash = acc.accumulator_hash();
        let next_hash = acc.wind_step(&canonical_delta, &metrics).map_err(|_| {
            RsiEvidenceError::ConvergenceViolation {
                step: expected_step,
                reason: "step_convergence_bounds_violated".to_string(),
            }
        })?;
        if record.winding_index != acc.winding_index() {
            return Err(RsiEvidenceError::WindingIndexMismatch {
                step: expected_step,
                expected: acc.winding_index(),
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
                &metrics,
            )
            .is_err()
        {
            return Err(RsiEvidenceError::StateTransitionVerificationFailed {
                step: expected_step,
            });
        }
        prev_loss_e6 = Some(record.payload.loss_e6);
    }

    let declared_final_hash =
        parse_digest("final_accumulator_hash", &bundle.final_accumulator_hash)?;
    if declared_final_hash != acc.accumulator_hash() {
        return Err(RsiEvidenceError::FinalAccumulatorHashMismatch);
    }

    // Verify NIP-01 + BIP-340 kind:39000 Nostr telemetry binding
    let nostr = &bundle.nostr_event;
    if nostr.kind != NOSTR_KIND_RSI_EVIDENCE {
        return Err(RsiEvidenceError::InvalidNostrKind(nostr.kind));
    }
    if let Some(allowed) = &trusted_set {
        if !allowed.contains(nostr.pubkey.as_str()) {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "untrusted_nostr_pubkey".to_string(),
            ));
        }
    }
    let expected_event_id = compute_nip01_event_id(nostr)?;
    if nostr.id != expected_event_id {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_event_id_mismatch".to_string(),
        ));
    }
    verify_bip340_signature(&nostr.id, &nostr.pubkey, &nostr.sig)?;

    let content: RsiNostrContent = serde_json::from_str(&nostr.content).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("invalid_nostr_content_json".to_string())
    })?;

    match content.schema_version.as_deref() {
        Some(v) if v == RSI_STEP_DELTA_SCHEMA_VERSION => {}
        _ => {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "nostr_schema_version_mismatch".to_string(),
            ));
        }
    }

    let declared_state_digest = content.state_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing_nostr_state_digest".to_string())
    })?;
    let declared_state_digest = parse_digest("nostr_event.state_digest", declared_state_digest)?;
    let computed_state_digest = compute_nostr_state_digest(&content)?;
    if declared_state_digest != computed_state_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_state_digest_mismatch".to_string(),
        ));
    }

    if content.dim != bundle.dim {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_dim_mismatch".to_string(),
        ));
    }
    if content.mode != bundle.mode {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_mode_mismatch".to_string(),
        ));
    }
    if content.version != bundle.script_version {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_version_mismatch".to_string(),
        ));
    }

    let declared_nostr_acc = content.accumulator_hash.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing_nostr_accumulator_hash".to_string())
    })?;
    let declared_nostr_acc = parse_digest("nostr_event.accumulator_hash", declared_nostr_acc)?;
    if declared_nostr_acc != acc.accumulator_hash() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_accumulator_hash_mismatch".to_string(),
        ));
    }

    let declared_bundle_digest = content.delta_bundle_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "missing_nostr_delta_bundle_digest".to_string(),
        )
    })?;
    let declared_bundle_digest =
        parse_digest("nostr_event.delta_bundle_digest", declared_bundle_digest)?;
    let computed_bundle_digest = hash_blake3(&concatenated_delta_digests);
    if declared_bundle_digest != computed_bundle_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_delta_bundle_digest_mismatch".to_string(),
        ));
    }

    let declared_policy_digest = content.policy_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing_nostr_policy_digest".to_string())
    })?;
    let declared_policy_digest = parse_digest("nostr_event.policy_digest", declared_policy_digest)?;
    let computed_policy_digest = compute_policy_digest(&bundle.convergence_bounds)?;
    if declared_policy_digest != computed_policy_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_policy_digest_mismatch".to_string(),
        ));
    }

    let declared_header_digest = parse_digest(
        "nostr_event.bundle_header_digest",
        &content.bundle_header_digest,
    )?;
    let computed_header_digest = compute_bundle_header_digest(bundle)?;
    if declared_header_digest != computed_header_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr_bundle_header_digest_mismatch".to_string(),
        ));
    }

    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn test_deny_unknown_fields_on_all_rsi_evidence_structs() {
        let zero_hex = "00".repeat(32);

        let payload_json = serde_json::json!({
            "effective_rank_e6": 1_000_000,
            "entropy_e6": 0,
            "grad_norm_e6": 0,
            "loss_delta_e6": 0,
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
            "weight_norm_e6": 0,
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
                "loss_delta_e6": 0,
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
                "weight_norm_e6": 0
            },
            "previous_accumulator_hash": zero_hex,
            "winding_index": 1,
            "unexpected": 123
        });
        assert!(serde_json::from_value::<RsiStepDeltaRecord>(record_json).is_err());

        let content_json = serde_json::json!({
            "bundle_header_digest": zero_hex,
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
            "content": "{}",
            "created_at": 1765423038,
            "id": zero_hex,
            "kind": 39000,
            "pubkey": zero_hex,
            "sig": "00".repeat(64),
            "tags": [],
            "extra_event_field": 1
        });
        assert!(serde_json::from_value::<RsiNostrEvent>(event_json).is_err());

        let bundle_json = serde_json::json!({
            "convergence_bounds": {
                "max_weight_norm_fp": 100_000_000,
                "max_loss_delta_fp": 100_000,
                "min_entropy_fp": 0,
                "max_entropy_fp": 100_000_000
            },
            "dim": 16,
            "final_accumulator_hash": zero_hex,
            "mode": "sharp",
            "n_samples": 8,
            "nostr_event": {
                "content": "{}",
                "created_at": 1765423038,
                "id": zero_hex,
                "kind": 39000,
                "pubkey": zero_hex,
                "sig": "00".repeat(64),
                "tags": []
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

    #[test]
    fn test_validate_step_physical_bounds_enforces_loss_delta_consistency() {
        let zero_hex = "00".repeat(32);
        let bounds = ConvergenceBounds::default();
        let make_payload =
            |step_index: u64, loss_e6: i64, loss_delta_e6: i64| RsiStepDeltaPayload {
                effective_rank_e6: 2_000_000,
                entropy_e6: 1_000_000,
                grad_norm_e6: 100_000,
                loss_delta_e6,
                loss_e6,
                metric_delta_hash: zero_hex.clone(),
                mode: "sharp".to_string(),
                optimizer: "adam".to_string(),
                param_delta_hash: zero_hex.clone(),
                purity_e6: 500_000,
                schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                script_version: "RSI-v3.3".to_string(),
                step_index,
                visibility_e6: 500_000,
                weight_norm_e6: 1_000_000,
            };

        // Step 1 (prev_loss_e6 = None): consistency check does not apply.
        let step1 = make_payload(1, 500_000, 0);
        assert!(validate_step_physical_bounds(
            &step1,
            16,
            1,
            DEFAULT_MAX_GRAD_NORM_FP,
            None,
            &bounds,
        )
        .is_ok());

        // Step 2: exact match and +/- 1 ULP rounding tolerance are accepted.
        for delta_e6 in [-100_001, -100_000, -99_999] {
            let p = make_payload(2, 400_000, delta_e6);
            assert!(
                validate_step_physical_bounds(
                    &p,
                    16,
                    2,
                    DEFAULT_MAX_GRAD_NORM_FP,
                    Some(500_000),
                    &bounds,
                )
                .is_ok(),
                "expected tolerance acceptance for loss_delta_e6={delta_e6}"
            );
        }

        // Step 2: divergence > 1 ULP must fail with loss_delta_inconsistent.
        for forged_delta in [-100_002, -99_998, 0] {
            let p = make_payload(2, 400_000, forged_delta);
            assert_eq!(
                validate_step_physical_bounds(
                    &p,
                    16,
                    2,
                    DEFAULT_MAX_GRAD_NORM_FP,
                    Some(500_000),
                    &bounds,
                ),
                Err(RsiEvidenceError::ConvergenceViolation {
                    step: 2,
                    reason: "loss_delta_inconsistent".to_string(),
                })
            );
        }
    }
}
