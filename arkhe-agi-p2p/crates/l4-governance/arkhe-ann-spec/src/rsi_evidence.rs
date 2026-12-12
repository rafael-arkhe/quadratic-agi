use std::collections::BTreeSet;

use crate::{AnnSpecError, ConvergenceBounds, StepMetrics, WindingAccumulatorState};
use arkhe_core::{hash_blake3, Digest32};
use k256::schnorr::{
    Signature as Bip340Signature, SigningKey as Bip340SigningKey,
    VerifyingKey as Bip340VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Legacy canonical RSI step-delta schema identifier (rejected unless explicit migration mode is enabled).
pub const RSI_STEP_DELTA_SCHEMA_VERSION_V1: &str = "arkhe.rsi.step_delta.v1";

/// Current canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v2";

/// Fixed-point scaling factor (1e6) used to avoid cross-language float formatting drift.
pub const METRIC_SCALE: f64 = 1_000_000.0;

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum RsiEvidenceError {
    #[error("versão de esquema não suportada: esperado {expected}, obtido {actual}")]
    UnsupportedSchemaVersion { expected: String, actual: String },
    #[error("quasi_periodic_modulus inválido: deve ser > 0")]
    InvalidModulus,
    #[error("o pacote de evidências não contém registros de passo")]
    EmptySteps,
    #[error("conjunto de chaves públicas confiáveis de publicadores está vazio (falha fechada)")]
    EmptyTrustedPubkeys,
    #[error("chave pública de publicador não confiável: {pubkey}")]
    UntrustedPublisherPubkey { pubkey: String },
    #[error("divergência de metadados em {field}: esperado {expected}, obtido {actual}")]
    MetadataMismatch {
        field: &'static str,
        expected: String,
        actual: String,
    },
    #[error("violação dos limites de convergência no passo {step}: {source}")]
    ConvergenceViolation {
        step: u64,
        #[source]
        source: AnnSpecError,
    },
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

/// Fail-closed verification policy for L4 RSI evidence admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsiVerificationPolicy {
    /// Allowlist of authorized 32-byte x-only secp256k1 publisher pubkeys (64-char lowercase hex).
    pub trusted_pubkeys: BTreeSet<String>,
    /// Deterministic fixed-point convergence bounds enforced on every step.
    pub convergence_bounds: ConvergenceBounds,
    /// Explicit migration flag to allow legacy `arkhe.rsi.step_delta.v1` bundles.
    /// Defaults to `false` (fail closed).
    pub allow_legacy_v1_migration: bool,
}

impl RsiVerificationPolicy {
    /// Creates a strict fail-closed verification policy with the given trusted publisher pubkeys.
    pub fn new(trusted_pubkeys: impl IntoIterator<Item = String>) -> Self {
        Self {
            trusted_pubkeys: trusted_pubkeys.into_iter().collect(),
            convergence_bounds: ConvergenceBounds::default(),
            allow_legacy_v1_migration: false,
        }
    }

    /// Creates a fail-closed policy with an empty trusted pubkey set (rejects all bundles until configured).
    pub fn fail_closed_empty() -> Self {
        Self::new(std::iter::empty())
    }

    /// Overrides the deterministic convergence bounds enforced during accumulator replay.
    pub fn with_convergence_bounds(mut self, bounds: ConvergenceBounds) -> Self {
        self.convergence_bounds = bounds;
        self
    }

    /// Enables or disables explicit legacy `arkhe.rsi.step_delta.v1` migration mode.
    pub fn with_legacy_v1_migration(mut self, allow: bool) -> Self {
        self.allow_legacy_v1_migration = allow;
        self
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight_norm_e6: Option<i64>,
}

#[derive(Serialize)]
struct CanonicalMetrics {
    effective_rank_e6: i64,
    entropy_e6: i64,
    grad_norm_e6: i64,
    loss_e6: i64,
    purity_e6: i64,
    visibility_e6: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    weight_norm_e6: Option<i64>,
}

#[derive(Serialize)]
struct CanonicalBundleHeader<'a> {
    dim: u64,
    mode: &'a str,
    n_samples: u64,
    optimizer: &'a str,
    quasi_periodic_modulus: u64,
    script_version: &'a str,
    seed: u64,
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

#[derive(Serialize)]
struct CanonicalNostrStateV1<'a> {
    dim: u64,
    effective_rank_e6: i64,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    version: &'a str,
    visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalNostrEventContent<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    accumulator_hash: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_header_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delta_bundle_digest: Option<&'a str>,
    dim: u64,
    effective_rank_e6: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    lambda_ratio_e6: Option<i64>,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema_version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    state_digest: Option<&'a str>,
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
            loss_e6: self.loss_e6,
            purity_e6: self.purity_e6,
            visibility_e6: self.visibility_e6,
            weight_norm_e6: self.weight_norm_e6,
        };
        let bytes = serde_json::to_vec(&metrics)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        Ok(hash_blake3(&bytes))
    }

    /// Derive deterministic fixed-point [`StepMetrics`] from this step payload.
    pub fn to_step_metrics(
        &self,
        prev_loss_e6: Option<i64>,
        allow_missing_weight_norm: bool,
    ) -> Result<StepMetrics, AnnSpecError> {
        let entropy_fp =
            u64::try_from(self.entropy_e6).map_err(|_| AnnSpecError::ConvergenceViolation)?;
        let weight_norm_fp = match self.weight_norm_e6 {
            Some(w) => u64::try_from(w).map_err(|_| AnnSpecError::ConvergenceViolation)?,
            None if allow_missing_weight_norm => 0,
            None => return Err(AnnSpecError::ConvergenceViolation),
        };
        let loss_delta_fp = match prev_loss_e6 {
            Some(prev) => self
                .loss_e6
                .checked_sub(prev)
                .ok_or(AnnSpecError::Overflow)?,
            None => 0,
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
    pub bundle_header_digest: Option<String>,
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

/// Full NIP-01 `kind:39000` Nostr event carrying authenticated RSI telemetry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiNostrEvent {
    pub content: RsiNostrContent,
    #[serde(default)]
    pub created_at: Option<u64>,
    #[serde(default)]
    pub id: Option<String>,
    pub kind: u64,
    #[serde(default)]
    pub pubkey: Option<String>,
    #[serde(default)]
    pub sig: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<Vec<String>>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RsiEvidenceBundle {
    #[serde(default)]
    pub bundle_header_digest: Option<String>,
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
            reason: "esperado hexadecimal minúsculo de 64 caracteres".to_string(),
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
            "métrica não finita em nostr_event".to_string(),
        ));
    }
    Ok((value * METRIC_SCALE).round() as i64)
}

/// Computes the canonical BLAKE3 digest covering top-level RSI bundle header metadata.
pub fn compute_bundle_header_digest(
    bundle: &RsiEvidenceBundle,
) -> Result<Digest32, RsiEvidenceError> {
    let header = CanonicalBundleHeader {
        dim: bundle.dim,
        mode: &bundle.mode,
        n_samples: bundle.n_samples,
        optimizer: &bundle.optimizer,
        quasi_periodic_modulus: bundle.quasi_periodic_modulus,
        script_version: &bundle.script_version,
        seed: bundle.seed,
    };
    let bytes =
        serde_json::to_vec(&header).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
}

/// Computes the canonical v2 `state_digest` binding `bundle_header_digest`, `timestamp`, and `lambda_ratio`.
pub fn compute_nostr_state_digest(content: &RsiNostrContent) -> Result<Digest32, RsiEvidenceError> {
    let header_digest = content.bundle_header_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "ausência de nostr bundle_header_digest".to_string(),
        )
    })?;
    parse_digest("nostr_event.bundle_header_digest", header_digest)?;
    if content.timestamp.trim().is_empty() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr timestamp vazio".to_string(),
        ));
    }
    let lambda_ratio_e6 = match content.lambda_ratio {
        Some(v) => Some(scale_metric(v)?),
        None => None,
    };
    let canonical = CanonicalNostrState {
        bundle_header_digest: header_digest,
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

fn compute_nostr_state_digest_v1(content: &RsiNostrContent) -> Result<Digest32, RsiEvidenceError> {
    let canonical = CanonicalNostrStateV1 {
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

/// Serializes [`RsiNostrContent`] to a deterministic integer-only canonical JSON string for NIP-01.
pub fn canonical_nostr_content_json(content: &RsiNostrContent) -> Result<String, RsiEvidenceError> {
    let lambda_ratio_e6 = match content.lambda_ratio {
        Some(v) => Some(scale_metric(v)?),
        None => None,
    };
    let canonical = CanonicalNostrEventContent {
        accumulator_hash: content.accumulator_hash.as_deref(),
        bundle_header_digest: content.bundle_header_digest.as_deref(),
        delta_bundle_digest: content.delta_bundle_digest.as_deref(),
        dim: content.dim,
        effective_rank_e6: scale_metric(content.effective_rank)?,
        lambda_ratio_e6,
        mode: &content.mode,
        purity_e6: scale_metric(content.purity)?,
        s_measure_e6: scale_metric(content.s_measure)?,
        schema_version: content.schema_version.as_deref(),
        state_digest: content.state_digest.as_deref(),
        timestamp: &content.timestamp,
        version: &content.version,
        visibility_e6: scale_metric(content.visibility)?,
    };
    serde_json::to_string(&canonical).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))
}

/// Computes the NIP-01 event ID as SHA-256 of `[0, pubkey, created_at, kind, tags, serialized_content]`.
pub fn compute_nip01_event_id(
    pubkey: &str,
    created_at: u64,
    kind: u64,
    tags: &[Vec<String>],
    serialized_content: &str,
) -> Result<Digest32, RsiEvidenceError> {
    parse_digest("nostr_event.pubkey", pubkey)?;
    let preimage = serde_json::to_vec(&(0u8, pubkey, created_at, kind, tags, serialized_content))
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    let digest = Sha256::digest(&preimage);
    Digest32::from_bytes(&digest).map_err(|e| RsiEvidenceError::InvalidDigest {
        field: "nostr_event.id",
        reason: e.to_string(),
    })
}

/// Verifies a BIP-340 Schnorr signature over a 32-byte message (the NIP-01 event ID).
pub fn verify_bip340_signature(
    msg32: &[u8; 32],
    pubkey_hex: &str,
    sig_hex: &str,
) -> Result<(), RsiEvidenceError> {
    if !is_lowercase_hex(pubkey_hex, 64) {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "formato inválido de pubkey NIP-01".to_string(),
        ));
    }
    if !is_lowercase_hex(sig_hex, 128) {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "formato inválido de assinatura BIP-340".to_string(),
        ));
    }
    let pk_bytes = hex::decode(pubkey_hex).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("hex inválido em pubkey NIP-01".to_string())
    })?;
    let sig_bytes = hex::decode(sig_hex).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "hex inválido em assinatura NIP-01".to_string(),
        )
    })?;
    let verifying_key = Bip340VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("chave pública secp256k1 inválida".to_string())
    })?;
    let signature = Bip340Signature::try_from(sig_bytes.as_slice()).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("assinatura BIP-340 malformada".to_string())
    })?;
    verifying_key.verify_raw(msg32, &signature).map_err(|_| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "assinatura BIP-340 Schnorr inválida".to_string(),
        )
    })
}

/// Signs an [`RsiNostrEvent`] in-place using BIP-340 Schnorr with `signing_key` and `aux_rand`.
///
/// The private key is never serialized into the event.
pub fn sign_rsi_nostr_event(
    event: &mut RsiNostrEvent,
    signing_key: &Bip340SigningKey,
    created_at: u64,
    tags: Vec<Vec<String>>,
    aux_rand: &[u8; 32],
) -> Result<Digest32, RsiEvidenceError> {
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let serialized_content = canonical_nostr_content_json(&event.content)?;
    let event_id = compute_nip01_event_id(
        &pubkey_hex,
        created_at,
        event.kind,
        &tags,
        &serialized_content,
    )?;
    let sig = signing_key
        .sign_raw(event_id.as_bytes(), aux_rand)
        .map_err(|_| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "falha ao assinar evento NIP-01 com BIP-340".to_string(),
            )
        })?;
    event.created_at = Some(created_at);
    event.id = Some(event_id.to_hex());
    event.pubkey = Some(pubkey_hex);
    event.tags = Some(tags);
    event.sig = Some(hex::encode(sig.to_bytes()));
    Ok(event_id)
}

/// Replays a canonical RSI step-delta evidence bundle through [`WindingAccumulatorState`],
/// verifying every step digest, convergence bounds, cross-layer metadata, and NIP-01 BIP-340 signature.
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
    policy: &RsiVerificationPolicy,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    if policy.trusted_pubkeys.is_empty() {
        return Err(RsiEvidenceError::EmptyTrustedPubkeys);
    }
    for pk in &policy.trusted_pubkeys {
        parse_digest("policy.trusted_pubkeys", pk)?;
    }

    let is_v1 = bundle.schema_version == RSI_STEP_DELTA_SCHEMA_VERSION_V1;
    if bundle.schema_version == RSI_STEP_DELTA_SCHEMA_VERSION {
        // v2 canonical path
    } else if is_v1 && policy.allow_legacy_v1_migration {
        // explicit migration mode
    } else {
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

    let computed_header_digest = compute_bundle_header_digest(bundle)?;
    if !is_v1 {
        let declared_header = bundle.bundle_header_digest.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "ausência de bundle_header_digest no pacote".to_string(),
            )
        })?;
        let declared_header_digest = parse_digest("bundle_header_digest", declared_header)?;
        if declared_header_digest != computed_header_digest {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "bundle_header_digest",
                expected: computed_header_digest.to_hex(),
                actual: declared_header.to_string(),
            });
        }
    }

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        policy.convergence_bounds,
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
        if record.payload.schema_version != bundle.schema_version {
            return Err(RsiEvidenceError::UnsupportedSchemaVersion {
                expected: bundle.schema_version.clone(),
                actual: record.payload.schema_version.clone(),
            });
        }
        // Cross-layer metadata checks: bundle <-> step payload
        if record.payload.mode != bundle.mode {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "steps.payload.mode",
                expected: bundle.mode.clone(),
                actual: record.payload.mode.clone(),
            });
        }
        if record.payload.optimizer != bundle.optimizer {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "steps.payload.optimizer",
                expected: bundle.optimizer.clone(),
                actual: record.payload.optimizer.clone(),
            });
        }
        if record.payload.script_version != bundle.script_version {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "steps.payload.script_version",
                expected: bundle.script_version.clone(),
                actual: record.payload.script_version.clone(),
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

        // Derive real fixed-point StepMetrics from record.payload and enforce ConvergenceBounds
        let step_metrics = record
            .payload
            .to_step_metrics(prev_loss_e6, is_v1)
            .map_err(|source| RsiEvidenceError::ConvergenceViolation {
                step: expected_step,
                source,
            })?;
        prev_loss_e6 = Some(record.payload.loss_e6);

        let prev_hash = acc.accumulator_hash;
        let next_hash =
            acc.wind_step(&canonical_delta, &step_metrics)
                .map_err(|err| match err {
                    AnnSpecError::ConvergenceViolation
                    | AnnSpecError::NonFiniteMetric
                    | AnnSpecError::Overflow => RsiEvidenceError::ConvergenceViolation {
                        step: expected_step,
                        source: err,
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

    // Verify kind:39000 Nostr telemetry binding and NIP-01 BIP-340 signature
    if bundle.nostr_event.kind != 39000 {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }
    let content = &bundle.nostr_event.content;
    match content.schema_version.as_deref() {
        Some(v) if v == bundle.schema_version => {}
        other => {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "nostr schema_version ausente ou divergente: {other:?}"
            )));
        }
    }

    // Cross-layer metadata checks: bundle <-> nostr_event.content
    if content.dim != bundle.dim {
        return Err(RsiEvidenceError::MetadataMismatch {
            field: "nostr_event.content.dim",
            expected: bundle.dim.to_string(),
            actual: content.dim.to_string(),
        });
    }
    if content.mode != bundle.mode {
        return Err(RsiEvidenceError::MetadataMismatch {
            field: "nostr_event.content.mode",
            expected: bundle.mode.clone(),
            actual: content.mode.clone(),
        });
    }
    if content.version != bundle.script_version {
        return Err(RsiEvidenceError::MetadataMismatch {
            field: "nostr_event.content.version",
            expected: bundle.script_version.clone(),
            actual: content.version.clone(),
        });
    }
    if content.timestamp.trim().is_empty() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr timestamp ausente ou vazio".to_string(),
        ));
    }

    if !is_v1 {
        let nostr_header = content.bundle_header_digest.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "ausência de nostr bundle_header_digest".to_string(),
            )
        })?;
        let nostr_header_digest = parse_digest("nostr_event.bundle_header_digest", nostr_header)?;
        if nostr_header_digest != computed_header_digest {
            return Err(RsiEvidenceError::MetadataMismatch {
                field: "nostr_event.content.bundle_header_digest",
                expected: computed_header_digest.to_hex(),
                actual: nostr_header.to_string(),
            });
        }
    }

    let declared_state_digest = content.state_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("ausência de nostr state_digest".to_string())
    })?;
    let declared_state_digest = parse_digest("nostr_event.state_digest", declared_state_digest)?;
    let computed_state_digest = if is_v1 {
        compute_nostr_state_digest_v1(content)?
    } else {
        compute_nostr_state_digest(content)?
    };
    if declared_state_digest != computed_state_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "divergência em nostr state_digest".to_string(),
        ));
    }

    let declared_nostr_acc = content.accumulator_hash.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "ausência de nostr accumulator_hash".to_string(),
        )
    })?;
    let declared_nostr_acc = parse_digest("nostr_event.accumulator_hash", declared_nostr_acc)?;
    if declared_nostr_acc != acc.accumulator_hash {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr accumulator_hash não corresponde ao hash final do acumulador".to_string(),
        ));
    }

    let declared_bundle_digest = content.delta_bundle_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "ausência de nostr delta_bundle_digest".to_string(),
        )
    })?;
    let declared_bundle_digest =
        parse_digest("nostr_event.delta_bundle_digest", declared_bundle_digest)?;
    let computed_bundle_digest = hash_blake3(&concatenated_delta_digests);
    if declared_bundle_digest != computed_bundle_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "divergência em nostr delta_bundle_digest".to_string(),
        ));
    }

    if !is_v1 {
        let created_at = bundle.nostr_event.created_at.ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "ausência de nostr_event.created_at".to_string(),
            )
        })?;
        let pubkey = bundle.nostr_event.pubkey.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "ausência de nostr_event.pubkey".to_string(),
            )
        })?;
        parse_digest("nostr_event.pubkey", pubkey)?;
        if !policy.trusted_pubkeys.contains(pubkey) {
            return Err(RsiEvidenceError::UntrustedPublisherPubkey {
                pubkey: pubkey.to_string(),
            });
        }
        let tags = bundle.nostr_event.tags.as_ref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("ausência de nostr_event.tags".to_string())
        })?;
        let declared_id_hex = bundle.nostr_event.id.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("ausência de nostr_event.id".to_string())
        })?;
        let declared_id = parse_digest("nostr_event.id", declared_id_hex)?;
        let sig_hex = bundle.nostr_event.sig.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("ausência de nostr_event.sig".to_string())
        })?;

        let serialized_content = canonical_nostr_content_json(content)?;
        let computed_id = compute_nip01_event_id(
            pubkey,
            created_at,
            bundle.nostr_event.kind,
            tags,
            &serialized_content,
        )?;
        if declared_id != computed_id {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "divergência em nostr_event.id: esperado {}, obtido {}",
                computed_id.to_hex(),
                declared_id_hex
            )));
        }

        verify_bip340_signature(computed_id.as_bytes(), pubkey, sig_hex)?;
    }

    Ok(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bip340_official_vector_0_parity() {
        let sk_bytes =
            hex::decode("0000000000000000000000000000000000000000000000000000000000000003")
                .unwrap();
        let signing_key = Bip340SigningKey::from_bytes(&sk_bytes).unwrap();
        let expected_pk = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
        assert_eq!(
            hex::encode(signing_key.verifying_key().to_bytes()),
            expected_pk
        );

        let msg = [0u8; 32];
        let aux = [0u8; 32];
        let sig = signing_key.sign_raw(&msg, &aux).unwrap();
        let expected_sig = concat!(
            "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215",
            "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
        );
        assert_eq!(hex::encode(sig.to_bytes()), expected_sig);
        assert_eq!(
            verify_bip340_signature(&msg, expected_pk, expected_sig),
            Ok(())
        );
    }
}
