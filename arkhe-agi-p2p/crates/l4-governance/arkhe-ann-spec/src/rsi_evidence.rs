use crate::{AnnSpecError, ConvergenceBounds, StepMetrics, WindingAccumulatorState};
use arkhe_core::{hash_blake3, hash_domain, Digest32};
use arkhe_crypto::{DistributedHybridSignature, MlDsa65KeyPair, MlDsa65PublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versioned canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v1";

/// Versioned canonical signed RSI evidence envelope schema identifier.
pub const RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION: &str = "arkhe.rsi.evidence_envelope.v2";

/// Domain separation tag for the canonical BLAKE3 envelope digest covering the full bundle.
pub const RSI_EVIDENCE_ENVELOPE_DOMAIN: &str = "ARKHE:RSI:EVIDENCE_BUNDLE:v2";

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
    #[error("metadado inválido no campo {field}: {reason}")]
    InvalidMetadata { field: &'static str, reason: String },
    #[error("inconsistência entre camadas no campo {field}: esperado {expected}, obtido {actual}")]
    CrossLayerMismatch {
        field: &'static str,
        expected: String,
        actual: String,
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
    #[error("limites de convergência violados no passo {step}: {reason}")]
    ConvergenceBoundsExceeded { step: u64, reason: String },
    #[error("falha na verificação de transição de estado no passo {step}")]
    StateTransitionVerificationFailed { step: u64 },
    #[error("divergência de final_accumulator_hash no pacote")]
    FinalAccumulatorHashMismatch,
    #[error("tipo de nostr_event inválido: esperado 39000, obtido {0}")]
    InvalidNostrKind(u64),
    #[error("telemetria nostr não assinada ou inválida segundo o esquema: {0}")]
    UnsignedOrUnboundTelemetry(String),
    #[error("divergência no resumo canônico do envelope de evidências")]
    EnvelopeDigestMismatch,
    #[error("chave pública do envelope não está presente nas raízes confiáveis fixadas")]
    UntrustedKey,
    #[error("assinatura do envelope de evidências inválida: {0}")]
    InvalidSignature(String),
    #[error("envelope de evidências RSI ausente")]
    MissingEvidenceEnvelope,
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
    lambda_ratio_e6: Option<i64>,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    timestamp: &'a str,
    version: &'a str,
    visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalNostrContent<'a> {
    accumulator_hash: Option<&'a str>,
    delta_bundle_digest: Option<&'a str>,
    dim: u64,
    effective_rank_e6: i64,
    lambda_ratio_e6: Option<i64>,
    mode: &'a str,
    purity_e6: i64,
    s_measure_e6: i64,
    schema_version: Option<&'a str>,
    state_digest: Option<&'a str>,
    timestamp: &'a str,
    version: &'a str,
    visibility_e6: i64,
}

#[derive(Serialize)]
struct CanonicalNostrEvent<'a> {
    content: CanonicalNostrContent<'a>,
    kind: u64,
}

#[derive(Serialize)]
struct CanonicalEvidenceBundle<'a> {
    dim: u64,
    final_accumulator_hash: &'a str,
    mode: &'a str,
    n_samples: u64,
    nostr_event: CanonicalNostrEvent<'a>,
    optimizer: &'a str,
    quasi_periodic_modulus: u64,
    schema_version: &'a str,
    script_version: &'a str,
    seed: u64,
    steps: &'a [RsiStepDeltaRecord],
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

    /// Convert per-step fixed-point telemetry into deterministic [`StepMetrics`]
    /// for [`WindingAccumulatorState::wind_step`] convergence bound checks.
    pub fn to_step_metrics(
        &self,
        prev_loss_e6: Option<i64>,
        step: u64,
    ) -> Result<StepMetrics, RsiEvidenceError> {
        if self.grad_norm_e6 < 0 {
            return Err(RsiEvidenceError::ConvergenceBoundsExceeded {
                step,
                reason: "grad_norm_e6 negativo".to_string(),
            });
        }
        let weight_norm_fp = u64::try_from(self.effective_rank_e6).map_err(|_| {
            RsiEvidenceError::ConvergenceBoundsExceeded {
                step,
                reason: "effective_rank_e6 negativo".to_string(),
            }
        })?;
        let entropy_fp = u64::try_from(self.entropy_e6).map_err(|_| {
            RsiEvidenceError::ConvergenceBoundsExceeded {
                step,
                reason: "entropy_e6 negativo".to_string(),
            }
        })?;
        let loss_delta_fp = match prev_loss_e6 {
            Some(prev) => self.loss_e6.checked_sub(prev).ok_or_else(|| {
                RsiEvidenceError::ConvergenceBoundsExceeded {
                    step,
                    reason: "estouro aritmético no delta de perda".to_string(),
                }
            })?,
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

/// Ed25519 producer attestation over the domain-separated canonical envelope digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ed25519Attestation {
    /// Lowercase hex-encoded 32-byte Ed25519 public key.
    pub public_key_hex: String,
    /// Lowercase hex-encoded 64-byte Ed25519 signature.
    pub signature_hex: String,
}

/// Cryptographic attestation sealing a [`SignedRsiEvidenceEnvelope`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scheme", rename_all = "snake_case")]
pub enum RsiEnvelopeAttestation {
    Ed25519(Ed25519Attestation),
    Hybrid(DistributedHybridSignature),
}

/// Externally pinned trust roots required to verify a [`SignedRsiEvidenceEnvelope`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RsiTrustRoots {
    pub ed25519_keys: Vec<[u8; 32]>,
    pub pqc_keys: Vec<MlDsa65PublicKey>,
}

impl RsiTrustRoots {
    pub fn ed25519_only(ed25519_keys: Vec<[u8; 32]>) -> Self {
        Self {
            ed25519_keys,
            pqc_keys: Vec::new(),
        }
    }

    pub fn hybrid(pqc_keys: Vec<MlDsa65PublicKey>, ed25519_keys: Vec<[u8; 32]>) -> Self {
        Self {
            ed25519_keys,
            pqc_keys,
        }
    }
}

/// Versioned cryptographic envelope authenticating an entire [`RsiEvidenceBundle`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedRsiEvidenceEnvelope {
    pub attestation: RsiEnvelopeAttestation,
    pub bundle: RsiEvidenceBundle,
    pub envelope_digest: String,
    pub schema_version: String,
}

impl SignedRsiEvidenceEnvelope {
    /// Seals a verified or candidate [`RsiEvidenceBundle`] with an Ed25519 producer key.
    pub fn sign_ed25519(
        bundle: RsiEvidenceBundle,
        signing_key: &SigningKey,
    ) -> Result<Self, RsiEvidenceError> {
        let digest = compute_envelope_digest(&bundle)?;
        let signature = signing_key.sign(digest.as_bytes());
        Ok(Self {
            attestation: RsiEnvelopeAttestation::Ed25519(Ed25519Attestation {
                public_key_hex: hex::encode(signing_key.verifying_key().to_bytes()),
                signature_hex: hex::encode(signature.to_bytes()),
            }),
            bundle,
            envelope_digest: digest.to_hex(),
            schema_version: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
        })
    }

    /// Seals an [`RsiEvidenceBundle`] with a post-quantum ML-DSA-65 + Ed25519 hybrid signature.
    pub fn sign_hybrid(
        bundle: RsiEvidenceBundle,
        pqc_key: &MlDsa65KeyPair,
        ed_key: &SigningKey,
    ) -> Result<Self, RsiEvidenceError> {
        let digest = compute_envelope_digest(&bundle)?;
        let hybrid = DistributedHybridSignature::sign(pqc_key, ed_key, digest.as_bytes());
        Ok(Self {
            attestation: RsiEnvelopeAttestation::Hybrid(hybrid),
            bundle,
            envelope_digest: digest.to_hex(),
            schema_version: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
        })
    }

    /// Verifies the envelope digest, cryptographic attestation against pinned trust roots,
    /// cross-layer bundle metadata, step-delta chain, and convergence bounds.
    pub fn verify_against(
        &self,
        trust_roots: &RsiTrustRoots,
        bounds: ConvergenceBounds,
    ) -> Result<WindingAccumulatorState, RsiEvidenceError> {
        verify_signed_rsi_evidence_envelope(self, trust_roots, bounds)
    }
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
    let lambda_ratio_e6 = match content.lambda_ratio {
        Some(v) => Some(scale_metric(v)?),
        None => None,
    };
    let canonical = CanonicalNostrState {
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

/// Computes the domain-separated BLAKE3 digest (`ARKHE:RSI:EVIDENCE_BUNDLE:v2`)
/// over all top-level metadata, step records, and `nostr_event` fields.
pub fn compute_envelope_digest(bundle: &RsiEvidenceBundle) -> Result<Digest32, RsiEvidenceError> {
    let content = &bundle.nostr_event.content;
    let lambda_ratio_e6 = match content.lambda_ratio {
        Some(v) => Some(scale_metric(v)?),
        None => None,
    };
    let canonical_bundle = CanonicalEvidenceBundle {
        dim: bundle.dim,
        final_accumulator_hash: &bundle.final_accumulator_hash,
        mode: &bundle.mode,
        n_samples: bundle.n_samples,
        nostr_event: CanonicalNostrEvent {
            content: CanonicalNostrContent {
                accumulator_hash: content.accumulator_hash.as_deref(),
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
            },
            kind: bundle.nostr_event.kind,
        },
        optimizer: &bundle.optimizer,
        quasi_periodic_modulus: bundle.quasi_periodic_modulus,
        schema_version: &bundle.schema_version,
        script_version: &bundle.script_version,
        seed: bundle.seed,
        steps: &bundle.steps,
    };
    let bytes = serde_json::to_vec(&canonical_bundle)
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_domain(RSI_EVIDENCE_ENVELOPE_DOMAIN, &bytes))
}

/// Verifies a [`SignedRsiEvidenceEnvelope`] against externally pinned trust roots
/// and convergence bounds, failing closed on empty trust roots, untrusted keys,
/// invalid signatures, digest mismatches, metadata drift, or convergence breaches.
pub fn verify_signed_rsi_evidence_envelope(
    envelope: &SignedRsiEvidenceEnvelope,
    trust_roots: &RsiTrustRoots,
    bounds: ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    if envelope.schema_version != RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION.to_string(),
            actual: envelope.schema_version.clone(),
        });
    }

    let declared_digest = parse_digest("envelope_digest", &envelope.envelope_digest)?;
    let computed_digest = compute_envelope_digest(&envelope.bundle)?;
    if declared_digest != computed_digest {
        return Err(RsiEvidenceError::EnvelopeDigestMismatch);
    }

    match &envelope.attestation {
        RsiEnvelopeAttestation::Ed25519(att) => {
            if trust_roots.ed25519_keys.is_empty() {
                return Err(RsiEvidenceError::UntrustedKey);
            }
            let pk_vec = hex::decode(&att.public_key_hex)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
            let pk_bytes: [u8; 32] = pk_vec.try_into().map_err(|_| {
                RsiEvidenceError::InvalidSignature(
                    "comprimento de chave pública Ed25519 inválido".to_string(),
                )
            })?;
            let Some(pinned_pk) = trust_roots.ed25519_keys.iter().find(|k| *k == &pk_bytes) else {
                return Err(RsiEvidenceError::UntrustedKey);
            };

            let sig_vec = hex::decode(&att.signature_hex)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
            let sig_bytes: [u8; 64] = sig_vec.try_into().map_err(|_| {
                RsiEvidenceError::InvalidSignature(
                    "comprimento de assinatura Ed25519 inválido".to_string(),
                )
            })?;

            let verifying_key = VerifyingKey::from_bytes(pinned_pk)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
            let signature = Signature::from_bytes(&sig_bytes);
            verifying_key
                .verify_strict(computed_digest.as_bytes(), &signature)
                .map_err(|e| RsiEvidenceError::InvalidSignature(e.to_string()))?;
        }
        RsiEnvelopeAttestation::Hybrid(hybrid) => {
            hybrid
                .verify_against(
                    computed_digest.as_bytes(),
                    &trust_roots.pqc_keys,
                    &trust_roots.ed25519_keys,
                )
                .map_err(|e| match e {
                    arkhe_crypto::CryptoError::UntrustedKey => RsiEvidenceError::UntrustedKey,
                    other => RsiEvidenceError::InvalidSignature(other.to_string()),
                })?;
        }
    }

    verify_rsi_evidence_bundle_with_bounds(&envelope.bundle, bounds)
}

/// Replay a canonical RSI step-delta evidence bundle through `WindingAccumulatorState`
/// using [`ConvergenceBounds::default()`], verifying every step digest, state transition,
/// per-step convergence metrics, cross-layer metadata, and `kind:39000` telemetry binding.
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_with_bounds(bundle, ConvergenceBounds::default())
}

/// Replay a canonical RSI step-delta evidence bundle through `WindingAccumulatorState`
/// with explicit [`ConvergenceBounds`].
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
    if bundle.dim == 0 {
        return Err(RsiEvidenceError::InvalidMetadata {
            field: "dim",
            reason: "deve ser > 0".to_string(),
        });
    }
    if bundle.n_samples == 0 {
        return Err(RsiEvidenceError::InvalidMetadata {
            field: "n_samples",
            reason: "deve ser > 0".to_string(),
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
    .map_err(|e| match e {
        AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceBoundsExceeded {
            step: 0,
            reason: e.to_string(),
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

        // Cross-layer equality checks between top-level bundle metadata and step payload
        if record.payload.mode != bundle.mode {
            return Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.mode",
                expected: bundle.mode.clone(),
                actual: record.payload.mode.clone(),
            });
        }
        if record.payload.optimizer != bundle.optimizer {
            return Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.optimizer",
                expected: bundle.optimizer.clone(),
                actual: record.payload.optimizer.clone(),
            });
        }
        if record.payload.script_version != bundle.script_version {
            return Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.script_version",
                expected: bundle.script_version.clone(),
                actual: record.payload.script_version.clone(),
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
            .to_step_metrics(prev_loss_e6, expected_step)?;
        prev_loss_e6 = Some(record.payload.loss_e6);

        let prev_hash = acc.accumulator_hash;
        let next_hash = acc
            .wind_step(&canonical_delta, &step_metrics)
            .map_err(|e| match e {
                AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceBoundsExceeded {
                    step: expected_step,
                    reason: e.to_string(),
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

    // Verify kind:39000 Nostr telemetry binding (reject unsigned/unbound payloads)
    if bundle.nostr_event.kind != 39000 {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }
    let content = &bundle.nostr_event.content;
    if content.timestamp.trim().is_empty() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "missing or empty nostr timestamp".to_string(),
        ));
    }

    // Cross-layer equality checks between top-level bundle metadata and nostr_event.content
    if content.dim != bundle.dim {
        return Err(RsiEvidenceError::CrossLayerMismatch {
            field: "nostr_event.content.dim",
            expected: bundle.dim.to_string(),
            actual: content.dim.to_string(),
        });
    }
    if content.mode != bundle.mode {
        return Err(RsiEvidenceError::CrossLayerMismatch {
            field: "nostr_event.content.mode",
            expected: bundle.mode.clone(),
            actual: content.mode.clone(),
        });
    }
    if content.version != bundle.script_version {
        return Err(RsiEvidenceError::CrossLayerMismatch {
            field: "nostr_event.content.version",
            expected: bundle.script_version.clone(),
            actual: content.version.clone(),
        });
    }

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
    use crate::FIXED_POINT_SCALE;

    fn make_valid_bundle(losses_e6: &[i64], entropies_e6: &[i64]) -> RsiEvidenceBundle {
        let modulus = 1000u64;
        let mut acc = WindingAccumulatorState::try_new(
            modulus,
            losses_e6.len().max(1),
            ConvergenceBounds::try_new(u64::MAX, i64::MAX, 0, u64::MAX).unwrap(),
        )
        .unwrap();
        let mut records = Vec::new();
        let mut delta_digests = Vec::new();

        for (idx, (&loss_e6, &entropy_e6)) in losses_e6.iter().zip(entropies_e6.iter()).enumerate()
        {
            let step_index = (idx + 1) as u64;
            let mut payload = RsiStepDeltaPayload {
                effective_rank_e6: 1_000_500,
                entropy_e6,
                grad_norm_e6: 50_000,
                loss_e6,
                metric_delta_hash: String::new(),
                mode: "sharp".to_string(),
                optimizer: "adam".to_string(),
                param_delta_hash: hash_blake3(format!("param-{step_index}").as_bytes()).to_hex(),
                purity_e6: 999_500,
                schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                script_version: "RSI-v3.3".to_string(),
                step_index,
                visibility_e6: 750_000,
            };
            payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
            let canonical_delta = payload.to_canonical_json_bytes().unwrap();
            let delta_digest = hash_blake3(&canonical_delta);
            delta_digests.extend_from_slice(delta_digest.as_bytes());
            let prev_hash = acc.accumulator_hash;
            let next_hash = acc
                .wind_step(&canonical_delta, &StepMetrics::new(0, 0, 0))
                .unwrap();
            records.push(RsiStepDeltaRecord {
                accumulator_hash: next_hash.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev_hash.to_hex(),
                winding_index: acc.winding_index,
            });
        }

        let final_hash = acc.accumulator_hash.to_hex();
        let delta_bundle_digest = hash_blake3(&delta_digests).to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(final_hash.clone()),
            delta_bundle_digest: Some(delta_bundle_digest),
            dim: 16,
            effective_rank: 1.0005,
            lambda_ratio: Some(0.95),
            mode: "sharp".to_string(),
            purity: 0.9995,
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
            final_accumulator_hash: final_hash,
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
            steps: records,
        }
    }

    #[test]
    fn test_ed25519_and_hybrid_envelope_verification_and_fail_closed_trust_roots() {
        let bundle = make_valid_bundle(&[1_500_000, 1_000_000, 800_000], &[7_000, 2_000, 500]);
        let ed_key = SigningKey::from_bytes(&[7u8; 32]);
        let other_ed_key = SigningKey::from_bytes(&[9u8; 32]);
        let pqc_key = MlDsa65KeyPair::generate();
        let other_pqc_key = MlDsa65KeyPair::generate();

        // 1. Ed25519 envelope verifies against pinned key
        let ed_env = SignedRsiEvidenceEnvelope::sign_ed25519(bundle.clone(), &ed_key).unwrap();
        let ed_roots = RsiTrustRoots::ed25519_only(vec![ed_key.verifying_key().to_bytes()]);
        assert!(ed_env
            .verify_against(&ed_roots, ConvergenceBounds::default())
            .is_ok());

        // Empty trust roots fail closed
        assert_eq!(
            ed_env.verify_against(&RsiTrustRoots::default(), ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );

        // Untrusted Ed25519 key fails closed
        let wrong_ed_roots =
            RsiTrustRoots::ed25519_only(vec![other_ed_key.verifying_key().to_bytes()]);
        assert_eq!(
            ed_env.verify_against(&wrong_ed_roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );

        // 2. Hybrid ML-DSA-65 + Ed25519 envelope verifies against pinned hybrid roots
        let hybrid_env = SignedRsiEvidenceEnvelope::sign_hybrid(bundle, &pqc_key, &ed_key).unwrap();
        let hybrid_roots = RsiTrustRoots::hybrid(
            vec![pqc_key.public.clone()],
            vec![ed_key.verifying_key().to_bytes()],
        );
        assert!(hybrid_env
            .verify_against(&hybrid_roots, ConvergenceBounds::default())
            .is_ok());

        // Missing PQC root or wrong PQC root fails closed
        assert_eq!(
            hybrid_env.verify_against(&ed_roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );
        let wrong_pqc_roots = RsiTrustRoots::hybrid(
            vec![other_pqc_key.public.clone()],
            vec![ed_key.verifying_key().to_bytes()],
        );
        assert_eq!(
            hybrid_env.verify_against(&wrong_pqc_roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::UntrustedKey)
        );
    }

    #[test]
    fn test_envelope_detects_top_level_and_nostr_tampering() {
        let bundle = make_valid_bundle(&[1_500_000, 1_000_000], &[7_000, 2_000]);
        let ed_key = SigningKey::from_bytes(&[11u8; 32]);
        let roots = RsiTrustRoots::ed25519_only(vec![ed_key.verifying_key().to_bytes()]);
        let env = SignedRsiEvidenceEnvelope::sign_ed25519(bundle, &ed_key).unwrap();

        // Tamper seed
        let mut tampered_seed = env.clone();
        tampered_seed.bundle.seed = 999;
        assert_eq!(
            tampered_seed.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );

        // Tamper n_samples
        let mut tampered_samples = env.clone();
        tampered_samples.bundle.n_samples = 64;
        assert_eq!(
            tampered_samples.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );

        // Tamper nostr timestamp
        let mut tampered_ts = env.clone();
        tampered_ts.bundle.nostr_event.content.timestamp =
            "2026-12-12T00:00:00.000000Z".to_string();
        assert_eq!(
            tampered_ts.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );
        assert!(matches!(
            verify_rsi_evidence_bundle(&tampered_ts.bundle),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Tamper nostr lambda_ratio
        let mut tampered_lr = env.clone();
        tampered_lr.bundle.nostr_event.content.lambda_ratio = Some(0.5);
        assert_eq!(
            tampered_lr.verify_against(&roots, ConvergenceBounds::default()),
            Err(RsiEvidenceError::EnvelopeDigestMismatch)
        );
        assert!(matches!(
            verify_rsi_evidence_bundle(&tampered_lr.bundle),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));
    }

    #[test]
    fn test_cross_layer_metadata_mismatch_rejected() {
        let mut bad_mode = make_valid_bundle(&[1_000_000, 900_000], &[5_000, 3_000]);
        bad_mode.mode = "explore".to_string();
        assert!(matches!(
            verify_rsi_evidence_bundle(&bad_mode),
            Err(RsiEvidenceError::CrossLayerMismatch {
                field: "steps.payload.mode",
                ..
            })
        ));

        let mut bad_dim = make_valid_bundle(&[1_000_000, 900_000], &[5_000, 3_000]);
        bad_dim.dim = 32;
        assert!(matches!(
            verify_rsi_evidence_bundle(&bad_dim),
            Err(RsiEvidenceError::CrossLayerMismatch {
                field: "nostr_event.content.dim",
                ..
            })
        ));
    }

    #[test]
    fn test_verify_rsi_evidence_bundle_rejects_convergence_bounds_breach() {
        // Loss jumps by +500_000 (+0.5), breaching default max_loss_delta_fp (+100_000)
        let diverging_loss = make_valid_bundle(&[1_000_000, 1_500_000], &[5_000, 4_000]);
        assert!(matches!(
            verify_rsi_evidence_bundle(&diverging_loss),
            Err(RsiEvidenceError::ConvergenceBoundsExceeded { step: 2, .. })
        ));

        // Entropy exceeds max_entropy_fp (100 * FIXED_POINT_SCALE)
        let excessive_entropy = make_valid_bundle(
            &[1_000_000, 900_000],
            &[5_000, (101 * FIXED_POINT_SCALE) as i64],
        );
        assert!(matches!(
            verify_rsi_evidence_bundle(&excessive_entropy),
            Err(RsiEvidenceError::ConvergenceBoundsExceeded { step: 2, .. })
        ));
    }
}
