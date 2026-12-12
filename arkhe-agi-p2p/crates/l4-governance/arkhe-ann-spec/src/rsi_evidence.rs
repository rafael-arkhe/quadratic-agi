use crate::{AnnSpecError, ConvergenceBounds, StepMetrics, WindingAccumulatorState};
use arkhe_core::{hash_blake3, Digest32};
use k256::schnorr::signature::hazmat::PrehashVerifier;
use k256::schnorr::{
    Signature as SchnorrSignature, SigningKey as SchnorrSigningKey,
    VerifyingKey as SchnorrVerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Versioned canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v2";

/// Expected Nostr event kind for ARKHE RSI evidence telemetry.
pub const NOSTR_KIND_RSI_EVIDENCE: u64 = 39000;

/// Fixed-point scaling factor (1e6) used to avoid cross-language float formatting drift.
pub const METRIC_SCALE: f64 = 1_000_000.0;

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
    #[error("limites de convergência violados no passo {step}")]
    ConvergenceViolation { step: u64 },
    #[error("divergência de final_accumulator_hash no pacote")]
    FinalAccumulatorHashMismatch,
    #[error("tipo de nostr_event inválido: esperado 39000, obtido {0}")]
    InvalidNostrKind(u64),
    #[error("publicador Nostr não autorizado na lista de confiança: {0}")]
    UntrustedPublisher(String),
    #[error("assinatura NIP-01 BIP-340 inválida ou evento malformado: {0}")]
    InvalidNostrSignature(String),
    #[error("divergência de metadados entre camadas do pacote: {0}")]
    MetadataMismatch(String),
    #[error("telemetria nostr não assinada ou inválida segundo o esquema: {0}")]
    UnsignedOrUnboundTelemetry(String),
}

/// Fail-closed verification policy for signed v2 RSI evidence bundles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsiVerificationPolicy {
    /// Allowlisted 64-char lowercase hex x-only secp256k1 publisher public keys.
    /// Empty allowlist fails closed.
    pub trusted_pubkeys: Vec<String>,
    /// Deterministic fixed-point convergence bounds enforced on every step.
    pub convergence_bounds: ConvergenceBounds,
}

impl RsiVerificationPolicy {
    pub fn new(trusted_pubkeys: Vec<String>, convergence_bounds: ConvergenceBounds) -> Self {
        Self {
            trusted_pubkeys,
            convergence_bounds,
        }
    }

    pub fn with_training_defaults(trusted_pubkeys: Vec<String>) -> Self {
        Self {
            trusted_pubkeys,
            convergence_bounds: ConvergenceBounds::rsi_training_default(),
        }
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

/// Full NIP-01 BIP-340 signed Nostr event (`kind: 39000`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Computes the NIP-01 SHA-256 event ID over `[0, pubkey, created_at, kind, tags, content]`.
    pub fn compute_nip01_id(&self) -> Result<Digest32, RsiEvidenceError> {
        let serialized = serde_json::to_vec(&(
            0u8,
            &self.pubkey,
            self.created_at,
            self.kind,
            &self.tags,
            &self.content,
        ))
        .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        let digest = Sha256::digest(&serialized);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Ok(Digest32::new(bytes))
    }

    /// Parses the NIP-01 JSON string `content` into `RsiNostrContent`.
    pub fn parsed_content(&self) -> Result<RsiNostrContent, RsiEvidenceError> {
        serde_json::from_str(&self.content)
            .map_err(|e| RsiEvidenceError::UnsignedOrUnboundTelemetry(e.to_string()))
    }

    /// Signs a NIP-01 `kind:39000` event using a 32-byte secp256k1 private key (BIP-340 Schnorr).
    pub fn sign_nip01(
        content: &RsiNostrContent,
        secret_key_bytes: &[u8; 32],
        created_at: u64,
        tags: Vec<Vec<String>>,
    ) -> Result<Self, RsiEvidenceError> {
        let signing_key = SchnorrSigningKey::from_bytes(secret_key_bytes)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;
        let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
        let content_str = serde_json::to_string(content)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        let mut ev = Self {
            content: content_str,
            created_at,
            id: String::new(),
            kind: NOSTR_KIND_RSI_EVIDENCE,
            pubkey,
            sig: String::new(),
            tags,
        };
        let id_digest = ev.compute_nip01_id()?;
        ev.id = id_digest.to_hex();
        let sig = signing_key
            .sign_prehash_with_aux_rand(id_digest.as_bytes(), &[0u8; 32])
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;
        ev.sig = hex::encode(sig.to_bytes());
        Ok(ev)
    }

    /// Verifies NIP-01 `kind`, publisher allowlist, SHA-256 `id`, and BIP-340 Schnorr `sig`.
    pub fn verify_nip01_signature(
        &self,
        trusted_pubkeys: &[String],
    ) -> Result<Digest32, RsiEvidenceError> {
        if self.kind != NOSTR_KIND_RSI_EVIDENCE {
            return Err(RsiEvidenceError::InvalidNostrKind(self.kind));
        }

        if !is_lowercase_hex(&self.pubkey, 64) {
            return Err(RsiEvidenceError::InvalidNostrSignature(
                "invalid nostr_event.pubkey format".to_string(),
            ));
        }

        // Fail closed when allowlist is empty or publisher is not allowlisted.
        if trusted_pubkeys.is_empty() || !trusted_pubkeys.iter().any(|pk| pk == &self.pubkey) {
            return Err(RsiEvidenceError::UntrustedPublisher(self.pubkey.clone()));
        }

        if !is_lowercase_hex(&self.id, 64) {
            return Err(RsiEvidenceError::InvalidNostrSignature(
                "invalid nostr_event.id format".to_string(),
            ));
        }

        if !is_lowercase_hex(&self.sig, 128) {
            return Err(RsiEvidenceError::InvalidNostrSignature(
                "invalid nostr_event.sig format".to_string(),
            ));
        }

        let declared_id = parse_digest("nostr_event.id", &self.id)?;
        let computed_id = self.compute_nip01_id()?;
        if declared_id != computed_id {
            return Err(RsiEvidenceError::InvalidNostrSignature(
                "nostr_event.id does not match NIP-01 SHA-256 commitment".to_string(),
            ));
        }

        let pubkey_bytes = hex::decode(&self.pubkey)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;
        let verifying_key = SchnorrVerifyingKey::from_bytes(&pubkey_bytes)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;

        let sig_bytes = hex::decode(&self.sig)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;
        let signature = SchnorrSignature::try_from(sig_bytes.as_slice())
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;

        verifying_key
            .verify_prehash(computed_id.as_bytes(), &signature)
            .map_err(|_| {
                RsiEvidenceError::InvalidNostrSignature(
                    "BIP-340 Schnorr signature verification failed".to_string(),
                )
            })?;

        Ok(computed_id)
    }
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

/// Verified outcome returned after full v2 RSI evidence bundle verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedRsiBundle {
    pub accumulator: WindingAccumulatorState,
    pub final_accumulator_hash: Digest32,
    pub delta_bundle_digest: Digest32,
    pub bundle_header_digest: Digest32,
    pub nostr_event_id: Digest32,
    pub publisher_pubkey: String,
    pub created_at: u64,
}

fn is_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_digest(field: &'static str, hex_str: &str) -> Result<Digest32, RsiEvidenceError> {
    if !is_lowercase_hex(hex_str, 64) {
        return Err(RsiEvidenceError::InvalidDigest {
            field,
            reason: "expected 64-char lowercase hex".to_string(),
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
    Ok((value * METRIC_SCALE).round() as i64)
}

/// Computes the canonical BLAKE3 digest covering all telemetry fields in `RsiNostrContent`,
/// including `timestamp` and optional `lambda_ratio`.
pub fn compute_nostr_state_digest(content: &RsiNostrContent) -> Result<Digest32, RsiEvidenceError> {
    if content.timestamp.trim().is_empty() {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "empty nostr_event timestamp".to_string(),
        ));
    }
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

/// Computes the canonical BLAKE3 digest authenticating all top-level metadata in `RsiEvidenceBundle`.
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

/// Extrai métricas reais de ponto fixo (`StepMetrics`) a partir de `RsiStepDeltaPayload`.
///
/// Rejeita valores negativos de `grad_norm_e6` ou `entropy_e6` e calcula `loss_delta_fp`
/// via subtração verificada (`checked_sub`) entre valores consecutivos de `loss_e6`.
pub fn extract_step_metrics(
    payload: &RsiStepDeltaPayload,
    previous_loss_e6: Option<i64>,
) -> Result<StepMetrics, RsiEvidenceError> {
    let step = payload.step_index;
    let weight_norm_fp = u64::try_from(payload.grad_norm_e6)
        .map_err(|_| RsiEvidenceError::ConvergenceViolation { step })?;
    let entropy_fp = u64::try_from(payload.entropy_e6)
        .map_err(|_| RsiEvidenceError::ConvergenceViolation { step })?;
    let loss_delta_fp = match previous_loss_e6 {
        Some(prev_loss) => payload
            .loss_e6
            .checked_sub(prev_loss)
            .ok_or(RsiEvidenceError::ConvergenceViolation { step })?,
        None => 0,
    };

    Ok(StepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp))
}

/// Convenience wrapper using [`ConvergenceBounds::rsi_training_default`] with an explicit
/// allowlist of trusted publisher public keys (fail-closed if empty).
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
    trusted_pubkeys: &[String],
) -> Result<VerifiedRsiBundle, RsiEvidenceError> {
    let policy = RsiVerificationPolicy::with_training_defaults(trusted_pubkeys.to_vec());
    verify_rsi_evidence_bundle_with_policy(bundle, &policy)
}

/// Replay a signed v2 canonical RSI step-delta evidence bundle through `WindingAccumulatorState`,
/// enforcing NIP-01 BIP-340 authentication, publisher allowlist, cross-layer metadata integrity,
/// `bundle_header_digest`, and real `StepMetrics` convergence bounds on every step.
pub fn verify_rsi_evidence_bundle_with_policy(
    bundle: &RsiEvidenceBundle,
    policy: &RsiVerificationPolicy,
) -> Result<VerifiedRsiBundle, RsiEvidenceError> {
    if bundle.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
        return Err(RsiEvidenceError::UnsupportedSchemaVersion {
            expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            actual: bundle.schema_version.clone(),
        });
    }
    if bundle.dim == 0 {
        return Err(RsiEvidenceError::MetadataMismatch(
            "bundle.dim must be > 0".to_string(),
        ));
    }
    if bundle.n_samples == 0 {
        return Err(RsiEvidenceError::MetadataMismatch(
            "bundle.n_samples must be > 0".to_string(),
        ));
    }
    if bundle.quasi_periodic_modulus == 0 {
        return Err(RsiEvidenceError::InvalidModulus);
    }
    if bundle.steps.is_empty() {
        return Err(RsiEvidenceError::EmptySteps);
    }
    policy
        .convergence_bounds
        .validate()
        .map_err(|_| RsiEvidenceError::ConvergenceViolation { step: 0 })?;

    // 1. Authenticate NIP-01 BIP-340 signature and publisher allowlist before replaying steps.
    let nostr_event_id = bundle
        .nostr_event
        .verify_nip01_signature(&policy.trusted_pubkeys)?;
    let content = bundle.nostr_event.parsed_content()?;

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        policy.convergence_bounds,
    )
    .map_err(|_| RsiEvidenceError::InvalidModulus)?;
    let mut concatenated_delta_digests = Vec::with_capacity(bundle.steps.len() * 32);
    let mut previous_loss_e6: Option<i64> = None;

    for (idx, record) in bundle.steps.iter().enumerate() {
        let expected_step = (idx + 1) as u64;
        if record.payload.schema_version != RSI_STEP_DELTA_SCHEMA_VERSION {
            return Err(RsiEvidenceError::UnsupportedSchemaVersion {
                expected: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                actual: record.payload.schema_version.clone(),
            });
        }
        if record.payload.mode != bundle.mode {
            return Err(RsiEvidenceError::MetadataMismatch(format!(
                "step {expected_step} mode does not match bundle.mode"
            )));
        }
        if record.payload.optimizer != bundle.optimizer {
            return Err(RsiEvidenceError::MetadataMismatch(format!(
                "step {expected_step} optimizer does not match bundle.optimizer"
            )));
        }
        if record.payload.script_version != bundle.script_version {
            return Err(RsiEvidenceError::MetadataMismatch(format!(
                "step {expected_step} script_version does not match bundle.script_version"
            )));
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

        // Enforce real StepMetrics convergence bounds inside WindingAccumulatorState::wind_step
        let step_metrics = extract_step_metrics(&record.payload, previous_loss_e6)?;
        previous_loss_e6 = Some(record.payload.loss_e6);

        let prev_hash = acc.accumulator_hash;
        let next_hash = acc
            .wind_step(&canonical_delta, &step_metrics)
            .map_err(|e| match e {
                AnnSpecError::ConvergenceViolation | AnnSpecError::Overflow => {
                    RsiEvidenceError::ConvergenceViolation {
                        step: expected_step,
                    }
                }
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

    // 2. Verify cross-layer metadata & cryptographic bindings in kind:39000 Nostr content
    match content.schema_version.as_deref() {
        Some(v) if v == RSI_STEP_DELTA_SCHEMA_VERSION => {}
        other => {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "missing or invalid nostr schema_version: {other:?}"
            )));
        }
    }
    if content.dim != bundle.dim {
        return Err(RsiEvidenceError::MetadataMismatch(
            "nostr_event.content.dim does not match bundle.dim".to_string(),
        ));
    }
    if content.mode != bundle.mode {
        return Err(RsiEvidenceError::MetadataMismatch(
            "nostr_event.content.mode does not match bundle.mode".to_string(),
        ));
    }
    if content.version != bundle.script_version {
        return Err(RsiEvidenceError::MetadataMismatch(
            "nostr_event.content.version does not match bundle.script_version".to_string(),
        ));
    }

    let declared_state_digest = content.state_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr state_digest".to_string())
    })?;
    let declared_state_digest = parse_digest("nostr_event.state_digest", declared_state_digest)?;
    let computed_state_digest = compute_nostr_state_digest(&content)?;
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

    let declared_header_digest = content.bundle_header_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "missing nostr bundle_header_digest".to_string(),
        )
    })?;
    let declared_header_digest =
        parse_digest("nostr_event.bundle_header_digest", declared_header_digest)?;
    let computed_header_digest = compute_bundle_header_digest(bundle)?;
    if declared_header_digest != computed_header_digest {
        return Err(RsiEvidenceError::MetadataMismatch(
            "nostr bundle_header_digest does not match bundle top-level metadata".to_string(),
        ));
    }

    Ok(VerifiedRsiBundle {
        final_accumulator_hash: acc.accumulator_hash,
        accumulator: acc,
        delta_bundle_digest: computed_bundle_digest,
        bundle_header_digest: computed_header_digest,
        nostr_event_id,
        publisher_pubkey: bundle.nostr_event.pubkey.clone(),
        created_at: bundle.nostr_event.created_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FIXED_POINT_SCALE;

    fn build_signed_bundle(
        steps_metrics: &[(i64, i64, i64)],
        secret_key_bytes: &[u8; 32],
    ) -> RsiEvidenceBundle {
        let modulus = 1000;
        let bounds = ConvergenceBounds::try_new(u64::MAX, i64::MAX, 0, u64::MAX).unwrap();
        let mut acc =
            WindingAccumulatorState::try_new(modulus, steps_metrics.len().max(1), bounds).unwrap();
        let mut records = Vec::new();
        let mut concat_digests = Vec::new();

        for (idx, &(grad_norm_e6, loss_e6, entropy_e6)) in steps_metrics.iter().enumerate() {
            let step_index = (idx + 1) as u64;
            let mut payload = RsiStepDeltaPayload {
                effective_rank_e6: 1_000_000,
                entropy_e6,
                grad_norm_e6,
                loss_e6,
                metric_delta_hash: String::new(),
                mode: "sharp".to_string(),
                optimizer: "adam".to_string(),
                param_delta_hash: hash_blake3(format!("param-{step_index}").as_bytes()).to_hex(),
                purity_e6: 999_000,
                schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
                script_version: "RSI-v3.3".to_string(),
                step_index,
                visibility_e6: 800_000,
            };
            payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
            let canonical_delta = payload.to_canonical_json_bytes().unwrap();
            let delta_digest = hash_blake3(&canonical_delta);
            concat_digests.extend_from_slice(delta_digest.as_bytes());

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

        let mut bundle = RsiEvidenceBundle {
            dim: 16,
            final_accumulator_hash: acc.accumulator_hash.to_hex(),
            mode: "sharp".to_string(),
            n_samples: 8,
            nostr_event: RsiNostrEvent {
                content: String::new(),
                created_at: 0,
                id: String::new(),
                kind: NOSTR_KIND_RSI_EVIDENCE,
                pubkey: String::new(),
                sig: String::new(),
                tags: Vec::new(),
            },
            optimizer: "adam".to_string(),
            quasi_periodic_modulus: modulus,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            script_version: "RSI-v3.3".to_string(),
            seed: 42,
            steps: records,
        };

        let header_digest = compute_bundle_header_digest(&bundle).unwrap().to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(acc.accumulator_hash.to_hex()),
            bundle_header_digest: Some(header_digest),
            delta_bundle_digest: Some(hash_blake3(&concat_digests).to_hex()),
            dim: 16,
            effective_rank: 1.0,
            lambda_ratio: None,
            mode: "sharp".to_string(),
            purity: 0.999,
            s_measure: 0.0001,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.to_string()),
            state_digest: None,
            timestamp: "2026-12-11T03:17:18.000000Z".to_string(),
            version: "RSI-v3.3".to_string(),
            visibility: 0.8,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        bundle.nostr_event =
            RsiNostrEvent::sign_nip01(&content, secret_key_bytes, 1_765_423_038, vec![]).unwrap();
        bundle
    }

    #[test]
    fn test_extract_step_metrics_checks_negatives_and_checked_sub() {
        let sk = [0x55u8; 32];
        let bundle = build_signed_bundle(&[(1_500_000, 1_000_000, 500_000)], &sk);
        let mut payload = bundle.steps[0].payload.clone();

        let m = extract_step_metrics(&payload, None).unwrap();
        assert_eq!(m, StepMetrics::new(1_500_000, 0, 500_000));

        let m2 = extract_step_metrics(&payload, Some(1_200_000)).unwrap();
        assert_eq!(m2, StepMetrics::new(1_500_000, -200_000, 500_000));

        // Negative grad_norm_e6 rejected
        payload.grad_norm_e6 = -1;
        assert_eq!(
            extract_step_metrics(&payload, None),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1 })
        );
        payload.grad_norm_e6 = 1_500_000;

        // Negative entropy_e6 rejected
        payload.entropy_e6 = -5;
        assert_eq!(
            extract_step_metrics(&payload, None),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1 })
        );
        payload.entropy_e6 = 500_000;

        // Checked subtraction overflow rejected
        payload.loss_e6 = i64::MIN;
        assert_eq!(
            extract_step_metrics(&payload, Some(1)),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1 })
        );
    }

    #[test]
    fn test_verify_with_policy_enforces_bounds_and_signatures() {
        let sk = [0x42u8; 32];
        let other_sk = [0x77u8; 32];
        let other_pk = hex::encode(
            SchnorrSigningKey::from_bytes(&other_sk)
                .unwrap()
                .verifying_key()
                .to_bytes(),
        );

        let bounds =
            ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 100_000, 0, 5 * FIXED_POINT_SCALE)
                .unwrap();

        // Valid bundle verifies cleanly with pinned key and bounds
        let valid = build_signed_bundle(
            &[
                (2 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000),
                (FIXED_POINT_SCALE as i64, 1_400_000, 900_000),
            ],
            &sk,
        );
        let pk = valid.nostr_event.pubkey.clone();
        let policy = RsiVerificationPolicy::new(vec![pk.clone()], bounds);
        assert!(verify_rsi_evidence_bundle_with_policy(&valid, &policy).is_ok());

        // Empty trusted_pubkeys allowlist fails closed
        assert!(matches!(
            verify_rsi_evidence_bundle(&valid, &[]),
            Err(RsiEvidenceError::UntrustedPublisher(_))
        ));

        // Out-of-bounds grad_norm_e6 fails
        let bad_grad = build_signed_bundle(
            &[(11 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000)],
            &sk,
        );
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&bad_grad, &policy),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1 })
        );

        // Out-of-bounds loss_e6 delta fails on step 2
        let bad_loss_delta = build_signed_bundle(
            &[
                (FIXED_POINT_SCALE as i64, 1_000_000, 1_000_000),
                (FIXED_POINT_SCALE as i64, 1_200_000, 1_000_000), // +200_000 > +100_000
            ],
            &sk,
        );
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&bad_loss_delta, &policy),
            Err(RsiEvidenceError::ConvergenceViolation { step: 2 })
        );

        // Out-of-bounds entropy_e6 fails
        let bad_entropy = build_signed_bundle(
            &[(
                FIXED_POINT_SCALE as i64,
                1_000_000,
                6 * FIXED_POINT_SCALE as i64,
            )],
            &sk,
        );
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&bad_entropy, &policy),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1 })
        );

        // Unsigned Nostr event fails
        let mut unsigned = valid.clone();
        unsigned.nostr_event.sig.clear();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&unsigned, &policy),
            Err(RsiEvidenceError::InvalidNostrSignature(_))
        ));

        // Forged signature fails
        let mut forged = valid.clone();
        forged.nostr_event.sig = "00".repeat(64);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&forged, &policy),
            Err(RsiEvidenceError::InvalidNostrSignature(_))
        ));

        // Untrusted pubkey fails
        let other_policy = RsiVerificationPolicy::new(vec![other_pk], bounds);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&valid, &other_policy),
            Err(RsiEvidenceError::UntrustedPublisher(_))
        ));
    }
}
