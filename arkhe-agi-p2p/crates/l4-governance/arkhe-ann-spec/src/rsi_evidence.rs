use crate::{AnnSpecError, ConvergenceBounds, StepMetrics, WindingAccumulatorState};
use arkhe_core::{hash_blake3, Digest32};
use arkhe_crypto::{
    verify_bip340_schnorr, TrustRootRegistry, BIP340_PUBLIC_KEY_LEN, BIP340_SIGNATURE_LEN,
};
use k256::schnorr::SigningKey as SchnorrSigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Versioned canonical RSI step-delta schema identifier shared with `arkhe-rsi-jax`.
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v2";

/// Versioned canonical signed RSI evidence envelope schema identifier.
pub const RSI_EVIDENCE_ENVELOPE_SCHEMA_VERSION: &str = "arkhe.rsi.evidence_envelope.v2";

/// Domain separation tag for the canonical BLAKE3 envelope digest covering the full bundle.
pub const RSI_EVIDENCE_ENVELOPE_DOMAIN: &str = "ARKHE:RSI:EVIDENCE_BUNDLE:v2";

/// Fixed-point scaling factor (1e6) used to avoid cross-language float formatting drift.
pub const METRIC_SCALE: f64 = 1_000_000.0;
const I64_UPPER_BOUND_F64: f64 = 9_223_372_036_854_775_808.0; // 2^63

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum RsiEvidenceError {
    #[error("versão de esquema não suportada: esperado {expected}, obtido {actual}")]
    UnsupportedSchemaVersion { expected: String, actual: String },
    #[error("quasi_periodic_modulus inválido: deve ser > 0")]
    InvalidModulus,
    #[error("o pacote de evidências não contém registros de passo")]
    EmptySteps,
    #[error("limites de convergência inválidos no pacote ou política")]
    InvalidConvergenceBounds,
    #[error("os limites de convergência do pacote excedem o teto de política do nó")]
    PolicyCeilingExceeded,
    #[error("violação dos limites de convergência no passo {step}")]
    ConvergenceBoundsViolation { step: u64 },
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
    #[error("métrica inválida ou estouro aritmético no passo {step} (campo {field})")]
    InvalidStepMetric { step: u64, field: &'static str },
    #[error("limites de convergência violados no passo {step}")]
    ConvergenceViolation { step: u64 },
    #[error("falha na verificação de transição de estado no passo {step}")]
    StateTransitionVerificationFailed { step: u64 },
    #[error("violação dos limites de convergência no passo {step}: {reason}")]
    ConvergenceViolation { step: u64, reason: String },
    #[error("divergência de final_accumulator_hash no pacote")]
    FinalAccumulatorHashMismatch,
    #[error("tipo de nostr_event inválido: esperado 39000, obtido {0}")]
    InvalidNostrKind(u64),
    #[error("ID do evento Nostr NIP-01 inválido")]
    InvalidNostrEventId,
    #[error("chave pública Nostr não está presente na raiz confiável")]
    UntrustedNostrPubkey,
    #[error("assinatura BIP-340 Schnorr do evento Nostr inválida: {0}")]
    InvalidNostrSignature(String),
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
struct CanonicalNostrState<'a> {
    bundle_header_digest: &'a str,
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
        let weight_norm_fp = u64::try_from(self.weight_norm_e6)
            .map_err(|_| RsiEvidenceError::ConvergenceBoundsViolation { step })?;
        let entropy_fp = u64::try_from(self.entropy_e6)
            .map_err(|_| RsiEvidenceError::ConvergenceBoundsViolation { step })?;
        Ok(StepMetrics::new(
            weight_norm_fp,
            self.loss_delta_e6,
            entropy_fp,
        ))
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
    pub bundle_header_digest: Option<String>,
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

/// Full NIP-01 `kind:39000` Nostr event carrying authenticated RSI telemetry.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RsiNostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u64,
    #[serde(default)]
    pub pubkey: Option<String>,
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Serialize)]
struct CanonicalSignedNostrEvent<'a> {
    accumulator_hash: &'a str,
    created_at: u64,
    delta_bundle_digest: &'a str,
    domain: &'a str,
    kind: u64,
    policy_digest: &'a str,
    pubkey: &'a str,
    schema_version: &'a str,
    state_digest: &'a str,
    timestamp: &'a str,
}

impl RsiNostrEvent {
    /// Serializa os campos canônicos do evento `kind:39000` (sem valores em ponto flutuante)
    /// para assinatura e verificação Ed25519 determinística.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, RsiEvidenceError> {
        let created_at = self.created_at.ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr created_at".to_string())
        })?;
        let pubkey = self.pubkey.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr pubkey".to_string())
        })?;
        let schema_version = self.content.schema_version.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr schema_version".to_string())
        })?;
        let state_digest = self.content.state_digest.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr state_digest".to_string())
        })?;
        let accumulator_hash = self.content.accumulator_hash.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "missing nostr accumulator_hash".to_string(),
            )
        })?;
        let delta_bundle_digest = self.content.delta_bundle_digest.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(
                "missing nostr delta_bundle_digest".to_string(),
            )
        })?;
        let policy_digest = self.content.policy_digest.as_deref().ok_or_else(|| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr policy_digest".to_string())
        })?;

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
            delta_bundle_digest,
            domain: NOSTR_EVENT_SIGNING_DOMAIN,
            kind: self.kind,
            policy_digest,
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

    /// Constructs and signs a canonical NIP-01 event using BIP-340 Schnorr.
    pub fn sign_new(
        signing_key: &SchnorrSigningKey,
        created_at: u64,
        kind: u64,
        tags: Vec<Vec<String>>,
        content: &RsiNostrContent,
        aux_rand: &[u8; 32],
    ) -> Result<Self, RsiEvidenceError> {
        let pubkey = hex::encode(signing_key.verifying_key().to_bytes());
        let content_json = serde_json::to_string(content)
            .map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
        let mut event = Self {
            id: String::new(),
            pubkey,
            created_at,
            kind,
            tags,
            content: content_json,
            sig: String::new(),
        };
        let event_id = event.compute_event_id()?;
        let sig = signing_key
            .sign_raw(&event_id, aux_rand)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;
        event.id = hex::encode(event_id);
        event.sig = hex::encode(sig.to_bytes());
        Ok(event)
    }

    /// Verifies the NIP-01 SHA-256 event ID, pinned x-only pubkey, and BIP-340 Schnorr signature.
    pub fn verify_nip01(&self, trusted_pubkeys: &[[u8; 32]]) -> Result<(), RsiEvidenceError> {
        if trusted_pubkeys.is_empty() {
            return Err(RsiEvidenceError::UntrustedNostrPubkey);
        }

        let pubkey_bytes =
            parse_fixed_lowercase_hex::<BIP340_PUBLIC_KEY_LEN>("nostr_event.pubkey", &self.pubkey)?;
        if !trusted_pubkeys.contains(&pubkey_bytes) {
            return Err(RsiEvidenceError::UntrustedNostrPubkey);
        }

        let declared_id = parse_fixed_lowercase_hex::<32>("nostr_event.id", &self.id)?;
        let computed_id = self.compute_event_id()?;
        if declared_id != computed_id {
            return Err(RsiEvidenceError::InvalidNostrEventId);
        }

        let sig_bytes =
            parse_fixed_lowercase_hex::<BIP340_SIGNATURE_LEN>("nostr_event.sig", &self.sig)?;
        verify_bip340_schnorr(&pubkey_bytes, &computed_id, &sig_bytes)
            .map_err(|e| RsiEvidenceError::InvalidNostrSignature(e.to_string()))?;

        Ok(())
    }
}

fn parse_fixed_lowercase_hex<const N: usize>(
    field: &'static str,
    hex_str: &str,
) -> Result<[u8; N], RsiEvidenceError> {
    if hex_str.len() != N * 2
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(RsiEvidenceError::InvalidDigest {
            field,
            reason: format!("expected {} lowercase hex characters", N * 2),
        });
    }
    let decoded = hex::decode(hex_str).map_err(|e| RsiEvidenceError::InvalidDigest {
        field,
        reason: e.to_string(),
    })?;
    decoded
        .try_into()
        .map_err(|_| RsiEvidenceError::InvalidDigest {
            field,
            reason: format!("expected {N} bytes"),
        })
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
            "métrica não finita em nostr_event".to_string(),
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

/// Compute the deterministic BLAKE3 digest over canonical `convergence_bounds` JSON.
pub fn compute_policy_digest(bounds: &ConvergenceBounds) -> Result<Digest32, RsiEvidenceError> {
    bounds
        .validate()
        .map_err(|_| RsiEvidenceError::InvalidConvergenceBounds)?;
    let bytes =
        serde_json::to_vec(bounds).map_err(|e| RsiEvidenceError::Serialization(e.to_string()))?;
    Ok(hash_blake3(&bytes))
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
    if payload.grad_norm_e6 < 0 {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: format!("grad_norm_e6 negativo ({})", payload.grad_norm_e6),
        });
    }
    if payload.entropy_e6 < 0 {
        return Err(RsiEvidenceError::ConvergenceViolation {
            step,
            reason: format!("entropy_e6 negativo ({})", payload.entropy_e6),
        });
    }
    let loss_delta_fp = match previous_loss_e6 {
        None => 0,
        Some(prev) => payload.loss_e6.checked_sub(prev).ok_or_else(|| {
            RsiEvidenceError::ConvergenceViolation {
                step,
                reason: "estouro aritmético ao calcular loss_delta_e6".to_string(),
            }
        })?,
    };
    Ok(StepMetrics::new(
        payload.grad_norm_e6 as u64,
        loss_delta_fp,
        payload.entropy_e6 as u64,
    ))
}

fn describe_convergence_breach(metrics: &StepMetrics, bounds: &ConvergenceBounds) -> String {
    if metrics.weight_norm_fp > bounds.max_weight_norm_fp {
        format!(
            "grad_norm_e6 ({}) excede max_weight_norm_fp ({})",
            metrics.weight_norm_fp, bounds.max_weight_norm_fp
        )
    } else if metrics.loss_delta_fp > bounds.max_loss_delta_fp {
        format!(
            "loss_delta_e6 ({}) excede max_loss_delta_fp ({})",
            metrics.loss_delta_fp, bounds.max_loss_delta_fp
        )
    } else if metrics.entropy_fp < bounds.min_entropy_fp {
        format!(
            "entropy_e6 ({}) abaixo de min_entropy_fp ({})",
            metrics.entropy_fp, bounds.min_entropy_fp
        )
    } else if metrics.entropy_fp > bounds.max_entropy_fp {
        format!(
            "entropy_e6 ({}) excede max_entropy_fp ({})",
            metrics.entropy_fp, bounds.max_entropy_fp
        )
    } else {
        "limites de convergência violados".to_string()
    }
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
    policy_ceiling: &ConvergenceBounds,
    trusted_pubkeys: &[[u8; 32]],
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_internal(bundle, &bounds, Some(trusted_pubkeys))
}

/// Replay a canonical RSI step-delta evidence bundle through `WindingAccumulatorState`
/// enforcing caller-specified [`ConvergenceBounds`] on the real step metrics extracted
/// from each [`RsiStepDeltaPayload`] without requiring Ed25519 trust roots.
pub fn verify_rsi_evidence_bundle_with_bounds(
    bundle: &RsiEvidenceBundle,
    bounds: &ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_internal(bundle, bounds, None)
}

fn verify_rsi_evidence_bundle_internal(
    bundle: &RsiEvidenceBundle,
    bounds: &ConvergenceBounds,
    trusted_pubkeys: Option<&[[u8; 32]]>,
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

    policy_ceiling
        .validate()
        .map_err(|_| RsiEvidenceError::InvalidConvergenceBounds)?;
    bundle
        .convergence_bounds
        .validate()
        .map_err(|_| RsiEvidenceError::ConvergenceViolation {
            step: 0,
            reason: format!(
                "min_entropy_fp ({}) excede max_entropy_fp ({})",
                bounds.min_entropy_fp, bounds.max_entropy_fp
            ),
        })?;

    let mut acc = WindingAccumulatorState::try_new(
        bundle.quasi_periodic_modulus,
        bundle.steps.len().max(1),
        *bounds,
    )
    .map_err(|err| match err {
        AnnSpecError::ZeroModulus => RsiEvidenceError::InvalidModulus,
        AnnSpecError::ConvergenceViolation => RsiEvidenceError::InvalidConvergenceBounds,
        _ => RsiEvidenceError::EmptySteps,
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
        if declared_prev_hash != acc.accumulator_hash() {
            return Err(RsiEvidenceError::PreviousAccumulatorHashMismatch {
                step: expected_step,
            });
        }

        // Enforce real StepMetrics convergence bounds inside WindingAccumulatorState::wind_step
        let step_metrics = extract_step_metrics(&record.payload, previous_loss_e6)?;
        let prev_hash = acc.accumulator_hash;
        let next_hash =
            acc.wind_step(&canonical_delta, &step_metrics)
                .map_err(|err| match err {
                    AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
                        step: expected_step,
                        reason: describe_convergence_breach(&step_metrics, bounds),
                    },
                    _ => RsiEvidenceError::StateTransitionVerificationFailed {
                        step: expected_step,
                    },
                })?;
        previous_loss_e6 = Some(record.payload.loss_e6);
        if record.winding_index != acc.winding_index {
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

        acc.verify_state_transition(
            &prev_hash,
            &canonical_delta,
            &next_hash,
            record.winding_index,
            &metrics,
        )
        .map_err(|err| match err {
            AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceBoundsViolation {
                step: expected_step,
            },
            _ => RsiEvidenceError::StateTransitionVerificationFailed {
                step: expected_step,
            },
        })?;
    }

    let declared_final_hash =
        parse_digest("final_accumulator_hash", &bundle.final_accumulator_hash)?;
    if declared_final_hash != acc.accumulator_hash() {
        return Err(RsiEvidenceError::FinalAccumulatorHashMismatch);
    }

    // Verify kind:39000 NIP-01 Nostr event ID, pinned pubkey, and BIP-340 Schnorr signature
    if bundle.nostr_event.kind != 39000 {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }
    bundle.nostr_event.verify_nip01(trusted_nostr_pubkeys)?;

    let content = bundle.nostr_event.parse_content()?;
    match content.schema_version.as_deref() {
        Some(v) if v == bundle.schema_version => {}
        other => {
            return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(format!(
                "nostr schema_version ausente ou divergente: {other:?}"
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
    let computed_state_digest = compute_nostr_state_digest(&content)?;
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
    if declared_nostr_acc != acc.accumulator_hash() {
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

    let declared_policy_digest = content.policy_digest.as_deref().ok_or_else(|| {
        RsiEvidenceError::UnsignedOrUnboundTelemetry("missing nostr policy_digest".to_string())
    })?;
    let declared_policy_digest = parse_digest("nostr_event.policy_digest", declared_policy_digest)?;
    let computed_policy_digest = compute_policy_digest(&bundle.convergence_bounds)?;
    if declared_policy_digest != computed_policy_digest {
        return Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(
            "nostr policy_digest mismatch".to_string(),
        ));
    }

    // Verify strict Ed25519 signature over canonical serialized event bytes against pinned trust roots
    if let Some(pubkeys) = trusted_pubkeys {
        bundle.nostr_event.verify_signature(pubkeys)?;
    }

    Ok(acc)
}

/// Replay a canonical v2 RSI step-delta evidence bundle through `WindingAccumulatorState`,
/// enforcing exact `StepMetrics` and `policy_ceiling`, and failing closed because no trusted
/// Ed25519 keys are supplied.
///
/// Callers with pinned governance trust roots must use [`verify_rsi_evidence_bundle_with_bounds`]
/// or [`verify_rsi_evidence_bundle_with_policy`].
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
    policy_ceiling: &ConvergenceBounds,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle_with_policy(bundle, policy_ceiling, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FIXED_POINT_SCALE;

    fn build_signed_bundle(
        steps_metrics: &[(i64, i64, i64)],
        bundle_bounds: ConvergenceBounds,
        signing_key: &Ed25519SigningKey,
    ) -> RsiEvidenceBundle {
        let modulus = 1000;
        let permissive_bounds =
            ConvergenceBounds::try_new(u64::MAX, i64::MAX, 0, u64::MAX).unwrap();
        let mut acc = WindingAccumulatorState::try_new(
            modulus,
            steps_metrics.len().max(1),
            permissive_bounds,
        )
        .unwrap();
        let mut records = Vec::new();
        let mut concat_digests = Vec::new();
        let mut prev_loss_e6: Option<i64> = None;

        for (idx, &(weight_norm_e6, loss_e6, entropy_e6)) in steps_metrics.iter().enumerate() {
            let step_index = (idx + 1) as u64;
            let loss_delta_e6 = match prev_loss_e6 {
                Some(prev) => loss_e6 - prev,
                None => 0,
            };
            prev_loss_e6 = Some(loss_e6);
            let mut payload = RsiStepDeltaPayload {
                effective_rank_e6: 1_000_000,
                entropy_e6,
                grad_norm_e6: 1_000_000,
                loss_delta_e6,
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
                weight_norm_e6,
            };
            payload.metric_delta_hash = payload.compute_metric_delta_hash().unwrap().to_hex();
            let canonical_delta = payload.to_canonical_json_bytes().unwrap();
            let delta_digest = hash_blake3(&canonical_delta);
            concat_digests.extend_from_slice(delta_digest.as_bytes());

            let prev_hash = acc.accumulator_hash();
            let next_hash = acc
                .wind_step(&canonical_delta, &StepMetrics::new(0, 0, 0))
                .unwrap();

            records.push(RsiStepDeltaRecord {
                accumulator_hash: next_hash.to_hex(),
                delta_digest: delta_digest.to_hex(),
                payload,
                previous_accumulator_hash: prev_hash.to_hex(),
                winding_index: acc.winding_index(),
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

        let policy_digest = compute_policy_digest(&bundle_bounds).unwrap().to_hex();
        let mut content = RsiNostrContent {
            accumulator_hash: Some(acc.accumulator_hash().to_hex()),
            delta_bundle_digest: Some(hash_blake3(&concat_digests).to_hex()),
            dim: 16,
            effective_rank: 1.0,
            lambda_ratio: None,
            mode: "sharp".to_string(),
            policy_digest: Some(policy_digest),
            purity: 0.999,
            s_measure: 0.0001,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.to_string()),
            state_digest: None,
            timestamp: "2026-12-11T03:17:18.000000Z".to_string(),
            version: "RSI-v3.3".to_string(),
            visibility: 0.8,
        };
        content.state_digest = Some(compute_nostr_state_digest(&content).unwrap().to_hex());

        let mut nostr_event = RsiNostrEvent {
            content,
            created_at: None,
            kind: 39000,
            pubkey: None,
            signature: None,
        };
        nostr_event.sign(signing_key, 1_765_423_038).unwrap();

        RsiEvidenceBundle {
            convergence_bounds: bundle_bounds,
            dim: 16,
            final_accumulator_hash: acc.accumulator_hash().to_hex(),
            mode: "sharp".to_string(),
            n_samples: 8,
            nostr_event,
            optimizer: "adam".to_string(),
            quasi_periodic_modulus: modulus,
            schema_version: RSI_STEP_DELTA_SCHEMA_VERSION.to_string(),
            script_version: "RSI-v3.3".to_string(),
            seed: 42,
            steps: records,
        }

    #[test]
    fn test_payload_to_step_metrics_checks_negatives() {
        let sk = Ed25519SigningKey::from_bytes(&[0x55u8; 32]);
        let bounds = ConvergenceBounds::default();
        let bundle = build_signed_bundle(
            &[
                (1_500_000, 1_200_000, 500_000),
                (1_500_000, 1_000_000, 500_000),
            ],
            bounds,
            &sk,
        );
        let mut payload = bundle.steps[1].payload.clone();

        let m = payload.to_step_metrics(2).unwrap();
        assert_eq!(m, StepMetrics::new(1_500_000, -200_000, 500_000));

        // Negative grad_norm_e6 rejected
        payload.grad_norm_e6 = -1;
        assert!(matches!(
            extract_step_metrics(&payload, None),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));
        payload.grad_norm_e6 = 1_500_000;

        // Negative entropy_e6 rejected
        payload.entropy_e6 = -5;
        assert!(matches!(
            extract_step_metrics(&payload, None),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));
        payload.entropy_e6 = 500_000;

        // Checked subtraction overflow rejected
        payload.loss_e6 = i64::MIN;
        assert!(matches!(
            extract_step_metrics(&payload, Some(1)),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));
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

        let policy_ceiling =
            ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 100_000, 0, 5 * FIXED_POINT_SCALE)
                .unwrap();

        // Valid bundle verifies cleanly with pinned key and policy ceiling
        let valid = build_signed_bundle(
            &[
                (2 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000),
                (FIXED_POINT_SCALE as i64, 1_400_000, 900_000),
            ],
            policy_ceiling,
            &sk,
        );
        assert!(verify_rsi_evidence_bundle_with_policy(&valid, &policy_ceiling, &[pk]).is_ok());

        // Empty trusted_pubkeys allowlist fails closed
        assert!(matches!(
            verify_rsi_evidence_bundle(&valid, &policy_ceiling),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Bundle with weaker committed bounds than policy ceiling fails closed
        let weaker_bounds =
            ConvergenceBounds::try_new(20 * FIXED_POINT_SCALE, 100_000, 0, 5 * FIXED_POINT_SCALE)
                .unwrap();
        let weaker_bundle = build_signed_bundle(
            &[(2 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000)],
            weaker_bounds,
            &sk,
        );
        assert_eq!(
            verify_rsi_evidence_bundle_with_policy(&weaker_bundle, &policy_ceiling, &[pk]),
            Err(RsiEvidenceError::PolicyCeilingExceeded)
        );

        // Out-of-bounds weight_norm_e6 fails
        let bad_weight = build_signed_bundle(
            &[(11 * FIXED_POINT_SCALE as i64, 1_500_000, 1_000_000)],
            policy_ceiling,
            &sk,
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&bad_grad, bounds, &[pk]),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));

        // Out-of-bounds loss_delta_e6 fails on step 2
        let bad_loss_delta = build_signed_bundle(
            &[
                (FIXED_POINT_SCALE as i64, 1_000_000, 1_000_000),
                (FIXED_POINT_SCALE as i64, 1_200_000, 1_000_000), // +200_000 > +100_000
            ],
            policy_ceiling,
            &sk,
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&bad_loss_delta, bounds, &[pk]),
            Err(RsiEvidenceError::ConvergenceViolation { step: 2, .. })
        ));

        // Out-of-bounds entropy_e6 fails
        let bad_entropy = build_signed_bundle(
            &[(
                FIXED_POINT_SCALE as i64,
                1_000_000,
                6 * FIXED_POINT_SCALE as i64,
            )],
            policy_ceiling,
            &sk,
        );
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&bad_entropy, bounds, &[pk]),
            Err(RsiEvidenceError::ConvergenceViolation { step: 1, .. })
        ));

        // Unsigned Nostr event fails
        let mut unsigned = valid.clone();
        unsigned.nostr_event.sig.clear();
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&unsigned, &policy_ceiling, &[pk]),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Forged signature fails
        let mut forged = valid.clone();
        forged.nostr_event.sig = "00".repeat(64);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&forged, &policy_ceiling, &[pk]),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));

        // Untrusted pubkey fails
        let other_policy = RsiVerificationPolicy::new(vec![other_pk], bounds);
        assert!(matches!(
            verify_rsi_evidence_bundle_with_policy(&valid, &policy_ceiling, &[other_pk]),
            Err(RsiEvidenceError::UnsignedOrUnboundTelemetry(_))
        ));
    }
}
