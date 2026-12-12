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
pub const RSI_STEP_DELTA_SCHEMA_VERSION: &str = "arkhe.rsi.step_delta.v1";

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
    #[error("métrica inválida ou estouro aritmético no passo {step} (campo {field})")]
    InvalidStepMetric { step: u64, field: &'static str },
    #[error("limites de convergência violados no passo {step}")]
    ConvergenceViolation { step: u64 },
    #[error("falha na verificação de transição de estado no passo {step}")]
    StateTransitionVerificationFailed { step: u64 },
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsiNostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

impl RsiNostrEvent {
    /// Recomputes the canonical NIP-01 SHA-256 event ID over
    /// `[0, pubkey, created_at, kind, tags, content]`.
    pub fn compute_event_id(&self) -> Result<[u8; 32], RsiEvidenceError> {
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
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Ok(out)
    }

    /// Parses the NIP-01 JSON string `content` into structured [`RsiNostrContent`].
    pub fn parse_content(&self) -> Result<RsiNostrContent, RsiEvidenceError> {
        serde_json::from_str(&self.content).map_err(|e| {
            RsiEvidenceError::UnsignedOrUnboundTelemetry(format!("invalid nostr content JSON: {e}"))
        })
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
/// verifying every step digest, per-step `ConvergenceBounds`, state transition, and
/// BIP-340 Schnorr-signed NIP-01 `kind:39000` telemetry binding against pinned pubkeys.
pub fn verify_rsi_evidence_bundle(
    bundle: &RsiEvidenceBundle,
    bounds: ConvergenceBounds,
    trusted_nostr_pubkeys: &[[u8; 32]],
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
    .map_err(|e| match e {
        AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation { step: 0 },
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

        // Derive real fixed-point StepMetrics from grad_norm_e6, checked consecutive loss_e6 delta,
        // and entropy_e6.
        let weight_norm_fp = u64::try_from(record.payload.grad_norm_e6).map_err(|_| {
            RsiEvidenceError::InvalidStepMetric {
                step: expected_step,
                field: "grad_norm_e6",
            }
        })?;
        let loss_delta_fp = match prev_loss_e6 {
            None => 0,
            Some(prev) => record.payload.loss_e6.checked_sub(prev).ok_or(
                RsiEvidenceError::InvalidStepMetric {
                    step: expected_step,
                    field: "loss_e6",
                },
            )?,
        };
        let entropy_fp = u64::try_from(record.payload.entropy_e6).map_err(|_| {
            RsiEvidenceError::InvalidStepMetric {
                step: expected_step,
                field: "entropy_e6",
            }
        })?;
        let step_metrics = StepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp);
        prev_loss_e6 = Some(record.payload.loss_e6);

        let prev_hash = acc.accumulator_hash;
        let next_hash = acc
            .wind_step(&canonical_delta, &step_metrics)
            .map_err(|e| match e {
                AnnSpecError::ConvergenceViolation => RsiEvidenceError::ConvergenceViolation {
                    step: expected_step,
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

    // Verify kind:39000 NIP-01 Nostr event ID, pinned pubkey, and BIP-340 Schnorr signature
    if bundle.nostr_event.kind != 39000 {
        return Err(RsiEvidenceError::InvalidNostrKind(bundle.nostr_event.kind));
    }
    bundle.nostr_event.verify_nip01(trusted_nostr_pubkeys)?;

    let content = bundle.nostr_event.parse_content()?;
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

    Ok(acc)
}

/// Convenience wrapper verifying an [`RsiEvidenceBundle`] against a shared [`TrustRootRegistry`].
pub fn verify_rsi_evidence_bundle_with_registry(
    bundle: &RsiEvidenceBundle,
    bounds: ConvergenceBounds,
    registry: &TrustRootRegistry,
) -> Result<WindingAccumulatorState, RsiEvidenceError> {
    verify_rsi_evidence_bundle(bundle, bounds, registry.secp256k1_xonly_keys())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FIXED_POINT_SCALE;

    fn test_signing_key() -> SchnorrSigningKey {
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 3;
        SchnorrSigningKey::from_bytes(&sk_bytes).expect("valid test secp256k1 secret key")
    }

    #[test]
    fn test_nip01_sign_and_verify_roundtrip_and_tamper_rejection() {
        let sk = test_signing_key();
        let pk_bytes: [u8; 32] = sk.verifying_key().to_bytes().into();
        let content = RsiNostrContent {
            accumulator_hash: Some("aa".repeat(32)),
            delta_bundle_digest: Some("bb".repeat(32)),
            dim: 16,
            effective_rank: 1.0,
            lambda_ratio: None,
            mode: "sharp".into(),
            purity: 0.99,
            s_measure: 0.01,
            schema_version: Some(RSI_STEP_DELTA_SCHEMA_VERSION.into()),
            state_digest: Some("cc".repeat(32)),
            timestamp: "2026-12-11T03:17:18Z".into(),
            version: "RSI-v3.3".into(),
            visibility: 0.75,
        };

        let event = RsiNostrEvent::sign_new(
            &sk,
            1796959038,
            39000,
            vec![vec!["d".into(), RSI_STEP_DELTA_SCHEMA_VERSION.into()]],
            &content,
            &[0x11; 32],
        )
        .unwrap();

        assert!(event.verify_nip01(&[pk_bytes]).is_ok());

        // Empty trusted pubkeys fails closed
        assert_eq!(
            event.verify_nip01(&[]),
            Err(RsiEvidenceError::UntrustedNostrPubkey)
        );

        // Tampering with content invalidates event ID
        let mut tampered_content = event.clone();
        tampered_content.content.push(' ');
        assert_eq!(
            tampered_content.verify_nip01(&[pk_bytes]),
            Err(RsiEvidenceError::InvalidNostrEventId)
        );

        // Recomputing event ID without re-signing fails Schnorr signature check
        let new_id = tampered_content.compute_event_id().unwrap();
        tampered_content.id = hex::encode(new_id);
        assert!(matches!(
            tampered_content.verify_nip01(&[pk_bytes]),
            Err(RsiEvidenceError::InvalidNostrSignature(_))
        ));

        // Ensure ConvergenceBounds scale constant is used cleanly
        let _ = ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 0, 0, 10 * FIXED_POINT_SCALE)
            .unwrap();
    }
}
