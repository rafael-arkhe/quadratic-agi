use arkhe_ann_spec::{
    verify_rsi_evidence_bundle_with_bounds as rust_verify_rsi_evidence_bundle_with_bounds,
    verify_rsi_evidence_bundle_with_policy as rust_verify_rsi_evidence_bundle_with_policy,
    AnnSpecError, ConvergenceBounds as RustConvergenceBounds, RsiEvidenceBundle, RsiEvidenceError,
    RsiTrustAnchor, StepMetrics as RustStepMetrics,
    WindingAccumulatorState as RustWindingAccumulatorState, DEFAULT_MAX_GRAD_NORM_FP,
    FIXED_POINT_SCALE, RSI_STEP_DELTA_SCHEMA_VERSION,
};
use arkhe_core::Digest32;
use arkhe_openclaw::{GovernanceRegistry as RustGovernanceRegistry, RegistryError};
use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

create_exception!(arkhe_ann_py, AnnVerificationError, PyValueError);
create_exception!(
    arkhe_ann_py,
    ConvergenceViolationError,
    AnnVerificationError
);

fn ann_spec_error_to_py(err: AnnSpecError) -> PyErr {
    let variant = match err {
        AnnSpecError::ZeroModulus => "ZeroModulus",
        AnnSpecError::Overflow => "Overflow",
        AnnSpecError::InvalidStep => "InvalidStep",
        AnnSpecError::UnknownPreviousHash => "UnknownPreviousHash",
        AnnSpecError::ConvergenceViolation => "ConvergenceViolation",
        AnnSpecError::NonFiniteMetric => "NonFiniteMetric",
        AnnSpecError::InvalidHistoryLimit => "InvalidHistoryLimit",
    };
    let msg = format!("[{variant}] {err}");
    if matches!(err, AnnSpecError::ConvergenceViolation) {
        ConvergenceViolationError::new_err(msg)
    } else {
        AnnVerificationError::new_err(msg)
    }
}

fn rsi_evidence_error_to_py(err: RsiEvidenceError) -> PyErr {
    match &err {
        RsiEvidenceError::ConvergenceViolation { step, reason } => {
            ConvergenceViolationError::new_err(format!(
                "[ConvergenceViolation] step={step}: {reason}"
            ))
        }
        RsiEvidenceError::StepMetadataMismatch { step, reason } => {
            AnnVerificationError::new_err(format!("[StepMetadataMismatch] step={step}: {reason}"))
        }
        RsiEvidenceError::StepIndexMismatch { step, .. } => {
            AnnVerificationError::new_err(format!(
                "[StepIndexMismatch] step={step}: step_index_mismatch"
            ))
        }
        RsiEvidenceError::MetricDeltaHashMismatch { step } => AnnVerificationError::new_err(
            format!("[MetricDeltaHashMismatch] step={step}: metric_delta_hash_mismatch"),
        ),
        RsiEvidenceError::DeltaDigestMismatch { step } => AnnVerificationError::new_err(format!(
            "[DeltaDigestMismatch] step={step}: delta_digest_mismatch"
        )),
        RsiEvidenceError::PreviousAccumulatorHashMismatch { step } => {
            AnnVerificationError::new_err(format!(
                "[PreviousAccumulatorHashMismatch] step={step}: previous_accumulator_hash_mismatch"
            ))
        }
        RsiEvidenceError::WindingIndexMismatch { step, .. } => AnnVerificationError::new_err(
            format!("[WindingIndexMismatch] step={step}: winding_index_mismatch"),
        ),
        RsiEvidenceError::AccumulatorHashMismatch { step } => AnnVerificationError::new_err(
            format!("[AccumulatorHashMismatch] step={step}: accumulator_hash_mismatch"),
        ),
        RsiEvidenceError::StateTransitionVerificationFailed { step } => {
            AnnVerificationError::new_err(format!(
                "[StateTransitionVerificationFailed] step={step}: state_transition_verification_failed"
            ))
        }
        RsiEvidenceError::PolicyCeilingExceeded { reason } => {
            ConvergenceViolationError::new_err(format!("[PolicyCeilingExceeded] {reason}"))
        }
        RsiEvidenceError::UnsupportedSchemaVersion { .. } => AnnVerificationError::new_err(
            "[UnsupportedSchemaVersion] unsupported_schema_version",
        ),
        RsiEvidenceError::InvalidModulus => {
            AnnVerificationError::new_err("[InvalidModulus] invalid_modulus")
        }
        RsiEvidenceError::EmptySteps => AnnVerificationError::new_err("[EmptySteps] empty_steps"),
        RsiEvidenceError::Serialization(reason) => {
            AnnVerificationError::new_err(format!("[Serialization] {reason}"))
        }
        RsiEvidenceError::InvalidDigest { field, .. } => {
            AnnVerificationError::new_err(format!("[InvalidDigest] invalid_digest:{field}"))
        }
        RsiEvidenceError::FinalAccumulatorHashMismatch => AnnVerificationError::new_err(
            "[FinalAccumulatorHashMismatch] final_accumulator_hash_mismatch",
        ),
        RsiEvidenceError::InvalidNostrKind(_) => {
            AnnVerificationError::new_err("[InvalidNostrKind] invalid_nostr_kind")
        }
        RsiEvidenceError::UnsignedOrUnboundTelemetry(reason) => {
            AnnVerificationError::new_err(format!("[UnsignedOrUnboundTelemetry] {reason}"))
        }
    }
}

fn registry_error_to_py(err: RegistryError) -> PyErr {
    AnnVerificationError::new_err(format!("[GovernanceRegistry] {err}"))
}

fn parse_digest_hex(field: &str, hex_str: &str) -> PyResult<Digest32> {
    let bytes = hex::decode(hex_str).map_err(|_| {
        AnnVerificationError::new_err(format!("[InvalidDigest] invalid_digest:{field}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        AnnVerificationError::new_err(format!("[InvalidDigest] invalid_digest:{field}"))
    })?;
    Ok(Digest32(arr))
}

/// Verified, human-quorum-signed L4 `GovernanceRegistry` trust root exposed to Python.
#[pyclass(name = "GovernanceRegistry")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyGovernanceRegistry {
    inner: RustGovernanceRegistry,
}

#[pymethods]
impl PyGovernanceRegistry {
    /// Parses and cryptographically verifies a genesis `GovernanceRegistry` JSON snapshot.
    #[staticmethod]
    fn from_verified_json(snapshot_json: &str) -> PyResult<Self> {
        let inner: RustGovernanceRegistry = serde_json::from_str(snapshot_json)
            .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
        inner.verify_genesis().map_err(registry_error_to_py)?;
        Ok(Self { inner })
    }

    /// Verifies a strictly monotonic successor epoch snapshot co-signed by `self`'s human quorum.
    fn verify_successor_json(&self, next_snapshot_json: &str) -> PyResult<Self> {
        let next: RustGovernanceRegistry = serde_json::from_str(next_snapshot_json)
            .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
        next.verify_successor(&self.inner)
            .map_err(registry_error_to_py)?;
        Ok(Self { inner: next })
    }

    #[getter]
    fn chain_id(&self) -> &str {
        &self.inner.chain_id
    }

    #[getter]
    fn epoch(&self) -> u64 {
        self.inner.epoch
    }

    #[getter]
    fn registry_hash_hex(&self) -> String {
        self.inner.registry_hash.to_hex()
    }

    #[getter]
    fn human_quorum_threshold(&self) -> u32 {
        self.inner.human_quorum_threshold
    }

    #[getter]
    fn trusted_rsi_pubkeys(&self) -> Vec<String> {
        self.inner.trusted_rsi_pubkeys.iter().cloned().collect()
    }

    #[getter]
    fn admitted_agent_ids(&self) -> Vec<String> {
        self.inner.admitted_agents.keys().cloned().collect()
    }

    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.inner)
            .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

#[pyclass(name = "ConvergenceBounds")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PyConvergenceBounds {
    inner: RustConvergenceBounds,
}

#[pymethods]
impl PyConvergenceBounds {
    #[new]
    #[pyo3(signature = (
        max_weight_norm_fp = 100 * FIXED_POINT_SCALE,
        max_loss_delta_fp = 100_000,
        min_entropy_fp = 0,
        max_entropy_fp = 100 * FIXED_POINT_SCALE,
    ))]
    fn new(
        max_weight_norm_fp: u64,
        max_loss_delta_fp: i64,
        min_entropy_fp: u64,
        max_entropy_fp: u64,
    ) -> PyResult<Self> {
        let inner = RustConvergenceBounds::try_new(
            max_weight_norm_fp,
            max_loss_delta_fp,
            min_entropy_fp,
            max_entropy_fp,
        )
        .map_err(ann_spec_error_to_py)?;
        Ok(Self { inner })
    }

    #[staticmethod]
    fn default_bounds() -> Self {
        Self {
            inner: RustConvergenceBounds::default(),
        }
    }

    #[staticmethod]
    fn default() -> Self {
        Self {
            inner: RustConvergenceBounds::default(),
        }
    }

    #[getter]
    fn max_weight_norm_fp(&self) -> u64 {
        self.inner.max_weight_norm_fp
    }

    #[getter]
    fn max_loss_delta_fp(&self) -> i64 {
        self.inner.max_loss_delta_fp
    }

    #[getter]
    fn min_entropy_fp(&self) -> u64 {
        self.inner.min_entropy_fp
    }

    #[getter]
    fn max_entropy_fp(&self) -> u64 {
        self.inner.max_entropy_fp
    }

    fn validate(&self) -> PyResult<()> {
        self.inner.validate().map_err(ann_spec_error_to_py)
    }

    fn validate_metrics(&self, metrics: &PyStepMetrics) -> PyResult<()> {
        self.inner
            .validate_metrics(&metrics.inner)
            .map_err(ann_spec_error_to_py)
    }

    fn validate_against_policy(&self, policy: &PyConvergenceBounds) -> PyResult<()> {
        self.inner
            .validate_against_policy(&policy.inner)
            .map_err(ann_spec_error_to_py)
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "ConvergenceBounds(max_weight_norm_fp={}, max_loss_delta_fp={}, min_entropy_fp={}, max_entropy_fp={})",
            self.inner.max_weight_norm_fp,
            self.inner.max_loss_delta_fp,
            self.inner.min_entropy_fp,
            self.inner.max_entropy_fp,
        )
    }
}

#[pyclass(name = "StepMetrics")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PyStepMetrics {
    inner: RustStepMetrics,
}

#[pymethods]
impl PyStepMetrics {
    #[new]
    fn new(weight_norm_fp: u64, loss_delta_fp: i64, entropy_fp: u64) -> Self {
        Self {
            inner: RustStepMetrics::new(weight_norm_fp, loss_delta_fp, entropy_fp),
        }
    }

    #[staticmethod]
    fn from_f64(weight_norm: f64, loss_delta: f64, entropy: f64) -> PyResult<Self> {
        let inner = RustStepMetrics::try_from_f64(weight_norm, loss_delta, entropy)
            .map_err(ann_spec_error_to_py)?;
        Ok(Self { inner })
    }

    #[getter]
    fn weight_norm_fp(&self) -> u64 {
        self.inner.weight_norm_fp
    }

    #[getter]
    fn loss_delta_fp(&self) -> i64 {
        self.inner.loss_delta_fp
    }

    #[getter]
    fn entropy_fp(&self) -> u64 {
        self.inner.entropy_fp
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "StepMetrics(weight_norm_fp={}, loss_delta_fp={}, entropy_fp={})",
            self.inner.weight_norm_fp, self.inner.loss_delta_fp, self.inner.entropy_fp
        )
    }
}

#[pyclass(name = "WindingAccumulatorState")]
#[derive(Clone, Debug)]
pub struct PyWindingAccumulatorState {
    inner: RustWindingAccumulatorState,
}

#[pymethods]
impl PyWindingAccumulatorState {
    #[new]
    #[pyo3(signature = (modulus, max_history = 1024, bounds = None))]
    fn new(
        modulus: u64,
        max_history: usize,
        bounds: Option<&PyConvergenceBounds>,
    ) -> PyResult<Self> {
        let rust_bounds = bounds.map(|b| b.inner).unwrap_or_default();
        let inner = RustWindingAccumulatorState::try_new(modulus, max_history, rust_bounds)
            .map_err(ann_spec_error_to_py)?;
        Ok(Self { inner })
    }

    #[getter]
    fn winding_index(&self) -> u64 {
        self.inner.winding_index()
    }

    #[getter]
    fn accumulator_hash<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.inner.accumulator_hash().0)
    }

    #[getter]
    fn accumulator_hash_hex(&self) -> String {
        self.inner.accumulator_hash().to_hex()
    }

    #[getter]
    fn quasi_periodic_modulus(&self) -> u64 {
        self.inner.quasi_periodic_modulus()
    }

    #[getter]
    fn max_history(&self) -> usize {
        self.inner.max_history()
    }

    #[getter]
    fn invariant_roots(&self) -> Vec<String> {
        self.inner
            .invariant_roots()
            .iter()
            .map(|d| d.to_hex())
            .collect()
    }

    #[getter]
    fn checkpoint_root_hex(&self) -> String {
        self.inner.checkpoint_root().to_hex()
    }

    #[getter]
    fn convergence_bounds(&self) -> PyConvergenceBounds {
        PyConvergenceBounds {
            inner: self.inner.convergence_bounds(),
        }
    }

    #[pyo3(signature = (state_delta, metrics = None))]
    fn wind_step(
        &mut self,
        state_delta: &[u8],
        metrics: Option<&PyStepMetrics>,
    ) -> PyResult<String> {
        let step_metrics = metrics
            .map(|m| m.inner)
            .unwrap_or_else(|| RustStepMetrics::new(0, 0, 0));
        let next = self
            .inner
            .wind_step(state_delta, &step_metrics)
            .map_err(ann_spec_error_to_py)?;
        Ok(next.to_hex())
    }

    #[pyo3(signature = (previous_hash_hex, delta, expected_hash_hex, step, metrics = None))]
    fn verify_state_transition(
        &self,
        previous_hash_hex: &str,
        delta: &[u8],
        expected_hash_hex: &str,
        step: u64,
        metrics: Option<&PyStepMetrics>,
    ) -> PyResult<bool> {
        let prev = parse_digest_hex("previous_hash", previous_hash_hex)?;
        let expected = parse_digest_hex("expected_hash", expected_hash_hex)?;
        let step_metrics = metrics
            .map(|m| m.inner)
            .unwrap_or_else(|| RustStepMetrics::new(0, 0, 0));
        Ok(self
            .inner
            .verify_state_transition(&prev, delta, &expected, step, &step_metrics)
            .is_ok())
    }

    fn validate(&self) -> PyResult<()> {
        self.inner.validate().map_err(ann_spec_error_to_py)
    }

    fn validate_with_policy(&self, policy: &PyConvergenceBounds) -> PyResult<()> {
        self.inner
            .validate_with_policy(&policy.inner)
            .map_err(ann_spec_error_to_py)
    }

    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string(&self.inner)
            .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))
    }

    #[staticmethod]
    fn from_json(payload: &str) -> PyResult<Self> {
        let inner: RustWindingAccumulatorState = serde_json::from_str(payload)
            .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
        Ok(Self { inner })
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

/// Verify a signed `GovernanceRegistry` JSON snapshot (genesis or monotonic successor).
#[pyfunction]
#[pyo3(signature = (snapshot_json, previous_registry = None))]
fn verify_governance_registry_json(
    snapshot_json: &str,
    previous_registry: Option<&PyGovernanceRegistry>,
) -> PyResult<PyGovernanceRegistry> {
    match previous_registry {
        Some(prev) => prev.verify_successor_json(snapshot_json),
        None => PyGovernanceRegistry::from_verified_json(snapshot_json),
    }
}

/// Verify a canonical `arkhe.rsi.step_delta.v2` JSON bundle using Rust `arkhe-ann-spec`
/// anchored to a verified `GovernanceRegistry` (or explicit non-empty `trusted_pubkeys`).
///
/// Fails closed if no trust anchor is supplied. Returns the verified
/// `final_accumulator_hash` hex string on success, or raises `AnnVerificationError` /
/// `ConvergenceViolationError` on failure.
#[pyfunction]
#[pyo3(signature = (
    bundle_json,
    *,
    registry = None,
    registry_json = None,
    policy_ceiling = None,
    max_grad_norm_fp = DEFAULT_MAX_GRAD_NORM_FP,
    trusted_pubkeys = None,
))]
fn verify_rsi_evidence_bundle_json(
    bundle_json: &str,
    registry: Option<&PyGovernanceRegistry>,
    registry_json: Option<&str>,
    policy_ceiling: Option<PyConvergenceBounds>,
    max_grad_norm_fp: u64,
    trusted_pubkeys: Option<Vec<String>>,
) -> PyResult<String> {
    let bundle: RsiEvidenceBundle = serde_json::from_str(bundle_json)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    let ceiling = policy_ceiling.map(|b| b.inner).unwrap_or_default();

    let acc = if let Some(reg) = registry {
        let anchor = reg
            .inner
            .to_rsi_trust_anchor()
            .map_err(registry_error_to_py)?;
        rust_verify_rsi_evidence_bundle_with_policy(
            &bundle,
            ceiling,
            max_grad_norm_fp,
            RsiTrustAnchor::VerifiedRegistry(&anchor),
        )
        .map_err(rsi_evidence_error_to_py)?
    } else if let Some(raw_reg) = registry_json {
        let verified = PyGovernanceRegistry::from_verified_json(raw_reg)?;
        let anchor = verified
            .inner
            .to_rsi_trust_anchor()
            .map_err(registry_error_to_py)?;
        rust_verify_rsi_evidence_bundle_with_policy(
            &bundle,
            ceiling,
            max_grad_norm_fp,
            RsiTrustAnchor::VerifiedRegistry(&anchor),
        )
        .map_err(rsi_evidence_error_to_py)?
    } else if let Some(keys) = trusted_pubkeys {
        rust_verify_rsi_evidence_bundle_with_policy(
            &bundle,
            ceiling,
            max_grad_norm_fp,
            RsiTrustAnchor::PubkeyAllowlist(&keys),
        )
        .map_err(rsi_evidence_error_to_py)?
    } else {
        return Err(AnnVerificationError::new_err(
            "[UnsignedOrUnboundTelemetry] missing_trust_anchor: forneça registry, registry_json ou trusted_pubkeys",
        ));
    };

    Ok(acc.accumulator_hash().to_hex())
}

#[pyfunction]
#[pyo3(signature = (bundle_json, registry, bounds = None))]
fn verify_rsi_evidence_bundle_with_bounds(
    bundle_json: &str,
    registry: &PyGovernanceRegistry,
    bounds: Option<&PyConvergenceBounds>,
) -> PyResult<PyWindingAccumulatorState> {
    let bundle: RsiEvidenceBundle = serde_json::from_str(bundle_json)
        .map_err(|e| AnnVerificationError::new_err(format!("[Serialization] {e}")))?;
    let rust_bounds = bounds.map(|b| b.inner).unwrap_or_default();
    let anchor = registry
        .inner
        .to_rsi_trust_anchor()
        .map_err(registry_error_to_py)?;
    let state = rust_verify_rsi_evidence_bundle_with_bounds(
        &bundle,
        &rust_bounds,
        RsiTrustAnchor::VerifiedRegistry(&anchor),
    )
    .map_err(rsi_evidence_error_to_py)?;
    Ok(PyWindingAccumulatorState { inner: state })
}

#[pyfunction]
fn verify_rsi_evidence_bundle(
    bundle_json: &str,
    registry: &PyGovernanceRegistry,
) -> PyResult<PyWindingAccumulatorState> {
    verify_rsi_evidence_bundle_with_bounds(bundle_json, registry, None)
}

#[pymodule]
fn arkhe_ann_py(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("SCHEMA_VERSION", RSI_STEP_DELTA_SCHEMA_VERSION)?;
    m.add(
        "RSI_STEP_DELTA_SCHEMA_VERSION",
        RSI_STEP_DELTA_SCHEMA_VERSION,
    )?;
    m.add("FIXED_POINT_SCALE", FIXED_POINT_SCALE)?;
    m.add("DEFAULT_MAX_GRAD_NORM_FP", DEFAULT_MAX_GRAD_NORM_FP)?;
    m.add(
        "AnnVerificationError",
        py.get_type::<AnnVerificationError>(),
    )?;
    m.add(
        "ConvergenceViolationError",
        py.get_type::<ConvergenceViolationError>(),
    )?;
    m.add_class::<PyConvergenceBounds>()?;
    m.add_class::<PyStepMetrics>()?;
    m.add_class::<PyWindingAccumulatorState>()?;
    m.add_class::<PyGovernanceRegistry>()?;
    m.add_function(wrap_pyfunction!(verify_governance_registry_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_bundle_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_bundle_with_bounds, m)?)?;
    m.add_function(wrap_pyfunction!(verify_rsi_evidence_bundle, m)?)?;
    Ok(())
}
