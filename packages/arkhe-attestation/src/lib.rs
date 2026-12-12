use std::collections::BTreeMap;

use arkhe_core::canonical::{self, CborValue};
use arkhe_core::evidence::{self, AttestationRecord};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

#[allow(clippy::too_many_arguments)]
fn build_record(
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
) -> AttestationRecord {
    AttestationRecord {
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
    }
}

#[pyfunction]
#[pyo3(signature = (name, item_count, falsifier_count, status, artifact_hash, tree_commit, counterexamples_executed=0, counterexamples_survived=0, counterexamples_equivalent=0, record_hash=None))]
#[allow(clippy::too_many_arguments)]
fn encode_attestation_cbor<'py>(
    py: Python<'py>,
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
) -> Bound<'py, PyBytes> {
    let rec = build_record(
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
    );
    PyBytes::new(py, &rec.to_canonical_cbor())
}

#[pyfunction]
fn decode_attestation_cbor(data: &[u8]) -> PyResult<String> {
    let rec = AttestationRecord::from_canonical_cbor(data)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    serde_json::to_string(&rec).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (name, item_count, falsifier_count, status, artifact_hash, tree_commit, counterexamples_executed=0, counterexamples_survived=0, counterexamples_equivalent=0, record_hash=None))]
#[allow(clippy::too_many_arguments)]
fn attestation_digest(
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
) -> String {
    let rec = build_record(
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
    );
    hex::encode(rec.compute_digest())
}

#[pyfunction]
#[pyo3(signature = (name, item_count, falsifier_count, status, artifact_hash, tree_commit, counterexamples_executed=0, counterexamples_survived=0, counterexamples_equivalent=0, record_hash=None))]
#[allow(clippy::too_many_arguments)]
fn attestation_signing_message<'py>(
    py: Python<'py>,
    name: String,
    item_count: u64,
    falsifier_count: u64,
    status: String,
    artifact_hash: String,
    tree_commit: String,
    counterexamples_executed: u64,
    counterexamples_survived: u64,
    counterexamples_equivalent: u64,
    record_hash: Option<String>,
) -> Bound<'py, PyBytes> {
    let rec = build_record(
        name,
        item_count,
        falsifier_count,
        status,
        artifact_hash,
        tree_commit,
        counterexamples_executed,
        counterexamples_survived,
        counterexamples_equivalent,
        record_hash,
    );
    PyBytes::new(py, &rec.signing_message())
}

#[pyfunction]
fn generate_ed25519_keypair<'py>(py: Python<'py>) -> (Bound<'py, PyBytes>, Bound<'py, PyBytes>) {
    let (pk, sk) = evidence::generate_ed25519_keypair();
    (PyBytes::new(py, &pk), PyBytes::new(py, &sk))
}

#[pyfunction]
fn sign_ed25519<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = evidence::sign_ed25519(secret_key, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(signature = (public_key, message, signature, trusted_keys))]
fn verify_ed25519(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: Vec<Vec<u8>>,
) -> bool {
    evidence::verify_ed25519_pinned(public_key, message, signature, &trusted_keys)
}

#[pyfunction]
fn generate_mldsa65_keypair<'py>(
    py: Python<'py>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (pk, sk) =
        evidence::generate_mldsa65_keypair().map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk)))
}

#[pyfunction]
fn sign_mldsa65<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = evidence::sign_mldsa65(secret_key, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &sig))
}

#[pyfunction]
#[pyo3(signature = (public_key, message, signature, trusted_keys))]
fn verify_mldsa65(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    trusted_keys: Vec<Vec<u8>>,
) -> bool {
    evidence::verify_mldsa65_pinned(public_key, message, signature, &trusted_keys)
}

#[pyfunction]
fn encode_signed_attestation_cbor<'py>(
    py: Python<'py>,
    attestation_cbor: &[u8],
    digest_blake3: String,
    signature_algorithm: String,
    signer_public_key: &[u8],
    signature: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    // Validate embedded attestation CBOR before wrapping in the signed envelope.
    let rec = AttestationRecord::from_canonical_cbor(attestation_cbor)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let mut map = BTreeMap::new();
    map.insert(
        CborValue::Text("attestation".into()),
        CborValue::Bytes(rec.to_canonical_cbor()),
    );
    map.insert(
        CborValue::Text("digest_blake3".into()),
        CborValue::Text(digest_blake3),
    );
    map.insert(
        CborValue::Text("signature_algorithm".into()),
        CborValue::Text(signature_algorithm),
    );
    map.insert(
        CborValue::Text("signer_public_key".into()),
        CborValue::Bytes(signer_public_key.to_vec()),
    );
    map.insert(
        CborValue::Text("signature".into()),
        CborValue::Bytes(signature.to_vec()),
    );
    let encoded = canonical::encode(&CborValue::Map(map))
        .map_err(|e| PyValueError::new_err(format!("canonical CBOR encode error: {:?}", e)))?;
    Ok(PyBytes::new(py, &encoded))
}

#[pyfunction]
#[allow(clippy::type_complexity)]
fn decode_signed_attestation_cbor<'py>(
    py: Python<'py>,
    data: &[u8],
) -> PyResult<(
    String,
    String,
    String,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
)> {
    let val = canonical::decode(data)
        .map_err(|e| PyValueError::new_err(format!("canonical CBOR decode error: {:?}", e)))?;
    let CborValue::Map(map) = val else {
        return Err(PyValueError::new_err(
            "signed attestation root must be a CBOR map",
        ));
    };
    if map.len() != 5 {
        return Err(PyValueError::new_err(format!(
            "signed attestation must have exactly 5 fields, got {}",
            map.len()
        )));
    }
    let get_text = |key: &str| -> PyResult<String> {
        match map.get(&CborValue::Text(key.into())) {
            Some(CborValue::Text(s)) => Ok(s.clone()),
            Some(_) => Err(PyValueError::new_err(format!(
                "invalid type for field: {}",
                key
            ))),
            None => Err(PyValueError::new_err(format!(
                "missing required field: {}",
                key
            ))),
        }
    };
    let get_bytes = |key: &str| -> PyResult<Vec<u8>> {
        match map.get(&CborValue::Text(key.into())) {
            Some(CborValue::Bytes(b)) => Ok(b.clone()),
            Some(_) => Err(PyValueError::new_err(format!(
                "invalid type for field: {}",
                key
            ))),
            None => Err(PyValueError::new_err(format!(
                "missing required field: {}",
                key
            ))),
        }
    };

    let att_cbor = get_bytes("attestation")?;
    let rec = AttestationRecord::from_canonical_cbor(&att_cbor)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let att_json = serde_json::to_string(&rec).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let digest_blake3 = get_text("digest_blake3")?;
    let signature_algorithm = get_text("signature_algorithm")?;
    let signer_public_key = get_bytes("signer_public_key")?;
    let signature = get_bytes("signature")?;

    Ok((
        att_json,
        digest_blake3,
        signature_algorithm,
        PyBytes::new(py, &signer_public_key),
        PyBytes::new(py, &signature),
    ))
}

#[pyfunction]
fn canonicalize_rfc0002_object<'py>(
    py: Python<'py>,
    object_type: &str,
    json_str: &str,
) -> PyResult<(Bound<'py, PyBytes>, String, Bound<'py, PyBytes>)> {
    let parsed: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let (cbor, digest, sig_msg) = evidence::canonicalize_rfc0002_object(object_type, &parsed)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((
        PyBytes::new(py, &cbor),
        hex::encode(digest),
        PyBytes::new(py, &sig_msg),
    ))
}

#[pyfunction]
fn evaluate_rfc0002_conformance(case_json: &str) -> PyResult<String> {
    let parsed: serde_json::Value =
        serde_json::from_str(case_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    evidence::evaluate_rfc0002_conformance(&parsed)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(encode_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(decode_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(attestation_digest, m)?)?;
    m.add_function(wrap_pyfunction!(attestation_signing_message, m)?)?;
    m.add_function(wrap_pyfunction!(generate_ed25519_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(sign_ed25519, m)?)?;
    m.add_function(wrap_pyfunction!(verify_ed25519, m)?)?;
    m.add_function(wrap_pyfunction!(generate_mldsa65_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(sign_mldsa65, m)?)?;
    m.add_function(wrap_pyfunction!(verify_mldsa65, m)?)?;
    m.add_function(wrap_pyfunction!(encode_signed_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(decode_signed_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize_rfc0002_object, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_rfc0002_conformance, m)?)?;
    Ok(())
}
