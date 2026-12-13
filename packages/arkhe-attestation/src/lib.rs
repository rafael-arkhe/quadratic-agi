use arkhe_core::canonical::{decode_canonical, Cbor};
use arkhe_verify_core::attestation::{self, AttestationRecord};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde::Serialize;

#[derive(Serialize)]
struct HybridAttestationRecord {
    #[serde(flatten)]
    base: AttestationRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ed25519_signature: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa65_public_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mldsa65_signature: Option<Vec<u8>>,
}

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
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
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
        signature_algorithm,
        signer_public_key,
        signature,
        ed25519_public_key: None,
        ed25519_signature: None,
        mldsa65_public_key: None,
        mldsa65_signature: None,
    }
}

#[pyfunction]
#[pyo3(signature = (
    name,
    item_count,
    falsifier_count,
    status,
    artifact_hash,
    tree_commit,
    counterexamples_executed=0,
    counterexamples_survived=0,
    counterexamples_equivalent=0,
    record_hash=None,
    signature_algorithm=None,
    signer_public_key=None,
    signature=None,
    ed25519_public_key=None,
    ed25519_signature=None,
    mldsa65_public_key=None,
    mldsa65_signature=None
))]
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
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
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
        signature_algorithm,
        signer_public_key,
        signature,
    );
    let base_cbor = rec.to_canonical_cbor();
    if ed25519_public_key.is_none()
        && ed25519_signature.is_none()
        && mldsa65_public_key.is_none()
        && mldsa65_signature.is_none()
    {
        return PyBytes::new(py, &base_cbor);
    }

    let Cbor::Map(mut pairs) = decode_canonical(&base_cbor)
        .expect("canonical CBOR produzido por AttestationRecord deve decodificar")
    else {
        unreachable!("AttestationRecord sempre codifica como Cbor::Map");
    };
    if let Some(pk) = ed25519_public_key {
        pairs.push(("ed25519_public_key".into(), Cbor::Bytes(pk)));
    }
    if let Some(sig) = ed25519_signature {
        pairs.push(("ed25519_signature".into(), Cbor::Bytes(sig)));
    }
    if let Some(pk) = mldsa65_public_key {
        pairs.push(("mldsa65_public_key".into(), Cbor::Bytes(pk)));
    }
    if let Some(sig) = mldsa65_signature {
        pairs.push(("mldsa65_signature".into(), Cbor::Bytes(sig)));
    }
    PyBytes::new(py, &Cbor::Map(pairs).encode())
}

#[pyfunction]
fn decode_attestation_cbor(data: &[u8]) -> PyResult<String> {
    let decoded = decode_canonical(data).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let Cbor::Map(pairs) = decoded else {
        return Err(PyValueError::new_err(
            "expected CBOR map for AttestationRecord",
        ));
    };

    let mut base_pairs = Vec::with_capacity(pairs.len());
    let mut ed25519_public_key: Option<Vec<u8>> = None;
    let mut ed25519_signature: Option<Vec<u8>> = None;
    let mut mldsa65_public_key: Option<Vec<u8>> = None;
    let mut mldsa65_signature: Option<Vec<u8>> = None;
    let mut has_hybrid_fields = false;

    for (k, v) in pairs {
        match k.as_str() {
            "ed25519_public_key" => match v {
                Cbor::Bytes(b) => {
                    ed25519_public_key = Some(b);
                    has_hybrid_fields = true;
                }
                _ => {
                    return Err(PyValueError::new_err(
                        "invalid type for field: ed25519_public_key",
                    ))
                }
            },
            "ed25519_signature" => match v {
                Cbor::Bytes(b) => {
                    ed25519_signature = Some(b);
                    has_hybrid_fields = true;
                }
                _ => {
                    return Err(PyValueError::new_err(
                        "invalid type for field: ed25519_signature",
                    ))
                }
            },
            "mldsa65_public_key" => match v {
                Cbor::Bytes(b) => {
                    mldsa65_public_key = Some(b);
                    has_hybrid_fields = true;
                }
                _ => {
                    return Err(PyValueError::new_err(
                        "invalid type for field: mldsa65_public_key",
                    ))
                }
            },
            "mldsa65_signature" => match v {
                Cbor::Bytes(b) => {
                    mldsa65_signature = Some(b);
                    has_hybrid_fields = true;
                }
                _ => {
                    return Err(PyValueError::new_err(
                        "invalid type for field: mldsa65_signature",
                    ))
                }
            },
            _ => base_pairs.push((k, v)),
        }
    }

    let base = if has_hybrid_fields {
        let base_cbor = Cbor::Map(base_pairs).encode();
        AttestationRecord::from_canonical_cbor(&base_cbor)
            .map_err(|e| PyValueError::new_err(e.to_string()))?
    } else {
        AttestationRecord::from_canonical_cbor(data)
            .map_err(|e| PyValueError::new_err(e.to_string()))?
    };

    let full = HybridAttestationRecord {
        base,
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    };
    serde_json::to_string(&full).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (
    name,
    item_count,
    falsifier_count,
    status,
    artifact_hash,
    tree_commit,
    counterexamples_executed=0,
    counterexamples_survived=0,
    counterexamples_equivalent=0,
    record_hash=None,
    signature_algorithm=None,
    signer_public_key=None,
    signature=None,
    ed25519_public_key=None,
    ed25519_signature=None,
    mldsa65_public_key=None,
    mldsa65_signature=None
))]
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
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
) -> String {
    let _ = (
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    );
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
        signature_algorithm,
        signer_public_key,
        signature,
    );
    hex::encode(rec.compute_digest().0)
}

#[pyfunction]
#[pyo3(signature = (
    name,
    item_count,
    falsifier_count,
    status,
    artifact_hash,
    tree_commit,
    counterexamples_executed=0,
    counterexamples_survived=0,
    counterexamples_equivalent=0,
    record_hash=None,
    signature_algorithm=None,
    signer_public_key=None,
    signature=None,
    ed25519_public_key=None,
    ed25519_signature=None,
    mldsa65_public_key=None,
    mldsa65_signature=None
))]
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
    signature_algorithm: Option<String>,
    signer_public_key: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
) -> Bound<'py, PyBytes> {
    let _ = (
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    );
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
        signature_algorithm,
        signer_public_key,
        signature,
    );
    PyBytes::new(py, &rec.signing_message())
}

#[pyfunction]
fn generate_ed25519_keypair<'py>(
    py: Python<'py>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (pk, sk) = attestation::generate_ed25519_keypair()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk)))
}

#[pyfunction]
fn derive_ed25519_public_key<'py>(
    py: Python<'py>,
    secret_key: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let pk = attestation::derive_ed25519_public_key(secret_key)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &pk))
}

#[pyfunction]
fn sign_ed25519<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = attestation::sign_ed25519(secret_key, message)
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
    attestation::verify_ed25519(public_key, message, signature, &trusted_keys)
}

#[pyfunction]
fn generate_mldsa65_keypair<'py>(
    py: Python<'py>,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let (pk, sk) = attestation::generate_mldsa65_keypair()
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &pk), PyBytes::new(py, &sk)))
}

#[pyfunction]
fn sign_mldsa65<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    message: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let sig = attestation::sign_mldsa65(secret_key, message)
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
    attestation::verify_mldsa65(public_key, message, signature, &trusted_keys)
}

#[pyfunction]
fn canonicalize_rfc0002_object<'py>(
    py: Python<'py>,
    object_type: &str,
    json_str: &str,
) -> PyResult<(Bound<'py, PyBytes>, String, Bound<'py, PyBytes>)> {
    let parsed: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let (cbor, digest, sig_msg) = attestation::canonicalize_rfc0002_object(object_type, &parsed)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((
        PyBytes::new(py, &cbor),
        hex::encode(digest.0),
        PyBytes::new(py, &sig_msg),
    ))
}

#[pyfunction]
#[pyo3(signature = (case_json, trusted_keys=None))]
fn evaluate_rfc0002_conformance(
    case_json: &str,
    trusted_keys: Option<Vec<Vec<u8>>>,
) -> PyResult<String> {
    let parsed: serde_json::Value =
        serde_json::from_str(case_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let keys = trusted_keys.unwrap_or_default();
    attestation::evaluate_rfc0002_conformance(&parsed, &keys)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(encode_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(decode_attestation_cbor, m)?)?;
    m.add_function(wrap_pyfunction!(attestation_digest, m)?)?;
    m.add_function(wrap_pyfunction!(attestation_signing_message, m)?)?;
    m.add_function(wrap_pyfunction!(generate_ed25519_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(derive_ed25519_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(sign_ed25519, m)?)?;
    m.add_function(wrap_pyfunction!(verify_ed25519, m)?)?;
    m.add_function(wrap_pyfunction!(generate_mldsa65_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(sign_mldsa65, m)?)?;
    m.add_function(wrap_pyfunction!(verify_mldsa65, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize_rfc0002_object, m)?)?;
    m.add_function(wrap_pyfunction!(evaluate_rfc0002_conformance, m)?)?;
    Ok(())
}
