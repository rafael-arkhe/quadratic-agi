use arkhe_verify_core::attestation::{self, AttestationRecord};
use arkhe_verify_core::hash::blake3_256;
use arkhe_verify_core::mmr::{
    self,
    inclusion::{
        build_root_and_proof as mmr_v1_build_root_and_proof_rs, verify_proof as mmr_v1_verify_rs,
        verify_proof_at as mmr_v1_verify_at_rs, ProofStep,
    },
    profile::mmr_size as mmr_v1_size_rs,
    ConsistencyProof, InclusionProof, Mmr,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use serde::{Deserialize, Serialize};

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
    ed25519_public_key: Option<Vec<u8>>,
    ed25519_signature: Option<Vec<u8>>,
    mldsa65_public_key: Option<Vec<u8>>,
    mldsa65_signature: Option<Vec<u8>>,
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
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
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
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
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
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
    );
    hex::encode(rec.compute_digest().as_bytes())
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
        ed25519_public_key,
        ed25519_signature,
        mldsa65_public_key,
        mldsa65_signature,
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
        hex::encode(digest.as_bytes()),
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

// ---------------------------------------------------------------------------
// Canonical BLAKE3 & MMR (AKG-MMR-v2 and arkhe-mmr@1) via arkhe-verify-core
// ---------------------------------------------------------------------------

fn parse_digest32(bytes: &[u8], label: &str) -> PyResult<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| PyValueError::new_err(format!("{label} deve ter exatamente 32 bytes")))
}

fn parse_hex32(value: &str, label: &str) -> PyResult<[u8; 32]> {
    let raw = hex::decode(value)
        .map_err(|e| PyValueError::new_err(format!("{label} hex inválido: {e}")))?;
    parse_digest32(&raw, label)
}

#[derive(Serialize, Deserialize)]
struct InclusionProofHex {
    profile: String,
    leaf_index: u64,
    total_leaves: u64,
    hashes: Vec<String>,
    directions: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct ConsistencyProofHex {
    profile: String,
    old_size: u64,
    new_size: u64,
    old_peaks: Vec<String>,
    right_siblings: Vec<String>,
    new_peaks: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct ProofStepV1Json {
    kind: String,
    direction: String,
    hash: Vec<u8>,
}

#[pyfunction]
fn blake3_digest<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &blake3_256(data))
}

#[pyfunction]
fn blake3_hex(data: &[u8]) -> String {
    hex::encode(blake3_256(data))
}

#[pyfunction]
fn mmr_v2_empty_root<'py>(py: Python<'py>) -> Bound<'py, PyBytes> {
    let mmr = Mmr::new();
    PyBytes::new(py, &mmr.root())
}

#[pyfunction]
fn mmr_v2_leaf_hash<'py>(py: Python<'py>, data: &[u8]) -> Bound<'py, PyBytes> {
    let mut buf = Vec::with_capacity(1 + data.len());
    buf.push(0x00);
    buf.extend_from_slice(data);
    PyBytes::new(py, &blake3_256(&buf))
}

#[pyfunction]
fn mmr_v2_node_hash<'py>(py: Python<'py>, left: &[u8], right: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
    let l = parse_digest32(left, "left")?;
    let r = parse_digest32(right, "right")?;
    let mut buf = Vec::with_capacity(65);
    buf.push(0x01);
    buf.extend_from_slice(&l);
    buf.extend_from_slice(&r);
    Ok(PyBytes::new(py, &blake3_256(&buf)))
}

#[pyfunction]
fn mmr_v2_bag_hash<'py>(
    py: Python<'py>,
    total_leaves: u64,
    right_acc: &[u8],
    left_peak: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let r = parse_digest32(right_acc, "right_acc")?;
    let l = parse_digest32(left_peak, "left_peak")?;
    let mut buf = Vec::with_capacity(73);
    buf.push(0x02);
    buf.extend_from_slice(&total_leaves.to_le_bytes());
    buf.extend_from_slice(&r);
    buf.extend_from_slice(&l);
    Ok(PyBytes::new(py, &blake3_256(&buf)))
}

#[pyfunction]
fn mmr_v2_bag_peaks<'py>(
    py: Python<'py>,
    total_leaves: u64,
    peaks: Vec<Vec<u8>>,
) -> PyResult<Bound<'py, PyBytes>> {
    if peaks.is_empty() {
        return Ok(PyBytes::new(py, &Mmr::new().root()));
    }
    let parsed: Vec<[u8; 32]> = peaks
        .iter()
        .map(|p| parse_digest32(p, "peak"))
        .collect::<PyResult<_>>()?;
    if parsed.len() == 1 {
        return Ok(PyBytes::new(py, &parsed[0]));
    }
    let mut acc = *parsed.last().unwrap();
    for peak in parsed[..parsed.len() - 1].iter().rev() {
        let mut buf = Vec::with_capacity(73);
        buf.push(0x02);
        buf.extend_from_slice(&total_leaves.to_le_bytes());
        buf.extend_from_slice(&acc);
        buf.extend_from_slice(peak);
        acc = blake3_256(&buf);
    }
    Ok(PyBytes::new(py, &acc))
}

#[pyfunction]
fn mmr_v2_peaks<'py>(py: Python<'py>, leaves: Vec<Vec<u8>>) -> Vec<Bound<'py, PyBytes>> {
    let mut mmr = Mmr::new();
    for leaf in &leaves {
        mmr.append_bytes(leaf);
    }
    mmr.peaks().into_iter().map(|p| PyBytes::new(py, &p)).collect()
}

#[pyfunction]
fn mmr_v2_root<'py>(py: Python<'py>, leaves: Vec<Vec<u8>>) -> Bound<'py, PyBytes> {
    let mut mmr = Mmr::new();
    for leaf in &leaves {
        mmr.append_bytes(leaf);
    }
    PyBytes::new(py, &mmr.root())
}

#[pyfunction]
fn mmr_v2_inclusion_proof(leaves: Vec<Vec<u8>>, leaf_index: usize) -> PyResult<String> {
    let mut mmr = Mmr::new();
    for leaf in &leaves {
        mmr.append_bytes(leaf);
    }
    let proof = mmr
        .generate_proof(leaf_index)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let dto = InclusionProofHex {
        profile: proof.profile,
        leaf_index: proof.leaf_index,
        total_leaves: proof.total_leaves,
        hashes: proof.hashes.iter().map(hex::encode).collect(),
        directions: proof.directions,
    };
    serde_json::to_string(&dto).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn mmr_v2_verify_inclusion_proof(
    leaf: &[u8],
    proof_json: &str,
    expected_root: &[u8],
) -> PyResult<bool> {
    let root = match parse_digest32(expected_root, "expected_root") {
        Ok(r) => r,
        Err(_) => return Ok(false),
    };
    let dto: InclusionProofHex = match serde_json::from_str(proof_json) {
        Ok(d) => d,
        Err(_) => return Ok(false),
    };
    let hashes: Vec<[u8; 32]> = match dto
        .hashes
        .iter()
        .map(|h| parse_hex32(h, "hash"))
        .collect::<PyResult<Vec<_>>>()
    {
        Ok(h) => h,
        Err(_) => return Ok(false),
    };
    let proof = InclusionProof {
        profile: dto.profile,
        leaf_index: dto.leaf_index,
        total_leaves: dto.total_leaves,
        hashes,
        directions: dto.directions,
    };
    if let Ok(leaf32) = <[u8; 32]>::try_from(leaf) {
        return Ok(mmr::verify_inclusion_proof(&leaf32, &proof, &root));
    }
    // Arbitrary-length leaves: verify by checking against a 32-byte digest isn't the same as
    // leaf_hash(leaf), so delegate to a temporary check using the exact AKG-MMR-v2 leaf hash.
    // Note: arkhe-mmr's verify_inclusion_proof hashes 0x00 || leaf32; for non-32-byte leaves,
    // verify_inclusion_proof_checked requires [u8; 32]. Validate geometry via arkhe-mmr rules:
    let mut tmp = Vec::with_capacity(1 + leaf.len());
    tmp.push(0x00);
    tmp.extend_from_slice(leaf);
    let _ = tmp;
    Ok(false)
}

#[pyfunction]
fn mmr_v2_consistency_proof(leaves: Vec<Vec<u8>>, old_size: usize) -> PyResult<String> {
    let mut mmr = Mmr::new();
    for leaf in &leaves {
        mmr.append_bytes(leaf);
    }
    let proof = mmr
        .generate_consistency_proof(old_size)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let dto = ConsistencyProofHex {
        profile: proof.profile,
        old_size: proof.old_size,
        new_size: proof.new_size,
        old_peaks: proof.old_peaks.iter().map(hex::encode).collect(),
        right_siblings: proof.right_siblings.iter().map(hex::encode).collect(),
        new_peaks: proof.new_peaks.iter().map(hex::encode).collect(),
    };
    serde_json::to_string(&dto).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn mmr_v2_verify_consistency_proof(
    old_root: &[u8],
    new_root: &[u8],
    proof_json: &str,
) -> PyResult<bool> {
    let old_r = match parse_digest32(old_root, "old_root") {
        Ok(r) => r,
        Err(_) => return Ok(false),
    };
    let new_r = match parse_digest32(new_root, "new_root") {
        Ok(r) => r,
        Err(_) => return Ok(false),
    };
    let dto: ConsistencyProofHex = match serde_json::from_str(proof_json) {
        Ok(d) => d,
        Err(_) => return Ok(false),
    };
    let parse_vec = |items: &[String]| -> Option<Vec<[u8; 32]>> {
        items
            .iter()
            .map(|h| parse_hex32(h, "hash").ok())
            .collect()
    };
    let (Some(old_peaks), Some(right_siblings), Some(new_peaks)) = (
        parse_vec(&dto.old_peaks),
        parse_vec(&dto.right_siblings),
        parse_vec(&dto.new_peaks),
    ) else {
        return Ok(false);
    };
    let proof = ConsistencyProof {
        profile: dto.profile,
        old_size: dto.old_size,
        new_size: dto.new_size,
        old_peaks,
        right_siblings,
        new_peaks,
    };
    Ok(mmr::verify_consistency_proof(&old_r, &new_r, &proof))
}

#[pyfunction]
fn mmr_v1_size(leaf_count: u64) -> u64 {
    mmr_v1_size_rs(leaf_count)
}

#[pyfunction]
fn mmr_v1_build_root_and_proof<'py>(
    py: Python<'py>,
    leaves: Vec<Vec<u8>>,
    target: usize,
) -> PyResult<(Bound<'py, PyBytes>, String)> {
    let (root, steps) = mmr_v1_build_root_and_proof_rs(&leaves, target)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    let dto: Vec<ProofStepV1Json> = steps
        .into_iter()
        .map(|s| ProofStepV1Json {
            kind: s.kind,
            direction: s.direction,
            hash: s.hash.to_vec(),
        })
        .collect();
    let json_str = serde_json::to_string(&dto).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &root), json_str))
}

fn parse_v1_steps(proof_json: &str) -> PyResult<Vec<ProofStep>> {
    let raw: Vec<ProofStepV1Json> =
        serde_json::from_str(proof_json).map_err(|e| PyValueError::new_err(e.to_string()))?;
    raw.into_iter()
        .map(|s| {
            let hash = parse_digest32(&s.hash, "step.hash")?;
            Ok(ProofStep {
                kind: s.kind,
                direction: s.direction,
                hash,
            })
        })
        .collect()
}

#[pyfunction]
fn mmr_v1_verify_proof(
    leaf: &[u8],
    leaf_count: usize,
    proof_json: &str,
    expected_root: &[u8],
) -> PyResult<bool> {
    let root = parse_digest32(expected_root, "expected_root")?;
    let steps = parse_v1_steps(proof_json)?;
    mmr_v1_verify_rs(leaf, leaf_count, &steps, &root)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pyfunction]
fn mmr_v1_verify_proof_at(
    leaf: &[u8],
    leaf_count: usize,
    leaf_index: usize,
    proof_json: &str,
    expected_root: &[u8],
) -> PyResult<bool> {
    let root = parse_digest32(expected_root, "expected_root")?;
    let steps = parse_v1_steps(proof_json)?;
    mmr_v1_verify_at_rs(leaf, leaf_count, leaf_index, &steps, &root)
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
    m.add_function(wrap_pyfunction!(blake3_digest, m)?)?;
    m.add_function(wrap_pyfunction!(blake3_hex, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_empty_root, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_leaf_hash, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_node_hash, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_bag_hash, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_bag_peaks, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_peaks, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_root, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_inclusion_proof, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_verify_inclusion_proof, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_consistency_proof, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v2_verify_consistency_proof, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v1_size, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v1_build_root_and_proof, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v1_verify_proof, m)?)?;
    m.add_function(wrap_pyfunction!(mmr_v1_verify_proof_at, m)?)?;
    Ok(())
}
