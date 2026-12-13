//! Testes de conformidade dos vetores federados por domínio em `tests/vectors/`.
//!
//! Valida:
//! 1. Integridade SHA-256 de todos os manifestos listados em `tests/vectors/index.json`.
//! 2. Presença obrigatória de `fips204_context_hex` em todos os vetores ML-DSA-65.
//! 3. Verificação criptográfica FIPS 204 (ML-DSA-65) positiva e negativa para
//!    `afir_mldsa65_v1.json` e `rfc0002_conformance_v1.json`.
//! 4. Invariantes de política de colateral TEE (`verify_async` vs `verify_async_strict`)
//!    em `tee_collateral_v1.json`.

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("raiz do repositório quadratic-agi")
}

#[derive(Deserialize)]
struct IndexManifestEntry {
    domain: String,
    path: String,
    vector_count: usize,
    sha256: String,
}

#[derive(Deserialize)]
struct LegacyGoldenEntry {
    path: String,
    sha256: String,
}

#[derive(Deserialize)]
struct VectorIndex {
    schema_version: u32,
    legacy_golden_vectors: LegacyGoldenEntry,
    manifests: Vec<IndexManifestEntry>,
}

#[derive(Deserialize)]
struct MlDsa65Vector {
    id: String,
    algorithm: String,
    fips204_context_hex: String,
    message_hex: String,
    payload_blake3_hex: String,
    public_key_hex: String,
    signature_hex: String,
    expected_valid: bool,
}

#[derive(Deserialize)]
struct MlDsa65Manifest {
    domain: String,
    vectors: Vec<MlDsa65Vector>,
}

#[derive(Deserialize)]
struct TeeVector {
    id: String,
    collateral_validity: Option<String>,
    degraded: bool,
    expected_verify_async: String,
    expected_verify_async_strict: String,
}

#[derive(Deserialize)]
struct TeeManifest {
    domain: String,
    vectors: Vec<TeeVector>,
}

fn sha256_file_hex(path: &Path) -> String {
    let bytes = fs::read(path).expect("leitura de arquivo");
    hex::encode(Sha256::digest(&bytes))
}

fn verify_mldsa65_manifest(path: &Path) {
    let raw = fs::read_to_string(path).expect("leitura de manifesto ML-DSA-65");
    let manifest: MlDsa65Manifest =
        serde_json::from_str(&raw).expect("parse JSON de manifesto ML-DSA-65");
    assert!(
        !manifest.vectors.is_empty(),
        "manifesto {} não pode estar vazio",
        manifest.domain
    );

    for vec in &manifest.vectors {
        assert_eq!(
            vec.algorithm, "ML-DSA-65",
            "algoritmo inesperado em {}",
            vec.id
        );

        let ctx = hex::decode(&vec.fips204_context_hex)
            .unwrap_or_else(|e| panic!("fips204_context_hex inválido em {}: {e}", vec.id));
        assert!(
            !ctx.is_empty(),
            "fips204_context_hex não pode ser vazio em {}",
            vec.id
        );
        let msg = hex::decode(&vec.message_hex)
            .unwrap_or_else(|e| panic!("message_hex inválido em {}: {e}", vec.id));
        let actual_b3 = blake3::hash(&msg).to_hex().to_string();
        assert_eq!(
            actual_b3, vec.payload_blake3_hex,
            "digest BLAKE3 divergente em {}",
            vec.id
        );

        let pk_bytes: [u8; ml_dsa_65::PK_LEN] = hex::decode(&vec.public_key_hex)
            .expect("public_key_hex")
            .try_into()
            .expect("tamanho de chave pública ML-DSA-65");
        let sig_bytes: [u8; ml_dsa_65::SIG_LEN] = hex::decode(&vec.signature_hex)
            .expect("signature_hex")
            .try_into()
            .expect("tamanho de assinatura ML-DSA-65");

        let pk =
            ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).expect("chave pública ML-DSA-65 válida");
        let verified = pk.verify(&msg, &sig_bytes, &ctx);
        assert_eq!(
            verified, vec.expected_valid,
            "resultado de verificação divergente para vetor {}",
            vec.id
        );
    }
}

#[test]
fn federated_index_and_manifests_are_consistent_and_valid() {
    let root = repo_root();
    let index_path = root.join("tests/vectors/index.json");
    let index: VectorIndex = serde_json::from_str(
        &fs::read_to_string(&index_path).expect("leitura de tests/vectors/index.json"),
    )
    .expect("parse de index.json");

    assert_eq!(index.schema_version, 1);
    assert_eq!(index.manifests.len(), 3);

    // Verifica integridade do golden_vectors.json legado.
    let legacy_path = root.join(&index.legacy_golden_vectors.path);
    assert_eq!(
        sha256_file_hex(&legacy_path),
        index.legacy_golden_vectors.sha256,
        "SHA-256 do golden_vectors.json legado divergiu do índice"
    );

    for entry in &index.manifests {
        let full_path = root.join(&entry.path);
        assert_eq!(
            sha256_file_hex(&full_path),
            entry.sha256,
            "SHA-256 divergente no índice para {}",
            entry.domain
        );
        let raw_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&full_path).expect("read manifest"))
                .expect("json");
        let count = raw_val["vectors"].as_array().expect("array vectors").len();
        assert_eq!(count, entry.vector_count);
    }

    verify_mldsa65_manifest(&root.join("tests/vectors/afir_mldsa65_v1.json"));
    verify_mldsa65_manifest(&root.join("tests/vectors/rfc0002_conformance_v1.json"));

    let tee_raw =
        fs::read_to_string(root.join("tests/vectors/tee_collateral_v1.json")).expect("read tee");
    let tee: TeeManifest = serde_json::from_str(&tee_raw).expect("parse tee");
    assert_eq!(tee.domain, "tee_collateral");
    assert!(!tee.vectors.is_empty());
    for vec in &tee.vectors {
        let strict_should_reject = vec.collateral_validity.is_none()
            || vec.degraded
            || vec.collateral_validity.as_deref() == Some("StaleCache");
        let expected_strict = if strict_should_reject {
            "reject"
        } else {
            "accept"
        };
        assert_eq!(
            vec.expected_verify_async_strict, expected_strict,
            "política fail-closed divergente em {}",
            vec.id
        );
        if vec.collateral_validity.is_none() {
            assert_eq!(
                vec.expected_verify_async, "reject",
                "sem colateral deve falhar em {}",
                vec.id
            );
        }
    }
}
