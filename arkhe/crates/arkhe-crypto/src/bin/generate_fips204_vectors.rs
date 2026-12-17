//! Gerador determinístico de vetores FIPS 204 (ML-DSA-65) para os domínios
//! AFiR (`afir_mldsa65_v1.json`) e RFC-0002 (`rfc0002_conformance_v1.json`).
//!
//! Todos os vetores usam exclusivamente contextos FIPS 204 registrados e não
//! vazios (`Fips204Context::ALL`). O contexto legado vazio (`b""`) foi removido.
//!
//! Usa `fips204::ml_dsa_65` em modo determinístico (`keygen_from_seed` e
//! `try_sign_with_seed(&[0u8; 32], message, ctx)`) para garantir reprodutibilidade
//! bit a bit em CI.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

const CANONICAL_GENERATOR: &str = "arkhe/crates/arkhe-crypto/src/bin/generate_fips204_vectors.rs";
const AFIR_MANIFEST_REL_PATH: &str = "tests/vectors/afir_mldsa65_v1.json";
const RFC0002_MANIFEST_REL_PATH: &str = "tests/vectors/rfc0002_conformance_v1.json";

const CTX_WORMGRAPH_V1: &[u8] = b"arkhe-wormgraph-v1";
const CTX_EVIDENTIAL_V2: &[u8] = b"arkhe-evidential-v2";
const CTX_EVIDENTIAL_V3: &[u8] = b"arkhe-evidential-v3";
const CTX_AFIR_V2: &[u8] = b"arkhe-afir-v2";
const CTX_RFC0002_V1: &[u8] = b"arkhe-rfc0002-v1";
const CTX_C2PA_CLAIM_V1: &[u8] = b"arkhe-c2pa-claim-v1";
const CTX_RBB_EVIDENCE_V3: &[u8] = b"ARKHE_RBB_EVIDENCE_V3";
const CTX_RBB_ATTEST_V1: &[u8] = b"ARKHE_RBB_ATTEST_V1";
const CTX_CHAIN_MLDSA65_V1: &[u8] = b"AKG:CHAIN:MLDSA65:v1";
const CTX_RECEIPT_ENVELOPE_V1: &[u8] = b"arkhe-receipt-envelope-v1";
const CTX_HYBRID_PQC_V1: &[u8] = b"arkhe-hybrid-pqc-v1";
const CTX_PQC_MLDSA87_V1: &[u8] = b"arkhe-pqc-mldsa87-v1";

#[derive(Serialize)]
struct ContextEntry {
    id: &'static str,
    source: &'static str,
    ascii: &'static str,
    fips204_context_hex: String,
    length_bytes: usize,
}

#[derive(Serialize)]
struct MlDsa65Vector {
    id: &'static str,
    description: &'static str,
    algorithm: &'static str,
    context_id: &'static str,
    fips204_context_hex: String,
    fips204_context_ascii: &'static str,
    seed_hex: String,
    message_utf8: &'static str,
    message_hex: String,
    payload_blake3_hex: String,
    public_key_hex: String,
    signature_hex: String,
    expected_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_reason: Option<&'static str>,
}

#[derive(Serialize)]
struct AfirManifest {
    schema_version: u32,
    domain: &'static str,
    manifest_id: &'static str,
    version: &'static str,
    algorithm: &'static str,
    fips_standard: &'static str,
    generator: &'static str,
    fips204_contexts_spec: &'static str,
    active_contexts: Vec<ContextEntry>,
    vectors: Vec<MlDsa65Vector>,
}

#[derive(Serialize)]
struct Rfc0002Manifest {
    schema_version: u32,
    domain: &'static str,
    manifest_id: &'static str,
    version: &'static str,
    rfc: &'static str,
    algorithm: &'static str,
    hash_algorithm: &'static str,
    fips_standard: &'static str,
    generator: &'static str,
    fips204_contexts_spec: &'static str,
    active_contexts: Vec<ContextEntry>,
    vectors: Vec<MlDsa65Vector>,
}

fn active_contexts() -> Vec<ContextEntry> {
    vec![
        ContextEntry {
            id: "wormgraph-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-wormgraph-v1",
            fips204_context_hex: hex::encode(CTX_WORMGRAPH_V1),
            length_bytes: CTX_WORMGRAPH_V1.len(),
        },
        ContextEntry {
            id: "evidential-v2",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-evidential-v2",
            fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V2),
            length_bytes: CTX_EVIDENTIAL_V2.len(),
        },
        ContextEntry {
            id: "evidential-v3",
            source: "arkhe-evidence-client/src/types.rs",
            ascii: "arkhe-evidential-v3",
            fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V3),
            length_bytes: CTX_EVIDENTIAL_V3.len(),
        },
        ContextEntry {
            id: "afir-v2",
            source: "arkhe-afir/src/signer.rs",
            ascii: "arkhe-afir-v2",
            fips204_context_hex: hex::encode(CTX_AFIR_V2),
            length_bytes: CTX_AFIR_V2.len(),
        },
        ContextEntry {
            id: "rfc0002-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-rfc0002-v1",
            fips204_context_hex: hex::encode(CTX_RFC0002_V1),
            length_bytes: CTX_RFC0002_V1.len(),
        },
        ContextEntry {
            id: "c2pa-claim-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-c2pa-claim-v1",
            fips204_context_hex: hex::encode(CTX_C2PA_CLAIM_V1),
            length_bytes: CTX_C2PA_CLAIM_V1.len(),
        },
        ContextEntry {
            id: "rbb-evidence-v3",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "ARKHE_RBB_EVIDENCE_V3",
            fips204_context_hex: hex::encode(CTX_RBB_EVIDENCE_V3),
            length_bytes: CTX_RBB_EVIDENCE_V3.len(),
        },
        ContextEntry {
            id: "rbb-attest-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "ARKHE_RBB_ATTEST_V1",
            fips204_context_hex: hex::encode(CTX_RBB_ATTEST_V1),
            length_bytes: CTX_RBB_ATTEST_V1.len(),
        },
        ContextEntry {
            id: "chain-mldsa65-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "AKG:CHAIN:MLDSA65:v1",
            fips204_context_hex: hex::encode(CTX_CHAIN_MLDSA65_V1),
            length_bytes: CTX_CHAIN_MLDSA65_V1.len(),
        },
        ContextEntry {
            id: "receipt-envelope-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-receipt-envelope-v1",
            fips204_context_hex: hex::encode(CTX_RECEIPT_ENVELOPE_V1),
            length_bytes: CTX_RECEIPT_ENVELOPE_V1.len(),
        },
        ContextEntry {
            id: "hybrid-pqc-v1",
            source: "arkhe-crypto-pqc/src/signature.rs",
            ascii: "arkhe-hybrid-pqc-v1",
            fips204_context_hex: hex::encode(CTX_HYBRID_PQC_V1),
            length_bytes: CTX_HYBRID_PQC_V1.len(),
        },
        ContextEntry {
            id: "pqc-mldsa87-v1",
            source: "arkhe-verify-primitives/src/signature.rs",
            ascii: "arkhe-pqc-mldsa87-v1",
            fips204_context_hex: hex::encode(CTX_PQC_MLDSA87_V1),
            length_bytes: CTX_PQC_MLDSA87_V1.len(),
        },
    ]
}

fn make_valid_vector(
    id: &'static str,
    description: &'static str,
    context_id: &'static str,
    ctx: &'static [u8],
    ctx_ascii: &'static str,
    seed: [u8; 32],
    message_utf8: &'static str,
) -> MlDsa65Vector {
    assert!(
        !ctx.is_empty(),
        "contexto FIPS 204 não pode ser vazio em {id}"
    );
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
    let msg = message_utf8.as_bytes();
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], msg, ctx)
        .expect("assinatura determinística ML-DSA-65 deve suceder");
    assert!(
        pk.verify(msg, &sig, ctx),
        "autoverificação positiva falhou para {id}"
    );
    let pk_bytes = pk.into_bytes();
    MlDsa65Vector {
        id,
        description,
        algorithm: "ML-DSA-65",
        context_id,
        fips204_context_hex: hex::encode(ctx),
        fips204_context_ascii: ctx_ascii,
        seed_hex: hex::encode(seed),
        message_utf8,
        message_hex: hex::encode(msg),
        payload_blake3_hex: blake3::hash(msg).to_hex().to_string(),
        public_key_hex: hex::encode(pk_bytes),
        signature_hex: hex::encode(sig),
        expected_valid: true,
        failure_reason: None,
    }
}

fn generate_afir() -> AfirManifest {
    let v1 = make_valid_vector(
        "AFIR-MLDSA65-001",
        "Assinatura ML-DSA-65 válida para registro AFiR sob contexto normativo arkhe-afir-v2",
        "afir-v2",
        CTX_AFIR_V2,
        "arkhe-afir-v2",
        [0x11u8; 32],
        "arkhe:afir:v2:record:0000000000000001",
    );
    let v2 = make_valid_vector(
        "AFIR-MLDSA65-002",
        "Assinatura ML-DSA-65 válida sob contexto normativo arkhe-wormgraph-v1",
        "wormgraph-v1",
        CTX_WORMGRAPH_V1,
        "arkhe-wormgraph-v1",
        [0x22u8; 32],
        "arkhe:afir:v2:wormgraph:edge:0001",
    );
    let v3 = make_valid_vector(
        "AFIR-MLDSA65-003",
        "Assinatura ML-DSA-65 válida sob contexto normativo arkhe-evidential-v3",
        "evidential-v3",
        CTX_EVIDENTIAL_V3,
        "arkhe-evidential-v3",
        [0x33u8; 32],
        "arkhe:afir:v2:evidential:receipt:0001",
    );

    // Negativo 1: mensagem adulterada
    let seed4 = [0x44u8; 32];
    let (pk4, sk4) = ml_dsa_65::KG::keygen_from_seed(&seed4);
    let orig_msg4 = "arkhe:afir:v2:record:original";
    let tampered_msg4 = "arkhe:afir:v2:record:tampered";
    let sig4 = sk4
        .try_sign_with_seed(&[0u8; 32], orig_msg4.as_bytes(), CTX_AFIR_V2)
        .expect("sign");
    assert!(!pk4.verify(tampered_msg4.as_bytes(), &sig4, CTX_AFIR_V2));
    let v4 = MlDsa65Vector {
        id: "AFIR-MLDSA65-004",
        description: "Assinatura ML-DSA-65 rejeitada quando a mensagem AFiR é adulterada",
        algorithm: "ML-DSA-65",
        context_id: "afir-v2",
        fips204_context_hex: hex::encode(CTX_AFIR_V2),
        fips204_context_ascii: "arkhe-afir-v2",
        seed_hex: hex::encode(seed4),
        message_utf8: tampered_msg4,
        message_hex: hex::encode(tampered_msg4.as_bytes()),
        payload_blake3_hex: blake3::hash(tampered_msg4.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk4.into_bytes()),
        signature_hex: hex::encode(sig4),
        expected_valid: false,
        failure_reason: Some("tampered_message"),
    };

    // Negativo 2: assinatura adulterada
    let seed5 = [0x55u8; 32];
    let (pk5, sk5) = ml_dsa_65::KG::keygen_from_seed(&seed5);
    let msg5 = "arkhe:afir:v2:record:sig-tamper";
    let mut sig5 = sk5
        .try_sign_with_seed(&[0u8; 32], msg5.as_bytes(), CTX_AFIR_V2)
        .expect("sign");
    sig5[0] ^= 0x01;
    assert!(!pk5.verify(msg5.as_bytes(), &sig5, CTX_AFIR_V2));
    let v5 = MlDsa65Vector {
        id: "AFIR-MLDSA65-005",
        description: "Assinatura ML-DSA-65 rejeitada quando um bit da assinatura é alterado",
        algorithm: "ML-DSA-65",
        context_id: "afir-v2",
        fips204_context_hex: hex::encode(CTX_AFIR_V2),
        fips204_context_ascii: "arkhe-afir-v2",
        seed_hex: hex::encode(seed5),
        message_utf8: msg5,
        message_hex: hex::encode(msg5.as_bytes()),
        payload_blake3_hex: blake3::hash(msg5.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk5.into_bytes()),
        signature_hex: hex::encode(sig5),
        expected_valid: false,
        failure_reason: Some("tampered_signature"),
    };

    // Negativo 3: divergência de contexto FIPS 204
    let seed6 = [0x66u8; 32];
    let (pk6, sk6) = ml_dsa_65::KG::keygen_from_seed(&seed6);
    let msg6 = "arkhe:afir:v2:cross-context-isolation";
    let sig6 = sk6
        .try_sign_with_seed(&[0u8; 32], msg6.as_bytes(), CTX_WORMGRAPH_V1)
        .expect("sign");
    assert!(!pk6.verify(msg6.as_bytes(), &sig6, CTX_EVIDENTIAL_V3));
    let v6 = MlDsa65Vector {
        id: "AFIR-MLDSA65-006",
        description: "Assinatura gerada sob arkhe-wormgraph-v1 rejeitada ao verificar sob arkhe-evidential-v3",
        algorithm: "ML-DSA-65",
        context_id: "evidential-v3",
        fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V3),
        fips204_context_ascii: "arkhe-evidential-v3",
        seed_hex: hex::encode(seed6),
        message_utf8: msg6,
        message_hex: hex::encode(msg6.as_bytes()),
        payload_blake3_hex: blake3::hash(msg6.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk6.into_bytes()),
        signature_hex: hex::encode(sig6),
        expected_valid: false,
        failure_reason: Some("fips204_context_mismatch"),
    };

    AfirManifest {
        schema_version: 1,
        domain: "afir_mldsa65",
        manifest_id: "afir_mldsa65_v1",
        version: "2.0.0",
        algorithm: "ML-DSA-65",
        fips_standard: "FIPS 204",
        generator: CANONICAL_GENERATOR,
        fips204_contexts_spec: "spec/fips-204-contexts-v1.md",
        active_contexts: active_contexts(),
        vectors: vec![v1, v2, v3, v4, v5, v6],
    }
}

fn generate_rfc0002() -> Rfc0002Manifest {
    let v1 = make_valid_vector(
        "RFC0002-MLDSA65-001",
        "Envelope RFC-0002 de entrada Wormgraph assinado com ML-DSA-65 e contexto arkhe-wormgraph-v1",
        "wormgraph-v1",
        CTX_WORMGRAPH_V1,
        "arkhe-wormgraph-v1",
        [0xA1u8; 32],
        "rfc0002:v1:wormgraph:entry:seq=1:prev=0000000000000000",
    );
    let v2 = make_valid_vector(
        "RFC0002-MLDSA65-002",
        "Recibo RFC-0002 do daemon evidencial assinado com ML-DSA-65 e contexto arkhe-evidential-v3",
        "evidential-v3",
        CTX_EVIDENTIAL_V3,
        "arkhe-evidential-v3",
        [0xA2u8; 32],
        "rfc0002:v3:evidential:receipt:epoch=42:root=deadbeef",
    );
    let v3 = make_valid_vector(
        "RFC0002-MLDSA65-003",
        "Atestação RFC-0002 com contexto FIPS 204 não vazio arkhe-hybrid-pqc-v1 compatível com arkhe-crypto-pqc",
        "hybrid-pqc-v1",
        CTX_HYBRID_PQC_V1,
        "arkhe-hybrid-pqc-v1",
        [0xA3u8; 32],
        "rfc0002:v1:pqc:attestation:suite=ml-dsa-65",
    );

    // Negativo 1: envelope Wormgraph verificado com contexto divergente (arkhe-hybrid-pqc-v1)
    let seed4 = [0xA4u8; 32];
    let (pk4, sk4) = ml_dsa_65::KG::keygen_from_seed(&seed4);
    let msg4 = "rfc0002:v1:wormgraph:entry:seq=2:context-check";
    let sig4 = sk4
        .try_sign_with_seed(&[0u8; 32], msg4.as_bytes(), CTX_WORMGRAPH_V1)
        .expect("sign");
    assert!(!pk4.verify(msg4.as_bytes(), &sig4, CTX_HYBRID_PQC_V1));
    let v4 = MlDsa65Vector {
        id: "RFC0002-MLDSA65-004",
        description:
            "Envelope RFC-0002 assinado com arkhe-wormgraph-v1 rejeitado sob arkhe-hybrid-pqc-v1",
        algorithm: "ML-DSA-65",
        context_id: "hybrid-pqc-v1",
        fips204_context_hex: hex::encode(CTX_HYBRID_PQC_V1),
        fips204_context_ascii: "arkhe-hybrid-pqc-v1",
        seed_hex: hex::encode(seed4),
        message_utf8: msg4,
        message_hex: hex::encode(msg4.as_bytes()),
        payload_blake3_hex: blake3::hash(msg4.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk4.into_bytes()),
        signature_hex: hex::encode(sig4),
        expected_valid: false,
        failure_reason: Some("fips204_context_mismatch"),
    };

    // Negativo 2: recibo evidencial com assinatura adulterada
    let seed5 = [0xA5u8; 32];
    let (pk5, sk5) = ml_dsa_65::KG::keygen_from_seed(&seed5);
    let msg5 = "rfc0002:v3:evidential:receipt:epoch=43:tampered-sig";
    let mut sig5 = sk5
        .try_sign_with_seed(&[0u8; 32], msg5.as_bytes(), CTX_EVIDENTIAL_V3)
        .expect("sign");
    sig5[10] ^= 0x80;
    assert!(!pk5.verify(msg5.as_bytes(), &sig5, CTX_EVIDENTIAL_V3));
    let v5 = MlDsa65Vector {
        id: "RFC0002-MLDSA65-005",
        description:
            "Recibo RFC-0002 evidencial rejeitado quando a assinatura ML-DSA-65 é adulterada",
        algorithm: "ML-DSA-65",
        context_id: "evidential-v3",
        fips204_context_hex: hex::encode(CTX_EVIDENTIAL_V3),
        fips204_context_ascii: "arkhe-evidential-v3",
        seed_hex: hex::encode(seed5),
        message_utf8: msg5,
        message_hex: hex::encode(msg5.as_bytes()),
        payload_blake3_hex: blake3::hash(msg5.as_bytes()).to_hex().to_string(),
        public_key_hex: hex::encode(pk5.into_bytes()),
        signature_hex: hex::encode(sig5),
        expected_valid: false,
        failure_reason: Some("tampered_signature"),
    };

    Rfc0002Manifest {
        schema_version: 1,
        domain: "rfc0002_conformance",
        manifest_id: "rfc0002_conformance_v1",
        version: "2.0.0",
        rfc: "RFC-0002",
        algorithm: "ML-DSA-65",
        hash_algorithm: "BLAKE3-256",
        fips_standard: "FIPS 204",
        generator: CANONICAL_GENERATOR,
        fips204_contexts_spec: "spec/fips-204-contexts-v1.md",
        active_contexts: active_contexts(),
        vectors: vec![v1, v2, v3, v4, v5],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CliMode {
    Check,
    Write,
    Stdout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DomainTarget {
    Afir,
    Rfc0002,
    All,
}

impl DomainTarget {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "afir" => Ok(Self::Afir),
            "rfc0002" => Ok(Self::Rfc0002),
            "all" => Ok(Self::All),
            other => Err(format!(
                "Domínio desconhecido: '{other}'. Use 'afir', 'rfc0002' ou 'all'."
            )),
        }
    }

    fn selected_domains(self) -> &'static [DomainTarget] {
        match self {
            Self::Afir => &[Self::Afir],
            Self::Rfc0002 => &[Self::Rfc0002],
            Self::All => &[Self::Afir, Self::Rfc0002],
        }
    }

    fn rel_path(self) -> &'static str {
        match self {
            Self::Afir => AFIR_MANIFEST_REL_PATH,
            Self::Rfc0002 => RFC0002_MANIFEST_REL_PATH,
            Self::All => unreachable!("DomainTarget::All não possui caminho único"),
        }
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("raiz do repositório quadratic-agi")
}

fn render_domain_json(domain: DomainTarget) -> String {
    let body = match domain {
        DomainTarget::Afir => {
            serde_json::to_string_pretty(&generate_afir()).expect("serialize afir")
        }
        DomainTarget::Rfc0002 => {
            serde_json::to_string_pretty(&generate_rfc0002()).expect("serialize rfc0002")
        }
        DomainTarget::All => unreachable!("render_domain_json requer domínio único"),
    };
    format!("{body}\n")
}

fn print_usage() {
    eprintln!(
        "Uso:\n  \
         generate_fips204_vectors --check <afir|rfc0002|all>\n  \
         generate_fips204_vectors --write <afir|rfc0002|all>\n  \
         generate_fips204_vectors <afir|rfc0002>"
    );
}

fn parse_cli(args: &[String]) -> Result<(CliMode, DomainTarget), String> {
    match args {
        [] => Err("Argumentos insuficientes.".to_string()),
        [flag] if flag == "--help" || flag == "-h" => {
            print_usage();
            std::process::exit(0);
        }
        [mode] if mode == "--check" => Ok((CliMode::Check, DomainTarget::All)),
        [mode] if mode == "--write" => Ok((CliMode::Write, DomainTarget::All)),
        [domain] => match DomainTarget::parse(domain)? {
            DomainTarget::All => Err("O domínio 'all' requer '--check' ou '--write'.".to_string()),
            single => Ok((CliMode::Stdout, single)),
        },
        [mode, domain] if mode == "--check" => Ok((CliMode::Check, DomainTarget::parse(domain)?)),
        [mode, domain] if mode == "--write" => Ok((CliMode::Write, DomainTarget::parse(domain)?)),
        _ => Err(format!("Argumentos inválidos: {}", args.join(" "))),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mode, target) = match parse_cli(&args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("ERRO: {err}");
            print_usage();
            std::process::exit(2);
        }
    };

    match mode {
        CliMode::Stdout => {
            print!("{}", render_domain_json(target));
        }
        CliMode::Write => {
            let root = repo_root();
            for &domain in target.selected_domains() {
                let rel_path = domain.rel_path();
                let full_path = root.join(rel_path);
                if let Some(parent) = full_path.parent() {
                    fs::create_dir_all(parent).expect("criar diretório de vetores");
                }
                let content = render_domain_json(domain);
                fs::write(&full_path, content).expect("gravar manifesto de vetores");
                println!("OK: manifesto atualizado em {rel_path}");
            }
        }
        CliMode::Check => {
            let root = repo_root();
            let mut has_drift = false;
            for &domain in target.selected_domains() {
                let rel_path = domain.rel_path();
                let full_path = root.join(rel_path);
                let expected = render_domain_json(domain);
                match fs::read_to_string(&full_path) {
                    Ok(actual) if actual == expected => {
                        println!("OK: {rel_path} está sincronizado com o gerador.");
                    }
                    Ok(_) => {
                        eprintln!(
                            "ERRO: divergência detectada em {rel_path}. \
                             Execute `cargo run --locked -p arkhe-crypto --bin generate_fips204_vectors -- --write all`."
                        );
                        has_drift = true;
                    }
                    Err(err) => {
                        eprintln!("ERRO: falha ao ler {rel_path}: {err}");
                        has_drift = true;
                    }
                }
            }
            if has_drift {
                std::process::exit(1);
            }
        }
    }
}
