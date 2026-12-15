//! Testes de integração de propriedades de segurança de domínio do workspace `quadratic-agi`.
//!
//! ## Escopo e Fronteira Arquitetural
//!
//! Este alvo de testes verifica os contratos dos crates de domínio mantidos em `quadratic-agi`:
//! - Sincronização do catálogo `locales/pt-BR.json` e de `arkhe-l10n` com os 18 invariantes
//!   canônicos de `arkhe_core::invariants::ArkheInvariant::ALL`.
//! - Rejeição fail-closed de desafios não emitidos no portão `arkhe-crypto::key_release::KeyReleaseGate`.
//! - Serviço evidencial TEE mTLS (`arkhe-evidence-client` + `arkhe-evidence-service`) com
//!   identidade SPIFFE, atestação fixada, quórum de testemunhas e relógio monotônico do enclave.
//!
//! Os testes canônicos de aplicação em tempo de execução dos 18 invariantes constitucionais
//! (`INV-ARKHE-01` a `INV-ARKHE-18`) residem em
//! `arkhe-chain/kernel/arkhe-kernel/tests/constitutional_enforcement.rs`, no repositório
//! `rafael-arkhe/arkhe-chain`, proprietário canônico do `arkhe-kernel` conforme
//! `architecture-registry.toml`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::invariants::ArkheInvariant;
use arkhe_crypto::attestation::RemoteAttestation;
use arkhe_crypto::key_release::KeyReleaseGate;
use arkhe_crypto::nonce_store::FileNonceStore;
use arkhe_l10n::Locale;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

#[test]
fn pt_br_locale_catalog_stays_synchronized_with_all_18_invariants() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..");
    let locale_path = repo_root.join("locales").join("pt-BR.json");
    let raw = std::fs::read_to_string(&locale_path)
        .expect("locales/pt-BR.json deve existir na raiz de quadratic-agi");
    let catalog: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(&raw).expect("locales/pt-BR.json deve ser JSON válido");

    for inv in ArkheInvariant::ALL {
        let title_key = format!("invariant.{}.title", inv.id());
        let description_key = format!("invariant.{}.description", inv.id());

        let title_entry = catalog
            .get(&title_key)
            .and_then(|v| v.as_str())
            .expect("título ausente em locales/pt-BR.json");
        let desc_entry = catalog
            .get(&description_key)
            .and_then(|v| v.as_str())
            .expect("descrição ausente em locales/pt-BR.json");

        assert_eq!(inv.title(), title_entry);
        assert_eq!(inv.description(), desc_entry);
        assert!(
            arkhe_l10n::contains_key(&title_key),
            "chave de título ausente em arkhe-l10n: {title_key}"
        );
        assert!(
            arkhe_l10n::contains_key(&description_key),
            "chave de descrição ausente em arkhe-l10n: {description_key}"
        );
        assert_eq!(arkhe_l10n::t_for(Locale::PtBr, &title_key), title_entry);
        assert_eq!(
            arkhe_l10n::t_for(Locale::PtBr, &description_key),
            desc_entry
        );
    }
}

#[test]
fn key_release_rejects_unissued_challenge() {
    let sk = SigningKey::generate(&mut OsRng);
    let trusted = vec![sk.verifying_key()];
    let dir = tempfile::tempdir().expect("criar diretório temporário");
    let store = FileNonceStore::new(dir.path().join("nonces.txt")).expect("abrir FileNonceStore");
    let mut gate = KeyReleaseGate::new(vec![1, 2, 3], [2u8; 32], store);
    let att = RemoteAttestation {
        nonce: [7u8; 32],
        measurement: [2u8; 32],
        epoch: 10,
        vendor_signature: [0u8; 64],
        vendor_public_key: sk.verifying_key().to_bytes(),
    };
    assert!(gate
        .release(&att, &[7u8; 32], &[9u8; 32], 10, &trusted)
        .is_none());
}

#[test]
fn tee_mtls_service_enforces_spiffe_pinned_attestation_witness_quorum_and_monotonic_clock() {
    use arkhe_evidence_client::{
        verify_records_against_anchor, EvidentialLogClient, EvidentialRecord, MtlsClientConfig,
        MtlsEvidentialLogClient, PinnedEnclaveTrust, SpiffeIdentity, TeePlatform, GENESIS_HASH,
    };
    use arkhe_evidence_service::{
        spawn_mtls_service, EnclaveSigner, InMemoryWitness, MtlsServerConfig, RemoteWitness,
        SealedEnclaveSigner, TeeEvidentialService, WitnessQuorumAnchor,
    };
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};

    // 1. Issue SPIFFE/SPIRE CA, server cert, and workload client cert.
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let server_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/tee/sa/evidence-log").unwrap();
    let client_spiffe =
        SpiffeIdentity::parse("spiffe://arkhe.internal/ns/ops/sa/executor").unwrap();

    let mut server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params
        .subject_alt_names
        .push(SanType::URI(server_spiffe.as_str().try_into().unwrap()));
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let mut client_params = CertificateParams::new(vec![]).unwrap();
    client_params
        .subject_alt_names
        .push(SanType::URI(client_spiffe.as_str().try_into().unwrap()));
    let client_key = KeyPair::generate().unwrap();
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .unwrap();

    // 2. Provision TEE enclave signer + 2-of-3 independent witness quorum.
    let att_root_sk = SigningKey::from_bytes(&[0x55; 32]);
    let measurement_hex = hex::encode([0x99u8; 48]);
    let signer = Arc::new(
        SealedEnclaveSigner::provision(TeePlatform::IntelTdx, &measurement_hex, &att_root_sk)
            .expect("provision enclave signer"),
    );

    let w1 = Arc::new(InMemoryWitness::new("witness-eu-1", [0x11; 32]));
    let w2 = Arc::new(InMemoryWitness::new("witness-us-2", [0x22; 32]));
    let w3 = Arc::new(InMemoryWitness::new("witness-ap-3", [0x33; 32]));

    let pinned_trust = PinnedEnclaveTrust {
        expected_platform: TeePlatform::IntelTdx,
        expected_measurement_hex: measurement_hex,
        attestation_root_public_key_hex: hex::encode(att_root_sk.verifying_key().to_bytes()),
        pinned_public_key_hex: signer.public_key_hex(),
        trusted_witnesses: vec![
            w1.trusted_descriptor(),
            w2.trusted_descriptor(),
            w3.trusted_descriptor(),
        ],
        witness_quorum_threshold: 2,
        pinned_vendor_root_certs_der_hex: vec![],
    };

    let quorum = Arc::new(
        WitnessQuorumAnchor::new(
            vec![
                Arc::clone(&w1) as Arc<dyn RemoteWitness>,
                Arc::clone(&w2) as Arc<dyn RemoteWitness>,
                Arc::clone(&w3) as Arc<dyn RemoteWitness>,
            ],
            2,
            pinned_trust.clone(),
        )
        .expect("witness quorum"),
    );

    let dir = tempfile::tempdir().unwrap();
    let wal_path = dir.path().join("tee-enclave.wal.jsonl");
    let service = Arc::new(
        TeeEvidentialService::open(wal_path, signer, Arc::clone(&quorum)).expect("open service"),
    );
    let handle = spawn_mtls_service(
        service,
        "127.0.0.1:0",
        MtlsServerConfig {
            server_cert_pem: server_cert.pem().into_bytes(),
            server_key_pem: server_key.serialize_pem().into_bytes(),
            client_ca_bundle_pem: ca_pem.clone(),
            allowed_client_spiffe_ids: vec![client_spiffe.clone()],
            io_timeout: Duration::from_secs(5),
        },
    )
    .expect("spawn mTLS service");

    let client: Arc<dyn EvidentialLogClient> = Arc::new(
        MtlsEvidentialLogClient::new(MtlsClientConfig {
            endpoint: handle.endpoint(),
            server_name: "localhost".to_string(),
            workload_spiffe_id: client_spiffe,
            expected_server_spiffe_id: server_spiffe,
            client_cert_pem: client_cert.pem().into_bytes(),
            client_key_pem: client_key.serialize_pem().into_bytes(),
            ca_bundle_pem: ca_pem,
            pinned_trust: pinned_trust.clone(),
            connect_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(5),
        })
        .expect("create mTLS client"),
    );

    // Append 5 domain audit payloads directly through the mTLS evidential client.
    for payload in [
        b"audit:authorize:daemon-audit-1".as_slice(),
        b"audit:intent:daemon-audit-1".as_slice(),
        b"audit:completed:daemon-audit-1".as_slice(),
        b"audit:authorize:daemon-audit-deny".as_slice(),
        b"audit:denied:daemon-audit-deny".as_slice(),
    ] {
        client
            .append(payload.to_vec())
            .expect("evidential append over mTLS must succeed");
    }

    let records = client.all_records().expect("all_records");
    assert_eq!(records.len(), 5);
    for w in records.windows(2) {
        assert!(
            w[1].timestamp > w[0].timestamp,
            "enclave timestamps must be strictly monotonic"
        );
    }

    let anchored = quorum
        .latest_checkpoint()
        .expect("anchored checkpoint must exist");
    assert_eq!(anchored.tree_size, 5);
    anchored
        .verify_pinned(&pinned_trust)
        .expect("pinned ML-DSA-65 + attestation + witness quorum must verify");

    // Reject checkpoint when pinned public key does not match.
    let mut wrong_key_trust = pinned_trust.clone();
    wrong_key_trust.pinned_public_key_hex = "00".repeat(1952);
    assert!(
        anchored.verify_pinned(&wrong_key_trust).is_err(),
        "checkpoint must be rejected when pinned ML-DSA-65 public key mismatches"
    );

    // Reject checkpoint without witness quorum.
    let mut no_witnesses = anchored.clone();
    no_witnesses.witness_cosignatures.truncate(1);
    assert!(
        no_witnesses.verify_pinned(&pinned_trust).is_err(),
        "checkpoint with < quorum witnesses must be rejected"
    );

    let proof = client
        .consistency_proof(anchored.tree_size, records.len() as u64)
        .expect("consistency proof");
    verify_records_against_anchor(&records, &anchored, &pinned_trust, Some(&proof))
        .expect("genuine records must verify against witness-quorum anchor");

    // 1. Tampered record must be rejected.
    let mut tampered = records.clone();
    tampered[1].payload.push(0xFF);
    assert!(
        verify_records_against_anchor(&tampered, &anchored, &pinned_trust, None).is_err(),
        "tampered record must be detected"
    );

    // 2. Dropped/truncated record must be rejected.
    let dropped = &records[..records.len() - 1];
    assert!(
        verify_records_against_anchor(dropped, &anchored, &pinned_trust, None).is_err(),
        "dropped record must be detected against external anchor"
    );

    // 3. Full local rewrite from GENESIS_HASH must be rejected.
    let mut forged = Vec::new();
    let mut prev = GENESIS_HASH;
    for i in 0..5u64 {
        let rec =
            EvidentialRecord::build(i, format!("forged-event-{i}").into_bytes(), 999 + i, prev);
        prev = rec.hash;
        forged.push(rec);
    }
    EvidentialRecord::verify_slice(&forged).expect("forged chain is internally self-consistent");
    assert!(
        verify_records_against_anchor(&forged, &anchored, &pinned_trust, None).is_err(),
        "rewritten chain from GENESIS_HASH must fail verification against external anchor"
    );

    // 4. Witness quorum outage (2 of 3 offline -> only 1 online < threshold 2) blocks append fail-closed.
    w1.set_online(false);
    w2.set_online(false);
    assert!(
        client
            .append(b"audit:quorum-outage:daemon-audit-outage-1".to_vec())
            .is_err(),
        "witness quorum outage must fail-closed before appending"
    );

    // 5. Enclave service shutdown blocks append fail-closed.
    w1.set_online(true);
    w2.set_online(true);
    handle.shutdown();
    assert!(
        client
            .append(b"audit:service-shutdown:daemon-audit-outage-2".to_vec())
            .is_err(),
        "enclave outage must fail-closed"
    );
}
