use arkhe_ann_spec::{ConvergenceBounds, RsiEvidenceBundle, RsiNostrEvent, FIXED_POINT_SCALE};
use arkhe_core::Digest32;
use arkhe_crypto::GatewayTrustPolicy;
use axum::http::StatusCode;
use k256::schnorr::{signature::hazmat::PrehashSigner, SigningKey as SchnorrSigningKey};
use l4_governance_gateway::{
    build_router, GatewayError, HttpGatewayState, IngestRsiRequest, IngestRsiResponse,
    IsolatedGatewayKeystore, L4GatewayService, ReplayError, RsiVerificationPolicy,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const REAL_RSI_FIXTURE: &str =
    include_str!("../../../tests/fixtures/rsi_step_delta_v3_3_sharp.json");
const TRUSTED_PRIVKEY_BYTES: [u8; 32] = [0x11; 32];
const TRUSTED_PUBKEY_HEX: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";

fn temp_store_path(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "arkhe_gw_test_{name}_{}_{nanos}.json",
        std::process::id()
    ))
}

fn load_fixture() -> RsiEvidenceBundle {
    serde_json::from_str(REAL_RSI_FIXTURE).expect("parse v2 fixture")
}

#[test]
fn test_gateway_blocks_replay_and_stale_watermark_across_restarts() {
    let store_path = temp_store_path("restart_replay");
    let bundle = load_fixture();
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

    // Instance 1 accepts the signed bundle and persists event_id, accumulator_hash, and created_at
    {
        let gw1 = L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-restart-1"),
            policy.clone(),
            &store_path,
        )
        .unwrap();
        let resp = gw1
            .ingest_and_certify(IngestRsiRequest {
                bundle: bundle.clone(),
                proposer_id: "trainer-1".into(),
                description: "initial run".into(),
                new_weights_cid: "bafk2-blake3-w1".into(),
            })
            .expect("first submission must succeed");
        assert_eq!(gw1.verified_event_count(), 1);
        let trust = GatewayTrustPolicy::single(gw1.trust_root());
        let delta_digest = Digest32::from_hex(&resp.delta_bundle_digest).unwrap();
        let acc_hash = Digest32::from_hex(&resp.final_accumulator_hash).unwrap();
        trust
            .verify_certificates(
                &[resp.certificate],
                &resp.proposal.proposal_id,
                &acc_hash,
                &delta_digest,
            )
            .expect("certificate must verify against gateway trust root");
    }

    // Instance 2 restarts from the same replay_store_path:
    // 1) Exact event replay must be rejected
    let gw2 = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-restart-1"),
        policy,
        &store_path,
    )
    .unwrap();
    assert_eq!(gw2.verified_event_count(), 1);

    let replay_err = gw2.ingest_and_certify(IngestRsiRequest {
        bundle: bundle.clone(),
        proposer_id: "trainer-1".into(),
        description: "replayed after restart".into(),
        new_weights_cid: "bafk2-blake3-w1".into(),
    });
    assert!(matches!(
        replay_err,
        Err(GatewayError::Replay(ReplayError::DuplicateEventId(_)))
    ));

    // 2) Re-signing the same bundle with an older created_at produces a new event_id,
    //    but must still be blocked by duplicate final_accumulator_hash / stale watermark
    let mut backdated = bundle;
    let new_created_at = backdated.nostr_event.created_at.saturating_sub(10);
    let signing_key = SchnorrSigningKey::from_bytes((&TRUSTED_PRIVKEY_BYTES).into()).unwrap();
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let preimage = serde_json::to_string(&(
        0u8,
        &pubkey_hex,
        new_created_at,
        backdated.nostr_event.kind,
        &backdated.nostr_event.tags,
        &backdated.nostr_event.content,
    ))
    .unwrap();
    let id_bytes: [u8; 32] = Sha256::digest(preimage.as_bytes()).into();
    let sig = signing_key.sign_prehash(&id_bytes).unwrap();
    backdated.nostr_event = RsiNostrEvent {
        content: backdated.nostr_event.content.clone(),
        created_at: new_created_at,
        id: hex::encode(id_bytes),
        kind: backdated.nostr_event.kind,
        pubkey: pubkey_hex,
        sig: hex::encode(sig.to_bytes()),
        tags: backdated.nostr_event.tags.clone(),
    };
    let backdated_err = gw2.ingest_and_certify(IngestRsiRequest {
        bundle: backdated,
        proposer_id: "trainer-1".into(),
        description: "backdated replay".into(),
        new_weights_cid: "bafk2-blake3-w2".into(),
    });
    assert!(matches!(backdated_err, Err(GatewayError::Replay(_))));

    let _ = std::fs::remove_file(&store_path);
}

#[test]
fn test_multi_gateway_threshold_quorum_certification() {
    let store1 = temp_store_path("quorum_gw1");
    let store2 = temp_store_path("quorum_gw2");
    let bundle = load_fixture();
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);

    let gw1 = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-quorum-1"),
        policy.clone(),
        &store1,
    )
    .unwrap();
    let gw2 = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-quorum-2"),
        policy,
        &store2,
    )
    .unwrap();

    let req = IngestRsiRequest {
        bundle,
        proposer_id: "trainer-quorum".into(),
        description: "2-of-2 gateway quorum update".into(),
        new_weights_cid: "bafk2-blake3-quorum".into(),
    };
    let resp1 = gw1.ingest_and_certify(req.clone()).unwrap();
    let resp2 = gw2.ingest_and_certify(req).unwrap();
    assert_eq!(resp1.proposal.proposal_id, resp2.proposal.proposal_id);

    let quorum_policy =
        GatewayTrustPolicy::quorum(vec![gw1.trust_root(), gw2.trust_root()], 2).unwrap();
    let acc_hash = Digest32::from_hex(&resp1.final_accumulator_hash).unwrap();
    let delta_digest = Digest32::from_hex(&resp1.delta_bundle_digest).unwrap();

    // Single certificate or duplicated certificate from gw1 cannot satisfy 2-of-2 quorum
    assert!(quorum_policy
        .verify_certificates(
            std::slice::from_ref(&resp1.certificate),
            &resp1.proposal.proposal_id,
            &acc_hash,
            &delta_digest,
        )
        .is_err());
    assert!(quorum_policy
        .verify_certificates(
            &[resp1.certificate.clone(), resp1.certificate.clone()],
            &resp1.proposal.proposal_id,
            &acc_hash,
            &delta_digest,
        )
        .is_err());

    // Distinct certificates from gw1 + gw2 satisfy 2-of-2 quorum
    quorum_policy
        .verify_certificates(
            &[resp1.certificate, resp2.certificate],
            &resp1.proposal.proposal_id,
            &acc_hash,
            &delta_digest,
        )
        .expect("2-of-2 distinct gateway certificates must satisfy quorum");

    let _ = std::fs::remove_file(&store1);
    let _ = std::fs::remove_file(&store2);
}

#[tokio::test]
async fn test_http_ingestion_endpoint_auth_and_error_codes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    let store_path = temp_store_path("http_ingest");
    let policy =
        RsiVerificationPolicy::with_training_defaults(vec![TRUSTED_PUBKEY_HEX.to_string()]);
    let service = Arc::new(
        L4GatewayService::new(
            IsolatedGatewayKeystore::generate("gw-http-1"),
            policy,
            &store_path,
        )
        .unwrap(),
    );
    let app = build_router(HttpGatewayState {
        service,
        bearer_token: "secret-gateway-token-v2".to_string(),
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    async fn send_post(
        addr: std::net::SocketAddr,
        auth: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let auth_hdr = auth
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST /v2/rsi/ingest HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let status_line = raw.lines().next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        let resp_body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, resp_body)
    }

    let valid_req = IngestRsiRequest {
        bundle: load_fixture(),
        proposer_id: "trainer-http".into(),
        description: "HTTP ingestion test".into(),
        new_weights_cid: "bafk2-blake3-http".into(),
    };
    let valid_body = serde_json::to_string(&valid_req).unwrap();

    // 1. Missing bearer token -> 401 UNAUTHORIZED
    let (status, _) = send_post(addr, None, &valid_body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED.as_u16());

    // 2. Valid bearer token + valid signed v2 bundle -> 200 OK with certificate
    let (status, body) = send_post(addr, Some("secret-gateway-token-v2"), &valid_body).await;
    assert_eq!(status, StatusCode::OK.as_u16());
    let parsed: IngestRsiResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed.certificate.gateway_id, "gw-http-1");

    // 3. Replay over HTTP -> 409 CONFLICT
    let (status, _) = send_post(addr, Some("secret-gateway-token-v2"), &valid_body).await;
    assert_eq!(status, StatusCode::CONFLICT.as_u16());

    // 4. Tampered top-level metadata over HTTP -> 422 UNPROCESSABLE_ENTITY
    let mut tampered = valid_req;
    tampered.bundle.seed = 999;
    let tampered_body = serde_json::to_string(&tampered).unwrap();
    let (status, _) = send_post(addr, Some("secret-gateway-token-v2"), &tampered_body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY.as_u16());

    // 5. Strict ConvergenceBounds violation test via direct service
    let strict_store = temp_store_path("strict_bounds");
    let strict_policy = RsiVerificationPolicy::new(
        vec![TRUSTED_PUBKEY_HEX.to_string()],
        ConvergenceBounds::try_new(10 * FIXED_POINT_SCALE, 0, 0, 100 * FIXED_POINT_SCALE).unwrap(),
    );
    let strict_gw = L4GatewayService::new(
        IsolatedGatewayKeystore::generate("gw-strict"),
        strict_policy,
        &strict_store,
    )
    .unwrap();
    assert!(matches!(
        strict_gw.ingest_and_certify(IngestRsiRequest {
            bundle: load_fixture(),
            proposer_id: "trainer-strict".into(),
            description: "strict bounds check".into(),
            new_weights_cid: "bafk2-blake3-strict".into(),
        }),
        Err(GatewayError::Evidence(
            arkhe_ann_spec::RsiEvidenceError::PolicyCeilingExceeded { .. }
                | arkhe_ann_spec::RsiEvidenceError::ConvergenceViolation { step: 1, .. }
        ))
    ));

    server_task.abort();
    let _ = std::fs::remove_file(&store_path);
    let _ = std::fs::remove_file(&strict_store);
}
