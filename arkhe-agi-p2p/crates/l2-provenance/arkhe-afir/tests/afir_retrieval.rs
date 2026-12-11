use arkhe_afir::afir_retrieval::{
    payment_nonce, request_hash, response_hash, sign, sign_delivery, source_fingerprint, verify,
    verify_delivery, Error, Expectation, Receipt, Request, CONTEXT, CREDENTIAL_KEYS, PAYLOAD_LEN,
    PROFILE_MLDSA65, PUBLIC_KEY_LEN, SALT_LEN, SIGNATURE_LEN, SIGNED_LEN, VERSION,
};
use arkhe_crypto::{MlDsa65KeyPair, MlDsa65PublicKey};

#[test]
fn test_payload_layout_is_byte_exact() {
    let receipt = Receipt {
        policy_id: [0x42; 16],
        source_fp: [0xaa; 32],
        request_hash: [0xbb; 32],
        response_hash: [0xcc; 32],
        http_status: 200,
        session_nonce: [0x01; 16],
        timestamp: 1793577600,
    };

    let payload = receipt.payload();
    assert_eq!(payload.len(), PAYLOAD_LEN);
    assert_eq!(payload[0], VERSION);
    assert_eq!(payload[1], PROFILE_MLDSA65);
    assert_eq!(&payload[2..18], &[0x42; 16]);
    assert_eq!(&payload[18..50], &[0xaa; 32]);
    assert_eq!(&payload[50..82], &[0xbb; 32]);
    assert_eq!(&payload[82..114], &[0xcc; 32]);
    assert_eq!(&payload[114..116], &200u16.to_be_bytes());
    assert_eq!(&payload[116..132], &[0x01; 16]);
    assert_eq!(&payload[132..140], &1793577600u64.to_be_bytes());

    let decoded = Receipt::decode_payload(&payload).expect("decode payload should succeed");
    assert_eq!(receipt, decoded);
}

#[test]
fn test_structural_validation_and_status_bounds() {
    let mut payload = [0u8; PAYLOAD_LEN];
    payload[0] = VERSION;
    payload[1] = PROFILE_MLDSA65;
    payload[116..132].copy_from_slice(&[0x01; 16]); // non-zero session nonce

    // Invalid status: 99
    payload[114..116].copy_from_slice(&99u16.to_be_bytes());
    assert_eq!(Receipt::decode_payload(&payload), Err(Error::Status));

    // Invalid status: 600
    payload[114..116].copy_from_slice(&600u16.to_be_bytes());
    assert_eq!(Receipt::decode_payload(&payload), Err(Error::Status));

    // Valid status: 200
    payload[114..116].copy_from_slice(&200u16.to_be_bytes());
    assert!(Receipt::decode_payload(&payload).is_ok());

    // Zero session nonce
    payload[116..132].fill(0);
    assert_eq!(Receipt::decode_payload(&payload), Err(Error::Nonce));

    // Invalid version
    payload[0] = 0x02;
    payload[116..132].fill(0x01);
    assert_eq!(Receipt::decode_payload(&payload), Err(Error::Version));
}

#[test]
fn test_salt_blinds_both_commitments() {
    let salt1 = [1u8; SALT_LEN];
    let salt2 = [2u8; SALT_LEN];
    let zero_salt = [0u8; SALT_LEN];

    let req = Request {
        method: "GET",
        path: "/api/v1/equity",
        query: &[("symbol", "AAPL")],
        body: b"",
    };

    let body = b"{\"ticker\":\"AAPL\",\"price\":200.0}";

    // Zero salt fails closed
    assert_eq!(request_hash(&zero_salt, &req), Err(Error::Salt));
    assert_eq!(response_hash(&zero_salt, body), Err(Error::Salt));

    let req_h1 = request_hash(&salt1, &req).unwrap();
    let req_h2 = request_hash(&salt2, &req).unwrap();
    assert_ne!(req_h1, req_h2);

    let res_h1 = response_hash(&salt1, body).unwrap();
    let res_h2 = response_hash(&salt2, body).unwrap();
    assert_ne!(res_h1, res_h2);
}

#[test]
fn test_query_order_does_not_change_commitment() {
    let salt = [0x55; SALT_LEN];
    let req1 = Request {
        method: "GET",
        path: "/api/v1/search",
        query: &[("b", "2"), ("a", "1"), ("c", "3")],
        body: b"",
    };
    let req2 = Request {
        method: "GET",
        path: "/api/v1/search",
        query: &[("a", "1"), ("c", "3"), ("b", "2")],
        body: b"",
    };

    let h1 = request_hash(&salt, &req1).unwrap();
    let h2 = request_hash(&salt, &req2).unwrap();
    assert_eq!(h1, h2);
}

#[test]
fn test_refuse_credential_keys_and_non_canonical_paths() {
    let salt = [0x77; SALT_LEN];

    for cred in CREDENTIAL_KEYS {
        let req = Request {
            method: "GET",
            path: "/api/v1/profile",
            query: &[(cred, "secret123")],
            body: b"",
        };
        assert_eq!(request_hash(&salt, &req), Err(Error::Credential));
    }

    // Non-canonical methods
    let invalid_methods = ["get", "Get", "POST_DATA", ""];
    for m in invalid_methods {
        let req = Request {
            method: m,
            path: "/valid",
            query: &[],
            body: b"",
        };
        assert_eq!(request_hash(&salt, &req), Err(Error::RequestForm));
    }

    // Non-canonical paths (traversals, hash, query mark in path, not starting with /)
    let invalid_paths = [
        "api/v1",
        "/api/../root",
        "/api/./v1",
        "/api#hash",
        "/api?query",
    ];
    for p in invalid_paths {
        let req = Request {
            method: "GET",
            path: p,
            query: &[],
            body: b"",
        };
        assert_eq!(request_hash(&salt, &req), Err(Error::RequestForm));
    }
}

#[test]
fn test_signing_and_verification_full_lifecycle() {
    let keypair = MlDsa65KeyPair::generate();
    let salt = [0x99; SALT_LEN];
    let base_url = "https://api.arkhe.network/v1";
    let source_fp = source_fingerprint(base_url);

    let req = Request {
        method: "POST",
        path: "/v1/inference/verify",
        query: &[("limit", "10")],
        body: b"{\"query\":\"test\"}",
    };
    let body = b"{\"status\":\"ok\"}";

    let req_h = request_hash(&salt, &req).unwrap();
    let res_h = response_hash(&salt, body).unwrap();

    let receipt = Receipt {
        policy_id: [0x11; 16],
        source_fp,
        request_hash: req_h,
        response_hash: res_h,
        http_status: 200,
        session_nonce: [0xee; 16],
        timestamp: 1793577600,
    };

    let signed = sign(&receipt, &keypair);

    // 1. Success verification with full expectation
    let expect = Expectation {
        policy_id: Some([0x11; 16]),
        source_fp: Some(source_fp),
        session_nonce: Some([0xee; 16]),
        salt: Some(salt),
        request: Some(req),
        response: Some(body),
    };
    let verified = verify(&signed, &keypair.public, &expect).expect("verification should pass");
    assert_eq!(verified, receipt);

    // 2. Failure: Tampered policy
    let mut bad_policy_expect = expect;
    bad_policy_expect.policy_id = Some([0x22; 16]);
    assert_eq!(
        verify(&signed, &keypair.public, &bad_policy_expect),
        Err(Error::Mismatch("POLICY_ID"))
    );

    // 3. Failure: Tampered response body
    let mut bad_body_expect = expect;
    bad_body_expect.response = Some(b"{\"status\":\"tampered\"}");
    assert_eq!(
        verify(&signed, &keypair.public, &bad_body_expect),
        Err(Error::Mismatch("RESPONSE_CONTENT"))
    );

    // 4. Failure: Wrong public key
    let foreign_key = MlDsa65KeyPair::generate();
    assert_eq!(
        verify(&signed, &foreign_key.public, &expect),
        Err(Error::Signature)
    );

    // 5. Failure: Signature context separation (retrieval vs delivery)
    assert_eq!(
        verify_delivery(&signed, &keypair.public, &expect),
        Err(Error::Signature)
    );
}

#[test]
fn test_delivery_receipt_and_payment_nonce() {
    let keypair = MlDsa65KeyPair::generate();
    let payment_payload = b"X402_PAYMENT_SIGNATURE_BASE64_TOKEN_BYTES";
    let nonce = payment_nonce(payment_payload);
    assert_ne!(nonce, [0; 16]);

    let receipt = Receipt {
        policy_id: [0x33; 16],
        source_fp: [0x44; 32],
        request_hash: [0x55; 32],
        response_hash: [0x66; 32],
        http_status: 200,
        session_nonce: nonce,
        timestamp: 1793577700,
    };

    let signed_delivery = sign_delivery(&receipt, &keypair);

    let expect = Expectation {
        policy_id: Some([0x33; 16]),
        source_fp: Some([0x44; 32]),
        session_nonce: Some(nonce),
        ..Default::default()
    };

    let verified = verify_delivery(&signed_delivery, &keypair.public, &expect)
        .expect("delivery verification should succeed");
    assert_eq!(verified, receipt);

    // Cannot verify delivery as retrieval receipt
    assert_eq!(
        verify(&signed_delivery, &keypair.public, &expect),
        Err(Error::Signature)
    );
}

#[test]
fn test_fips204_lengths_and_forgery_rejection() {
    let keypair = MlDsa65KeyPair::generate();
    assert_eq!(keypair.public.key_bytes.len(), PUBLIC_KEY_LEN);

    let receipt = Receipt {
        policy_id: [0x12; 16],
        source_fp: [0x34; 32],
        request_hash: [0x56; 32],
        response_hash: [0x78; 32],
        http_status: 200,
        session_nonce: [0x9a; 16],
        timestamp: 1793577800,
    };

    let signed = sign(&receipt, &keypair);
    assert_eq!(signed.len(), SIGNED_LEN);
    assert_eq!(signed.len() - PAYLOAD_LEN, SIGNATURE_LEN);

    let expect = Expectation::default();
    assert_eq!(verify(&signed, &keypair.public, &expect), Ok(receipt));

    // 1. Tampered signature byte must fail with Error::Signature
    let mut tampered = signed.clone();
    tampered[PAYLOAD_LEN] ^= 0xFF;
    assert_eq!(
        verify(&tampered, &keypair.public, &expect),
        Err(Error::Signature)
    );

    // 2. Public-key-only forgery (exact SIGNED_LEN) must fail with Error::Signature
    let payload = receipt.payload();
    let mut msg_with_context = Vec::with_capacity(CONTEXT.len() + payload.len());
    msg_with_context.extend_from_slice(CONTEXT);
    msg_with_context.extend_from_slice(&payload);
    let msg_digest = arkhe_core::hash_blake3(&msg_with_context);

    let mut forged_sig = vec![0u8; SIGNATURE_LEN];
    forged_sig[..10].copy_from_slice(b"ML-DSA-65:");
    forged_sig[42..74].copy_from_slice(msg_digest.as_bytes());
    forged_sig[74..74 + PUBLIC_KEY_LEN].copy_from_slice(&keypair.public.key_bytes);

    let mut forged_signed = Vec::with_capacity(SIGNED_LEN);
    forged_signed.extend_from_slice(&payload);
    forged_signed.extend_from_slice(&forged_sig);
    assert_eq!(forged_signed.len(), SIGNED_LEN);
    assert_eq!(
        verify(&forged_signed, &keypair.public, &expect),
        Err(Error::Signature)
    );

    // 3. Invalid signed buffer lengths (payload only, truncated, oversized) -> Error::Length
    assert_eq!(
        verify(&signed[..PAYLOAD_LEN], &keypair.public, &expect),
        Err(Error::Length)
    );
    assert_eq!(
        verify(&signed[..SIGNED_LEN - 1], &keypair.public, &expect),
        Err(Error::Length)
    );
    let mut oversized = signed.clone();
    oversized.push(0x00);
    assert_eq!(
        verify(&oversized, &keypair.public, &expect),
        Err(Error::Length)
    );

    // 4. Invalid public key length (e.g. legacy 32-byte key) -> Error::PublicKey
    let short_pk = MlDsa65PublicKey {
        key_bytes: vec![0x42; 32],
    };
    assert_eq!(verify(&signed, &short_pk, &expect), Err(Error::PublicKey));

    let mut long_pk_bytes = keypair.public.key_bytes.clone();
    long_pk_bytes.push(0x00);
    let long_pk = MlDsa65PublicKey {
        key_bytes: long_pk_bytes,
    };
    assert_eq!(verify(&signed, &long_pk, &expect), Err(Error::PublicKey));
}
