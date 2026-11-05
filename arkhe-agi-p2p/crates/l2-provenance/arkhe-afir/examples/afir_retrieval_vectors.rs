//! Exemplos e vetores de recuperação AFiR v1 (ML-DSA-65).
use arkhe_afir::afir_retrieval::{
    payment_nonce, request_hash, response_hash, sign, source_fingerprint, verify, Expectation,
    Receipt, Request, SALT_LEN,
};
use arkhe_crypto::MlDsa65KeyPair;

fn main() {
    let keypair = MlDsa65KeyPair::generate();
    let base_url = "https://api.eulerpool.com/api/1";
    let source_fp = source_fingerprint(base_url);

    let salt: [u8; SALT_LEN] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    ];

    let req = Request {
        method: "GET",
        path: "/equity/profile",
        query: &[("symbol", "AAPL"), ("period", "annual")],
        body: b"",
    };

    let response_body = br#"{"symbol":"AAPL","pe_ratio":28.5,"market_cap":3000000000000}"#;

    let req_hash = request_hash(&salt, &req).expect("valid request");
    let resp_hash = response_hash(&salt, response_body).expect("valid response");

    let payment_payload = b"X402-CREDENTIAL-SETTLEMENT-V1";
    let session_nonce = payment_nonce(payment_payload);

    let receipt = Receipt {
        policy_id: [0xaa; 16],
        source_fp,
        request_hash: req_hash,
        response_hash: resp_hash,
        http_status: 200,
        session_nonce,
        timestamp: 1793577600,
    };

    let signed = sign(&receipt, &keypair);

    let expect = Expectation {
        policy_id: Some([0xaa; 16]),
        source_fp: Some(source_fp),
        session_nonce: Some(session_nonce),
        salt: Some(salt),
        request: Some(req),
        response: Some(response_body),
    };

    let verified = verify(&signed, &keypair.public, &expect).expect("offline verification passes");

    let vector = serde_json::json!({
        "status": "PASS",
        "profile": "AFIR_RETRIEVAL_MLDSA65_V1",
        "receipt": receipt.to_json(),
        "verified_payload_hex": hex::encode(verified.payload()),
        "source_base_url": base_url,
        "signed_wire_bytes": signed.len(),
    });

    println!("{}", serde_json::to_string_pretty(&vector).unwrap());
}
