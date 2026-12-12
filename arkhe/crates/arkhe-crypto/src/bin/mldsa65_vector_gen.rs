use std::env;
use std::process;

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

fn decode_hex_32(label: &str, value: &str) -> [u8; 32] {
    let bytes = hex::decode(value).unwrap_or_else(|e| {
        eprintln!("hex inválido em {label}: {e}");
        process::exit(2);
    });
    bytes.try_into().unwrap_or_else(|v: Vec<u8>| {
        eprintln!("{label} deve ter 32 bytes, recebeu {}", v.len());
        process::exit(2);
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "uso: {} <keygen_seed_hex_32> <sign_seed_hex_32> <message_hex> <context_hex>",
            args[0]
        );
        process::exit(2);
    }

    let keygen_seed = decode_hex_32("keygen_seed", &args[1]);
    let sign_seed = decode_hex_32("sign_seed", &args[2]);
    let message = hex::decode(&args[3]).unwrap_or_else(|e| {
        eprintln!("hex inválido em message: {e}");
        process::exit(2);
    });
    let context = hex::decode(&args[4]).unwrap_or_else(|e| {
        eprintln!("hex inválido em context: {e}");
        process::exit(2);
    });

    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&keygen_seed);
    let sig = sk
        .try_sign_with_seed(&sign_seed, &message, &context)
        .unwrap_or_else(|e| {
            eprintln!("falha ao assinar ML-DSA-65: {e}");
            process::exit(1);
        });
    let verified = pk.verify(&message, &sig, &context);
    if !verified {
        eprintln!("autoverificação ML-DSA-65 falhou");
        process::exit(1);
    }

    println!(
        "{{\"public_key_hex\":\"{}\",\"signature_hex\":\"{}\",\"verified\":true}}",
        hex::encode(pk.into_bytes()),
        hex::encode(sig),
    );
}
