//! Deterministic BLAKE3 domain hashing and float-free canonical CBOR helpers
//! compatible with canonical `arkhe_core::Digest32`.

use arkhe_core::Digest32;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::BTreeMap;

/// Computes an unkeyed BLAKE3 digest as `arkhe_core::Digest32`.
pub fn hash_blake3(data: &[u8]) -> Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(data);
    Digest32(*hasher.finalize().as_bytes())
}

/// Computes a domain-separated keyed BLAKE3 digest as `arkhe_core::Digest32`.
pub fn hash_domain(domain: &str, data: &[u8]) -> Digest32 {
    let key = blake3_derive_key(domain);
    let mut hasher = blake3::Hasher::new_keyed(&key);
    hasher.update(data);
    Digest32(*hasher.finalize().as_bytes())
}

fn blake3_derive_key(domain: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ARKHE:DOMAIN_KEY:v1:");
    hasher.update(domain.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Constructs a `Digest32` from a 32-byte slice.
pub fn digest_from_bytes(slice: &[u8]) -> Result<Digest32, String> {
    if slice.len() != 32 {
        return Err(format!("invalid digest length: {}", slice.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(slice);
    Ok(Digest32(arr))
}

/// Parses a 64-character hexadecimal string into a `Digest32`.
pub fn digest_from_hex(s: &str) -> Result<Digest32, String> {
    let bytes = hex::decode(s).map_err(|e| format!("hex decode error: {e}"))?;
    digest_from_bytes(&bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CanonicalCborValue {
    Unsigned(u64),
    Negative(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CanonicalCborValue>),
    Map(BTreeMap<Vec<u8>, (CanonicalCborValue, CanonicalCborValue)>),
    Bool(bool),
    Null,
}

fn ciborium_to_canonical(val: ciborium::Value) -> Result<CanonicalCborValue, String> {
    match val {
        ciborium::Value::Integer(int) => {
            let n = i128::from(int);
            if n >= 0 {
                let u = u64::try_from(n).map_err(|_| "unsigned integer overflow".to_string())?;
                Ok(CanonicalCborValue::Unsigned(u))
            } else {
                let i = i64::try_from(n).map_err(|_| "negative integer underflow".to_string())?;
                Ok(CanonicalCborValue::Negative(i))
            }
        }
        ciborium::Value::Bytes(b) => Ok(CanonicalCborValue::Bytes(b)),
        ciborium::Value::Text(s) => Ok(CanonicalCborValue::Text(s)),
        ciborium::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(ciborium_to_canonical(item)?);
            }
            Ok(CanonicalCborValue::Array(out))
        }
        ciborium::Value::Map(entries) => {
            let mut map = BTreeMap::new();
            for (k, v) in entries {
                let ck = ciborium_to_canonical(k)?;
                let cv = ciborium_to_canonical(v)?;
                let mut key_bytes = Vec::new();
                encode_canonical(&ck, &mut key_bytes);
                if map.insert(key_bytes, (ck, cv)).is_some() {
                    return Err("duplicate CBOR map key".to_string());
                }
            }
            Ok(CanonicalCborValue::Map(map))
        }
        ciborium::Value::Bool(b) => Ok(CanonicalCborValue::Bool(b)),
        ciborium::Value::Null => Ok(CanonicalCborValue::Null),
        ciborium::Value::Float(_) => {
            Err("floating-point values forbidden in canonical CBOR".into())
        }
        ciborium::Value::Tag(_, _) => Err("CBOR tags forbidden in canonical CBOR".into()),
        _ => Err("unsupported CBOR value".into()),
    }
}

fn encode_type_and_arg(major: u8, arg: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if arg < 24 {
        out.push(prefix | (arg as u8));
    } else if arg <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

fn encode_canonical(val: &CanonicalCborValue, out: &mut Vec<u8>) {
    match val {
        CanonicalCborValue::Unsigned(u) => encode_type_and_arg(0, *u, out),
        CanonicalCborValue::Negative(i) => {
            let arg = (-1i128 - i128::from(*i)) as u64;
            encode_type_and_arg(1, arg, out);
        }
        CanonicalCborValue::Bytes(b) => {
            encode_type_and_arg(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CanonicalCborValue::Text(s) => {
            encode_type_and_arg(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        CanonicalCborValue::Array(items) => {
            encode_type_and_arg(4, items.len() as u64, out);
            for item in items {
                encode_canonical(item, out);
            }
        }
        CanonicalCborValue::Map(entries) => {
            encode_type_and_arg(5, entries.len() as u64, out);
            for (encoded_key, (_, value)) in entries {
                out.extend_from_slice(encoded_key);
                encode_canonical(value, out);
            }
        }
        CanonicalCborValue::Bool(false) => out.push(0xf4),
        CanonicalCborValue::Bool(true) => out.push(0xf5),
        CanonicalCborValue::Null => out.push(0xf6),
    }
}

/// Serializes `value` into deterministic RFC 8949 canonical CBOR, rejecting floats and tags.
pub fn to_canonical_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let val = ciborium::Value::serialized(value).map_err(|e| e.to_string())?;
    let canonical = ciborium_to_canonical(val)?;
    let mut out = Vec::new();
    encode_canonical(&canonical, &mut out);
    Ok(out)
}

/// Deserializes `T` from canonical CBOR bytes, rejecting trailing data and floats.
pub fn from_canonical_cbor<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let mut cursor = std::io::Cursor::new(bytes);
    let val: ciborium::Value = ciborium::from_reader(&mut cursor).map_err(|e| e.to_string())?;
    if cursor.position() as usize != bytes.len() {
        return Err("trailing bytes in canonical CBOR".to_string());
    }
    let _ = ciborium_to_canonical(val.clone())?;
    val.deserialized().map_err(|e| e.to_string())
}
