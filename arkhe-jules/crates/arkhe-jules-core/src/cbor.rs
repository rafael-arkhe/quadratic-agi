use crate::error::ArkheError;
use serde::Serialize;

/// Deterministic encoding: serializes to JSON, recursively sorts keys,
/// and re-serializes as CBOR. This is **not** fully AKG-CBOR-v1 compliant
/// (missing floats, NFC, minimal integer). Sufficient for POC types (no floats).
pub fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, ArkheError> {
    let v = serde_json::to_value(value)?;
    let sorted = sort_keys(&v);
    let mut buf = Vec::new();
    ciborium::ser::into_writer(&sorted, &mut buf)?;
    Ok(buf)
}

fn sort_keys(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Object(map) => {
            let bt: std::collections::BTreeMap<String, Value> =
                map.iter().map(|(k, v)| (k.clone(), sort_keys(v))).collect();
            Value::Object(bt.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_keys).collect()),
        other => other.clone(),
    }
}
