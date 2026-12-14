//! Categoria 9: vetores normativos de decisão de colateral TEE (`TEE-03` / `FailClosedOnStale`).

use super::verifier::{load_golden_vectors, GoldenVector};

/// Avalia a política de decisão de colateral TEE conforme o invariante `TEE-03`
/// e os padrões fail-closed para `StaleCache`.
fn evaluate_tee_collateral_decision(
    pccs_available: bool,
    cache_present: bool,
    cache_age_secs: Option<u64>,
    ttl_secs: u64,
    policy: &str,
) -> (
    bool,
    Option<&'static str>,
    Option<bool>,
    Option<&'static str>,
) {
    if pccs_available {
        return (true, Some("Fresh"), Some(false), None);
    }
    if !cache_present {
        return (false, None, None, Some("NoCollateralAvailable"));
    }
    let age = cache_age_secs.expect("cache_present implies cache_age_secs");
    if age <= ttl_secs {
        // TEE-03: cache local nunca é Fresh e é sempre degradado.
        return (true, Some("LocalCache"), Some(true), None);
    }
    match policy {
        "FailClosedOnStale" => (false, None, None, Some("StaleCollateralRejected")),
        "AllowStaleDegraded" => (true, Some("StaleCache"), Some(true), None),
        other => panic!("unknown TEE policy: {other}"),
    }
}

pub fn verify_vector(v: &GoldenVector) {
    let pccs = v.input["pccs_available"].as_bool().unwrap();
    let cache_present = v.input["cache_present"].as_bool().unwrap();
    let cache_age = v.input["cache_age_secs"].as_u64();
    let ttl_secs = v.input["ttl_secs"].as_u64().unwrap();
    let policy = v.input["policy"].as_str().unwrap();

    let (accepted, validity, degraded, error) =
        evaluate_tee_collateral_decision(pccs, cache_present, cache_age, ttl_secs, policy);
    assert_eq!(
        accepted,
        v.expected_output["accepted"].as_bool().unwrap(),
        "{} accepted",
        v.id
    );
    assert_eq!(
        validity,
        v.expected_output["validity"].as_str(),
        "{} validity",
        v.id
    );
    assert_eq!(
        degraded,
        v.expected_output["degraded"].as_bool(),
        "{} degraded",
        v.id
    );
    assert_eq!(error, v.expected_output["error"].as_str(), "{} error", v.id);
}

#[test]
fn verify_tee_golden_vectors() {
    let vectors = load_golden_vectors();
    let mut checked = 0usize;
    for v in &vectors.vectors {
        if v.component == "TEE Collateral Decision" {
            verify_vector(v);
            checked += 1;
        }
    }
    assert_eq!(checked, 5, "Expected 5 TEE collateral decision vectors");
}
