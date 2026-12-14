//! Categoria 9: vetores normativos de decisão de colateral TEE (`TEE-03` / `FailClosedOnStale`).

use std::path::PathBuf;
use std::time::Duration;

use arkhe_tee::{
    select_collateral_with_policy, CachedCollateral, CollateralPolicy, CollateralSource,
    CollateralValidity, QuoteCollateralV3, TeeError,
};

use super::verifier::{load_golden_vectors, GoldenVector};

fn dummy_tee_collateral() -> QuoteCollateralV3 {
    QuoteCollateralV3 {
        pck_crl_issuer_chain: "issuer".into(),
        root_ca_crl: vec![1],
        pck_crl: vec![2],
        tcb_info_issuer_chain: "tcb-issuer".into(),
        tcb_info: "{}".into(),
        tcb_info_signature: vec![3],
        qe_identity_issuer_chain: "qe-issuer".into(),
        qe_identity: "{}".into(),
        qe_identity_signature: vec![4],
        pck_certificate_chain: None,
    }
}

fn pccs_entry(fetched_at: u64) -> CachedCollateral {
    CachedCollateral::new(
        dummy_tee_collateral(),
        fetched_at,
        CollateralSource::Pccs {
            url: "https://pccs.example".into(),
        },
    )
}

fn cache_entry(fetched_at: u64) -> CachedCollateral {
    CachedCollateral::new(
        dummy_tee_collateral(),
        fetched_at,
        CollateralSource::LocalCache {
            path: PathBuf::from("/tmp/arkhe-tee-golden-v2.json"),
        },
    )
}

pub fn verify_vector(v: &GoldenVector) {
    let pccs_ok = v.input["pccs_available"].as_bool().unwrap();
    let cache_present = v.input["cache_present"].as_bool().unwrap();
    let cache_age = v.input["cache_age_secs"].as_u64();
    let ttl = Duration::from_secs(v.input["ttl_secs"].as_u64().unwrap());
    let policy = match v.input["policy"].as_str().unwrap() {
        "FailClosedOnStale" => CollateralPolicy::FailClosedOnStale,
        "AllowStaleDegraded" => CollateralPolicy::AllowStaleDegraded,
        other => panic!("unknown TEE policy: {other}"),
    };

    let now = 20_000_000_000u64;
    let net = if pccs_ok {
        Ok(pccs_entry(now))
    } else {
        Err("pccs offline".into())
    };
    let cache = if cache_present {
        let age = cache_age.expect("cache_present implies cache_age_secs");
        Some(cache_entry(now - age * 1_000_000))
    } else {
        None
    };

    let result = select_collateral_with_policy(net, cache, ttl, now, policy);
    let expected_accepted = v.expected_output["accepted"].as_bool().unwrap();
    assert_eq!(result.is_ok(), expected_accepted, "{} accepted", v.id);

    match result {
        Ok(decision) => {
            let validity_name = match decision.validity {
                CollateralValidity::Fresh => "Fresh",
                CollateralValidity::LocalCache => "LocalCache",
                CollateralValidity::StaleCache => "StaleCache",
            };
            assert_eq!(
                Some(validity_name),
                v.expected_output["validity"].as_str(),
                "{} validity",
                v.id
            );
            assert_eq!(
                Some(decision.degraded),
                v.expected_output["degraded"].as_bool(),
                "{} degraded",
                v.id
            );
            assert_eq!(None, v.expected_output["error"].as_str(), "{} error", v.id);
        }
        Err(err) => {
            let err_name = match err {
                TeeError::StaleCollateralRejected { .. } => "StaleCollateralRejected",
                TeeError::NoCollateralAvailable { .. } => "NoCollateralAvailable",
                other => panic!("unexpected TEE error on {}: {other:?}", v.id),
            };
            assert_eq!(
                Some(err_name),
                v.expected_output["error"].as_str(),
                "{} error",
                v.id
            );
            assert_eq!(
                None,
                v.expected_output["validity"].as_str(),
                "{} validity",
                v.id
            );
            assert_eq!(
                None,
                v.expected_output["degraded"].as_bool(),
                "{} degraded",
                v.id
            );
        }
    }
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
