use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Invariant I-T06: Feature flag does not weaken security.
/// Flags can activate experimental or optional functionalities, but NEVER disable
/// mandatory verification gates (signature check, hash check, MMR append-only, role separation).
///
/// Rule:
/// flag ∉ {signature check, hash check, MMR append-only, role separation}
pub const FORBIDDEN_SECURITY_GATES: &[&str] = &[
    "signature_check",
    "hash_check",
    "mmr_append_only",
    "role_separation",
    "verify_offline",
    "hardware_binding",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureFlagConfig {
    pub features: HashMap<String, bool>,
}

pub struct FeatureFlagPolicyChecker;

impl FeatureFlagPolicyChecker {
    /// Validates a TOML configuration string against invariant I-T06.
    pub fn validate_toml_str(toml_str: &str) -> Result<FeatureFlagConfig, FlagPolicyError> {
        let config: FeatureFlagConfig =
            toml::from_str(toml_str).map_err(|e| FlagPolicyError::ParseError(e.to_string()))?;

        Self::validate_config(&config)?;
        Ok(config)
    }

    /// Checks that no feature flag attempts to disable or bypass mandatory security verification.
    pub fn validate_config(config: &FeatureFlagConfig) -> Result<(), FlagPolicyError> {
        for (flag_name, enabled) in &config.features {
            let lower = flag_name.to_lowercase();
            for &forbidden in FORBIDDEN_SECURITY_GATES {
                if lower.contains(forbidden)
                    && (!enabled
                        || lower.contains("disable")
                        || lower.contains("bypass")
                        || lower.contains("skip"))
                {
                    return Err(FlagPolicyError::SecurityGateWeakened {
                        flag: flag_name.clone(),
                        gate: forbidden.to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Evaluates if a given flag can be safely toggled
    pub fn is_flag_allowed_to_disable(flag_name: &str) -> bool {
        let lower = flag_name.to_lowercase();
        !FORBIDDEN_SECURITY_GATES
            .iter()
            .any(|&gate| lower.contains(gate))
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum FlagPolicyError {
    #[error("Failed to parse feature flag configuration: {0}")]
    ParseError(String),
    #[error("Invariant I-T06 violation: flag '{flag}' attempts to weaken or disable mandatory security gate '{gate}'")]
    SecurityGateWeakened { flag: String, gate: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_flags_policy() {
        let valid_toml = r#"
        [features]
        "network.experimental_transport" = true
        "moe.receipt_tree" = true
        "audit.bundle_v2" = false
        "cal.anchor_batching" = true
        "inference.zk_sampling" = true
        "mcp.action_tools" = false
        "governance.proposals" = true
        "#;

        let res = FeatureFlagPolicyChecker::validate_toml_str(valid_toml);
        assert!(res.is_ok());
    }

    #[test]
    fn test_forbids_disabling_security_gates() {
        let invalid_toml_1 = r#"
        [features]
        "signature_check" = false
        "#;
        let res1 = FeatureFlagPolicyChecker::validate_toml_str(invalid_toml_1);
        assert_eq!(
            res1,
            Err(FlagPolicyError::SecurityGateWeakened {
                flag: "signature_check".to_string(),
                gate: "signature_check".to_string(),
            })
        );

        let invalid_toml_2 = r#"
        [features]
        "disable_mmr_append_only" = true
        "#;
        let res2 = FeatureFlagPolicyChecker::validate_toml_str(invalid_toml_2);
        assert!(matches!(
            res2,
            Err(FlagPolicyError::SecurityGateWeakened { .. })
        ));

        let invalid_toml_3 = r#"
        [features]
        "skip_hash_check" = true
        "#;
        let res3 = FeatureFlagPolicyChecker::validate_toml_str(invalid_toml_3);
        assert!(matches!(
            res3,
            Err(FlagPolicyError::SecurityGateWeakened { .. })
        ));
    }
}
