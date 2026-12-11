use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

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
    /// Loads and validates a TOML feature flag policy file from disk against invariant I-T06.
    pub fn validate_toml_file(path: &Path) -> Result<FeatureFlagConfig, FlagPolicyError> {
        let toml_str = fs::read_to_string(path)
            .map_err(|e| FlagPolicyError::IoError(format!("{}: {e}", path.display())))?;
        Self::validate_toml_str(&toml_str)
    }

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
                if lower.contains(forbidden) {
                    if !enabled
                        || lower.contains("disable")
                        || lower.contains("bypass")
                        || lower.contains("skip")
                    {
                        return Err(FlagPolicyError::SecurityGateWeakened {
                            flag: flag_name.clone(),
                            gate: forbidden.to_string(),
                        });
                    }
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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReleasePolicySection {
    pub version: String,
    pub min_canary_success_rate: f64,
    pub max_error_threshold_percent: f64,
    pub max_rollback_time_minutes: u64,
    pub hermetic_build: bool,
    pub signed_provenance_required: bool,
    pub staged_rollout: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ReleasePolicy {
    pub release: ReleasePolicySection,
}

pub struct ReleasePolicyChecker;

impl ReleasePolicyChecker {
    pub fn validate_toml_file(path: &Path) -> Result<ReleasePolicy, FlagPolicyError> {
        let toml_str = fs::read_to_string(path)
            .map_err(|e| FlagPolicyError::IoError(format!("{}: {e}", path.display())))?;
        Self::validate_toml_str(&toml_str)
    }

    pub fn validate_toml_str(toml_str: &str) -> Result<ReleasePolicy, FlagPolicyError> {
        let policy: ReleasePolicy = toml::from_str(toml_str)
            .map_err(|e| FlagPolicyError::ParseError(e.to_string()))?;
        Self::validate_policy(&policy)?;
        Ok(policy)
    }

    pub fn validate_policy(policy: &ReleasePolicy) -> Result<(), FlagPolicyError> {
        let r = &policy.release;
        if !r.hermetic_build {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.hermetic_build must be true".to_string(),
            ));
        }
        if !r.signed_provenance_required {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.signed_provenance_required must be true".to_string(),
            ));
        }
        if !(0.99..=1.0).contains(&r.min_canary_success_rate) {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.min_canary_success_rate must be within [0.99, 1.0]".to_string(),
            ));
        }
        if !(0.0..=0.01).contains(&r.max_error_threshold_percent) {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.max_error_threshold_percent must be within [0.0, 0.01]".to_string(),
            ));
        }
        if r.max_rollback_time_minutes == 0 {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.max_rollback_time_minutes must be positive".to_string(),
            ));
        }
        if r.staged_rollout.is_empty()
            || *r.staged_rollout.last().unwrap() != 100
            || !r.staged_rollout.windows(2).all(|w| w[0] < w[1])
        {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "release.staged_rollout must be strictly increasing and end at 100".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicySection {
    pub allow_code_rollback: bool,
    pub allow_config_rollback: bool,
    pub allow_mmr_rewrite: bool,
    pub allow_receipt_deletion: bool,
    pub allow_checkpoint_pruning: bool,
    pub require_backward_compatibility: bool,
    pub append_only_migration_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackPolicy {
    pub rollback: RollbackPolicySection,
}

pub struct RollbackPolicyChecker;

impl RollbackPolicyChecker {
    pub fn validate_toml_file(path: &Path) -> Result<RollbackPolicy, FlagPolicyError> {
        let toml_str = fs::read_to_string(path)
            .map_err(|e| FlagPolicyError::IoError(format!("{}: {e}", path.display())))?;
        Self::validate_toml_str(&toml_str)
    }

    pub fn validate_toml_str(toml_str: &str) -> Result<RollbackPolicy, FlagPolicyError> {
        let policy: RollbackPolicy = toml::from_str(toml_str)
            .map_err(|e| FlagPolicyError::ParseError(e.to_string()))?;
        Self::validate_policy(&policy)?;
        Ok(policy)
    }

    pub fn validate_policy(policy: &RollbackPolicy) -> Result<(), FlagPolicyError> {
        let rb = &policy.rollback;
        if rb.allow_mmr_rewrite {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.allow_mmr_rewrite must be false".to_string(),
            ));
        }
        if rb.allow_receipt_deletion {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.allow_receipt_deletion must be false".to_string(),
            ));
        }
        if rb.allow_checkpoint_pruning {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.allow_checkpoint_pruning must be false".to_string(),
            ));
        }
        if !rb.require_backward_compatibility {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.require_backward_compatibility must be true".to_string(),
            ));
        }
        if !rb.append_only_migration_only {
            return Err(FlagPolicyError::PolicyInvariantViolated(
                "rollback.append_only_migration_only must be true".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum FlagPolicyError {
    #[error("Failed to read policy file: {0}")]
    IoError(String),
    #[error("Failed to parse feature flag configuration: {0}")]
    ParseError(String),
    #[error("Invariant I-T06 violation: flag '{flag}' attempts to weaken or disable mandatory security gate '{gate}'")]
    SecurityGateWeakened { flag: String, gate: String },
    #[error("Policy security invariant violated: {0}")]
    PolicyInvariantViolated(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn policy_path(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("policies")
            .join(name)
    }

    #[test]
    fn test_valid_flags_policy() {
        let path = policy_path("flags.toml");
        let config = FeatureFlagPolicyChecker::validate_toml_file(&path)
            .expect("committed policies/flags.toml must pass I-T06 validation");
        assert!(
            !config.features.is_empty(),
            "policies/flags.toml must declare feature flags"
        );
        assert_eq!(
            config.features.get("network.experimental_transport"),
            Some(&true)
        );
        assert_eq!(config.features.get("audit.bundle_v2"), Some(&false));
    }

    #[test]
    fn test_committed_release_policy() {
        let path = policy_path("release.toml");
        let policy = ReleasePolicyChecker::validate_toml_file(&path)
            .expect("committed policies/release.toml must satisfy release invariants");
        assert!(policy.release.hermetic_build);
        assert!(policy.release.signed_provenance_required);

        let mut weakened = policy.clone();
        weakened.release.signed_provenance_required = false;
        assert!(ReleasePolicyChecker::validate_policy(&weakened).is_err());
    }

    #[test]
    fn test_committed_rollback_policy() {
        let path = policy_path("rollback.toml");
        let policy = RollbackPolicyChecker::validate_toml_file(&path)
            .expect("committed policies/rollback.toml must satisfy I-T05 rollback invariants");
        assert!(!policy.rollback.allow_mmr_rewrite);
        assert!(!policy.rollback.allow_receipt_deletion);
        assert!(!policy.rollback.allow_checkpoint_pruning);

        let mut weakened = policy.clone();
        weakened.rollback.allow_mmr_rewrite = true;
        assert!(RollbackPolicyChecker::validate_policy(&weakened).is_err());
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
