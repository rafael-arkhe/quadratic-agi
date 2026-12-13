use arkhe_jules_core::{ContentHash, VerificationBundle};
use arkhe_jules_kernel::{SignerRole, TrustedKeyRegistry};
use arkhe_jules_worker::JulesWorkerRecord;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewDecision {
    AutoAccept,
    ReviewRequired,
    AutoReject,
}

#[derive(Debug, Clone)]
pub struct ReviewPolicy {
    pub max_diff_digest_allowed_to_autaccept: bool,
    pub max_failed_tests_for_review: u32,
    pub reject_on_any_failure: bool,
    pub allowed_test_commands: Vec<String>,
    pub max_auto_accept_diff_lines: usize,
    pub protected_path_patterns: Vec<String>,
}

impl Default for ReviewPolicy {
    fn default() -> Self {
        Self {
            max_diff_digest_allowed_to_autaccept: false,
            max_failed_tests_for_review: 0,
            reject_on_any_failure: true,
            allowed_test_commands: vec![
                "cargo test".into(),
                "cargo nextest".into(),
                "pytest".into(),
                "npm test".into(),
                "pnpm test".into(),
                "vitest".into(),
                "go test".into(),
            ],
            max_auto_accept_diff_lines: 400,
            protected_path_patterns: vec![
                "containment.rs".into(),
                "eval.rs".into(),
                "policy.rs".into(),
                "trust_root.rs".into(),
                "evidence.rs".into(),
                "safety_plane.rs".into(),
                "arkhe-jules-kernel/".into(),
                "arkhe-jules-router/".into(),
                "arkhe-verify/".into(),
                ".github/workflows/".into(),
            ],
        }
    }
}

const SHELL_CHAIN_OPERATORS: &[&str] = &[";", "&&", "||", "|", "`", "$(", "\n", "\r"];
const TRIVIAL_NOOP_COMMANDS: &[&str] = &["true", ":", "echo", "printf", "exit"];

fn is_allowlisted_test_command(command: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return false;
    }
    if SHELL_CHAIN_OPERATORS.iter().any(|op| trimmed.contains(op)) {
        return false;
    }

    let normalized = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    let first_token = normalized.split_whitespace().next().unwrap_or_default();
    if TRIVIAL_NOOP_COMMANDS.contains(&first_token) {
        return false;
    }

    allowlist.iter().any(|allowed| {
        let allowed_norm = allowed.split_whitespace().collect::<Vec<_>>().join(" ");
        if allowed_norm.is_empty() {
            return false;
        }
        normalized == allowed_norm
            || normalized
                .strip_prefix(&allowed_norm)
                .is_some_and(|rest| rest.starts_with(' '))
    })
}

fn extract_diff_paths(diff: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            for token in rest.split_whitespace() {
                let cleaned = token
                    .strip_prefix("a/")
                    .or_else(|| token.strip_prefix("b/"))
                    .unwrap_or(token);
                if !cleaned.is_empty() && cleaned != "/dev/null" {
                    paths.push(cleaned.to_string());
                }
            }
        } else if let Some(rest) = line
            .strip_prefix("--- ")
            .or_else(|| line.strip_prefix("+++ "))
        {
            let token = rest.split_whitespace().next().unwrap_or_default();
            let cleaned = token
                .strip_prefix("a/")
                .or_else(|| token.strip_prefix("b/"))
                .unwrap_or(token);
            if !cleaned.is_empty() && cleaned != "/dev/null" {
                paths.push(cleaned.to_string());
            }
        }
    }
    paths
}

fn diff_touches_protected_path(diff: &str, protected_patterns: &[String]) -> bool {
    if protected_patterns.is_empty() {
        return false;
    }
    let paths = extract_diff_paths(diff);
    paths.iter().any(|path| {
        let path_lower = path.to_ascii_lowercase();
        protected_patterns.iter().any(|pattern| {
            let pat_lower = pattern.to_ascii_lowercase();
            !pat_lower.is_empty() && path_lower.contains(&pat_lower)
        })
    })
}

pub struct ReviewRouter {
    pub policy: ReviewPolicy,
}

impl ReviewRouter {
    pub fn new(policy: ReviewPolicy) -> Self {
        Self { policy }
    }

    /// Decides based on the `JulesWorkerRecord`, observed test results, and extracted diff.
    /// Fails closed: rejects malformed or digest-mismatched records/diffs, never auto-accepts
    /// when zero allowlisted tests ran, when the diff exceeds the line threshold, when protected
    /// safety/policy/verification paths are modified, or when auto-accept is disabled by policy.
    pub fn decide(
        &self,
        record: &JulesWorkerRecord,
        tests: &[JulesTestResult],
        diff: &str,
    ) -> ReviewDecision {
        if record.session_id.is_empty()
            || record.record_hash == ContentHash::ZERO
            || record.diff_digest == ContentHash::ZERO
        {
            return ReviewDecision::AutoReject;
        }

        if ContentHash::hash(diff.as_bytes()) != record.diff_digest {
            return ReviewDecision::AutoReject;
        }

        let observed_test_digest =
            ContentHash::hash(&serde_json::to_vec(tests).unwrap_or_default());
        if observed_test_digest != record.test_results_digest {
            return ReviewDecision::AutoReject;
        }

        if bundle.executed_tests.is_empty() {
            return ReviewDecision::ReviewRequired;
        }

        let failed_tests = bundle
            .executed_tests
            .iter()
            .filter(|t| t.exit_code != 0)
            .count() as u32;
        if failed_tests > 0 || !bundle.passed {
            if self.policy.reject_on_any_failure
                && failed_tests > self.policy.max_failed_tests_for_review
            {
                return ReviewDecision::AutoReject;
            }
            return ReviewDecision::ReviewRequired;
        }

        if !self.policy.max_diff_digest_allowed_to_autaccept {
            return ReviewDecision::ReviewRequired;
        }

        let has_allowlisted_passing_test = tests.iter().any(|t| {
            t.exit_code == 0
                && is_allowlisted_test_command(&t.command, &self.policy.allowed_test_commands)
        });
        if !has_allowlisted_passing_test {
            return ReviewDecision::ReviewRequired;
        }

        if diff.trim().is_empty() || diff.lines().count() > self.policy.max_auto_accept_diff_lines {
            return ReviewDecision::ReviewRequired;
        }

        if diff_touches_protected_path(diff, &self.policy.protected_path_patterns) {
            return ReviewDecision::ReviewRequired;
        }

        ReviewDecision::AutoAccept
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_jules_core::{ExecutedTestSummary, Timestamp};
    use arkhe_jules_worker::JulesTestResult;
    use ed25519_dalek::{Signer, SigningKey};

    const SAMPLE_DIFF: &str = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n+fn ok() {}\n";

    fn passing_test() -> JulesTestResult {
        JulesTestResult {
            command: "cargo test".into(),
            stdout: "ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn failing_test() -> JulesTestResult {
        JulesTestResult {
            command: "cargo test".into(),
            stdout: String::new(),
            stderr: "failed".into(),
            exit_code: 1,
        }
    }

    fn sample_record_with_diff(tests: &[JulesTestResult], diff: &str) -> JulesWorkerRecord {
        JulesWorkerRecord::from_session(
            "sessions/123".into(),
            &serde_json::json!({"step": 1}),
            diff,
            tests,
            "vm-attestation",
            Timestamp::from_secs(1_700_000_000),
            ContentHash::hash(b"op-1"),
        )
        .expect("valid record")
    }

    fn sample_record(tests: &[JulesTestResult]) -> JulesWorkerRecord {
        sample_record_with_diff(tests, SAMPLE_DIFF)
    }

    #[test]
    fn default_policy_requires_review_even_when_all_tests_pass() {
        let tests = vec![passing_test()];
        let record = sample_record(&tests);
        let policy = ReviewPolicy::default();
        assert!(!policy.max_diff_digest_allowed_to_autaccept);
        assert!(!policy.allowed_test_commands.is_empty());
        let router = ReviewRouter::new(policy);
        assert_eq!(
            router.decide(&record, &tests, SAMPLE_DIFF),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn auto_accept_allowed_when_policy_enabled_and_signed_bundle_passes() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, &tests, SAMPLE_DIFF),
            ReviewDecision::AutoAccept
        );
    }

    #[test]
    fn rejects_missing_tampered_untrusted_or_diff_mismatched_bundle_even_if_worker_tests_exit_zero()
    {
        let (key, keys) = verifier_keys();
        let record = sample_record(); // worker-reported BashOutput has exit_code: 0
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        // 1. Missing bundle -> AutoReject
        assert_eq!(
            router.decide(&record, &tests, SAMPLE_DIFF),
            ReviewDecision::ReviewRequired
        );

    #[test]
    fn failed_tests_above_threshold_auto_rejects() {
        let tests = vec![passing_test(), failing_test()];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy::default());
        assert_eq!(
            router.decide(&record, &tests, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn zero_executed_tests_never_auto_accepts_even_when_policy_allows() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![], true, &key, VERIFIER_ID);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_failed_tests_for_review: 1,
            reject_on_any_failure: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, &tests, SAMPLE_DIFF),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn failed_tests_with_reject_disabled_requires_review() {
        let tests = vec![failing_test()];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_failed_tests_for_review: 0,
            reject_on_any_failure: false,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, &tests, SAMPLE_DIFF),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn failed_tests_within_threshold_requires_review() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(
            &record,
            vec![passing_summary(), failing_summary()],
            false,
            &key,
            VERIFIER_ID,
        );
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_failed_tests_for_review: 1,
            reject_on_any_failure: true,
        });
        assert_eq!(
            router.decide(&record, &tests, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn rejects_record_with_empty_session_or_zero_digests() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let mut empty_session = sample_record();
        empty_session.session_id.clear();
        let b1 = signed_bundle(
            &empty_session,
            vec![passing_summary()],
            true,
            &key,
            VERIFIER_ID,
        );
        assert_eq!(
            router.decide(&empty_session, &tests, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );

        let mut zero_record_hash = sample_record();
        zero_record_hash.record_hash = ContentHash::ZERO;
        let b2 = signed_bundle(
            &zero_record_hash,
            vec![passing_summary()],
            true,
            &key,
            VERIFIER_ID,
        );
        assert_eq!(
            router.decide(&zero_record_hash, &tests, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );

        let mut zero_diff = sample_record();
        zero_diff.diff_digest = ContentHash::ZERO;
        let b3 = signed_bundle(&zero_diff, vec![passing_summary()], true, &key, VERIFIER_ID);
        assert_eq!(
            router.decide(&zero_diff, &tests, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn rejects_mismatched_diff_digest() {
        let tests = vec![passing_test()];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, &tests, "diff --git a/other.rs b/other.rs\n"),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn trivial_or_unallowlisted_zero_exit_commands_require_review() {
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        for cmd in [
            "true",
            "echo ok",
            "",
            "   ",
            "cargo test || true",
            "cargo test; true",
        ] {
            let tests = vec![JulesTestResult {
                command: cmd.into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }];
            let record = sample_record(&tests);
            assert_eq!(
                router.decide(&record, &tests, SAMPLE_DIFF),
                ReviewDecision::ReviewRequired,
                "command '{cmd}' must never auto-accept"
            );
        }
    }

    #[test]
    fn diff_touching_protected_safety_or_eval_paths_requires_review() {
        let tests = vec![passing_test()];
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let containment_diff =
            "diff --git a/crates/arkhe-jules-kernel/src/containment.rs b/crates/arkhe-jules-kernel/src/containment.rs\n+fn x() {}\n";
        let record_c = sample_record_with_diff(&tests, containment_diff);
        assert_eq!(
            router.decide(&record_c, &tests, containment_diff),
            ReviewDecision::ReviewRequired
        );

        let eval_diff =
            "diff --git a/arkhe/crates/arkhe-verify/src/eval.rs b/arkhe/crates/arkhe-verify/src/eval.rs\n+fn y() {}\n";
        let record_e = sample_record_with_diff(&tests, eval_diff);
        assert_eq!(
            router.decide(&record_e, &tests, eval_diff),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn oversized_diff_requires_review_even_with_passing_allowlisted_tests() {
        let tests = vec![passing_test()];
        let mut big_diff = String::from("diff --git a/a.rs b/a.rs\n");
        for i in 0..20 {
            big_diff.push_str(&format!("+let x{i} = {i};\n"));
        }
        let record = sample_record_with_diff(&tests, &big_diff);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_auto_accept_diff_lines: 10,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, &tests, &big_diff),
            ReviewDecision::ReviewRequired
        );
    }
}
