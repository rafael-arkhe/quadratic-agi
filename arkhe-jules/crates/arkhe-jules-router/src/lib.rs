use arkhe_jules_core::{ContentHash, VerificationBundle};
use arkhe_jules_kernel::{SignerRole, TrustedKeyRegistry};
use arkhe_jules_worker::{JulesTestResult, JulesWorkerRecord};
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

    /// Decides based on the `JulesWorkerRecord`, an independently signed `VerificationBundle`,
    /// the verified `TrustedKeyRegistry`, and the extracted diff.
    /// Fails closed: rejects malformed records, missing/tampered/untrusted bundles, disallowed
    /// modified paths, or `diff_digest` mismatches; never auto-accepts when zero allowlisted
    /// tests ran, when the diff exceeds the line threshold, when protected safety/policy/eval
    /// paths are modified, or when auto-accept is disabled by policy.
    pub fn decide(
        &self,
        record: &JulesWorkerRecord,
        bundle: Option<&VerificationBundle>,
        keys: &TrustedKeyRegistry,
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

        let Some(bundle) = bundle else {
            return ReviewDecision::AutoReject;
        };

        if bundle.diff_digest != record.diff_digest || bundle.session_id != record.session_id {
            return ReviewDecision::AutoReject;
        }

        let Ok(payload) = bundle.signing_payload() else {
            return ReviewDecision::AutoReject;
        };
        if keys
            .verify_strict(
                &bundle.signer_key_id,
                SignerRole::Verifier,
                payload.as_bytes(),
                &bundle.signature,
            )
            .is_err()
        {
            return ReviewDecision::AutoReject;
        }

        if !bundle.disallowed_paths.is_empty() {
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

        let has_allowlisted_passing_test = bundle.executed_tests.iter().any(|t| {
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

    /// Direct-mode decision helper for callers without an independent verifier sidecar.
    /// Validates record hashes, diff digest, test results digest, allowlisted commands,
    /// diff size, and protected paths using the extracted `JulesTestResult` slice.
    pub fn decide_direct(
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

        if tests.is_empty() {
            return ReviewDecision::ReviewRequired;
        }

        let failed_tests = tests.iter().filter(|t| t.exit_code != 0).count() as u32;
        if failed_tests > 0 {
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
    use ed25519_dalek::{Signer, SigningKey};

    const VERIFIER_ID: &str = "verifier-1";
    const SAMPLE_DIFF: &str = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n+fn ok() {}\n";

    fn verifier_keys() -> (SigningKey, TrustedKeyRegistry) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut keys = TrustedKeyRegistry::new();
        keys.register(VERIFIER_ID, SignerRole::Verifier, key.verifying_key());
        (key, keys)
    }

    fn passing_summary() -> ExecutedTestSummary {
        ExecutedTestSummary {
            command: "cargo test".into(),
            exit_code: 0,
            stdout_digest: ContentHash::hash(b"ok"),
            stderr_digest: ContentHash::hash(b""),
        }
    }

    fn failing_summary() -> ExecutedTestSummary {
        ExecutedTestSummary {
            command: "cargo test".into(),
            exit_code: 1,
            stdout_digest: ContentHash::hash(b""),
            stderr_digest: ContentHash::hash(b"failed"),
        }
    }

    fn sample_record_with_diff(diff: &str) -> JulesWorkerRecord {
        let worker_tests = vec![JulesTestResult {
            command: "cargo test".into(),
            stdout: "ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }];
        JulesWorkerRecord::from_session(
            "sessions/123".into(),
            &serde_json::json!({"step": 1}),
            diff,
            &worker_tests,
            "vm-attestation",
            Timestamp::from_secs(1_700_000_000),
            ContentHash::hash(b"op-1"),
        )
        .expect("valid record")
    }

    fn sample_record() -> JulesWorkerRecord {
        sample_record_with_diff(SAMPLE_DIFF)
    }

    fn signed_bundle(
        record: &JulesWorkerRecord,
        tests: Vec<ExecutedTestSummary>,
        passed: bool,
        key: &SigningKey,
        signer_id: &str,
    ) -> VerificationBundle {
        let mut bundle = VerificationBundle {
            operation_id: ContentHash::hash(b"op-1"),
            session_id: record.session_id.clone(),
            diff_digest: record.diff_digest,
            modified_paths: vec!["a.rs".into()],
            disallowed_paths: vec![],
            executed_tests: tests,
            passed,
            verified_at: Timestamp::from_secs(1_700_000_010),
            signer_key_id: signer_id.into(),
            signature: vec![],
        };
        let payload = bundle.signing_payload().unwrap();
        bundle.signature = key.sign(payload.as_bytes()).to_bytes().to_vec();
        bundle
    }

    #[test]
    fn default_policy_requires_review_even_when_all_tests_pass() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let policy = ReviewPolicy::default();
        assert!(!policy.max_diff_digest_allowed_to_autaccept);
        assert!(!policy.allowed_test_commands.is_empty());
        let router = ReviewRouter::new(policy);
        assert_eq!(
            router.decide(&record, Some(&bundle), &keys, SAMPLE_DIFF),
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
            router.decide(&record, Some(&bundle), &keys, SAMPLE_DIFF),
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
            router.decide(&record, None, &keys, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );

        // 2. Tampered bundle (mutated passed/tests after signing) -> AutoReject
        let mut tampered =
            signed_bundle(&record, vec![failing_summary()], false, &key, VERIFIER_ID);
        tampered.passed = true;
        tampered.executed_tests[0].exit_code = 0;
        assert_eq!(
            router.decide(&record, Some(&tampered), &keys, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );

        // 3. Different diff_digest -> AutoReject
        let mut wrong_diff =
            signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        wrong_diff.diff_digest = ContentHash::hash(b"different-diff");
        let payload = wrong_diff.signing_payload().unwrap();
        wrong_diff.signature = key.sign(payload.as_bytes()).to_bytes().to_vec();
        assert_eq!(
            router.decide(&record, Some(&wrong_diff), &keys, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );

        // 4. Untrusted signer -> AutoReject
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let untrusted = signed_bundle(&record, vec![passing_summary()], true, &rogue_key, "rogue");
        assert_eq!(
            router.decide(&record, Some(&untrusted), &keys, SAMPLE_DIFF),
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
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, Some(&bundle), &keys, SAMPLE_DIFF),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn failed_tests_above_threshold_auto_rejects() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(
            &record,
            vec![passing_summary(), failing_summary()],
            false,
            &key,
            VERIFIER_ID,
        );
        let router = ReviewRouter::new(ReviewPolicy::default());
        assert_eq!(
            router.decide(&record, Some(&bundle), &keys, SAMPLE_DIFF),
            ReviewDecision::AutoReject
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
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, Some(&bundle), &keys, SAMPLE_DIFF),
            ReviewDecision::ReviewRequired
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
            router.decide(&empty_session, Some(&b1), &keys, SAMPLE_DIFF),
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
            router.decide(&zero_record_hash, Some(&b2), &keys, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );

        let mut zero_diff = sample_record();
        zero_diff.diff_digest = ContentHash::ZERO;
        let b3 = signed_bundle(&zero_diff, vec![passing_summary()], true, &key, VERIFIER_ID);
        assert_eq!(
            router.decide(&zero_diff, Some(&b3), &keys, SAMPLE_DIFF),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn non_allowlisted_or_chained_test_commands_never_auto_accept() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        for cmd in ["true", "echo ok", "cargo test && true", "cargo test; ls"] {
            let summary = ExecutedTestSummary {
                command: cmd.into(),
                exit_code: 0,
                stdout_digest: ContentHash::hash(b"ok"),
                stderr_digest: ContentHash::hash(b""),
            };
            let bundle = signed_bundle(&record, vec![summary], true, &key, VERIFIER_ID);
            assert_eq!(
                router.decide(&record, Some(&bundle), &keys, SAMPLE_DIFF),
                ReviewDecision::ReviewRequired,
                "command '{cmd}' must not trigger AutoAccept"
            );
        }
    }

    #[test]
    fn diff_touching_protected_safety_or_eval_paths_requires_review() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let containment_diff =
            "diff --git a/crates/arkhe-jules-kernel/src/containment.rs b/crates/arkhe-jules-kernel/src/containment.rs\n+fn x() {}\n";
        let record_c = sample_record_with_diff(containment_diff);
        let bundle_c = signed_bundle(&record_c, vec![passing_summary()], true, &key, VERIFIER_ID);
        assert_eq!(
            router.decide(&record_c, Some(&bundle_c), &keys, containment_diff),
            ReviewDecision::ReviewRequired
        );

        let eval_diff =
            "diff --git a/arkhe/crates/arkhe-verify/src/eval.rs b/arkhe/crates/arkhe-verify/src/eval.rs\n+fn y() {}\n";
        let record_e = sample_record_with_diff(eval_diff);
        let bundle_e = signed_bundle(&record_e, vec![passing_summary()], true, &key, VERIFIER_ID);
        assert_eq!(
            router.decide(&record_e, Some(&bundle_e), &keys, eval_diff),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn oversized_diff_requires_review_even_with_passing_allowlisted_tests() {
        let (key, keys) = verifier_keys();
        let mut big_diff = String::from("diff --git a/a.rs b/a.rs\n");
        for i in 0..20 {
            big_diff.push_str(&format!("+let x{i} = {i};\n"));
        }
        let record = sample_record_with_diff(&big_diff);
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_auto_accept_diff_lines: 10,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, Some(&bundle), &keys, &big_diff),
            ReviewDecision::ReviewRequired
        );
    }
}
