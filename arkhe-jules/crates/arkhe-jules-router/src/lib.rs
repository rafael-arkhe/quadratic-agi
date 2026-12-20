use arkhe_jules_core::{
    extract_modified_paths_from_diff, normalize_diff_path, ContentHash, SessionAttestationQuote,
    Timestamp, VerificationBundle,
};
use arkhe_jules_kernel::{verify_session_attestation_quote, SignerRole, TrustedKeyRegistry};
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
                "arkhe-jules-safety-sidecar/".into(),
                "arkhe-jules-journal/".into(),
                "arkhe-jules-daemon/".into(),
                "arkhe-jules-verifier/".into(),
                "arkhe-jules-core/".into(),
                "arkhe-verify/".into(),
                ".github/workflows/".into(),
                "Cargo.toml".into(),
                "Cargo.lock".into(),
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

fn is_symlink_marker(path: &str) -> bool {
    path == "symlink:120000" || path.starts_with("symlink:120000:")
}

fn path_matches_protected_pattern(path: &str, protected_patterns: &[String]) -> bool {
    let path_lower = path.to_ascii_lowercase();
    protected_patterns.iter().any(|pattern| {
        let pat_lower = pattern.to_ascii_lowercase();
        !pat_lower.is_empty() && path_lower.contains(&pat_lower)
    })
}

fn diff_touches_protected_path(
    diff: &str,
    bundle_modified_paths: &[String],
    protected_patterns: &[String],
) -> bool {
    let extracted_paths = extract_modified_paths_from_diff(diff);

    // Fail closed when a non-empty diff yields no parsed paths or contains symlink markers.
    if !diff.trim().is_empty() && extracted_paths.is_empty() {
        return true;
    }
    if extracted_paths.iter().any(|p| is_symlink_marker(p)) {
        return true;
    }

    let mut normalized_bundle_paths = Vec::with_capacity(bundle_modified_paths.len());
    for raw in bundle_modified_paths {
        if is_symlink_marker(raw) {
            return true;
        }
        if let Some(norm) = normalize_diff_path(raw, false) {
            if is_symlink_marker(&norm) {
                return true;
            }
            normalized_bundle_paths.push(norm);
        } else if !raw.trim().is_empty() {
            normalized_bundle_paths.push(raw.trim().to_string());
        }
    }

    if protected_patterns.is_empty() {
        return false;
    }

    extracted_paths
        .iter()
        .chain(normalized_bundle_paths.iter())
        .any(|path| path_matches_protected_pattern(path, protected_patterns))
}

pub struct ReviewRouter {
    pub policy: ReviewPolicy,
}

impl ReviewRouter {
    pub fn new(policy: ReviewPolicy) -> Self {
        Self { policy }
    }

    /// Decides based on the `JulesWorkerRecord`, an independently signed `VerificationBundle`,
    /// the verified `TrustedKeyRegistry`, the extracted diff, and the expected `operation_id`.
    /// Fails closed: rejects malformed records, zero or mismatched `operation_id`,
    /// missing/tampered/untrusted bundles, disallowed modified paths, or `diff_digest`
    /// mismatches; never auto-accepts when zero allowlisted tests ran, when the diff exceeds
    /// the line threshold, when protected safety/policy/eval paths or symlinks are modified,
    /// when a non-empty diff yields no parsed paths, or when auto-accept is disabled by policy.
    pub fn decide(
        &self,
        record: &JulesWorkerRecord,
        bundle: Option<&VerificationBundle>,
        keys: &TrustedKeyRegistry,
        diff: &str,
        expected_operation_id: ContentHash,
        raw_attestation: Option<&str>,
    ) -> ReviewDecision {
        if record.session_id.is_empty()
            || record.record_hash == ContentHash::ZERO
            || record.diff_digest == ContentHash::ZERO
            || expected_operation_id == ContentHash::ZERO
        {
            return ReviewDecision::AutoReject;
        }

        if ContentHash::hash(diff.as_bytes()) != record.diff_digest {
            return ReviewDecision::AutoReject;
        }

        let Some(bundle) = bundle else {
            return ReviewDecision::AutoReject;
        };

        if bundle.diff_digest != record.diff_digest
            || bundle.session_id != record.session_id
            || bundle.operation_id != expected_operation_id
        {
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

        if diff_touches_protected_path(
            diff,
            &bundle.modified_paths,
            &self.policy.protected_path_patterns,
        ) {
            return ReviewDecision::ReviewRequired;
        }

        // Fail closed: AutoAccept requires a cryptographically verified SessionAttestationQuote
        // bound to this session_id, diff_digest, and a SignerRole::Verifier key in keys.
        let Some(raw_quote) = raw_attestation.map(str::trim).filter(|s| !s.is_empty()) else {
            return ReviewDecision::ReviewRequired;
        };
        let Ok(quote) = serde_json::from_str::<SessionAttestationQuote>(raw_quote) else {
            return ReviewDecision::ReviewRequired;
        };
        if verify_session_attestation_quote(
            &quote,
            &record.session_id,
            record.diff_digest,
            keys,
            Timestamp::now(),
        )
        .is_err()
        {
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

    const VERIFIER_ID: &str = "verifier-1";
    const SAMPLE_DIFF: &str = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n+fn ok() {}\n";

    fn sample_op_id() -> ContentHash {
        ContentHash::hash(b"op-1")
    }

    fn verifier_keys() -> (SigningKey, TrustedKeyRegistry) {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let mut keys =
            TrustedKeyRegistry::try_new(ContentHash::hash(b"router-test-weights")).unwrap();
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
            workload_id: ContentHash::hash(b"verifier-workload-v1"),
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

    fn signed_attestation_quote(
        record: &JulesWorkerRecord,
        key: &SigningKey,
        signer_id: &str,
        issued_at: Timestamp,
    ) -> String {
        let mut quote = SessionAttestationQuote {
            session_name: record.session_id.clone(),
            provider: "gcp-confidential-vm".into(),
            workload_id: ContentHash::hash(b"session-workload-v1"),
            quote_digest: ContentHash::hash(b"tee-quote-1"),
            diff_digest: record.diff_digest,
            issued_at,
            signer_key_id: signer_id.into(),
            signature_hex: String::new(),
        };
        let payload = quote.signing_payload().unwrap();
        quote.signature_hex = key
            .sign(payload.as_bytes())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        quote.canonical_json().unwrap()
    }

    #[test]
    fn default_policy_requires_review_even_when_all_tests_pass() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let policy = ReviewPolicy::default();
        assert!(!policy.max_diff_digest_allowed_to_autaccept);
        assert!(!policy.allowed_test_commands.is_empty());
        let router = ReviewRouter::new(policy);
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn auto_accept_allowed_when_policy_enabled_and_signed_bundle_passes() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::AutoAccept
        );
    }

    #[test]
    fn missing_or_invalid_attestation_quote_downgrades_auto_accept_to_review_required() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        // 1. Missing attestation -> ReviewRequired
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                None
            ),
            ReviewDecision::ReviewRequired
        );

        // 2. Spoofed non-JSON string -> ReviewRequired
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some("spoofed-attestation")
            ),
            ReviewDecision::ReviewRequired
        );

        // 3. Stale timestamp -> ReviewRequired
        let stale_quote = signed_attestation_quote(
            &record,
            &key,
            VERIFIER_ID,
            Timestamp::from_secs(1_700_000_000),
        );
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&stale_quote)
            ),
            ReviewDecision::ReviewRequired
        );

        // 4. Untrusted signer -> ReviewRequired
        let rogue_key = SigningKey::from_bytes(&[88u8; 32]);
        let rogue_quote =
            signed_attestation_quote(&record, &rogue_key, "rogue-verifier", Timestamp::now());
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&rogue_quote)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn rejects_missing_tampered_untrusted_or_diff_mismatched_bundle_even_if_worker_tests_exit_zero()
    {
        let (key, keys) = verifier_keys();
        let record = sample_record(); // worker-reported BashOutput has exit_code: 0
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        // 1. Missing bundle -> AutoReject
        assert_eq!(
            router.decide(
                &record,
                None,
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::AutoReject
        );

        // 2. Tampered bundle (mutated passed/tests after signing) -> AutoReject
        let mut tampered =
            signed_bundle(&record, vec![failing_summary()], false, &key, VERIFIER_ID);
        tampered.passed = true;
        tampered.executed_tests[0].exit_code = 0;
        assert_eq!(
            router.decide(
                &record,
                Some(&tampered),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::AutoReject
        );

        // 3. Different diff_digest -> AutoReject
        let mut wrong_diff =
            signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        wrong_diff.diff_digest = ContentHash::hash(b"different-diff");
        let payload = wrong_diff.signing_payload().unwrap();
        wrong_diff.signature = key.sign(payload.as_bytes()).to_bytes().to_vec();
        assert_eq!(
            router.decide(
                &record,
                Some(&wrong_diff),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::AutoReject
        );

        // 4. Untrusted signer -> AutoReject
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let untrusted = signed_bundle(&record, vec![passing_summary()], true, &rogue_key, "rogue");
        assert_eq!(
            router.decide(
                &record,
                Some(&untrusted),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn zero_executed_tests_never_auto_accepts_even_when_policy_allows() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![], true, &key, VERIFIER_ID);
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_failed_tests_for_review: 1,
            reject_on_any_failure: false,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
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
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy::default());
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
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
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_failed_tests_for_review: 1,
            reject_on_any_failure: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn rejects_record_with_mismatched_diff_digest() {
        let (key, keys) = verifier_keys();
        let mut record = sample_record();
        record.diff_digest = ContentHash::hash(b"tampered");
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn bundle_passed_false_with_zero_failed_exit_codes_requires_review() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], false, &key, VERIFIER_ID);
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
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
            router.decide(
                &empty_session,
                Some(&b1),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                None
            ),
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
            router.decide(
                &zero_record_hash,
                Some(&b2),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                None
            ),
            ReviewDecision::AutoReject
        );

        let mut zero_diff = sample_record();
        zero_diff.diff_digest = ContentHash::ZERO;
        let b3 = signed_bundle(&zero_diff, vec![passing_summary()], true, &key, VERIFIER_ID);
        assert_eq!(
            router.decide(
                &zero_diff,
                Some(&b3),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                None
            ),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn non_allowlisted_or_chained_test_commands_never_auto_accept() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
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
                router.decide(
                    &record,
                    Some(&bundle),
                    &keys,
                    SAMPLE_DIFF,
                    sample_op_id(),
                    Some(&quote)
                ),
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
        let quote_c = signed_attestation_quote(&record_c, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_c,
                Some(&bundle_c),
                &keys,
                containment_diff,
                sample_op_id(),
                Some(&quote_c)
            ),
            ReviewDecision::ReviewRequired
        );

        let eval_diff =
            "diff --git a/arkhe/crates/arkhe-verify/src/eval.rs b/arkhe/crates/arkhe-verify/src/eval.rs\n+fn y() {}\n";
        let record_e = sample_record_with_diff(eval_diff);
        let bundle_e = signed_bundle(&record_e, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote_e = signed_attestation_quote(&record_e, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_e,
                Some(&bundle_e),
                &keys,
                eval_diff,
                sample_op_id(),
                Some(&quote_e)
            ),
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
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_auto_accept_diff_lines: 10,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                &big_diff,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn c_escaped_and_quoted_protected_paths_require_review() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let escaped_workflow_diff = "diff --git \"a/\\056github/workflows/ci.yml\" \"b/\\056github/workflows/ci.yml\"\n--- \"a/\\056github/workflows/ci.yml\"\n+++ \"b/\\056github/workflows/ci.yml\"\n+name: pwn\n";
        let record_w = sample_record_with_diff(escaped_workflow_diff);
        let bundle_w = signed_bundle(&record_w, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote_w = signed_attestation_quote(&record_w, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_w,
                Some(&bundle_w),
                &keys,
                escaped_workflow_diff,
                sample_op_id(),
                Some(&quote_w)
            ),
            ReviewDecision::ReviewRequired
        );

        let quoted_spaces_diff = "diff --git \"a/.github/workflows/evil job.yml\" \"b/.github/workflows/evil job.yml\"\n--- /dev/null\n+++ \"b/.github/workflows/evil job.yml\"\n+name: pwn\n";
        let record_s = sample_record_with_diff(quoted_spaces_diff);
        let bundle_s = signed_bundle(&record_s, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote_s = signed_attestation_quote(&record_s, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_s,
                Some(&bundle_s),
                &keys,
                quoted_spaces_diff,
                sample_op_id(),
                Some(&quote_s)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn redundant_slashes_and_dot_segments_in_protected_paths_require_review() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let obfuscated_diff = "diff --git a/./arkhe-jules-kernel//src/./lib.rs b/./arkhe-jules-kernel//src/./lib.rs\n--- a/./arkhe-jules-kernel//src/./lib.rs\n+++ b/./arkhe-jules-kernel//src/./lib.rs\n+fn x() {}\n";
        let record = sample_record_with_diff(obfuscated_diff);
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                obfuscated_diff,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn rename_and_copy_headers_touching_protected_paths_require_review() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let rename_diff =
            "similarity index 100%\nrename from arkhe-jules-core/src/lib.rs\nrename to benign.rs\n";
        let record_r = sample_record_with_diff(rename_diff);
        let bundle_r = signed_bundle(&record_r, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote_r = signed_attestation_quote(&record_r, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_r,
                Some(&bundle_r),
                &keys,
                rename_diff,
                sample_op_id(),
                Some(&quote_r)
            ),
            ReviewDecision::ReviewRequired
        );

        let copy_diff =
            "similarity index 100%\ncopy from benign.rs\ncopy to arkhe-jules-daemon/src/service.rs\n";
        let record_c = sample_record_with_diff(copy_diff);
        let bundle_c = signed_bundle(&record_c, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote_c = signed_attestation_quote(&record_c, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_c,
                Some(&bundle_c),
                &keys,
                copy_diff,
                sample_op_id(),
                Some(&quote_c)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn bundle_modified_paths_touching_protected_path_requires_review() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let record = sample_record();
        let mut bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        bundle.modified_paths = vec!["./arkhe-jules-verifier//src/./lib.rs".into()];
        let payload = bundle.signing_payload().unwrap();
        bundle.signature = key.sign(payload.as_bytes()).to_bytes().to_vec();
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());

        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                sample_op_id(),
                Some(&quote)
            ),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn newly_protected_crates_and_cargo_manifests_require_review() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let protected_paths = [
            "arkhe-jules/crates/arkhe-jules-safety-sidecar/src/lib.rs",
            "arkhe-jules/crates/arkhe-jules-journal/src/lib.rs",
            "arkhe-jules/crates/arkhe-jules-daemon/src/service.rs",
            "arkhe-jules/crates/arkhe-jules-verifier/src/lib.rs",
            "arkhe-jules/crates/arkhe-jules-core/src/lib.rs",
            "arkhe-jules/Cargo.toml",
            "arkhe-jules/Cargo.lock",
        ];

        for path in protected_paths {
            let diff = format!("diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n+x\n");
            let record = sample_record_with_diff(&diff);
            let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
            let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
            assert_eq!(
                router.decide(
                    &record,
                    Some(&bundle),
                    &keys,
                    &diff,
                    sample_op_id(),
                    Some(&quote)
                ),
                ReviewDecision::ReviewRequired,
                "path '{path}' must require review under default policy"
            );
        }
    }

    #[test]
    fn operation_id_mismatch_or_zero_expected_operation_id_auto_rejects() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote = signed_attestation_quote(&record, &key, VERIFIER_ID, Timestamp::now());
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        // Mismatched operation_id -> AutoReject
        assert_eq!(
            router.decide(
                &record,
                Some(&bundle),
                &keys,
                SAMPLE_DIFF,
                ContentHash::hash(b"op-other"),
                Some(&quote)
            ),
            ReviewDecision::AutoReject
        );

        // Zero expected_operation_id -> AutoReject (even if bundle also has ZERO)
        let mut zero_op_bundle =
            signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        zero_op_bundle.operation_id = ContentHash::ZERO;
        let payload = zero_op_bundle.signing_payload().unwrap();
        zero_op_bundle.signature = key.sign(payload.as_bytes()).to_bytes().to_vec();
        assert_eq!(
            router.decide(
                &record,
                Some(&zero_op_bundle),
                &keys,
                SAMPLE_DIFF,
                ContentHash::ZERO,
                Some(&quote)
            ),
            ReviewDecision::AutoReject
        );
    }

    #[test]
    fn unparseable_non_empty_diff_and_symlink_markers_fail_closed_to_review_required() {
        let (key, keys) = verifier_keys();
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            protected_path_patterns: vec![],
            ..ReviewPolicy::default()
        });

        // Non-empty diff with no recognizable path headers -> ReviewRequired
        let unparseable_diff = "+fn mystery_change() {}\n";
        let record_u = sample_record_with_diff(unparseable_diff);
        let bundle_u = signed_bundle(&record_u, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote_u = signed_attestation_quote(&record_u, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_u,
                Some(&bundle_u),
                &keys,
                unparseable_diff,
                sample_op_id(),
                Some(&quote_u)
            ),
            ReviewDecision::ReviewRequired
        );

        // Symlink mode 120000 diff -> ReviewRequired even with empty protected_path_patterns
        let symlink_diff = "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+target\n";
        let record_l = sample_record_with_diff(symlink_diff);
        let bundle_l = signed_bundle(&record_l, vec![passing_summary()], true, &key, VERIFIER_ID);
        let quote_l = signed_attestation_quote(&record_l, &key, VERIFIER_ID, Timestamp::now());
        assert_eq!(
            router.decide(
                &record_l,
                Some(&bundle_l),
                &keys,
                symlink_diff,
                sample_op_id(),
                Some(&quote_l)
            ),
            ReviewDecision::ReviewRequired
        );
    }
}
