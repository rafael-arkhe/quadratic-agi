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
}

impl Default for ReviewPolicy {
    fn default() -> Self {
        Self {
            max_diff_digest_allowed_to_autaccept: false,
            max_failed_tests_for_review: 0,
            reject_on_any_failure: true,
        }
    }
}

pub struct ReviewRouter {
    pub policy: ReviewPolicy,
}

impl ReviewRouter {
    pub fn new(policy: ReviewPolicy) -> Self {
        Self { policy }
    }

    /// Decides based on the `JulesWorkerRecord` and an independently signed `VerificationBundle`.
    /// Fails closed: rejects malformed records, missing/tampered/untrusted bundles, disallowed
    /// modified paths, or `diff_digest` mismatches, and never trusts worker-reported `BashOutput`
    /// exit codes for `AutoAccept`.
    pub fn decide(
        &self,
        record: &JulesWorkerRecord,
        bundle: Option<&VerificationBundle>,
        keys: &TrustedKeyRegistry,
    ) -> ReviewDecision {
        if record.session_id.is_empty()
            || record.record_hash == ContentHash::ZERO
            || record.diff_digest == ContentHash::ZERO
        {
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

        if self.policy.max_diff_digest_allowed_to_autaccept {
            ReviewDecision::AutoAccept
        } else {
            ReviewDecision::ReviewRequired
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_jules_core::{ExecutedTestSummary, Timestamp};
    use arkhe_jules_worker::JulesTestResult;
    use ed25519_dalek::{Signer, SigningKey};

    const VERIFIER_ID: &str = "verifier-1";

    fn verifier_keys() -> (SigningKey, TrustedKeyRegistry) {
        let key = SigningKey::from_bytes(&[33u8; 32]);
        let mut keys = TrustedKeyRegistry::new();
        keys.register(VERIFIER_ID, SignerRole::Verifier, key.verifying_key());
        (key, keys)
    }

    fn passing_worker_test() -> JulesTestResult {
        JulesTestResult {
            command: "cargo test".into(),
            stdout: "ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    fn sample_record() -> JulesWorkerRecord {
        JulesWorkerRecord::from_session(
            "sessions/123".into(),
            &serde_json::json!({"step": 1}),
            "diff --git a/a.rs b/a.rs",
            &[passing_worker_test()],
            "attestation-json",
            Timestamp::from_secs(1_700_000_000),
            ContentHash::hash(b"op-1"),
        )
        .expect("valid record")
    }

    fn signed_bundle(
        record: &JulesWorkerRecord,
        executed_tests: Vec<ExecutedTestSummary>,
        passed: bool,
        key: &SigningKey,
        key_id: &str,
    ) -> VerificationBundle {
        let mut bundle = VerificationBundle {
            operation_id: ContentHash::hash(b"op-1"),
            session_id: record.session_id.clone(),
            diff_digest: record.diff_digest,
            modified_paths: vec!["a.rs".into()],
            disallowed_paths: vec![],
            executed_tests,
            passed,
            verified_at: Timestamp::from_secs(1_700_000_010),
            signer_key_id: key_id.into(),
            signature: vec![],
        };
        let payload = bundle.signing_payload().unwrap();
        bundle.signature = key.sign(payload.as_bytes()).to_bytes().to_vec();
        bundle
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

    #[test]
    fn default_policy_requires_review_even_when_signed_bundle_passes() {
        let (key, keys) = verifier_keys();
        let record = sample_record();
        let bundle = signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        let router = ReviewRouter::new(ReviewPolicy::default());
        assert_eq!(
            router.decide(&record, Some(&bundle), &keys),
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
            router.decide(&record, Some(&bundle), &keys),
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
            router.decide(&record, None, &keys),
            ReviewDecision::AutoReject
        );

        // 2. Tampered bundle (mutated passed/tests after signing) -> AutoReject
        let mut tampered =
            signed_bundle(&record, vec![failing_summary()], false, &key, VERIFIER_ID);
        tampered.passed = true;
        tampered.executed_tests[0].exit_code = 0;
        assert_eq!(
            router.decide(&record, Some(&tampered), &keys),
            ReviewDecision::AutoReject
        );

        // 3. Different diff_digest -> AutoReject
        let mut wrong_diff =
            signed_bundle(&record, vec![passing_summary()], true, &key, VERIFIER_ID);
        wrong_diff.diff_digest = ContentHash::hash(b"different-diff");
        let payload = wrong_diff.signing_payload().unwrap();
        wrong_diff.signature = key.sign(payload.as_bytes()).to_bytes().to_vec();
        assert_eq!(
            router.decide(&record, Some(&wrong_diff), &keys),
            ReviewDecision::AutoReject
        );

        // 4. Untrusted signer -> AutoReject
        let rogue_key = SigningKey::from_bytes(&[99u8; 32]);
        let untrusted = signed_bundle(&record, vec![passing_summary()], true, &rogue_key, "rogue");
        assert_eq!(
            router.decide(&record, Some(&untrusted), &keys),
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
            router.decide(&record, Some(&bundle), &keys),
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
            router.decide(&record, Some(&bundle), &keys),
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
        });
        assert_eq!(
            router.decide(&record, Some(&bundle), &keys),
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
            router.decide(&empty_session, Some(&b1), &keys),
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
            router.decide(&zero_record_hash, Some(&b2), &keys),
            ReviewDecision::AutoReject
        );

        let mut zero_diff = sample_record();
        zero_diff.diff_digest = ContentHash::ZERO;
        let b3 = signed_bundle(&zero_diff, vec![passing_summary()], true, &key, VERIFIER_ID);
        assert_eq!(
            router.decide(&zero_diff, Some(&b3), &keys),
            ReviewDecision::AutoReject
        );
    }
}
