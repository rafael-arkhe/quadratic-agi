use arkhe_jules_core::ContentHash;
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

    /// Decides based on the `JulesWorkerRecord` and observed test results.
    /// Fails closed: rejects malformed or digest-mismatched records, never
    /// auto-accepts when zero tests ran or when auto-accept is disabled by policy.
    pub fn decide(&self, record: &JulesWorkerRecord, tests: &[JulesTestResult]) -> ReviewDecision {
        if record.session_id.is_empty()
            || record.record_hash == ContentHash::ZERO
            || record.diff_digest == ContentHash::ZERO
        {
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
    use arkhe_jules_core::Timestamp;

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

    fn sample_record(tests: &[JulesTestResult]) -> JulesWorkerRecord {
        JulesWorkerRecord::from_session(
            "sessions/123".into(),
            &serde_json::json!({"step": 1}),
            "diff --git a/a.rs b/a.rs",
            tests,
            "vm-attestation",
            Timestamp::from_secs(1_700_000_000),
            ContentHash::hash(b"op-1"),
        )
        .expect("valid record")
    }

    #[test]
    fn default_policy_requires_review_even_when_all_tests_pass() {
        let tests = vec![passing_test()];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy::default());
        assert_eq!(
            router.decide(&record, &tests),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn auto_accept_allowed_when_policy_enabled_and_at_least_one_test_passes() {
        let tests = vec![passing_test()];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(router.decide(&record, &tests), ReviewDecision::AutoAccept);
    }

    #[test]
    fn zero_tests_never_auto_accepts_even_when_policy_allows() {
        let tests: Vec<JulesTestResult> = vec![];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(
            router.decide(&record, &tests),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn failed_tests_above_threshold_auto_rejects() {
        let tests = vec![passing_test(), failing_test()];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy::default());
        assert_eq!(router.decide(&record, &tests), ReviewDecision::AutoReject);
    }

    #[test]
    fn failed_tests_within_threshold_requires_review() {
        let tests = vec![passing_test(), failing_test()];
        let record = sample_record(&tests);
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            max_failed_tests_for_review: 1,
            reject_on_any_failure: true,
        });
        assert_eq!(
            router.decide(&record, &tests),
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
        });
        assert_eq!(
            router.decide(&record, &tests),
            ReviewDecision::ReviewRequired
        );
    }

    #[test]
    fn rejects_record_with_mismatched_test_results_digest() {
        let tests = vec![passing_test()];
        let mut record = sample_record(&tests);
        record.test_results_digest = ContentHash::hash(b"tampered");
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });
        assert_eq!(router.decide(&record, &tests), ReviewDecision::AutoReject);
    }

    #[test]
    fn rejects_record_with_empty_session_or_zero_digests() {
        let tests = vec![passing_test()];
        let router = ReviewRouter::new(ReviewPolicy {
            max_diff_digest_allowed_to_autaccept: true,
            ..ReviewPolicy::default()
        });

        let mut empty_session = sample_record(&tests);
        empty_session.session_id.clear();
        assert_eq!(
            router.decide(&empty_session, &tests),
            ReviewDecision::AutoReject
        );

        let mut zero_record_hash = sample_record(&tests);
        zero_record_hash.record_hash = ContentHash::ZERO;
        assert_eq!(
            router.decide(&zero_record_hash, &tests),
            ReviewDecision::AutoReject
        );

        let mut zero_diff = sample_record(&tests);
        zero_diff.diff_digest = ContentHash::ZERO;
        assert_eq!(
            router.decide(&zero_diff, &tests),
            ReviewDecision::AutoReject
        );
    }
}
