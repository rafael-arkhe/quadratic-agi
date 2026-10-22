use arkhe_jules_worker::JulesWorkerRecord;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewDecision {
    AutoAccept,
    ReviewRequired,
    AutoReject,
}

#[derive(Debug, Clone)]
pub struct ReviewPolicy {
    pub max_diff_digest_allowed_to_autaccept: bool,   // trivial: always false in POC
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

pub struct ReviewRouter { pub policy: ReviewPolicy }

impl ReviewRouter {
    pub fn new(policy: ReviewPolicy) -> Self { Self { policy } }

    /// Decides based on the `JulesWorkerRecord` and observed tests.
    /// Note: tests are not in the record (only their digest); caller
    /// passes the observed failure count.
    pub fn decide(&self, _record: &JulesWorkerRecord, failed_tests: u32) -> ReviewDecision {
        if failed_tests == 0 {
            return ReviewDecision::AutoAccept;
        }
        if self.policy.reject_on_any_failure && failed_tests > self.policy.max_failed_tests_for_review {
            return ReviewDecision::AutoReject;
        }
        ReviewDecision::ReviewRequired
    }
}
