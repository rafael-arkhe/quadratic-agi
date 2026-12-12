use thiserror::Error;

#[derive(Debug, Error)]
pub enum JulesError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("decode error: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("session failed: {0}")]
    SessionFailed(String),
    #[error("no diff produced")]
    NoDiff,
    #[error("timeout after {0} polls")]
    Timeout(u32),
}

impl JulesError {
    /// Returns `true` when the error outcome is ambiguous (remote session may have been created),
    /// requiring `ManualReconciliationRequired`. Returns `false` for definite client rejections
    /// (HTTP 4xx other than 408 Request Timeout).
    pub fn is_ambiguous_dispatch_failure(&self) -> bool {
        match self {
            JulesError::Http(err) => match err.status() {
                Some(status) => {
                    !(status.is_client_error() && status != reqwest::StatusCode::REQUEST_TIMEOUT)
                }
                None => true,
            },
            JulesError::Decode(_) | JulesError::Timeout(_) => true,
            JulesError::SessionFailed(_) | JulesError::NoDiff => true,
        }
    }
}
