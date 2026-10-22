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
