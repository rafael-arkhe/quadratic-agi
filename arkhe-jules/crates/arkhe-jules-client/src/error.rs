use arkhe_jules_core::ContentHash;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum JulesError {
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("http client build error: {0}")]
    ClientBuild(String),
    #[error("decode error: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("dispatch permit parameters digest mismatch: expected {expected}, actual {actual}")]
    PermitParametersMismatch {
        expected: ContentHash,
        actual: ContentHash,
    },
    #[error("session failed: {0}")]
    SessionFailed(String),
    #[error("no diff produced")]
    NoDiff,
    #[error("no plan artifact produced by session")]
    MissingPlan,
    #[error("no verifiable session attestation quote produced by session")]
    MissingAttestation,
    #[error("invalid session attestation quote: {0}")]
    InvalidAttestation(String),
    #[error("http redirect rejected with status {0}")]
    UnexpectedRedirect(u16),
    #[error("timeout after {0} polls")]
    Timeout(u32),
}

impl JulesError {
    /// Returns `true` when the remote side effect is ambiguous (e.g. transport drop,
    /// request timeout, or 5xx server error where the session may have been created remotely).
    pub fn is_ambiguous(&self) -> bool {
        match self {
            Self::Http(err) => {
                err.is_timeout()
                    || err.is_connect()
                    || err.is_request()
                    || err.is_body()
                    || err.status().is_some_and(|s| {
                        s.is_server_error() || s == reqwest::StatusCode::REQUEST_TIMEOUT
                    })
            }
            Self::Timeout(_) => true,
            Self::ClientBuild(_)
            | Self::Decode(_)
            | Self::PermitParametersMismatch { .. }
            | Self::SessionFailed(_)
            | Self::NoDiff
            | Self::MissingPlan
            | Self::MissingAttestation
            | Self::InvalidAttestation(_)
            | Self::UnexpectedRedirect(_) => false,
        }
    }

    /// Returns `true` when a dispatch failure has an ambiguous remote outcome
    /// (requiring `ManualReconciliationRequired`), and `false` for definite rejections
    /// (client build/permit mismatch or HTTP 4xx other than 408 Request Timeout).
    pub fn is_ambiguous_dispatch_failure(&self) -> bool {
        match self {
            Self::Http(err) => match err.status() {
                Some(status) => {
                    !(status.is_client_error() && status != reqwest::StatusCode::REQUEST_TIMEOUT)
                }
                None => true,
            },
            Self::ClientBuild(_)
            | Self::PermitParametersMismatch { .. }
            | Self::UnexpectedRedirect(_) => false,
            Self::Decode(_)
            | Self::Timeout(_)
            | Self::SessionFailed(_)
            | Self::NoDiff
            | Self::MissingPlan
            | Self::MissingAttestation
            | Self::InvalidAttestation(_) => true,
        }
    }
}
