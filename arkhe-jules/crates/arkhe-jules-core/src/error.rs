use thiserror::Error;

#[derive(Debug, Error)]
pub enum ArkheError {
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("cbor error: {0}")]
    Cbor(String),
    #[error("missing analysis evidence")]
    MissingAnalysisEvidence,
    #[error("unsupported intent")]
    UnsupportedIntent,
    #[error("canonical encoding failed: {0}")]
    CanonicalEncoding(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

impl From<ciborium::ser::Error<std::io::Error>> for ArkheError {
    fn from(e: ciborium::ser::Error<std::io::Error>) -> Self {
        Self::Cbor(e.to_string())
    }
}
