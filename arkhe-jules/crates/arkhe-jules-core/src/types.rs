use crate::hash::ContentHash;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Did(pub String);

impl Did {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Opaque nonce provided by the caller, stable across retries of the same logical operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RequestIdentity(pub ContentHash);

impl RequestIdentity {
    pub fn new(idempotency_key: &[u8]) -> Self {
        Self(ContentHash::hash(idempotency_key))
    }
}

/// Timestamp in seconds since Unix epoch. Sourced from external origin, never from local clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Timestamp(pub i64);

impl Timestamp {
    pub fn now() -> Self {
        // Legitimate use only in POC/test. In production, sourced from transparency log.
        Self(chrono::Utc::now().timestamp())
    }
    pub fn from_secs(s: i64) -> Self {
        Self(s)
    }
}
