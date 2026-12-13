use std::time::Duration;

pub use arkhe_jules_safety_sidecar::{
    AsyncSafetyPlane, UnixSafetyPlaneClient, DEFAULT_SIDECAR_TIMEOUT,
};

/// Default timeout for out-of-process async safety-plane IPC calls.
pub const DEFAULT_SAFETY_PLANE_TIMEOUT: Duration = DEFAULT_SIDECAR_TIMEOUT;
