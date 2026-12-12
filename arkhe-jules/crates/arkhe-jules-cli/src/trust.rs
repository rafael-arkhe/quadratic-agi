use anyhow::{Context, Result};
#[cfg(test)]
use arkhe_jules_core::WorkerExecutionRecord;
use arkhe_jules_kernel::{SignerRole, TrustedKeyRegistry};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const ENV_TRUST_BUNDLE: &str = "ARKHE_TRUST_BUNDLE";
pub const ENV_TRUST_BUNDLE_DIGEST: &str = "ARKHE_TRUST_BUNDLE_DIGEST";
pub const ENV_WORKER_KEY_PATH: &str = "ARKHE_WORKER_KEY_PATH";
pub const ENV_WORKER_SIGNING_KEY: &str = "ARKHE_WORKER_SIGNING_KEY";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustBundleRole {
    Approver,
    Verifier,
    Worker,
}

impl From<TrustBundleRole> for SignerRole {
    fn from(role: TrustBundleRole) -> Self {
        match role {
            TrustBundleRole::Approver => SignerRole::Approver,
            TrustBundleRole::Verifier => SignerRole::Verifier,
            TrustBundleRole::Worker => SignerRole::Worker,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBundleKeyEntry {
    pub key_id: String,
    pub role: TrustBundleRole,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustBundleFile {
    pub version: u32,
    pub keys: Vec<TrustBundleKeyEntry>,
}

#[derive(Debug, Clone)]
pub struct LoadedTrustBundle {
    pub registry: TrustedKeyRegistry,
    pub sha256_digest: String,
}

pub fn decode_fixed_hex<const N: usize>(input: &str, label: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(input).with_context(|| format!("invalid hex for {label}"))?;
    if bytes.len() != N {
        anyhow::bail!("{label} must be {N} bytes (got {})", bytes.len());
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

pub fn resolve_trust_bundle_path(cli_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = cli_path {
        if path.as_os_str().is_empty() {
            anyhow::bail!("--trust-bundle path must not be empty");
        }
        return Ok(path.to_path_buf());
    }
    match std::env::var(ENV_TRUST_BUNDLE) {
        Ok(val) if !val.trim().is_empty() => Ok(PathBuf::from(val)),
        _ => anyhow::bail!(
            "missing trust bundle configuration: pass --trust-bundle or set {ENV_TRUST_BUNDLE}"
        ),
    }
}

pub fn load_trust_bundle(path: &Path, expected_digest: Option<&str>) -> Result<LoadedTrustBundle> {
    let raw_bytes = std::fs::read(path)
        .with_context(|| format!("failed to read trust bundle '{}'", path.display()))?;
    if raw_bytes.is_empty() || raw_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        anyhow::bail!("trust bundle '{}' is empty", path.display());
    }

    let actual_digest_bytes: [u8; 32] = Sha256::digest(&raw_bytes).into();
    let actual_digest = hex::encode(actual_digest_bytes);

    if let Some(expected) = expected_digest {
        let trimmed = expected.trim();
        if trimmed.is_empty() {
            anyhow::bail!("{ENV_TRUST_BUNDLE_DIGEST} is set but empty");
        }
        let hex_part = trimmed
            .strip_prefix("sha256:")
            .or_else(|| trimmed.strip_prefix("SHA256:"))
            .unwrap_or(trimmed);
        let expected_bytes = decode_fixed_hex::<32>(hex_part, "trust_bundle_digest")?;
        if expected_bytes != actual_digest_bytes {
            anyhow::bail!(
                "trust bundle SHA-256 digest mismatch for '{}': expected {}, got {}",
                path.display(),
                hex::encode(expected_bytes),
                actual_digest
            );
        }
    }

    let bundle: TrustBundleFile = serde_json::from_slice(&raw_bytes)
        .with_context(|| format!("malformed trust bundle JSON in '{}'", path.display()))?;

    if bundle.version != 1 {
        anyhow::bail!(
            "unsupported trust bundle version {} in '{}' (expected 1)",
            bundle.version,
            path.display()
        );
    }

    if bundle.keys.is_empty() {
        anyhow::bail!("trust bundle '{}' contains no keys", path.display());
    }

    let mut registry = TrustedKeyRegistry::new();
    for entry in bundle.keys {
        let key_id = entry.key_id.trim();
        if key_id.is_empty() || key_id != entry.key_id {
            anyhow::bail!(
                "invalid key_id '{}' in trust bundle '{}'",
                entry.key_id,
                path.display()
            );
        }
        if registry.get(key_id).is_some() {
            anyhow::bail!(
                "duplicate key_id '{}' in trust bundle '{}'",
                key_id,
                path.display()
            );
        }
        let pubkey_bytes = decode_fixed_hex::<32>(entry.public_key.trim(), "public_key")?;
        let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes).map_err(|e| {
            anyhow::anyhow!(
                "invalid Ed25519 public_key for '{}' in trust bundle '{}': {e}",
                key_id,
                path.display()
            )
        })?;
        registry.register(entry.key_id, entry.role.into(), verifying_key);
    }

    Ok(LoadedTrustBundle {
        registry,
        sha256_digest: actual_digest,
    })
}

pub fn load_worker_signing_key_from_env() -> Result<SigningKey> {
    let key_path = std::env::var(ENV_WORKER_KEY_PATH)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from);
    let env_seed = std::env::var(ENV_WORKER_SIGNING_KEY)
        .ok()
        .filter(|v| !v.trim().is_empty());
    load_worker_signing_key(key_path.as_deref(), env_seed.as_deref())
}

pub fn load_worker_signing_key(
    key_path: Option<&Path>,
    env_seed: Option<&str>,
) -> Result<SigningKey> {
    if let Some(path) = key_path {
        let mut file = std::fs::File::open(path)
            .with_context(|| format!("failed to open worker key file '{}'", path.display()))?;
        let metadata = file
            .metadata()
            .with_context(|| format!("failed to inspect worker key file '{}'", path.display()))?;
        if !metadata.is_file() {
            anyhow::bail!("worker key path '{}' is not a regular file", path.display());
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = metadata.permissions().mode();
            if (mode & 0o077) != 0 {
                anyhow::bail!(
                    "worker key file '{}' has insecure permissions {:04o}; group and world permissions are forbidden (expected 0600 or 0400)",
                    path.display(),
                    mode & 0o7777
                );
            }
        }

        let mut contents = String::new();
        file.read_to_string(&mut contents)
            .with_context(|| format!("failed to read worker key file '{}'", path.display()))?;
        let trimmed = contents.trim();
        if trimmed.is_empty() {
            anyhow::bail!("worker key file '{}' is empty", path.display());
        }
        let seed = decode_fixed_hex::<32>(trimmed, "worker_signing_key")?;
        return Ok(SigningKey::from_bytes(&seed));
    }

    if let Some(seed_hex) = env_seed {
        let trimmed = seed_hex.trim();
        if trimmed.is_empty() {
            anyhow::bail!("{ENV_WORKER_SIGNING_KEY} is set but empty");
        }
        let seed = decode_fixed_hex::<32>(trimmed, "worker_signing_key")?;
        return Ok(SigningKey::from_bytes(&seed));
    }

    anyhow::bail!(
        "missing worker signing key: configure {ENV_WORKER_KEY_PATH} or {ENV_WORKER_SIGNING_KEY}"
    )
}

pub fn verify_worker_key_matches_bundle(
    worker_key: &SigningKey,
    registry: &TrustedKeyRegistry,
    module_id: &str,
) -> Result<()> {
    let trusted = registry.get(module_id).ok_or_else(|| {
        anyhow::anyhow!("worker key '{module_id}' is not registered in the trust bundle")
    })?;
    if trusted.role != SignerRole::Worker {
        anyhow::bail!(
            "key '{module_id}' in trust bundle has role {:?}, expected Worker",
            trusted.role
        );
    }
    if trusted.verifying_key != worker_key.verifying_key() {
        anyhow::bail!(
            "loaded worker signing key does not match registered Worker public key for '{module_id}' in trust bundle"
        );
    }
    Ok(())
}

/// Offline auditor verification of emitted CLI JSON output using only the trust bundle file.
#[cfg(test)]
pub fn verify_worker_record_offline(
    output_json: &[u8],
    trust_bundle_path: &Path,
    expected_bundle_digest: Option<&str>,
) -> Result<()> {
    let bundle = load_trust_bundle(trust_bundle_path, expected_bundle_digest)?;
    let value: serde_json::Value =
        serde_json::from_slice(output_json).context("invalid CLI output JSON")?;

    let emitted_digest = value
        .get("trust_bundle_digest")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("missing trust_bundle_digest in CLI output"))?;
    if emitted_digest != bundle.sha256_digest {
        anyhow::bail!(
            "CLI output trust_bundle_digest ({emitted_digest}) does not match trust bundle ({})",
            bundle.sha256_digest
        );
    }

    let worker_key_id = value
        .get("worker_key_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("missing worker_key_id in CLI output"))?;

    let wer_value = value
        .get("wer")
        .ok_or_else(|| anyhow::anyhow!("missing wer in CLI output"))?;
    let wer: WorkerExecutionRecord =
        serde_json::from_value(wer_value.clone()).context("invalid wer in CLI output")?;

    if wer.module_id != worker_key_id {
        anyhow::bail!(
            "wer.module_id ('{}') does not match worker_key_id ('{worker_key_id}')",
            wer.module_id
        );
    }

    let computed = wer.compute_hash()?;
    if computed != wer.record_hash {
        anyhow::bail!(
            "wer record_hash mismatch: declared {}, computed {}",
            wer.record_hash,
            computed
        );
    }

    let sig_bytes = wer
        .signature
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing signature on WorkerExecutionRecord"))?;

    bundle
        .registry
        .verify_strict(
            worker_key_id,
            SignerRole::Worker,
            wer.record_hash.as_bytes(),
            sig_bytes,
        )
        .map_err(|e| anyhow::anyhow!("offline WorkerExecutionRecord verification failed: {e:?}"))?;

    Ok(())
}
