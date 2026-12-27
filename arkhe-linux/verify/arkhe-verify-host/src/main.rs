use arkhe_verify_host::{ArtifactVerification, OfflineTrustRoot};
use std::env;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_BUNDLE_BYTES: usize = 1024 * 1024; // 1 MiB

fn read_bundle_bounded(path: &Path, max_bytes: usize) -> Result<String, String> {
    let file = File::open(path).map_err(|err| err.to_string())?;
    let metadata = file.metadata().map_err(|err| err.to_string())?;
    if metadata.is_file() && metadata.len() > max_bytes as u64 {
        return Err(format!(
            "bundle exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }

    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| err.to_string())?;
    if buf.len() > max_bytes {
        return Err(format!(
            "bundle exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    String::from_utf8(buf).map_err(|_| "bundle file is not valid UTF-8".to_string())
}

struct CliArgs {
    artifact: PathBuf,
    expected_hash: String,
    bundle: PathBuf,
    trust_root: PathBuf,
    max_bytes: Option<usize>,
}

fn usage() -> &'static str {
    "Usage: arkhe-verify-host --artifact <PATH> --expected-hash <SHA256_HEX> --bundle <PATH> --trust-root <PATH> [--max-bytes <BYTES>]"
}

fn parse_args<I>(args: I) -> Result<Option<CliArgs>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let _program = iter.next();

    let mut artifact: Option<PathBuf> = None;
    let mut expected_hash: Option<String> = None;
    let mut bundle: Option<PathBuf> = None;
    let mut trust_root: Option<PathBuf> = None;
    let mut max_bytes: Option<usize> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--artifact" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "Missing value for --artifact".to_string())?;
                artifact = Some(PathBuf::from(value));
            }
            "--expected-hash" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "Missing value for --expected-hash".to_string())?;
                expected_hash = Some(value);
            }
            "--bundle" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "Missing value for --bundle".to_string())?;
                bundle = Some(PathBuf::from(value));
            }
            "--trust-root" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "Missing value for --trust-root".to_string())?;
                trust_root = Some(PathBuf::from(value));
            }
            "--max-bytes" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "Missing value for --max-bytes".to_string())?;
                let parsed = value
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid --max-bytes value: {value}"))?;
                max_bytes = Some(parsed);
            }
            other => {
                return Err(format!("Unknown argument: {other}"));
            }
        }
    }

    let artifact = artifact.ok_or_else(|| "Missing required argument: --artifact".to_string())?;
    let expected_hash =
        expected_hash.ok_or_else(|| "Missing required argument: --expected-hash".to_string())?;
    let bundle = bundle.ok_or_else(|| "Missing required argument: --bundle".to_string())?;
    let trust_root =
        trust_root.ok_or_else(|| "Missing required argument: --trust-root".to_string())?;

    Ok(Some(CliArgs {
        artifact,
        expected_hash,
        bundle,
        trust_root,
        max_bytes,
    }))
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args(env::args()) {
        Ok(Some(parsed)) => parsed,
        Ok(None) => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("Error: {err}\n{}", usage());
            return ExitCode::FAILURE;
        }
    };

    let trust_root = match OfflineTrustRoot::from_file(&args.trust_root) {
        Ok(root) => root,
        Err(err) => {
            eprintln!("Failed to load trust root: {err}");
            return ExitCode::FAILURE;
        }
    };

    let bundle_content = match read_bundle_bounded(&args.bundle, MAX_BUNDLE_BYTES) {
        Ok(content) => content,
        Err(err) => {
            eprintln!("Failed to read bundle file: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut verifier = ArtifactVerification::with_trust_root(trust_root);
    if let Some(limit) = args.max_bytes {
        verifier.allowlist_max_bytes = limit;
    }

    match verifier.verify_and_load(&args.artifact, &args.expected_hash, &bundle_content) {
        Ok(verified_bytes) => {
            println!(
                "Verified artifact {} ({} bytes, sha256={})",
                args.artifact.display(),
                verified_bytes.len(),
                args.expected_hash
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Verification failed: {err}");
            ExitCode::FAILURE
        }
    }
}
