use arkhe_jules_core::{ContentHash, ExecutedTestSummary, Timestamp, VerificationBundle};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::process::Command;

pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("repository '{repo}' not mapped in sandbox verifier")]
    UnknownRepository { repo: String },
    #[error("failed to create isolated sandbox workspace: {0}")]
    Workspace(String),
    #[error("git checkout failed: {0}")]
    CheckoutFailed(String),
    #[error("diff apply failed: {0}")]
    DiffApplyFailed(String),
    #[error("no allowlisted test commands configured")]
    NoAllowlistedCommands,
    #[error("sandbox test command '{command}' timed out after {timeout_secs}s")]
    CommandTimeout { command: String, timeout_secs: u64 },
    #[error("sandbox test command execution failed: {0}")]
    CommandExecFailed(String),
    #[error("verification bundle signing failed: {0}")]
    SigningFailed(String),
}

#[derive(Debug, Clone)]
pub struct VerificationRequest {
    pub operation_id: ContentHash,
    pub session_id: String,
    pub repo: String,
    pub branch: String,
    pub diff: String,
}

/// Independent sandboxed verification boundary producing a cryptographically signed
/// `VerificationBundle` bound to `diff_digest`.
#[async_trait]
pub trait DiffVerifier: Send + Sync {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError>;
}

/// Configuration for the independent sandboxed verification runner.
#[derive(Debug, Clone)]
pub struct SandboxVerifierConfig {
    pub signer_key_id: String,
    /// Mapping from logical `repo` identifier (e.g. `owner/repo`) to a local git repository
    /// path or allowed git checkout URL.
    pub repo_sources: HashMap<String, String>,
    /// Allowlisted test commands (argv vectors). Only these commands are ever executed.
    pub allowed_commands: Vec<Vec<String>>,
    /// Path prefixes that are never allowed to be modified by autonomous patches.
    pub disallowed_path_prefixes: Vec<String>,
    /// Per-command execution timeout.
    pub command_timeout: Duration,
}

impl Default for SandboxVerifierConfig {
    fn default() -> Self {
        Self {
            signer_key_id: "verifier-sandbox-v1".into(),
            repo_sources: HashMap::new(),
            allowed_commands: Vec::new(),
            disallowed_path_prefixes: vec![
                ".git/".into(),
                ".github/workflows/".into(),
                "trust_root".into(),
            ],
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
        }
    }
}

/// Independent sandboxed verification runner that checks out the target repository into a
/// fresh temporary directory, inspects modified file paths, applies the diff, runs only
/// allowlisted test commands with strict timeouts, and signs a `VerificationBundle`.
pub struct SandboxVerificationRunner {
    config: SandboxVerifierConfig,
    signing_key: SigningKey,
}

impl SandboxVerificationRunner {
    pub fn new(config: SandboxVerifierConfig, signing_key: SigningKey) -> Self {
        Self {
            config,
            signing_key,
        }
    }

    pub fn signer_key_id(&self) -> &str {
        &self.config.signer_key_id
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

/// Parses modified file paths from unified diff headers (`diff --git a/... b/...` and `+++ b/...`).
pub fn extract_modified_paths_from_diff(diff: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.trim();
            if trimmed == "/dev/null" {
                continue;
            }
            let normalized = trimmed.strip_prefix("b/").unwrap_or(trimmed);
            if !normalized.is_empty() {
                paths.insert(normalized.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("diff --git ") {
            let mut parts = rest.split_whitespace();
            let _a = parts.next();
            if let Some(b_path) = parts.next() {
                let normalized = b_path.strip_prefix("b/").unwrap_or(b_path);
                if !normalized.is_empty() {
                    paths.insert(normalized.to_string());
                }
            }
        }
    }
    paths.into_iter().collect()
}

fn is_disallowed_path(path: &str, disallowed_prefixes: &[String]) -> bool {
    if path.starts_with('/') || path.starts_with('\\') || path.contains('\0') {
        return true;
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    disallowed_prefixes
        .iter()
        .any(|prefix| path.starts_with(prefix.as_str()))
}

struct TempWorkspaceGuard {
    path: PathBuf,
}

impl TempWorkspaceGuard {
    fn create() -> Result<Self, VerifierError> {
        let dir = std::env::temp_dir().join(format!("arkhe-verifier-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir)
            .map_err(|e| VerifierError::Workspace(format!("mkdir {}: {e}", dir.display())))?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspaceGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn run_command_with_timeout(
    program: &str,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
) -> Result<(i32, Vec<u8>, Vec<u8>), VerifierError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env("HOME", cwd)
        .env("GIT_TERMINAL_PROMPT", "0");

    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| VerifierError::CommandTimeout {
            command: format!("{program} {}", args.join(" ")),
            timeout_secs: timeout.as_secs(),
        })?
        .map_err(|e| VerifierError::CommandExecFailed(format!("{program}: {e}")))?;

    let code = output.status.code().unwrap_or(-1);
    Ok((code, output.stdout, output.stderr))
}

#[async_trait]
impl DiffVerifier for SandboxVerificationRunner {
    async fn verify_diff(
        &self,
        req: &VerificationRequest,
    ) -> Result<VerificationBundle, VerifierError> {
        if self.config.allowed_commands.is_empty() {
            return Err(VerifierError::NoAllowlistedCommands);
        }

        let source = self.config.repo_sources.get(&req.repo).ok_or_else(|| {
            VerifierError::UnknownRepository {
                repo: req.repo.clone(),
            }
        })?;

        let workspace = TempWorkspaceGuard::create()?;
        let repo_dir = workspace.path().join("repo");

        // 1. Checkout target repository into isolated temporary workspace.
        let clone_args = vec![
            "clone".into(),
            "--no-hardlinks".into(),
            "--depth".into(),
            "1".into(),
            "--branch".into(),
            req.branch.clone(),
            source.clone(),
            repo_dir.to_string_lossy().into_owned(),
        ];
        let (clone_code, _out, clone_err) = run_command_with_timeout(
            "git",
            &clone_args,
            workspace.path(),
            self.config.command_timeout,
        )
        .await?;
        if clone_code != 0 {
            return Err(VerifierError::CheckoutFailed(
                String::from_utf8_lossy(&clone_err).trim().to_string(),
            ));
        }

        // 2. Inspect modified file paths from the unified diff before applying.
        let modified_paths = extract_modified_paths_from_diff(&req.diff);
        let disallowed_paths: Vec<String> = modified_paths
            .iter()
            .filter(|p| is_disallowed_path(p, &self.config.disallowed_path_prefixes))
            .cloned()
            .collect();

        // 3. Apply diff only if no disallowed paths were detected.
        let mut executed_tests = Vec::new();
        let passed = if !disallowed_paths.is_empty() {
            false
        } else {
            let patch_file = workspace.path().join("candidate.patch");
            std::fs::write(&patch_file, req.diff.as_bytes())
                .map_err(|e| VerifierError::Workspace(format!("write patch: {e}")))?;

            let apply_check_args = vec![
                "apply".into(),
                "--check".into(),
                patch_file.to_string_lossy().into_owned(),
            ];
            let (check_code, _out, check_err) = run_command_with_timeout(
                "git",
                &apply_check_args,
                &repo_dir,
                self.config.command_timeout,
            )
            .await?;
            if check_code != 0 {
                return Err(VerifierError::DiffApplyFailed(
                    String::from_utf8_lossy(&check_err).trim().to_string(),
                ));
            }

            let apply_args = vec!["apply".into(), patch_file.to_string_lossy().into_owned()];
            let (apply_code, _out, apply_err) = run_command_with_timeout(
                "git",
                &apply_args,
                &repo_dir,
                self.config.command_timeout,
            )
            .await?;
            if apply_code != 0 {
                return Err(VerifierError::DiffApplyFailed(
                    String::from_utf8_lossy(&apply_err).trim().to_string(),
                ));
            }

            // 4. Execute only allowlisted test commands.
            let mut all_ok = true;
            for argv in &self.config.allowed_commands {
                let Some((program, args)) = argv.split_first() else {
                    continue;
                };
                let (exit_code, stdout, stderr) =
                    run_command_with_timeout(program, args, &repo_dir, self.config.command_timeout)
                        .await?;
                if exit_code != 0 {
                    all_ok = false;
                }
                executed_tests.push(ExecutedTestSummary {
                    command: argv.join(" "),
                    exit_code,
                    stdout_digest: ContentHash::hash(&stdout),
                    stderr_digest: ContentHash::hash(&stderr),
                });
            }
            all_ok && !executed_tests.is_empty()
        };

        let diff_digest = ContentHash::hash(req.diff.as_bytes());
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            diff_digest,
            modified_paths,
            disallowed_paths,
            executed_tests,
            passed,
            verified_at: Timestamp::now(),
            signer_key_id: self.config.signer_key_id.clone(),
            signature: Vec::new(),
        };

        let payload = bundle
            .signing_payload()
            .map_err(|e| VerifierError::SigningFailed(e.to_string()))?;
        bundle.signature = self
            .signing_key
            .sign(payload.as_bytes())
            .to_bytes()
            .to_vec();

        Ok(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signature;
    use std::process::Command as StdCommand;

    fn init_temp_git_repo() -> TempWorkspaceGuard {
        let guard = TempWorkspaceGuard::create().unwrap();
        let p = guard.path();
        assert!(StdCommand::new("git")
            .args(["init", "-b", "main"])
            .current_dir(p)
            .status()
            .unwrap()
            .success());
        assert!(StdCommand::new("git")
            .args(["config", "user.email", "test@arkhe.local"])
            .current_dir(p)
            .status()
            .unwrap()
            .success());
        assert!(StdCommand::new("git")
            .args(["config", "user.name", "Arkhe Test"])
            .current_dir(p)
            .status()
            .unwrap()
            .success());
        std::fs::write(p.join("hello.txt"), "hello\n").unwrap();
        assert!(StdCommand::new("git")
            .args(["add", "hello.txt"])
            .current_dir(p)
            .status()
            .unwrap()
            .success());
        assert!(StdCommand::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(p)
            .status()
            .unwrap()
            .success());
        guard
    }

    #[tokio::test]
    async fn sandbox_runner_applies_diff_runs_allowlisted_tests_and_signs_bundle() {
        let repo = init_temp_git_repo();
        let signing_key = SigningKey::from_bytes(&[55u8; 32]);
        let mut repo_sources = HashMap::new();
        repo_sources.insert(
            "owner/demo".into(),
            repo.path().to_string_lossy().into_owned(),
        );

        let runner = SandboxVerificationRunner::new(
            SandboxVerifierConfig {
                signer_key_id: "verifier-1".into(),
                repo_sources,
                allowed_commands: vec![vec![
                    "grep".into(),
                    "-q".into(),
                    "patched".into(),
                    "hello.txt".into(),
                ]],
                ..SandboxVerifierConfig::default()
            },
            signing_key,
        );

        let diff = "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1 +1 @@\n-hello\n+patched\n";
        let req = VerificationRequest {
            operation_id: ContentHash::hash(b"op-1"),
            session_id: "sessions/1".into(),
            repo: "owner/demo".into(),
            branch: "main".into(),
            diff: diff.into(),
        };

        let bundle = runner.verify_diff(&req).await.unwrap();
        assert!(bundle.passed);
        assert_eq!(bundle.diff_digest, ContentHash::hash(diff.as_bytes()));
        assert_eq!(bundle.modified_paths, vec!["hello.txt".to_string()]);
        assert!(bundle.disallowed_paths.is_empty());
        assert_eq!(bundle.executed_tests.len(), 1);
        assert_eq!(bundle.executed_tests[0].exit_code, 0);

        let payload = bundle.signing_payload().unwrap();
        let sig_arr: [u8; 64] = bundle.signature.as_slice().try_into().unwrap();
        runner
            .verifying_key()
            .verify_strict(payload.as_bytes(), &Signature::from_bytes(&sig_arr))
            .unwrap();
    }

    #[tokio::test]
    async fn sandbox_runner_flags_disallowed_workflow_path_and_fails_bundle() {
        let repo = init_temp_git_repo();
        let signing_key = SigningKey::from_bytes(&[56u8; 32]);
        let mut repo_sources = HashMap::new();
        repo_sources.insert(
            "owner/demo".into(),
            repo.path().to_string_lossy().into_owned(),
        );

        let runner = SandboxVerificationRunner::new(
            SandboxVerifierConfig {
                signer_key_id: "verifier-1".into(),
                repo_sources,
                allowed_commands: vec![vec!["true".into()]],
                ..SandboxVerifierConfig::default()
            },
            signing_key,
        );

        let malicious_diff = "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- /dev/null\n+++ b/.github/workflows/ci.yml\n@@ -0,0 +1 @@\n+name: pwn\n";
        let req = VerificationRequest {
            operation_id: ContentHash::hash(b"op-2"),
            session_id: "sessions/2".into(),
            repo: "owner/demo".into(),
            branch: "main".into(),
            diff: malicious_diff.into(),
        };

        let bundle = runner.verify_diff(&req).await.unwrap();
        assert!(!bundle.passed);
        assert_eq!(
            bundle.disallowed_paths,
            vec![".github/workflows/ci.yml".to_string()]
        );
    }
}
