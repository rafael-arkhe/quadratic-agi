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

/// Unquotes a Git C-escaped path (e.g. `"a/\056github/workflows/ci.yml"` -> `a/.github/workflows/ci.yml`).
fn unquote_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let bytes = inner.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                match bytes[i] {
                    b'\\' => {
                        out.push(b'\\');
                        i += 1;
                    }
                    b'"' => {
                        out.push(b'"');
                        i += 1;
                    }
                    b'a' => {
                        out.push(0x07);
                        i += 1;
                    }
                    b'b' => {
                        out.push(0x08);
                        i += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 1;
                    }
                    b'n' => {
                        out.push(b'\n');
                        i += 1;
                    }
                    b'v' => {
                        out.push(0x0B);
                        i += 1;
                    }
                    b'f' => {
                        out.push(0x0C);
                        i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 1;
                    }
                    c if (b'0'..=b'7').contains(&c) => {
                        let mut val: u16 = u16::from(c - b'0');
                        i += 1;
                        for _ in 0..2 {
                            if i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                                val = val * 8 + u16::from(bytes[i] - b'0');
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((val & 0xFF) as u8);
                    }
                    other => {
                        out.push(other);
                        i += 1;
                    }
                }
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    } else {
        trimmed.to_string()
    }
}

/// Splits a `diff --git <a_path> <b_path>` remainder into two path tokens,
/// respecting double-quoted Git C-escaped paths that may contain spaces.
fn split_diff_git_paths(rest: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        }
        tokens.push(rest[start..i].to_string());
    }
    tokens
}

/// Strips optional trailing unified-diff timestamp (`\t...`), unquotes Git C-escapes,
/// strips an optional `a/` or `b/` prefix, collapses redundant slashes, and removes
/// leading `./` and intra-path `/./` segments.
fn normalize_diff_path(raw: &str, strip_ab_prefix: bool) -> Option<String> {
    // Strip trailing tab-separated timestamp if present (only outside quotes).
    let candidate = if raw.trim_start().starts_with('"') {
        // Find closing quote.
        let trimmed = raw.trim_start();
        let bytes = trimmed.as_bytes();
        let mut end = bytes.len();
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if bytes[i] == b'"' {
                end = i + 1;
                break;
            } else {
                i += 1;
            }
        }
        &trimmed[..end]
    } else {
        raw.split('\t').next().unwrap_or(raw).trim()
    };

    if candidate.is_empty() || candidate == "/dev/null" {
        return None;
    }

    let unquoted = unquote_git_path(candidate);
    if unquoted.is_empty() || unquoted == "/dev/null" {
        return None;
    }

    // Preserve absolute / backslash / NUL indicators so is_disallowed_path rejects them.
    if unquoted.starts_with('/') || unquoted.starts_with('\\') || unquoted.contains('\0') {
        return Some(unquoted);
    }

    // Collapse redundant slashes first.
    let mut collapsed = String::with_capacity(unquoted.len());
    let mut prev_slash = false;
    for ch in unquoted.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }

    let mut p = collapsed.as_str();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    if strip_ab_prefix {
        if let Some(rest) = p.strip_prefix("a/").or_else(|| p.strip_prefix("b/")) {
            p = rest;
        }
    }
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }

    // Collapse any remaining `/./` segments while preserving `..` so is_disallowed_path catches them.
    let parts: Vec<&str> = p
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn is_symlink_mode_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed == "new file mode 120000"
        || trimmed == "old mode 120000"
        || trimmed == "new mode 120000"
        || trimmed == "deleted file mode 120000"
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("index ") {
        let mut parts = rest.split_whitespace();
        let _range = parts.next();
        if let Some(mode) = parts.next() {
            if mode == "120000" {
                return true;
            }
        }
    }
    false
}

/// Inspects a unified/git diff and returns all normalized modified paths plus any paths
/// associated with mode `120000` symlinks.
fn parse_diff_paths_and_symlinks(diff: &str) -> (Vec<String>, Vec<String>) {
    let mut paths = BTreeSet::new();
    let mut symlink_paths = BTreeSet::new();
    let mut current_section_paths: Vec<String> = Vec::new();

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            current_section_paths.clear();
            for token in split_diff_git_paths(rest) {
                if let Some(norm) = normalize_diff_path(&token, true) {
                    current_section_paths.push(norm.clone());
                    paths.insert(norm);
                }
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            if let Some(norm) = normalize_diff_path(rest, true) {
                current_section_paths.push(norm.clone());
                paths.insert(norm);
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(norm) = normalize_diff_path(rest, true) {
                current_section_paths.push(norm.clone());
                paths.insert(norm);
            }
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            if let Some(norm) = normalize_diff_path(rest, false) {
                current_section_paths.push(norm.clone());
                paths.insert(norm);
            }
        } else if is_symlink_mode_line(line) {
            if current_section_paths.is_empty() {
                symlink_paths.insert("symlink:120000".to_string());
            } else {
                for p in &current_section_paths {
                    symlink_paths.insert(format!("symlink:120000:{p}"));
                }
            }
        }
    }

    (
        paths.into_iter().collect(),
        symlink_paths.into_iter().collect(),
    )
}

/// Parses modified file paths from unified/git diff headers (`diff --git`, `--- a/`, `+++ b/`,
/// `rename from/to`, `copy from/to`), unquoting Git C-escaped paths and normalizing `./` and
/// redundant slashes. Mode `120000` symlinks are reported as `symlink:120000:<path>` markers
/// so callers and `is_disallowed_path` reject them fail-closed.
pub fn extract_modified_paths_from_diff(diff: &str) -> Vec<String> {
    let (mut paths, symlink_markers) = parse_diff_paths_and_symlinks(diff);
    for marker in symlink_markers {
        if !paths.contains(&marker) {
            paths.push(marker);
        }
    }
    paths
}

fn is_disallowed_path(path: &str, disallowed_prefixes: &[String]) -> bool {
    if path.starts_with("symlink:120000") {
        return true;
    }
    if path.starts_with('/') || path.starts_with('\\') || path.contains('\0') {
        return true;
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    disallowed_prefixes.iter().any(|prefix| {
        let trimmed = prefix.trim_end_matches('/');
        path.starts_with(prefix.as_str()) || (!trimmed.is_empty() && path == trimmed)
    })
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
        .kill_on_drop(true)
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

    #[tokio::test]
    async fn sandbox_runner_rejects_dot_slash_quoted_deletion_rename_copy_and_symlink_bypasses() {
        let repo = init_temp_git_repo();
        let signing_key = SigningKey::from_bytes(&[57u8; 32]);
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

        let cases: &[(&str, &str)] = &[
            (
                "dot_slash_prefix",
                "diff --git a/./.github/workflows/ci.yml b/./.github/workflows/ci.yml\n--- /dev/null\n+++ b/./.github/workflows/ci.yml\n@@ -0,0 +1 @@\n+name: pwn\n",
            ),
            (
                "redundant_slashes",
                "diff --git a//.github//workflows//ci.yml b//.github//workflows//ci.yml\n--- /dev/null\n+++ b//.github//workflows//ci.yml\n@@ -0,0 +1 @@\n+name: pwn\n",
            ),
            (
                "quoted_octal_path",
                "diff --git \"a/\\056github/workflows/ci.yml\" \"b/\\056github/workflows/ci.yml\"\n--- /dev/null\n+++ \"b/\\056github/workflows/ci.yml\"\n@@ -0,0 +1 @@\n+name: pwn\n",
            ),
            (
                "deletion_via_minus_header",
                "--- a/.github/workflows/ci.yml\n+++ /dev/null\n@@ -1 +0,0 @@\n-name: existing\n",
            ),
            (
                "rename_to_workflow",
                "diff --git a/hello.txt b/.github/workflows/ci.yml\nsimilarity index 100%\nrename from hello.txt\nrename to .github/workflows/ci.yml\n",
            ),
            (
                "copy_from_workflow",
                "diff --git a/.github/workflows/ci.yml b/copied.yml\nsimilarity index 100%\ncopy from .github/workflows/ci.yml\ncopy to copied.yml\n",
            ),
            (
                "symlink_mode_120000",
                "diff --git a/evil-link b/evil-link\nnew file mode 120000\nindex 0000000..1111111\n--- /dev/null\n+++ b/evil-link\n@@ -0,0 +1 @@\n+.github/workflows/ci.yml\n",
            ),
        ];

        for (label, diff) in cases {
            let req = VerificationRequest {
                operation_id: ContentHash::hash(label.as_bytes()),
                session_id: format!("sessions/{label}"),
                repo: "owner/demo".into(),
                branch: "main".into(),
                diff: (*diff).to_string(),
            };
            let bundle = runner
                .verify_diff(&req)
                .await
                .unwrap_or_else(|e| panic!("case {label} failed unexpectedly: {e}"));
            assert!(
                !bundle.passed,
                "case {label} must fail verification (bundle={bundle:?})"
            );
            assert!(
                !bundle.disallowed_paths.is_empty(),
                "case {label} must record disallowed_paths (modified={:?})",
                bundle.modified_paths
            );
        }
    }

    #[tokio::test]
    async fn run_command_with_timeout_kills_child_process_immediately_on_timeout() {
        let workspace = TempWorkspaceGuard::create().unwrap();
        let pid_file = workspace.path().join("child.pid");
        let script = format!("echo $$ > '{}' && exec sleep 30", pid_file.display());
        let args = vec!["-c".to_string(), script];

        let start = std::time::Instant::now();
        let err =
            run_command_with_timeout("sh", &args, workspace.path(), Duration::from_millis(200))
                .await
                .unwrap_err();
        assert!(matches!(err, VerifierError::CommandTimeout { .. }));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "timeout must return promptly without waiting for child exit"
        );

        // Give the OS a brief moment to reap the killed child, then confirm PID is no longer alive.
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(pid_raw) = std::fs::read_to_string(&pid_file) {
            let pid = pid_raw.trim();
            if !pid.is_empty() {
                let alive = StdCommand::new("kill")
                    .args(["-0", pid])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                assert!(
                    !alive,
                    "timed-out child process (pid {pid}) must be terminated via kill_on_drop"
                );
            }
        }
    }
}
