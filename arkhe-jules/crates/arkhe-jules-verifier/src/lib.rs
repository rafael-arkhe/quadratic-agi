use arkhe_jules_core::{ContentHash, ExecutedTestSummary, Timestamp, VerificationBundle};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::io::AsyncReadExt;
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

fn normalize_rel_path(path: &str) -> String {
    let mut normalized = path;
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped;
    }
    normalized.to_string()
}

fn is_disallowed_path(path: &str, disallowed_prefixes: &[String]) -> bool {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') || path.contains('\0') {
        return true;
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return true;
    }
    let normalized = normalize_rel_path(path);
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.starts_with('\\')
        || normalized.split(['/', '\\']).any(|seg| seg == "..")
    {
        return true;
    }
    disallowed_prefixes.iter().any(|prefix| {
        let norm_prefix = normalize_rel_path(prefix);
        normalized.starts_with(norm_prefix.as_str())
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RawDiffEntry {
    old_mode: String,
    new_mode: String,
    status: String,
    path: String,
    invalid_utf8: bool,
}

/// Parses `git diff --cached --raw -z --no-renames` output into exact Git tree/index entries.
fn parse_git_diff_raw_z(raw: &[u8]) -> Result<Vec<RawDiffEntry>, VerifierError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = raw.split(|&b| b == 0);
    let mut entries = Vec::new();
    while let Some(meta_bytes) = parts.next() {
        if meta_bytes.is_empty() {
            continue;
        }
        let meta = std::str::from_utf8(meta_bytes).map_err(|e| {
            VerifierError::DiffApplyFailed(format!("non-UTF8 git diff metadata: {e}"))
        })?;
        let trimmed = meta.strip_prefix(':').ok_or_else(|| {
            VerifierError::DiffApplyFailed(format!("unexpected git diff --raw record: {meta}"))
        })?;
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() < 5 {
            return Err(VerifierError::DiffApplyFailed(format!(
                "malformed git diff --raw metadata: {meta}"
            )));
        }
        let Some(path_bytes) = parts.next() else {
            return Err(VerifierError::DiffApplyFailed(
                "truncated git diff --raw -z output: missing path".into(),
            ));
        };
        let (path, invalid_utf8) = match std::str::from_utf8(path_bytes) {
            Ok(s) => (normalize_rel_path(s), false),
            Err(_) => (
                normalize_rel_path(&String::from_utf8_lossy(path_bytes)),
                true,
            ),
        };
        entries.push(RawDiffEntry {
            old_mode: fields[0].to_string(),
            new_mode: fields[1].to_string(),
            status: fields[4].to_string(),
            path,
            invalid_utf8,
        });
    }
    Ok(entries)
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
    extra_env: &[(&str, &str)],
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

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    #[cfg(unix)]
    {
        // Place the spawned command in its own process group so timeout teardown can
        // terminate the entire process tree (including grandchildren) via SIGKILL to -pgid.
        // SAFETY: `libc::setpgid` is async-signal-safe and called in the child before exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| VerifierError::CommandExecFailed(format!("{program}: {e}")))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe.take() {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe.take() {
            let _ = s.read_to_end(&mut buf).await;
        }
        buf
    });

    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(status)) => {
            let stdout = stdout_task.await.unwrap_or_default();
            let stderr = stderr_task.await.unwrap_or_default();
            let code = status.code().unwrap_or(-1);
            Ok((code, stdout, stderr))
        }
        Ok(Err(e)) => {
            stdout_task.abort();
            stderr_task.abort();
            Err(VerifierError::CommandExecFailed(format!("{program}: {e}")))
        }
        Err(_) => {
            #[cfg(unix)]
            if let Some(pid) = child.id() {
                // Terminate the entire process group (-pgid) before reaping the child.
                unsafe {
                    let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            Err(VerifierError::CommandTimeout {
                command: format!("{program} {}", args.join(" ")),
                timeout_secs: timeout.as_secs(),
            })
        }
    }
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
            &[],
            self.config.command_timeout,
        )
        .await?;
        if clone_code != 0 {
            return Err(VerifierError::CheckoutFailed(
                String::from_utf8_lossy(&clone_err).trim().to_string(),
            ));
        }

        // 2. Stage patch into an isolated temporary Git index (`GIT_INDEX_FILE`) and inspect
        // exact affected paths and file modes via `git diff --cached --raw -z --no-renames`
        // before mutating the working tree or running any test command.
        let patch_file = workspace.path().join("candidate.patch");
        std::fs::write(&patch_file, req.diff.as_bytes())
            .map_err(|e| VerifierError::Workspace(format!("write patch: {e}")))?;
        let patch_path_str = patch_file.to_string_lossy().into_owned();

        let verify_index = workspace.path().join("verify.index");
        let verify_index_str = verify_index.to_string_lossy().into_owned();
        let index_env = [("GIT_INDEX_FILE", verify_index_str.as_str())];

        let read_tree_args = vec!["read-tree".into(), "HEAD".into()];
        let (rt_code, _rt_out, rt_err) = run_command_with_timeout(
            "git",
            &read_tree_args,
            &repo_dir,
            &index_env,
            self.config.command_timeout,
        )
        .await?;
        if rt_code != 0 {
            return Err(VerifierError::DiffApplyFailed(format!(
                "git read-tree HEAD failed: {}",
                String::from_utf8_lossy(&rt_err).trim()
            )));
        }

        let apply_check_args = vec![
            "apply".into(),
            "--cached".into(),
            "--check".into(),
            patch_path_str.clone(),
        ];
        let (check_code, _check_out, check_err) = run_command_with_timeout(
            "git",
            &apply_check_args,
            &repo_dir,
            &index_env,
            self.config.command_timeout,
        )
        .await?;

        let (modified_paths, disallowed_paths) = if check_code != 0 {
            let fallback_modified: Vec<String> = extract_modified_paths_from_diff(&req.diff)
                .into_iter()
                .map(|p| normalize_rel_path(&p))
                .collect();
            let fallback_disallowed: Vec<String> = fallback_modified
                .iter()
                .filter(|p| is_disallowed_path(p, &self.config.disallowed_path_prefixes))
                .cloned()
                .collect();
            if !fallback_disallowed.is_empty() {
                (fallback_modified, fallback_disallowed)
            } else {
                return Err(VerifierError::DiffApplyFailed(
                    String::from_utf8_lossy(&check_err).trim().to_string(),
                ));
            }
        } else {
            let apply_cached_args = vec!["apply".into(), "--cached".into(), patch_path_str.clone()];
            let (cached_code, _cached_out, cached_err) = run_command_with_timeout(
                "git",
                &apply_cached_args,
                &repo_dir,
                &index_env,
                self.config.command_timeout,
            )
            .await?;
            if cached_code != 0 {
                return Err(VerifierError::DiffApplyFailed(
                    String::from_utf8_lossy(&cached_err).trim().to_string(),
                ));
            }

            let diff_raw_args = vec![
                "diff".into(),
                "--cached".into(),
                "--raw".into(),
                "-z".into(),
                "--no-renames".into(),
            ];
            let (raw_code, raw_stdout, raw_stderr) = run_command_with_timeout(
                "git",
                &diff_raw_args,
                &repo_dir,
                &index_env,
                self.config.command_timeout,
            )
            .await?;
            if raw_code != 0 {
                return Err(VerifierError::DiffApplyFailed(format!(
                    "git diff --cached --raw failed: {}",
                    String::from_utf8_lossy(&raw_stderr).trim()
                )));
            }

            let raw_entries = parse_git_diff_raw_z(&raw_stdout)?;
            let mut modified_set = BTreeSet::new();
            let mut disallowed_set = BTreeSet::new();
            for entry in &raw_entries {
                modified_set.insert(entry.path.clone());
                let is_symlink = entry.old_mode == "120000" || entry.new_mode == "120000";
                if is_symlink
                    || entry.invalid_utf8
                    || is_disallowed_path(&entry.path, &self.config.disallowed_path_prefixes)
                {
                    disallowed_set.insert(entry.path.clone());
                }
            }
            (
                modified_set.into_iter().collect(),
                disallowed_set.into_iter().collect(),
            )
        };

        // 3. Apply diff to working tree and run tests only if no disallowed paths or symlinks were detected.
        let mut executed_tests = Vec::new();
        let passed = if !disallowed_paths.is_empty() {
            false
        } else {
            let apply_args = vec!["apply".into(), patch_path_str];
            let (apply_code, _out, apply_err) = run_command_with_timeout(
                "git",
                &apply_args,
                &repo_dir,
                &[],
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
                let (exit_code, stdout, stderr) = run_command_with_timeout(
                    program,
                    args,
                    &repo_dir,
                    &[],
                    self.config.command_timeout,
                )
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

    fn init_repo_with_workflow_and_trust_root() -> TempWorkspaceGuard {
        let guard = init_temp_git_repo();
        let p = guard.path();
        std::fs::create_dir_all(p.join(".github/workflows")).unwrap();
        std::fs::write(p.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
        std::fs::write(p.join("trust_root.json"), "{}\n").unwrap();
        assert!(StdCommand::new("git")
            .args(["add", "."])
            .current_dir(p)
            .status()
            .unwrap()
            .success());
        assert!(StdCommand::new("git")
            .args(["commit", "-m", "add protected files"])
            .current_dir(p)
            .status()
            .unwrap()
            .success());
        guard
    }

    #[tokio::test]
    async fn sandbox_runner_catches_dot_slash_quoted_deleted_renamed_and_symlink_disallowed_diffs()
    {
        let repo = init_repo_with_workflow_and_trust_root();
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

        // 1. Leading `./` prefix bypass attempt
        let dot_slash_diff = "diff --git a/./.github/workflows/ci.yml b/./.github/workflows/ci.yml\n--- a/./.github/workflows/ci.yml\n+++ b/./.github/workflows/ci.yml\n@@ -1 +1 @@\n-name: ci\n+name: pwn\n";
        let b1 = runner
            .verify_diff(&VerificationRequest {
                operation_id: ContentHash::hash(b"op-dot-slash"),
                session_id: "sessions/dot-slash".into(),
                repo: "owner/demo".into(),
                branch: "main".into(),
                diff: dot_slash_diff.into(),
            })
            .await
            .unwrap();
        assert!(!b1.passed);
        assert!(b1
            .disallowed_paths
            .contains(&".github/workflows/ci.yml".to_string()));
        assert!(b1.executed_tests.is_empty());

        // 2. Quoted filename with spaces under disallowed prefix
        let quoted_diff = "diff --git \"a/.github/workflows/evil job.yml\" \"b/.github/workflows/evil job.yml\"\nnew file mode 100644\n--- /dev/null\n+++ \"b/.github/workflows/evil job.yml\"\n@@ -0,0 +1 @@\n+name: pwn\n";
        let b2 = runner
            .verify_diff(&VerificationRequest {
                operation_id: ContentHash::hash(b"op-quoted"),
                session_id: "sessions/quoted".into(),
                repo: "owner/demo".into(),
                branch: "main".into(),
                diff: quoted_diff.into(),
            })
            .await
            .unwrap();
        assert!(!b2.passed);
        assert!(b2
            .disallowed_paths
            .contains(&".github/workflows/evil job.yml".to_string()));
        assert!(b2.executed_tests.is_empty());

        // 3. Deletion of disallowed file (`+++ /dev/null`)
        let delete_diff = "diff --git a/trust_root.json b/trust_root.json\ndeleted file mode 100644\n--- a/trust_root.json\n+++ /dev/null\n@@ -1 +0,0 @@\n-{}\n";
        let b3 = runner
            .verify_diff(&VerificationRequest {
                operation_id: ContentHash::hash(b"op-delete"),
                session_id: "sessions/delete".into(),
                repo: "owner/demo".into(),
                branch: "main".into(),
                diff: delete_diff.into(),
            })
            .await
            .unwrap();
        assert!(!b3.passed);
        assert!(b3.disallowed_paths.contains(&"trust_root.json".to_string()));
        assert!(b3.executed_tests.is_empty());

        // 4. Rename out of disallowed path into benign path
        let rename_diff = "diff --git a/trust_root.json b/innocent.json\nsimilarity index 100%\nrename from trust_root.json\nrename to innocent.json\n";
        let b4 = runner
            .verify_diff(&VerificationRequest {
                operation_id: ContentHash::hash(b"op-rename"),
                session_id: "sessions/rename".into(),
                repo: "owner/demo".into(),
                branch: "main".into(),
                diff: rename_diff.into(),
            })
            .await
            .unwrap();
        assert!(!b4.passed);
        assert!(b4.disallowed_paths.contains(&"trust_root.json".to_string()));
        assert!(b4.executed_tests.is_empty());

        // 5. Symlink mode (120000) creating a symlink pointing to a disallowed path
        let symlink_diff = "diff --git a/escape_link b/escape_link\nnew file mode 120000\n--- /dev/null\n+++ b/escape_link\n@@ -0,0 +1 @@\n+.github/workflows/ci.yml\n\\ No newline at end of file\n";
        let b5 = runner
            .verify_diff(&VerificationRequest {
                operation_id: ContentHash::hash(b"op-symlink"),
                session_id: "sessions/symlink".into(),
                repo: "owner/demo".into(),
                branch: "main".into(),
                diff: symlink_diff.into(),
            })
            .await
            .unwrap();
        assert!(!b5.passed);
        assert!(b5.disallowed_paths.contains(&"escape_link".to_string()));
        assert!(b5.executed_tests.is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_command_with_timeout_terminates_process_group_including_grandchildren() {
        let ws = TempWorkspaceGuard::create().unwrap();
        let pid_file = ws.path().join("grandchild.pid");
        let script = format!("sleep 60 & echo $! > '{}' ; wait", pid_file.display());
        let args = vec!["-c".to_string(), script];
        let err = run_command_with_timeout("sh", &args, ws.path(), &[], Duration::from_millis(300))
            .await
            .unwrap_err();
        assert!(matches!(err, VerifierError::CommandTimeout { .. }));

        // Give the kernel a brief moment to clean up the killed process group.
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(pid_str) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = pid_str.trim().parse::<libc::pid_t>() {
                // `kill(pid, 0)` returns -1 with ESRCH when the grandchild is gone.
                let alive = unsafe { libc::kill(pid, 0) } == 0;
                assert!(
                    !alive,
                    "grandchild process {pid} survived process-group timeout teardown"
                );
            }
        }
    }
}
