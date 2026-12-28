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
/// Limite padrão de bytes lidos por fluxo (`stdout` ou `stderr`) de cada subprocesso do verificador.
pub const DEFAULT_MAX_COMMAND_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Limite máximo em bytes permitido ao carregar o arquivo JSON de `SandboxVerifierConfig`.
pub const MAX_VERIFIER_CONFIG_BYTES: usize = 256 * 1024;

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
    #[error("sandbox command '{command}' exceeded {stream} output limit of {max_bytes} bytes")]
    OutputLimitExceeded {
        command: String,
        stream: &'static str,
        max_bytes: usize,
    },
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

fn default_signer_key_id() -> String {
    "verifier-sandbox-v1".into()
}

fn default_disallowed_path_prefixes() -> Vec<String> {
    vec![
        ".git/".into(),
        ".github/workflows/".into(),
        "trust_root".into(),
    ]
}

fn default_command_timeout() -> Duration {
    DEFAULT_COMMAND_TIMEOUT
}

fn default_max_command_output_bytes() -> usize {
    DEFAULT_MAX_COMMAND_OUTPUT_BYTES
}

/// Configuration for the independent sandboxed verification runner.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxVerifierConfig {
    #[serde(default = "default_signer_key_id")]
    pub signer_key_id: String,
    /// Mapping from logical `repo` identifier (e.g. `owner/repo`) to a local git repository
    /// path or allowed git checkout URL.
    pub repo_sources: HashMap<String, String>,
    /// Allowlisted test commands (argv vectors). Only these commands are ever executed.
    pub allowed_commands: Vec<Vec<String>>,
    /// Path prefixes that are never allowed to be modified by autonomous patches.
    #[serde(default = "default_disallowed_path_prefixes")]
    pub disallowed_path_prefixes: Vec<String>,
    /// Per-command execution timeout.
    #[serde(default = "default_command_timeout")]
    pub command_timeout: Duration,
    /// Teto máximo de bytes capturados por fluxo (`stdout` ou `stderr`) em cada subprocesso.
    #[serde(default = "default_max_command_output_bytes")]
    pub max_command_output_bytes: usize,
}

impl Default for SandboxVerifierConfig {
    fn default() -> Self {
        Self {
            signer_key_id: default_signer_key_id(),
            repo_sources: HashMap::new(),
            allowed_commands: Vec::new(),
            disallowed_path_prefixes: default_disallowed_path_prefixes(),
            command_timeout: default_command_timeout(),
            max_command_output_bytes: default_max_command_output_bytes(),
        }
    }
}

impl SandboxVerifierConfig {
    /// Valida o contrato fail-closed da configuração do verificador em sandbox.
    pub fn validate(&self) -> Result<(), String> {
        if self.signer_key_id.trim().is_empty() {
            return Err("signer_key_id não pode estar vazio".into());
        }
        if self.repo_sources.is_empty() {
            return Err("repo_sources deve definir ao menos um repositório".into());
        }
        if self
            .repo_sources
            .iter()
            .any(|(repo, source)| repo.trim().is_empty() || source.trim().is_empty())
        {
            return Err("repo_sources não pode conter chave ou origem vazia".into());
        }
        if self.allowed_commands.is_empty() {
            return Err("allowed_commands deve definir ao menos um comando".into());
        }
        if self
            .allowed_commands
            .iter()
            .any(|cmd| cmd.is_empty() || cmd[0].trim().is_empty())
        {
            return Err("allowed_commands não pode conter comando vazio".into());
        }
        if self.disallowed_path_prefixes.is_empty() {
            return Err(
                "disallowed_path_prefixes deve definir ao menos um prefixo protegido".into(),
            );
        }
        if self
            .disallowed_path_prefixes
            .iter()
            .any(|prefix| prefix.trim().is_empty())
        {
            return Err("disallowed_path_prefixes não pode conter entrada vazia".into());
        }
        if self.command_timeout.is_zero() {
            return Err("command_timeout deve ser maior que zero".into());
        }
        if self.max_command_output_bytes == 0 {
            return Err("max_command_output_bytes deve ser maior que zero".into());
        }
        Ok(())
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
    /// Constrói o verificador em sandbox validando o contrato fail-closed da configuração.
    pub fn try_new(config: SandboxVerifierConfig, signing_key: SigningKey) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            config,
            signing_key,
        })
    }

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

pub use arkhe_jules_core::extract_modified_paths_from_diff;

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

#[derive(Debug)]
enum PipeReadError {
    LimitExceeded,
    Io(std::io::Error),
}

async fn read_pipe_bounded<R>(
    pipe: Option<R>,
    max_output_bytes: usize,
) -> Result<Vec<u8>, PipeReadError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(reader) = pipe else {
        return Ok(Vec::new());
    };
    let limit = (max_output_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    let mut limited = reader.take(limit);
    limited
        .read_to_end(&mut buf)
        .await
        .map_err(PipeReadError::Io)?;
    if buf.len() > max_output_bytes {
        return Err(PipeReadError::LimitExceeded);
    }
    Ok(buf)
}

async fn terminate_process_group(
    child: &mut tokio::process::Child,
    pgid: Option<u32>,
    already_reaped: bool,
) {
    #[cfg(unix)]
    if let Some(pid) = child.id().or(pgid) {
        // Terminate the entire process group (-pgid) before reaping the child.
        unsafe {
            let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    #[cfg(not(unix))]
    let _ = pgid;
    if !already_reaped {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

async fn run_command_with_timeout(
    program: &str,
    args: &[String],
    cwd: &Path,
    extra_env: &[(&str, &str)],
    timeout: Duration,
    max_output_bytes: usize,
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
    let child_pgid = child.id();
    let command_label = if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut stdout_task = tokio::spawn(read_pipe_bounded(stdout_pipe, max_output_bytes));
    let mut stderr_task = tokio::spawn(read_pipe_bounded(stderr_pipe, max_output_bytes));

    let mut stdout_buf: Option<Vec<u8>> = None;
    let mut stderr_buf: Option<Vec<u8>> = None;
    let mut exit_status: Option<std::process::ExitStatus> = None;

    let run_result = tokio::time::timeout(timeout, async {
        while stdout_buf.is_none() || stderr_buf.is_none() || exit_status.is_none() {
            tokio::select! {
                res = &mut stdout_task, if stdout_buf.is_none() => {
                    match res {
                        Ok(Ok(buf)) => stdout_buf = Some(buf),
                        Ok(Err(PipeReadError::LimitExceeded)) => {
                            stderr_task.abort();
                            terminate_process_group(&mut child, child_pgid, exit_status.is_some()).await;
                            return Err(VerifierError::OutputLimitExceeded {
                                command: command_label.clone(),
                                stream: "stdout",
                                max_bytes: max_output_bytes,
                            });
                        }
                        Ok(Err(PipeReadError::Io(e))) => {
                            stderr_task.abort();
                            terminate_process_group(&mut child, child_pgid, exit_status.is_some()).await;
                            return Err(VerifierError::CommandExecFailed(format!(
                                "{program} stdout read failed: {e}"
                            )));
                        }
                        Err(e) => {
                            stderr_task.abort();
                            terminate_process_group(&mut child, child_pgid, exit_status.is_some()).await;
                            return Err(VerifierError::CommandExecFailed(format!(
                                "{program} stdout reader task failed: {e}"
                            )));
                        }
                    }
                }
                res = &mut stderr_task, if stderr_buf.is_none() => {
                    match res {
                        Ok(Ok(buf)) => stderr_buf = Some(buf),
                        Ok(Err(PipeReadError::LimitExceeded)) => {
                            stdout_task.abort();
                            terminate_process_group(&mut child, child_pgid, exit_status.is_some()).await;
                            return Err(VerifierError::OutputLimitExceeded {
                                command: command_label.clone(),
                                stream: "stderr",
                                max_bytes: max_output_bytes,
                            });
                        }
                        Ok(Err(PipeReadError::Io(e))) => {
                            stdout_task.abort();
                            terminate_process_group(&mut child, child_pgid, exit_status.is_some()).await;
                            return Err(VerifierError::CommandExecFailed(format!(
                                "{program} stderr read failed: {e}"
                            )));
                        }
                        Err(e) => {
                            stdout_task.abort();
                            terminate_process_group(&mut child, child_pgid, exit_status.is_some()).await;
                            return Err(VerifierError::CommandExecFailed(format!(
                                "{program} stderr reader task failed: {e}"
                            )));
                        }
                    }
                }
                res = child.wait(), if exit_status.is_none() => {
                    match res {
                        Ok(status) => exit_status = Some(status),
                        Err(e) => {
                            stdout_task.abort();
                            stderr_task.abort();
                            terminate_process_group(&mut child, child_pgid, false).await;
                            return Err(VerifierError::CommandExecFailed(format!("{program}: {e}")));
                        }
                    }
                }
            }
        }

        let code = exit_status.and_then(|s| s.code()).unwrap_or(-1);
        Ok((
            code,
            stdout_buf.unwrap_or_default(),
            stderr_buf.unwrap_or_default(),
        ))
    })
    .await;

    match run_result {
        Ok(res) => res,
        Err(_) => {
            terminate_process_group(&mut child, child_pgid, exit_status.is_some()).await;
            stdout_task.abort();
            stderr_task.abort();
            Err(VerifierError::CommandTimeout {
                command: command_label,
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
            self.config.max_command_output_bytes,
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
            self.config.max_command_output_bytes,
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
            self.config.max_command_output_bytes,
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
                self.config.max_command_output_bytes,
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
                self.config.max_command_output_bytes,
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
                self.config.max_command_output_bytes,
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
                    self.config.max_command_output_bytes,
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
        let workload_id = arkhe_jules_core::derive_workload_id(
            ContentHash::domain(
                "ARKHE/JULES/VERIFIER_BINARY/v1",
                &[
                    env!("CARGO_PKG_NAME").as_bytes(),
                    env!("CARGO_PKG_VERSION").as_bytes(),
                ],
            ),
            ContentHash::hash(self.config.signer_key_id.as_bytes()),
        )
        .map_err(|e| VerifierError::SigningFailed(e.to_string()))?;
        let mut bundle = VerificationBundle {
            operation_id: req.operation_id,
            session_id: req.session_id.clone(),
            workload_id,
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
        let err = run_command_with_timeout(
            "sh",
            &args,
            ws.path(),
            &[],
            Duration::from_millis(300),
            DEFAULT_MAX_COMMAND_OUTPUT_BYTES,
        )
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

    #[cfg(unix)]
    #[tokio::test]
    async fn run_command_with_timeout_rejects_oversized_stdout_and_stderr_fail_closed() {
        const TEST_MAX_BYTES: usize = 1024;
        let ws = TempWorkspaceGuard::create().unwrap();

        // 1. Saída exata no limite (== TEST_MAX_BYTES) deve ser aceita.
        let exact_args = vec![
            "-c".to_string(),
            format!("head -c {TEST_MAX_BYTES} /dev/zero"),
        ];
        let (code, stdout, stderr) = run_command_with_timeout(
            "sh",
            &exact_args,
            ws.path(),
            &[],
            Duration::from_secs(2),
            TEST_MAX_BYTES,
        )
        .await
        .expect("output at exact byte limit should succeed");
        assert_eq!(code, 0);
        assert_eq!(stdout.len(), TEST_MAX_BYTES);
        assert!(stderr.is_empty());

        // 2. Estouro em stdout (> TEST_MAX_BYTES) com processo neto deve falhar fechado e encerrar -pgid.
        let stdout_pid_file = ws.path().join("stdout_grandchild.pid");
        let stdout_script = format!(
            "sleep 60 & echo $! > '{}' ; head -c 65536 /dev/zero ; wait",
            stdout_pid_file.display()
        );
        let stdout_args = vec!["-c".to_string(), stdout_script];
        let stdout_err = run_command_with_timeout(
            "sh",
            &stdout_args,
            ws.path(),
            &[],
            Duration::from_secs(2),
            TEST_MAX_BYTES,
        )
        .await
        .expect_err("oversized stdout must fail closed");
        assert!(
            matches!(
                stdout_err,
                VerifierError::OutputLimitExceeded {
                    stream: "stdout",
                    max_bytes: TEST_MAX_BYTES,
                    ..
                }
            ),
            "expected OutputLimitExceeded for stdout, got: {stdout_err:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(pid_str) = std::fs::read_to_string(&stdout_pid_file) {
            if let Ok(pid) = pid_str.trim().parse::<libc::pid_t>() {
                let alive = unsafe { libc::kill(pid, 0) } == 0;
                assert!(
                    !alive,
                    "grandchild process {pid} survived stdout output-limit teardown"
                );
            }
        }

        // 3. Estouro em stderr (> TEST_MAX_BYTES) com processo neto deve falhar fechado e encerrar -pgid.
        let stderr_pid_file = ws.path().join("stderr_grandchild.pid");
        let stderr_script = format!(
            "sleep 60 & echo $! > '{}' ; head -c 65536 /dev/zero >&2 ; wait",
            stderr_pid_file.display()
        );
        let stderr_args = vec!["-c".to_string(), stderr_script];
        let stderr_err = run_command_with_timeout(
            "sh",
            &stderr_args,
            ws.path(),
            &[],
            Duration::from_secs(2),
            TEST_MAX_BYTES,
        )
        .await
        .expect_err("oversized stderr must fail closed");
        assert!(
            matches!(
                stderr_err,
                VerifierError::OutputLimitExceeded {
                    stream: "stderr",
                    max_bytes: TEST_MAX_BYTES,
                    ..
                }
            ),
            "expected OutputLimitExceeded for stderr, got: {stderr_err:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Ok(pid_str) = std::fs::read_to_string(&stderr_pid_file) {
            if let Ok(pid) = pid_str.trim().parse::<libc::pid_t>() {
                let alive = unsafe { libc::kill(pid, 0) } == 0;
                assert!(
                    !alive,
                    "grandchild process {pid} survived stderr output-limit teardown"
                );
            }
        }

        // 4. Fronteira exatamente 1 byte acima (TEST_MAX_BYTES + 1) também deve falhar fechado.
        let one_over_args = vec![
            "-c".to_string(),
            format!("head -c {} /dev/zero", TEST_MAX_BYTES + 1),
        ];
        let one_over_err = run_command_with_timeout(
            "sh",
            &one_over_args,
            ws.path(),
            &[],
            Duration::from_secs(2),
            TEST_MAX_BYTES,
        )
        .await
        .expect_err("output 1 byte above limit must fail closed");
        assert!(matches!(
            one_over_err,
            VerifierError::OutputLimitExceeded {
                stream: "stdout",
                max_bytes: TEST_MAX_BYTES,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn read_pipe_bounded_propagates_io_errors_without_discarding() {
        struct FailingReader;

        impl tokio::io::AsyncRead for FailingReader {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
                _buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated pipe read failure",
                )))
            }
        }

        let err = read_pipe_bounded(Some(FailingReader), 1024)
            .await
            .expect_err("I/O error must propagate instead of being discarded");
        assert!(
            matches!(err, PipeReadError::Io(ref e) if e.kind() == std::io::ErrorKind::BrokenPipe)
        );
    }

    #[test]
    fn sandbox_verifier_config_try_new_rejects_invalid_bounds() {
        let signing_key = SigningKey::from_bytes(&[77u8; 32]);
        let mut valid_repos = HashMap::new();
        valid_repos.insert("owner/demo".into(), "/tmp/demo".into());

        let base_valid = SandboxVerifierConfig {
            repo_sources: valid_repos,
            allowed_commands: vec![vec!["cargo".into(), "test".into()]],
            ..SandboxVerifierConfig::default()
        };
        assert!(
            SandboxVerificationRunner::try_new(base_valid.clone(), signing_key.clone()).is_ok()
        );

        // signer_key_id vazio ou em branco deve falhar.
        let mut cfg = base_valid.clone();
        cfg.signer_key_id = "   ".into();
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        // repo_sources vazio ou com chave/valor em branco deve falhar.
        let mut cfg = base_valid.clone();
        cfg.repo_sources.clear();
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        let mut cfg = base_valid.clone();
        cfg.repo_sources.insert("  ".into(), "/tmp/demo".into());
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        let mut cfg = base_valid.clone();
        cfg.repo_sources.insert("owner/empty".into(), " ".into());
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        // allowed_commands vazio ou com comando/executável em branco deve falhar.
        let mut cfg = base_valid.clone();
        cfg.allowed_commands.clear();
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        let mut cfg = base_valid.clone();
        cfg.allowed_commands.push(vec![]);
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        let mut cfg = base_valid.clone();
        cfg.allowed_commands.push(vec!["  ".into()]);
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        // disallowed_path_prefixes vazio ou com entrada em branco deve falhar.
        let mut cfg = base_valid.clone();
        cfg.disallowed_path_prefixes.clear();
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        let mut cfg = base_valid.clone();
        cfg.disallowed_path_prefixes.push(" ".into());
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        // command_timeout == 0 deve falhar.
        let mut cfg = base_valid.clone();
        cfg.command_timeout = Duration::ZERO;
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key.clone()).is_err());

        // max_command_output_bytes == 0 deve falhar.
        let mut cfg = base_valid;
        cfg.max_command_output_bytes = 0;
        assert!(SandboxVerificationRunner::try_new(cfg, signing_key).is_err());
    }
}
