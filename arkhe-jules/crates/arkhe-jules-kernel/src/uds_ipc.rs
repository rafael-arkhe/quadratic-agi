//! Transporte IPC Unix Domain Socket (UDS) endurecido compartilhado entre
//! `arkhe-jules-daemon` e `arkhe-jules-safety-sidecar`.
//!
//! Enforça fail-closed:
//! - diretório pai `0o700` (sem symlinks e sem bits de grupo/outros);
//! - arquivo de socket `0o600` (rejeitando symlinks e arquivos não-socket);
//! - autenticação de peer via `SO_PEERCRED` (`PeerAuthPolicy`);
//! - semáforo pré-spawn limitando concorrência antes de criar tarefas Tokio;
//! - `io_timeout`, rastreamento via `JoinSet`, drenagem limitada e limpeza
//!   verificada por inode (`SocketCleanupGuard`).

use async_trait::async_trait;
use std::collections::HashSet;
use std::future::Future;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Limite padrão de conexões IPC Unix concorrentes aceitas antes do spawn de tarefa.
pub const DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS: usize = 64;

/// Timeout padrão de I/O aplicado a operações de leitura/escrita em conexões UDS.
pub const DEFAULT_IPC_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout padrão de drenagem de conexões ativas durante encerramento gracioso.
pub const DEFAULT_IPC_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Contrato de erro fail-closed do transporte UDS endurecido.
#[derive(Debug, Error)]
pub enum HardenedUnixIpcError {
    #[error("erro de I/O no transporte UDS endurecido: {0}")]
    Io(#[from] std::io::Error),
    #[error(
        "FAIL_CLOSED: symlink rejeitado no caminho de socket UDS '{}'",
        path.display()
    )]
    SymlinkRejected { path: PathBuf },
    #[error(
        "FAIL_CLOSED: caminho existente '{}' não é um Unix domain socket",
        path.display()
    )]
    NonSocketPath { path: PathBuf },
    #[error(
        "FAIL_CLOSED: diretório pai '{}' possui permissões inseguras ({mode:04o}); esperado 0o700",
        path.display()
    )]
    InsecureParentPermissions { path: PathBuf, mode: u32 },
    #[error("FAIL_CLOSED: configuração inválida do servidor UDS: {0}")]
    InvalidConfig(String),
    #[error("FAIL_CLOSED: falha na autenticação de peer SO_PEERCRED: {0}")]
    PeerAuthFailed(String),
    #[error("FAIL_CLOSED: limite máximo de conexões IPC concorrentes ({max_concurrent}) atingido")]
    ConcurrencyLimitReached { max_concurrent: usize },
    #[error("FAIL_CLOSED: timeout de I/O no transporte UDS")]
    Timeout,
}

/// Política de autenticação de peers Unix via `SO_PEERCRED`.
#[derive(Debug, Clone)]
pub struct PeerAuthPolicy {
    allowed_uids: HashSet<u32>,
}

impl PeerAuthPolicy {
    /// Constrói uma política permitindo exclusivamente os UIDs informados.
    pub fn from_uids(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
        }
    }

    /// Constrói uma política permitindo apenas o UID do processo atual.
    pub fn current_process_uid() -> Result<Self, std::io::Error> {
        let uid = std::fs::metadata("/proc/self")?.uid();
        Ok(Self::from_uids([uid]))
    }

    /// Verifica se o UID do peer está autorizado pela política.
    pub fn is_allowed(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }
}

/// Credenciais autenticadas de um peer UDS extraídas via `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedUnixPeer {
    pub uid: u32,
    pub pid: Option<i32>,
    pub gid: u32,
}

/// Configuração compartilhada do servidor UDS endurecido.
#[derive(Debug, Clone)]
pub struct HardenedUnixServerConfig {
    /// Nome lógico do serviço para logs estruturados.
    pub service_name: String,
    /// Política `SO_PEERCRED` aplicada a toda conexão aceita.
    pub peer_auth: Arc<PeerAuthPolicy>,
    /// Limite máximo de conexões simultâneas aplicadas por semáforo pré-spawn.
    pub max_concurrent_connections: usize,
    /// Semáforo opcional injetado externamente (ex.: testes determinísticos ou orçamento compartilhado).
    pub semaphore_override: Option<Arc<Semaphore>>,
    /// Timeout de I/O entregue ao handler de cada conexão.
    pub io_timeout: Duration,
    /// Timeout máximo de drenagem de tarefas ativas no encerramento gracioso.
    pub drain_timeout: Duration,
    /// Intervalo opcional para callback periódico de heartbeat no loop de accept.
    pub heartbeat_interval: Option<Duration>,
    /// Quando `true`, adquire a permissão do semáforo pré-spawn antes de `listener.accept()`
    /// (backpressure via fila do kernel sob rajadas). Quando `false` (padrão), rejeita
    /// imediatamente conexões excedentes com `on_overload` sem criar tarefa Tokio.
    pub backpressure_on_saturation: bool,
}

impl HardenedUnixServerConfig {
    /// Cria uma configuração padrão endurecida para `service_name` e `peer_auth`.
    pub fn new(service_name: impl Into<String>, peer_auth: Arc<PeerAuthPolicy>) -> Self {
        Self {
            service_name: service_name.into(),
            peer_auth,
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_IPC_CONNECTIONS,
            semaphore_override: None,
            io_timeout: DEFAULT_IPC_IO_TIMEOUT,
            drain_timeout: DEFAULT_IPC_DRAIN_TIMEOUT,
            heartbeat_interval: None,
            backpressure_on_saturation: false,
        }
    }

    /// Define o limite máximo de conexões concorrentes do semáforo pré-spawn.
    pub fn with_max_concurrent_connections(mut self, max_concurrent_connections: usize) -> Self {
        self.max_concurrent_connections = max_concurrent_connections;
        self
    }

    /// Injeta um semáforo explícito para controle de concorrência pré-spawn.
    pub fn with_semaphore(mut self, semaphore: Arc<Semaphore>) -> Self {
        self.semaphore_override = Some(semaphore);
        self
    }

    /// Define o timeout de I/O por conexão.
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Define o timeout de drenagem no encerramento gracioso.
    pub fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.drain_timeout = drain_timeout;
        self
    }

    /// Configura um intervalo periódico de heartbeat no loop de accept.
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = Some(interval);
        self
    }

    /// Alterna entre backpressure pré-accept (`true`) e rejeição imediata (`false`).
    pub fn with_backpressure_on_saturation(mut self, enabled: bool) -> Self {
        self.backpressure_on_saturation = enabled;
        self
    }

    /// Valida invariantes fail-closed da configuração antes de iniciar o loop de accept.
    pub fn validate(&self) -> Result<(), HardenedUnixIpcError> {
        if self.service_name.trim().is_empty() {
            return Err(HardenedUnixIpcError::InvalidConfig(
                "service_name não pode estar vazio".into(),
            ));
        }
        if self.semaphore_override.is_none() && self.max_concurrent_connections == 0 {
            return Err(HardenedUnixIpcError::InvalidConfig(
                "max_concurrent_connections deve ser >= 1".into(),
            ));
        }
        if self.io_timeout.is_zero() {
            return Err(HardenedUnixIpcError::InvalidConfig(
                "io_timeout deve ser > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Relatório estruturado do encerramento do servidor UDS endurecido.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardenedUnixServerReport {
    pub drained_cleanly: bool,
    pub aborted_tasks: usize,
}

/// Contrato de handler de conexões autenticadas pelo servidor UDS endurecido.
#[async_trait]
pub trait HardenedUnixConnectionHandler: Send + Sync + 'static {
    /// Processa uma conexão UDS já autenticada via `SO_PEERCRED` e limitada por semáforo pré-spawn.
    async fn handle(&self, stream: UnixStream, peer: AuthenticatedUnixPeer, io_timeout: Duration);

    /// Hook opcional invocado quando um peer falha na validação `SO_PEERCRED`.
    /// O comportamento padrão fecha o socket silenciosamente (fail-closed).
    async fn on_unauthorized_peer(
        &self,
        _stream: UnixStream,
        _peer_uid: u32,
        _io_timeout: Duration,
    ) {
    }

    /// Hook opcional invocado quando o semáforo pré-spawn está saturado.
    /// O comportamento padrão descarta a conexão imediatamente sem criar tarefa Tokio.
    async fn on_overload(&self, _stream: UnixStream) {}

    /// Hook opcional invocado em cada tick de heartbeat configurado.
    fn on_heartbeat(&self) {}

    /// Hook opcional invocado quando o encerramento gracioso é iniciado.
    fn on_shutdown_start(&self) {}

    /// Hook opcional invocado após a drenagem das tarefas de conexão, recebendo o tempo restante.
    async fn on_drain_complete(&self, _remaining_timeout: Duration) {}
}

/// Guarda RAII que remove o arquivo de socket Unix ao encerrar apenas se o caminho
/// continuar apontando para o mesmo `(dev, ino)` vinculado por este processo.
pub struct SocketCleanupGuard {
    path: PathBuf,
    owned_inode: Option<(u64, u64)>,
}

impl SocketCleanupGuard {
    /// Captura o par `(dev, ino)` atual do arquivo de socket sem seguir symlinks.
    pub fn capture(path: PathBuf) -> Self {
        let owned_inode = std::fs::symlink_metadata(&path)
            .ok()
            .filter(|meta| !meta.file_type().is_symlink() && meta.file_type().is_socket())
            .map(|meta| (meta.dev(), meta.ino()));
        Self { path, owned_inode }
    }

    /// Retorna o caminho monitorado pelo guarda.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SocketCleanupGuard {
    fn drop(&mut self) {
        let Some((dev, ino)) = self.owned_inode else {
            return;
        };
        if let Ok(meta) = std::fs::symlink_metadata(&self.path) {
            if !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
                && meta.dev() == dev
                && meta.ino() == ino
            {
                if let Err(err) = std::fs::remove_file(&self.path) {
                    tracing::warn!(
                        socket = %self.path.display(),
                        error = %err,
                        "falha ao remover socket Unix durante limpeza de encerramento"
                    );
                }
            }
        }
    }
}

/// Abre um `UnixListener` endurecido em `socket_path` enforçando:
/// 1. rejeição fail-closed de symlinks no diretório pai imediato e no caminho do socket;
/// 2. diretório pai com permissões `0o700` (sem bits de grupo ou outros);
/// 3. rejeição fail-closed de arquivos existentes que não sejam sockets Unix;
/// 4. permissões `0o600` no arquivo de socket criado.
pub fn bind_hardened_unix_listener(
    socket_path: &Path,
) -> Result<UnixListener, HardenedUnixIpcError> {
    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            match std::fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(HardenedUnixIpcError::SymlinkRejected {
                            path: parent.to_path_buf(),
                        });
                    }
                    if !meta.file_type().is_dir() {
                        return Err(HardenedUnixIpcError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "caminho pai '{}' do socket UDS não é um diretório",
                                parent.display()
                            ),
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                }
                Err(err) => return Err(HardenedUnixIpcError::Io(err)),
            }

            let parent_meta = std::fs::symlink_metadata(parent)?;
            if parent_meta.file_type().is_symlink() {
                return Err(HardenedUnixIpcError::SymlinkRejected {
                    path: parent.to_path_buf(),
                });
            }
            let current_uid = std::fs::metadata("/proc/self")?.uid();
            if parent_meta.uid() != current_uid {
                return Err(HardenedUnixIpcError::InsecureParentPermissions {
                    path: parent.to_path_buf(),
                    mode: parent_meta.permissions().mode() & 0o777,
                });
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            let verified_parent = std::fs::symlink_metadata(parent)?;
            if verified_parent.file_type().is_symlink() {
                return Err(HardenedUnixIpcError::SymlinkRejected {
                    path: parent.to_path_buf(),
                });
            }
            let mode = verified_parent.permissions().mode() & 0o777;
            if !verified_parent.file_type().is_dir()
                || verified_parent.uid() != current_uid
                || (mode & 0o077) != 0
            {
                return Err(HardenedUnixIpcError::InsecureParentPermissions {
                    path: parent.to_path_buf(),
                    mode,
                });
            }
        }
    }

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HardenedUnixIpcError::SymlinkRejected {
                    path: socket_path.to_path_buf(),
                });
            }
            if !meta.file_type().is_socket() {
                return Err(HardenedUnixIpcError::NonSocketPath {
                    path: socket_path.to_path_buf(),
                });
            }
            std::fs::remove_file(socket_path)?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(HardenedUnixIpcError::Io(err)),
    }

    let listener = UnixListener::bind(socket_path)?;
    if let Err(err) = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
    {
        let _ = std::fs::remove_file(socket_path);
        return Err(HardenedUnixIpcError::Io(err));
    }
    let bound_meta = std::fs::symlink_metadata(socket_path)?;
    if bound_meta.file_type().is_symlink() {
        let _ = std::fs::remove_file(socket_path);
        return Err(HardenedUnixIpcError::SymlinkRejected {
            path: socket_path.to_path_buf(),
        });
    }
    if !bound_meta.file_type().is_socket() {
        let _ = std::fs::remove_file(socket_path);
        return Err(HardenedUnixIpcError::NonSocketPath {
            path: socket_path.to_path_buf(),
        });
    }
    let bound_mode = bound_meta.permissions().mode() & 0o777;
    if bound_mode != 0o600 {
        let _ = std::fs::remove_file(socket_path);
        return Err(HardenedUnixIpcError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "FAIL_CLOSED: socket Unix '{}' falhou na verificação pós-bind 0o600 (mode={bound_mode:04o})",
                socket_path.display()
            ),
        )));
    }
    Ok(listener)
}

/// Autentica uma conexão UDS via `SO_PEERCRED` contra `auth`.
pub fn authenticate_unix_peer(
    stream: &UnixStream,
    auth: &PeerAuthPolicy,
) -> Result<AuthenticatedUnixPeer, HardenedUnixIpcError> {
    let cred = stream
        .peer_cred()
        .map_err(|err| HardenedUnixIpcError::PeerAuthFailed(err.to_string()))?;
    let peer = AuthenticatedUnixPeer {
        uid: cred.uid(),
        pid: cred.pid(),
        gid: cred.gid(),
    };
    if !auth.is_allowed(peer.uid) {
        return Err(HardenedUnixIpcError::PeerAuthFailed(format!(
            "UID de peer não autorizado: {}",
            peer.uid
        )));
    }
    Ok(peer)
}

/// Executa o loop compartilhado de accept/drenagem de um servidor UDS endurecido:
/// 1. valida `config` e captura [`SocketCleanupGuard`] por inode;
/// 2. adquire permissão de semáforo **pré-spawn** via `try_acquire_owned()` antes de criar tarefas;
/// 3. autentica todo peer via `SO_PEERCRED` antes de invocar `handler.handle(...)`;
/// 4. drena tarefas ativas até `config.drain_timeout`, abortando remanescentes e removendo o socket.
pub async fn run_hardened_unix_server<H, F>(
    listener: UnixListener,
    config: HardenedUnixServerConfig,
    handler: Arc<H>,
    shutdown: F,
) -> Result<HardenedUnixServerReport, HardenedUnixIpcError>
where
    H: HardenedUnixConnectionHandler,
    F: Future<Output = ()>,
{
    config.validate()?;

    let _socket_guard = listener
        .local_addr()
        .ok()
        .and_then(|addr| addr.as_pathname().map(Path::to_path_buf))
        .map(SocketCleanupGuard::capture);

    let semaphore = config
        .semaphore_override
        .clone()
        .unwrap_or_else(|| Arc::new(Semaphore::new(config.max_concurrent_connections)));

    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);

    let mut accept_err: Option<std::io::Error> = None;
    let mut heartbeat = config.heartbeat_interval.map(tokio::time::interval);

    loop {
        let pre_acquired_permit = if config.backpressure_on_saturation {
            let mut acquired = None;
            loop {
                tokio::select! {
                    _ = &mut shutdown => {
                        tracing::info!(
                            service = %config.service_name,
                            "sinal de encerramento recebido; interrompendo novas conexões IPC Unix"
                        );
                        handler.on_shutdown_start();
                        break;
                    }
                    _ = async {
                        if let Some(ticker) = heartbeat.as_mut() {
                            ticker.tick().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        handler.on_heartbeat();
                    }
                    permit_res = Arc::clone(&semaphore).acquire_owned() => {
                        match permit_res {
                            Ok(permit) => {
                                acquired = Some(permit);
                                break;
                            }
                            Err(_) => {
                                tracing::warn!(
                                    service = %config.service_name,
                                    "semáforo pré-spawn IPC Unix fechado; encerrando servidor"
                                );
                                handler.on_shutdown_start();
                                break;
                            }
                        }
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
            match acquired {
                Some(permit) => Some(permit),
                None => break,
            }
        } else {
            None
        };

        tokio::select! {
            _ = &mut shutdown => {
                drop(pre_acquired_permit);
                tracing::info!(
                    service = %config.service_name,
                    "sinal de encerramento recebido; interrompendo novas conexões IPC Unix"
                );
                handler.on_shutdown_start();
                break;
            }
            _ = async {
                if let Some(ticker) = heartbeat.as_mut() {
                    ticker.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                drop(pre_acquired_permit);
                handler.on_heartbeat();
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        handler.on_heartbeat();
                        let permit = match pre_acquired_permit {
                            Some(permit) => permit,
                            None => match Arc::clone(&semaphore).try_acquire_owned() {
                                Ok(permit) => permit,
                                Err(_) => {
                                    tracing::warn!(
                                        service = %config.service_name,
                                        max_concurrent = config.max_concurrent_connections,
                                        "semáforo pré-spawn IPC Unix saturado; rejeitando conexão fail-closed"
                                    );
                                    handler.on_overload(stream).await;
                                    continue;
                                }
                            },
                        };

                        let handler = Arc::clone(&handler);
                        let peer_auth = Arc::clone(&config.peer_auth);
                        let service_name = config.service_name.clone();
                        let io_timeout = config.io_timeout;

                        tasks.spawn(async move {
                            let _permit = permit;
                            let cred = match stream.peer_cred() {
                                Ok(cred) => cred,
                                Err(err) => {
                                    tracing::warn!(
                                        service = %service_name,
                                        error = %err,
                                        "falha ao ler SO_PEERCRED de conexão IPC Unix"
                                    );
                                    return;
                                }
                            };
                            let peer = AuthenticatedUnixPeer {
                                uid: cred.uid(),
                                pid: cred.pid(),
                                gid: cred.gid(),
                            };
                            if !peer_auth.is_allowed(peer.uid) {
                                tracing::warn!(
                                    service = %service_name,
                                    peer_uid = peer.uid,
                                    peer_pid = ?peer.pid,
                                    "peer IPC Unix não autorizado rejeitado via SO_PEERCRED"
                                );
                                handler.on_unauthorized_peer(stream, peer.uid, io_timeout).await;
                                return;
                            }

                            tracing::debug!(
                                service = %service_name,
                                peer_uid = peer.uid,
                                peer_pid = ?peer.pid,
                                "peer IPC Unix autenticado"
                            );
                            handler.handle(stream, peer, io_timeout).await;
                        });
                    }
                    Err(err) => {
                        drop(pre_acquired_permit);
                        handler.on_shutdown_start();
                        accept_err = Some(err);
                        break;
                    }
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {
                drop(pre_acquired_permit);
            }
        }
    }

    drop(listener);

    let drain_started = tokio::time::Instant::now();
    let mut aborted_tasks = 0usize;
    if !tasks.is_empty() {
        tracing::info!(
            service = %config.service_name,
            active_tasks = tasks.len(),
            timeout_ms = config.drain_timeout.as_millis() as u64,
            "drenando conexões IPC Unix ativas"
        );
        let drained = tokio::time::timeout(config.drain_timeout, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;

        if drained.is_err() {
            aborted_tasks = tasks.len();
            tracing::warn!(
                service = %config.service_name,
                remaining_tasks = aborted_tasks,
                timeout_ms = config.drain_timeout.as_millis() as u64,
                "timeout de drenagem IPC Unix expirado; abortando tarefas restantes"
            );
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
    }

    let remaining_timeout = config.drain_timeout.saturating_sub(drain_started.elapsed());
    handler.on_drain_complete(remaining_timeout).await;

    drop(_socket_guard);

    if let Some(err) = accept_err {
        return Err(HardenedUnixIpcError::Io(err));
    }

    Ok(HardenedUnixServerReport {
        drained_cleanly: aborted_tasks == 0,
        aborted_tasks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{oneshot, Notify};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-uds-ipc-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[tokio::test]
    async fn bind_hardened_unix_listener_enforces_0700_dir_and_0600_socket() {
        let dir = unique_temp_dir("perms");
        let sock = dir.join("nested").join("service.sock");

        let listener = bind_hardened_unix_listener(&sock).expect("bind endurecido deve suceder");
        let parent_mode = std::fs::symlink_metadata(sock.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = std::fs::symlink_metadata(&sock)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(parent_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bind_hardened_unix_listener_rejects_symlinks_and_non_socket_files() {
        let dir = unique_temp_dir("symlinks");
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Symlink no caminho do socket deve ser rejeitado fail-closed.
        let target_file = dir.join("target.txt");
        std::fs::write(&target_file, b"keep-me").unwrap();
        let sock_symlink = dir.join("sock-link.sock");
        symlink(&target_file, &sock_symlink).unwrap();

        let err = bind_hardened_unix_listener(&sock_symlink)
            .expect_err("symlink no caminho do socket deve falhar fechado");
        assert!(matches!(err, HardenedUnixIpcError::SymlinkRejected { .. }));
        assert!(
            target_file.exists(),
            "alvo do symlink não pode ser removido pelo bind"
        );

        // 2. Symlink no diretório pai deve ser rejeitado fail-closed.
        let real_parent = dir.join("real-parent");
        std::fs::create_dir_all(&real_parent).unwrap();
        let parent_symlink = dir.join("parent-link");
        symlink(&real_parent, &parent_symlink).unwrap();
        let err = bind_hardened_unix_listener(&parent_symlink.join("svc.sock"))
            .expect_err("diretório pai symlink deve falhar fechado");
        assert!(matches!(err, HardenedUnixIpcError::SymlinkRejected { .. }));

        // 3. Arquivo regular existente no caminho do socket deve ser rejeitado fail-closed.
        let regular = dir.join("regular.sock");
        std::fs::write(&regular, b"not-a-socket").unwrap();
        let err = bind_hardened_unix_listener(&regular)
            .expect_err("arquivo regular no caminho do socket deve falhar fechado");
        assert!(matches!(err, HardenedUnixIpcError::NonSocketPath { .. }));
        assert_eq!(std::fs::read(&regular).unwrap(), b"not-a-socket");

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct BlockingEchoHandler {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        overloaded_count: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl HardenedUnixConnectionHandler for BlockingEchoHandler {
        async fn handle(
            &self,
            mut stream: UnixStream,
            _peer: AuthenticatedUnixPeer,
            _io_timeout: Duration,
        ) {
            self.entered.notify_waiters();
            self.release.notified().await;
            let _ = stream.write_all(b"ok").await;
            let _ = stream.shutdown().await;
        }

        async fn on_overload(&self, _stream: UnixStream) {
            self.overloaded_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn run_hardened_unix_server_enforces_pre_spawn_semaphore_and_drains_cleanly() {
        let dir = unique_temp_dir("semaphore");
        let sock = dir.join("svc.sock");
        let listener = bind_hardened_unix_listener(&sock).unwrap();

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let overloaded_count = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(BlockingEchoHandler {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            overloaded_count: Arc::clone(&overloaded_count),
        });

        let auth = Arc::new(PeerAuthPolicy::current_process_uid().unwrap());
        let config = HardenedUnixServerConfig::new("uds-unit-test", auth)
            .with_max_concurrent_connections(1)
            .with_io_timeout(Duration::from_secs(2))
            .with_drain_timeout(Duration::from_secs(2));

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(run_hardened_unix_server(
            listener,
            config,
            handler,
            async move {
                let _ = shutdown_rx.await;
            },
        ));

        // Primeira conexão ocupa o único permit disponível.
        let mut first = UnixStream::connect(&sock).await.unwrap();
        entered.notified().await;

        // Segunda conexão é rejeitada pré-spawn (EOF imediato, sem aguardar release).
        let mut second = UnixStream::connect(&sock).await.unwrap();
        let mut second_buf = Vec::new();
        let n = second.read_to_end(&mut second_buf).await.unwrap();
        assert_eq!(n, 0, "conexão excedente deve ser fechada fail-closed");
        assert_eq!(overloaded_count.load(Ordering::SeqCst), 1);

        // Libera a primeira conexão e aciona shutdown gracioso.
        release.notify_waiters();
        let mut first_buf = Vec::new();
        first.read_to_end(&mut first_buf).await.unwrap();
        assert_eq!(first_buf, b"ok");

        let _ = shutdown_tx.send(());
        let report = server.await.unwrap().unwrap();
        assert!(report.drained_cleanly);
        assert_eq!(report.aborted_tasks, 0);
        assert!(
            !sock.exists(),
            "socket deve ser removido pelo SocketCleanupGuard no encerramento"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
