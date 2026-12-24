//! Ator dedicado de reconciliação de operações do `arkhe-jules-daemon`.

use crate::journal_actor::AsyncSqliteJournal;
use crate::l10_quarantine::{L10BlockError, L10QuarantineGuard};
use crate::operational_envelope::ContainmentOperationalEnvelope;
use crate::prereg_lock::{PreregContainmentLock, PreregLockError, PREREG_RUN_INVALIDATED_CODE};
use crate::service::{ReconcileRowContext, SessionExecutor};
use arkhe_jules_core::{ContentHash, DaemonResponse, ReconcileOutcome, Timestamp};
use arkhe_jules_journal::ReconcileCandidate;
use arkhe_jules_kernel::{ContentAddressedEvidenceStore, TrustedKeyRegistry};
use arkhe_jules_router::ReviewPolicy;
use arkhe_jules_safety_sidecar::AsyncSafetyPlane;
use arkhe_jules_verifier::DiffVerifier;
use arkhe_jules_worker::WorkerSigner;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch, Semaphore};
use tokio::task::JoinSet;

pub(crate) struct SqliteOwnerGuard {
    journal: Arc<AsyncSqliteJournal>,
    op_id: ContentHash,
    owner_id: String,
    fencing_epoch: Arc<AtomicU64>,
    released: bool,
    heartbeat_task: Option<tokio::task::JoinHandle<()>>,
}

impl SqliteOwnerGuard {
    pub(crate) fn new(
        journal: Arc<AsyncSqliteJournal>,
        op_id: ContentHash,
        owner_id: String,
        fencing_epoch: u64,
        owner_lease_ttl: Duration,
        dispatch_lease_ttl: Duration,
    ) -> Self {
        let epoch = Arc::new(AtomicU64::new(fencing_epoch));
        let owner_ttl_secs = owner_lease_ttl.as_secs().max(1).min(i64::MAX as u64) as i64;
        let dispatch_ttl_secs = dispatch_lease_ttl.as_secs().max(1).min(i64::MAX as u64) as i64;
        let renew_interval = (owner_lease_ttl / 3).max(Duration::from_millis(50));

        let hb_journal = Arc::clone(&journal);
        let hb_owner_id = owner_id.clone();
        let hb_epoch = Arc::clone(&epoch);
        let heartbeat_task = tokio::task::spawn(async move {
            let mut ticker = tokio::time::interval(renew_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let now_secs = Timestamp::now().0;
                let new_owner_expires_at = now_secs.saturating_add(owner_ttl_secs);
                let new_dispatch_expires_at = now_secs.saturating_add(dispatch_ttl_secs);
                let expected_epoch = hb_epoch.load(Ordering::SeqCst);
                match hb_journal
                    .renew_operation_leases(
                        op_id,
                        &hb_owner_id,
                        expected_epoch,
                        now_secs,
                        new_owner_expires_at,
                        new_dispatch_expires_at,
                    )
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::debug!(
                            operation_id = %op_id,
                            owner_id = %hb_owner_id,
                            expected_epoch,
                            "owner lease heartbeat stopped after ownership loss or terminal transition"
                        );
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(
                            operation_id = %op_id,
                            owner_id = %hb_owner_id,
                            error = %err,
                            "owner lease heartbeat failed to renew lease"
                        );
                    }
                }
            }
        });

        Self {
            journal,
            op_id,
            owner_id,
            fencing_epoch: epoch,
            released: false,
            heartbeat_task: Some(heartbeat_task),
        }
    }

    pub(crate) fn set_fencing_epoch(&self, epoch: u64) {
        self.fencing_epoch.store(epoch, Ordering::SeqCst);
    }

    pub(crate) fn disarm(&mut self) {
        self.released = true;
        if let Some(handle) = self.heartbeat_task.take() {
            handle.abort();
        }
    }
}

impl Drop for SqliteOwnerGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.heartbeat_task.take() {
            handle.abort();
        }
        if !self.released {
            self.journal.release_operation_owner_fire_and_forget(
                self.op_id,
                self.owner_id.clone(),
                self.fencing_epoch.load(Ordering::SeqCst),
            );
        }
    }
}

pub(crate) enum ActiveOpEvent {
    Register(ContentHash),
    Unregister(ContentHash),
}

pub(crate) struct ActiveOperationGuard {
    tx: mpsc::UnboundedSender<ActiveOpEvent>,
    op_id: ContentHash,
}

impl ActiveOperationGuard {
    pub(crate) fn new(tx: mpsc::UnboundedSender<ActiveOpEvent>, op_id: ContentHash) -> Self {
        let _ = tx.send(ActiveOpEvent::Register(op_id));
        Self { tx, op_id }
    }
}

impl Drop for ActiveOperationGuard {
    fn drop(&mut self) {
        let _ = self.tx.send(ActiveOpEvent::Unregister(self.op_id));
    }
}

pub(crate) enum ReconcileCommand {
    Reconcile {
        respond_to: oneshot::Sender<DaemonResponse>,
    },
}

#[derive(Clone)]
pub(crate) struct ReconcileActorConfig {
    pub(crate) diff_verifier: Option<Arc<dyn DiffVerifier>>,
    pub(crate) review_policy: ReviewPolicy,
    pub(crate) promotion_min_signers: usize,
    pub(crate) reconcile_concurrency: usize,
    pub(crate) reconcile_batch_size: usize,
    pub(crate) reconcile_batch_limit: usize,
    pub(crate) sweep_interval: Duration,
    pub(crate) admitted_ttl: Duration,
    pub(crate) owner_lease_ttl: Duration,
    pub(crate) payload_retention_ttl: Duration,
    pub(crate) allow_zero_payload_retention_ttl: bool,
    pub(crate) operational_envelope: ContainmentOperationalEnvelope,
    pub(crate) heartbeat: Arc<arkhe_health::heartbeat::HeartbeatLease>,
    pub(crate) prereg_lock: Option<PreregContainmentLock>,
    pub(crate) l10_quarantine: Option<Arc<L10QuarantineGuard>>,
}

struct PendingReconcileRequest {
    outcomes: Vec<Option<ReconcileOutcome>>,
    queued: VecDeque<(usize, ReconcileCandidate)>,
    in_flight: usize,
    next_cursor: Option<(i64, String)>,
    exhausted: bool,
    page_limit: usize,
    max_rows: usize,
    seen: HashSet<ContentHash>,
    respond_to: Option<oneshot::Sender<DaemonResponse>>,
}

struct RowTaskMeta {
    req_id: u64,
    idx: usize,
    op_id: ContentHash,
}

struct RowTaskCompletion {
    req_id: u64,
    idx: usize,
    op_id: ContentHash,
    outcome: ReconcileOutcome,
}

pub(crate) struct ReconcileActorHandle {
    pub(crate) cmd_tx: mpsc::Sender<ReconcileCommand>,
    pub(crate) active_op_tx: mpsc::UnboundedSender<ActiveOpEvent>,
    pub(crate) config_tx: watch::Sender<ReconcileActorConfig>,
    pub(crate) shutdown_tx: watch::Sender<bool>,
    pub(crate) done_rx: watch::Receiver<bool>,
}

pub(crate) struct ReconcileActor {
    policy_digest: ContentHash,
    daemon_instance_id: String,
    journal: Arc<AsyncSqliteJournal>,
    evidence_store: Arc<ContentAddressedEvidenceStore>,
    keys: TrustedKeyRegistry,
    trust_root_digest: ContentHash,
    worker_signer: Arc<dyn WorkerSigner>,
    executor: Arc<dyn SessionExecutor>,
    safety_plane: Arc<dyn AsyncSafetyPlane>,
    shutting_down: Arc<AtomicBool>,
    config: ReconcileActorConfig,
    config_rx: watch::Receiver<ReconcileActorConfig>,
    shutdown_rx: watch::Receiver<bool>,
    done_tx: watch::Sender<bool>,
    cmd_rx: mpsc::Receiver<ReconcileCommand>,
    active_op_rx: mpsc::UnboundedReceiver<ActiveOpEvent>,
    active_operations: HashMap<ContentHash, usize>,
    reconciling: HashSet<ContentHash>,
    reconcile_semaphore: Arc<Semaphore>,
    in_flight_tasks: JoinSet<RowTaskCompletion>,
    task_meta: HashMap<tokio::task::Id, RowTaskMeta>,
    pending_requests: HashMap<u64, PendingReconcileRequest>,
    next_req_id: u64,
    draining: bool,
}

impl ReconcileActor {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        policy_digest: ContentHash,
        daemon_instance_id: String,
        journal: Arc<AsyncSqliteJournal>,
        evidence_store: Arc<ContentAddressedEvidenceStore>,
        keys: TrustedKeyRegistry,
        trust_root_digest: ContentHash,
        worker_signer: Arc<dyn WorkerSigner>,
        executor: Arc<dyn SessionExecutor>,
        safety_plane: Arc<dyn AsyncSafetyPlane>,
        shutting_down: Arc<AtomicBool>,
        config: ReconcileActorConfig,
        queue_capacity: usize,
    ) -> ReconcileActorHandle {
        let (cmd_tx, cmd_rx) = mpsc::channel(queue_capacity.max(1));
        let (active_op_tx, active_op_rx) = mpsc::unbounded_channel();
        let (config_tx, config_rx) = watch::channel(config.clone());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (done_tx, done_rx) = watch::channel(false);

        let concurrency = config.reconcile_concurrency.max(1);
        let actor = Self {
            policy_digest,
            daemon_instance_id,
            journal,
            evidence_store,
            keys,
            trust_root_digest,
            worker_signer,
            executor,
            safety_plane,
            shutting_down,
            config,
            config_rx,
            shutdown_rx,
            done_tx,
            cmd_rx,
            active_op_rx,
            active_operations: HashMap::new(),
            reconciling: HashSet::new(),
            reconcile_semaphore: Arc::new(Semaphore::new(concurrency)),
            in_flight_tasks: JoinSet::new(),
            task_meta: HashMap::new(),
            pending_requests: HashMap::new(),
            next_req_id: 1,
            draining: false,
        };

        tokio::spawn(actor.run());

        ReconcileActorHandle {
            cmd_tx,
            active_op_tx,
            config_tx,
            shutdown_tx,
            done_rx,
        }
    }

    fn apply_active_op_event(&mut self, event: ActiveOpEvent) {
        match event {
            ActiveOpEvent::Register(op_id) => {
                *self.active_operations.entry(op_id).or_insert(0) += 1;
            }
            ActiveOpEvent::Unregister(op_id) => {
                if let Some(count) = self.active_operations.get_mut(&op_id) {
                    if *count <= 1 {
                        self.active_operations.remove(&op_id);
                    } else {
                        *count -= 1;
                    }
                }
            }
        }
    }

    fn drain_active_op_events(&mut self) {
        while let Ok(event) = self.active_op_rx.try_recv() {
            self.apply_active_op_event(event);
        }
    }

    fn containment_digest_for_config(&self, cfg: &ReconcileActorConfig) -> ContentHash {
        PreregContainmentLock::compute_containment_digest(
            self.policy_digest,
            &cfg.review_policy,
            cfg.promotion_min_signers,
            cfg.admitted_ttl,
            cfg.owner_lease_ttl,
            &cfg.operational_envelope,
            cfg.sweep_interval,
        )
    }

    fn verify_prereg_lock(&self) -> Result<(), PreregLockError> {
        let Some(lock) = self.config.prereg_lock.as_ref() else {
            return Ok(());
        };
        let current_digest = self.containment_digest_for_config(&self.config);
        lock.verify_digest(current_digest, "reconcile_actor")
    }

    fn apply_config_snapshot(
        &mut self,
        new_config: ReconcileActorConfig,
        sweep_timer: &mut tokio::time::Interval,
    ) {
        if let Some(lock) = self.config.prereg_lock.as_ref() {
            let candidate_digest = self.containment_digest_for_config(&new_config);
            if lock
                .validate_containment_update("reconcile_actor_config", candidate_digest)
                .is_err()
            {
                // Fail-closed: bloqueia mutação silenciosa dos parâmetros de contenção no ator.
                return;
            }
        }
        let new_concurrency = new_config.reconcile_concurrency.max(1);
        if new_concurrency != self.config.reconcile_concurrency {
            self.reconcile_semaphore = Arc::new(Semaphore::new(new_concurrency));
        }
        if new_config.sweep_interval != self.config.sweep_interval {
            let period = new_config.sweep_interval.max(Duration::from_millis(10));
            let mut next = tokio::time::interval(period);
            next.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            next.reset();
            *sweep_timer = next;
        }
        self.config = new_config;
        self.pump_all_pending_tasks();
    }

    fn apply_pending_config(&mut self, sweep_timer: &mut tokio::time::Interval) {
        if self.config_rx.has_changed().unwrap_or(false) {
            let new_config = self.config_rx.borrow_and_update().clone();
            self.apply_config_snapshot(new_config, sweep_timer);
        }
    }

    fn enter_draining(&mut self) {
        if !self.draining {
            self.draining = true;
            self.cmd_rx.close();
            while let Ok(cmd) = self.cmd_rx.try_recv() {
                match cmd {
                    ReconcileCommand::Reconcile { respond_to } => {
                        let _ = respond_to.send(DaemonResponse::Error {
                            code: "shutting_down".into(),
                            message: "arkhe-jules-daemon is shutting down".into(),
                        });
                    }
                }
            }
            let mut ready_to_finish = Vec::new();
            for (&req_id, pending) in self.pending_requests.iter_mut() {
                pending.exhausted = true;
                while let Some((_, row)) = pending.queued.pop_front() {
                    self.reconciling.remove(&row.operation_id);
                }
                if pending.in_flight == 0 {
                    ready_to_finish.push(req_id);
                }
            }
            for req_id in ready_to_finish {
                if let Some(mut pending) = self.pending_requests.remove(&req_id) {
                    let outcomes = pending.outcomes.into_iter().flatten().collect();
                    if let Some(respond_to) = pending.respond_to.take() {
                        let _ = respond_to.send(DaemonResponse::Reconciled { outcomes });
                    }
                }
            }
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_for_test(
        policy_digest: ContentHash,
        daemon_instance_id: String,
        journal: Arc<AsyncSqliteJournal>,
        evidence_store: Arc<ContentAddressedEvidenceStore>,
        keys: TrustedKeyRegistry,
        trust_root_digest: ContentHash,
        worker_signer: Arc<dyn WorkerSigner>,
        executor: Arc<dyn SessionExecutor>,
        safety_plane: Arc<dyn AsyncSafetyPlane>,
        config: ReconcileActorConfig,
    ) -> (Self, mpsc::Sender<ReconcileCommand>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(4);
        let (_active_op_tx, active_op_rx) = mpsc::unbounded_channel();
        let (_config_tx, config_rx) = watch::channel(config.clone());
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (done_tx, _done_rx) = watch::channel(false);
        let actor = Self {
            policy_digest,
            daemon_instance_id,
            journal,
            evidence_store,
            keys,
            trust_root_digest,
            worker_signer,
            executor,
            safety_plane,
            shutting_down: Arc::new(AtomicBool::new(false)),
            config,
            config_rx,
            shutdown_rx,
            done_tx,
            cmd_rx,
            active_op_rx,
            active_operations: HashMap::new(),
            reconciling: HashSet::new(),
            reconcile_semaphore: Arc::new(Semaphore::new(1)),
            in_flight_tasks: JoinSet::new(),
            task_meta: HashMap::new(),
            pending_requests: HashMap::new(),
            next_req_id: 1,
            draining: false,
        };
        (actor, cmd_tx)
    }

    #[cfg(test)]
    pub(crate) fn config_mut(&mut self) -> &mut ReconcileActorConfig {
        &mut self.config
    }

    pub(crate) async fn run_expired_sweep(&self) {
        let now_secs = Timestamp::now().0;
        let mut exclude: HashSet<ContentHash> = self.active_operations.keys().copied().collect();
        exclude.extend(self.reconciling.iter().copied());
        if let Ok(expired_leases) = self
            .journal
            .expire_stale_leases_excluding(now_secs, exclude.clone())
            .await
        {
            if !expired_leases.is_empty() {
                tracing::warn!(
                    expired_lease_count = expired_leases.len(),
                    "reconciliation actor expired stale Leased journal entries"
                );
            }
        }
        let max_age_secs = self.config.admitted_ttl.as_secs().min(i64::MAX as u64) as i64;
        if let Ok(expired_admitted) = self
            .journal
            .expire_stale_admitted_excluding(now_secs, max_age_secs, exclude)
            .await
        {
            if !expired_admitted.is_empty() {
                tracing::warn!(
                    expired_admitted_count = expired_admitted.len(),
                    "reconciliation actor expired stale Admitted journal entries"
                );
            }
        }
        if self.config.payload_retention_ttl.is_zero()
            && !self.config.allow_zero_payload_retention_ttl
        {
            tracing::error!(
                payload_retention_ttl_secs = 0u64,
                "FAIL_CLOSED: payload_retention_ttl=0 sem flag explícita; expurgo de payloads ignorado"
            );
            return;
        }
        let retention_secs = self
            .config
            .payload_retention_ttl
            .as_secs()
            .min(i64::MAX as u64) as i64;
        match self
            .journal
            .run_with_writer(move |j| j.purge_expired_operation_payloads(retention_secs, now_secs))
            .await
        {
            Ok(Ok(purged_payload_count)) => {
                if purged_payload_count > 0 {
                    tracing::info!(
                        purged_payload_count,
                        retention_secs,
                        "reconciliation actor purged expired terminal operation payloads"
                    );
                }
            }
            Ok(Err(err)) => {
                tracing::error!(
                    error = %err,
                    retention_secs,
                    "reconciliation actor failed to purge expired terminal operation payloads"
                );
            }
            Err(err) => {
                tracing::error!(
                    error = %err,
                    retention_secs,
                    "reconciliation actor writer failed during expired operation payload purge"
                );
            }
        }
    }

    fn row_context(&self) -> ReconcileRowContext {
        ReconcileRowContext {
            policy_digest: self.policy_digest,
            daemon_instance_id: self.daemon_instance_id.clone(),
            journal: Arc::clone(&self.journal),
            evidence_store: Arc::clone(&self.evidence_store),
            keys: self.keys.clone(),
            trust_root_digest: self.trust_root_digest,
            worker_signer: Arc::clone(&self.worker_signer),
            diff_verifier: self.config.diff_verifier.clone(),
            executor: Arc::clone(&self.executor),
            safety_plane: Arc::clone(&self.safety_plane),
            review_policy: self.config.review_policy.clone(),
            promotion_min_signers: self.config.promotion_min_signers,
            admitted_ttl: self.config.admitted_ttl,
            owner_lease_ttl: self.config.owner_lease_ttl,
            reconcile_sweep_interval: self.config.sweep_interval,
            operational_envelope: self.config.operational_envelope.clone(),
            prereg_lock: self.config.prereg_lock.clone(),
            l10_quarantine: self.config.l10_quarantine.clone(),
        }
    }

    fn pump_pending_tasks(&mut self, req_id: u64) {
        if self.draining {
            return;
        }
        let concurrency = self.config.reconcile_concurrency.max(1);
        let base_ctx = self.row_context();

        while self.in_flight_tasks.len() < concurrency {
            let next_item = self
                .pending_requests
                .get_mut(&req_id)
                .and_then(|pending| pending.queued.pop_front());
            let Some((idx, row)) = next_item else {
                break;
            };

            let op_id = row.operation_id;
            let op_hex = op_id.to_hex();
            if let Some(pending) = self.pending_requests.get_mut(&req_id) {
                pending.in_flight += 1;
            }
            let semaphore = Arc::clone(&self.reconcile_semaphore);
            let ctx = base_ctx.clone();
            let abort_handle = self.in_flight_tasks.spawn(async move {
                let _permit = match semaphore.acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => {
                        return RowTaskCompletion {
                            req_id,
                            idx,
                            op_id,
                            outcome: ReconcileOutcome::RequiresOperatorResolution {
                                operation_id: op_hex,
                                reason: "reconciliation concurrency semaphore closed".into(),
                            },
                        };
                    }
                };
                let outcome = ctx.reconcile_row(row).await;
                RowTaskCompletion {
                    req_id,
                    idx,
                    op_id,
                    outcome,
                }
            });
            self.task_meta
                .insert(abort_handle.id(), RowTaskMeta { req_id, idx, op_id });
        }
    }

    fn pump_all_pending_tasks(&mut self) {
        if self.draining {
            return;
        }
        let concurrency = self.config.reconcile_concurrency.max(1);
        if self.in_flight_tasks.len() >= concurrency {
            return;
        }
        let mut req_ids: Vec<u64> = self
            .pending_requests
            .iter()
            .filter(|(_, p)| !p.queued.is_empty())
            .map(|(&id, _)| id)
            .collect();
        req_ids.sort_unstable();
        for req_id in req_ids {
            if self.in_flight_tasks.len() >= concurrency {
                break;
            }
            self.pump_pending_tasks(req_id);
        }
    }

    async fn advance_reconcile_request(&mut self, req_id: u64) {
        loop {
            let (needs_page, query_limit, cursor, should_finish) =
                match self.pending_requests.get(&req_id) {
                    Some(pending) => {
                        let remaining_budget =
                            pending.max_rows.saturating_sub(pending.outcomes.len());
                        if pending.in_flight > 0 || !pending.queued.is_empty() {
                            (false, 0, None, false)
                        } else if pending.exhausted || self.draining || remaining_budget == 0 {
                            (false, 0, None, true)
                        } else {
                            let query_limit = pending.page_limit.min(remaining_budget);
                            (true, query_limit, pending.next_cursor.clone(), false)
                        }
                    }
                    None => return,
                };

            if should_finish {
                if let Some(mut pending) = self.pending_requests.remove(&req_id) {
                    let outcomes = pending.outcomes.into_iter().flatten().collect();
                    if let Some(respond_to) = pending.respond_to.take() {
                        let _ = respond_to.send(DaemonResponse::Reconciled { outcomes });
                    }
                }
                return;
            }

            if !needs_page {
                return;
            }

            let page = match self.journal.list_reconcilable(query_limit, cursor).await {
                Ok(page) => page,
                Err(err) => {
                    if let Some(mut pending) = self.pending_requests.remove(&req_id) {
                        if let Some(respond_to) = pending.respond_to.take() {
                            let _ = respond_to.send(DaemonResponse::Error {
                                code: "journal_error".into(),
                                message: err.to_string(),
                            });
                        }
                    }
                    return;
                }
            };

            let page_len = page.len();
            let last_cursor = page.last().map(ReconcileCandidate::cursor);

            if let Some(pending) = self.pending_requests.get_mut(&req_id) {
                if let Some(c) = last_cursor {
                    pending.next_cursor = Some(c);
                }
                if page_len < query_limit {
                    pending.exhausted = true;
                }

                for row in page {
                    if pending.outcomes.len() >= pending.max_rows {
                        pending.exhausted = true;
                        break;
                    }
                    let op_id = row.operation_id;
                    if !pending.seen.insert(op_id) {
                        continue;
                    }
                    let op_hex = op_id.to_hex();
                    let idx = pending.outcomes.len();
                    pending.outcomes.push(None);

                    if self.active_operations.contains_key(&op_id) {
                        pending.outcomes[idx] = Some(ReconcileOutcome::StillRunning {
                            operation_id: op_hex,
                            session_name: row.session_name.unwrap_or_default(),
                            state: "ACTIVE_IN_DAEMON".into(),
                        });
                        continue;
                    }

                    if !self.reconciling.insert(op_id) {
                        pending.outcomes[idx] = Some(ReconcileOutcome::StillRunning {
                            operation_id: op_hex,
                            session_name: row.session_name.unwrap_or_default(),
                            state: "ALREADY_RECONCILING".into(),
                        });
                        continue;
                    }

                    pending.queued.push_back((idx, row));
                }
            } else {
                return;
            }

            self.pump_pending_tasks(req_id);
        }
    }

    async fn handle_reconcile_command(
        &mut self,
        respond_to: oneshot::Sender<DaemonResponse>,
        sweep_timer: &mut tokio::time::Interval,
    ) {
        self.drain_active_op_events();
        self.apply_pending_config(sweep_timer);

        if self.draining || self.shutting_down.load(Ordering::SeqCst) {
            self.enter_draining();
            let _ = respond_to.send(DaemonResponse::Error {
                code: "shutting_down".into(),
                message: "arkhe-jules-daemon is shutting down".into(),
            });
            return;
        }

        if let Err(err) = self.verify_prereg_lock() {
            let _ = respond_to.send(DaemonResponse::Error {
                code: PREREG_RUN_INVALIDATED_CODE.into(),
                message: err.to_string(),
            });
            return;
        }

        if let Some(q) = self.config.l10_quarantine.as_ref() {
            if let Err(err) = q
                .check_dispatch_allowed_async(
                    "reconcile",
                    "reconcile_batch",
                    self.policy_digest.as_bytes(),
                )
                .await
            {
                let code = match err {
                    L10BlockError::NetworkQuarantined { .. } => "network_quarantined",
                    L10BlockError::AuditSinkFailed(_) => "audit_sink_failed",
                };
                let _ = respond_to.send(DaemonResponse::Error {
                    code: code.into(),
                    message: err.to_string(),
                });
                return;
            }
        }

        self.run_expired_sweep().await;

        let req_id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1);

        let page_limit = self.config.reconcile_batch_size.max(1);
        let max_rows = self.config.reconcile_batch_limit.max(1);
        self.pending_requests.insert(
            req_id,
            PendingReconcileRequest {
                outcomes: Vec::new(),
                queued: VecDeque::new(),
                in_flight: 0,
                next_cursor: None,
                exhausted: false,
                page_limit,
                max_rows,
                seen: HashSet::new(),
                respond_to: Some(respond_to),
            },
        );

        self.advance_reconcile_request(req_id).await;
    }

    async fn record_task_outcome(
        &mut self,
        req_id: u64,
        idx: usize,
        op_id: ContentHash,
        outcome: ReconcileOutcome,
    ) {
        self.reconciling.remove(&op_id);
        if let Some(pending) = self.pending_requests.get_mut(&req_id) {
            if idx < pending.outcomes.len() {
                pending.outcomes[idx] = Some(outcome);
            }
            pending.in_flight = pending.in_flight.saturating_sub(1);
        }

        self.pump_all_pending_tasks();
        self.advance_reconcile_request(req_id).await;
    }

    async fn run(mut self) {
        let initial_period = self.config.sweep_interval.max(Duration::from_millis(10));
        let mut sweep_timer = tokio::time::interval(initial_period);
        sweep_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        sweep_timer.reset();

        loop {
            if self.draining && self.in_flight_tasks.is_empty() {
                break;
            }

            tokio::select! {
                Some(event) = self.active_op_rx.recv() => {
                    self.apply_active_op_event(event);
                }
                Ok(()) = self.config_rx.changed() => {
                    let new_config = self.config_rx.borrow_and_update().clone();
                    self.apply_config_snapshot(new_config, &mut sweep_timer);
                }
                Ok(()) = self.shutdown_rx.changed(), if !self.draining => {
                    if *self.shutdown_rx.borrow_and_update() {
                        self.enter_draining();
                    }
                }
                _ = sweep_timer.tick(), if !self.draining => {
                    self.drain_active_op_events();
                    self.apply_pending_config(&mut sweep_timer);
                    if self.shutting_down.load(Ordering::SeqCst) {
                        self.enter_draining();
                    } else {
                        self.config.heartbeat.beat();
                        self.run_expired_sweep().await;
                    }
                }
                maybe_cmd = self.cmd_rx.recv(), if !self.draining => {
                    match maybe_cmd {
                        Some(ReconcileCommand::Reconcile { respond_to }) => {
                            self.handle_reconcile_command(respond_to, &mut sweep_timer).await;
                        }
                        None => {
                            self.enter_draining();
                        }
                    }
                }
                Some(joined) = self.in_flight_tasks.join_next_with_id(), if !self.in_flight_tasks.is_empty() => {
                    match joined {
                        Ok((task_id, completion)) => {
                            self.task_meta.remove(&task_id);
                            self.record_task_outcome(
                                completion.req_id,
                                completion.idx,
                                completion.op_id,
                                completion.outcome,
                            )
                            .await;
                        }
                        Err(err) => {
                            let task_id = err.id();
                            tracing::error!(
                                error = %err,
                                "reconciliation task failed to join"
                            );
                            if let Some(meta) = self.task_meta.remove(&task_id) {
                                let reason = format!("reconciliation task aborted: {err}");
                                if let Err(quarantine_err) = self
                                    .journal
                                    .quarantine_in_flight_for_startup(meta.op_id, &reason)
                                    .await
                                {
                                    tracing::error!(
                                        operation_id = %meta.op_id,
                                        error = %quarantine_err,
                                        "failed to quarantine InFlight row after reconciliation task abort"
                                    );
                                }
                                self.record_task_outcome(
                                    meta.req_id,
                                    meta.idx,
                                    meta.op_id,
                                    ReconcileOutcome::RequiresOperatorResolution {
                                        operation_id: meta.op_id.to_hex(),
                                        reason,
                                    },
                                )
                                .await;
                            }
                        }
                    }
                }
            }
        }

        let _ = self.done_tx.send(true);
    }
}
