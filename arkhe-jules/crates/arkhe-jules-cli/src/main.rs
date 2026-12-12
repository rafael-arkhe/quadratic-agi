mod trust;

use anyhow::Result;
use arkhe_jules_client::{session::Session, JulesClient};
use arkhe_jules_core::{
    CognitiveOperation, ContentHash, Did, RequestIdentity, Timestamp, WorkIntent, WorkIntentType,
    WorkerExecutionRecord,
};
use arkhe_jules_journal::{AdmissionResult, FileJournal};
use arkhe_jules_kernel::{
    Binding, ContainmentGate, DispatchPermit, Evidence, EvidenceKindRequirement, GateDecision,
    GatePhase, InMemoryEvidenceStore, PolicyError, PolicyEvaluator, RequiredEvidence,
    SignerAttestation,
};
use arkhe_jules_router::{ReviewDecision, ReviewPolicy, ReviewRouter};
use arkhe_jules_worker::{JulesTestResult, JulesWorkerRecord, JULES_MODULE_ID};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use trust::{
    decode_fixed_hex, load_trust_bundle, load_worker_signing_key_from_env,
    resolve_trust_bundle_path, verify_worker_key_matches_bundle, ENV_TRUST_BUNDLE_DIGEST,
};

#[derive(Parser)]
#[command(
    name = "arkhe-jules",
    version,
    about = "Arkhe kernel applied to Jules sessions"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Executa uma sessão Jules e produz um JulesWorkerRecord (completo end-to-end).
    Run {
        #[arg(long)]
        repo: String,
        #[arg(long, default_value = "main")]
        branch: String,
        #[arg(long)]
        prompt: String,
        /// Path to the operator-managed role-scoped trust bundle JSON file (or set ARKHE_TRUST_BUNDLE).
        #[arg(long)]
        trust_bundle: Option<PathBuf>,
        /// Trusted approval signer identifier for pre-dispatch authorization.
        #[arg(long)]
        approval_signer: Option<String>,
        /// Hex-encoded 64-byte Ed25519 signature over the canonical approval payload.
        #[arg(long)]
        approval_signature: Option<String>,
        /// Path to the durable local operation journal file.
        #[arg(long, default_value = ".arkhe-jules-journal.json")]
        journal_path: PathBuf,
    },
    /// Mostra o perfil MMR de uma sequência de hashes.
    Mmr {
        #[arg(long, value_delimiter = ',')]
        hashes: Vec<String>,
    },
}

/// Deterministic approval evidence hash derived solely from the intent and policy digest.
pub fn approval_evidence_hash(
    operation_id: &ContentHash,
    parameters_digest: &ContentHash,
    policy_digest: &ContentHash,
) -> ContentHash {
    ContentHash::domain(
        "ARKHE/JULES/APPROVAL/v1",
        &[
            operation_id.as_bytes(),
            parameters_digest.as_bytes(),
            policy_digest.as_bytes(),
        ],
    )
}

pub struct JulesPolicy {
    pub policy_digest: ContentHash,
}

impl JulesPolicy {
    pub fn new(policy_digest: ContentHash) -> Self {
        Self { policy_digest }
    }
}

impl PolicyEvaluator for JulesPolicy {
    fn policy_digest(&self) -> ContentHash {
        self.policy_digest
    }

    fn required_evidence(
        &self,
        intent: &WorkIntent,
        policy_digest: &ContentHash,
        phase: GatePhase,
    ) -> Result<Vec<RequiredEvidence>, PolicyError> {
        if policy_digest != &self.policy_digest {
            return Err(PolicyError::DigestMismatch);
        }

        match intent.intent_type {
            WorkIntentType::RunJulesSession => match phase {
                GatePhase::PreDispatch => {
                    let approval_hash = approval_evidence_hash(
                        &intent.operation_id(),
                        &intent.parameters_digest(),
                        policy_digest,
                    );
                    Ok(vec![RequiredEvidence {
                        evidence_kind: EvidenceKindRequirement::Approval { min_signers: 1 },
                        evidence_hash: Some(approval_hash),
                    }])
                }
                GatePhase::PostExecution => Ok(vec![RequiredEvidence {
                    evidence_kind: EvidenceKindRequirement::WorkerExecution {
                        allowed_modules: vec![JULES_MODULE_ID.to_string()],
                        allowed_operations: vec![CognitiveOperation::Decide],
                        binding: Binding::OperationId,
                    },
                    evidence_hash: None,
                }]),
            },
            _ => Err(PolicyError::UnmappedIntent),
        }
    }
}

fn build_run_output(
    review_decision: &ReviewDecision,
    record: &JulesWorkerRecord,
    wer: &WorkerExecutionRecord,
    mmr_root: ContentHash,
    worker_key_id: &str,
    trust_bundle_digest: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&serde_json::json!({
        "review_decision": review_decision,
        "record": record,
        "wer": wer,
        "mmr_root": mmr_root,
        "worker_key_id": worker_key_id,
        "trust_bundle_digest": trust_bundle_digest,
    }))?)
}

/// Dispatch boundary requiring a sealed `DispatchPermit` before invoking `JulesClient::create_session`.
async fn dispatch_permitted_session(
    client: &JulesClient,
    permit: &DispatchPermit,
    prompt: &str,
    repo: &str,
    branch: &str,
) -> Result<Session> {
    tracing::info!(
        operation_id = %permit.operation_id(),
        policy_digest = %permit.policy_digest(),
        "dispatching permitted Jules session"
    );
    Ok(client.create_session(prompt, repo, branch).await?)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Run {
            repo,
            branch,
            prompt,
            trust_bundle,
            approval_signer,
            approval_signature,
            journal_path,
        } => {
            // Fail closed at startup: load operator-managed trust bundle and verify local worker key.
            let trust_bundle_path = resolve_trust_bundle_path(trust_bundle.as_deref())?;
            let expected_bundle_digest = std::env::var(ENV_TRUST_BUNDLE_DIGEST).ok();
            let loaded_bundle =
                load_trust_bundle(&trust_bundle_path, expected_bundle_digest.as_deref())?;

            let worker_key = load_worker_signing_key_from_env()?;
            verify_worker_key_matches_bundle(
                &worker_key,
                &loaded_bundle.registry,
                JULES_MODULE_ID,
            )?;

            let approval_attestation = match (approval_signer, approval_signature) {
                (Some(signer), Some(sig_hex)) => {
                    let sig_bytes =
                        decode_fixed_hex::<64>(sig_hex.trim(), "approval_signature")?.to_vec();
                    Some(SignerAttestation {
                        key_id: signer,
                        signature: sig_bytes,
                    })
                }
                (None, None) => None,
                _ => {
                    anyhow::bail!(
                        "both --approval-signer and --approval-signature must be provided together"
                    );
                }
            };

            let parameters_bytes = serde_json::to_vec(&serde_json::json!({
                "repo": repo,
                "branch": branch,
                "prompt": prompt,
            }))?;

            let intent = WorkIntent {
                requested_by: Did("did:arkhe:user".into()),
                intent_type: WorkIntentType::RunJulesSession,
                target: ContentHash::hash(repo.as_bytes()),
                parameters: parameters_bytes,
                context: vec![],
                request_identity: RequestIdentity(ContentHash::hash(
                    format!("{}:{}", repo, branch).as_bytes(),
                )),
                created_at: Timestamp::now(),
            };

            let op_id = intent.operation_id();
            let params_digest = intent.parameters_digest();
            let policy_digest = ContentHash::hash(b"v1");

            let journal = Arc::new(FileJournal::open(&journal_path)?);
            match journal.admit_operation(op_id, params_digest)? {
                AdmissionResult::New => {}
                AdmissionResult::AlreadyCompleted { response, .. } => {
                    println!("{}", String::from_utf8_lossy(&response));
                    return Ok(());
                }
                AdmissionResult::InFlight { .. } => {
                    anyhow::bail!("operation {op_id} is already in flight");
                }
                AdmissionResult::PriorFailure { .. } => {
                    anyhow::bail!("operation {op_id} previously failed");
                }
                AdmissionResult::ManualReconciliationRequired { .. } => {
                    anyhow::bail!("operation {op_id} requires manual reconciliation");
                }
                AdmissionResult::Conflict { .. } => {
                    anyhow::bail!("operation journal conflict for {op_id}");
                }
            }

            let store = Arc::new(InMemoryEvidenceStore::new());

            if let Some(attestation) = approval_attestation {
                let approval_hash = approval_evidence_hash(&op_id, &params_digest, &policy_digest);
                store.insert(
                    approval_hash,
                    Evidence::Approval {
                        record_hash: approval_hash,
                        operation_id: op_id,
                        approvals: vec![attestation],
                    },
                );
            }

            let gate = ContainmentGate {
                policy_digest,
                policy: Box::new(JulesPolicy::new(policy_digest)),
                evidence: store.clone(),
                journal: journal.clone(),
                keys: loaded_bundle.registry,
            };

            // Phase 1: Pre-dispatch authorization MUST succeed before any remote API call.
            let permit = match gate.authorize_dispatch(&intent) {
                GateDecision::Permit(permit) => permit,
                GateDecision::Reject(r) => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("pre-dispatch gate rejected: {r}");
                }
                GateDecision::Allow { .. } => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("unexpected Allow decision during pre-dispatch phase");
                }
            };

            let api_key = match std::env::var("JULES_API_KEY") {
                Ok(key) => key,
                Err(err) => {
                    journal.mark_failed(op_id)?;
                    return Err(err.into());
                }
            };
            let client = JulesClient::new(api_key);

            let session =
                match dispatch_permitted_session(&client, &permit, &prompt, &repo, &branch).await {
                    Ok(session) => session,
                    Err(err) => {
                        journal.mark_failed(op_id)?;
                        return Err(err);
                    }
                };
            tracing::info!(session = %session.name, "sessão criada");
            let remote_result = async {
                let completed = client.wait_for_completion(&session.name, 120).await?;
                let (diff, diff_source) = client.extract_diff(&completed, &session.name).await?;
                let activities = client.get_activities(&session.name).await?;
                Ok::<_, anyhow::Error>((completed, diff, diff_source, activities))
            }
            .await;

            let (completed, diff, diff_source, activities) = match remote_result {
                Ok(res) => res,
                Err(err) => {
                    journal.mark_manual_reconciliation(op_id)?;
                    return Err(err);
                }
            };
            let tests: Vec<JulesTestResult> = JulesClient::extract_test_results(&activities)
                .into_iter()
                .map(Into::into)
                .collect();

            tracing::info!(diff_source = diff_source, "diff extracted");

            let completed_at = completed
                .update_time
                .as_deref()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|dt: chrono::DateTime<chrono::FixedOffset>| {
                    Timestamp::from_secs(dt.timestamp())
                })
                .unwrap_or_else(Timestamp::now);

            let record = JulesWorkerRecord::from_session(
                session.name.clone(),
                &serde_json::json!({"plan": "from-activity"}),
                &diff,
                &tests,
                "google-cloud-soc2-iso27001",
                completed_at,
                op_id,
            )?;

            let wer = record.as_worker_execution_record(op_id, &tests, &worker_key)?;
            store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

            // Phase 2: Post-execution verification against the sealed DispatchPermit.
            match gate.verify_execution(&intent, &permit, Some(&wer)) {
                GateDecision::Allow { .. } => {}
                GateDecision::Reject(r) => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("post-execution gate rejected: {r}");
                }
                GateDecision::Permit(_) => {
                    journal.mark_failed(op_id)?;
                    anyhow::bail!("unexpected Permit decision during post-execution phase");
                }
            }

            // Route review decision before committing MMR root and completing journal entry.
            let router = ReviewRouter::new(ReviewPolicy::default());
            let review_decision = router.decide(&record, &tests);
            tracing::info!(?review_decision, "review decision");

            if review_decision == ReviewDecision::AutoReject {
                journal.mark_failed(op_id)?;
                anyhow::bail!("review router rejected execution result");
            }

            let mut mmr = arkhe_jules_wormgraph::Mmr::new();
            mmr.append(wer.record_hash);
            let response = build_run_output(
                &review_decision,
                &record,
                &wer,
                mmr.root(),
                JULES_MODULE_ID,
                &loaded_bundle.sha256_digest,
            )?;
            journal.mark_completed(op_id, response.clone())?;
            println!("{}", String::from_utf8_lossy(&response));
        }
        Cmd::Mmr { hashes } => {
            let mut m = arkhe_jules_wormgraph::Mmr::new();
            for h in hashes {
                let arr = decode_fixed_hex::<32>(&h, "hash")?;
                m.append(arkhe_jules_core::ContentHash(arr));
            }
            println!("{}", m.root());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::{
        load_worker_signing_key, verify_worker_record_offline, TrustBundleFile,
        TrustBundleKeyEntry, TrustBundleRole,
    };
    use arkhe_jules_journal::InMemoryJournal;
    use arkhe_jules_kernel::{
        approval_signing_payload, ContainmentRejection, SignerRole, TrustedKeyRegistry,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    fn unique_temp_path(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-jules-cli-{label}-{}-{seq}",
            std::process::id()
        ))
    }

    fn write_bundle_file(path: &PathBuf, bundle: &TrustBundleFile) -> String {
        let bytes = serde_json::to_vec_pretty(bundle).unwrap();
        std::fs::write(path, &bytes).unwrap();
        hex::encode(Sha256::digest(&bytes))
    }

    fn sample_intent(intent_type: WorkIntentType) -> WorkIntent {
        WorkIntent {
            requested_by: Did("did:arkhe:user".into()),
            intent_type,
            target: ContentHash::hash(b"owner/repo"),
            parameters: b"{\"prompt\":\"fix\"}".to_vec(),
            context: vec![],
            request_identity: RequestIdentity(ContentHash::hash(b"req-1")),
            created_at: Timestamp::from_secs(1_700_000_000),
        }
    }

    #[test]
    fn jules_policy_rejects_mismatched_digest_and_unmapped_intent() {
        let digest = ContentHash::hash(b"v1");
        let policy = JulesPolicy::new(digest);
        let intent = sample_intent(WorkIntentType::RunJulesSession);

        assert!(matches!(
            policy.required_evidence(&intent, &ContentHash::hash(b"v2"), GatePhase::PreDispatch),
            Err(PolicyError::DigestMismatch)
        ));

        let unmapped = sample_intent(WorkIntentType::RegisterAgent);
        assert!(matches!(
            policy.required_evidence(&unmapped, &digest, GatePhase::PreDispatch),
            Err(PolicyError::UnmappedIntent)
        ));
    }

    #[test]
    fn cli_pre_dispatch_fails_without_approval_and_allows_with_signed_approval() {
        let policy_digest = ContentHash::hash(b"v1");
        let intent = sample_intent(WorkIntentType::RunJulesSession);
        let op_id = intent.operation_id();
        let params_digest = intent.parameters_digest();

        let journal = Arc::new(InMemoryJournal::new());
        journal.admit_operation(op_id, params_digest).unwrap();

        let approver = SigningKey::from_bytes(&[7u8; 32]);
        let worker_key = SigningKey::from_bytes(&[9u8; 32]);
        let mut keys = TrustedKeyRegistry::new();
        keys.register("operator-1", SignerRole::Approver, approver.verifying_key());
        keys.register(
            JULES_MODULE_ID,
            SignerRole::Worker,
            worker_key.verifying_key(),
        );

        let store = Arc::new(InMemoryEvidenceStore::new());
        let gate = ContainmentGate {
            policy_digest,
            policy: Box::new(JulesPolicy::new(policy_digest)),
            evidence: store.clone(),
            journal: journal.clone(),
            keys,
        };

        // Without pre-dispatch approval, gate rejects before any remote session creation.
        let approval_hash = approval_evidence_hash(&op_id, &params_digest, &policy_digest);
        assert_eq!(
            gate.authorize_dispatch(&intent),
            GateDecision::Reject(ContainmentRejection::MissingEvidence {
                hash: approval_hash
            })
        );

        // Worker key attempting to sign approval payload must be rejected with UnauthorizedRole.
        let sig_payload = approval_signing_payload(&approval_hash, &op_id);
        let worker_approval_sig = worker_key.sign(sig_payload.as_bytes());
        store.insert(
            approval_hash,
            Evidence::Approval {
                record_hash: approval_hash,
                operation_id: op_id,
                approvals: vec![SignerAttestation {
                    key_id: JULES_MODULE_ID.into(),
                    signature: worker_approval_sig.to_bytes().to_vec(),
                }],
            },
        );
        assert_eq!(
            gate.authorize_dispatch(&intent),
            GateDecision::Reject(ContainmentRejection::UnauthorizedRole {
                key_id: JULES_MODULE_ID.into(),
                expected: SignerRole::Approver,
                actual: SignerRole::Worker,
            })
        );

        // With signed pre-dispatch approval from Approver key, gate issues a sealed DispatchPermit.
        let sig = approver.sign(sig_payload.as_bytes());
        store.insert(
            approval_hash,
            Evidence::Approval {
                record_hash: approval_hash,
                operation_id: op_id,
                approvals: vec![SignerAttestation {
                    key_id: "operator-1".into(),
                    signature: sig.to_bytes().to_vec(),
                }],
            },
        );

        let permit = match gate.authorize_dispatch(&intent) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        };

        // Post-execution verification with signed WorkerExecutionRecord succeeds.
        let tests = vec![JulesTestResult {
            command: "cargo test".into(),
            stdout: "ok".into(),
            stderr: String::new(),
            exit_code: 0,
        }];
        let record = JulesWorkerRecord::from_session(
            "sessions/abc".into(),
            &serde_json::json!({"plan": "ok"}),
            "diff --git a/lib.rs b/lib.rs",
            &tests,
            "attest",
            Timestamp::from_secs(1_700_000_001),
            op_id,
        )
        .unwrap();
        let wer = record
            .as_worker_execution_record(op_id, &tests, &worker_key)
            .unwrap();
        store.insert(wer.record_hash, Evidence::WorkerExecution(wer.clone()));

        assert!(matches!(
            gate.verify_execution(&intent, &permit, Some(&wer)),
            GateDecision::Allow { .. }
        ));
    }

    #[test]
    fn cli_run_parses_trust_bundle_and_rejects_removed_key_flags() {
        let default_cli = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
        ])
        .unwrap();
        match default_cli.cmd {
            Cmd::Run {
                journal_path,
                trust_bundle,
                ..
            } => {
                assert_eq!(journal_path, PathBuf::from(".arkhe-jules-journal.json"));
                assert!(trust_bundle.is_none());
            }
            _ => panic!("expected Cmd::Run"),
        }

        let custom_cli = Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--trust-bundle",
            "/etc/arkhe/trust-bundle.json",
            "--journal-path",
            "/tmp/custom-journal.json",
        ])
        .unwrap();
        match custom_cli.cmd {
            Cmd::Run {
                journal_path,
                trust_bundle,
                ..
            } => {
                assert_eq!(journal_path, PathBuf::from("/tmp/custom-journal.json"));
                assert_eq!(
                    trust_bundle,
                    Some(PathBuf::from("/etc/arkhe/trust-bundle.json"))
                );
            }
            _ => panic!("expected Cmd::Run"),
        }

        // Removed flags must be rejected by CLI parser.
        assert!(Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--approval-pubkey",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .is_err());

        assert!(Cli::try_parse_from([
            "arkhe-jules",
            "run",
            "--repo",
            "owner/repo",
            "--prompt",
            "fix bug",
            "--worker-signing-key",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .is_err());
    }

    #[test]
    fn trust_bundle_loader_enforces_pinning_and_rejects_malformed_or_empty_files() {
        let approver = SigningKey::from_bytes(&[10u8; 32]);
        let worker = SigningKey::from_bytes(&[20u8; 32]);

        let valid_path = unique_temp_path("bundle-valid.json");
        let bundle = TrustBundleFile {
            version: 1,
            keys: vec![
                TrustBundleKeyEntry {
                    key_id: "operator-1".into(),
                    role: TrustBundleRole::Approver,
                    public_key: hex::encode(approver.verifying_key().to_bytes()),
                },
                TrustBundleKeyEntry {
                    key_id: JULES_MODULE_ID.into(),
                    role: TrustBundleRole::Worker,
                    public_key: hex::encode(worker.verifying_key().to_bytes()),
                },
            ],
        };
        let digest = write_bundle_file(&valid_path, &bundle);

        // Valid load without pin and with exact SHA-256 pin (with and without prefix).
        let loaded = load_trust_bundle(&valid_path, None).unwrap();
        assert_eq!(loaded.sha256_digest, digest);
        assert_eq!(loaded.registry.len(), 2);
        assert!(load_trust_bundle(&valid_path, Some(&digest)).is_ok());
        assert!(load_trust_bundle(&valid_path, Some(&format!("sha256:{digest}"))).is_ok());

        // Mismatched or empty pin fails closed.
        let wrong_digest = "00".repeat(32);
        assert!(load_trust_bundle(&valid_path, Some(&wrong_digest)).is_err());
        assert!(load_trust_bundle(&valid_path, Some("")).is_err());

        // Missing file fails closed.
        let missing_path = unique_temp_path("bundle-missing.json");
        assert!(load_trust_bundle(&missing_path, None).is_err());

        // Empty file fails closed.
        let empty_path = unique_temp_path("bundle-empty.json");
        std::fs::write(&empty_path, b"   \n").unwrap();
        assert!(load_trust_bundle(&empty_path, None).is_err());

        // Malformed JSON fails closed.
        let bad_path = unique_temp_path("bundle-bad.json");
        std::fs::write(&bad_path, b"{not valid json").unwrap();
        assert!(load_trust_bundle(&bad_path, None).is_err());

        // Empty keys list fails closed.
        let empty_keys_path = unique_temp_path("bundle-empty-keys.json");
        write_bundle_file(
            &empty_keys_path,
            &TrustBundleFile {
                version: 1,
                keys: vec![],
            },
        );
        assert!(load_trust_bundle(&empty_keys_path, None).is_err());

        // Duplicate key_id fails closed.
        let dup_path = unique_temp_path("bundle-dup.json");
        write_bundle_file(
            &dup_path,
            &TrustBundleFile {
                version: 1,
                keys: vec![
                    TrustBundleKeyEntry {
                        key_id: "operator-1".into(),
                        role: TrustBundleRole::Approver,
                        public_key: hex::encode(approver.verifying_key().to_bytes()),
                    },
                    TrustBundleKeyEntry {
                        key_id: "operator-1".into(),
                        role: TrustBundleRole::Worker,
                        public_key: hex::encode(worker.verifying_key().to_bytes()),
                    },
                ],
            },
        );
        assert!(load_trust_bundle(&dup_path, None).is_err());

        for p in [valid_path, empty_path, bad_path, empty_keys_path, dup_path] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn worker_key_loader_fails_closed_on_missing_insecure_perms_or_bundle_mismatch() {
        let worker_seed = [42u8; 32];
        let worker_key = SigningKey::from_bytes(&worker_seed);
        let other_key = SigningKey::from_bytes(&[99u8; 32]);

        // Missing both file and env var fails closed (no ephemeral key generation).
        assert!(load_worker_signing_key(None, None).is_err());

        // Valid env seed loads cleanly.
        let loaded_from_env =
            load_worker_signing_key(None, Some(&hex::encode(worker_seed))).unwrap();
        assert_eq!(loaded_from_env.verifying_key(), worker_key.verifying_key());

        // Key file permissions check on Unix.
        let key_path = unique_temp_path("worker-key.hex");
        std::fs::write(&key_path, format!("{}\n", hex::encode(worker_seed))).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // World-readable (0644) and group-readable (0640) must be rejected.
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_worker_signing_key(Some(&key_path), None).is_err());

            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
            assert!(load_worker_signing_key(Some(&key_path), None).is_err());

            // Owner-only (0600) succeeds.
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let loaded_from_file = load_worker_signing_key(Some(&key_path), None).unwrap();
        assert_eq!(loaded_from_file.verifying_key(), worker_key.verifying_key());

        // Bundle binding checks.
        let mut registry = TrustedKeyRegistry::new();
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_err());

        // Wrong role (Approver instead of Worker) must fail.
        registry.register(
            JULES_MODULE_ID,
            SignerRole::Approver,
            worker_key.verifying_key(),
        );
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_err());

        // Mismatched public key must fail.
        registry.register(
            JULES_MODULE_ID,
            SignerRole::Worker,
            other_key.verifying_key(),
        );
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_err());

        // Matching Worker public key succeeds.
        registry.register(
            JULES_MODULE_ID,
            SignerRole::Worker,
            worker_key.verifying_key(),
        );
        assert!(verify_worker_key_matches_bundle(&worker_key, &registry, JULES_MODULE_ID).is_ok());

        let _ = std::fs::remove_file(key_path);
    }

    #[test]
    fn offline_auditor_verifies_emitted_worker_execution_record_using_only_trust_bundle() {
        let bundle_path = unique_temp_path("offline-audit-bundle.json");
        let worker_key_path = unique_temp_path("offline-audit-worker.hex");

        let bundle_digest = {
            let approver_key = SigningKey::from_bytes(&[55u8; 32]);
            let worker_seed = [66u8; 32];
            let worker_key = SigningKey::from_bytes(&worker_seed);

            std::fs::write(&worker_key_path, hex::encode(worker_seed)).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&worker_key_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }

            let bundle = TrustBundleFile {
                version: 1,
                keys: vec![
                    TrustBundleKeyEntry {
                        key_id: "operator-1".into(),
                        role: TrustBundleRole::Approver,
                        public_key: hex::encode(approver_key.verifying_key().to_bytes()),
                    },
                    TrustBundleKeyEntry {
                        key_id: JULES_MODULE_ID.into(),
                        role: TrustBundleRole::Worker,
                        public_key: hex::encode(worker_key.verifying_key().to_bytes()),
                    },
                ],
            };
            write_bundle_file(&bundle_path, &bundle)
        };

        // Simulate CLI process producing the JSON output, then dropping all in-memory keys.
        let emitted_json = {
            let loaded_bundle = load_trust_bundle(&bundle_path, Some(&bundle_digest)).unwrap();
            let worker_key = load_worker_signing_key(Some(&worker_key_path), None).unwrap();
            verify_worker_key_matches_bundle(&worker_key, &loaded_bundle.registry, JULES_MODULE_ID)
                .unwrap();

            let intent = sample_intent(WorkIntentType::RunJulesSession);
            let op_id = intent.operation_id();
            let tests = vec![JulesTestResult {
                command: "cargo test".into(),
                stdout: "ok".into(),
                stderr: String::new(),
                exit_code: 0,
            }];
            let record = JulesWorkerRecord::from_session(
                "sessions/audit-1".into(),
                &serde_json::json!({"plan": "audit"}),
                "diff --git a/src/lib.rs b/src/lib.rs",
                &tests,
                "attest",
                Timestamp::from_secs(1_700_000_099),
                op_id,
            )
            .unwrap();
            let wer = record
                .as_worker_execution_record(op_id, &tests, &worker_key)
                .unwrap();
            let mut mmr = arkhe_jules_wormgraph::Mmr::new();
            mmr.append(wer.record_hash);

            build_run_output(
                &ReviewDecision::AutoAccept,
                &record,
                &wer,
                mmr.root(),
                JULES_MODULE_ID,
                &loaded_bundle.sha256_digest,
            )
            .unwrap()
        };

        // External auditor verifies offline using ONLY the serialized JSON output and trust bundle file.
        verify_worker_record_offline(&emitted_json, &bundle_path, Some(&bundle_digest)).unwrap();

        // Tampering with the emitted WER output must fail offline verification.
        let mut tampered: serde_json::Value = serde_json::from_slice(&emitted_json).unwrap();
        tampered["wer"]["module_version"] = serde_json::json!("9.9.9-tampered");
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(
            verify_worker_record_offline(&tampered_bytes, &bundle_path, Some(&bundle_digest))
                .is_err()
        );

        let _ = std::fs::remove_file(bundle_path);
        let _ = std::fs::remove_file(worker_key_path);
    }
}
