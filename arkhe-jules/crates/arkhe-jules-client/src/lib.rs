pub mod activity;
pub mod error;
pub mod session;

use activity::{Activity, Artifact, TestResult};
use arkhe_jules_core::{canonical_session_parameters_digest, SessionAttestationQuote};
use arkhe_jules_kernel::DispatchPermit;
use error::JulesError;
use reqwest::Client;
use session::{CreateSessionRequest, Session, SessionOutput};
use std::time::Duration;

const BASE_URL: &str = "https://jules.googleapis.com/v1alpha";
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

pub struct JulesClient {
    http: Client,
    api_key: String,
    base_url: String,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl JulesClient {
    pub fn new(api_key: String) -> Self {
        Self::with_config(
            api_key,
            BASE_URL,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_REQUEST_TIMEOUT,
        )
        .expect("default JulesClient HTTP configuration must build")
    }

    pub fn with_base_url(api_key: String, base_url: impl Into<String>) -> Self {
        Self::with_config(
            api_key,
            base_url,
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_REQUEST_TIMEOUT,
        )
        .expect("JulesClient HTTP configuration must build")
    }

    pub fn with_config(
        api_key: String,
        base_url: impl Into<String>,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, JulesError> {
        let http = Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .build()
            .map_err(|e| JulesError::ClientBuild(e.to_string()))?;
        Ok(Self {
            http,
            api_key,
            base_url: base_url.into().trim_end_matches('/').to_owned(),
            connect_timeout,
            request_timeout,
        })
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Creates a remote Jules session in patch-only mode (`automation_mode: None`).
    ///
    /// Requires a sealed [`DispatchPermit`] whose `parameters_digest()` matches the
    /// canonical `(repo, branch, prompt)` digest. Calling without a permit fails to compile:
    ///
    /// ```compile_fail
    /// # async fn example() {
    /// let client = arkhe_jules_client::JulesClient::new("key".into());
    /// let _ = client.create_session("fix bug", "owner/repo", "main").await;
    /// # }
    /// ```
    pub async fn create_session(
        &self,
        permit: &DispatchPermit,
        prompt: &str,
        repo: &str,
        branch: &str,
    ) -> Result<Session, JulesError> {
        let actual_digest = canonical_session_parameters_digest(repo, branch, prompt);
        if actual_digest != permit.parameters_digest() {
            return Err(JulesError::PermitParametersMismatch {
                expected: permit.parameters_digest(),
                actual: actual_digest,
            });
        }

        let req = CreateSessionRequest::new(prompt, repo, branch);
        let resp = self
            .http
            .post(format!("{}/sessions", self.base_url))
            .header("x-goog-api-key", &self.api_key)
            .json(&req)
            .send()
            .await?
            .error_for_status()?
            .json::<Session>()
            .await?;
        Ok(resp)
    }

    pub async fn get_session(&self, session_name: &str) -> Result<Session, JulesError> {
        let session = self
            .http
            .get(format!("{}/{}", self.base_url, session_name))
            .header("x-goog-api-key", &self.api_key)
            .send()
            .await?
            .error_for_status()?
            .json::<Session>()
            .await?;
        Ok(session)
    }

    pub async fn wait_for_completion(
        &self,
        session_name: &str,
        max_polls: u32,
    ) -> Result<Session, JulesError> {
        for _ in 0..max_polls {
            let s = self.get_session(session_name).await?;
            match s.state.as_str() {
                "COMPLETED" => return Ok(s),
                "FAILED" => return Err(JulesError::SessionFailed(s.state)),
                _ => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
        Err(JulesError::Timeout(max_polls))
    }

    pub async fn extract_diff(
        &self,
        session: &Session,
        session_name: &str,
    ) -> Result<(String, &'static str), JulesError> {
        if let Some(outs) = &session.outputs {
            for o in outs {
                if let SessionOutput::ChangeSet { change_set } = o {
                    return Ok((
                        change_set.git_patch.unidiff_patch.clone(),
                        "session.outputs",
                    ));
                }
            }
        }

        let activities = self.get_activities(session_name).await?;
        for act in &activities {
            if let Some(arts) = &act.artifacts {
                for art in arts {
                    if let Artifact::ChangeSet { change_set } = art {
                        return Ok((
                            change_set.git_patch.unidiff_patch.clone(),
                            "activities.artifacts",
                        ));
                    }
                }
            }
        }
        Err(JulesError::NoDiff)
    }

    pub async fn get_activities(&self, session_name: &str) -> Result<Vec<Activity>, JulesError> {
        let body: serde_json::Value = self
            .http
            .get(format!("{}/{}/activities", self.base_url, session_name))
            .header("x-goog-api-key", &self.api_key)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let arr = body.get("activities").cloned().unwrap_or(body);
        let activities: Vec<Activity> = serde_json::from_value(arr)?;
        Ok(activities)
    }

    pub fn extract_test_results(activities: &[Activity]) -> Vec<TestResult> {
        let mut out = Vec::new();
        for a in activities {
            if let Some(arts) = &a.artifacts {
                for art in arts {
                    if let Artifact::BashOutput { bash_output } = art {
                        out.push(TestResult {
                            command: bash_output.command.clone(),
                            stdout: bash_output.stdout.clone(),
                            stderr: bash_output.stderr.clone(),
                            exit_code: bash_output.exit_code,
                        });
                    }
                }
            }
        }
        out
    }

    /// Extracts plan artifacts emitted by the remote session. Fails closed with
    /// `JulesError::MissingPlan` if no `planGenerated` artifact is present.
    pub fn extract_plan(activities: &[Activity]) -> Result<serde_json::Value, JulesError> {
        let mut plans = Vec::new();
        for a in activities {
            if let Some(arts) = &a.artifacts {
                for art in arts {
                    if let Artifact::PlanGenerated { plan_generated } = art {
                        if !plan_generated.is_null() {
                            plans.push(plan_generated.clone());
                        }
                    }
                }
            }
        }
        match plans.len() {
            0 => Err(JulesError::MissingPlan),
            1 => Ok(plans.into_iter().next().unwrap()),
            _ => Ok(serde_json::Value::Array(plans)),
        }
    }

    /// Extracts a verifiable `SessionAttestationQuote` from the completed session or
    /// its activity artifacts. Fails closed if missing or malformed.
    pub fn extract_session_attestation(
        session: &Session,
        activities: &[Activity],
    ) -> Result<SessionAttestationQuote, JulesError> {
        let raw = if let Some(att) = &session.attestation {
            att.clone()
        } else {
            let mut found = None;
            for a in activities {
                if let Some(arts) = &a.artifacts {
                    for art in arts {
                        if let Artifact::Attestation { attestation } = art {
                            found = Some(attestation.clone());
                            break;
                        }
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            found.ok_or(JulesError::MissingAttestation)?
        };

        let quote: SessionAttestationQuote = serde_json::from_value(raw)
            .map_err(|e| JulesError::InvalidAttestation(e.to_string()))?;
        if quote.session_name != session.name {
            return Err(JulesError::InvalidAttestation(format!(
                "attestation session_name '{}' does not match session '{}'",
                quote.session_name, session.name
            )));
        }
        Ok(quote)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_jules_core::{
        canonical_session_parameters, ContentHash, Did, RequestIdentity, Timestamp, WorkIntent,
        WorkIntentType,
    };
    use arkhe_jules_journal::InMemoryJournal;
    use arkhe_jules_kernel::{
        approval_signing_payload, safety_clearance_evidence_hash, ContainmentGate, Evidence,
        EvidenceKindRequirement, GateDecision, GatePhase, InMemoryEvidenceStore, PolicyError,
        PolicyEvaluator, RequiredEvidence, SafetyClearance, SignerAttestation, SignerRole,
        TrustedKeyRegistry,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn create_session_request_omits_automation_mode_by_default() {
        let req = CreateSessionRequest::new("fix bug", "owner/repo", "main");
        assert_eq!(req.automation_mode, None);
        let serialized = serde_json::to_value(&req).unwrap();
        let obj = serialized.as_object().unwrap();
        assert!(
            !obj.contains_key("automationMode"),
            "automationMode must be absent by default, got: {serialized}"
        );
    }

    #[test]
    fn jules_client_configures_non_zero_http_timeouts() {
        let client = JulesClient::new("test-key".into());
        assert!(client.connect_timeout() > Duration::ZERO);
        assert!(client.request_timeout() > Duration::ZERO);
        assert_eq!(client.connect_timeout(), DEFAULT_CONNECT_TIMEOUT);
        assert_eq!(client.request_timeout(), DEFAULT_REQUEST_TIMEOUT);
    }

    struct SingleApprovalPolicy {
        digest: ContentHash,
        approval_hash: ContentHash,
    }

    impl PolicyEvaluator for SingleApprovalPolicy {
        fn policy_digest(&self) -> ContentHash {
            self.digest
        }

        fn required_evidence(
            &self,
            _intent: &WorkIntent,
            policy_digest: &ContentHash,
            phase: GatePhase,
        ) -> Result<Vec<RequiredEvidence>, PolicyError> {
            if policy_digest != &self.digest {
                return Err(PolicyError::DigestMismatch);
            }
            match phase {
                GatePhase::PreDispatch => Ok(vec![RequiredEvidence {
                    evidence_kind: EvidenceKindRequirement::Approval { min_signers: 1 },
                    evidence_hash: Some(self.approval_hash),
                }]),
                GatePhase::PostExecution => Ok(vec![]),
            }
        }
    }

    fn issue_permit_for(repo: &str, branch: &str, prompt: &str) -> DispatchPermit {
        let policy_digest = ContentHash::hash(b"client-test-policy");
        let params = canonical_session_parameters(repo, branch, prompt);
        let intent = WorkIntent {
            requested_by: Did("did:arkhe:test".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(repo.as_bytes()),
            parameters: params,
            context: vec![],
            request_identity: RequestIdentity(canonical_session_parameters_digest(
                repo, branch, prompt,
            )),
            created_at: Timestamp::from_secs(1_700_000_000),
        };
        let op_id = intent.operation_id();
        let approval_hash = ContentHash::hash(b"client-test-approval");

        let journal = Arc::new(InMemoryJournal::new());
        journal
            .admit_operation(op_id, intent.parameters_digest())
            .unwrap();

        let approver = SigningKey::from_bytes(&[11u8; 32]);
        let safety_key = SigningKey::from_bytes(&[12u8; 32]);
        let mut keys = TrustedKeyRegistry::new();
        keys.register("op", SignerRole::Approver, approver.verifying_key());
        keys.register(
            "safety-plane-1",
            SignerRole::SafetyPlane,
            safety_key.verifying_key(),
        );

        let store = Arc::new(InMemoryEvidenceStore::new());
        let sig = approver.sign(approval_signing_payload(&approval_hash, &op_id).as_bytes());
        store.insert(
            approval_hash,
            Evidence::Approval {
                record_hash: approval_hash,
                operation_id: op_id,
                approvals: vec![SignerAttestation {
                    key_id: "op".into(),
                    signature: sig.to_bytes().to_vec(),
                }],
            },
        );

        let now = Timestamp::now();
        let mut clearance = SafetyClearance {
            operation_id: op_id,
            parameters_digest: intent.parameters_digest(),
            policy_digest,
            model_weights_hash: ContentHash::hash(b"client-test-weights"),
            issued_at: now,
            expires_at: Timestamp::from_secs(now.0 + 60),
            signer_key_id: "safety-plane-1".into(),
            signature: vec![],
        };
        let clearance_payload = clearance.signing_payload().unwrap();
        clearance.signature = safety_key
            .sign(clearance_payload.as_bytes())
            .to_bytes()
            .to_vec();
        store.insert(
            safety_clearance_evidence_hash(&op_id, &intent.parameters_digest(), &policy_digest),
            Evidence::SafetyClearance(clearance),
        );

        let gate = ContainmentGate {
            policy_digest,
            policy: Box::new(SingleApprovalPolicy {
                digest: policy_digest,
                approval_hash,
            }),
            evidence: store,
            journal,
            keys,
        };
        match gate.authorize_dispatch(&intent) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn create_session_rejects_mismatched_permit_parameters_digest() {
        let permit = issue_permit_for("owner/repo", "main", "original prompt");
        let client = JulesClient::with_base_url("test-key".into(), "http://127.0.0.1:1");

        let err = client
            .create_session(&permit, "tampered prompt", "owner/repo", "main")
            .await
            .unwrap_err();
        assert!(matches!(err, JulesError::PermitParametersMismatch { .. }));
        assert!(!err.is_ambiguous());
        assert!(!err.is_ambiguous_dispatch_failure());
    }

    #[tokio::test]
    async fn create_session_omits_auto_create_pr_flag() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();

            let body = r#"{"name":"sessions/42","state":"IN_PROGRESS","url":"https://jules.example/sessions/42"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            req_text
        });

        let permit = issue_permit_for("owner/repo", "main", "fix bug");
        let client = JulesClient::with_base_url("test-key".into(), format!("http://{addr}"));
        let session = client
            .create_session(&permit, "fix bug", "owner/repo", "main")
            .await
            .unwrap();
        assert_eq!(session.name, "sessions/42");
        assert_eq!(
            session.url.as_deref(),
            Some("https://jules.example/sessions/42")
        );

        let captured = server.await.unwrap();
        assert!(
            !captured.contains("AUTO_CREATE_PR"),
            "request must not contain AUTO_CREATE_PR: {captured}"
        );
        assert!(
            !captured.contains("automationMode"),
            "request must omit automationMode when None: {captured}"
        );
    }

    #[tokio::test]
    async fn create_session_enforces_http_timeout_and_marks_ambiguous() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let _server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let permit = issue_permit_for("owner/repo", "main", "slow request");
        let client = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr}"),
            Duration::from_millis(200),
            Duration::from_millis(150),
        )
        .unwrap();

        let err = client
            .create_session(&permit, "slow request", "owner/repo", "main")
            .await
            .unwrap_err();
        assert!(
            err.is_ambiguous(),
            "timeout must be classified as ambiguous"
        );
        assert!(err.is_ambiguous_dispatch_failure());
    }

    #[tokio::test]
    async fn create_session_classifies_5xx_ambiguous_and_4xx_definite() {
        for (status_line, expect_ambiguous) in [
            ("503 Service Unavailable", true),
            ("400 Bad Request", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let line = status_line.to_string();
            let _server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let resp =
                    format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = socket.write_all(resp.as_bytes()).await;
            });

            let permit = issue_permit_for("owner/repo", "main", "status test");
            let client = JulesClient::with_base_url("test-key".into(), format!("http://{addr}"));
            let err = client
                .create_session(&permit, "status test", "owner/repo", "main")
                .await
                .unwrap_err();
            assert_eq!(
                err.is_ambiguous(),
                expect_ambiguous,
                "status {status_line} ambiguity mismatch"
            );
            assert_eq!(
                err.is_ambiguous_dispatch_failure(),
                expect_ambiguous,
                "status {status_line} dispatch ambiguity mismatch"
            );
        }
    }
}
