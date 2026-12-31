pub mod activity;
pub mod error;
pub mod session;

use activity::{Activity, Artifact, TestResult};
use arkhe_jules_core::{
    canonical_framed_session_parameters_digest, canonical_session_parameters_digest,
    hardened_http_client_builder, is_framed_prompt, prompt_envelope_hash, sanitize_w3c_traceparent,
    EgressPolicy,
};
use arkhe_jules_kernel::DispatchPermit;
use error::JulesError;
use reqwest::{Client, Url};
use serde::de::DeserializeOwned;
use session::{CreateSessionRequest, Session, SessionOutput};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

const BASE_URL: &str = "https://jules.googleapis.com/v1alpha";
const MAX_W3C_TRACESTATE_BYTES: usize = 512;
/// Limite máximo de bytes aceito em respostas HTTP da API Jules (4 MiB).
pub const MAX_JULES_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn is_loopback_host(host: &str) -> bool {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    unbracketed
        .trim_end_matches('.')
        .eq_ignore_ascii_case("localhost")
}

fn egress_policy_for_host(host: &str) -> EgressPolicy {
    if is_loopback_host(host) {
        EgressPolicy::allow_loopback()
    } else {
        EgressPolicy::strict()
    }
}

/// Valida e normaliza a URL base do cliente HTTP da API Jules.
///
/// Aceita `https://` ou `http://` exclusivamente para hosts de loopback (`127.0.0.1`, `::1`,
/// `localhost`), rejeitando credenciais embutidas, query/fragment e hosts proibidos pela
/// [`EgressPolicy`] canônica (RFC1918, CGNAT, link-local, ULA, unspecified e metadados).
pub fn validate_jules_base_url(base_url: &str) -> Result<String, JulesError> {
    let trimmed = base_url.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| JulesError::ClientBuild(format!("invalid Jules base_url '{trimmed}': {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(JulesError::ClientBuild(
            "Jules base_url must not contain embedded credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(JulesError::ClientBuild(
            "Jules base_url must not contain query or fragment".into(),
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(JulesError::ClientBuild(format!(
            "Jules base_url must contain a valid host: '{trimmed}'"
        )));
    };
    let policy = egress_policy_for_host(host);
    if policy.is_forbidden_host(host) {
        return Err(JulesError::ClientBuild(format!(
            "Jules base_url host '{host}' is forbidden by egress policy"
        )));
    }
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        scheme => {
            return Err(JulesError::ClientBuild(format!(
                "Jules base_url must use https:// (or http:// loopback only), got '{scheme}://{host}'"
            )));
        }
    }

    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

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
        let base_url = validate_jules_base_url(&base_url.into())?;
        let policy = Url::parse(&base_url)
            .ok()
            .and_then(|u| u.host_str().map(egress_policy_for_host))
            .unwrap_or_else(EgressPolicy::strict);
        let http = hardened_http_client_builder(policy, connect_timeout, request_timeout)
            .build()
            .map_err(|e| JulesError::ClientBuild(e.to_string()))?;
        Ok(Self {
            http,
            api_key,
            base_url,
            connect_timeout,
            request_timeout,
        })
    }

    async fn read_bounded_json<T: DeserializeOwned>(
        resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<T, JulesError> {
        if resp.status().is_redirection() {
            return Err(JulesError::UnexpectedRedirect(resp.status().as_u16()));
        }
        let mut resp = resp.error_for_status()?;
        if let Some(len) = resp.content_length() {
            if len > max_bytes as u64 {
                return Err(JulesError::SessionFailed(format!(
                    "Jules API response body exceeded maximum allowed size of {max_bytes} bytes"
                )));
            }
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(JulesError::SessionFailed(format!(
                    "Jules API response body exceeded maximum allowed size of {max_bytes} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice(&buf)?)
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    fn sanitize_w3c_tracestate(raw: Option<&str>) -> Option<String> {
        let raw = raw?;
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_W3C_TRACESTATE_BYTES {
            return None;
        }
        if trimmed.bytes().any(|b| !(0x20..=0x7E).contains(&b)) {
            return None;
        }
        Some(trimmed.to_string())
    }

    /// Aplica cabeçalhos W3C `traceparent` e `tracestate` sanitizados a uma requisição HTTP de saída.
    ///
    /// Descarta valores ausentes, com caracteres de controle/CRLF, fora de ASCII imprimível ou
    /// `tracestate` acima de 512 bytes. `tracestate` nunca é propagado sem um `traceparent` válido.
    pub fn apply_w3c_trace_headers(
        req: reqwest::RequestBuilder,
        trace_context: &HashMap<String, String>,
    ) -> reqwest::RequestBuilder {
        let Some(raw_tp) = trace_context.get("traceparent").map(String::as_str) else {
            return req;
        };
        if raw_tp.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return req;
        }
        let Some(traceparent) = sanitize_w3c_traceparent(Some(raw_tp)) else {
            return req;
        };
        let req = req.header("traceparent", traceparent);
        if let Some(tracestate) =
            Self::sanitize_w3c_tracestate(trace_context.get("tracestate").map(String::as_str))
        {
            req.header("tracestate", tracestate)
        } else {
            req
        }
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
        self.create_session_with_trace_context(permit, prompt, repo, branch, &HashMap::new())
            .await
    }

    /// Cria uma sessão remota Jules em modo somente patch propagando cabeçalhos W3C sanitizados.
    pub async fn create_session_with_trace_context(
        &self,
        permit: &DispatchPermit,
        prompt: &str,
        repo: &str,
        branch: &str,
        trace_context: &HashMap<String, String>,
    ) -> Result<Session, JulesError> {
        let actual_digest = if is_framed_prompt(prompt) {
            let envelope_hash = prompt_envelope_hash(prompt);
            canonical_framed_session_parameters_digest(repo, branch, prompt, &envelope_hash)
        } else {
            canonical_session_parameters_digest(repo, branch, prompt)
        };
        if actual_digest != permit.parameters_digest() {
            return Err(JulesError::PermitParametersMismatch {
                expected: permit.parameters_digest(),
                actual: actual_digest,
            });
        }

        let req = CreateSessionRequest::new(prompt, repo, branch);
        let builder = Self::apply_w3c_trace_headers(
            self.http
                .post(format!("{}/sessions", self.base_url))
                .header("x-goog-api-key", &self.api_key),
            trace_context,
        );
        let raw_resp = builder.json(&req).send().await?;
        let resp: Session = Self::read_bounded_json(raw_resp, MAX_JULES_RESPONSE_BYTES).await?;
        Ok(resp)
    }

    pub async fn get_session(&self, session_name: &str) -> Result<Session, JulesError> {
        self.get_session_with_trace_context(session_name, &HashMap::new())
            .await
    }

    /// Consulta o estado de uma sessão remota propagando cabeçalhos W3C sanitizados.
    pub async fn get_session_with_trace_context(
        &self,
        session_name: &str,
        trace_context: &HashMap<String, String>,
    ) -> Result<Session, JulesError> {
        let builder = Self::apply_w3c_trace_headers(
            self.http
                .get(format!("{}/{}", self.base_url, session_name))
                .header("x-goog-api-key", &self.api_key),
            trace_context,
        );
        let raw_resp = builder.send().await?;
        let session: Session = Self::read_bounded_json(raw_resp, MAX_JULES_RESPONSE_BYTES).await?;
        Ok(session)
    }

    pub async fn wait_for_completion(
        &self,
        session_name: &str,
        max_polls: u32,
    ) -> Result<Session, JulesError> {
        self.wait_for_completion_with_trace_context(session_name, max_polls, &HashMap::new())
            .await
    }

    /// Aguarda a conclusão de uma sessão remota propagando cabeçalhos W3C sanitizados em cada consulta.
    pub async fn wait_for_completion_with_trace_context(
        &self,
        session_name: &str,
        max_polls: u32,
        trace_context: &HashMap<String, String>,
    ) -> Result<Session, JulesError> {
        for _ in 0..max_polls {
            let s = self
                .get_session_with_trace_context(session_name, trace_context)
                .await?;
            match s.state.as_str() {
                "COMPLETED" => return Ok(s),
                "FAILED" => return Err(JulesError::SessionFailed(s.state)),
                _ => tokio::time::sleep(Duration::from_secs(5)).await,
            }
        }
        Err(JulesError::Timeout(max_polls))
    }

    pub fn extract_diff_from_session_and_activities(
        session: &Session,
        activities: &[Activity],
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

        for act in activities {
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

    pub async fn extract_diff(
        &self,
        session: &Session,
        session_name: &str,
    ) -> Result<(String, &'static str), JulesError> {
        self.extract_diff_with_trace_context(session, session_name, &HashMap::new())
            .await
    }

    /// Extrai o diff da sessão ou das atividades remotas propagando cabeçalhos W3C sanitizados.
    pub async fn extract_diff_with_trace_context(
        &self,
        session: &Session,
        session_name: &str,
        trace_context: &HashMap<String, String>,
    ) -> Result<(String, &'static str), JulesError> {
        if let Ok(found) = Self::extract_diff_from_session_and_activities(session, &[]) {
            return Ok(found);
        }

        let activities = self
            .get_activities_with_trace_context(session_name, trace_context)
            .await?;
        Self::extract_diff_from_session_and_activities(session, &activities)
    }

    pub async fn get_activities(&self, session_name: &str) -> Result<Vec<Activity>, JulesError> {
        self.get_activities_with_trace_context(session_name, &HashMap::new())
            .await
    }

    /// Lista as atividades de uma sessão remota propagando cabeçalhos W3C sanitizados.
    pub async fn get_activities_with_trace_context(
        &self,
        session_name: &str,
        trace_context: &HashMap<String, String>,
    ) -> Result<Vec<Activity>, JulesError> {
        let builder = Self::apply_w3c_trace_headers(
            self.http
                .get(format!("{}/{}/activities", self.base_url, session_name))
                .header("x-goog-api-key", &self.api_key),
            trace_context,
        );
        let raw_resp = builder.send().await?;
        let body: serde_json::Value =
            Self::read_bounded_json(raw_resp, MAX_JULES_RESPONSE_BYTES).await?;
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

    /// Extracts the latest `PlanGenerated` payload from session activities, if present.
    pub fn extract_plan(activities: &[Activity]) -> Option<serde_json::Value> {
        let mut latest_plan = None;
        for activity in activities {
            if let Some(artifacts) = &activity.artifacts {
                for artifact in artifacts {
                    if let Artifact::PlanGenerated { plan_generated } = artifact {
                        latest_plan = Some(plan_generated.clone());
                    }
                }
            }
        }
        latest_plan
    }

    /// Extracts a non-empty remote VM attestation payload from session metadata, if present.
    pub fn extract_vm_attestation(session: &Session) -> Option<String> {
        if let Some(raw) = session.vm_attestation.as_deref() {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
        match &session.attestation {
            Some(serde_json::Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            Some(val) if !val.is_null() => serde_json::to_string(val).ok(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_jules_core::{
        canonical_session_parameters, ContentHash, Did, RequestIdentity, Timestamp, WorkIntent,
        WorkIntentType,
    };
    use arkhe_jules_journal::SqliteJournal;
    use arkhe_jules_kernel::{
        approval_signing_payload, ContainmentGate, Evidence, EvidenceKindRequirement, GateDecision,
        GatePhase, InMemoryEvidenceStore, PolicyError, PolicyEvaluator, RequiredEvidence,
        SafetyClearance, SignerAttestation, SignerRole, TrustedKeyRegistry,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    static CLIENT_TEST_DB_COUNTER: AtomicU64 = AtomicU64::new(0);
    static ENV_PROXY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct TempSqlitePath(PathBuf);

    impl TempSqlitePath {
        fn new(label: &str) -> Self {
            let seq = CLIENT_TEST_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "arkhe-jules-client-{label}-{}-{seq}.db",
                std::process::id()
            ));
            Self::cleanup(&path);
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn cleanup(path: &Path) {
            let _ = std::fs::remove_file(path);
            let _ = std::fs::remove_file(format!("{}-wal", path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        }
    }

    impl Drop for TempSqlitePath {
        fn drop(&mut self) {
            Self::cleanup(&self.0);
        }
    }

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
                GatePhase::Promotion => Err(PolicyError::UnmappedIntent),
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

        let db = TempSqlitePath::new("permit");
        let journal = Arc::new(SqliteJournal::open(db.path()).unwrap());
        journal
            .admit_operation(op_id, intent.parameters_digest())
            .unwrap();

        let approver = SigningKey::from_bytes(&[11u8; 32]);
        let safety_key = SigningKey::from_bytes(&[12u8; 32]);
        let weights_hash = ContentHash::hash(b"client-test-weights");
        let mut keys = TrustedKeyRegistry::try_new(weights_hash).unwrap();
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
            model_weights_hash: weights_hash,
            workload_id: ContentHash::hash(b"client-test-workload-v1"),
            phase: GatePhase::PreDispatch,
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

        let gate = ContainmentGate::try_new(
            policy_digest,
            Box::new(SingleApprovalPolicy {
                digest: policy_digest,
                approval_hash,
            }),
            store,
            journal,
            keys,
        )
        .unwrap();
        match gate.authorize_dispatch_with_clearance(&intent, &clearance) {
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

    fn parse_http_headers(raw_request: &str) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        for line in raw_request.split("\r\n").skip(1) {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        headers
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
        let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let mut trace_ctx = HashMap::new();
        trace_ctx.insert("traceparent".to_string(), valid_tp.to_string());
        trace_ctx.insert("tracestate".to_string(), "arkhe=client".to_string());

        let session = client
            .create_session_with_trace_context(&permit, "fix bug", "owner/repo", "main", &trace_ctx)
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
        let headers = parse_http_headers(&captured);
        assert_eq!(
            headers.get("traceparent").map(String::as_str),
            Some(valid_tp),
            "create_session deve propagar traceparent W3C válido: {captured}"
        );
        assert_eq!(
            headers.get("tracestate").map(String::as_str),
            Some("arkhe=client"),
            "create_session deve propagar tracestate W3C válido: {captured}"
        );
    }

    #[tokio::test]
    async fn get_session_and_get_activities_propagate_valid_w3c_headers_and_drop_malformed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for _ in 0..6 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap();
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                let req_line = req_text.lines().next().unwrap_or_default().to_string();
                let headers = parse_http_headers(&req_text);
                let body = if req_line.contains("/activities") {
                    r#"{"activities":[{"name":"sessions/7/activities/1","artifacts":[]}]}"#
                } else {
                    r#"{"name":"sessions/7","state":"COMPLETED"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(resp.as_bytes()).await.unwrap();
                captured.push((req_line, headers));
            }
            captured
        });

        let client = JulesClient::with_base_url("test-key".into(), format!("http://{addr}"));
        let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

        let mut valid_ctx = HashMap::new();
        valid_ctx.insert("traceparent".to_string(), valid_tp.to_string());
        valid_ctx.insert("tracestate".to_string(), "arkhe=poll".to_string());

        let s1 = client
            .get_session_with_trace_context("sessions/7", &valid_ctx)
            .await
            .unwrap();
        assert_eq!(s1.state, "COMPLETED");

        let a1 = client
            .get_activities_with_trace_context("sessions/7", &valid_ctx)
            .await
            .unwrap();
        assert_eq!(a1.len(), 1);

        // traceparent com injeção CRLF deve ser descartado junto com tracestate.
        let mut crlf_tp_ctx = HashMap::new();
        crlf_tp_ctx.insert(
            "traceparent".to_string(),
            format!("{valid_tp}\r\nX-Injected: 1"),
        );
        crlf_tp_ctx.insert("tracestate".to_string(), "arkhe=should-drop".to_string());
        let _ = client
            .get_session_with_trace_context("sessions/7", &crlf_tp_ctx)
            .await
            .unwrap();

        // traceparent malformado (trace_id zerado) deve ser descartado junto com tracestate.
        let mut zero_tp_ctx = HashMap::new();
        zero_tp_ctx.insert(
            "traceparent".to_string(),
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01".to_string(),
        );
        zero_tp_ctx.insert("tracestate".to_string(), "arkhe=should-drop".to_string());
        let _ = client
            .get_activities_with_trace_context("sessions/7", &zero_tp_ctx)
            .await
            .unwrap();

        // tracestate com CRLF deve ser descartado preservando traceparent válido.
        let mut crlf_ts_ctx = HashMap::new();
        crlf_ts_ctx.insert("traceparent".to_string(), valid_tp.to_string());
        crlf_ts_ctx.insert(
            "tracestate".to_string(),
            "arkhe=ok\r\nX-Evil: 1".to_string(),
        );
        let _ = client
            .get_session_with_trace_context("sessions/7", &crlf_ts_ctx)
            .await
            .unwrap();

        // tracestate > 512 bytes deve ser descartado preservando traceparent válido.
        let mut oversize_ts_ctx = HashMap::new();
        oversize_ts_ctx.insert("traceparent".to_string(), valid_tp.to_string());
        oversize_ts_ctx.insert("tracestate".to_string(), "a".repeat(513));
        let _ = client
            .get_activities_with_trace_context("sessions/7", &oversize_ts_ctx)
            .await
            .unwrap();

        let captured = server.await.unwrap();
        assert_eq!(captured.len(), 6);

        assert!(captured[0].0.starts_with("GET /sessions/7 "));
        assert_eq!(
            captured[0].1.get("traceparent").map(String::as_str),
            Some(valid_tp)
        );
        assert_eq!(
            captured[0].1.get("tracestate").map(String::as_str),
            Some("arkhe=poll")
        );

        assert!(captured[1].0.starts_with("GET /sessions/7/activities "));
        assert_eq!(
            captured[1].1.get("traceparent").map(String::as_str),
            Some(valid_tp)
        );
        assert_eq!(
            captured[1].1.get("tracestate").map(String::as_str),
            Some("arkhe=poll")
        );

        assert!(!captured[2].1.contains_key("traceparent"));
        assert!(!captured[2].1.contains_key("tracestate"));
        assert!(!captured[2].1.contains_key("x-injected"));

        assert!(!captured[3].1.contains_key("traceparent"));
        assert!(!captured[3].1.contains_key("tracestate"));

        assert_eq!(
            captured[4].1.get("traceparent").map(String::as_str),
            Some(valid_tp)
        );
        assert!(!captured[4].1.contains_key("tracestate"));
        assert!(!captured[4].1.contains_key("x-evil"));

        assert_eq!(
            captured[5].1.get("traceparent").map(String::as_str),
            Some(valid_tp)
        );
        assert!(!captured[5].1.contains_key("tracestate"));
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

        // Regressão SSRF, HTTP não-loopback e credenciais embutidas em base_url.
        for bad_url in [
            "http://evil.example",
            "http://169.254.169.254",
            "https://169.254.169.254/latest/meta-data",
            "https://[fe80::1]/v1alpha",
            "https://0.0.0.0/v1alpha",
            "https://metadata.google.internal/v1alpha",
            "https://user:pass@jules.googleapis.com/v1alpha",
        ] {
            let err = match JulesClient::with_config(
                "test-key".into(),
                bad_url,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_REQUEST_TIMEOUT,
            ) {
                Ok(_) => panic!("base_url insegura deveria ser rejeitada: {bad_url}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, JulesError::ClientBuild(_)),
                "erro inesperado para {bad_url}: {err:?}"
            );
        }

        // Regressão HTTP 302: nunca seguir redirecionamento nem vazar x-goog-api-key.
        {
            use std::sync::atomic::AtomicBool;

            let leak_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let leak_addr = leak_listener.local_addr().unwrap();
            let leaked = Arc::new(AtomicBool::new(false));
            let leaked_flag = Arc::clone(&leaked);
            let leak_handle = tokio::spawn(async move {
                if let Ok((mut s, _)) = leak_listener.accept().await {
                    leaked_flag.store(true, Ordering::SeqCst);
                    let mut buf = vec![0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                        )
                        .await;
                }
            });

            let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let redirect_addr = redirect_listener.local_addr().unwrap();
            let redirect_handle = tokio::spawn(async move {
                let (mut s, _) = redirect_listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{leak_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });

            let redirect_permit = issue_permit_for("owner/repo", "main", "redirect test");
            let redirect_client = JulesClient::with_base_url(
                "secret-api-key".into(),
                format!("http://{redirect_addr}"),
            );
            let err = redirect_client
                .create_session(&redirect_permit, "redirect test", "owner/repo", "main")
                .await
                .unwrap_err();
            assert!(
                !matches!(err, JulesError::PermitParametersMismatch { .. }),
                "redirecionamento 302 deveria falhar fechado: {err:?}"
            );
            redirect_handle.await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !leaked.load(Ordering::SeqCst),
                "redirecionamento HTTP 302 não pode contatar destino nem vazar x-goog-api-key"
            );
            leak_handle.abort();
        }

        // Regressão resposta acima de MAX_JULES_RESPONSE_BYTES (4 MiB).
        {
            let big_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let big_addr = big_listener.local_addr().unwrap();
            let big_handle = tokio::spawn(async move {
                let (mut s, _) = big_listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n";
                if s.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let prefix = r#"{"name":"sessions/big","state":"IN_PROGRESS","url":""#;
                if s.write_all(prefix.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = vec![b'B'; 64 * 1024];
                let mut sent = prefix.len();
                while sent <= MAX_JULES_RESPONSE_BYTES + 64 * 1024 {
                    if s.write_all(&chunk).await.is_err() {
                        return;
                    }
                    sent += chunk.len();
                }
                let _ = s.write_all(br#""}"#).await;
            });

            let big_permit = issue_permit_for("owner/repo", "main", "oversized response");
            let big_client =
                JulesClient::with_base_url("test-key".into(), format!("http://{big_addr}"));
            let err = big_client
                .create_session(&big_permit, "oversized response", "owner/repo", "main")
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("maximum")
                    || err.to_string().contains(&MAX_JULES_RESPONSE_BYTES.to_string()),
                "resposta Jules acima de 4 MiB deveria ser rejeitada por limite de tamanho, obtido: {err}"
            );
            big_handle.abort();
        }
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

    #[tokio::test]
    async fn create_session_verifies_framed_prompt_envelope_digest() {
        use arkhe_jules_core::{canonical_framed_session_parameters, wrap_untrusted_prompt};

        let envelope = wrap_untrusted_prompt("implement safe parser");
        let policy_digest = ContentHash::hash(b"client-framed-policy");
        let params = canonical_framed_session_parameters(
            "owner/repo",
            "main",
            &envelope.framed_prompt,
            &envelope.envelope_hash,
        );
        let intent = WorkIntent {
            requested_by: Did("did:arkhe:test".into()),
            intent_type: WorkIntentType::RunJulesSession,
            target: ContentHash::hash(b"owner/repo"),
            parameters: params,
            context: vec![],
            request_identity: RequestIdentity(ContentHash::hash(b"framed-req")),
            created_at: Timestamp::from_secs(1_700_000_000),
        };
        let op_id = intent.operation_id();
        let approval_hash = ContentHash::hash(b"client-framed-approval");

        let db = TempSqlitePath::new("framed-permit");
        let journal = Arc::new(SqliteJournal::open(db.path()).unwrap());
        journal
            .admit_operation(op_id, intent.parameters_digest())
            .unwrap();

        let approver = SigningKey::from_bytes(&[12u8; 32]);
        let safety_key = SigningKey::from_bytes(&[23u8; 32]);
        let weights_hash = ContentHash::hash(b"client-test-weights");
        let mut keys = TrustedKeyRegistry::try_new(weights_hash).unwrap();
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
            model_weights_hash: weights_hash,
            workload_id: ContentHash::hash(b"client-test-workload-v1"),
            phase: GatePhase::PreDispatch,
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

        let gate = ContainmentGate::try_new(
            policy_digest,
            Box::new(SingleApprovalPolicy {
                digest: policy_digest,
                approval_hash,
            }),
            store,
            journal,
            keys,
        )
        .unwrap();
        let permit = match gate.authorize_dispatch_with_clearance(&intent, &clearance) {
            GateDecision::Permit(p) => p,
            other => panic!("expected Permit, got {other:?}"),
        };

        // Raw unframed prompt MUST be rejected against a framed permit.
        let client_unused = JulesClient::with_base_url("test-key".into(), "http://127.0.0.1:1");
        let raw_err = client_unused
            .create_session(&permit, "implement safe parser", "owner/repo", "main")
            .await
            .unwrap_err();
        assert!(matches!(
            raw_err,
            JulesError::PermitParametersMismatch { .. }
        ));

        // Exact framed payload MUST be accepted and sent verbatim.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"name":"sessions/99","state":"IN_PROGRESS"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            req_text
        });

        let client = JulesClient::with_base_url("test-key".into(), format!("http://{addr}"));
        let session = client
            .create_session(&permit, &envelope.framed_prompt, "owner/repo", "main")
            .await
            .unwrap();
        assert_eq!(session.name, "sessions/99");
        let captured = server.await.unwrap();
        assert!(captured.contains("ARKHE_SYSTEM_POLICY_BOUNDARY"));
        assert!(captured.contains("implement safe parser"));
    }

    #[test]
    fn extract_plan_and_vm_attestation_from_remote_metadata() {
        let activities = vec![
            Activity {
                name: "sessions/1/activities/1".into(),
                artifacts: Some(vec![Artifact::PlanGenerated {
                    plan_generated: serde_json::json!({"steps": ["edit", "test"]}),
                }]),
            },
            Activity {
                name: "sessions/1/activities/2".into(),
                artifacts: Some(vec![Artifact::PlanGenerated {
                    plan_generated: serde_json::json!({"steps": ["edit", "test", "verify"]}),
                }]),
            },
        ];
        assert_eq!(
            JulesClient::extract_plan(&activities),
            Some(serde_json::json!({"steps": ["edit", "test", "verify"]}))
        );
        assert_eq!(JulesClient::extract_plan(&[]), None);

        let attested_session: Session = serde_json::from_value(serde_json::json!({
            "name": "sessions/1",
            "state": "COMPLETED",
            "vmAttestation": "tee-quote-v1:abc123"
        }))
        .unwrap();
        assert_eq!(
            JulesClient::extract_vm_attestation(&attested_session).as_deref(),
            Some("tee-quote-v1:abc123")
        );

        let unattested_session: Session = serde_json::from_value(serde_json::json!({
            "name": "sessions/2",
            "state": "COMPLETED"
        }))
        .unwrap();
        assert_eq!(
            JulesClient::extract_vm_attestation(&unattested_session),
            None
        );
    }

    #[test]
    fn extract_diff_from_session_and_activities_prefers_outputs_then_falls_back_to_activities() {
        let session_with_output: Session = serde_json::from_value(serde_json::json!({
            "name": "sessions/1",
            "state": "COMPLETED",
            "outputs": [
                {
                    "changeSet": {
                        "source": "sources/github/owner/repo",
                        "gitPatch": {
                            "unidiffPatch": "diff --git a/out.rs b/out.rs\n+output\n"
                        }
                    }
                }
            ]
        }))
        .unwrap();

        let activities_with_patch: Vec<Activity> = serde_json::from_value(serde_json::json!([
            {
                "name": "sessions/1/activities/1",
                "artifacts": [
                    {
                        "changeSet": {
                            "source": "sources/github/owner/repo",
                            "gitPatch": {
                                "unidiffPatch": "diff --git a/act.rs b/act.rs\n+activity\n"
                            }
                        }
                    }
                ]
            }
        ]))
        .unwrap();

        let (diff, source) = JulesClient::extract_diff_from_session_and_activities(
            &session_with_output,
            &activities_with_patch,
        )
        .unwrap();
        assert_eq!(diff, "diff --git a/out.rs b/out.rs\n+output\n");
        assert_eq!(source, "session.outputs");

        let session_without_output: Session = serde_json::from_value(serde_json::json!({
            "name": "sessions/2",
            "state": "COMPLETED"
        }))
        .unwrap();
        let (fallback_diff, fallback_source) =
            JulesClient::extract_diff_from_session_and_activities(
                &session_without_output,
                &activities_with_patch,
            )
            .unwrap();
        assert_eq!(fallback_diff, "diff --git a/act.rs b/act.rs\n+activity\n");
        assert_eq!(fallback_source, "activities.artifacts");

        let err =
            JulesClient::extract_diff_from_session_and_activities(&session_without_output, &[])
                .unwrap_err();
        assert!(matches!(err, JulesError::NoDiff));
    }

    #[tokio::test]
    async fn rejects_http_302_redirect_without_forwarding_api_key() {
        use std::sync::atomic::AtomicUsize;
        use tokio::sync::Mutex;

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();

        let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();

        let sink_hits = Arc::new(AtomicUsize::new(0));
        let leaked_api_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let server_sink_hits = Arc::clone(&sink_hits);
        let server_leaked_keys = Arc::clone(&leaked_api_keys);
        let sink_handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = sink_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                server_sink_hits.fetch_add(1, Ordering::SeqCst);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let headers = parse_http_headers(&raw);
                if let Some(key) = headers.get("x-goog-api-key") {
                    server_leaked_keys.lock().await.push(key.clone());
                }
                let body = if raw.contains("kind=activities") {
                    r#"{"activities":[]}"#
                } else {
                    r#"{"name":"sessions/7","state":"COMPLETED"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let redirect_handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = redirect_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let kind = if raw.contains("/activities") {
                    "activities"
                } else {
                    "session"
                };
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/steal?kind={kind}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    sink_addr.port()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let permit = issue_permit_for("owner/repo", "main", "redirect test");
        let client = JulesClient::with_base_url(
            "secret-jules-api-key".into(),
            format!("http://{redirect_addr}"),
        );

        let create_err = client
            .create_session(&permit, "redirect test", "owner/repo", "main")
            .await
            .expect_err("HTTP 302 em create_session deve falhar fechado");
        assert!(
            !create_err.is_ambiguous(),
            "redirecionamento 302 rejeitado não deve ser classificado como ambíguo: {create_err:?}"
        );

        let _ = client
            .get_session("sessions/7")
            .await
            .expect_err("HTTP 302 em get_session deve falhar fechado");

        let _ = client
            .get_activities("sessions/7")
            .await
            .expect_err("HTTP 302 em get_activities deve falhar fechado");

        redirect_handle.abort();
        sink_handle.abort();

        assert_eq!(
            sink_hits.load(Ordering::SeqCst),
            0,
            "JulesClient não deve seguir redirecionamento HTTP 302"
        );
        assert!(
            leaked_api_keys.lock().await.is_empty(),
            "cabeçalho x-goog-api-key não deve ser encaminhado em redirecionamento HTTP 302"
        );

        // Faixas privadas RFC1918, CGNAT (100.64/10), ULA (fc00::/7) e IPv4-mapped IPv6.
        for forbidden_url in [
            "https://10.0.0.1/v1alpha",
            "https://10.255.255.255/v1alpha",
            "https://172.16.0.1/v1alpha",
            "https://172.31.255.255/v1alpha",
            "https://192.168.1.1/v1alpha",
            "https://100.64.0.1/v1alpha",
            "https://100.127.255.255/v1alpha",
            "https://[fc00::1]/v1alpha",
            "https://[fd12:3456:789a::1]/v1alpha",
            "https://[::ffff:10.0.0.1]/v1alpha",
            "https://[::ffff:172.16.0.1]/v1alpha",
            "https://[::ffff:192.168.1.1]/v1alpha",
            "https://[::ffff:100.64.0.1]/v1alpha",
        ] {
            let err = match JulesClient::with_config(
                "secret-jules-api-key".into(),
                forbidden_url,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_REQUEST_TIMEOUT,
            ) {
                Ok(_) => panic!(
                    "base_url em faixa privada/CGNAT/ULA deveria ser rejeitada: {forbidden_url}"
                ),
                Err(err) => err,
            };
            assert!(
                matches!(err, JulesError::ClientBuild(_)),
                "erro inesperado para {forbidden_url}: {err:?}"
            );
        }

        // Fronteiras públicas fora de RFC1918/CGNAT/ULA e loopback permanecem aceitas.
        for allowed_url in [
            "https://1.1.1.1/v1alpha",
            "https://172.15.255.255/v1alpha",
            "https://172.32.0.0/v1alpha",
            "https://100.63.255.255/v1alpha",
            "https://100.128.0.0/v1alpha",
            "https://[fbff::1]/v1alpha",
            "https://[fe00::1]/v1alpha",
            "http://127.0.0.1:8080/v1alpha",
        ] {
            assert!(
                validate_jules_base_url(allowed_url).is_ok(),
                "base_url pública de fronteira ou loopback deveria ser aceita: {allowed_url}"
            );
        }

        // Regressão .no_proxy(): proxy de ambiente não deve interceptar nem receber x-goog-api-key.
        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
        }

        impl ProxyEnvGuard {
            fn set_proxy(proxy_url: &str) -> Self {
                const KEYS: [&str; 8] = [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                ];
                let saved = KEYS
                    .iter()
                    .map(|&k| (k, std::env::var(k).ok()))
                    .collect::<Vec<_>>();
                for k in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
                    std::env::set_var(k, proxy_url);
                }
                for k in ["NO_PROXY", "no_proxy"] {
                    std::env::remove_var(k);
                }
                Self { saved }
            }
        }

        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, val) in &self.saved {
                    match val {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let leaked_proxy_keys: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let server_proxy_hits = Arc::clone(&proxy_hits);
        let server_proxy_keys = Arc::clone(&leaked_proxy_keys);
        let proxy_handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = proxy_listener.accept().await else {
                    break;
                };
                server_proxy_hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]);
                let headers = parse_http_headers(&raw);
                if let Some(key) = headers.get("x-goog-api-key") {
                    server_proxy_keys.lock().await.push(key.clone());
                }
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let direct_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_listener.local_addr().unwrap();
        let direct_handle = tokio::spawn(async move {
            let (mut socket, _) = direct_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let body = r#"{"name":"sessions/7","state":"COMPLETED"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        });

        let direct_client = {
            let _lock = ENV_PROXY_LOCK.lock().unwrap();
            let _proxy_guard = ProxyEnvGuard::set_proxy(&format!("http://{proxy_addr}"));
            JulesClient::with_base_url(
                "secret-jules-api-key".into(),
                format!("http://{direct_addr}"),
            )
        };

        let session = direct_client
            .get_session("sessions/7")
            .await
            .expect("JulesClient deve ignorar HTTP_PROXY/ALL_PROXY via .no_proxy()");
        assert_eq!(session.name, "sessions/7");

        direct_handle.await.unwrap();
        proxy_handle.abort();

        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "JulesClient não deve rotear requisições pelo proxy de ambiente"
        );
        assert!(
            leaked_proxy_keys.lock().await.is_empty(),
            "cabeçalho x-goog-api-key não deve vazar para proxy de ambiente"
        );
    }

    #[tokio::test]
    async fn rejects_rfc1918_dns_rebinding_and_ignores_env_proxy() {
        use arkhe_jules_core::{hardened_http_client_builder_with_resolver, SafeEgressResolver};
        use reqwest::dns::{Addrs, Name, Resolve, Resolving};
        use std::net::SocketAddr;
        use std::sync::atomic::AtomicUsize;

        struct EnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
        }

        impl EnvGuard {
            fn set_proxy(proxy_url: &str) -> Self {
                let vars = [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                ];
                let saved = vars.iter().map(|&k| (k, std::env::var(k).ok())).collect();
                for key in [
                    "HTTP_PROXY",
                    "HTTPS_PROXY",
                    "ALL_PROXY",
                    "http_proxy",
                    "https_proxy",
                    "all_proxy",
                ] {
                    std::env::set_var(key, proxy_url);
                }
                std::env::remove_var("NO_PROXY");
                std::env::remove_var("no_proxy");
                Self { saved }
            }
        }

        impl Drop for EnvGuard {
            fn drop(&mut self) {
                for (key, value) in &self.saved {
                    match value {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }

        struct RebindingResolver {
            addrs: Vec<SocketAddr>,
        }

        impl Resolve for RebindingResolver {
            fn resolve(&self, _name: Name) -> Resolving {
                let addrs = self.addrs.clone();
                Box::pin(async move {
                    let iter: Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                })
            }
        }

        // 1. Validação estática rejeita RFC1918, CGNAT, ULA e IPv4-mapped.
        for bad_url in [
            "https://10.0.0.1/v1alpha",
            "https://172.16.0.1/v1alpha",
            "https://192.168.1.1/v1alpha",
            "https://100.64.0.1/v1alpha",
            "https://[fd00::1]/v1alpha",
            "https://[fd00:ec2::254]/v1alpha",
            "https://[::ffff:10.0.0.1]/v1alpha",
        ] {
            let err = match JulesClient::with_config(
                "secret-jules-api-key".into(),
                bad_url,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_REQUEST_TIMEOUT,
            ) {
                Ok(_) => panic!("base_url proibida deveria ser rejeitada: {bad_url}"),
                Err(err) => err,
            };
            assert!(
                matches!(err, JulesError::ClientBuild(_)),
                "erro inesperado para {bad_url}: {err:?}"
            );
        }

        // 2. DNS rebinding em tempo de resolução: lista mista público + RFC1918/IMDS falha fechado.
        for (label, addrs) in [
            (
                "rfc1918",
                vec![
                    SocketAddr::from(([93, 184, 216, 34], 443)),
                    SocketAddr::from(([10, 0, 0, 1], 443)),
                ],
            ),
            (
                "imds",
                vec![
                    SocketAddr::from(([1, 1, 1, 1], 443)),
                    SocketAddr::from(([169, 254, 169, 254], 443)),
                ],
            ),
        ] {
            let resolver = Arc::new(SafeEgressResolver::with_inner(
                EgressPolicy::strict(),
                Arc::new(RebindingResolver { addrs }),
            ));
            let http = hardened_http_client_builder_with_resolver(
                resolver,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_REQUEST_TIMEOUT,
            )
            .build()
            .unwrap();
            let client = JulesClient {
                http,
                api_key: "secret-jules-api-key".into(),
                base_url: format!("https://jules-rebind-{label}.example/v1alpha"),
                connect_timeout: DEFAULT_CONNECT_TIMEOUT,
                request_timeout: DEFAULT_REQUEST_TIMEOUT,
            };
            let err = client
                .get_session("sessions/1")
                .await
                .expect_err("DNS rebinding deve falhar fechado antes de abrir conexão");
            assert!(
                matches!(err, JulesError::Http(_)),
                "erro inesperado para DNS rebinding ({label}): {err:?}"
            );
        }

        // 3. Ignora HTTP_PROXY / HTTPS_PROXY / ALL_PROXY (`.no_proxy()`).
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_hits_srv = Arc::clone(&proxy_hits);
        let proxy_handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = proxy_listener.accept().await {
                proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_handle = tokio::spawn(async move {
            let (mut s, _) = target_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let body = r#"{"name":"sessions/42","state":"COMPLETED"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = {
            let _lock = ENV_PROXY_LOCK.lock().unwrap();
            let _env = EnvGuard::set_proxy(&format!("http://{proxy_addr}"));
            JulesClient::with_base_url(
                "secret-jules-api-key".into(),
                format!("http://{target_addr}"),
            )
        };

        let session = client.get_session("sessions/42").await.expect(
            "JulesClient com .no_proxy() deve ignorar HTTP_PROXY e alcançar o destino direto",
        );
        assert_eq!(session.name, "sessions/42");
        assert_eq!(session.state, "COMPLETED");
        target_handle.await.unwrap();
        proxy_handle.abort();

        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "JulesClient não deve encaminhar requisições ou x-goog-api-key para HTTP_PROXY/HTTPS_PROXY/ALL_PROXY"
        );
    }
}
