pub mod activity;
pub mod error;
pub mod session;

use activity::{Activity, Artifact, TestResult};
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
            BASE_URL.to_string(),
            DEFAULT_CONNECT_TIMEOUT,
            DEFAULT_REQUEST_TIMEOUT,
        )
    }

    pub fn with_config(
        api_key: String,
        base_url: String,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Self {
        let http = Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(request_timeout)
            .build()
            .expect("failed to build reqwest HTTP client");
        Self {
            http,
            api_key,
            base_url,
            connect_timeout,
            request_timeout,
        }
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    pub async fn create_session(
        &self,
        prompt: &str,
        repo: &str,
        branch: &str,
    ) -> Result<Session, JulesError> {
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

    pub async fn wait_for_completion(
        &self,
        session_name: &str,
        max_polls: u32,
    ) -> Result<Session, JulesError> {
        for _ in 0..max_polls {
            let s: Session = self
                .http
                .get(format!("{}/{}", self.base_url, session_name))
                .header("x-goog-api-key", &self.api_key)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            match s.state.as_str() {
                "COMPLETED" => return Ok(s),
                "FAILED" => return Err(JulesError::SessionFailed(s.state)),
                _ => tokio::time::sleep(std::time::Duration::from_secs(5)).await,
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
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[tokio::test]
    async fn jules_client_enforces_request_timeout_and_classifies_errors() {
        // 1. Hanging server triggers timeout -> ambiguous dispatch failure
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let client = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr}"),
            Duration::from_millis(200),
            Duration::from_millis(80),
        );
        let err = client
            .create_session("prompt", "owner/repo", "main")
            .await
            .unwrap_err();
        assert!(
            matches!(&err, JulesError::Http(e) if e.is_timeout()),
            "expected timeout error, got {err:?}"
        );
        assert!(err.is_ambiguous_dispatch_failure());
        server.abort();

        // 2. HTTP 400 -> definite failure (not ambiguous)
        let listener_400 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_400 = listener_400.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener_400.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let client_400 = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr_400}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let err_400 = client_400
            .create_session("prompt", "owner/repo", "main")
            .await
            .unwrap_err();
        assert!(!err_400.is_ambiguous_dispatch_failure());

        // 3. HTTP 503 -> ambiguous failure
        let listener_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_503 = listener_503.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener_503.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        });
        let client_503 = JulesClient::with_config(
            "test-key".into(),
            format!("http://{addr_503}"),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        let err_503 = client_503
            .create_session("prompt", "owner/repo", "main")
            .await
            .unwrap_err();
        assert!(err_503.is_ambiguous_dispatch_failure());
    }
}
