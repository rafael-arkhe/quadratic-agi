pub mod activity;
pub mod error;
pub mod session;

use activity::{Activity, Artifact, TestResult};
use error::JulesError;
use reqwest::Client;
use session::{CreateSessionRequest, GithubRepoContext, Session, SessionOutput, SourceContext};

const BASE_URL: &str = "https://jules.googleapis.com/v1alpha";

pub struct JulesClient {
    http: Client,
    api_key: String,
}

impl JulesClient {
    pub fn new(api_key: String) -> Self {
        Self {
            http: Client::new(),
            api_key,
        }
    }

    pub async fn create_session(
        &self,
        prompt: &str,
        repo: &str,
        branch: &str,
    ) -> Result<Session, JulesError> {
        let req = CreateSessionRequest {
            prompt,
            title: Some("Arkhe session"),
            source_context: SourceContext {
                source: format!("sources/github-{}", repo),
                github_repo_context: GithubRepoContext {
                    starting_branch: branch,
                },
            },
            require_plan_approval: false,
            automation_mode: Some("AUTO_CREATE_PR"),
        };
        let resp = self
            .http
            .post(format!("{}/sessions", BASE_URL))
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
                .get(format!("{}/{}", BASE_URL, session_name))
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
            .get(format!("{}/{}/activities", BASE_URL, session_name))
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
