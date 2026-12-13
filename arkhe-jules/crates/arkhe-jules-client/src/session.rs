use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct CreateSessionRequest<'a> {
    pub prompt: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<&'a str>,
    #[serde(rename = "sourceContext")]
    pub source_context: SourceContext<'a>,
    #[serde(rename = "requirePlanApproval")]
    pub require_plan_approval: bool,
    #[serde(rename = "automationMode", skip_serializing_if = "Option::is_none")]
    pub automation_mode: Option<&'a str>,
}

impl<'a> CreateSessionRequest<'a> {
    pub fn new(prompt: &'a str, repo: &'a str, branch: &'a str) -> Self {
        Self {
            prompt,
            title: Some("Arkhe session"),
            source_context: SourceContext {
                source: format!("sources/github-{}", repo),
                github_repo_context: GithubRepoContext {
                    starting_branch: branch,
                },
            },
            require_plan_approval: false,
            automation_mode: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SourceContext<'a> {
    pub source: String,
    #[serde(rename = "githubRepoContext")]
    pub github_repo_context: GithubRepoContext<'a>,
}

#[derive(Debug, Serialize)]
pub struct GithubRepoContext<'a> {
    #[serde(rename = "startingBranch")]
    pub starting_branch: &'a str,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Session {
    pub name: String,
    pub id: Option<String>,
    pub state: String,
    pub outputs: Option<Vec<SessionOutput>>,
    #[serde(rename = "createTime")]
    pub create_time: Option<String>,
    #[serde(rename = "updateTime")]
    pub update_time: Option<String>,
    pub url: Option<String>,
    #[serde(default, rename = "vmAttestation")]
    pub vm_attestation: Option<String>,
    #[serde(default)]
    pub attestation: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum SessionOutput {
    ChangeSet {
        #[serde(rename = "changeSet")]
        change_set: GitPatchWrapper,
    },
    PullRequest {
        #[serde(rename = "pullRequest")]
        pull_request: serde_json::Value,
    },
    Unknown(serde_json::Value),
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitPatchWrapper {
    #[serde(rename = "gitPatch")]
    pub git_patch: GitPatch,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GitPatch {
    #[serde(rename = "unidiffPatch")]
    pub unidiff_patch: String,
}
