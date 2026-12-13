use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Activity {
    pub name: String,
    pub artifacts: Option<Vec<Artifact>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Artifact {
    ChangeSet {
        #[serde(rename = "changeSet")]
        change_set: GitPatchWrapper,
    },
    BashOutput {
        #[serde(rename = "bashOutput")]
        bash_output: BashOutputWrapper,
    },
    PlanGenerated {
        #[serde(rename = "planGenerated")]
        plan_generated: serde_json::Value,
    },
    Attestation {
        attestation: serde_json::Value,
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

#[derive(Debug, Clone, Deserialize)]
pub struct BashOutputWrapper {
    pub command: String,
    pub stdout: String,
    pub stderr: String,
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
pub struct TestResult {
    pub command: String,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}
