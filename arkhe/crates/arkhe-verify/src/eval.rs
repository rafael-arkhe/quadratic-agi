pub struct EvalVerdict {
    pub passed: bool,
    pub failed_criteria: Vec<u32>,
    pub agent_coverage: AgentCoverage,
    pub composition_results: Vec<CompositionResult>,
}

pub struct AgentCoverage {
    pub total_agents: u32,
    pub fresh_agents: u32,
    pub with_valid_poc: u32,
    pub with_invalid_poc: u32,
    pub compositions_tested: u32,
}

pub struct CompositionResult {
    pub pair: (u16, u16),
    pub status: String,
}

impl EvalVerdict {
    pub fn promote_to_l5(&self) -> bool {
        self.passed
            && self.agent_coverage.fresh_agents == self.agent_coverage.total_agents
            && self.agent_coverage.compositions_tested >= 12
    }
}
