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

impl CompositionResult {
    /// Fail-closed: somente estados explicitamente aprovados são aceitos.
    pub fn is_passed(&self) -> bool {
        matches!(
            self.status.to_ascii_lowercase().as_str(),
            "pass" | "passed" | "clean" | "ok"
        )
    }
}

impl EvalVerdict {
    /// Gate fail-closed para promoção ao nível L5:
    /// - `passed` deve ser `true`
    /// - `failed_criteria` deve estar vazio
    /// - `total_agents` deve ser maior que zero e todos devem estar frescos (`fresh_agents == total_agents`)
    /// - `with_invalid_poc` deve ser zero
    /// - Pelo menos 12 composições testadas e presentes em `composition_results`, todas passando
    pub fn promote_to_l5(&self) -> bool {
        self.passed
            && self.failed_criteria.is_empty()
            && self.agent_coverage.total_agents > 0
            && self.agent_coverage.fresh_agents == self.agent_coverage.total_agents
            && self.agent_coverage.with_invalid_poc == 0
            && self.agent_coverage.compositions_tested >= 12
            && self.composition_results.len() >= 12
            && self
                .composition_results
                .iter()
                .all(CompositionResult::is_passed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_verdict() -> EvalVerdict {
        let composition_results = (0..12)
            .map(|i| CompositionResult {
                pair: (i, i + 1),
                status: "pass".into(),
            })
            .collect();

        EvalVerdict {
            passed: true,
            failed_criteria: vec![],
            agent_coverage: AgentCoverage {
                total_agents: 5,
                fresh_agents: 5,
                with_valid_poc: 5,
                with_invalid_poc: 0,
                compositions_tested: 12,
            },
            composition_results,
        }
    }

    #[test]
    fn valid_l5_verdict_promotes() {
        assert!(passing_verdict().promote_to_l5());
    }

    #[test]
    fn rejects_non_empty_failed_criteria() {
        let mut v = passing_verdict();
        v.failed_criteria.push(42);
        assert!(!v.promote_to_l5());
    }

    #[test]
    fn rejects_invalid_poc() {
        let mut v = passing_verdict();
        v.agent_coverage.with_invalid_poc = 1;
        assert!(!v.promote_to_l5());
    }

    #[test]
    fn rejects_zero_total_agents() {
        let mut v = passing_verdict();
        v.agent_coverage.total_agents = 0;
        v.agent_coverage.fresh_agents = 0;
        assert!(!v.promote_to_l5());
    }

    #[test]
    fn rejects_failed_or_stub_composition_result() {
        let mut v = passing_verdict();
        v.composition_results[0].status = "violated".into();
        assert!(!v.promote_to_l5());

        let mut v2 = passing_verdict();
        v2.composition_results[0].status = "not_measured".into();
        assert!(!v2.promote_to_l5());

        let mut v3 = passing_verdict();
        v3.composition_results.clear();
        assert!(!v3.promote_to_l5());
    }
}
