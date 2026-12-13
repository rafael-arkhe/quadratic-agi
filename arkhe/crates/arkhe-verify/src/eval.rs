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
    /// - `with_valid_poc` deve ser maior que zero e igual a `total_agents`, com `with_invalid_poc == 0`
    /// - Pelo menos 12 pares distintos e canônicos `(min(a, b), max(a, b))` sem autopares (`a == b`),
    ///   todos aprovados e correspondendo exatamente a `agent_coverage.compositions_tested`
    pub fn promote_to_l5(&self) -> bool {
        if !self.passed
            || !self.failed_criteria.is_empty()
            || self.agent_coverage.total_agents == 0
            || self.agent_coverage.fresh_agents != self.agent_coverage.total_agents
            || self.agent_coverage.with_valid_poc == 0
            || self.agent_coverage.with_valid_poc != self.agent_coverage.total_agents
            || self.agent_coverage.with_invalid_poc != 0
            || self.agent_coverage.compositions_tested < 12
        {
            return false;
        }

        let mut distinct_pairs =
            std::collections::HashSet::with_capacity(self.composition_results.len());
        for result in &self.composition_results {
            if !result.is_passed() {
                return false;
            }
            let (a, b) = result.pair;
            if a == b {
                return false;
            }
            let canonical = (a.min(b), a.max(b));
            if !distinct_pairs.insert(canonical) {
                return false;
            }
        }

        distinct_pairs.len() >= 12
            && distinct_pairs.len() == self.agent_coverage.compositions_tested as usize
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

    #[test]
    fn rejects_zero_or_partial_valid_poc() {
        let mut zero_poc = passing_verdict();
        zero_poc.agent_coverage.with_valid_poc = 0;
        assert!(!zero_poc.promote_to_l5());

        let mut partial_poc = passing_verdict();
        partial_poc.agent_coverage.with_valid_poc = partial_poc.agent_coverage.total_agents - 1;
        assert!(!partial_poc.promote_to_l5());
    }

    #[test]
    fn rejects_duplicate_and_reversed_composition_pairs() {
        let mut dup = passing_verdict();
        dup.composition_results[1].pair = dup.composition_results[0].pair;
        assert!(!dup.promote_to_l5());

        let mut reversed = passing_verdict();
        reversed.composition_results[0].pair = (0, 1);
        reversed.composition_results[1].pair = (1, 0);
        assert!(!reversed.promote_to_l5());
    }

    #[test]
    fn rejects_self_pair_and_compositions_tested_mismatch() {
        let mut self_pair = passing_verdict();
        self_pair.composition_results[0].pair = (1, 1);
        assert!(!self_pair.promote_to_l5());

        let mut count_mismatch = passing_verdict();
        count_mismatch.agent_coverage.compositions_tested = 13;
        assert!(!count_mismatch.promote_to_l5());
    }
}
