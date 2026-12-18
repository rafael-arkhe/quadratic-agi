use std::collections::HashSet;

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
    /// Resumos criptográficos não-nulos dos artefatos de PoC válidos (um por agente).
    pub valid_poc_digests: Vec<[u8; 32]>,
}

pub struct CompositionResult {
    pub pair: (u16, u16),
    pub status: String,
    /// Resumo criptográfico não-nulo do artefato de verificação da composição.
    pub artifact_digest: [u8; 32],
}

impl CompositionResult {
    /// Fail-closed: somente estados explicitamente aprovados são aceitos.
    pub fn is_passed(&self) -> bool {
        matches!(
            self.status.to_ascii_lowercase().as_str(),
            "pass" | "passed" | "clean" | "ok"
        )
    }

    /// Retorna o par canônico ordenado `(min(a, b), max(a, b))`, ou `None` para autopares `(a, a)`.
    pub fn canonical_pair(&self) -> Option<(u16, u16)> {
        let (a, b) = self.pair;
        if a == b {
            return None;
        }
        Some((a.min(b), a.max(b)))
    }
}

impl EvalVerdict {
    /// Gate fail-closed para promoção ao nível L5:
    /// - `passed` deve ser `true`
    /// - `failed_criteria` deve estar vazio
    /// - `total_agents` deve ser maior que zero e todos devem estar frescos (`fresh_agents == total_agents`)
    /// - `with_valid_poc` deve ser maior que zero e igual a `total_agents`, com `with_invalid_poc == 0`
    /// - `valid_poc_digests` deve conter exatamente `with_valid_poc` resumos não-nulos e únicos (sem duplicatas)
    /// - Pelo menos 12 pares distintos e canônicos `(min(a, b), max(a, b))` sem autopares (`a == b`),
    ///   todos aprovados, com `artifact_digest` não-nulo e único entre todas as composições,
    ///   correspondendo exatamente a `agent_coverage.compositions_tested`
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

        if self.agent_coverage.valid_poc_digests.len()
            != self.agent_coverage.with_valid_poc as usize
        {
            return false;
        }

        let mut distinct_poc_digests: HashSet<[u8; 32]> =
            HashSet::with_capacity(self.agent_coverage.valid_poc_digests.len());
        for &digest in &self.agent_coverage.valid_poc_digests {
            if digest == [0u8; 32] || !distinct_poc_digests.insert(digest) {
                return false;
            }
        }

        let mut distinct_pairs = HashSet::with_capacity(self.composition_results.len());
        let mut distinct_artifact_digests: HashSet<[u8; 32]> =
            HashSet::with_capacity(self.composition_results.len());
        for result in &self.composition_results {
            if !result.is_passed()
                || result.artifact_digest == [0u8; 32]
                || !distinct_artifact_digests.insert(result.artifact_digest)
            {
                return false;
            }
            let Some(canonical) = result.canonical_pair() else {
                return false;
            };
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

    fn non_zero_digest(seed: u8) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = seed.max(1);
        out[31] = seed.wrapping_add(1).max(1);
        out
    }

    fn passing_verdict() -> EvalVerdict {
        let composition_results = (0u16..12)
            .map(|i| CompositionResult {
                pair: (i, i + 1),
                status: "pass".into(),
                artifact_digest: non_zero_digest((i + 1) as u8),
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
                valid_poc_digests: (1u8..=5).map(non_zero_digest).collect(),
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
        v.agent_coverage.with_valid_poc = 0;
        v.agent_coverage.valid_poc_digests.clear();
        assert!(!v.promote_to_l5());
    }

    #[test]
    fn rejects_zero_or_partial_valid_pocs() {
        let mut v = passing_verdict();
        v.agent_coverage.with_valid_poc = 0;
        v.agent_coverage.valid_poc_digests.clear();
        assert!(!v.promote_to_l5());

        let mut v_partial = passing_verdict();
        v_partial.agent_coverage.with_valid_poc = 4;
        v_partial.agent_coverage.valid_poc_digests.pop();
        assert!(!v_partial.promote_to_l5());
    }

    #[test]
    fn rejects_missing_or_zeroed_poc_digests() {
        let mut v_missing = passing_verdict();
        v_missing.agent_coverage.valid_poc_digests.pop();
        assert!(!v_missing.promote_to_l5());

        let mut v_zeroed = passing_verdict();
        v_zeroed.agent_coverage.valid_poc_digests[2] = [0u8; 32];
        assert!(!v_zeroed.promote_to_l5());
    }

    #[test]
    fn rejects_duplicate_reversed_and_self_composition_pairs() {
        // Duplicate pair
        let mut v_dup = passing_verdict();
        v_dup.composition_results[11].pair = v_dup.composition_results[0].pair;
        assert!(!v_dup.promote_to_l5());

        // Reversed pair (b, a) duplicating (a, b)
        let mut v_rev = passing_verdict();
        let (a, b) = v_rev.composition_results[0].pair;
        v_rev.composition_results[11].pair = (b, a);
        assert!(!v_rev.promote_to_l5());

        // Self-pair (a, a)
        let mut v_self = passing_verdict();
        v_self.composition_results[5].pair = (7, 7);
        assert!(!v_self.promote_to_l5());
    }

    #[test]
    fn rejects_zeroed_composition_artifact_digest() {
        let mut v = passing_verdict();
        v.composition_results[3].artifact_digest = [0u8; 32];
        assert!(!v.promote_to_l5());
    }

    #[test]
    fn rejects_duplicate_poc_and_artifact_digests() {
        let mut v_dup_poc = passing_verdict();
        v_dup_poc.agent_coverage.valid_poc_digests[1] =
            v_dup_poc.agent_coverage.valid_poc_digests[0];
        assert_eq!(v_dup_poc.agent_coverage.with_invalid_poc, 0);
        assert!(!v_dup_poc.promote_to_l5());

        let mut v_dup_artifact = passing_verdict();
        v_dup_artifact.composition_results[1].artifact_digest =
            v_dup_artifact.composition_results[0].artifact_digest;
        assert!(!v_dup_artifact.promote_to_l5());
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
