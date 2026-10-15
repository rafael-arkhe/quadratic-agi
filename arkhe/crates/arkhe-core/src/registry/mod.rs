pub mod invariants {
    pub const INV_ARKHE_11: &str = "EconomicSecurity and EpistemicValidity are non-substitutable";
    pub const INV_ARKHE_12: &str = "Verifier compensation does not determine verification validity";
    pub const INV_ARKHE_13: &str = "Evidence maintains content-addressed identity; sufficiency is contextual";
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}
