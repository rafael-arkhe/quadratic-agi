pub mod invariants {
    pub const INV_ARKHE_11: &str = "EconomicSecurity and EpistemicValidity are non-substitutable";
    pub const INV_ARKHE_12: &str = "Verifier compensation does not determine verification validity";
    pub const INV_ARKHE_13: &str =
        "Evidence maintains content-addressed identity; sufficiency is contextual";
    pub const INV_ARKHE_14: &str =
        "Independent Repair Verification: Repair promotion requires independent verification";
    pub const INV_ARKHE_15: &str = "No Guardrail Self-Weakening: Repair must not silently weaken the guardrail that rejected it";
    pub const INV_ARKHE_16: &str = "Deterministic Enforcement Dominates Confidence: High confidence does not override hard gates";
    pub const INV_ARKHE_17: &str =
        "Bounded Adaptation: Adaptive authority must remain within the constitutional envelope";
    pub const INV_ARKHE_18: &str = "Autonomous Capability Expansion is Forbidden";
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
}
