#[derive(Debug, Clone)]
pub struct CostBreakdown {
    pub rekor_anchor_usd: f64,
    pub mmr_compute_usd: f64,
    pub storage_usd: f64,
}

impl CostBreakdown {
    pub fn total(&self) -> f64 {
        self.rekor_anchor_usd + self.mmr_compute_usd + self.storage_usd
    }
}

pub struct CostTracker {
    pub rekor_per_anchor_usd: f64,
    pub mmr_per_update_usd: f64,
    pub storage_per_record_usd: f64,
    pub operational_margin: f64,
}

impl Default for CostTracker {
    fn default() -> Self {
        Self {
            rekor_per_anchor_usd: 0.0001,
            mmr_per_update_usd: 0.000001,
            storage_per_record_usd: 0.000002,
            operational_margin: 0.30,
        }
    }
}

impl CostTracker {
    pub fn measure(&self) -> CostBreakdown {
        CostBreakdown {
            rekor_anchor_usd: self.rekor_per_anchor_usd,
            mmr_compute_usd: self.mmr_per_update_usd,
            storage_usd: self.storage_per_record_usd,
        }
    }

    pub fn min_price_per_verification(&self) -> f64 {
        self.measure().total() * (1.0 + self.operational_margin)
    }
}
