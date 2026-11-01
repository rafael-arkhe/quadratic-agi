use arkhe_afir::AfirReceipt;
use arkhe_core::Digest32;
use arkhe_spice::InferenceChain;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceRoute {
    /// Default path: Post-quantum ML-DSA-65, TEE-free, ~0.785ms overhead
    AfirDefault,
    /// Accelerated path with vendor TEE
    TeeAccelerated,
    /// High-assurance selective path with ZKML
    ZkmlCertified,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoutedInferenceEnvelope {
    pub route: ProvenanceRoute,
    pub session_id: String,
    pub inference_root: Digest32,
    pub receipt: Option<AfirReceipt>,
}

pub struct SemanticInferenceRouter {
    chain: InferenceChain,
}

impl SemanticInferenceRouter {
    pub fn new() -> Self {
        Self {
            chain: InferenceChain::new(),
        }
    }

    pub fn route_inference(
        &mut self,
        session_id: &str,
        input_digest: Digest32,
        output_digest: Digest32,
        receipt: Option<AfirReceipt>,
    ) -> RoutedInferenceEnvelope {
        let inference_root = self.chain.append_step(input_digest, output_digest);
        let route = if receipt.is_some() {
            ProvenanceRoute::AfirDefault
        } else {
            ProvenanceRoute::TeeAccelerated
        };

        RoutedInferenceEnvelope {
            route,
            session_id: session_id.to_string(),
            inference_root,
            receipt,
        }
    }

    pub fn current_inference_root(&self) -> Digest32 {
        self.chain.compute_root()
    }
}

impl Default for SemanticInferenceRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_router() {
        let mut router = SemanticInferenceRouter::new();
        let in_d = arkhe_core::hash_blake3(b"in");
        let out_d = arkhe_core::hash_blake3(b"out");
        let env = router.route_inference("sess-test", in_d, out_d, None);
        assert_eq!(env.session_id, "sess-test");
        assert_eq!(env.route, ProvenanceRoute::TeeAccelerated);
    }
}
