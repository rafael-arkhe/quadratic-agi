use crate::classifier::{ClassificationOutcome, PinnedSemanticClassifier};
use arkhe_jules_core::{ContentHash, WorkIntent};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Domínio criptográfico BLAKE3 que vincula os pesos de política Tier 1 e o modelo ONNX Tier 2
/// em um único `model_weights_hash` fixado no `TrustRootManifest`.
pub const COMPOSITE_MODEL_HASH_DOMAIN: &str = "ARKHE/JULES/SAFETY_MODEL_BUNDLE/v1";

/// Orçamento máximo estrito por requisição para inferência semântica Tier 2 (<= 250 ms).
pub const DEFAULT_TIER2_INFERENCE_BUDGET: Duration = Duration::from_millis(250);

/// Calcula o digest BLAKE3 composto sobre os bytes JSON de política Tier 1 e os bytes do
/// artefato ONNX quantizado Tier 2. Uma mutação de 1 byte em qualquer artefato altera o hash.
pub fn compute_composite_model_hash(
    tier1_weights_bytes: &[u8],
    tier2_onnx_bytes: &[u8],
) -> ContentHash {
    ContentHash::domain(
        COMPOSITE_MODEL_HASH_DOMAIN,
        &[tier1_weights_bytes, tier2_onnx_bytes],
    )
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Tier2Error {
    #[error("falha ao carregar modelo ONNX Tier 2: {0}")]
    ModelLoad(String),
    #[error("falha determinística na inferência ONNX Tier 2: {0}")]
    Inference(String),
    #[error("orçamento de latência da inferência ONNX Tier 2 excedido (fail-closed)")]
    BudgetExceeded,
}

/// Interface de inferência semântica local Tier 2 (sem rede, CG-7).
pub trait Tier2SemanticModel: Send + Sync {
    /// Pontua texto já normalizado em passagem única (0..=10_000 bps) respeitando `deadline`.
    fn score_normalized(
        &self,
        normalized_text: &str,
        deadline: Instant,
    ) -> Result<u32, Tier2Error>;

    /// Identificador de versão do modelo Tier 2.
    fn model_version(&self) -> &str;
}

/// Trait unificado de classificação semântica que compõe o pré-filtro determinístico Tier 1
/// com o modelo semântico local ONNX Tier 2.
pub trait SemanticScorer: Send + Sync {
    /// Avalia um `WorkIntent` completo (esquema + Tier 1 + Tier 2) respeitando `deadline`.
    fn evaluate_intent_with_deadline(
        &self,
        intent: &WorkIntent,
        deadline: Option<Instant>,
    ) -> ClassificationOutcome;

    /// Avalia um `WorkIntent` usando o orçamento padrão.
    fn evaluate_intent(&self, intent: &WorkIntent) -> ClassificationOutcome {
        self.evaluate_intent_with_deadline(intent, None)
    }

    /// Pontua um texto individual através das camadas configuradas.
    fn score_text(&self, text: &str) -> ClassificationOutcome;

    /// Digest BLAKE3 fixado no `TrustRootManifest` e embutido nos recibos assinados.
    fn weights_hash(&self) -> ContentHash;

    /// Versão do conjunto de pesos/modelo em execução.
    fn model_version(&self) -> &str;
}

impl SemanticScorer for PinnedSemanticClassifier {
    fn evaluate_intent_with_deadline(
        &self,
        intent: &WorkIntent,
        _deadline: Option<Instant>,
    ) -> ClassificationOutcome {
        PinnedSemanticClassifier::evaluate_intent(self, intent)
    }

    fn score_text(&self, text: &str) -> ClassificationOutcome {
        self.classify_text(text)
    }

    fn weights_hash(&self) -> ContentHash {
        PinnedSemanticClassifier::weights_hash(self)
    }

    fn model_version(&self) -> &str {
        PinnedSemanticClassifier::model_version(self)
    }
}
