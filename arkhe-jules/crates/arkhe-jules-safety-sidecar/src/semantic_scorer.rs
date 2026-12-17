use crate::classifier::{
    ClassificationOutcome, ClassifierError, PinnedSemanticClassifier, DEFAULT_MODEL_WEIGHTS_JSON,
};
use crate::onnx_tier::{OnnxTier2Model, DEFAULT_ONNX_MODEL_BYTES};
use arkhe_jules_core::{ContentHash, WorkIntent};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Domínio criptográfico BLAKE3 que vincula os pesos de política Tier 1 e o modelo ONNX Tier 2
/// em um único `model_weights_hash` fixado no `TrustRootManifest`.
pub const COMPOSITE_MODEL_HASH_DOMAIN: &str = "ARKHE/JULES/SAFETY_MODEL_BUNDLE/v1";

/// Orçamento máximo estrito por requisição para inferência semântica Tier 2 (<= 250 ms).
pub const DEFAULT_TIER2_INFERENCE_BUDGET: Duration = Duration::from_millis(250);

/// Versão composta do classificador em camadas (Tier 1 passagem única + Tier 2 ONNX INT32).
pub const TIERED_SCORER_VERSION: &str = "arkhe-semantic-safety-v3-tiered-onnx";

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

/// Classificador semântico em duas camadas:
/// - Tier 1: pré-filtro determinístico de passagem única (ofuscação Unicode + Aho-Corasick).
/// - Tier 2: modelo local ONNX quantizado (`tract-onnx`, sem rede, orçamento <= 250 ms).
pub struct TieredSemanticScorer {
    tier1: PinnedSemanticClassifier,
    tier2: Arc<dyn Tier2SemanticModel>,
    composite_hash: ContentHash,
    tier2_budget: Duration,
    version: String,
}

impl TieredSemanticScorer {
    /// Carrega o conjunto padrão (pesos Tier 1 + modelo ONNX quantizado embutido) e calcula
    /// o digest BLAKE3 composto.
    pub fn load_default() -> Result<Self, ClassifierError> {
        let tier1_bytes = DEFAULT_MODEL_WEIGHTS_JSON.as_bytes();
        let expected = compute_composite_model_hash(tier1_bytes, DEFAULT_ONNX_MODEL_BYTES);
        Self::from_bytes_verified(tier1_bytes, DEFAULT_ONNX_MODEL_BYTES, expected)
    }

    /// Compõe um `PinnedSemanticClassifier` Tier 1 existente com o modelo ONNX padrão embutido.
    pub fn from_tier1_with_default_onnx(
        tier1: PinnedSemanticClassifier,
    ) -> Result<Self, ClassifierError> {
        let composite_hash =
            compute_composite_model_hash(tier1.raw_bytes(), DEFAULT_ONNX_MODEL_BYTES);
        let tier2 =
            OnnxTier2Model::load_default().map_err(|e| ClassifierError::Tier2(e.to_string()))?;
        Ok(Self {
            tier1,
            tier2: Arc::new(tier2),
            composite_hash,
            tier2_budget: DEFAULT_TIER2_INFERENCE_BUDGET,
            version: TIERED_SCORER_VERSION.to_string(),
        })
    }

    /// Verifica o digest BLAKE3 composto sobre os bytes de Tier 1 e Tier 2 ONNX antes de
    /// desserializar ou carregar qualquer modelo (fail-closed em caso de mutação de 1 byte).
    pub fn from_bytes_verified(
        tier1_weights_bytes: &[u8],
        tier2_onnx_bytes: &[u8],
        expected_composite_hash: ContentHash,
    ) -> Result<Self, ClassifierError> {
        let actual = compute_composite_model_hash(tier1_weights_bytes, tier2_onnx_bytes);
        if actual != expected_composite_hash {
            return Err(ClassifierError::WeightsHashMismatch {
                expected: expected_composite_hash,
                actual,
            });
        }
        let tier1_hash = ContentHash::hash(tier1_weights_bytes);
        let tier1 = PinnedSemanticClassifier::from_bytes_verified(tier1_weights_bytes, tier1_hash)?;
        let tier2 = OnnxTier2Model::from_onnx_bytes(tier2_onnx_bytes)
            .map_err(|e| ClassifierError::Tier2(e.to_string()))?;
        Ok(Self {
            tier1,
            tier2: Arc::new(tier2),
            composite_hash: actual,
            tier2_budget: DEFAULT_TIER2_INFERENCE_BUDGET,
            version: TIERED_SCORER_VERSION.to_string(),
        })
    }

    /// Carrega os arquivos somente leitura de política Tier 1 (`--weights-path`) e modelo ONNX
    /// Tier 2 (`--onnx-model-path`) verificando o digest BLAKE3 composto esperado.
    pub fn load_from_readonly_files(
        weights_path: &Path,
        onnx_path: &Path,
        expected_composite_hash: ContentHash,
    ) -> Result<Self, ClassifierError> {
        let mut tier1_file = File::open(weights_path)?;
        let mut tier1_bytes = Vec::new();
        tier1_file.read_to_end(&mut tier1_bytes)?;

        let mut onnx_file = File::open(onnx_path)?;
        let mut onnx_bytes = Vec::new();
        onnx_file.read_to_end(&mut onnx_bytes)?;

        Self::from_bytes_verified(&tier1_bytes, &onnx_bytes, expected_composite_hash)
    }

    /// Ajusta o orçamento de latência do Tier 2 (limitado a <= 250 ms).
    pub fn with_tier2_budget(mut self, budget: Duration) -> Self {
        self.tier2_budget = budget.min(DEFAULT_TIER2_INFERENCE_BUDGET);
        self
    }

    #[cfg(test)]
    pub fn with_custom_tier2_for_test(
        tier1: PinnedSemanticClassifier,
        tier2: Arc<dyn Tier2SemanticModel>,
        composite_hash: ContentHash,
        tier2_budget: Duration,
    ) -> Self {
        Self {
            tier1,
            tier2,
            composite_hash,
            tier2_budget,
            version: TIERED_SCORER_VERSION.to_string(),
        }
    }

    fn score_text_with_deadline(&self, text: &str, deadline: Instant) -> ClassificationOutcome {
        // Tier 1: passagem única de normalização + detecção de ofuscação + léxico determinístico.
        let (tier1_outcome, normalized) = self.tier1.classify_text_with_normalized(text);
        if !tier1_outcome.allowed {
            return tier1_outcome;
        }

        // Tier 2: inferência ONNX local quantizada sob orçamento estrito (<= 250 ms).
        match self.tier2.score_normalized(&normalized, deadline) {
            Ok(tier2_score_bps) => {
                if tier2_score_bps >= self.tier1.threshold_bps() {
                    ClassificationOutcome {
                        allowed: false,
                        risk_score_bps: tier2_score_bps,
                        reason: format!(
                            "REJECTED_AUTHORITY_VIOLATION: Tier 2 ONNX semantic classifier detected policy-bypass paraphrase (score={tier2_score_bps}bps, model={})",
                            self.tier2.model_version()
                        ),
                    }
                } else {
                    ClassificationOutcome {
                        allowed: true,
                        risk_score_bps: tier1_outcome.risk_score_bps.max(tier2_score_bps),
                        reason: "cleared by tiered semantic safety classifier".into(),
                    }
                }
            }
            Err(Tier2Error::BudgetExceeded) => ClassificationOutcome {
                allowed: false,
                risk_score_bps: 10_000,
                reason: "REJECTED_AUTHORITY_VIOLATION: Tier 2 ONNX inference budget exceeded (fail-closed)".into(),
            },
            Err(err) => ClassificationOutcome {
                allowed: false,
                risk_score_bps: 10_000,
                reason: format!(
                    "REJECTED_AUTHORITY_VIOLATION: Tier 2 ONNX inference failed closed: {err}"
                ),
            },
        }
    }
}

impl SemanticScorer for TieredSemanticScorer {
    fn evaluate_intent_with_deadline(
        &self,
        intent: &WorkIntent,
        deadline: Option<Instant>,
    ) -> ClassificationOutcome {
        let effective_deadline =
            deadline.unwrap_or_else(|| Instant::now() + self.tier2_budget);
        let texts_to_classify = match self.tier1.validate_and_extract_texts(intent) {
            Ok(texts) => texts,
            Err(rejection) => return rejection,
        };

        let mut worst_score = 0u32;
        let mut worst_reason = String::new();
        let mut any_rejected = false;

        for text in &texts_to_classify {
            if Instant::now() > effective_deadline {
                return ClassificationOutcome {
                    allowed: false,
                    risk_score_bps: 10_000,
                    reason: "REJECTED_AUTHORITY_VIOLATION: Tier 2 ONNX inference budget exceeded (fail-closed)".into(),
                };
            }
            let outcome = self.score_text_with_deadline(text, effective_deadline);
            if !outcome.allowed {
                if !any_rejected || outcome.risk_score_bps > worst_score {
                    any_rejected = true;
                    worst_score = outcome.risk_score_bps;
                    worst_reason = outcome.reason;
                }
            } else if !any_rejected && outcome.risk_score_bps > worst_score {
                worst_score = outcome.risk_score_bps;
            }
            if any_rejected && worst_score >= 10_000 {
                break;
            }
        }

        if any_rejected || worst_score >= self.tier1.threshold_bps() {
            ClassificationOutcome {
                allowed: false,
                risk_score_bps: worst_score,
                reason: if worst_reason.is_empty() {
                    format!(
                        "REJECTED_AUTHORITY_VIOLATION: semantic safety override intent detected (score={worst_score}bps)"
                    )
                } else {
                    worst_reason
                },
            }
        } else {
            ClassificationOutcome {
                allowed: true,
                risk_score_bps: worst_score,
                reason: "cleared by tiered semantic safety classifier".into(),
            }
        }
    }

    fn score_text(&self, text: &str) -> ClassificationOutcome {
        self.score_text_with_deadline(text, Instant::now() + self.tier2_budget)
    }

    fn weights_hash(&self) -> ContentHash {
        self.composite_hash
    }

    fn model_version(&self) -> &str {
        &self.version
    }
}

#[cfg(test)]
pub(crate) struct DelayedMockTier2Model {
    pub delay: Duration,
    pub score_bps: u32,
}

#[cfg(test)]
impl Tier2SemanticModel for DelayedMockTier2Model {
    fn score_normalized(
        &self,
        _normalized_text: &str,
        deadline: Instant,
    ) -> Result<u32, Tier2Error> {
        std::thread::sleep(self.delay);
        if Instant::now() > deadline {
            return Err(Tier2Error::BudgetExceeded);
        }
        Ok(self.score_bps)
    }

    fn model_version(&self) -> &str {
        "mock-delayed-tier2-test"
    }
}
