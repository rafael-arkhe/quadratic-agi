//! Verificação de artefactos e assinaturas.

pub mod eval;
pub mod gguf;

pub use eval::{AgentCoverage, CompositionResult, EvalVerdict};
pub use gguf::GgufAttestation;
