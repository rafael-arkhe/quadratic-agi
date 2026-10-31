//! Verificação de artefactos e assinaturas.

pub mod gguf;
pub mod eval;

pub use gguf::GgufAttestation;
pub use eval::{EvalVerdict, AgentCoverage, CompositionResult};
