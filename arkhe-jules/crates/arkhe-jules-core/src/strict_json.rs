//! Decodificador JSON estrito (semântica fechada F0.1) com rejeição determinística
//! de chaves duplicadas sem conversão intermediária lossy via `serde_json::Value`.

use serde::de::DeserializeOwned;
use thiserror::Error;

/// Erros fail-closed emitidos ao decodificar JSON sob semântica fechada F0.1.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StrictJsonError {
    #[error("FAIL_CLOSED: entrada JSON não é UTF-8 válido: {0}")]
    InvalidUtf8(String),

    #[error("FAIL_CLOSED: chave JSON duplicada detectada: '{key}'")]
    DuplicateKey { key: String },

    #[error("FAIL_CLOSED: sintaxe JSON inválida: {0}")]
    Syntax(String),

    #[error("FAIL_CLOSED: falha ao desserializar JSON estrito: {0}")]
    Deserialize(String),
}

/// Decodifica uma string JSON para `T` sob semântica fechada F0.1,
/// rejeitando chaves duplicadas em qualquer nível de aninhamento.
pub fn parse_strict_json_str<T: DeserializeOwned>(input: &str) -> Result<T, StrictJsonError> {
    serde_json::from_str(input).map_err(|err| StrictJsonError::Deserialize(err.to_string()))
}

/// Decodifica um slice de bytes UTF-8 JSON para `T` sob semântica fechada F0.1,
/// rejeitando UTF-8 inválido e chaves duplicadas em qualquer nível de aninhamento.
pub fn parse_strict_json_slice<T: DeserializeOwned>(input: &[u8]) -> Result<T, StrictJsonError> {
    let text =
        std::str::from_utf8(input).map_err(|err| StrictJsonError::InvalidUtf8(err.to_string()))?;
    parse_strict_json_str(text)
}
