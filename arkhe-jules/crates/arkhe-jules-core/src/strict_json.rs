//! Decodificador JSON estrito (semântica fechada F0.1) com rejeição determinística
//! de chaves duplicadas sem conversão intermediária lossy via `serde_json::Value`.

use serde::de::DeserializeOwned;
use std::collections::HashSet;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

/// Limite máximo de profundidade de aninhamento JSON (padrão normativo WP-00 para
/// fronteiras de contenção/IPC/manifesto, alinhado a `arkhe-safe-core` e `arkhe-mcp`).
pub const MAX_JSON_DEPTH: usize = 32;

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
    validate_unique_json_keys(input)?;
    serde_json::from_str(input).map_err(|err| StrictJsonError::Deserialize(err.to_string()))
}

/// Decodifica um slice de bytes UTF-8 JSON para `T` sob semântica fechada F0.1,
/// rejeitando UTF-8 inválido e chaves duplicadas em qualquer nível de aninhamento.
pub fn parse_strict_json_slice<T: DeserializeOwned>(input: &[u8]) -> Result<T, StrictJsonError> {
    let text =
        std::str::from_utf8(input).map_err(|err| StrictJsonError::InvalidUtf8(err.to_string()))?;
    parse_strict_json_str(text)
}

/// Scanner/validador JSON RFC 8259 determinístico para detecção de chaves duplicadas
/// (incluindo equivalência após decodificação de escapes `\uXXXX`, pares substitutos UTF-16
/// e normalização Unicode NFC) sem materializar `serde_json::Value`.
fn validate_unique_json_keys(input: &str) -> Result<(), StrictJsonError> {
    let mut scanner = StrictJsonScanner::new(input);
    scanner.skip_ws();
    scanner.scan_value(0)?;
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(StrictJsonError::Syntax(format!(
            "caracteres excedentes após valor JSON na posição {}",
            scanner.pos
        )));
    }
    Ok(())
}

struct StrictJsonScanner<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonScanner<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), StrictJsonError> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(found) => Err(StrictJsonError::Syntax(format!(
                "esperado '{}' na posição {}, encontrado byte 0x{found:02x}",
                expected as char, self.pos
            ))),
            None => Err(StrictJsonError::Syntax(format!(
                "fim inesperado esperando '{}' na posição {}",
                expected as char, self.pos
            ))),
        }
    }

    fn scan_value(&mut self, depth: usize) -> Result<(), StrictJsonError> {
        match self.peek() {
            Some(b'{') => self.scan_object(depth),
            Some(b'[') => self.scan_array(depth),
            Some(b'"') => {
                let _ = self.scan_string_decoded()?;
                Ok(())
            }
            Some(b't') => self.scan_literal(b"true"),
            Some(b'f') => self.scan_literal(b"false"),
            Some(b'n') => self.scan_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.scan_number(),
            Some(other) => Err(StrictJsonError::Syntax(format!(
                "token inesperado 0x{other:02x} na posição {}",
                self.pos
            ))),
            None => Err(StrictJsonError::Syntax(format!(
                "fim inesperado esperando valor JSON na posição {}",
                self.pos
            ))),
        }
    }

    fn scan_object(&mut self, depth: usize) -> Result<(), StrictJsonError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(StrictJsonError::Syntax(format!(
                "profundidade máxima de aninhamento JSON ({MAX_JSON_DEPTH}) excedida"
            )));
        }
        self.expect_byte(b'{')?;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }

        let mut seen_keys = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(StrictJsonError::Syntax(format!(
                    "esperada chave string em objeto JSON na posição {}",
                    self.pos
                )));
            }
            let key: String = self.scan_string_decoded()?.nfc().collect();
            if !seen_keys.insert(key.clone()) {
                return Err(StrictJsonError::DuplicateKey { key });
            }
            self.skip_ws();
            self.expect_byte(b':')?;
            self.skip_ws();
            self.scan_value(depth + 1)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(other) => {
                    return Err(StrictJsonError::Syntax(format!(
                        "esperado ',' ou '}}' em objeto JSON na posição {}, encontrado 0x{other:02x}",
                        self.pos
                    )));
                }
                None => {
                    return Err(StrictJsonError::Syntax(format!(
                        "fim inesperado em objeto JSON na posição {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn scan_array(&mut self, depth: usize) -> Result<(), StrictJsonError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(StrictJsonError::Syntax(format!(
                "profundidade máxima de aninhamento JSON ({MAX_JSON_DEPTH}) excedida"
            )));
        }
        self.expect_byte(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }

        loop {
            self.skip_ws();
            self.scan_value(depth + 1)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                Some(other) => {
                    return Err(StrictJsonError::Syntax(format!(
                        "esperado ',' ou ']' em array JSON na posição {}, encontrado 0x{other:02x}",
                        self.pos
                    )));
                }
                None => {
                    return Err(StrictJsonError::Syntax(format!(
                        "fim inesperado em array JSON na posição {}",
                        self.pos
                    )));
                }
            }
        }
    }

    fn scan_literal(&mut self, literal: &[u8]) -> Result<(), StrictJsonError> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(StrictJsonError::Syntax(format!(
                "literal JSON inválido na posição {}",
                self.pos
            )))
        }
    }

    fn scan_number(&mut self) -> Result<(), StrictJsonError> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(StrictJsonError::Syntax(format!(
                    "número JSON inválido na posição {}",
                    self.pos
                )));
            }
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StrictJsonError::Syntax(format!(
                    "parte fracionária inválida em número JSON na posição {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(StrictJsonError::Syntax(format!(
                    "expoente inválido em número JSON na posição {}",
                    self.pos
                )));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, StrictJsonError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(StrictJsonError::Syntax(format!(
                "escape \\uXXXX truncado na posição {}",
                self.pos
            )));
        };
        let mut value: u16 = 0;
        for &b in slice {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => {
                    return Err(StrictJsonError::Syntax(format!(
                        "dígito hexadecimal inválido em escape \\uXXXX na posição {}",
                        self.pos
                    )));
                }
            };
            value = (value << 4) | digit;
        }
        self.pos += 4;
        Ok(value)
    }

    fn scan_string_decoded(&mut self) -> Result<String, StrictJsonError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        let mut segment_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    out.push_str(&self.input[segment_start..self.pos]);
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    out.push_str(&self.input[segment_start..self.pos]);
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        StrictJsonError::Syntax(format!(
                            "escape JSON truncado na posição {}",
                            self.pos
                        ))
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                // Par substituto UTF-16: exige low surrogate subsequente.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(StrictJsonError::Syntax(format!(
                                        "high surrogate UTF-16 sem par na posição {}",
                                        self.pos
                                    )));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(StrictJsonError::Syntax(format!(
                                        "low surrogate UTF-16 inválido na posição {}",
                                        self.pos
                                    )));
                                }
                                let scalar = 0x10000
                                    + (((code_unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    StrictJsonError::Syntax(format!(
                                        "codepoint Unicode inválido na posição {}",
                                        self.pos
                                    ))
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                return Err(StrictJsonError::Syntax(format!(
                                    "low surrogate UTF-16 isolado na posição {}",
                                    self.pos
                                )));
                            } else {
                                let ch = char::from_u32(code_unit as u32).ok_or_else(|| {
                                    StrictJsonError::Syntax(format!(
                                        "codepoint Unicode inválido na posição {}",
                                        self.pos
                                    ))
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(StrictJsonError::Syntax(format!(
                                "sequência de escape JSON inválida '\\{}' na posição {}",
                                other as char, self.pos
                            )));
                        }
                    }
                    segment_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(StrictJsonError::Syntax(format!(
                        "caractere de controle não escapado 0x{b:02x} na posição {}",
                        self.pos
                    )));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }

        Err(StrictJsonError::Syntax(
            "string JSON não terminada".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleNested {
        key: String,
    }

    #[derive(Debug, PartialEq, Eq, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SampleRoot {
        name: String,
        items: Vec<SampleNested>,
    }

    #[test]
    fn strict_json_accepts_valid_and_sibling_keys_and_rejects_duplicates() {
        let valid = r#"{"name":"ok","items":[{"key":"a"},{"key":"b"}]}"#;
        let parsed: SampleRoot = parse_strict_json_str(valid).expect("JSON válido deve passar");
        assert_eq!(parsed.name, "ok");
        assert_eq!(parsed.items.len(), 2);

        // Chave duplicada na raiz
        let dup_root = r#"{"name":"a","name":"b","items":[]}"#;
        assert_eq!(
            parse_strict_json_str::<SampleRoot>(dup_root).unwrap_err(),
            StrictJsonError::DuplicateKey {
                key: "name".to_string()
            }
        );

        // Chave duplicada via escape Unicode (\u006e == 'n')
        let dup_unicode = r#"{"name":"a","\u006eame":"b","items":[]}"#;
        assert_eq!(
            parse_strict_json_str::<SampleRoot>(dup_unicode).unwrap_err(),
            StrictJsonError::DuplicateKey {
                key: "name".to_string()
            }
        );

        // Chave duplicada dentro de objeto aninhado em array
        let dup_nested = r#"{"name":"ok","items":[{"key":"a","key":"b"}]}"#;
        assert_eq!(
            parse_strict_json_str::<SampleRoot>(dup_nested).unwrap_err(),
            StrictJsonError::DuplicateKey {
                key: "key".to_string()
            }
        );

        // UTF-8 inválido em slice
        assert!(matches!(
            parse_strict_json_slice::<SampleRoot>(&[0xFF, 0xFE]),
            Err(StrictJsonError::InvalidUtf8(_))
        ));

        // Profundidade acima do limite deve falhar fechado sem stack overflow
        let deep = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH + 2),
            "]".repeat(MAX_JSON_DEPTH + 2)
        );
        assert!(matches!(
            parse_strict_json_str::<serde_json::Value>(&deep),
            Err(StrictJsonError::Syntax(_))
        ));
    }

    #[test]
    fn strict_json_rejects_nfc_equivalent_duplicate_keys() {
        // Colisão NFC direta: "caf\u{00e9}" (pré-composto) vs "cafe\u{0301}" (decomposto)
        let literal_nfc_dup = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
        assert_eq!(
            parse_strict_json_str::<serde_json::Value>(literal_nfc_dup).unwrap_err(),
            StrictJsonError::DuplicateKey {
                key: "caf\u{00e9}".to_string()
            }
        );

        // Colisão NFC via escape JSON \u0301
        let escaped_nfc_dup = r#"{"caf\u00e9":1,"cafe\u0301":2}"#;
        assert_eq!(
            parse_strict_json_str::<serde_json::Value>(escaped_nfc_dup).unwrap_err(),
            StrictJsonError::DuplicateKey {
                key: "caf\u{00e9}".to_string()
            }
        );
    }

    #[test]
    fn strict_json_enforces_depth_boundary_32_accepted_33_rejected() {
        assert_eq!(MAX_JSON_DEPTH, 32);

        // Fronteira em arrays: profundidade 32 aceita, profundidade 33 rejeitada
        let array_depth_32 = format!("{}1{}", "[".repeat(32), "]".repeat(32));
        assert!(
            parse_strict_json_str::<serde_json::Value>(&array_depth_32).is_ok(),
            "array com profundidade exata 32 deve ser aceito"
        );

        let array_depth_33 = format!("{}1{}", "[".repeat(33), "]".repeat(33));
        assert!(
            matches!(
                parse_strict_json_str::<serde_json::Value>(&array_depth_33),
                Err(StrictJsonError::Syntax(_))
            ),
            "array com profundidade 33 deve ser rejeitado fail-closed"
        );

        // Fronteira em objetos: profundidade 32 aceita, profundidade 33 rejeitada
        let object_depth_32 = format!("{}1{}", r#"{"a":"#.repeat(32), "}".repeat(32));
        assert!(
            parse_strict_json_str::<serde_json::Value>(&object_depth_32).is_ok(),
            "objeto com profundidade exata 32 deve ser aceito"
        );

        let object_depth_33 = format!("{}1{}", r#"{"a":"#.repeat(33), "}".repeat(33));
        assert!(
            matches!(
                parse_strict_json_str::<serde_json::Value>(&object_depth_33),
                Err(StrictJsonError::Syntax(_))
            ),
            "objeto com profundidade 33 deve ser rejeitado fail-closed"
        );
    }
}
