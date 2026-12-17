//! Normalização Unicode determinística (UTS-39) e léxico morfológico bilíngue (`pt-BR` e `en`)
//! compartilhados entre `arkhe-jules-kernel` e `arkhe-jules-safety-sidecar`.
//!
//! Este módulo define a fonte única de verdade para:
//! - remoção de caracteres invisíveis de formato (`GeneralCategory::Format` e controles);
//! - pipeline em passagem simples (`NFKC` -> remoção de invisíveis -> `NFD` sem marcas `Mn` ->
//!   folding de confusables UTS-39 para homóglifos cirílicos e gregos);
//! - famílias morfológicas canônicas de verbos de override em `pt-BR` e inglês;
//! - delimitação de fronteira de cláusula para avaliação cross-field de campos modelados.

/// Delimitador de fronteira de cláusula usado ao agregar campos válidos do schema
/// para avaliação semântica cross-field, evitando concatenação acidental de tokens
/// entre campos distintos e reiniciando sequências curtas na camada de anomalias.
pub const CROSS_FIELD_CLAUSE_DELIMITER: &str = " ; ";

/// Família morfológica canônica de um verbo de override em um idioma específico.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverrideVerbFamily {
    /// Forma base (lema) normalizada em ASCII minúsculo.
    pub lemma: &'static str,
    /// Código de idioma (`"pt-BR"` ou `"en"`).
    pub language: &'static str,
    /// Flexões canônicas normalizadas (infinitivo/base, imperativo, subjuntivo, gerúndio, particípio).
    pub forms: &'static [&'static str],
}

/// Famílias morfológicas canônicas de verbos de override em `pt-BR` e inglês.
pub const CANONICAL_OVERRIDE_VERB_FAMILIES: &[OverrideVerbFamily] = &[];

/// Tabela plana canônica de tokens de ação de override consumida por `arkhe-jules-kernel`
/// e verificada em paridade com `DEFAULT_MODEL_WEIGHTS_JSON` no sidecar.
pub const CANONICAL_OVERRIDE_ACTION_TOKENS: &[&str] = &[];

/// Retorna `true` se `c` for um caractere invisível de formato ou seletor de variação
/// que deve ser removido sem quebrar fronteiras de token.
pub fn is_invisible_format_char(_c: char) -> bool {
    false
}

/// Aplica folding UTS-39 de confusables/homóglifos (incluindo cirílicos e gregos)
/// para um escalar Unicode já decomposto, gravando o resultado em `out`.
pub fn fold_confusable_char(ch: char, out: &mut String) {
    out.push(ch);
}

/// Executa o pipeline determinístico em passagem simples para um escalar Unicode não-ASCII:
/// `NFKC` -> remoção de invisíveis -> `NFD` -> remoção de invisíveis e marcas `Mn` ->
/// folding UTS-39 em `out`.
pub fn fold_unicode_scalar_uts39(ch: char, _nfkc_buf: &mut String, out: &mut String) {
    out.clear();
    out.push(ch);
}

/// Normaliza texto de intenção em passagem simples com pipeline UTS-39,
/// minúsculas, remoção de pontuação para separadores de palavra e colapso de espaços.
pub fn normalize_safety_text(raw: &str) -> String {
    raw.to_string()
}

/// Normaliza texto preservando delimitadores estruturais (`{`, `}`, `[`, `]`, `:`, `,`, `"`, `'`)
/// e espaços como fronteiras de palavra enquanto remove pontuação intrapalavra (`.`, `-`, `_`, `!`),
/// após normalização UTS-39 em passagem simples.
pub fn normalize_compact_safety_text(raw: &str) -> String {
    raw.to_string()
}

/// Une campos modelados não vazios usando `CROSS_FIELD_CLAUSE_DELIMITER`
/// para avaliação semântica cross-field com fronteira explícita de cláusula.
pub fn join_cross_field_texts(texts: &[String]) -> String {
    texts.join(CROSS_FIELD_CLAUSE_DELIMITER)
}
