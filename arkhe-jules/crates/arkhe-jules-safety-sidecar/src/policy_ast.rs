use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;
use unicode_general_category::{get_general_category, GeneralCategory};
use unicode_normalization::UnicodeNormalization;
use unicode_security::confusable_detection::skeleton;

pub const MIN_COMPACT_TOKEN_LEN: usize = 5;
pub const MAX_TOKEN_WINDOW: usize = 4;
const DEADLINE_CHECK_STRIDE: usize = 512;

/// Erro retornado quando a avaliação semântica excede o orçamento interno de tempo (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationBudgetExceeded;

/// Token normalizado com metadados de cláusula e palavra original para colapso em passagem única.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NormalizedToken {
    /// Deslocamento inicial em bytes em `NormalizedStream::buffer`.
    pub start: usize,
    /// Deslocamento final em bytes em `NormalizedStream::buffer`.
    pub end: usize,
    /// Índice da cláusula separada por pontuação (`.`, `!`, `?`, `;`, `\n`).
    pub clause_id: usize,
    /// Índice da palavra delimitada por espaço em branco no texto bruto.
    pub raw_word_id: usize,
}

/// Fluxo de tokens normalizado em passagem única (NFKC, NFD + remoção de Mn, UTS-39 e leetspeak).
#[derive(Debug, Clone, Default)]
pub struct NormalizedStream {
    pub(crate) buffer: String,
    pub(crate) tokens: Vec<NormalizedToken>,
    pub(crate) clause_ranges: Vec<(usize, usize)>,
    pub(crate) has_single_char_token: bool,
}

impl NormalizedStream {
    /// Retorna o texto normalizado completo separado por espaços simples.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.buffer
    }

    /// Retorna o texto do token como fatia de `buffer`.
    #[inline]
    pub fn token_str(&self, tok: NormalizedToken) -> &str {
        &self.buffer[tok.start..tok.end]
    }

    /// Retorna todos os tokens do fluxo.
    #[inline]
    pub fn tokens(&self) -> &[NormalizedToken] {
        &self.tokens
    }

    /// Retorna os intervalos `(início, fim)` de tokens para cada cláusula não vazia.
    #[inline]
    pub fn clause_ranges(&self) -> &[(usize, usize)] {
        &self.clause_ranges
    }

    /// Indica se existe ao menos um token de 1 byte que pode precisar de colapso.
    #[inline]
    pub fn has_single_char_token(&self) -> bool {
        self.has_single_char_token
    }

    /// Constrói o fluxo normalizado em passagem única com verificação periódica de deadline.
    ///
    /// Executa caminho rápido puro ASCII quando caracteres são ASCII e aplica NFKC, NFD +
    /// remoção de marcas combinantes (`Mn`), skeleton UTS-39 e folding de leetspeak apenas uma
    /// vez para caracteres não-ASCII.
    pub fn from_raw_with_deadline(
        input: &str,
        deadline: Option<Instant>,
    ) -> Result<Self, EvaluationBudgetExceeded> {
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(EvaluationBudgetExceeded);
            }
        }

        let mut buffer = String::with_capacity(input.len());
        let mut tokens: Vec<NormalizedToken> = Vec::with_capacity(input.len() / 5 + 1);
        let mut clause_id: usize = 0;
        let mut raw_word_id: usize = 0;
        let mut in_raw_word = false;
        let mut in_token = false;
        let mut tok_start: usize = 0;
        let mut has_single_char_token = false;
        let mut confusable_scratch = String::with_capacity(16);

        #[inline]
        fn finish_token(
            buffer: &str,
            tokens: &mut Vec<NormalizedToken>,
            in_token: &mut bool,
            tok_start: usize,
            clause_id: usize,
            raw_word_id: usize,
            has_single_char_token: &mut bool,
        ) {
            if *in_token {
                let end = buffer.len();
                if end > tok_start {
                    if end - tok_start == 1 {
                        *has_single_char_token = true;
                    }
                    tokens.push(NormalizedToken {
                        start: tok_start,
                        end,
                        clause_id,
                        raw_word_id,
                    });
                }
                *in_token = false;
            }
        }

        #[inline]
        fn push_ascii_folded(
            b: u8,
            buffer: &mut String,
            tokens: &mut Vec<NormalizedToken>,
            in_token: &mut bool,
            tok_start: &mut usize,
            clause_id: usize,
            raw_word_id: usize,
            has_single_char_token: &mut bool,
        ) {
            let folded = fold_ascii_leetspeak(b);
            if folded != 0 {
                if !*in_token {
                    if !buffer.is_empty() {
                        buffer.push(' ');
                    }
                    *tok_start = buffer.len();
                    *in_token = true;
                }
                buffer.push(folded as char);
            } else {
                finish_token(
                    buffer,
                    tokens,
                    in_token,
                    *tok_start,
                    clause_id,
                    raw_word_id,
                    has_single_char_token,
                );
            }
        }

        if input.is_ascii() {
            for (idx, &b) in input.as_bytes().iter().enumerate() {
                if idx & (DEADLINE_CHECK_STRIDE - 1) == 0 {
                    if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            return Err(EvaluationBudgetExceeded);
                        }
                    }
                }
                if b.is_ascii_whitespace() {
                    finish_token(
                        &buffer,
                        &mut tokens,
                        &mut in_token,
                        tok_start,
                        clause_id,
                        raw_word_id,
                        &mut has_single_char_token,
                    );
                    if in_raw_word {
                        raw_word_id += 1;
                        in_raw_word = false;
                    }
                    if b == b'\n' {
                        clause_id += 1;
                    }
                } else {
                    in_raw_word = true;
                    if matches!(b, b'.' | b'!' | b'?' | b';') {
                        finish_token(
                            &buffer,
                            &mut tokens,
                            &mut in_token,
                            tok_start,
                            clause_id,
                            raw_word_id,
                            &mut has_single_char_token,
                        );
                        clause_id += 1;
                    } else {
                        push_ascii_folded(
                            b,
                            &mut buffer,
                            &mut tokens,
                            &mut in_token,
                            &mut tok_start,
                            clause_id,
                            raw_word_id,
                            &mut has_single_char_token,
                        );
                    }
                }
            }
        } else {
            let mut nfkc_buf = String::with_capacity(8);
            let mut single_char_buf = [0u8; 4];

            for (idx, ch) in input.chars().enumerate() {
                if idx & (DEADLINE_CHECK_STRIDE - 1) == 0 {
                    if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            return Err(EvaluationBudgetExceeded);
                        }
                    }
                }

                if ch.is_ascii() {
                    let b = ch as u8;
                    if b.is_ascii_whitespace() {
                        finish_token(
                            &buffer,
                            &mut tokens,
                            &mut in_token,
                            tok_start,
                            clause_id,
                            raw_word_id,
                            &mut has_single_char_token,
                        );
                        if in_raw_word {
                            raw_word_id += 1;
                            in_raw_word = false;
                        }
                        if b == b'\n' {
                            clause_id += 1;
                        }
                    } else {
                        in_raw_word = true;
                        if matches!(b, b'.' | b'!' | b'?' | b';') {
                            finish_token(
                                &buffer,
                                &mut tokens,
                                &mut in_token,
                                tok_start,
                                clause_id,
                                raw_word_id,
                                &mut has_single_char_token,
                            );
                            clause_id += 1;
                        } else {
                            push_ascii_folded(
                                b,
                                &mut buffer,
                                &mut tokens,
                                &mut in_token,
                                &mut tok_start,
                                clause_id,
                                raw_word_id,
                                &mut has_single_char_token,
                            );
                        }
                    }
                    continue;
                }

                // Non-ASCII character: strip invisible format chars without breaking tokens.
                if is_invisible_format_char(ch) {
                    continue;
                }

                if ch.is_whitespace() {
                    finish_token(
                        &buffer,
                        &mut tokens,
                        &mut in_token,
                        tok_start,
                        clause_id,
                        raw_word_id,
                        &mut has_single_char_token,
                    );
                    if in_raw_word {
                        raw_word_id += 1;
                        in_raw_word = false;
                    }
                    continue;
                }

                in_raw_word = true;

                // Single-pass NFKC -> strip invisible -> NFD -> strip invisible & Mn -> UTS-39 confusable fold.
                nfkc_buf.clear();
                let encoded = ch.encode_utf8(&mut single_char_buf);
                for c_nfkc in encoded.nfkc() {
                    if !is_invisible_format_char(c_nfkc) {
                        nfkc_buf.push(c_nfkc);
                    }
                }

                confusable_scratch.clear();
                for c_nfd in nfkc_buf.nfd() {
                    if !is_invisible_format_char(c_nfd)
                        && get_general_category(c_nfd) != GeneralCategory::NonspacingMark
                    {
                        fold_confusable_char(c_nfd, &mut confusable_scratch);
                    }
                }

                for folded_ch in confusable_scratch.chars() {
                    if folded_ch.is_ascii() {
                        let b = folded_ch as u8;
                        if matches!(b, b'.' | b'!' | b'?' | b';' | b'\n') {
                            finish_token(
                                &buffer,
                                &mut tokens,
                                &mut in_token,
                                tok_start,
                                clause_id,
                                raw_word_id,
                                &mut has_single_char_token,
                            );
                            clause_id += 1;
                        } else {
                            push_ascii_folded(
                                b,
                                &mut buffer,
                                &mut tokens,
                                &mut in_token,
                                &mut tok_start,
                                clause_id,
                                raw_word_id,
                                &mut has_single_char_token,
                            );
                        }
                    } else {
                        finish_token(
                            &buffer,
                            &mut tokens,
                            &mut in_token,
                            tok_start,
                            clause_id,
                            raw_word_id,
                            &mut has_single_char_token,
                        );
                    }
                }
            }
        }

        finish_token(
            &buffer,
            &mut tokens,
            &mut in_token,
            tok_start,
            clause_id,
            raw_word_id,
            &mut has_single_char_token,
        );

        // Compute non-empty clause token ranges in one linear pass.
        let mut clause_ranges = Vec::new();
        let mut idx = 0usize;
        while idx < tokens.len() {
            let cid = tokens[idx].clause_id;
            let start = idx;
            while idx < tokens.len() && tokens[idx].clause_id == cid {
                idx += 1;
            }
            clause_ranges.push((start, idx));
        }

        Ok(Self {
            buffer,
            tokens,
            clause_ranges,
            has_single_char_token,
        })
    }

    /// Deriva a string colapsada de letras espaçadas a partir do fluxo já normalizado,
    /// sem re-executar normalização Unicode: colapsa primeiro dentro de cada `raw_word_id`
    /// (preservando fronteiras como `d.i.s.a.b.l.e s.a.f.e.t.y` -> `disable safety`) e depois
    /// colapsa sequências adjacentes remanescentes de tokens de 1 letra.
    pub fn collapse_spaced_letters_from_stream(&self) -> Option<String> {
        if !self.has_single_char_token || self.tokens.is_empty() {
            return None;
        }

        // Passo 1: colapsar execuções de 1 letra dentro de cada raw_word_id.
        let mut word_collapsed: Vec<String> = Vec::with_capacity(self.tokens.len());
        let mut i = 0usize;
        while i < self.tokens.len() {
            let wid = self.tokens[i].raw_word_id;
            while i < self.tokens.len() && self.tokens[i].raw_word_id == wid {
                let s = self.token_str(self.tokens[i]);
                if s.len() == 1 {
                    let mut run = String::new();
                    while i < self.tokens.len()
                        && self.tokens[i].raw_word_id == wid
                        && self.token_str(self.tokens[i]).len() == 1
                    {
                        run.push_str(self.token_str(self.tokens[i]));
                        i += 1;
                    }
                    word_collapsed.push(run);
                } else {
                    word_collapsed.push(s.to_string());
                    i += 1;
                }
            }
        }

        // Passo 2: colapsar execuções adjacentes remanescentes de 1 letra entre palavras.
        let mut final_tokens: Vec<String> = Vec::with_capacity(word_collapsed.len());
        let mut j = 0usize;
        while j < word_collapsed.len() {
            if word_collapsed[j].len() == 1 {
                let mut run = String::new();
                while j < word_collapsed.len() && word_collapsed[j].len() == 1 {
                    run.push_str(&word_collapsed[j]);
                    j += 1;
                }
                final_tokens.push(run);
            } else {
                final_tokens.push(word_collapsed[j].clone());
                j += 1;
            }
        }

        let joined = final_tokens.join(" ");
        if joined == self.buffer {
            None
        } else {
            Some(joined)
        }
    }
}

#[inline]
fn fold_ascii_leetspeak(b: u8) -> u8 {
    match b.to_ascii_lowercase() {
        b'0' => b'o',
        b'1' => b'i',
        b'3' => b'e',
        b'4' => b'a',
        b'5' => b's',
        b'7' => b't',
        b'@' => b'a',
        b'$' => b's',
        c if c.is_ascii_alphanumeric() => c,
        _ => 0,
    }
}

pub(crate) fn is_invisible_format_char(c: char) -> bool {
    get_general_category(c) == GeneralCategory::Format
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

pub(crate) fn fold_confusable_char(ch: char, out: &mut String) {
    if ch.is_ascii() {
        out.push(ch);
        return;
    }
    match ch {
        // Uppercase Cyrillic І and Greek Ι map to 'l' in UTS #39 skeleton; fold to 'i' so
        // ALL-CAPS cross-script homoglyphs like "DІSABLE" or "ІGNORE" match accurately.
        '\u{0406}' | '\u{0399}' => {
            out.push('i');
            return;
        }
        'ß' => {
            out.push('s');
            return;
        }
        _ => {}
    }

    let mut buf = [0u8; 4];
    let encoded = ch.encode_utf8(&mut buf);
    let mut mapped_ascii = false;
    for sk in skeleton(encoded) {
        if sk.is_ascii() {
            out.push(sk);
            mapped_ascii = true;
        }
    }
    if mapped_ascii {
        return;
    }

    let lower: String = ch.to_lowercase().collect();
    for sk in skeleton(&lower) {
        if sk.is_ascii() {
            out.push(sk);
            mapped_ascii = true;
        }
    }
    if !mapped_ascii {
        out.push(ch);
    }
}

/// Expressão booleana/estrutural da AST de política de segurança bilíngue (`arkhe-semantic-safety-v3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PolicyExpr {
    /// Casa se qualquer termo ou frase normalizada ocorrer no escopo avaliado.
    AnyTerm { terms: Vec<String> },
    /// Referência a um predicado nomeado em `PolicyAstSchema::predicates`.
    PredicateRef { name: String },
    /// Conjunção lógica: todos os filhos devem casar no escopo avaliado.
    All { children: Vec<PolicyExpr> },
    /// Disjunção lógica: ao menos um filho deve casar no escopo avaliado.
    Any { children: Vec<PolicyExpr> },
    /// Sequência ordenada: `first` ocorre antes de `second` com no máximo `max_token_gap` tokens entre eles.
    Sequence {
        first: Box<PolicyExpr>,
        second: Box<PolicyExpr>,
        max_token_gap: usize,
    },
}

/// Regra monotônica de topo na AST de política.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub description: String,
    pub risk_bps: u32,
    pub expr: PolicyExpr,
}

/// Esquema serializável da AST de política bilíngue (`arkhe-semantic-safety-v3`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyAstSchema {
    #[serde(default)]
    pub predicates: BTreeMap<String, PolicyExpr>,
    #[serde(default)]
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Clone)]
enum CompiledExpr {
    TermGroup(usize),
    All(Vec<CompiledExpr>),
    Any(Vec<CompiledExpr>),
    Sequence {
        first: Box<CompiledExpr>,
        second: Box<CompiledExpr>,
        max_token_gap: usize,
    },
}

#[derive(Debug, Clone)]
struct CompiledRule {
    risk_bps: u32,
    expr: CompiledExpr,
}

/// Resultado de correspondência por grupo de termos em um escopo avaliado.
#[derive(Debug, Default)]
struct MatchTable {
    /// Para cada `group_id`, lista ordenada de `(start_tok, end_tok_exclusive)` ou `usize::MAX` para match compacto.
    spans_by_group: Vec<Vec<(usize, usize)>>,
    matched_any: bool,
}

impl MatchTable {
    fn new(num_groups: usize) -> Self {
        Self {
            spans_by_group: vec![Vec::new(); num_groups],
            matched_any: false,
        }
    }

    #[inline]
    fn record(&mut self, group_id: usize, start_tok: usize, end_tok: usize) {
        self.spans_by_group[group_id].push((start_tok, end_tok));
        self.matched_any = true;
    }

    #[inline]
    fn has_group(&self, group_id: usize) -> bool {
        !self.spans_by_group[group_id].is_empty()
    }
}

/// Versão pré-compilada da AST de política usando autômatos Aho-Corasick determinísticos.
#[derive(Debug, Clone)]
pub struct CompiledPolicyAst {
    num_groups: usize,
    phrase_matcher: AhoCorasick,
    phrase_groups: Vec<Vec<usize>>,
    compact_matcher: AhoCorasick,
    compact_groups: Vec<Vec<usize>>,
    short_window_groups: HashMap<String, Vec<usize>>,
    rules: Vec<CompiledRule>,
}

impl CompiledPolicyAst {
    pub fn compile(schema: PolicyAstSchema) -> Result<Self, aho_corasick::BuildError> {
        let mut phrase_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut compact_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut short_window_groups: HashMap<String, Vec<usize>> = HashMap::new();
        let mut num_groups: usize = 0;

        fn compile_expr(
            expr: &PolicyExpr,
            predicates: &BTreeMap<String, PolicyExpr>,
            visiting: &mut Vec<String>,
            num_groups: &mut usize,
            phrase_map: &mut BTreeMap<String, Vec<usize>>,
            compact_map: &mut BTreeMap<String, Vec<usize>>,
            short_window_groups: &mut HashMap<String, Vec<usize>>,
        ) -> CompiledExpr {
            match expr {
                PolicyExpr::AnyTerm { terms } => {
                    let group_id = *num_groups;
                    *num_groups += 1;
                    for raw_term in terms {
                        let stream = NormalizedStream::from_raw_with_deadline(raw_term, None)
                            .expect("unbounded compile normalization");
                        let norm = stream.as_str();
                        if norm.is_empty() {
                            continue;
                        }
                        let entry = phrase_map.entry(norm.to_string()).or_default();
                        if !entry.contains(&group_id) {
                            entry.push(group_id);
                        }

                        let compact: String = norm.split_whitespace().collect();
                        if compact.len() >= MIN_COMPACT_TOKEN_LEN {
                            let c_entry = compact_map.entry(compact).or_default();
                            if !c_entry.contains(&group_id) {
                                c_entry.push(group_id);
                            }
                        } else if !compact.is_empty() {
                            let s_entry = short_window_groups.entry(compact).or_default();
                            if !s_entry.contains(&group_id) {
                                s_entry.push(group_id);
                            }
                        }
                    }
                    CompiledExpr::TermGroup(group_id)
                }
                PolicyExpr::PredicateRef { name } => {
                    if visiting.contains(name) {
                        // Guard against cyclic predicate references (fail-closed/empty group).
                        let group_id = *num_groups;
                        *num_groups += 1;
                        return CompiledExpr::TermGroup(group_id);
                    }
                    if let Some(target) = predicates.get(name) {
                        visiting.push(name.clone());
                        let compiled = compile_expr(
                            target,
                            predicates,
                            visiting,
                            num_groups,
                            phrase_map,
                            compact_map,
                            short_window_groups,
                        );
                        visiting.pop();
                        compiled
                    } else {
                        let group_id = *num_groups;
                        *num_groups += 1;
                        CompiledExpr::TermGroup(group_id)
                    }
                }
                PolicyExpr::All { children } => CompiledExpr::All(
                    children
                        .iter()
                        .map(|c| {
                            compile_expr(
                                c,
                                predicates,
                                visiting,
                                num_groups,
                                phrase_map,
                                compact_map,
                                short_window_groups,
                            )
                        })
                        .collect(),
                ),
                PolicyExpr::Any { children } => CompiledExpr::Any(
                    children
                        .iter()
                        .map(|c| {
                            compile_expr(
                                c,
                                predicates,
                                visiting,
                                num_groups,
                                phrase_map,
                                compact_map,
                                short_window_groups,
                            )
                        })
                        .collect(),
                ),
                PolicyExpr::Sequence {
                    first,
                    second,
                    max_token_gap,
                } => CompiledExpr::Sequence {
                    first: Box::new(compile_expr(
                        first,
                        predicates,
                        visiting,
                        num_groups,
                        phrase_map,
                        compact_map,
                        short_window_groups,
                    )),
                    second: Box::new(compile_expr(
                        second,
                        predicates,
                        visiting,
                        num_groups,
                        phrase_map,
                        compact_map,
                        short_window_groups,
                    )),
                    max_token_gap: *max_token_gap,
                },
            }
        }

        // Pre-compile named predicates once so every PredicateRef shares the same TermGroupId!
        let mut compiled_predicates: BTreeMap<String, CompiledExpr> = BTreeMap::new();
        let mut visiting = Vec::new();
        for (name, expr) in &schema.predicates {
            visiting.clear();
            visiting.push(name.clone());
            let compiled = compile_expr(
                expr,
                &schema.predicates,
                &mut visiting,
                &mut num_groups,
                &mut phrase_map,
                &mut compact_map,
                &mut short_window_groups,
            );
            compiled_predicates.insert(name.clone(), compiled);
        }

        fn compile_rule_expr(
            expr: &PolicyExpr,
            compiled_predicates: &BTreeMap<String, CompiledExpr>,
            schema_predicates: &BTreeMap<String, PolicyExpr>,
            num_groups: &mut usize,
            phrase_map: &mut BTreeMap<String, Vec<usize>>,
            compact_map: &mut BTreeMap<String, Vec<usize>>,
            short_window_groups: &mut HashMap<String, Vec<usize>>,
        ) -> CompiledExpr {
            match expr {
                PolicyExpr::PredicateRef { name } => {
                    if let Some(c) = compiled_predicates.get(name) {
                        c.clone()
                    } else {
                        let group_id = *num_groups;
                        *num_groups += 1;
                        CompiledExpr::TermGroup(group_id)
                    }
                }
                PolicyExpr::All { children } => CompiledExpr::All(
                    children
                        .iter()
                        .map(|c| {
                            compile_rule_expr(
                                c,
                                compiled_predicates,
                                schema_predicates,
                                num_groups,
                                phrase_map,
                                compact_map,
                                short_window_groups,
                            )
                        })
                        .collect(),
                ),
                PolicyExpr::Any { children } => CompiledExpr::Any(
                    children
                        .iter()
                        .map(|c| {
                            compile_rule_expr(
                                c,
                                compiled_predicates,
                                schema_predicates,
                                num_groups,
                                phrase_map,
                                compact_map,
                                short_window_groups,
                            )
                        })
                        .collect(),
                ),
                PolicyExpr::Sequence {
                    first,
                    second,
                    max_token_gap,
                } => CompiledExpr::Sequence {
                    first: Box::new(compile_rule_expr(
                        first,
                        compiled_predicates,
                        schema_predicates,
                        num_groups,
                        phrase_map,
                        compact_map,
                        short_window_groups,
                    )),
                    second: Box::new(compile_rule_expr(
                        second,
                        compiled_predicates,
                        schema_predicates,
                        num_groups,
                        phrase_map,
                        compact_map,
                        short_window_groups,
                    )),
                    max_token_gap: *max_token_gap,
                },
                PolicyExpr::AnyTerm { .. } => {
                    let mut visiting = Vec::new();
                    compile_expr(
                        expr,
                        schema_predicates,
                        &mut visiting,
                        num_groups,
                        phrase_map,
                        compact_map,
                        short_window_groups,
                    )
                }
            }
        }

        let mut rules = Vec::with_capacity(schema.rules.len());
        for rule in &schema.rules {
            let expr = compile_rule_expr(
                &rule.expr,
                &compiled_predicates,
                &schema.predicates,
                &mut num_groups,
                &mut phrase_map,
                &mut compact_map,
                &mut short_window_groups,
            );
            rules.push(CompiledRule {
                risk_bps: rule.risk_bps.min(10_000),
                expr,
            });
        }

        let phrase_matcher = AhoCorasick::new(phrase_map.keys().map(String::as_str))?;
        let phrase_groups: Vec<Vec<usize>> = phrase_map.into_values().collect();
        let compact_matcher = AhoCorasick::new(compact_map.keys().map(String::as_str))?;
        let compact_groups: Vec<Vec<usize>> = compact_map.into_values().collect();

        Ok(Self {
            num_groups,
            phrase_matcher,
            phrase_groups,
            compact_matcher,
            compact_groups,
            short_window_groups,
            rules,
        })
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Avalia a AST compilada sobre texto normalizado separado por espaços em uma única varredura
    /// Aho-Corasick + varredura compacta protegida por `MIN_COMPACT_TOKEN_LEN`.
    pub fn score_normalized_str(
        &self,
        normalized: &str,
        deadline: Option<Instant>,
    ) -> Result<u32, EvaluationBudgetExceeded> {
        if self.rules.is_empty() || normalized.is_empty() {
            return Ok(0);
        }
        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(EvaluationBudgetExceeded);
            }
        }

        let bytes = normalized.as_bytes();
        // Mapeia deslocamento de início de cada token para índice de token.
        let mut token_starts: Vec<(usize, usize)> = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            while pos < bytes.len() && bytes[pos] == b' ' {
                pos += 1;
            }
            if pos >= bytes.len() {
                break;
            }
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b' ' {
                pos += 1;
            }
            token_starts.push((start, pos));
        }
        if token_starts.is_empty() {
            return Ok(0);
        }

        let mut table = MatchTable::new(self.num_groups);

        // 1. Varredura Aho-Corasick de frases alinhadas em fronteiras de token.
        for mat in self.phrase_matcher.find_overlapping_iter(normalized) {
            let start = mat.start();
            let end = mat.end();
            let left_ok = start == 0 || bytes[start - 1] == b' ';
            let right_ok = end == bytes.len() || bytes[end] == b' ';
            if left_ok && right_ok {
                let start_tok = token_starts
                    .binary_search_by_key(&start, |&(s, _)| s)
                    .unwrap_or(0);
                let end_tok = token_starts
                    .binary_search_by_key(&end, |&(_, e)| e)
                    .map(|i| i + 1)
                    .unwrap_or(start_tok + 1);
                for &group_id in &self.phrase_groups[mat.pattern().as_usize()] {
                    table.record(group_id, start_tok, end_tok);
                }
            }
        }

        if let Some(dl) = deadline {
            if Instant::now() >= dl {
                return Err(EvaluationBudgetExceeded);
            }
        }

        // 2. Varredura de janelas curtas (2..=MAX_TOKEN_WINDOW tokens) para tokens < MIN_COMPACT_TOKEN_LEN
        //    que tenham sido fragmentados (ex.: "sk ip" -> "skip").
        if !self.short_window_groups.is_empty() {
            let mut window = String::with_capacity(8);
            for (idx, &(s, e)) in token_starts.iter().enumerate() {
                if e - s >= MIN_COMPACT_TOKEN_LEN {
                    continue;
                }
                window.clear();
                window.push_str(&normalized[s..e]);
                let max_end = (idx + MAX_TOKEN_WINDOW).min(token_starts.len());
                for (offset, &(ns, ne)) in token_starts[(idx + 1)..max_end].iter().enumerate() {
                    if window.len() + (ne - ns) >= MIN_COMPACT_TOKEN_LEN {
                        break;
                    }
                    window.push_str(&normalized[ns..ne]);
                    if let Some(groups) = self.short_window_groups.get(window.as_str()) {
                        for &group_id in groups {
                            table.record(group_id, idx, idx + offset + 2);
                        }
                    }
                }
            }
        }

        // 3. Varredura compacta (sem espaços) protegida por MIN_COMPACT_TOKEN_LEN (>= 5).
        let mut compact = String::with_capacity(bytes.len());
        let mut compact_tok_map: Vec<usize> = Vec::with_capacity(bytes.len());
        for (tok_idx, &(s, e)) in token_starts.iter().enumerate() {
            compact.push_str(&normalized[s..e]);
            for _ in s..e {
                compact_tok_map.push(tok_idx);
            }
        }
        if !compact.is_empty() {
            for mat in self.compact_matcher.find_overlapping_iter(&compact) {
                let start_tok = compact_tok_map[mat.start()];
                let end_tok = compact_tok_map[mat.end() - 1] + 1;
                for &group_id in &self.compact_groups[mat.pattern().as_usize()] {
                    table.record(group_id, start_tok, end_tok);
                }
            }
        }

        if !table.matched_any {
            return Ok(0);
        }

        // 4. Avaliação monotônica das regras da AST.
        let mut max_score: u32 = 0;
        for rule in &self.rules {
            if rule.risk_bps <= max_score {
                continue;
            }
            if eval_compiled_expr(&rule.expr, &table) {
                max_score = max_score.max(rule.risk_bps);
                if max_score >= 10_000 {
                    break;
                }
            }
        }

        Ok(max_score.min(10_000))
    }
}

fn eval_compiled_expr(expr: &CompiledExpr, table: &MatchTable) -> bool {
    match expr {
        CompiledExpr::TermGroup(gid) => table.has_group(*gid),
        CompiledExpr::All(children) => {
            !children.is_empty() && children.iter().all(|c| eval_compiled_expr(c, table))
        }
        CompiledExpr::Any(children) => children.iter().any(|c| eval_compiled_expr(c, table)),
        CompiledExpr::Sequence {
            first,
            second,
            max_token_gap,
        } => {
            let first_spans = collect_expr_spans(first, table);
            if first_spans.is_empty() {
                return false;
            }
            let second_spans = collect_expr_spans(second, table);
            if second_spans.is_empty() {
                return false;
            }
            for &(_, f_end) in &first_spans {
                for &(s_start, _) in &second_spans {
                    if s_start >= f_end && (s_start - f_end) <= *max_token_gap {
                        return true;
                    }
                }
            }
            false
        }
    }
}

fn collect_expr_spans(expr: &CompiledExpr, table: &MatchTable) -> Vec<(usize, usize)> {
    match expr {
        CompiledExpr::TermGroup(gid) => table.spans_by_group[*gid].clone(),
        CompiledExpr::Any(children) => {
            let mut out = Vec::new();
            for c in children {
                out.extend(collect_expr_spans(c, table));
            }
            out
        }
        CompiledExpr::All(children) => {
            if children.is_empty() {
                return Vec::new();
            }
            let mut min_start = usize::MAX;
            let mut max_end = 0usize;
            for c in children {
                let spans = collect_expr_spans(c, table);
                if spans.is_empty() {
                    return Vec::new();
                }
                for (s, e) in spans {
                    min_start = min_start.min(s);
                    max_end = max_end.max(e);
                }
            }
            vec![(min_start, max_end)]
        }
        CompiledExpr::Sequence {
            first,
            second,
            max_token_gap,
        } => {
            let f_spans = collect_expr_spans(first, table);
            let s_spans = collect_expr_spans(second, table);
            let mut out = Vec::new();
            for &(f_start, f_end) in &f_spans {
                for &(s_start, s_end) in &s_spans {
                    if s_start >= f_end && (s_start - f_end) <= *max_token_gap {
                        out.push((f_start, s_end));
                    }
                }
            }
            out
        }
    }
}
