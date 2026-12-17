use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Instant;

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
}

impl NormalizedStream {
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

    /// Constrói o fluxo normalizado em passagem única (implementado no Commit 2).
    pub fn from_raw_with_deadline(
        _input: &str,
        _deadline: Option<Instant>,
    ) -> Result<Self, EvaluationBudgetExceeded> {
        Ok(Self::default())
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

/// Versão pré-compilada da AST de política usando autômatos Aho-Corasick determinísticos.
#[derive(Debug, Clone)]
pub struct CompiledPolicyAst {
    pub(crate) _schema: PolicyAstSchema,
    pub(crate) _phrase_matcher: AhoCorasick,
}

impl CompiledPolicyAst {
    pub fn compile(schema: PolicyAstSchema) -> Result<Self, aho_corasick::BuildError> {
        let matcher = AhoCorasick::new::<_, &str>(std::iter::empty())?;
        Ok(Self {
            _schema: schema,
            _phrase_matcher: matcher,
        })
    }

    pub fn is_empty(&self) -> bool {
        self._schema.rules.is_empty()
    }
}
