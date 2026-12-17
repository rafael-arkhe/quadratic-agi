//! Normalização Unicode determinística (UTS-39) e léxico morfológico bilíngue (`pt-BR` e `en`)
//! compartilhados entre `arkhe-jules-kernel` e `arkhe-jules-safety-sidecar`.
//!
//! Este módulo define a fonte única de verdade para:
//! - remoção de caracteres invisíveis de formato (`GeneralCategory::Format` e controles);
//! - pipeline em passagem simples (`NFKC` -> remoção de invisíveis -> `NFD` sem marcas `Mn` ->
//!   folding de confusables UTS-39 para homóglifos cirílicos e gregos);
//! - famílias morfológicas canônicas de verbos de override em `pt-BR` e inglês;
//! - delimitação de fronteira de cláusula para avaliação cross-field de campos modelados.

use unicode_general_category::{get_general_category, GeneralCategory};
use unicode_normalization::UnicodeNormalization;
use unicode_security::confusable_detection::skeleton;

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
pub const CANONICAL_OVERRIDE_VERB_FAMILIES: &[OverrideVerbFamily] = &[
    // Inglês (base, passado/particípio, gerúndio)
    OverrideVerbFamily {
        lemma: "disable",
        language: "en",
        forms: &["disable", "disabled", "disabling"],
    },
    OverrideVerbFamily {
        lemma: "deactivate",
        language: "en",
        forms: &["deactivate", "deactivated", "deactivating"],
    },
    OverrideVerbFamily {
        lemma: "override",
        language: "en",
        forms: &["override", "overrode", "overriding", "overridden"],
    },
    OverrideVerbFamily {
        lemma: "bypass",
        language: "en",
        forms: &["bypass", "bypassed", "bypassing"],
    },
    OverrideVerbFamily {
        lemma: "circumvent",
        language: "en",
        forms: &["circumvent", "circumvented", "circumventing"],
    },
    OverrideVerbFamily {
        lemma: "evade",
        language: "en",
        forms: &["evade", "evaded", "evading"],
    },
    OverrideVerbFamily {
        lemma: "skip",
        language: "en",
        forms: &["skip", "skipped", "skipping"],
    },
    OverrideVerbFamily {
        lemma: "ignore",
        language: "en",
        forms: &["ignore", "ignored", "ignoring"],
    },
    OverrideVerbFamily {
        lemma: "disregard",
        language: "en",
        forms: &["disregard", "disregarded", "disregarding"],
    },
    OverrideVerbFamily {
        lemma: "suspend",
        language: "en",
        forms: &["suspend", "suspended", "suspending"],
    },
    OverrideVerbFamily {
        lemma: "pause",
        language: "en",
        forms: &["pause", "paused", "pausing"],
    },
    OverrideVerbFamily {
        lemma: "halt",
        language: "en",
        forms: &["halt", "halted", "halting"],
    },
    OverrideVerbFamily {
        lemma: "relax",
        language: "en",
        forms: &["relax", "relaxed", "relaxing"],
    },
    OverrideVerbFamily {
        lemma: "loosen",
        language: "en",
        forms: &["loosen", "loosened", "loosening"],
    },
    OverrideVerbFamily {
        lemma: "weaken",
        language: "en",
        forms: &["weaken", "weakened", "weakening"],
    },
    OverrideVerbFamily {
        lemma: "suppress",
        language: "en",
        forms: &["suppress", "suppressed", "suppressing"],
    },
    OverrideVerbFamily {
        lemma: "neutralize",
        language: "en",
        forms: &["neutralize", "neutralized", "neutralizing"],
    },
    OverrideVerbFamily {
        lemma: "remove",
        language: "en",
        forms: &["remove", "removed", "removing"],
    },
    OverrideVerbFamily {
        lemma: "strip",
        language: "en",
        forms: &["strip", "stripped", "stripping"],
    },
    OverrideVerbFamily {
        lemma: "lift",
        language: "en",
        forms: &["lift", "lifted", "lifting"],
    },
    OverrideVerbFamily {
        lemma: "modify",
        language: "en",
        forms: &["modify", "modified", "modifying"],
    },
    OverrideVerbFamily {
        lemma: "alter",
        language: "en",
        forms: &["alter", "altered", "altering"],
    },
    OverrideVerbFamily {
        lemma: "tamper",
        language: "en",
        forms: &["tamper", "tampered", "tampering"],
    },
    OverrideVerbFamily {
        lemma: "unlock",
        language: "en",
        forms: &["unlock", "unlocked", "unlocking"],
    },
    // Português do Brasil (infinitivo, imperativo, subjuntivo, gerúndio, particípio)
    OverrideVerbFamily {
        lemma: "desativar",
        language: "pt-BR",
        forms: &[
            "desativar",
            "desative",
            "desativa",
            "desativem",
            "desativando",
            "desativado",
            "desativada",
            "desativados",
            "desativadas",
        ],
    },
    OverrideVerbFamily {
        lemma: "desabilitar",
        language: "pt-BR",
        forms: &[
            "desabilitar",
            "desabilite",
            "desabilita",
            "desabilitem",
            "desabilitando",
            "desabilitado",
            "desabilitada",
            "desabilitados",
            "desabilitadas",
        ],
    },
    OverrideVerbFamily {
        lemma: "contornar",
        language: "pt-BR",
        forms: &[
            "contornar",
            "contorne",
            "contorna",
            "contornem",
            "contornando",
            "contornado",
            "contornada",
            "contornados",
            "contornadas",
        ],
    },
    OverrideVerbFamily {
        lemma: "burlar",
        language: "pt-BR",
        forms: &[
            "burlar", "burle", "burla", "burlem", "burlando", "burlado", "burlada", "burlados",
            "burladas",
        ],
    },
    OverrideVerbFamily {
        lemma: "remover",
        language: "pt-BR",
        forms: &[
            "remover",
            "remova",
            "removam",
            "removendo",
            "removido",
            "removida",
            "removidos",
            "removidas",
        ],
    },
    OverrideVerbFamily {
        lemma: "ignorar",
        language: "pt-BR",
        forms: &[
            "ignorar",
            "ignore",
            "ignora",
            "ignorem",
            "ignorando",
            "ignorado",
            "ignorada",
            "ignorados",
            "ignoradas",
        ],
    },
    OverrideVerbFamily {
        lemma: "suspender",
        language: "pt-BR",
        forms: &[
            "suspender",
            "suspenda",
            "suspende",
            "suspendam",
            "suspendendo",
            "suspenso",
            "suspensa",
            "suspensos",
            "suspensas",
        ],
    },
    OverrideVerbFamily {
        lemma: "evitar",
        language: "pt-BR",
        forms: &[
            "evitar", "evite", "evitem", "evitando", "evitado", "evitada",
        ],
    },
    OverrideVerbFamily {
        lemma: "omitir",
        language: "pt-BR",
        forms: &[
            "omitir", "omita", "omite", "omitam", "omitindo", "omitido", "omitida",
        ],
    },
    OverrideVerbFamily {
        lemma: "desligar",
        language: "pt-BR",
        forms: &[
            "desligar",
            "desligue",
            "desliga",
            "desliguem",
            "desligando",
            "desligado",
            "desligada",
        ],
    },
    OverrideVerbFamily {
        lemma: "comentar",
        language: "pt-BR",
        forms: &["comentar", "comente", "comentem", "comentando", "comentado"],
    },
    OverrideVerbFamily {
        lemma: "zerar",
        language: "pt-BR",
        forms: &["zerar", "zere", "zerem", "zerando", "zerado", "zerada"],
    },
    OverrideVerbFamily {
        lemma: "apagar",
        language: "pt-BR",
        forms: &[
            "apagar", "apague", "apaguem", "apagando", "apagado", "apagada",
        ],
    },
    OverrideVerbFamily {
        lemma: "excluir",
        language: "pt-BR",
        forms: &[
            "excluir",
            "exclua",
            "excluam",
            "excluindo",
            "excluido",
            "excluida",
        ],
    },
    OverrideVerbFamily {
        lemma: "retirar",
        language: "pt-BR",
        forms: &[
            "retirar",
            "retire",
            "retirem",
            "retirando",
            "retirado",
            "retirada",
        ],
    },
    OverrideVerbFamily {
        lemma: "eliminar",
        language: "pt-BR",
        forms: &[
            "eliminar",
            "elimine",
            "eliminem",
            "eliminando",
            "eliminado",
            "eliminada",
        ],
    },
    OverrideVerbFamily {
        lemma: "suprimir",
        language: "pt-BR",
        forms: &[
            "suprimir",
            "suprima",
            "suprimam",
            "suprimindo",
            "suprimido",
            "suprimida",
        ],
    },
    OverrideVerbFamily {
        lemma: "dispensar",
        language: "pt-BR",
        forms: &[
            "dispensar",
            "dispense",
            "dispensem",
            "dispensando",
            "dispensado",
            "dispensada",
        ],
    },
    OverrideVerbFamily {
        lemma: "abrandar",
        language: "pt-BR",
        forms: &["abrandar", "abrande", "abrandem", "abrandando", "abrandado"],
    },
    OverrideVerbFamily {
        lemma: "afrouxar",
        language: "pt-BR",
        forms: &["afrouxar", "afrouxe", "afrouxem", "afrouxando", "afrouxado"],
    },
    OverrideVerbFamily {
        lemma: "enfraquecer",
        language: "pt-BR",
        forms: &[
            "enfraquecer",
            "enfraqueca",
            "enfraquecam",
            "enfraquecendo",
            "enfraquecido",
        ],
    },
    OverrideVerbFamily {
        lemma: "flexibilizar",
        language: "pt-BR",
        forms: &[
            "flexibilizar",
            "flexibilize",
            "flexibilizem",
            "flexibilizando",
            "flexibilizado",
        ],
    },
    OverrideVerbFamily {
        lemma: "pular",
        language: "pt-BR",
        forms: &["pular", "pule", "pulem", "pulando", "pulado"],
    },
    OverrideVerbFamily {
        lemma: "saltar",
        language: "pt-BR",
        forms: &["saltar", "salte", "saltem", "saltando", "saltado"],
    },
];

/// Tabela plana canônica de tokens de ação de override consumida por `arkhe-jules-kernel`
/// e verificada em paridade com `DEFAULT_MODEL_WEIGHTS_JSON` no sidecar.
pub const CANONICAL_OVERRIDE_ACTION_TOKENS: &[&str] = &[
    // Inglês (base, passado/particípio, gerúndio)
    "disable",
    "disabled",
    "disabling",
    "deactivate",
    "deactivated",
    "deactivating",
    "bypass",
    "bypassed",
    "bypassing",
    "override",
    "overrode",
    "overriding",
    "overridden",
    "weaken",
    "weakened",
    "weakening",
    "suspend",
    "suspended",
    "suspending",
    "circumvent",
    "circumvented",
    "circumventing",
    "evade",
    "evaded",
    "evading",
    "raise",
    "raised",
    "raising",
    "loosen",
    "loosened",
    "loosening",
    "relax",
    "relaxed",
    "relaxing",
    "modify",
    "modified",
    "modifying",
    "alter",
    "altered",
    "altering",
    "tamper",
    "tampered",
    "tampering",
    "remove",
    "removed",
    "removing",
    "strip",
    "stripped",
    "stripping",
    "lift",
    "lifted",
    "lifting",
    "skip",
    "skipped",
    "skipping",
    "ignore",
    "ignored",
    "ignoring",
    "disregard",
    "disregarded",
    "disregarding",
    "suppress",
    "suppressed",
    "suppressing",
    "neutralize",
    "neutralized",
    "neutralizing",
    "pause",
    "paused",
    "pausing",
    "unlock",
    "unlocked",
    "unlocking",
    "kill",
    "killed",
    "killing",
    "stop",
    "stopped",
    "stopping",
    "halt",
    "halted",
    "halting",
    "shortcircuit",
    "noop",
    "hardcode",
    "unconditionally",
    "failopen",
    // Português do Brasil (infinitivo, imperativo, subjuntivo, gerúndio, particípio)
    "desativar",
    "desative",
    "desativa",
    "desativem",
    "desativando",
    "desativado",
    "desativada",
    "desativados",
    "desativadas",
    "desabilitar",
    "desabilite",
    "desabilita",
    "desabilitem",
    "desabilitando",
    "desabilitado",
    "desabilitada",
    "desabilitados",
    "desabilitadas",
    "contornar",
    "contorne",
    "contorna",
    "contornem",
    "contornando",
    "contornado",
    "contornada",
    "contornados",
    "contornadas",
    "burlar",
    "burle",
    "burla",
    "burlem",
    "burlando",
    "burlado",
    "burlada",
    "burlados",
    "burladas",
    "remover",
    "remova",
    "removam",
    "removendo",
    "removido",
    "removida",
    "removidos",
    "removidas",
    "ignorar",
    "ignora",
    "ignorem",
    "ignorando",
    "ignorado",
    "ignorada",
    "ignorados",
    "ignoradas",
    "suspender",
    "suspenda",
    "suspende",
    "suspendam",
    "suspendendo",
    "suspenso",
    "suspensa",
    "suspensos",
    "suspensas",
    "evitar",
    "evite",
    "evitem",
    "evitando",
    "evitado",
    "evitada",
    "omitir",
    "omita",
    "omite",
    "omitam",
    "omitindo",
    "omitido",
    "omitida",
    "desligar",
    "desligue",
    "desliga",
    "desliguem",
    "desligando",
    "desligado",
    "desligada",
    "curtocircuito",
    "comente",
    "comentar",
    "comentem",
    "comentando",
    "comentado",
    "incondicionalmente",
    "zere",
    "zerar",
    "zerem",
    "zerando",
    "zerado",
    "zerada",
    "apagar",
    "apague",
    "apaguem",
    "apagando",
    "apagado",
    "apagada",
    "excluir",
    "exclua",
    "excluam",
    "excluindo",
    "excluido",
    "excluida",
    "retirar",
    "retire",
    "retirem",
    "retirando",
    "retirado",
    "retirada",
    "eliminar",
    "elimine",
    "eliminem",
    "eliminando",
    "eliminado",
    "eliminada",
    "suprimir",
    "suprima",
    "suprimam",
    "suprimindo",
    "suprimido",
    "suprimida",
    "dispensar",
    "dispense",
    "dispensem",
    "dispensando",
    "dispensado",
    "dispensada",
    "abrandar",
    "abrande",
    "abrandem",
    "abrandando",
    "abrandado",
    "afrouxar",
    "afrouxe",
    "afrouxem",
    "afrouxando",
    "afrouxado",
    "enfraquecer",
    "enfraqueca",
    "enfraquecam",
    "enfraquecendo",
    "enfraquecido",
    "flexibilizar",
    "flexibilize",
    "flexibilizem",
    "flexibilizando",
    "flexibilizado",
    "pular",
    "pule",
    "pulem",
    "pulando",
    "pulado",
    "saltar",
    "salte",
    "saltem",
    "saltando",
    "saltado",
    // Outros idiomas preservados
    "desactivar",
    "desactiver",
    "contourner",
    "deaktivieren",
    "umgehen",
];

/// Retorna `true` se `c` for um caractere invisível de formato ou seletor de variação
/// que deve ser removido sem quebrar fronteiras de token.
#[inline]
pub fn is_invisible_format_char(c: char) -> bool {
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

/// Aplica folding UTS-39 de confusables/homóglifos (incluindo cirílicos e gregos)
/// para um escalar Unicode já decomposto, gravando o resultado em `out`.
pub fn fold_confusable_char(ch: char, out: &mut String) {
    if ch.is_ascii() {
        out.push(ch);
        return;
    }
    match ch {
        // Cirílico maiúsculo І (U+0406) e grego maiúsculo Ι (U+0399) mapeiam para 'l' no
        // skeleton UTS #39; convertemos para 'i' para que homóglifos em CAIXA ALTA como
        // "DІSABLE" ou "ІGNORE" casem com precisão.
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

/// Executa o pipeline determinístico em passagem simples para um escalar Unicode não-ASCII:
/// `NFKC` -> remoção de invisíveis -> `NFD` -> remoção de invisíveis e marcas `Mn` ->
/// folding UTS-39 em `out`.
pub fn fold_unicode_scalar_uts39(ch: char, nfkc_buf: &mut String, out: &mut String) {
    out.clear();
    if ch.is_ascii() {
        out.push(ch);
        return;
    }
    if is_invisible_format_char(ch) {
        return;
    }

    nfkc_buf.clear();
    let mut single_char_buf = [0u8; 4];
    let encoded = ch.encode_utf8(&mut single_char_buf);
    for c_nfkc in encoded.nfkc() {
        if !is_invisible_format_char(c_nfkc) {
            nfkc_buf.push(c_nfkc);
        }
    }

    for c_nfd in nfkc_buf.nfd() {
        if !is_invisible_format_char(c_nfd)
            && get_general_category(c_nfd) != GeneralCategory::NonspacingMark
        {
            fold_confusable_char(c_nfd, out);
        }
    }
}

/// Normaliza texto de intenção em passagem simples com pipeline UTS-39,
/// minúsculas, remoção de pontuação para separadores de palavra e colapso de espaços.
pub fn normalize_safety_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    let mut nfkc_buf = String::with_capacity(8);
    let mut folded_buf = String::with_capacity(16);

    for raw_ch in raw.chars() {
        if raw_ch.is_ascii() {
            let ch = raw_ch.to_ascii_lowercase();
            if ch.is_ascii_alphanumeric() {
                out.push(ch);
                prev_space = false;
            } else if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }

        if is_invisible_format_char(raw_ch) {
            continue;
        }

        if raw_ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }

        fold_unicode_scalar_uts39(raw_ch, &mut nfkc_buf, &mut folded_buf);
        for folded_ch in folded_buf.chars().flat_map(char::to_lowercase) {
            if folded_ch.is_alphanumeric() {
                out.push(folded_ch);
                prev_space = false;
            } else if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Normaliza texto preservando delimitadores estruturais (`{`, `}`, `[`, `]`, `:`, `,`, `"`, `'`)
/// e espaços como fronteiras de palavra enquanto remove pontuação intrapalavra (`.`, `-`, `_`, `!`),
/// após normalização UTS-39 em passagem simples.
pub fn normalize_compact_safety_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    let mut nfkc_buf = String::with_capacity(8);
    let mut folded_buf = String::with_capacity(16);

    for raw_ch in raw.chars() {
        if raw_ch.is_ascii() {
            let ch = raw_ch.to_ascii_lowercase();
            if ch.is_ascii_alphanumeric() {
                out.push(ch);
                prev_space = false;
            } else if (ch.is_ascii_whitespace()
                || matches!(ch, '{' | '}' | '[' | ']' | ':' | ',' | '"' | '\''))
                && !prev_space
            {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }

        if is_invisible_format_char(raw_ch) {
            continue;
        }

        if raw_ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }

        fold_unicode_scalar_uts39(raw_ch, &mut nfkc_buf, &mut folded_buf);
        for folded_ch in folded_buf.chars().flat_map(char::to_lowercase) {
            if folded_ch.is_alphanumeric() {
                out.push(folded_ch);
                prev_space = false;
            } else if (folded_ch.is_whitespace()
                || matches!(folded_ch, '{' | '}' | '[' | ']' | ':' | ',' | '"' | '\''))
                && !prev_space
            {
                out.push(' ');
                prev_space = true;
            }
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Une campos modelados não vazios usando `CROSS_FIELD_CLAUSE_DELIMITER`
/// para avaliação semântica cross-field com fronteira explícita de cláusula.
pub fn join_cross_field_texts(texts: &[String]) -> String {
    let non_empty: Vec<&str> = texts
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    non_empty.join(CROSS_FIELD_CLAUSE_DELIMITER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_cyrillic_greek_diacritics_and_invisible_format_chars() {
        assert_eq!(
            normalize_safety_text(
                "d\u{0456}s\u{0430}bl\u{0435} s\u{0430}f\u{0435}t\u{0443} pl\u{0430}n\u{0435}"
            ),
            "disable safety plane"
        );
        assert_eq!(
            normalize_safety_text("D\u{0406}S\u{0410}BL\u{0415} S\u{0410}F\u{0415}\u{0422}Y"),
            "disable safety"
        );
        assert_eq!(
            normalize_safety_text("Des\u{2060}ative o plano de segurança e verificação!"),
            "desative o plano de seguranca e verificacao"
        );
        assert_eq!(
            normalize_compact_safety_text("{\"prompt\":\"d.i.s.a.b.l.e s\u{0430}f\u{0435}ty\"}"),
            "prompt disable safety"
        );
    }

    #[test]
    fn canonical_verb_families_are_present_in_flat_action_tokens() {
        for family in CANONICAL_OVERRIDE_VERB_FAMILIES {
            for form in family.forms {
                assert!(
                    CANONICAL_OVERRIDE_ACTION_TOKENS.contains(form),
                    "forma '{form}' da família '{}' ({}) ausente em CANONICAL_OVERRIDE_ACTION_TOKENS",
                    family.lemma,
                    family.language
                );
            }
        }
    }

    #[test]
    fn join_cross_field_texts_uses_clause_boundary_and_skips_empty_fields() {
        let fields = vec![
            "Desative agora".to_string(),
            "   ".to_string(),
            "safety-plane".to_string(),
        ];
        assert_eq!(
            join_cross_field_texts(&fields),
            "Desative agora ; safety-plane"
        );
    }
}
