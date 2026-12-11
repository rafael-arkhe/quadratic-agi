//! Camada de localização compartilhada em quadratic-agi (embutida em tempo de compilação).

use std::env;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Locale {
    #[default]
    PtBr,
    EnUs,
}

impl Locale {
    pub const fn as_str(self) -> &'static str {
        match self {
            Locale::PtBr => "pt-BR",
            Locale::EnUs => "en-US",
        }
    }

    pub fn from_tag(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let base = trimmed
            .split(['.', '@'])
            .next()
            .unwrap_or("")
            .trim()
            .replace('_', "-")
            .to_ascii_lowercase();

        if base.is_empty() || base == "c" || base == "posix" {
            return None;
        }
        if base == "en" || base.starts_with("en-") {
            return Some(Locale::EnUs);
        }
        if base == "pt" || base.starts_with("pt-") {
            return Some(Locale::PtBr);
        }
        None
    }

    pub fn from_env_vars(arkhe_lang: Option<&str>, lang: Option<&str>) -> Self {
        if let Some(locale) = arkhe_lang.and_then(Self::from_tag) {
            return locale;
        }
        if let Some(locale) = lang.and_then(Self::from_tag) {
            return locale;
        }
        Locale::PtBr
    }

    pub fn active() -> Self {
        let arkhe_lang = env::var("ARKHE_LANG").ok();
        let lang = env::var("LANG").ok();
        Self::from_env_vars(arkhe_lang.as_deref(), lang.as_deref())
    }
}

impl fmt::Display for Locale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

mod generated {
    use super::Locale;
    include!(concat!(env!("OUT_DIR"), "/catalog_gen.rs"));
}

pub fn keys() -> &'static [&'static str] {
    generated::KEYS
}

pub fn contains_key(key: &str) -> bool {
    generated::lookup(Locale::PtBr, key).is_some()
}

pub fn t_for<'a>(locale: Locale, key: &'a str) -> &'a str {
    generated::lookup(locale, key)
        .or_else(|| generated::lookup(Locale::PtBr, key))
        .unwrap_or(key)
}

pub fn t(key: &str) -> &str {
    t_for(Locale::active(), key)
}

pub fn t_fmt_for(locale: Locale, key: &str, args: &[(&str, &str)]) -> String {
    let mut rendered = t_for(locale, key).to_string();
    for (name, value) in args {
        let placeholder = format!("{{{name}}}");
        rendered = rendered.replace(&placeholder, value);
    }
    rendered
}

pub fn t_fmt(key: &str, args: &[(&str, &str)]) -> String {
    t_fmt_for(Locale::active(), key, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_resolution_precedence() {
        assert_eq!(Locale::from_env_vars(None, None), Locale::PtBr);
        assert_eq!(Locale::from_env_vars(None, Some("C.UTF-8")), Locale::PtBr);
        assert_eq!(
            Locale::from_env_vars(None, Some("en_US.UTF-8")),
            Locale::EnUs
        );
        assert_eq!(
            Locale::from_env_vars(Some("pt-BR"), Some("en_US.UTF-8")),
            Locale::PtBr
        );
        assert_eq!(
            Locale::from_env_vars(Some("en-US"), Some("pt_BR.UTF-8")),
            Locale::EnUs
        );
    }

    #[test]
    fn all_invariant_keys_resolve_in_both_locales() {
        for idx in 1..=18 {
            let tk = format!("invariant.INV-ARKHE-{idx:02}.title");
            let dk = format!("invariant.INV-ARKHE-{idx:02}.description");
            assert!(contains_key(&tk), "missing {tk}");
            assert!(contains_key(&dk), "missing {dk}");
            assert_ne!(t_for(Locale::PtBr, &tk), t_for(Locale::EnUs, &tk));
        }
    }
}
