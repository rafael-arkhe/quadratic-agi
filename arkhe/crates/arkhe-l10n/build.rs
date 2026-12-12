use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let locales_dir = Path::new(&manifest_dir).join("../../../locales");
    let pt_path = locales_dir.join("pt-BR.json");
    let en_path = locales_dir.join("en-US.json");

    println!("cargo:rerun-if-changed={}", pt_path.display());
    println!("cargo:rerun-if-changed={}", en_path.display());

    let pt_raw = fs::read_to_string(&pt_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", pt_path.display()));
    let en_raw = fs::read_to_string(&en_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", en_path.display()));

    let pt_map = parse_flat_json_object(&pt_raw)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", pt_path.display()));
    let en_map = parse_flat_json_object(&en_raw)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", en_path.display()));

    for key in pt_map.keys() {
        if !en_map.contains_key(key) {
            panic!("i18n catalog parity error: key `{key}` exists in pt-BR.json but is missing from en-US.json");
        }
    }
    for key in en_map.keys() {
        if !pt_map.contains_key(key) {
            panic!("i18n catalog parity error: key `{key}` exists in en-US.json but is missing from pt-BR.json");
        }
    }

    let mut out = String::new();
    out.push_str("pub const KEYS: &[&str] = &[\n");
    for key in pt_map.keys() {
        out.push_str(&format!("    {:?},\n", key));
    }
    out.push_str("];\n\n");

    out.push_str("pub fn lookup(locale: Locale, key: &str) -> Option<&'static str> {\n");
    out.push_str("    match locale {\n");
    out.push_str("        Locale::PtBr => match key {\n");
    for (k, v) in &pt_map {
        out.push_str(&format!("            {:?} => Some({:?}),\n", k, v));
    }
    out.push_str("            _ => None,\n");
    out.push_str("        },\n");
    out.push_str("        Locale::EnUs => match key {\n");
    for (k, v) in &en_map {
        out.push_str(&format!("            {:?} => Some({:?}),\n", k, v));
    }
    out.push_str("            _ => None,\n");
    out.push_str("        },\n");
    out.push_str("    }\n");
    out.push_str("}\n");

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR");
    fs::write(Path::new(&out_dir).join("catalog_gen.rs"), out)
        .expect("failed to write catalog_gen.rs");
}

fn parse_flat_json_object(input: &str) -> Result<BTreeMap<String, String>, String> {
    let mut chars = input.chars().peekable();
    skip_ws(&mut chars);
    if chars.next() != Some('{') {
        return Err("expected `{` at start of JSON object".into());
    }
    let mut map = BTreeMap::new();
    skip_ws(&mut chars);
    if chars.peek() == Some(&'}') {
        chars.next();
        return Ok(map);
    }
    loop {
        skip_ws(&mut chars);
        let key = parse_json_string(&mut chars)?;
        skip_ws(&mut chars);
        if chars.next() != Some(':') {
            return Err(format!("expected `:` after key `{key}`"));
        }
        skip_ws(&mut chars);
        let val = parse_json_string(&mut chars)?;
        if map.insert(key.clone(), val).is_some() {
            return Err(format!("duplicate key `{key}`"));
        }
        skip_ws(&mut chars);
        match chars.next() {
            Some(',') => continue,
            Some('}') => break,
            other => return Err(format!("expected `,` or `}}`, found {:?}", other)),
        }
    }
    skip_ws(&mut chars);
    if chars.peek().is_some() {
        return Err("trailing characters after JSON object".into());
    }
    Ok(map)
}

fn skip_ws(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else {
            break;
        }
    }
}

fn parse_json_string(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Result<String, String> {
    if chars.next() != Some('"') {
        return Err("expected `\"` at start of string".into());
    }
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Ok(out),
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('u') => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next().ok_or("truncated \\u escape")?);
                    }
                    let code = u32::from_str_radix(&hex, 16)
                        .map_err(|_| format!("invalid \\u escape: {hex}"))?;
                    let ch = char::from_u32(code)
                        .ok_or_else(|| format!("invalid unicode scalar: {hex}"))?;
                    out.push(ch);
                }
                other => return Err(format!("invalid escape sequence: \\{:?}", other)),
            },
            other => out.push(other),
        }
    }
    Err("unterminated JSON string".into())
}
