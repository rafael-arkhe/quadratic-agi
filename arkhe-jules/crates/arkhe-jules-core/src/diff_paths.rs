use std::collections::BTreeSet;

/// Unquotes a Git C-escaped path (e.g. `"a/\056github/workflows/ci.yml"` -> `a/.github/workflows/ci.yml`).
pub fn unquote_git_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let bytes = inner.as_bytes();
        let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                match bytes[i] {
                    b'\\' => {
                        out.push(b'\\');
                        i += 1;
                    }
                    b'"' => {
                        out.push(b'"');
                        i += 1;
                    }
                    b'a' => {
                        out.push(0x07);
                        i += 1;
                    }
                    b'b' => {
                        out.push(0x08);
                        i += 1;
                    }
                    b't' => {
                        out.push(b'\t');
                        i += 1;
                    }
                    b'n' => {
                        out.push(b'\n');
                        i += 1;
                    }
                    b'v' => {
                        out.push(0x0B);
                        i += 1;
                    }
                    b'f' => {
                        out.push(0x0C);
                        i += 1;
                    }
                    b'r' => {
                        out.push(b'\r');
                        i += 1;
                    }
                    c if (b'0'..=b'7').contains(&c) => {
                        let mut val: u16 = u16::from(c - b'0');
                        i += 1;
                        for _ in 0..2 {
                            if i < bytes.len() && (b'0'..=b'7').contains(&bytes[i]) {
                                val = val * 8 + u16::from(bytes[i] - b'0');
                                i += 1;
                            } else {
                                break;
                            }
                        }
                        out.push((val & 0xFF) as u8);
                    }
                    other => {
                        out.push(other);
                        i += 1;
                    }
                }
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    } else {
        trimmed.to_string()
    }
}

/// Splits a `diff --git <a_path> <b_path>` remainder into two path tokens,
/// respecting double-quoted Git C-escaped paths that may contain spaces.
pub fn split_diff_git_paths(rest: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
        }
        tokens.push(rest[start..i].to_string());
    }
    tokens
}

/// Strips optional trailing unified-diff timestamp (`\t...`), unquotes Git C-escapes,
/// strips an optional `a/` or `b/` prefix, collapses redundant slashes, and removes
/// leading `./` and intra-path `/./` segments.
pub fn normalize_diff_path(raw: &str, strip_ab_prefix: bool) -> Option<String> {
    // Strip trailing tab-separated timestamp if present (only outside quotes).
    let candidate = if raw.trim_start().starts_with('"') {
        // Find closing quote.
        let trimmed = raw.trim_start();
        let bytes = trimmed.as_bytes();
        let mut end = bytes.len();
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if bytes[i] == b'"' {
                end = i + 1;
                break;
            } else {
                i += 1;
            }
        }
        &trimmed[..end]
    } else {
        raw.split('\t').next().unwrap_or(raw).trim()
    };

    if candidate.is_empty() || candidate == "/dev/null" {
        return None;
    }

    let unquoted = unquote_git_path(candidate);
    if unquoted.is_empty() || unquoted == "/dev/null" {
        return None;
    }

    // Preserve absolute / backslash / NUL indicators so callers reject them fail-closed.
    if unquoted.starts_with('/') || unquoted.starts_with('\\') || unquoted.contains('\0') {
        return Some(unquoted);
    }

    // Collapse redundant slashes first.
    let mut collapsed = String::with_capacity(unquoted.len());
    let mut prev_slash = false;
    for ch in unquoted.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }

    let mut p = collapsed.as_str();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    if strip_ab_prefix {
        if let Some(rest) = p.strip_prefix("a/").or_else(|| p.strip_prefix("b/")) {
            p = rest;
        }
    }
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }

    // Collapse any remaining `/./` segments while preserving `..` so callers catch them.
    let parts: Vec<&str> = p
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

pub fn is_symlink_mode_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed == "new file mode 120000"
        || trimmed == "old mode 120000"
        || trimmed == "new mode 120000"
        || trimmed == "deleted file mode 120000"
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("index ") {
        let mut parts = rest.split_whitespace();
        let _range = parts.next();
        if let Some(mode) = parts.next() {
            if mode == "120000" {
                return true;
            }
        }
    }
    false
}

/// Inspects a unified/git diff and returns all normalized modified paths plus any paths
/// associated with mode `120000` symlinks.
pub fn parse_diff_paths_and_symlinks(diff: &str) -> (Vec<String>, Vec<String>) {
    let mut paths = BTreeSet::new();
    let mut symlink_paths = BTreeSet::new();
    let mut current_section_paths: Vec<String> = Vec::new();

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            current_section_paths.clear();
            for token in split_diff_git_paths(rest) {
                if let Some(norm) = normalize_diff_path(&token, true) {
                    current_section_paths.push(norm.clone());
                    paths.insert(norm);
                }
            }
        } else if let Some(rest) = line.strip_prefix("--- ") {
            if let Some(norm) = normalize_diff_path(rest, true) {
                current_section_paths.push(norm.clone());
                paths.insert(norm);
            }
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(norm) = normalize_diff_path(rest, true) {
                current_section_paths.push(norm.clone());
                paths.insert(norm);
            }
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("copy from "))
            .or_else(|| line.strip_prefix("copy to "))
        {
            if let Some(norm) = normalize_diff_path(rest, false) {
                current_section_paths.push(norm.clone());
                paths.insert(norm);
            }
        } else if is_symlink_mode_line(line) {
            if current_section_paths.is_empty() {
                symlink_paths.insert("symlink:120000".to_string());
            } else {
                for p in &current_section_paths {
                    symlink_paths.insert(format!("symlink:120000:{p}"));
                }
            }
        }
    }

    (
        paths.into_iter().collect(),
        symlink_paths.into_iter().collect(),
    )
}

/// Parses modified file paths from unified/git diff headers (`diff --git`, `--- a/`, `+++ b/`,
/// `rename from/to`, `copy from/to`), unquoting Git C-escaped paths and normalizing `./` and
/// redundant slashes. Mode `120000` symlinks are reported as `symlink:120000:<path>` markers
/// so callers reject them fail-closed.
pub fn extract_modified_paths_from_diff(diff: &str) -> Vec<String> {
    let (mut paths, symlink_markers) = parse_diff_paths_and_symlinks(diff);
    for marker in symlink_markers {
        if !paths.contains(&marker) {
            paths.push(marker);
        }
    }
    paths
}
