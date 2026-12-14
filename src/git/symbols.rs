//! Source symbol extraction using dynamic Tree-sitter grammars with a structured multi-language parser.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::git::highlight::load_ts_language;
use crate::git::lang::{LanguageDef, LanguageRegistry};
use crate::git::read::read_blob;

/// Maximum blob size eligible for symbol extraction (2 MiB).
pub const MAX_SYMBOL_BYTES: usize = 2 * 1024 * 1024;

/// Extracted source symbol (function, type, heading, or section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolItem {
    /// Symbol identifier or heading text.
    pub name: String,
    /// Normalized symbol kind (`fn`, `struct`, `enum`, `trait`, `impl`, `mod`, `const`, `type`, `class`, `interface`, `attr`, `h1`-`h6`, `section`).
    pub kind: String,
    /// 1-based starting line number.
    pub line: usize,
    /// 1-based ending line number (inclusive).
    pub end_line: usize,
    /// Optional signature or context detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Extracts symbols from a file at `rev` using the built-in language registry.
pub fn extract_symbols(
    bare_dir: &Path,
    rev: Option<&str>,
    file_path: &str,
) -> Result<Vec<SymbolItem>> {
    extract_symbols_with_registry(bare_dir, rev, file_path, &LanguageRegistry::builtin())
}

/// Extracts symbols from a file at `rev` using a loaded `LanguageRegistry`.
pub fn extract_symbols_with_registry(
    bare_dir: &Path,
    rev: Option<&str>,
    file_path: &str,
    registry: &LanguageRegistry,
) -> Result<Vec<SymbolItem>> {
    let blob = read_blob(bare_dir, rev, file_path)?;
    if blob.is_binary || blob.size > MAX_SYMBOL_BYTES {
        return Ok(Vec::new());
    }
    let Some(text) = blob.text.as_deref() else {
        return Ok(Vec::new());
    };
    let lang = registry.detect_for_path(file_path, None);
    if let Some(lang_def) = lang
        && let Some(items) = try_extract_with_tree_sitter(lang_def, text)
        && !items.is_empty()
    {
        return Ok(items);
    }
    let lang_id = lang.map(|l| l.id.as_str()).unwrap_or("");
    Ok(extract_symbols_from_source(file_path, lang_id, text))
}

/// Extracts symbols directly from UTF-8 source text using the structured parser.
pub fn extract_symbols_from_source(
    file_path: &str,
    lang_id: &str,
    source: &str,
) -> Vec<SymbolItem> {
    let detected = if lang_id.is_empty() {
        LanguageRegistry::builtin()
            .detect_for_path(file_path, None)
            .map(|l| l.id.clone())
            .unwrap_or_default()
    } else {
        lang_id.to_string()
    };

    match detected.as_str() {
        "rust" => parse_rust(source),
        "nix" => parse_nix(source),
        "python" => parse_python(source),
        "javascript" | "typescript" => parse_js_ts(source),
        "go" => parse_go(source),
        "c" | "cpp" => parse_c_cpp(source),
        "zig" => parse_zig(source),
        "lua" => parse_lua(source),
        "bash" => parse_shell(source),
        "markdown" => parse_markdown(source),
        "toml" => parse_toml(source),
        _ => Vec::new(),
    }
}

fn try_extract_with_tree_sitter(lang: &LanguageDef, source: &str) -> Option<Vec<SymbolItem>> {
    let so_path = lang.grammar_so.as_ref().filter(|p| p.is_file())?;
    let ts_lang = load_ts_language(so_path, &lang.symbol_name()).ok()?;
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).ok()?;
    let tree = parser.parse(source, None)?;

    let mut out = Vec::new();
    let bytes = source.as_bytes();
    collect_ts_nodes(tree.root_node(), bytes, &mut out, 0);
    Some(out)
}

fn collect_ts_nodes(
    node: tree_sitter::Node<'_>,
    source: &[u8],
    out: &mut Vec<SymbolItem>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    let kind_opt = match node.kind() {
        "function_item"
        | "function_definition"
        | "function_declaration"
        | "method_definition"
        | "method_declaration" => Some("fn"),
        "struct_item" | "struct_specifier" => Some("struct"),
        "enum_item" | "enum_specifier" | "enum_declaration" => Some("enum"),
        "trait_item" => Some("trait"),
        "impl_item" => Some("impl"),
        "mod_item" | "namespace_definition" => Some("mod"),
        "const_item" | "static_item" => Some("const"),
        "type_item" | "type_alias_declaration" | "type_declaration" => Some("type"),
        "class_definition" | "class_declaration" | "class_specifier" => Some("class"),
        "interface_declaration" => Some("interface"),
        "binding" => Some("attr"),
        "table" | "table_array_element" => Some("section"),
        _ => None,
    };

    if let Some(sym_kind) = kind_opt
        && let Some(name_node) = node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("type"))
            .or_else(|| node.child_by_field_name("attrpath"))
        && let Ok(name_raw) = name_node.utf8_text(source)
    {
        let name = name_raw.trim().to_string();
        if !name.is_empty() {
            let start_line = node.start_position().row + 1;
            let end_line = (node.end_position().row + 1).max(start_line);
            let detail = node
                .utf8_text(source)
                .ok()
                .and_then(|s| s.lines().next())
                .map(|l| truncate_detail(l.trim()));
            out.push(SymbolItem {
                name,
                kind: sym_kind.to_string(),
                line: start_line,
                end_line,
                detail,
            });
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_ts_nodes(child, source, out, depth + 1);
    }
}

fn truncate_detail(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= 120 {
        trimmed.to_string()
    } else {
        let cut: String = trimmed.chars().take(117).collect();
        format!("{cut}...")
    }
}

fn take_ident(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    let end = s
        .char_indices()
        .take_while(|(i, c)| {
            if *i == 0 {
                c.is_ascii_alphabetic() || *c == '_'
            } else {
                c.is_ascii_alphanumeric() || *c == '_'
            }
        })
        .last()
        .map(|(i, c)| i + c.len_utf8())?;
    Some((&s[..end], &s[end..]))
}

fn strip_line_comment_c(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut quote = b'"';
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == quote {
                in_str = false;
            }
        } else if b == b'"' || b == b'\'' {
            in_str = true;
            quote = b;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn find_brace_end_line(lines: &[&str], start_idx: usize) -> usize {
    let mut depth: i32 = 0;
    let mut saw_open = false;
    let mut in_block_comment = false;

    for (idx, raw) in lines.iter().enumerate().skip(start_idx) {
        let bytes = raw.as_bytes();
        let mut i = 0;
        let mut in_str = false;
        let mut quote = b'"';

        while i < bytes.len() {
            let b = bytes[i];
            if in_block_comment {
                if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    in_block_comment = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            if in_str {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == quote {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'/' && i + 1 < bytes.len() {
                if bytes[i + 1] == b'/' {
                    break;
                }
                if bytes[i + 1] == b'*' {
                    in_block_comment = true;
                    i += 2;
                    continue;
                }
            }
            if b == b'"' || b == b'`' {
                in_str = true;
                quote = b;
                i += 1;
                continue;
            }
            if b == b'{' {
                depth += 1;
                saw_open = true;
            } else if b == b'}' {
                depth -= 1;
                if saw_open && depth <= 0 {
                    return idx + 1;
                }
            } else if b == b';' && !saw_open {
                return idx + 1;
            }
            i += 1;
        }
    }
    start_idx + 1
}

fn strip_rust_prefixes(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("pub") {
            if let Some(after_paren) = rest.strip_prefix('(') {
                if let Some(close) = after_paren.find(')') {
                    s = &after_paren[close + 1..];
                    continue;
                }
            } else if rest.starts_with(char::is_whitespace) {
                s = rest;
                continue;
            }
        }
        let mut matched = false;
        for kw in ["default", "async", "unsafe", "const"] {
            if let Some(rest) = s.strip_prefix(kw)
                && rest.starts_with(char::is_whitespace)
            {
                if kw == "const" && !rest.trim_start().starts_with("fn ") {
                    break;
                }
                s = rest;
                matched = true;
                break;
            }
        }
        if matched {
            continue;
        }
        if let Some(rest) = s.strip_prefix("extern")
            && rest.starts_with(char::is_whitespace)
        {
            let rest = rest.trim_start();
            if let Some(after_q) = rest.strip_prefix('"')
                && let Some(end_q) = after_q.find('"')
            {
                s = &after_q[end_q + 1..];
                continue;
            }
            s = rest;
            continue;
        }
        break;
    }
    s.trim_start()
}

fn parse_rust(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }

        let code = strip_line_comment_c(trimmed).trim();
        let rest = strip_rust_prefixes(code);

        let parsed = if let Some(after) = rest
            .strip_prefix("fn")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            take_ident(after).map(|(name, _)| ("fn", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("struct")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            take_ident(after).map(|(name, _)| ("struct", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("enum")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            take_ident(after).map(|(name, _)| ("enum", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("trait")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            take_ident(after).map(|(name, _)| ("trait", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("mod")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            take_ident(after).map(|(name, _)| ("mod", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("const")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            take_ident(after).map(|(name, _)| ("const", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("static")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let after = after
                .trim_start()
                .strip_prefix("mut")
                .filter(|r| r.starts_with(char::is_whitespace))
                .unwrap_or(after);
            take_ident(after).map(|(name, _)| ("const", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("type")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            take_ident(after).map(|(name, _)| ("type", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("impl")
            .filter(|r| r.starts_with(char::is_whitespace) || r.starts_with('<'))
        {
            let header = after
                .split('{')
                .next()
                .unwrap_or(after)
                .split("where")
                .next()
                .unwrap_or(after)
                .trim();
            if header.is_empty() {
                None
            } else {
                Some(("impl", header.to_string()))
            }
        } else {
            None
        };

        if let Some((kind, name)) = parsed {
            let end_line = find_brace_end_line(&lines, idx);
            let detail = code
                .split('{')
                .next()
                .map(|s| truncate_detail(s.trim_end_matches(';')));
            out.push(SymbolItem {
                name,
                kind: kind.to_string(),
                line: idx + 1,
                end_line,
                detail,
            });
        }
    }
    out
}

fn find_nix_binding_end_line(lines: &[&str], start_idx: usize) -> usize {
    let mut brace: i32 = 0;
    let mut bracket: i32 = 0;
    let mut paren: i32 = 0;
    for (idx, raw) in lines.iter().enumerate().skip(start_idx) {
        let mut in_str = false;
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'#' {
                break;
            }
            if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                brace += 1;
            } else if b == b'}' {
                brace -= 1;
            } else if b == b'[' {
                bracket += 1;
            } else if b == b']' {
                bracket -= 1;
            } else if b == b'(' {
                paren += 1;
            } else if b == b')' {
                paren -= 1;
            } else if b == b';' && brace <= 0 && bracket <= 0 && paren <= 0 {
                return idx + 1;
            }
            i += 1;
        }
    }
    start_idx + 1
}

fn is_nix_attr_path(lhs: &str) -> bool {
    if lhs.is_empty() || lhs.starts_with("let ") || lhs.starts_with("if ") {
        return false;
    }
    lhs.split('.').all(|seg| {
        let s = seg.trim();
        if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
            return true;
        }
        let mut chars = s.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '\''))
            }
            _ => false,
        }
    })
}

fn parse_nix(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut brace_depth: i32 = 0;
    let mut in_multiline_str = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if in_multiline_str {
            if trimmed.contains("''") {
                in_multiline_str = false;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let clean = trimmed.split('#').next().unwrap_or("").trim();

        if brace_depth <= 1
            && let Some(eq_pos) = clean.find('=')
            && clean.as_bytes().get(eq_pos + 1) != Some(&b'=')
            && eq_pos > 0
            && !matches!(clean.as_bytes()[eq_pos - 1], b'!' | b'<' | b'>' | b'=')
        {
            let lhs = clean[..eq_pos].trim();
            let rhs = clean[eq_pos + 1..].trim();
            if is_nix_attr_path(lhs) {
                let is_lambda = rhs.contains(':')
                    && (rhs.starts_with('{')
                        || take_ident(rhs)
                            .is_some_and(|(_, tail)| tail.trim_start().starts_with(':')));
                let kind = if is_lambda { "fn" } else { "attr" };
                let end_line = find_nix_binding_end_line(&lines, idx);
                out.push(SymbolItem {
                    name: lhs.trim_matches('"').to_string(),
                    kind: kind.to_string(),
                    line: idx + 1,
                    end_line,
                    detail: Some(truncate_detail(clean)),
                });
            }
        }

        let mut in_str = false;
        let bytes = clean.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if in_str {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_str = false;
                }
                i += 1;
                continue;
            }
            if b == b'\'' && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                in_multiline_str = !in_multiline_str;
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = true;
            } else if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth = (brace_depth - 1).max(0);
            }
            i += 1;
        }
    }
    out
}

fn find_python_end_line(lines: &[&str], start_idx: usize, decl_indent: usize) -> usize {
    let mut last_body = start_idx + 1;
    for (idx, raw) in lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start_matches([' ', '\t']).len();
        if indent <= decl_indent {
            break;
        }
        last_body = idx + 1;
    }
    last_body
}

fn parse_python(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut in_triple: Option<&str> = None;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if let Some(delim) = in_triple {
            if trimmed.contains(delim) {
                in_triple = None;
            }
            continue;
        }
        if trimmed.starts_with("\"\"\"") && trimmed[3..].find("\"\"\"").is_none() {
            in_triple = Some("\"\"\"");
            continue;
        }
        if trimmed.starts_with("'''") && trimmed[3..].find("'''").is_none() {
            in_triple = Some("'''");
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let indent = raw.len() - raw.trim_start_matches([' ', '\t']).len();
        let rest = trimmed
            .strip_prefix("async ")
            .map(str::trim_start)
            .unwrap_or(trimmed);

        let parsed = if let Some(after) = rest.strip_prefix("def ") {
            take_ident(after).map(|(name, _)| ("fn", name.to_string()))
        } else if let Some(after) = trimmed.strip_prefix("class ") {
            take_ident(after).map(|(name, _)| ("class", name.to_string()))
        } else {
            None
        };

        if let Some((kind, name)) = parsed {
            let end_line = find_python_end_line(&lines, idx, indent);
            out.push(SymbolItem {
                name,
                kind: kind.to_string(),
                line: idx + 1,
                end_line,
                detail: Some(truncate_detail(trimmed.trim_end_matches(':'))),
            });
        }
    }
    out
}

fn parse_js_ts(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }

        let code = strip_line_comment_c(trimmed).trim();
        let mut rest = code;
        for prefix in ["export ", "default ", "declare ", "abstract ", "async "] {
            while let Some(next) = rest.strip_prefix(prefix) {
                rest = next.trim_start();
            }
        }

        let parsed = if let Some(after) = rest.strip_prefix("function") {
            let after = after.trim_start().strip_prefix('*').unwrap_or(after);
            take_ident(after).map(|(name, _)| ("fn", name.to_string()))
        } else if let Some(after) = rest.strip_prefix("class ") {
            take_ident(after).map(|(name, _)| ("class", name.to_string()))
        } else if let Some(after) = rest.strip_prefix("interface ") {
            take_ident(after).map(|(name, _)| ("interface", name.to_string()))
        } else if let Some(after) = rest.strip_prefix("type ") {
            take_ident(after).map(|(name, _)| ("type", name.to_string()))
        } else if let Some(after) = rest.strip_prefix("enum ") {
            take_ident(after).map(|(name, _)| ("enum", name.to_string()))
        } else if let Some(after) = rest
            .strip_prefix("const ")
            .or_else(|| rest.strip_prefix("let "))
            .or_else(|| rest.strip_prefix("var "))
        {
            if let Some((name, tail)) = take_ident(after)
                && let Some((_, rhs)) = tail.split_once('=')
            {
                let rhs_t = rhs.trim();
                let is_fn = rhs_t.contains("=>")
                    || rhs_t.starts_with("function")
                    || rhs_t.starts_with("async function");
                if is_fn {
                    Some(("fn", name.to_string()))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some((kind, name)) = parsed {
            let end_line = find_brace_end_line(&lines, idx);
            let detail = code
                .split('{')
                .next()
                .map(|s| truncate_detail(s.trim_end_matches(';')));
            out.push(SymbolItem {
                name,
                kind: kind.to_string(),
                line: idx + 1,
                end_line,
                detail,
            });
        }
    }
    out
}

fn parse_go(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }

        let code = strip_line_comment_c(trimmed).trim();
        let parsed = if let Some(after) = code.strip_prefix("func ") {
            let after = after.trim_start();
            if let Some(after_recv) = after.strip_prefix('(') {
                after_recv
                    .find(')')
                    .and_then(|close| take_ident(&after_recv[close + 1..]))
                    .map(|(name, _)| ("fn", name.to_string()))
            } else {
                take_ident(after).map(|(name, _)| ("fn", name.to_string()))
            }
        } else if let Some(after) = code.strip_prefix("type ") {
            take_ident(after).map(|(name, tail)| {
                let tail_t = tail.trim_start();
                let kind = if tail_t.starts_with("struct") {
                    "struct"
                } else if tail_t.starts_with("interface") {
                    "interface"
                } else {
                    "type"
                };
                (kind, name.to_string())
            })
        } else {
            None
        };

        if let Some((kind, name)) = parsed {
            let end_line = find_brace_end_line(&lines, idx);
            let detail = code.split('{').next().map(truncate_detail);
            out.push(SymbolItem {
                name,
                kind: kind.to_string(),
                line: idx + 1,
                end_line,
                detail,
            });
        }
    }
    out
}

fn parse_c_cpp(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut in_block_comment = false;
    let mut brace_depth: i32 = 0;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }

        let code = strip_line_comment_c(trimmed).trim();
        let parsed = if let Some(after) = code.strip_prefix("struct ") {
            take_ident(after)
                .filter(|(_, t)| {
                    let t = t.trim_start();
                    t.starts_with('{') || t.starts_with(':') || t.is_empty()
                })
                .map(|(name, _)| ("struct", name.to_string()))
        } else if let Some(after) = code.strip_prefix("enum ") {
            let after = after.trim_start().strip_prefix("class ").unwrap_or(after);
            take_ident(after)
                .filter(|(_, t)| {
                    let t = t.trim_start();
                    t.starts_with('{') || t.starts_with(':') || t.is_empty()
                })
                .map(|(name, _)| ("enum", name.to_string()))
        } else if let Some(after) = code.strip_prefix("class ") {
            take_ident(after)
                .filter(|(_, t)| !t.trim_start().starts_with(';'))
                .map(|(name, _)| ("class", name.to_string()))
        } else if let Some(after) = code.strip_prefix("namespace ") {
            take_ident(after).map(|(name, _)| ("mod", name.to_string()))
        } else if let Some(after) = code.strip_prefix("using ") {
            take_ident(after)
                .filter(|(_, t)| t.trim_start().starts_with('='))
                .map(|(name, _)| ("type", name.to_string()))
        } else if brace_depth == 0 {
            extract_c_func_name(code).map(|name| ("fn", name))
        } else {
            None
        };

        if let Some((kind, name)) = parsed {
            let end_line = find_brace_end_line(&lines, idx);
            let detail = code
                .split('{')
                .next()
                .map(|s| truncate_detail(s.trim_end_matches(';')));
            out.push(SymbolItem {
                name,
                kind: kind.to_string(),
                line: idx + 1,
                end_line,
                detail,
            });
        }

        for b in code.bytes() {
            if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth = (brace_depth - 1).max(0);
            }
        }
    }
    out
}

fn extract_c_func_name(code: &str) -> Option<String> {
    if code.ends_with(';') || !code.contains('(') {
        return None;
    }
    let before_paren = code.split('(').next()?.trim_end();
    if before_paren.is_empty() || before_paren.contains('=') {
        return None;
    }
    let candidate = before_paren
        .split(|c: char| c.is_whitespace() || c == '*' || c == '&')
        .rfind(|s| !s.is_empty())?;
    let clean = candidate.rsplit("::").next().unwrap_or(candidate);
    if matches!(
        clean,
        "if" | "for" | "while" | "switch" | "catch" | "return" | "sizeof" | "else" | "do"
    ) {
        return None;
    }
    let mut chars = clean.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_' || first == '~') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    if !code.contains('{') && !code.ends_with(')') && !code.ends_with("const") {
        return None;
    }
    Some(candidate.to_string())
}

fn parse_zig(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let code = strip_line_comment_c(trimmed).trim();
        let mut rest = code;
        for kw in ["pub ", "export ", "extern ", "inline ", "comptime "] {
            while let Some(next) = rest.strip_prefix(kw) {
                rest = next.trim_start();
            }
        }

        let parsed = if let Some(after) = rest.strip_prefix("fn ") {
            take_ident(after).map(|(name, _)| ("fn", name.to_string()))
        } else if let Some(after) = rest.strip_prefix("const ") {
            if let Some((name, tail)) = take_ident(after)
                && let Some((_, rhs)) = tail.split_once('=')
            {
                let r = rhs.trim_start();
                if r.contains("struct") {
                    Some(("struct", name.to_string()))
                } else if r.contains("enum") || r.starts_with("error") {
                    Some(("enum", name.to_string()))
                } else if r.contains("union") {
                    Some(("type", name.to_string()))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some((kind, name)) = parsed {
            let end_line = find_brace_end_line(&lines, idx);
            let detail = code.split('{').next().map(truncate_detail);
            out.push(SymbolItem {
                name,
                kind: kind.to_string(),
                line: idx + 1,
                end_line,
                detail,
            });
        }
    }
    out
}

fn find_lua_end_line(lines: &[&str], start_idx: usize) -> usize {
    let mut depth: i32 = 0;
    for (idx, raw) in lines.iter().enumerate().skip(start_idx) {
        let code = raw.split("--").next().unwrap_or("");
        for tok in code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            match tok {
                "function" | "if" | "for" | "while" | "repeat" => depth += 1,
                "end" | "until" => {
                    depth -= 1;
                    if depth <= 0 {
                        return idx + 1;
                    }
                }
                _ => {}
            }
        }
    }
    start_idx + 1
}

fn parse_lua(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("--") {
            continue;
        }
        let code = trimmed.split("--").next().unwrap_or("").trim();
        let rest = code
            .strip_prefix("local ")
            .map(str::trim_start)
            .unwrap_or(code);

        let name_opt = if let Some(after) = rest.strip_prefix("function ") {
            let head = after.split('(').next().unwrap_or("").trim();
            if head.is_empty() {
                None
            } else {
                Some(head.to_string())
            }
        } else if let Some((lhs, rhs)) = rest.split_once('=')
            && rhs.trim_start().starts_with("function")
        {
            let head = lhs.trim();
            if head.is_empty() {
                None
            } else {
                Some(head.to_string())
            }
        } else {
            None
        };

        if let Some(name) = name_opt {
            let end_line = find_lua_end_line(&lines, idx);
            out.push(SymbolItem {
                name,
                kind: "fn".to_string(),
                line: idx + 1,
                end_line,
                detail: Some(truncate_detail(code)),
            });
        }
    }
    out
}

fn parse_shell(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let code = trimmed.split('#').next().unwrap_or("").trim();
        let name_opt = if let Some(after) = code.strip_prefix("function ") {
            let name = after
                .trim_start()
                .split(|c: char| c.is_whitespace() || c == '(' || c == '{')
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                Some(name.to_string())
            } else {
                None
            }
        } else if let Some((lhs, rhs)) = code.split_once("()") {
            let name = lhs.trim();
            let rhs_t = rhs.trim();
            let valid_name = !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
            if valid_name && (rhs_t.is_empty() || rhs_t.starts_with('{')) {
                Some(name.to_string())
            } else {
                None
            }
        } else {
            None
        };

        if let Some(name) = name_opt {
            let end_line = find_brace_end_line(&lines, idx);
            out.push(SymbolItem {
                name,
                kind: "fn".to_string(),
                line: idx + 1,
                end_line,
                detail: Some(truncate_detail(code.trim_end_matches('{'))),
            });
        }
    }
    out
}

fn parse_markdown(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut headings: Vec<(usize, usize, String)> = Vec::new();
    let mut in_fence = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) {
            let rest = &trimmed[hashes..];
            if rest.starts_with(' ') || rest.starts_with('\t') {
                let title = rest.trim().trim_end_matches('#').trim().to_string();
                if !title.is_empty() {
                    headings.push((idx + 1, hashes, title));
                }
            }
        }
    }

    let total_lines = lines.len().max(1);
    let mut out = Vec::with_capacity(headings.len());
    for i in 0..headings.len() {
        let (line, level, ref title) = headings[i];
        let end_line = headings[i + 1..]
            .iter()
            .find(|(_, next_lvl, _)| *next_lvl <= level)
            .map(|(next_line, _, _)| next_line.saturating_sub(1).max(line))
            .unwrap_or(total_lines);
        let kind = format!("h{level}");
        out.push(SymbolItem {
            name: title.clone(),
            kind: kind.clone(),
            line,
            end_line,
            detail: Some(kind),
        });
    }
    out
}

fn parse_toml(source: &str) -> Vec<SymbolItem> {
    let lines: Vec<&str> = source.lines().collect();
    let mut sections: Vec<(usize, String, String)> = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let clean = trimmed.split('#').next().unwrap_or("").trim();
        if let Some(inner) = clean.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
            let name = inner.trim();
            if !name.is_empty() {
                sections.push((idx + 1, name.to_string(), clean.to_string()));
            }
        } else if let Some(inner) = clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = inner.trim();
            if !name.is_empty() {
                sections.push((idx + 1, name.to_string(), clean.to_string()));
            }
        }
    }

    let total_lines = lines.len().max(1);
    let mut out = Vec::with_capacity(sections.len());
    for i in 0..sections.len() {
        let (line, ref name, ref raw_hdr) = sections[i];
        let end_line = sections
            .get(i + 1)
            .map(|(next_line, _, _)| next_line.saturating_sub(1).max(line))
            .unwrap_or(total_lines);
        out.push(SymbolItem {
            name: name.clone(),
            kind: "section".to_string(),
            line,
            end_line,
            detail: Some(truncate_detail(raw_hdr)),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_rust_symbols_with_line_ranges() {
        let src = r#"
pub mod utils;

pub const MAX_ITEMS: usize = 64;
pub type Alias = Vec<String>;

pub struct Engine {
    id: u64,
}

pub enum State {
    Ready,
    Done,
}

pub trait Runner {
    fn run(&self);
}

impl Runner for Engine {
    pub async fn run(&self) {
        println!("ok");
    }
}
"#;
        let syms = extract_symbols_from_source("src/lib.rs", "rust", src);
        let pairs: Vec<(&str, &str)> = syms
            .iter()
            .map(|s| (s.kind.as_str(), s.name.as_str()))
            .collect();
        assert!(pairs.contains(&("mod", "utils")));
        assert!(pairs.contains(&("const", "MAX_ITEMS")));
        assert!(pairs.contains(&("type", "Alias")));
        assert!(pairs.contains(&("struct", "Engine")));
        assert!(pairs.contains(&("enum", "State")));
        assert!(pairs.contains(&("trait", "Runner")));
        assert!(pairs.contains(&("impl", "Runner for Engine")));
        assert!(pairs.contains(&("fn", "run")));

        let engine = syms.iter().find(|s| s.name == "Engine").unwrap();
        assert_eq!(engine.line, 7);
        assert_eq!(engine.end_line, 9);
    }

    #[test]
    fn extracts_nix_python_ts_go_zig_lua_shell_markdown_toml() {
        let nix =
            "{\n  pkgs,\n}:\n{\n  version = \"1.0\";\n  mkApp = name: { inherit name; };\n}\n";
        let nix_syms = extract_symbols_from_source("flake.nix", "nix", nix);
        assert!(
            nix_syms
                .iter()
                .any(|s| s.name == "version" && s.kind == "attr")
        );
        assert!(nix_syms.iter().any(|s| s.name == "mkApp" && s.kind == "fn"));

        let py =
            "class Worker:\n    def run(self):\n        return 1\n\nasync def main():\n    pass\n";
        let py_syms = extract_symbols_from_source("app.py", "python", py);
        assert!(
            py_syms
                .iter()
                .any(|s| s.name == "Worker" && s.kind == "class" && s.end_line == 3)
        );
        assert!(py_syms.iter().any(|s| s.name == "run" && s.kind == "fn"));
        assert!(
            py_syms
                .iter()
                .any(|s| s.name == "main" && s.kind == "fn" && s.line == 5)
        );

        let ts = "export interface Config { port: number; }\nexport type Id = string;\nexport class Api {}\nexport const fetchItem = async (id: Id) => {\n  return id;\n};\nexport function boot() {}\n";
        let ts_syms = extract_symbols_from_source("index.ts", "typescript", ts);
        assert!(
            ts_syms
                .iter()
                .any(|s| s.name == "Config" && s.kind == "interface")
        );
        assert!(ts_syms.iter().any(|s| s.name == "Id" && s.kind == "type"));
        assert!(ts_syms.iter().any(|s| s.name == "Api" && s.kind == "class"));
        assert!(
            ts_syms
                .iter()
                .any(|s| s.name == "fetchItem" && s.kind == "fn")
        );
        assert!(ts_syms.iter().any(|s| s.name == "boot" && s.kind == "fn"));

        let go =
            "package main\ntype Server struct {\n\tPort int\n}\nfunc (s *Server) Start() {\n}\n";
        let go_syms = extract_symbols_from_source("main.go", "go", go);
        assert!(
            go_syms
                .iter()
                .any(|s| s.name == "Server" && s.kind == "struct")
        );
        assert!(go_syms.iter().any(|s| s.name == "Start" && s.kind == "fn"));

        let zig = "pub const Point = struct {\n    x: i32,\n};\npub fn add(a: i32, b: i32) i32 {\n    return a + b;\n}\n";
        let zig_syms = extract_symbols_from_source("math.zig", "zig", zig);
        assert!(
            zig_syms
                .iter()
                .any(|s| s.name == "Point" && s.kind == "struct")
        );
        assert!(zig_syms.iter().any(|s| s.name == "add" && s.kind == "fn"));

        let lua = "local function helper(x)\n  return x + 1\nend\nfunction M.run()\n  return helper(1)\nend\n";
        let lua_syms = extract_symbols_from_source("init.lua", "lua", lua);
        assert!(
            lua_syms
                .iter()
                .any(|s| s.name == "helper" && s.kind == "fn" && s.end_line == 3)
        );
        assert!(
            lua_syms
                .iter()
                .any(|s| s.name == "M.run" && s.kind == "fn" && s.end_line == 6)
        );

        let sh = "build_all() {\n  echo ok\n}\nfunction deploy {\n  build_all\n}\n";
        let sh_syms = extract_symbols_from_source("deploy.sh", "bash", sh);
        assert!(
            sh_syms
                .iter()
                .any(|s| s.name == "build_all" && s.kind == "fn")
        );
        assert!(sh_syms.iter().any(|s| s.name == "deploy" && s.kind == "fn"));

        let md = "# Title\nIntro\n## Usage\n```sh\n# not a heading\n```\n### Sub\nText\n";
        let md_syms = extract_symbols_from_source("README.md", "markdown", md);
        assert_eq!(md_syms.len(), 3);
        assert_eq!(md_syms[0].kind, "h1");
        assert_eq!(md_syms[1].kind, "h2");
        assert_eq!(md_syms[2].kind, "h3");

        let toml = "[package]\nname = \"veco\"\n\n[[bin]]\nname = \"veco\"\n";
        let toml_syms = extract_symbols_from_source("Cargo.toml", "toml", toml);
        assert_eq!(toml_syms.len(), 2);
        assert_eq!(toml_syms[0].name, "package");
        assert_eq!(toml_syms[0].end_line, 3);
        assert_eq!(toml_syms[1].name, "bin");
    }
}
