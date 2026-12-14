//! Dynamic Tree-sitter syntax highlighting engine loading runtime `.so` grammars and `highlights.scm`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use libloading::{Library, Symbol};
use serde::{Deserialize, Serialize};
use tree_sitter::ffi::TSLanguage;
use tree_sitter_highlight::{HighlightConfiguration, HighlightEvent, Highlighter};

use crate::error::{Result, VecoError};
use crate::git::lang::LanguageDef;

/// Maximum blob size eligible for server-side Tree-sitter highlighting (512 KiB).
pub const MAX_HIGHLIGHT_BYTES: usize = 512 * 1024;

/// Standard Tree-sitter capture names recognized across grammars (including FOL).
pub const HIGHLIGHT_NAMES: &[&str] = &[
    "attribute",
    "boolean",
    "comment",
    "comment.documentation",
    "constant",
    "constant.builtin",
    "constructor",
    "embedded",
    "escape",
    "function",
    "function.builtin",
    "function.macro",
    "function.method",
    "keyword",
    "keyword.conditional",
    "keyword.directive",
    "keyword.exception",
    "keyword.function",
    "keyword.import",
    "keyword.operator",
    "keyword.repeat",
    "keyword.return",
    "keyword.type",
    "label",
    "module",
    "number",
    "operator",
    "property",
    "punctuation",
    "punctuation.bracket",
    "punctuation.delimiter",
    "punctuation.special",
    "string",
    "string.escape",
    "string.special",
    "tag",
    "type",
    "type.builtin",
    "type.definition",
    "variable",
    "variable.builtin",
    "variable.member",
    "variable.parameter",
];

/// Single highlighted token span in UTF-8 byte offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightSpan {
    /// Start byte offset (inclusive).
    pub start: usize,
    /// End byte offset (exclusive).
    pub end: usize,
    /// Normalized Tree-sitter capture scope (e.g. `keyword.function`, `type.definition`).
    pub scope: String,
}

/// Complete syntax highlighting output for a source blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightOutput {
    /// Detected language display name.
    pub language: String,
    /// Language color hex.
    pub color: String,
    /// Whether a Tree-sitter `.so` grammar was loaded and executed.
    pub grammar_loaded: bool,
    /// Ordered non-overlapping syntax spans.
    pub spans: Vec<HighlightSpan>,
    /// Optional pre-rendered HTML snippet (`<span class="hl-...">`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html: Option<String>,
}

type CacheKey = (PathBuf, PathBuf, Option<PathBuf>, String);

struct GrammarCache {
    libraries: HashMap<PathBuf, &'static Library>,
    configs: HashMap<CacheKey, Arc<HighlightConfiguration>>,
}

static CACHE: OnceLock<Mutex<GrammarCache>> = OnceLock::new();

fn cache() -> &'static Mutex<GrammarCache> {
    CACHE.get_or_init(|| {
        Mutex::new(GrammarCache {
            libraries: HashMap::new(),
            configs: HashMap::new(),
        })
    })
}

fn load_config(lang: &LanguageDef) -> Result<Option<Arc<HighlightConfiguration>>> {
    let (Some(so_path), Some(hl_path)) = (&lang.grammar_so, &lang.highlights_scm) else {
        return Ok(None);
    };
    if !so_path.is_file() || !hl_path.is_file() {
        return Ok(None);
    }

    let canon_so = fs::canonicalize(so_path).unwrap_or_else(|_| so_path.clone());
    let canon_hl = fs::canonicalize(hl_path).unwrap_or_else(|_| hl_path.clone());
    let canon_locals = lang
        .locals_scm
        .as_ref()
        .filter(|p| p.is_file())
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()));
    let symbol_name = lang.symbol_name();
    let key = (
        canon_so.clone(),
        canon_hl.clone(),
        canon_locals.clone(),
        symbol_name.clone(),
    );

    {
        let guard = cache().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.configs.get(&key) {
            return Ok(Some(existing.clone()));
        }
    }

    let highlights_query = fs::read_to_string(&canon_hl)?;
    let locals_query = match &canon_locals {
        Some(p) => fs::read_to_string(p).unwrap_or_default(),
        None => String::new(),
    };

    let ts_lang = load_ts_language(&canon_so, &symbol_name)?;
    let mut config =
        HighlightConfiguration::new(ts_lang, &lang.id, &highlights_query, "", &locals_query)
            .map_err(|e| {
                VecoError::Internal(format!(
                    "failed to compile Tree-sitter highlight query for '{}': {e}",
                    lang.id
                ))
            })?;
    config.configure(HIGHLIGHT_NAMES);
    let arc = Arc::new(config);

    let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
    guard.configs.insert(key, arc.clone());
    Ok(Some(arc))
}

pub(crate) fn load_ts_language(so_path: &Path, symbol_name: &str) -> Result<tree_sitter::Language> {
    let mut guard = cache().lock().unwrap_or_else(|e| e.into_inner());
    let lib_ref: &'static Library = if let Some(existing) = guard.libraries.get(so_path) {
        existing
    } else {
        // SAFETY: admin-controlled Tree-sitter grammar shared library in `state_dir/grammars/`.
        let loaded = unsafe { Library::new(so_path) }.map_err(|e| {
            VecoError::Internal(format!(
                "failed to load Tree-sitter grammar '{}': {e}",
                so_path.display()
            ))
        })?;
        let leaked: &'static Library = Box::leak(Box::new(loaded));
        guard.libraries.insert(so_path.to_path_buf(), leaked);
        leaked
    };

    let sym_bytes = format!("{symbol_name}\0");
    // SAFETY: Tree-sitter grammar C entrypoints have signature `extern "C" fn() -> *const TSLanguage`.
    let raw_ptr = unsafe {
        let sym: Symbol<'_, unsafe extern "C" fn() -> *const TSLanguage> =
            lib_ref.get(sym_bytes.as_bytes()).map_err(|e| {
                VecoError::Internal(format!(
                    "missing Tree-sitter symbol '{symbol_name}' in '{}': {e}",
                    so_path.display()
                ))
            })?;
        sym()
    };
    if raw_ptr.is_null() {
        return Err(VecoError::Internal(format!(
            "Tree-sitter symbol '{symbol_name}' returned null"
        )));
    }
    // SAFETY: `raw_ptr` points to a static `TSLanguage` owned by the leaked `'static Library`.
    Ok(unsafe { tree_sitter::Language::from_raw(raw_ptr) })
}

/// Highlights `source` using `lang`'s dynamic Tree-sitter `.so` grammar (if installed).
pub fn highlight_source(
    lang: &LanguageDef,
    source: &str,
    want_html: bool,
) -> Result<HighlightOutput> {
    if source.len() > MAX_HIGHLIGHT_BYTES {
        return Ok(HighlightOutput {
            language: lang.name.clone(),
            color: lang.color.clone(),
            grammar_loaded: false,
            spans: Vec::new(),
            html: want_html.then(|| escape_html(source)),
        });
    }

    let Some(config) = load_config(lang)? else {
        return Ok(HighlightOutput {
            language: lang.name.clone(),
            color: lang.color.clone(),
            grammar_loaded: false,
            spans: Vec::new(),
            html: want_html.then(|| escape_html(source)),
        });
    };

    let mut highlighter = Highlighter::new();
    let events = highlighter
        .highlight(&config, source.as_bytes(), None, |_| None)
        .map_err(|e| VecoError::Internal(format!("Tree-sitter highlight error: {e}")))?;

    let mut scope_stack: Vec<&'static str> = Vec::new();
    let mut spans = Vec::new();
    for ev in events {
        let ev = ev.map_err(|e| VecoError::Internal(format!("Tree-sitter event error: {e}")))?;
        match ev {
            HighlightEvent::HighlightStart(hl) => {
                if let Some(&name) = HIGHLIGHT_NAMES.get(hl.0) {
                    scope_stack.push(name);
                }
            }
            HighlightEvent::HighlightEnd => {
                scope_stack.pop();
            }
            HighlightEvent::Source { start, end } => {
                if start < end
                    && let Some(&scope) = scope_stack.last()
                {
                    spans.push(HighlightSpan {
                        start,
                        end,
                        scope: scope.to_string(),
                    });
                }
            }
        }
    }

    let html = want_html.then(|| render_html(source, &spans));
    Ok(HighlightOutput {
        language: lang.name.clone(),
        color: lang.color.clone(),
        grammar_loaded: true,
        spans,
        html,
    })
}

/// Renders sanitized HTML (`<span class="hl-...">`) from `source` and non-overlapping `spans`.
pub fn render_html(source: &str, spans: &[HighlightSpan]) -> String {
    let mut out = String::with_capacity(source.len() + spans.len() * 24);
    let mut cursor = 0usize;
    for sp in spans {
        if sp.start < cursor || sp.end > source.len() || sp.start >= sp.end {
            continue;
        }
        if sp.start > cursor {
            out.push_str(&escape_html(&source[cursor..sp.start]));
        }
        let class_name = sp.scope.replace('.', "-");
        out.push_str("<span class=\"hl-");
        out.push_str(&class_name);
        out.push_str("\">");
        out.push_str(&escape_html(&source[sp.start..sp.end]));
        out.push_str("</span>");
        cursor = sp.end;
    }
    if cursor < source.len() {
        out.push_str(&escape_html(&source[cursor..]));
    }
    out
}

/// Renders ANSI-colored terminal output from `source` and `spans` for `veco blob --highlight`.
pub fn render_ansi(source: &str, spans: &[HighlightSpan]) -> String {
    let mut out = String::with_capacity(source.len() + spans.len() * 12);
    let mut cursor = 0usize;
    for sp in spans {
        if sp.start < cursor || sp.end > source.len() || sp.start >= sp.end {
            continue;
        }
        if sp.start > cursor {
            out.push_str(&source[cursor..sp.start]);
        }
        let code = ansi_color_for_scope(&sp.scope);
        out.push_str(code);
        out.push_str(&source[sp.start..sp.end]);
        out.push_str("\x1b[0m");
        cursor = sp.end;
    }
    if cursor < source.len() {
        out.push_str(&source[cursor..]);
    }
    out
}

fn ansi_color_for_scope(scope: &str) -> &'static str {
    if scope.starts_with("keyword") {
        "\x1b[35m"
    } else if scope.starts_with("string") {
        "\x1b[32m"
    } else if scope.starts_with("comment") {
        "\x1b[90m"
    } else if scope.starts_with("function") || scope.starts_with("constructor") {
        "\x1b[34m"
    } else if scope.starts_with("type") {
        "\x1b[33m"
    } else if scope.starts_with("number")
        || scope.starts_with("boolean")
        || scope.starts_with("constant")
    {
        "\x1b[36m"
    } else if scope.starts_with("attribute") || scope.starts_with("label") {
        "\x1b[95m"
    } else if scope.starts_with("operator") {
        "\x1b[31m"
    } else {
        "\x1b[37m"
    }
}

/// Escapes HTML special characters for safe embedding in `<pre><code>`.
pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}
