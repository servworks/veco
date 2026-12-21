//! Extensible programming language registry (`languages.toml`, `.gitattributes`, and dynamic grammar discovery).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use globset::{Glob, GlobMatcher};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Definition of a programming or markup language recognized by veco.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanguageDef {
    /// Canonical lowercase identifier (e.g. `rust`, `fol`, `nix`).
    pub id: String,
    /// Human-readable display name (e.g. `Rust`, `FOL`, `Nix`).
    pub name: String,
    /// Hex color for language bars and UI badges (e.g. `#b380ff`).
    #[serde(default = "default_lang_color")]
    pub color: String,
    /// File extensions without leading dot (lowercase, e.g. `["fol"]`).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Exact basenames (lowercase, e.g. `["dockerfile", "makefile"]`).
    #[serde(default)]
    pub filenames: Vec<String>,
    /// Alternate names/aliases recognized in `.gitattributes` or CLI flags.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Optional TextMate/Tree-sitter scope (e.g. `source.fol`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Optional path to a compiled Tree-sitter shared library (`libtree-sitter-<id>.so`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grammar_so: Option<PathBuf>,
    /// Optional path to a Tree-sitter `highlights.scm` query file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlights_scm: Option<PathBuf>,
    /// Optional path to a Tree-sitter `locals.scm` query file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locals_scm: Option<PathBuf>,
    /// Optional C symbol override (defaults to `tree_sitter_<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
}

fn default_lang_color() -> String {
    "#8b949e".to_string()
}

/// Returns whether a language is markup, data, config, or prose rather than a programming language.
pub fn is_markup_or_data_language(name_or_id: &str) -> bool {
    matches!(
        name_or_id.to_ascii_lowercase().as_str(),
        "yaml"
            | "yml"
            | "json"
            | "toml"
            | "markdown"
            | "md"
            | "xml"
            | "ini"
            | "html"
            | "css"
            | "diff"
            | "tex"
            | "latex"
            | "typst"
            | "csv"
            | "text"
    )
}

impl LanguageDef {
    /// Returns whether both a dynamic `.so` grammar and `highlights.scm` are present on disk.
    pub fn has_grammar(&self) -> bool {
        self.grammar_so.as_ref().is_some_and(|p| p.is_file())
            && self.highlights_scm.as_ref().is_some_and(|p| p.is_file())
    }

    /// Returns the C symbol name to look up inside `grammar_so`.
    pub fn symbol_name(&self) -> String {
        self.symbol
            .clone()
            .unwrap_or_else(|| format!("tree_sitter_{}", self.id.replace('-', "_")))
    }
}

#[derive(Debug, Default, Deserialize)]
struct LanguagesToml {
    #[serde(default)]
    languages: Vec<LanguageDef>,
}

/// Parsed `.gitattributes` linguist rules for a single repository tree.
#[derive(Debug, Default)]
pub struct GitAttributesRules {
    rules: Vec<AttrRule>,
}

#[derive(Debug)]
struct AttrRule {
    matcher: GlobMatcher,
    language: Option<String>,
    ignored: bool,
}

impl GitAttributesRules {
    /// Parses `.gitattributes` text for `linguist-language`, `linguist-vendored`, and `linguist-generated`.
    pub fn parse(content: &str) -> Self {
        let mut rules = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(pattern) = parts.next() else {
                continue;
            };
            let glob_pat = if pattern.contains('/') {
                pattern.trim_start_matches('/').to_string()
            } else {
                format!("**/{pattern}")
            };
            let Ok(glob) = Glob::new(&glob_pat) else {
                continue;
            };
            let mut language = None;
            let mut ignored = false;
            for attr in parts {
                if let Some(val) = attr.strip_prefix("linguist-language=") {
                    let clean = val.trim().trim_matches('"');
                    if !clean.is_empty() {
                        language = Some(clean.to_string());
                    }
                } else if matches!(
                    attr,
                    "linguist-vendored"
                        | "linguist-vendored=true"
                        | "linguist-generated"
                        | "linguist-generated=true"
                        | "linguist-documentation"
                        | "linguist-documentation=true"
                ) {
                    ignored = true;
                } else if matches!(
                    attr,
                    "-linguist-vendored"
                        | "linguist-vendored=false"
                        | "-linguist-generated"
                        | "linguist-generated=false"
                ) {
                    ignored = false;
                }
            }
            if language.is_some() || ignored {
                rules.push(AttrRule {
                    matcher: glob.compile_matcher(),
                    language,
                    ignored,
                });
            }
        }
        Self { rules }
    }

    /// Returns true if `path` is marked vendored/generated/documentation in `.gitattributes`.
    pub fn is_ignored(&self, path: &str) -> bool {
        let mut ignored = false;
        for r in &self.rules {
            if r.matcher.is_match(path) {
                ignored = r.ignored;
            }
        }
        ignored
    }

    /// Returns the explicit `linguist-language=...` override for `path`, if any.
    pub fn language_override(&self, path: &str) -> Option<&str> {
        let mut found = None;
        for r in &self.rules {
            if r.matcher.is_match(path)
                && let Some(ref lang) = r.language
            {
                found = Some(lang.as_str());
            }
        }
        found
    }
}

/// Complete registry of built-in, configured (`languages.toml`), and discovered Tree-sitter languages.
#[derive(Debug, Clone)]
pub struct LanguageRegistry {
    langs: Vec<LanguageDef>,
}

impl LanguageRegistry {
    /// Returns the built-in language definitions (including FOL, Rust, Nix, etc.).
    pub fn builtin() -> Self {
        Self {
            langs: builtin_languages(),
        }
    }

    /// Loads built-ins merged with `state_dir/languages.toml` and auto-discovered `state_dir/grammars/<id>/`.
    pub fn load(state_dir: &Path) -> Result<Self> {
        let mut by_id: BTreeMap<String, LanguageDef> = builtin_languages()
            .into_iter()
            .map(|l| (l.id.clone(), l))
            .collect();

        let toml_path = state_dir.join("languages.toml");
        if toml_path.is_file() {
            let text = fs::read_to_string(&toml_path)?;
            let parsed: LanguagesToml = toml::from_str(&text)?;
            for mut custom in parsed.languages {
                custom.id = custom.id.trim().to_ascii_lowercase();
                if custom.id.is_empty() {
                    continue;
                }
                custom.extensions = custom
                    .extensions
                    .into_iter()
                    .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
                    .filter(|e| !e.is_empty())
                    .collect();
                custom.filenames = custom
                    .filenames
                    .into_iter()
                    .map(|f| f.trim().to_ascii_lowercase())
                    .filter(|f| !f.is_empty())
                    .collect();
                if let Some(existing) = by_id.get_mut(&custom.id) {
                    if !custom.name.is_empty() {
                        existing.name = custom.name;
                    }
                    if custom.color != default_lang_color() {
                        existing.color = custom.color;
                    }
                    if !custom.extensions.is_empty() {
                        existing.extensions = custom.extensions;
                    }
                    if !custom.filenames.is_empty() {
                        existing.filenames = custom.filenames;
                    }
                    if !custom.aliases.is_empty() {
                        existing.aliases = custom.aliases;
                    }
                    if custom.scope.is_some() {
                        existing.scope = custom.scope;
                    }
                    if custom.grammar_so.is_some() {
                        existing.grammar_so = custom.grammar_so;
                    }
                    if custom.highlights_scm.is_some() {
                        existing.highlights_scm = custom.highlights_scm;
                    }
                    if custom.locals_scm.is_some() {
                        existing.locals_scm = custom.locals_scm;
                    }
                    if custom.symbol.is_some() {
                        existing.symbol = custom.symbol;
                    }
                } else {
                    by_id.insert(custom.id.clone(), custom);
                }
            }
        }

        // Auto-discover grammars placed under `state_dir/grammars/<id>/`.
        let grammars_dir = state_dir.join("grammars");
        if grammars_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&grammars_dir)
        {
            for entry in entries.flatten() {
                let dir = entry.path();
                if !dir.is_dir() {
                    continue;
                }
                let Some(id_raw) = dir.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let id = id_raw.to_ascii_lowercase();
                let so_candidates = [
                    dir.join(format!("libtree-sitter-{id}.so")),
                    dir.join(format!("{id}.so")),
                    dir.join("parser.so"),
                    dir.join(format!("libtree-sitter-{id}.dylib")),
                ];
                let found_so = so_candidates.into_iter().find(|p| p.is_file());
                let found_hl = [
                    dir.join("highlights.scm"),
                    dir.join("queries").join(&id).join("highlights.scm"),
                    dir.join("queries").join("highlights.scm"),
                ]
                .into_iter()
                .find(|p| p.is_file());
                let found_locals = [
                    dir.join("locals.scm"),
                    dir.join("queries").join(&id).join("locals.scm"),
                    dir.join("queries").join("locals.scm"),
                ]
                .into_iter()
                .find(|p| p.is_file());

                if found_so.is_none() && found_hl.is_none() {
                    continue;
                }
                let entry_lang = by_id.entry(id.clone()).or_insert_with(|| LanguageDef {
                    id: id.clone(),
                    name: id.to_ascii_uppercase(),
                    color: default_lang_color(),
                    extensions: vec![id.clone()],
                    filenames: Vec::new(),
                    aliases: Vec::new(),
                    scope: Some(format!("source.{id}")),
                    grammar_so: None,
                    highlights_scm: None,
                    locals_scm: None,
                    symbol: None,
                });
                if entry_lang.grammar_so.is_none() {
                    entry_lang.grammar_so = found_so;
                }
                if entry_lang.highlights_scm.is_none() {
                    entry_lang.highlights_scm = found_hl;
                }
                if entry_lang.locals_scm.is_none() {
                    entry_lang.locals_scm = found_locals;
                }
            }
        }

        let mut langs: Vec<LanguageDef> = by_id.into_values().collect();
        langs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Self { langs })
    }

    /// Returns all registered language definitions.
    pub fn list(&self) -> &[LanguageDef] {
        &self.langs
    }

    /// Finds a language definition by ID, display name, or alias (case-insensitive).
    pub fn find(&self, spec: &str) -> Option<&LanguageDef> {
        let needle = spec.trim().to_ascii_lowercase();
        self.langs.iter().find(|l| {
            l.id == needle
                || l.name.eq_ignore_ascii_case(&needle)
                || l.aliases.iter().any(|a| a.eq_ignore_ascii_case(&needle))
        })
    }

    /// Detects the language for a repository-relative path using `.gitattributes` overrides, filenames, and extensions.
    pub fn detect_for_path(
        &self,
        path: &str,
        attrs: Option<&GitAttributesRules>,
    ) -> Option<&LanguageDef> {
        if let Some(rules) = attrs
            && let Some(override_name) = rules.language_override(path)
            && let Some(lang) = self.find(override_name)
        {
            return Some(lang);
        }

        let basename = path.rsplit('/').next().unwrap_or(path);
        let lower_name = basename.to_ascii_lowercase();
        if let Some(found) = self
            .langs
            .iter()
            .find(|l| l.filenames.iter().any(|f| f == &lower_name))
        {
            return Some(found);
        }
        if lower_name.starts_with("dockerfile.") {
            return self.find("dockerfile");
        }

        let ext = lower_name.rsplit('.').next()?;
        if ext == lower_name {
            return None;
        }
        self.langs
            .iter()
            .find(|l| l.extensions.iter().any(|e| e == ext))
    }
}

fn lang(
    id: &str,
    name: &str,
    color: &str,
    exts: &[&str],
    files: &[&str],
    aliases: &[&str],
) -> LanguageDef {
    LanguageDef {
        id: id.to_string(),
        name: name.to_string(),
        color: color.to_string(),
        extensions: exts.iter().map(|s| (*s).to_string()).collect(),
        filenames: files.iter().map(|s| (*s).to_string()).collect(),
        aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
        scope: Some(format!("source.{id}")),
        grammar_so: None,
        highlights_scm: None,
        locals_scm: None,
        symbol: None,
    }
}

fn builtin_languages() -> Vec<LanguageDef> {
    vec![
        lang("fol", "FOL", "#b380ff", &["fol"], &[], &["fol-lang"]),
        lang("rust", "Rust", "#dea584", &["rs"], &[], &["rs"]),
        lang("nix", "Nix", "#7e7eff", &["nix"], &[], &[]),
        lang("go", "Go", "#00add8", &["go"], &[], &["golang"]),
        lang(
            "typescript",
            "TypeScript",
            "#3178c6",
            &["ts", "tsx", "mts", "cts"],
            &[],
            &["ts"],
        ),
        lang(
            "javascript",
            "JavaScript",
            "#f1e05a",
            &["js", "jsx", "mjs", "cjs"],
            &[],
            &["js"],
        ),
        lang("python", "Python", "#3572a5", &["py", "pyi"], &[], &["py"]),
        lang("c", "C", "#555555", &["c", "h"], &[], &[]),
        lang(
            "cpp",
            "C++",
            "#f34b7d",
            &["cc", "cpp", "cxx", "hpp", "hh", "hxx"],
            &[],
            &["c++"],
        ),
        lang("zig", "Zig", "#ec915c", &["zig", "zon"], &[], &[]),
        lang("lua", "Lua", "#000080", &["lua"], &[], &[]),
        lang(
            "bash",
            "Shell",
            "#89e051",
            &["sh", "bash", "zsh", "fish"],
            &[".bashrc", ".zshrc", ".profile"],
            &["shell", "sh"],
        ),
        lang("html", "HTML", "#e34c26", &["html", "htm"], &[], &[]),
        lang("css", "CSS", "#563d7c", &["css", "scss", "sass"], &[], &[]),
        lang("sql", "SQL", "#e38c00", &["sql"], &[], &[]),
        lang("toml", "TOML", "#9c4221", &["toml"], &["cargo.lock"], &[]),
        lang("yaml", "YAML", "#cb171e", &["yaml", "yml"], &[], &["yml"]),
        lang(
            "json",
            "JSON",
            "#292929",
            &["json", "jsonc", "jsonl"],
            &[],
            &[],
        ),
        lang(
            "markdown",
            "Markdown",
            "#083fa1",
            &["md", "markdown", "mdx"],
            &[],
            &["md"],
        ),
        lang(
            "dockerfile",
            "Dockerfile",
            "#384d54",
            &["dockerfile"],
            &["dockerfile", "containerfile"],
            &["docker"],
        ),
        lang(
            "make",
            "Makefile",
            "#427819",
            &["mk"],
            &["makefile", "gnumakefile"],
            &["makefile"],
        ),
        lang("java", "Java", "#b07219", &["java"], &[], &[]),
        lang("kotlin", "Kotlin", "#a97bff", &["kt", "kts"], &[], &["kt"]),
        lang("swift", "Swift", "#f05138", &["swift"], &[], &[]),
        lang(
            "ruby",
            "Ruby",
            "#701516",
            &["rb"],
            &["gemfile", "rakefile"],
            &["rb"],
        ),
        lang("elixir", "Elixir", "#6e4a7e", &["ex", "exs"], &[], &[]),
        lang("erlang", "Erlang", "#b83998", &["erl", "hrl"], &[], &[]),
        lang(
            "haskell",
            "Haskell",
            "#5e5086",
            &["hs", "lhs"],
            &[],
            &["hs"],
        ),
        lang("ocaml", "OCaml", "#ef7a08", &["ml", "mli"], &[], &[]),
        lang("gleam", "Gleam", "#ffaff3", &["gleam"], &[], &[]),
        lang("nim", "Nim", "#ffc200", &["nim", "nims"], &[], &[]),
        lang("odin", "Odin", "#60affe", &["odin"], &[], &[]),
        lang("v", "V", "#4f87c4", &["v"], &[], &["vlang"]),
        lang("csharp", "C#", "#178600", &["cs"], &[], &["c#"]),
        lang(
            "fsharp",
            "F#",
            "#b845fc",
            &["fs", "fsi", "fsx"],
            &[],
            &["f#"],
        ),
        lang("php", "PHP", "#4f5d95", &["php"], &[], &[]),
        lang("perl", "Perl", "#0298c3", &["pl", "pm"], &[], &[]),
        lang("r", "R", "#198ce7", &["r", "rmd"], &[], &[]),
        lang("julia", "Julia", "#a270ba", &["jl"], &[], &[]),
        lang("dart", "Dart", "#00b4ab", &["dart"], &[], &[]),
        lang("scala", "Scala", "#c22d40", &["scala", "sc"], &[], &[]),
        lang(
            "clojure",
            "Clojure",
            "#db5855",
            &["clj", "cljs", "cljc"],
            &[],
            &[],
        ),
        lang("scheme", "Scheme", "#1e4aec", &["scm", "ss"], &[], &[]),
        lang("elisp", "Emacs Lisp", "#c065db", &["el"], &[], &[]),
        lang("vim", "Vim Script", "#199f4b", &["vim"], &[], &["viml"]),
        lang(
            "asm",
            "Assembly",
            "#6e4c13",
            &["s", "asm", "nasm"],
            &[],
            &[],
        ),
        lang("llvm", "LLVM", "#185619", &["ll"], &[], &[]),
        lang("wasm", "WebAssembly", "#04133b", &["wat", "wast"], &[], &[]),
        lang(
            "proto",
            "Protocol Buffers",
            "#52667a",
            &["proto"],
            &[],
            &["protobuf"],
        ),
        lang(
            "graphql",
            "GraphQL",
            "#e10098",
            &["graphql", "gql"],
            &[],
            &[],
        ),
        lang(
            "hcl",
            "HCL",
            "#844fba",
            &["hcl", "tf", "tfvars"],
            &[],
            &["terraform"],
        ),
        lang(
            "cmake",
            "CMake",
            "#da3434",
            &["cmake"],
            &["cmakelists.txt"],
            &[],
        ),
        lang("meson", "Meson", "#007800", &[], &["meson.build"], &[]),
        lang("just", "Just", "#384d54", &["just"], &["justfile"], &[]),
        lang("cue", "CUE", "#5886e1", &["cue"], &[], &[]),
        lang("dhall", "Dhall", "#dfafff", &["dhall"], &[], &[]),
        lang("typst", "Typst", "#239dad", &["typ"], &[], &[]),
        lang(
            "latex",
            "TeX",
            "#3d6117",
            &["tex", "sty", "cls"],
            &[],
            &["tex"],
        ),
        lang("xml", "XML", "#0060ac", &["xml", "svg", "plist"], &[], &[]),
        lang("ini", "INI", "#d1dbe0", &["ini", "cfg", "conf"], &[], &[]),
        lang("diff", "Diff", "#888888", &["diff", "patch"], &[], &[]),
        lang("svelte", "Svelte", "#ff3e00", &["svelte"], &[], &[]),
        lang("vue", "Vue", "#41b883", &["vue"], &[], &[]),
        lang("astro", "Astro", "#ff5a03", &["astro"], &[], &[]),
        lang(
            "glsl",
            "GLSL",
            "#5686a5",
            &["glsl", "vert", "frag", "wgsl"],
            &[],
            &["wgsl"],
        ),
        lang(
            "verilog",
            "Verilog",
            "#b2b7f8",
            &["sv", "svh"],
            &[],
            &["systemverilog"],
        ),
        lang("vhdl", "VHDL", "#adb2cb", &["vhd", "vhdl"], &[], &[]),
        lang("lean", "Lean", "#4c51bf", &["lean"], &[], &[]),
        lang("coq", "Coq", "#d0b68c", &["coq"], &[], &[]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn detects_fol_custom_toml_and_gitattributes_overrides() {
        let tmp = tempdir().unwrap();
        fs::write(
            tmp.path().join("languages.toml"),
            r##"
[[languages]]
id = "acme"
name = "AcmeDSL"
color = "#123456"
extensions = ["acme"]
"##,
        )
        .unwrap();

        let reg = LanguageRegistry::load(tmp.path()).unwrap();
        let fol = reg.detect_for_path("src/main.fol", None).unwrap();
        assert_eq!(fol.id, "fol");
        assert_eq!(fol.name, "FOL");
        assert_eq!(fol.color, "#b380ff");

        let acme = reg.detect_for_path("rules/policy.acme", None).unwrap();
        assert_eq!(acme.name, "AcmeDSL");
        assert_eq!(acme.color, "#123456");

        let attrs = GitAttributesRules::parse(
            "*.custom linguist-language=FOL\ngenerated/** linguist-generated\n",
        );
        assert_eq!(
            reg.detect_for_path("foo.custom", Some(&attrs))
                .unwrap()
                .name,
            "FOL"
        );
        assert!(attrs.is_ignored("generated/out.rs"));
        assert!(!attrs.is_ignored("src/main.rs"));
    }
}
