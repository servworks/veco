//! CLI subcommands for Git browsing, bare-tree edits, branches, tags, archives, releases, wiki, and search.

use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::cli::input::BodyArgs;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::git::RepoManager;
use crate::git::archive::{ArchiveFormat, build_archive_bytes};
use crate::git::read::{
    blame_file, build_commit_graph, build_repo_pulse, build_treemap_with_registry, compare_revs,
    diff_revs, get_commit_detail, list_branches, list_commits, list_tags, list_tree, read_blob,
};
use crate::git::search::{SearchOptions, SearchTarget, search_repos};
use crate::git::write::{
    CommitAuthor, FileWriteRequest, create_branch, create_release, create_tag, delete_branch,
    delete_file_in_bare_repo, delete_release, delete_tag, edit_release, list_releases, wiki_delete,
    wiki_get, wiki_list, wiki_save, write_file_in_bare_repo,
};
use crate::path::RepoPath;
use crate::store::StateStore;

/// Repository Git inspection command (`veco repo git`).
#[derive(Debug, Args)]
pub struct RepoGitCmd {
    /// Git inspection action.
    #[command(subcommand)]
    pub action: RepoGitAction,
}

/// Repository Git inspection actions.
#[derive(Debug, Subcommand)]
pub enum RepoGitAction {
    /// List directory entries in a repository tree.
    Tree(TreeArgs),
    /// Read a file blob from a repository.
    Blob(BlobArgs),
    /// Show commit history.
    Log(LogArgs),
    /// Show commit details and diff.
    Commit(CommitArgs),
    /// Show file diffs between two revisions.
    Diff(RevPairArgs),
    /// Compare two revisions (ahead/behind commits and diff).
    Compare(RevPairArgs),
    /// Show line-by-line blame for a file.
    Blame(BlameArgs),
    /// Export a repository snapshot as `.tar.gz` or `.zip`.
    Archive(ArchiveArgs),
    /// Verify the cryptographic signature on a commit.
    Verify {
        /// Repository path.
        repo: String,
        /// Commit revision or SHA (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
    },
    /// Show commit graph with parent/lane topology.
    Graph {
        /// Repository path.
        repo: String,
        /// Starting revision (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
        /// Maximum number of commits.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Optional revset filter.
        #[arg(long)]
        revset: Option<String>,
    },
    /// Compute repository directory/language treemap breakdown.
    Treemap {
        /// Repository path.
        repo: String,
        /// Revision (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
    },
    /// Compute repository commit pulse over a lookback window.
    Pulse {
        /// Repository path.
        repo: String,
        /// Revision (defaults to `HEAD`).
        #[arg(long)]
        rev: Option<String>,
        /// Lookback window in days.
        #[arg(long, default_value_t = 90)]
        days: u32,
    },
    /// Show Jujutsu evolution log (`evolog`) and divergence state for a change ID or revision.
    Evolog {
        /// Repository path.
        repo: String,
        /// Change ID prefix or commit revision.
        #[arg(long)]
        change_id: String,
        /// Maximum entries to display.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Show server-side Jujutsu operation log (`op log`).
    Ops {
        /// Repository path.
        repo: String,
        /// Maximum operations to display.
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Atomically undo a server-side Jujutsu operation (or preview with `--dry-run`).
    Undo {
        /// Repository path.
        repo: String,
        /// Optional operation ID (defaults to latest).
        #[arg(long)]
        op_id: Option<String>,
        /// Preview bookmark changes without mutating refs.
        #[arg(long)]
        dry_run: bool,
    },
    /// Compute a rebase-aware Jujutsu interdiff between `(from_base..from_head)` and `(to_base..to_head)`.
    Interdiff {
        /// Repository path.
        repo: String,
        /// Previous base revision.
        #[arg(long)]
        from_base: String,
        /// Previous head revision.
        #[arg(long)]
        from_head: String,
        /// New base revision.
        #[arg(long)]
        to_base: String,
        /// New head revision.
        #[arg(long)]
        to_head: String,
    },
}

/// Bare-repository file write/delete command (`veco repo file`).
#[derive(Debug, Args)]
pub struct RepoFileCmd {
    /// File mutation action.
    #[command(subcommand)]
    pub action: RepoFileAction,
}

/// Bare-repository file mutation actions.
#[derive(Debug, Subcommand)]
pub enum RepoFileAction {
    /// Create or update a file directly in a repository branch.
    #[command(alias = "write", alias = "put")]
    Set {
        /// Repository path.
        repo: String,
        /// Target branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Repository-relative file path.
        path: String,
        /// File content string (or `@<local-file>` to read from disk).
        content: String,
        /// Commit message.
        #[arg(long, default_value = "update file")]
        message: String,
        /// Optional expected previous branch tip OID for CAS protection.
        #[arg(long)]
        expected_old_oid: Option<String>,
        /// Optional file mode (`100644` or `100755`).
        #[arg(long)]
        mode: Option<String>,
    },
    /// Delete a file directly from a repository branch.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Target branch name.
        #[arg(long, default_value = "main")]
        branch: String,
        /// Repository-relative file path.
        path: String,
        /// Commit message.
        #[arg(long, default_value = "delete file")]
        message: String,
    },
}

/// Tree listing arguments.
#[derive(Debug, Args)]
pub struct TreeArgs {
    /// Repository path (`owner/[folder/]repo`).
    pub repo: String,
    /// Revision (branch, tag, or SHA; defaults to `HEAD`).
    #[arg(long)]
    pub rev: Option<String>,
    /// Subdirectory path inside the tree.
    #[arg(long)]
    pub path: Option<String>,
}

/// Blob reading arguments.
#[derive(Debug, Args)]
pub struct BlobArgs {
    /// Repository path.
    pub repo: String,
    /// File path relative to repository root.
    pub file: String,
    /// Revision (defaults to `HEAD`).
    #[arg(long)]
    pub rev: Option<String>,
    /// Apply Tree-sitter syntax highlighting (ANSI in terminal, token spans in `--json`).
    #[arg(long)]
    pub highlight: bool,
}

/// Commit log arguments.
#[derive(Debug, Args)]
pub struct LogArgs {
    /// Repository path.
    pub repo: String,
    /// Revision (defaults to `HEAD`).
    #[arg(long)]
    pub rev: Option<String>,
    /// Maximum number of commits.
    #[arg(long, default_value_t = 30)]
    pub limit: usize,
    /// Number of commits to skip.
    #[arg(long, default_value_t = 0)]
    pub skip: usize,
    /// Optional path filter.
    #[arg(long)]
    pub path: Option<String>,
}

/// Commit detail arguments.
#[derive(Debug, Args)]
pub struct CommitArgs {
    /// Repository path.
    pub repo: String,
    /// Commit revision or SHA.
    pub rev: String,
}

/// Diff and compare arguments.
#[derive(Debug, Args)]
pub struct RevPairArgs {
    /// Repository path.
    pub repo: String,
    /// Base revision.
    pub base: String,
    /// Head revision.
    pub head: String,
}

/// Blame arguments.
#[derive(Debug, Args)]
pub struct BlameArgs {
    /// Repository path.
    pub repo: String,
    /// File path relative to repository root.
    pub file: String,
    /// Revision (defaults to `HEAD`).
    #[arg(long)]
    pub rev: Option<String>,
}

/// Branch management command.
#[derive(Debug, Args)]
pub struct BranchCmd {
    /// Branch action.
    #[command(subcommand)]
    pub action: BranchAction,
}

/// Branch actions.
#[derive(Debug, Subcommand)]
pub enum BranchAction {
    /// List branches.
    Ls {
        /// Repository path.
        repo: String,
    },
    /// Create a branch at a target revision.
    Create {
        /// Repository path.
        repo: String,
        /// New branch name.
        name: String,
        /// Target revision (defaults to `HEAD`).
        #[arg(long, default_value = "HEAD")]
        target: String,
    },
    /// Delete a branch.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Branch name to delete.
        name: String,
    },
}

/// Tag management command.
#[derive(Debug, Args)]
pub struct TagCmd {
    /// Tag action.
    #[command(subcommand)]
    pub action: TagAction,
}

/// Tag actions.
#[derive(Debug, Subcommand)]
pub enum TagAction {
    /// List tags with peeled target commit SHAs.
    Ls {
        /// Repository path.
        repo: String,
    },
    /// Create a lightweight or annotated tag.
    Create {
        /// Repository path.
        repo: String,
        /// Tag name.
        name: String,
        /// Target revision.
        #[arg(long, default_value = "HEAD")]
        target: String,
        /// Optional annotation message (creates an annotated tag when provided).
        #[arg(long)]
        message: Option<String>,
    },
    /// Delete a tag.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Tag name.
        name: String,
    },
}

/// Archive generation arguments.
#[derive(Debug, Args)]
pub struct ArchiveArgs {
    /// Repository path.
    pub repo: String,
    /// Revision (defaults to `HEAD`).
    #[arg(long)]
    pub rev: Option<String>,
    /// Format (`tar.gz` or `zip`).
    #[arg(long = "archive-format", default_value = "tar.gz")]
    pub archive_format: String,
    /// Output file path.
    #[arg(short, long)]
    pub output: PathBuf,
}

/// Code and commit search arguments.
#[derive(Debug, Args)]
pub struct SearchArgs {
    /// Query substring or regular expression.
    pub query: String,
    /// Restrict search to a single repository path.
    #[arg(long)]
    pub repo: Option<String>,
    /// Search commit messages instead of file blobs.
    #[arg(long)]
    pub commits: bool,
    /// Interpret query as a regular expression.
    #[arg(long)]
    pub regex: bool,
    /// Maximum matches to return.
    #[arg(long, default_value_t = 50)]
    pub limit: usize,
}

/// Search command with an optional scope (`veco workspace search`).
#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct SearchCmd {
    /// What to search (code when omitted).
    #[command(subcommand)]
    pub scope: Option<SearchScope>,
    /// Code search arguments.
    #[command(flatten)]
    pub args: Option<SearchArgs>,
}

/// Search scopes.
#[derive(Debug, Subcommand)]
pub enum SearchScope {
    /// Search file contents.
    Code(SearchArgs),
    /// Search commit messages.
    Commits(SearchArgs),
    /// Search repositories by path, description, or topic.
    Repos {
        /// Words to look for.
        query: Vec<String>,
        /// List filters.
        #[command(flatten)]
        filter: crate::cli::forge::RepoFilterArgs,
    },
    /// Search issues across repositories.
    Issues(TrackerSearchArgs),
    /// Search patches across repositories.
    Patches(TrackerSearchArgs),
}

/// Issue and patch search arguments.
#[derive(Debug, Args)]
pub struct TrackerSearchArgs {
    /// Words to look for in titles and descriptions.
    pub query: Vec<String>,
    /// Restrict the search to a repository or namespace.
    #[arg(long)]
    pub repo: Option<String>,
    /// State filter (`open`, `closed`, `merged`, `all`).
    #[arg(short, long, default_value = "open")]
    pub state: String,
    /// Filter by author (`@me` for yourself).
    #[arg(long)]
    pub author: Option<String>,
    /// Filter issues by assignee (`@me` for yourself).
    #[arg(short, long)]
    pub assignee: Option<String>,
    /// Filter patches by requested reviewer (`@me` for yourself).
    #[arg(short, long)]
    pub reviewer: Option<String>,
    /// Filter by comma-separated labels.
    #[arg(short, long)]
    pub label: Option<String>,
    /// Filter by milestone title.
    #[arg(short, long)]
    pub milestone: Option<String>,
    /// Maximum matches to return.
    #[arg(short = 'L', long, default_value_t = 50)]
    pub limit: usize,
}

/// Release management command.
#[derive(Debug, Args)]
pub struct ReleaseCmd {
    /// Release action.
    #[command(subcommand)]
    pub action: ReleaseAction,
}

/// Release actions.
#[derive(Debug, Subcommand)]
pub enum ReleaseAction {
    /// List releases for a repository.
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
    },
    /// Show a release with its notes and assets.
    #[command(alias = "view", alias = "get")]
    Show {
        /// Repository path.
        repo: String,
        /// Release tag name (defaults to the latest release).
        tag: Option<String>,
    },
    /// Create a release (annotated tag), optionally uploading asset files.
    #[command(alias = "new")]
    Create {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
        /// Asset files to upload.
        files: Vec<PathBuf>,
        /// Target revision.
        #[arg(long, default_value = "HEAD")]
        target: String,
        /// Release title (defaults to the tag name).
        #[arg(short, long)]
        title: Option<String>,
        /// Release notes.
        #[command(flatten)]
        body: BodyArgs,
        /// Generate notes from the commits since the previous release.
        #[arg(long)]
        generate_notes: bool,
        /// Starting tag for generated notes (defaults to the latest release).
        #[arg(long, value_name = "TAG", requires = "generate_notes")]
        notes_from: Option<String>,
    },
    /// Edit a release's title and notes.
    Edit {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
        /// New title.
        #[arg(short, long)]
        title: Option<String>,
        /// New notes.
        #[command(flatten)]
        body: BodyArgs,
    },
    /// Upload, download, link, list, or remove release assets.
    Asset {
        /// Release asset action.
        #[command(subcommand)]
        action: ReleaseAssetAction,
    },
    /// Remove a release tag.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
    },
    /// Manage external binary/artifact links attached to a release (see `release asset`).
    #[command(hide = true)]
    Link {
        /// Release link action.
        #[command(subcommand)]
        action: ReleaseLinkAction,
    },
}

/// Release asset actions.
#[derive(Debug, Subcommand)]
pub enum ReleaseAssetAction {
    /// List the assets of a release (or of all releases).
    #[command(alias = "list")]
    Ls {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: Option<String>,
    },
    /// Upload files to a release, replacing assets with the same name.
    Upload {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
        /// Files to upload.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Target platform (e.g. `x86_64-linux`).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Download release assets and verify their checksums.
    Download {
        /// Repository path.
        repo: String,
        /// Release tag name (defaults to the latest release).
        tag: Option<String>,
        /// Only assets matching this glob (repeatable).
        #[arg(short, long)]
        pattern: Vec<String>,
        /// Destination directory.
        #[arg(short = 'D', long, default_value = ".")]
        dir: PathBuf,
        /// Overwrite existing files.
        #[arg(long)]
        clobber: bool,
    },
    /// Attach an externally hosted file to a release.
    Link {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
        /// Asset name.
        #[arg(long)]
        name: String,
        /// External download URL.
        #[arg(long = "asset-url", value_name = "URL")]
        asset_url: String,
        /// Optional hex SHA-256 digest.
        #[arg(long)]
        sha256: Option<String>,
        /// Optional target platform (e.g. `x86_64-linux`).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Remove an asset from a release.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
        /// Asset name.
        name: String,
    },
}

/// Release artifact link actions.
#[derive(Debug, Subcommand)]
pub enum ReleaseLinkAction {
    /// List external artifact links for a release tag (or all tags if omitted).
    Ls {
        /// Repository path.
        repo: String,
        /// Optional release tag filter.
        tag: Option<String>,
    },
    /// Attach or update an external artifact link on a release tag.
    Add {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
        /// Asset filename or label.
        #[arg(long)]
        name: String,
        /// External download URL (e.g. in `bank`).
        #[arg(long = "asset-url", value_name = "URL")]
        asset_url: String,
        /// Optional hex SHA-256 digest.
        #[arg(long)]
        sha256: Option<String>,
        /// Optional size in bytes.
        #[arg(long)]
        size: Option<u64>,
        /// Optional MIME content type.
        #[arg(long)]
        content_type: Option<String>,
        /// Optional target platform (e.g. `x86_64-linux`).
        #[arg(long)]
        platform: Option<String>,
    },
    /// Remove an external artifact link from a release tag.
    Rm {
        /// Repository path.
        repo: String,
        /// Release tag name.
        tag: String,
        /// Asset name to remove.
        name: String,
    },
}

/// Wiki management command.
#[derive(Debug, Args)]
pub struct WikiCmd {
    /// Wiki action.
    #[command(subcommand)]
    pub action: WikiAction,
}

/// Wiki actions.
#[derive(Debug, Subcommand)]
pub enum WikiAction {
    /// List wiki pages.
    Ls {
        /// Repository path.
        repo: String,
    },
    /// Read a wiki page by slug.
    #[command(alias = "show")]
    Get {
        /// Repository path.
        repo: String,
        /// Page slug (e.g. `Home`).
        slug: String,
    },
    /// Create or update a wiki page.
    #[command(alias = "set")]
    Save {
        /// Repository path.
        repo: String,
        /// Page slug.
        slug: String,
        /// Page markdown content (or path to file with `@file`).
        content: String,
        /// Optional commit message.
        #[arg(long)]
        message: Option<String>,
    },
    /// Delete a wiki page.
    Rm {
        /// Repository path.
        repo: String,
        /// Page slug.
        slug: String,
    },
}

/// Language registry and dynamic Tree-sitter highlighter command (`veco lang`).
#[derive(Debug, Args)]
pub struct LangCmd {
    /// Language action.
    #[command(subcommand)]
    pub action: LangAction,
}

/// Language subcommands.
#[derive(Debug, Subcommand)]
pub enum LangAction {
    /// List registered languages and whether a dynamic Tree-sitter `.so` grammar is loaded.
    Ls,
    /// Detect the language for a filename or path.
    Detect {
        /// File path or filename.
        path: String,
    },
    /// Highlight a local file using the dynamic Tree-sitter grammar engine.
    Highlight {
        /// Local file path to highlight.
        file: PathBuf,
        /// Optional explicit language ID or name override.
        #[arg(long)]
        lang: Option<String>,
        /// Emit sanitized HTML instead of ANSI terminal colors.
        #[arg(long)]
        html: bool,
    },
}

fn bare_path(cfg: &VecoConfig, repo: &str) -> Result<PathBuf> {
    let rp = RepoPath::parse(repo)?;
    let disk = rp.bare_disk_path(&cfg.repos_dir);
    if !disk.exists() {
        return Err(VecoError::NotFound(format!("repository not found: {rp}")));
    }
    Ok(disk)
}

fn actor_author(actor: &str) -> CommitAuthor {
    CommitAuthor {
        name: actor.to_string(),
        email: format!("{actor}@localhost"),
    }
}

/// Handles `veco tree`.
pub fn handle_tree(args: TreeArgs, cfg: &VecoConfig, json: bool) -> Result<()> {
    let disk = bare_path(cfg, &args.repo)?;
    let entries = list_tree(&disk, args.rev.as_deref(), args.path.as_deref())?;
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    for e in entries {
        println!(
            "{}  {:<9}  {:>8}  {}",
            e.mode,
            e.kind,
            e.size.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
            e.path
        );
    }
    Ok(())
}

/// Handles `veco blob`.
pub fn handle_blob(args: BlobArgs, cfg: &VecoConfig, json: bool) -> Result<()> {
    let disk = bare_path(cfg, &args.repo)?;
    let mut blob = read_blob(&disk, args.rev.as_deref(), &args.file)?;
    let reg = crate::git::lang::LanguageRegistry::load(&cfg.state_dir)?;
    let detected = reg.detect_for_path(&args.file, None);
    if let Some(lang) = detected {
        blob.language = Some(lang.name.clone());
        blob.language_color = Some(lang.color.clone());
        if args.highlight
            && let Some(ref text) = blob.text
        {
            let hl = crate::git::highlight::highlight_source(lang, text, false)?;
            blob.highlight_spans = Some(hl.spans);
        }
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&blob)?);
        return Ok(());
    }
    if let Some(ref text) = blob.text {
        if args.highlight
            && let Some(ref spans) = blob.highlight_spans
            && !spans.is_empty()
        {
            print!("{}", crate::git::highlight::render_ansi(text, spans));
        } else {
            print!("{text}");
        }
    } else {
        println!("<binary blob: {} bytes>", blob.size);
    }
    Ok(())
}

/// Handles `veco lang`.
pub fn handle_lang(cmd: LangCmd, cfg: &VecoConfig, json: bool) -> Result<()> {
    let reg = crate::git::lang::LanguageRegistry::load(&cfg.state_dir)?;
    match cmd.action {
        LangAction::Ls => {
            if json {
                let items: Vec<serde_json::Value> = reg
                    .list()
                    .iter()
                    .map(|l| {
                        serde_json::json!({
                            "id": l.id,
                            "name": l.name,
                            "color": l.color,
                            "extensions": l.extensions,
                            "has_grammar": l.has_grammar(),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            for l in reg.list() {
                println!(
                    "{:<14} {:<18} {:<8} grammar={:<5} exts={}",
                    l.id,
                    l.name,
                    l.color,
                    l.has_grammar(),
                    l.extensions.join(",")
                );
            }
            Ok(())
        }
        LangAction::Detect { path } => {
            let detected = reg.detect_for_path(&path, None);
            if json {
                println!("{}", serde_json::to_string_pretty(&detected)?);
                return Ok(());
            }
            match detected {
                Some(l) => println!("{} ({}, grammar={})", l.name, l.color, l.has_grammar()),
                None => println!("unknown"),
            }
            Ok(())
        }
        LangAction::Highlight { file, lang, html } => {
            let source = fs::read_to_string(&file)?;
            let def = match lang {
                Some(ref spec) => reg
                    .find(spec)
                    .ok_or_else(|| VecoError::NotFound(format!("unknown language: {spec}")))?,
                None => reg
                    .detect_for_path(&file.to_string_lossy(), None)
                    .ok_or_else(|| {
                        VecoError::NotFound(format!(
                            "could not detect language for {}",
                            file.display()
                        ))
                    })?,
            };
            let out = crate::git::highlight::highlight_source(def, &source, html)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if html {
                println!("{}", out.html.unwrap_or_default());
            } else if !out.spans.is_empty() {
                print!(
                    "{}",
                    crate::git::highlight::render_ansi(&source, &out.spans)
                );
            } else {
                print!("{source}");
            }
            Ok(())
        }
    }
}

/// Handles `veco log`.
pub fn handle_log(args: LogArgs, cfg: &VecoConfig, json: bool) -> Result<()> {
    let disk = bare_path(cfg, &args.repo)?;
    let commits = list_commits(
        &disk,
        args.rev.as_deref(),
        args.limit,
        args.skip,
        args.path.as_deref(),
    )?;
    if json {
        println!("{}", serde_json::to_string_pretty(&commits)?);
        return Ok(());
    }
    for c in commits {
        println!(
            "{}  {}  {:<18}  {}",
            c.short_oid,
            c.authored_at.format("%Y-%m-%d"),
            c.author_name,
            c.subject
        );
    }
    Ok(())
}

/// Handles `veco commit`.
pub fn handle_commit(
    args: CommitArgs,
    cfg: &VecoConfig,
    store: &StateStore,
    json: bool,
) -> Result<()> {
    let disk = bare_path(cfg, &args.repo)?;
    let mut detail = get_commit_detail(&disk, &args.rev)?;
    detail.signature =
        crate::git::verify::verify_commit_at_rev(&disk, &detail.commit.oid, store).ok();
    if json {
        println!("{}", serde_json::to_string_pretty(&detail)?);
        return Ok(());
    }
    println!("commit {}", detail.commit.oid);
    println!(
        "Author: {} <{}>",
        detail.commit.author_name, detail.commit.author_email
    );
    println!("Date:   {}", detail.commit.authored_at.to_rfc3339());
    if let Some(ref sig) = detail.signature {
        if sig.verified {
            println!(
                "Sig:    verified ({}, signer={}, {})",
                sig.format,
                sig.signer.as_deref().unwrap_or("unknown"),
                sig.fingerprint.as_deref().unwrap_or("-")
            );
        } else if sig.format != "unsigned" {
            println!("Sig:    unverified ({}: {})", sig.format, sig.reason);
        }
    }
    println!("\n    {}\n", detail.commit.subject);
    println!(
        "{} file(s), +{} -{}",
        detail.files.len(),
        detail.total_additions,
        detail.total_deletions
    );
    for f in detail.files {
        if !f.patch.is_empty() {
            print!("{}", f.patch);
        }
    }
    Ok(())
}

/// Handles `veco diff`.
pub fn handle_diff(args: RevPairArgs, cfg: &VecoConfig, json: bool) -> Result<()> {
    let disk = bare_path(cfg, &args.repo)?;
    let files = diff_revs(&disk, &args.base, &args.head)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&files)?);
        return Ok(());
    }
    for f in files {
        if f.is_binary {
            println!("Binary file {} ({})", f.path, f.status);
        } else {
            print!("{}", f.patch);
        }
    }
    Ok(())
}

/// Handles `veco compare`.
pub fn handle_compare(args: RevPairArgs, cfg: &VecoConfig, json: bool) -> Result<()> {
    let disk = bare_path(cfg, &args.repo)?;
    let cmp = compare_revs(&disk, &args.base, &args.head)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&cmp)?);
        return Ok(());
    }
    println!(
        "base={} head={} ahead={} behind={} files={}",
        &cmp.base_oid[..7],
        &cmp.head_oid[..7],
        cmp.ahead_commits.len(),
        cmp.behind_count,
        cmp.files.len()
    );
    for c in cmp.ahead_commits {
        println!("  {} {}", c.short_oid, c.subject);
    }
    Ok(())
}

/// Handles `veco blame`.
pub fn handle_blame(args: BlameArgs, cfg: &VecoConfig, json: bool) -> Result<()> {
    let disk = bare_path(cfg, &args.repo)?;
    let lines = blame_file(&disk, args.rev.as_deref(), &args.file)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&lines)?);
        return Ok(());
    }
    for l in lines {
        println!(
            "{} ({:<14} {:>4}) {}",
            &l.commit_oid[..7],
            l.author,
            l.line_no,
            l.content
        );
    }
    Ok(())
}

/// Handles `veco branch`.
pub fn handle_branch(cmd: BranchCmd, cfg: &VecoConfig, json: bool) -> Result<()> {
    match cmd.action {
        BranchAction::Ls { repo } => {
            let disk = bare_path(cfg, &repo)?;
            let branches = list_branches(&disk)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&branches)?);
                return Ok(());
            }
            for b in branches {
                let mark = if b.is_default { "*" } else { " " };
                println!("{mark} {:<24} {} {}", b.name, &b.commit_oid[..7], b.subject);
            }
            Ok(())
        }
        BranchAction::Create { repo, name, target } => {
            let disk = bare_path(cfg, &repo)?;
            let oid = create_branch(&disk, &name, &target)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "branch": name,
                        "oid": oid,
                    }))?
                );
            } else {
                println!("created branch {name} at {}", &oid[..7]);
            }
            Ok(())
        }
        BranchAction::Rm { repo, name } => {
            let disk = bare_path(cfg, &repo)?;
            delete_branch(&disk, &name)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "deleted": name }))?
                );
            } else {
                println!("deleted branch {name}");
            }
            Ok(())
        }
    }
}

/// Handles `veco tag`.
pub fn handle_tag(cmd: TagCmd, cfg: &VecoConfig, actor: &str, json: bool) -> Result<()> {
    match cmd.action {
        TagAction::Ls { repo } => {
            let disk = bare_path(cfg, &repo)?;
            let tags = list_tags(&disk)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&tags)?);
                return Ok(());
            }
            for t in tags {
                println!(
                    "{:<20} target={} annotated={}",
                    t.name,
                    &t.target_commit_oid[..7],
                    t.is_annotated
                );
            }
            Ok(())
        }
        TagAction::Create {
            repo,
            name,
            target,
            message,
        } => {
            let disk = bare_path(cfg, &repo)?;
            let oid = create_tag(
                &disk,
                &name,
                &target,
                message.as_deref(),
                &actor_author(actor),
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "tag": name,
                        "oid": oid,
                    }))?
                );
            } else {
                println!("created tag {name} ({})", &oid[..7]);
            }
            Ok(())
        }
        TagAction::Rm { repo, name } => {
            let disk = bare_path(cfg, &repo)?;
            delete_tag(&disk, &name)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "deleted": name }))?
                );
            } else {
                println!("deleted tag {name}");
            }
            Ok(())
        }
    }
}

/// Handles `veco archive`.
pub fn handle_archive(args: ArchiveArgs, cfg: &VecoConfig, json: bool) -> Result<()> {
    let rp = RepoPath::parse(&args.repo)?;
    let disk = rp.bare_disk_path(&cfg.repos_dir);
    if !disk.exists() {
        return Err(VecoError::NotFound(format!("repository not found: {rp}")));
    }
    let format = ArchiveFormat::parse(&args.archive_format)?;
    let bytes = build_archive_bytes(&disk, args.rev.as_deref(), rp.name().as_str(), format)?;
    fs::write(&args.output, &bytes)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "output": args.output,
                "format": format.extension(),
                "bytes": bytes.len(),
            }))?
        );
    } else {
        println!("wrote {} ({} bytes)", args.output.display(), bytes.len());
    }
    Ok(())
}

/// Handles `veco search`.
pub fn handle_search(
    args: SearchArgs,
    cfg: &VecoConfig,
    store: &StateStore,
    json: bool,
) -> Result<()> {
    let targets = if let Some(ref repo_path) = args.repo {
        let rp = RepoPath::parse(repo_path)?;
        let disk = rp.bare_disk_path(&cfg.repos_dir);
        if !disk.exists() {
            return Err(VecoError::NotFound(format!("repository not found: {rp}")));
        }
        vec![SearchTarget {
            repo_path: rp.canonical(),
            bare_dir: disk,
        }]
    } else {
        let mut list = Vec::new();
        for rec in store.list_repos()? {
            if let Ok(rp) = RepoPath::parse(&rec.path) {
                let disk = rp.bare_disk_path(&cfg.repos_dir);
                if disk.exists() {
                    list.push(SearchTarget {
                        repo_path: rec.path,
                        bare_dir: disk,
                    });
                }
            }
        }
        list
    };

    let matches = search_repos(
        &targets,
        &SearchOptions {
            query: args.query,
            is_regex: args.regex,
            search_commits: args.commits,
            rev: None,
            limit: args.limit,
        },
    )?;

    if json {
        println!("{}", serde_json::to_string_pretty(&matches)?);
        return Ok(());
    }
    for m in matches {
        if let Some(line_no) = m.line_no {
            println!("{}:{}:{}: {}", m.repo, m.location, line_no, m.snippet);
        } else {
            println!(
                "{}:{}: {}",
                m.repo,
                &m.location[..7.min(m.location.len())],
                m.snippet
            );
        }
    }
    Ok(())
}

/// Handles `veco release`.
pub fn handle_release(
    cmd: ReleaseCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    actor: &str,
    json: bool,
) -> Result<()> {
    match cmd.action {
        ReleaseAction::Ls { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let disk = bare_path(cfg, &repo)?;
            let mut releases = list_releases(&disk)?;
            if let Some(rec) = store.get_repo_by_path(&rp)? {
                crate::git::write::hydrate_release_links(&mut releases, &rec.release_links);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&releases)?);
                return Ok(());
            }
            for r in releases {
                println!(
                    "{:<16} {}  {}  (links={})",
                    r.tag,
                    &r.target_commit_oid[..7],
                    r.title,
                    r.links.len()
                );
            }
            Ok(())
        }
        ReleaseAction::Create {
            repo,
            tag,
            files,
            target,
            title,
            body,
            generate_notes,
            ..
        } => {
            crate::cli::radicle::server_only(&(generate_notes || !files.is_empty()))?;
            let title = title.unwrap_or_else(|| tag.clone());
            let body = body.resolve("")?.unwrap_or_default();
            let disk = bare_path(cfg, &repo)?;
            let rel = create_release(&disk, &tag, &target, &title, &body, &actor_author(actor))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rel)?);
            } else {
                println!(
                    "created release {} ({})",
                    rel.tag,
                    &rel.target_commit_oid[..7]
                );
            }
            Ok(())
        }
        ReleaseAction::Edit {
            repo,
            tag,
            title,
            body,
        } => {
            let disk = bare_path(cfg, &repo)?;
            let current = list_releases(&disk)?.into_iter().find(|r| r.tag == tag);
            let current =
                current.ok_or_else(|| VecoError::NotFound(format!("release not found: {tag}")))?;
            let body = body.resolve(&current.body)?.unwrap_or(current.body);
            let title = title.unwrap_or(current.title);
            let rel = edit_release(&disk, &tag, &title, &body, &actor_author(actor))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rel)?);
            } else {
                println!("updated release {}", rel.tag);
            }
            Ok(())
        }
        ReleaseAction::Rm { repo, tag } => {
            let rp = RepoPath::parse(&repo)?;
            let disk = bare_path(cfg, &repo)?;
            delete_release(&disk, &tag)?;
            if let Some(rec) = store.get_repo_by_path(&rp)? {
                let _ = store.update_repo(rec.uuid, |r| {
                    r.release_links.retain(|l| l.tag != tag);
                    Ok(())
                });
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "deleted": tag }))?
                );
            } else {
                println!("deleted release {tag}");
            }
            Ok(())
        }
        ReleaseAction::Show { .. } | ReleaseAction::Asset { .. } => {
            Err(crate::cli::radicle::needs_server())
        }
        ReleaseAction::Link { action } => match action {
            ReleaseLinkAction::Ls { repo, tag } => {
                let rp = RepoPath::parse(&repo)?;
                let rec = store
                    .get_repo_by_path(&rp)?
                    .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
                let links: Vec<_> = rec
                    .release_links
                    .into_iter()
                    .filter(|l| tag.as_deref().is_none_or(|t| l.tag == t))
                    .collect();
                if json {
                    println!("{}", serde_json::to_string_pretty(&links)?);
                    return Ok(());
                }
                for l in links {
                    println!(
                        "{:<14} {:<28} {}  {}",
                        l.tag,
                        l.name,
                        l.platform.as_deref().unwrap_or("-"),
                        l.url
                    );
                }
                Ok(())
            }
            ReleaseLinkAction::Add {
                repo,
                tag,
                name,
                asset_url,
                sha256,
                size,
                content_type,
                platform,
            } => {
                let rp = RepoPath::parse(&repo)?;
                let disk = bare_path(cfg, &repo)?;
                crate::git::write::validate_release_link_url(&asset_url)?;
                if !list_releases(&disk)?.iter().any(|r| r.tag == tag) {
                    return Err(VecoError::NotFound(format!("release not found: {tag}")));
                }
                let rec = store
                    .get_repo_by_path(&rp)?
                    .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
                let link = crate::store::ReleaseAssetLink {
                    tag: tag.clone(),
                    name: name.trim().to_string(),
                    url: asset_url.trim().to_string(),
                    sha256: sha256.map(|s| s.trim().to_ascii_lowercase()),
                    size,
                    content_type,
                    platform,
                    created_at: chrono::Utc::now(),
                };
                store.update_repo(rec.uuid, |r| {
                    r.release_links
                        .retain(|l| !(l.tag == link.tag && l.name == link.name));
                    r.release_links.push(link.clone());
                    Ok(())
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&link)?);
                } else {
                    println!("linked {} -> {} on {}", link.name, link.url, link.tag);
                }
                Ok(())
            }
            ReleaseLinkAction::Rm { repo, tag, name } => {
                let rp = RepoPath::parse(&repo)?;
                let rec = store
                    .get_repo_by_path(&rp)?
                    .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
                let mut removed = None;
                store.update_repo(rec.uuid, |r| {
                    let pos = r
                        .release_links
                        .iter()
                        .position(|l| l.tag == tag && l.name == name)
                        .ok_or_else(|| {
                            VecoError::NotFound(format!("release link not found: {tag}/{name}"))
                        })?;
                    removed = Some(r.release_links.remove(pos));
                    Ok(())
                })?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&removed)?);
                } else {
                    println!("removed release link {tag}/{name}");
                }
                Ok(())
            }
        },
    }
}

/// Handles `veco wiki`.
pub fn handle_wiki(
    cmd: WikiCmd,
    cfg: &VecoConfig,
    repos: &RepoManager,
    actor: &str,
    json: bool,
) -> Result<()> {
    match cmd.action {
        WikiAction::Ls { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let wiki_dir = rp.parent_repo().wiki_repo().bare_disk_path(&cfg.repos_dir);
            let pages = wiki_list(&wiki_dir)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&pages)?);
                return Ok(());
            }
            for p in pages {
                println!("{:<24} {}", p.slug, p.path);
            }
            Ok(())
        }
        WikiAction::Get { repo, slug } => {
            let rp = RepoPath::parse(&repo)?;
            let wiki_dir = rp.parent_repo().wiki_repo().bare_disk_path(&cfg.repos_dir);
            let content = wiki_get(&wiki_dir, &slug)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "slug": slug,
                        "content": content,
                    }))?
                );
            } else {
                print!("{content}");
            }
            Ok(())
        }
        WikiAction::Save {
            repo,
            slug,
            content,
            message,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = repos
                .store()
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            if rec.archived {
                return Err(VecoError::Locked("repository is archived".into()));
            }
            let wiki_dir = repos.ensure_wiki_repo(&rp)?;
            let body = if let Some(file_path) = content.strip_prefix('@') {
                fs::read_to_string(file_path)?
            } else {
                content
            };
            let res = wiki_save(
                &wiki_dir,
                &rec.default_branch,
                &slug,
                &body,
                message.as_deref(),
                &actor_author(actor),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("saved wiki page {slug} ({})", &res.commit_oid[..7]);
            }
            Ok(())
        }
        WikiAction::Rm { repo, slug } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = repos
                .store()
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            if rec.archived {
                return Err(VecoError::Locked("repository is archived".into()));
            }
            let wiki_dir = rp.parent_repo().wiki_repo().bare_disk_path(&cfg.repos_dir);
            let res = wiki_delete(&wiki_dir, &rec.default_branch, &slug, &actor_author(actor))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("deleted wiki page {slug}");
            }
            Ok(())
        }
    }
}

/// Handles `veco repo git ...` in local mode.
pub fn handle_repo_git(
    cmd: RepoGitCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    json: bool,
) -> Result<()> {
    match cmd.action {
        RepoGitAction::Tree(args) => handle_tree(args, cfg, json),
        RepoGitAction::Blob(args) => handle_blob(args, cfg, json),
        RepoGitAction::Log(args) => handle_log(args, cfg, json),
        RepoGitAction::Commit(args) => handle_commit(args, cfg, store, json),
        RepoGitAction::Diff(args) => handle_diff(args, cfg, json),
        RepoGitAction::Compare(args) => handle_compare(args, cfg, json),
        RepoGitAction::Blame(args) => handle_blame(args, cfg, json),
        RepoGitAction::Archive(args) => handle_archive(args, cfg, json),
        RepoGitAction::Verify { repo, rev } => {
            let disk = bare_path(cfg, &repo)?;
            let sig = crate::git::verify::verify_commit_at_rev(
                &disk,
                rev.as_deref().unwrap_or("HEAD"),
                store,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sig)?);
            } else {
                println!(
                    "verified={} format={} signer={} reason={}",
                    sig.verified,
                    sig.format,
                    sig.signer.as_deref().unwrap_or("-"),
                    sig.reason
                );
            }
            Ok(())
        }
        RepoGitAction::Graph {
            repo,
            rev,
            limit,
            revset,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let disk = bare_path(cfg, &repo)?;
            let graph = if let Ok(Some(rec)) = store.get_repo_by_path(&rp) {
                crate::jj::revset::build_commit_graph_jj(
                    &cfg.state_dir,
                    &disk,
                    rec.uuid,
                    Some(&rec.default_branch),
                    rev.as_deref(),
                    limit,
                    revset.as_deref(),
                )?
            } else {
                build_commit_graph(&disk, rev.as_deref(), limit, revset.as_deref())?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&graph)?);
            } else {
                for node in &graph.commits {
                    println!("{}  {}  {}", node.short_sha, node.author, node.subject);
                }
            }
            Ok(())
        }
        RepoGitAction::Treemap { repo, rev } => {
            let disk = bare_path(cfg, &repo)?;
            let reg = crate::git::lang::LanguageRegistry::load(&cfg.state_dir)?;
            let tm = build_treemap_with_registry(&disk, rev.as_deref(), &reg)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&tm)?);
            } else {
                println!(
                    "treemap: {} ({} files, {} bytes)",
                    tm.root.name, tm.file_count, tm.total_bytes
                );
            }
            Ok(())
        }
        RepoGitAction::Pulse { repo, rev, days } => {
            let disk = bare_path(cfg, &repo)?;
            let pulse = build_repo_pulse(&disk, rev.as_deref(), days)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&pulse)?);
            } else {
                println!(
                    "commits={} authors={} days={}",
                    pulse.total_commits,
                    pulse.authors.len(),
                    days
                );
            }
            Ok(())
        }
        RepoGitAction::Evolog {
            repo,
            change_id,
            limit,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo}")))?;
            let disk = bare_path(cfg, &repo)?;
            let report = crate::jj::get_evolog(&cfg.state_dir, &disk, rec.uuid, &change_id, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "evolog {} (divergent={}):",
                    report.change_id, report.divergent
                );
                for e in &report.entries {
                    println!(
                        "  {}  {}  {}",
                        e.short_oid,
                        e.operation_description.as_deref().unwrap_or("-"),
                        e.subject
                    );
                }
            }
            Ok(())
        }
        RepoGitAction::Ops { repo, limit } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo}")))?;
            let disk = bare_path(cfg, &repo)?;
            let ops = crate::jj::list_ops(&cfg.state_dir, &disk, rec.uuid, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&ops)?);
            } else {
                for op in &ops {
                    println!("{}  {}  {}", op.short_id, op.user, op.description);
                }
            }
            Ok(())
        }
        RepoGitAction::Undo {
            repo,
            op_id,
            dry_run,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo}")))?;
            let disk = bare_path(cfg, &repo)?;
            let report = crate::jj::undo_op(
                &cfg.state_dir,
                &disk,
                rec.uuid,
                op_id.as_deref(),
                dry_run,
                "cli",
                &format!("cli@{}", cfg.domain),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{}undo {} -> {} ({} bookmark change(s))",
                    if report.dry_run { "[dry-run] " } else { "" },
                    report.undone_op_id,
                    report.restored_op_id,
                    report.bookmark_changes.len()
                );
            }
            Ok(())
        }
        RepoGitAction::Interdiff {
            repo,
            from_base,
            from_head,
            to_base,
            to_head,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo}")))?;
            let disk = bare_path(cfg, &repo)?;
            let res = crate::jj::compute_interdiff(
                &cfg.state_dir,
                &disk,
                rec.uuid,
                &from_base,
                &from_head,
                &to_base,
                &to_head,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "interdiff: {} file(s) (+{} -{})",
                    res.files.len(),
                    res.total_additions,
                    res.total_deletions
                );
                for f in &res.files {
                    println!("  {} (+{} -{})", f.path, f.additions, f.deletions);
                }
            }
            Ok(())
        }
    }
}

/// Handles `veco repo file ...` in local mode.
pub fn handle_repo_file(cmd: RepoFileCmd, cfg: &VecoConfig, actor: &str, json: bool) -> Result<()> {
    match cmd.action {
        RepoFileAction::Set {
            repo,
            branch,
            path,
            content,
            message,
            expected_old_oid,
            mode,
        } => {
            let disk = bare_path(cfg, &repo)?;
            let bytes = if let Some(file_path) = content.strip_prefix('@') {
                fs::read(file_path)?
            } else {
                content.into_bytes()
            };
            let res = write_file_in_bare_repo(
                &disk,
                &FileWriteRequest {
                    branch,
                    file_path: path.clone(),
                    content: bytes,
                    message,
                    author: actor_author(actor),
                    expected_old_oid,
                    mode,
                },
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "wrote {} on {} ({})",
                    path,
                    res.full_ref,
                    &res.commit_oid[..7.min(res.commit_oid.len())]
                );
            }
            Ok(())
        }
        RepoFileAction::Rm {
            repo,
            branch,
            path,
            message,
        } => {
            let disk = bare_path(cfg, &repo)?;
            let res = delete_file_in_bare_repo(
                &disk,
                &branch,
                &path,
                &message,
                &actor_author(actor),
                None,
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "deleted {} on {} ({})",
                    path,
                    res.full_ref,
                    &res.commit_oid[..7.min(res.commit_oid.len())]
                );
            }
            Ok(())
        }
    }
}
