//! Human-readable output for remote commands.

use std::io::{IsTerminal, Write};
use std::process::{Command as Process, Stdio};

use chrono::{DateTime, Utc};
use oath::cli::{GlobalArgs, OutputFormat, Table};
use serde_json::Value;

use crate::cli::forge::{self, LabelAction, MilestoneAction};
use crate::cli::git::{ReleaseAction, ReleaseAssetAction, SearchScope};
use crate::cli::ops::{CiAction, CiRunAction};
use crate::cli::radicle::{IssueAction, PatchAction};
use crate::cli::settings::Settings;
use crate::cli::system::{AliasAction, ConfigAction};
use crate::cli::tracker::text;
use crate::cli::workspace::WorkspaceAction;
use crate::cli::{Command, RepoAction, SystemAction};
use crate::error::Result;

const BOLD: &str = "1";
const DIM: &str = "2";
const RED: &str = "31";
const GREEN: &str = "32";
const CYAN: &str = "36";

/// Text builder that applies colour only on terminals.
struct Page {
    out: String,
    color: bool,
    format: OutputFormat,
}

/// Renders a command result, returning `false` when it has no dedicated view.
pub fn render(command: &Command, value: &Value, global: &GlobalArgs) -> Result<bool> {
    let mut page = Page {
        out: String::new(),
        color: !global.no_color
            && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
            && std::io::stdout().is_terminal(),
        format: global.effective_format(),
    };
    let long = match command {
        Command::Issue(cmd) => issue(&mut page, &cmd.action, value),
        Command::Patch(cmd) => patch(&mut page, &cmd.action, value),
        Command::Repo(cmd) => repo(&mut page, &cmd.action, value),
        Command::System(cmd) => match &cmd.action {
            SystemAction::Alias {
                action: AliasAction::Ls,
            } => {
                page.table(value, &[("NAME", "name"), ("EXPANSION", "expansion")]);
                Some(false)
            }
            SystemAction::Config {
                action: ConfigAction::Ls,
            } => {
                let columns = [
                    ("NAME", "name"),
                    ("VALUE", "value"),
                    ("DESCRIPTION", "description"),
                ];
                page.table(value, &columns);
                Some(false)
            }
            _ => None,
        },
        Command::Workspace(cmd) => match &cmd.action {
            WorkspaceAction::Search(search) => match search.scope {
                Some(SearchScope::Issues(_)) => {
                    page.items(value, "#", true);
                    Some(false)
                }
                Some(SearchScope::Patches(_)) => {
                    page.items(value, "!", true);
                    Some(false)
                }
                _ => None,
            },
            _ => None,
        },
        _ => None,
    };
    match long {
        Some(true) => page_text(&page.out)?,
        Some(false) => print!("{}", page.out),
        None => return Ok(false),
    }
    Ok(true)
}

/// Returns the process exit code: 1 for failed checks or runs, 8 for pending checks.
pub fn exit_code(command: &Command, value: &Value) -> i32 {
    match command {
        Command::Patch(cmd) if matches!(cmd.action, PatchAction::Checks { .. }) => {
            let states = value.as_array().into_iter().flatten();
            let states: Vec<&str> = states.filter_map(|c| text(c, "state")).collect();
            if states.iter().any(|s| matches!(*s, "failure" | "error")) {
                1
            } else if states.contains(&"pending") {
                8
            } else {
                0
            }
        }
        Command::Repo(cmd) => match &cmd.action {
            RepoAction::Ci(ci) => match ci.action {
                CiAction::Run {
                    action: CiRunAction::Watch { .. },
                } => i32::from(forge::run_failed(value)),
                _ => 0,
            },
            _ => 0,
        },
        _ => 0,
    }
}

fn issue(page: &mut Page, action: &IssueAction, value: &Value) -> Option<bool> {
    match action {
        IssueAction::Ls { .. } => page.items(value, "#", false),
        IssueAction::Status { .. } => {
            page.section("Assigned to you", &value["assigned"], "#");
            page.section("Opened by you", &value["created"], "#");
        }
        IssueAction::Show { .. } => {
            page.header(value, "#");
            page.facts(
                value,
                &[("assignees", "assignees"), ("milestone", "milestone")],
            );
            page.body(value);
            return Some(true);
        }
        IssueAction::Develop { .. } => {
            page.line(&format!(
                "Created branch {} for issue #{}",
                s(value, "branch"),
                value["issue"]
            ));
        }
        IssueAction::Transfer { .. } => {
            let moved = &value["issue"];
            page.line(&format!(
                "Transferred to {}#{}",
                s(value, "repo_path"),
                moved["number"]
            ));
        }
        _ => {
            let verb = match action {
                IssueAction::Create { .. } => "Created",
                IssueAction::Comment { target, .. } if target.delete.is_some() => {
                    "Deleted a comment on"
                }
                IssueAction::Comment { target, .. } if target.edit.is_some() => {
                    "Edited a comment on"
                }
                IssueAction::Comment { .. } => "Commented on",
                IssueAction::Close { .. } => "Closed",
                IssueAction::Reopen { .. } => "Reopened",
                IssueAction::Rm { .. } => "Deleted",
                _ => "Updated",
            };
            page.done(verb, "issue #", value);
        }
    }
    Some(false)
}

fn patch(page: &mut Page, action: &PatchAction, value: &Value) -> Option<bool> {
    match action {
        PatchAction::Ls { .. } => page.items(value, "!", false),
        PatchAction::Status { .. } => {
            let current = match &value["current_branch"] {
                Value::Null => Value::Array(Vec::new()),
                patch => Value::Array(vec![patch.clone()]),
            };
            page.section("Current branch", &current, "!");
            page.section("Opened by you", &value["created"], "!");
            page.section("Waiting for your review", &value["review_requested"], "!");
        }
        PatchAction::Show { .. } => {
            page.header(value, "!");
            let branches = format!("{} -> {}", s(value, "head_branch"), s(value, "base_branch"));
            page.fact("branches", &branches);
            page.facts(
                value,
                &[
                    ("reviewers", "requested_reviewers"),
                    ("milestone", "milestone"),
                ],
            );
            for review in value["reviews"].as_array().into_iter().flatten() {
                let line = format!("{} {}", s(review, "reviewer"), s(review, "verdict"));
                page.fact("review", &line);
            }
            page.body(value);
            return Some(true);
        }
        PatchAction::Checks { .. } => page.checks(value),
        PatchAction::Checkout { .. } => {
            page.line(&format!(
                "Checked out patch !{} on {}",
                value["patch"],
                s(value, "branch")
            ));
        }
        PatchAction::Diff {
            name_only, stat, ..
        } => {
            let files = if *name_only || *stat {
                value
            } else {
                &value["files"]
            };
            for file in files.as_array().into_iter().flatten() {
                if *name_only {
                    page.line(file.as_str().unwrap_or_default());
                } else if *stat {
                    let add = page.paint(GREEN, &format!("+{}", file["additions"]));
                    let del = page.paint(RED, &format!("-{}", file["deletions"]));
                    page.line(&format!("{} {add} {del}", s(file, "path")));
                } else {
                    page.diff(&s(file, "patch"));
                }
            }
            return Some(true);
        }
        PatchAction::Merge { auto: false, .. } => {
            let commit = value["merge"]["commit_oid"].as_str().unwrap_or_default();
            page.done("Merged", "patch !", &value["patch"]);
            page.line(&format!("commit {commit}"));
        }
        PatchAction::Stack(cmd) => {
            use crate::cli::radicle::PatchStackAction;
            match &cmd.action {
                PatchStackAction::Show { .. } => {
                    let sid = s(value, "stack_id");
                    if !sid.is_empty() {
                        page.line(&page.paint(BOLD, &format!("Stack {sid}")));
                    }
                    for node in value["nodes"].as_array().into_iter().flatten() {
                        let depth = node["depth"].as_u64().unwrap_or(0) as usize;
                        let indent = "  ".repeat(depth);
                        let marker = if depth == 0 { "●" } else { "└─●" };
                        let num = node["number"].as_u64().unwrap_or(0);
                        let cid = s(node, "change_id");
                        let short_cid: String = cid.chars().take(8).collect();
                        let state = s(node, "state");
                        let title = s(node, "title");
                        page.line(&format!(
                            "{indent}{marker} !{num} [{state}] {short_cid} {title}"
                        ));
                    }
                }
                PatchStackAction::Sync { .. } => {
                    let created = value["created"].as_array().map_or(0, Vec::len);
                    let updated = value["updated"].as_array().map_or(0, Vec::len);
                    let linked = value["linked"].as_u64().unwrap_or(0);
                    page.line(&format!(
                        "Stack synced: {created} created, {updated} updated, {linked} linked"
                    ));
                }
                PatchStackAction::Restack { .. } => {
                    let n = value["restacked"].as_array().map_or(0, Vec::len);
                    page.line(&format!(
                        "Restacked {n} patch(es) in {}",
                        s(value, "stack_id")
                    ));
                }
                PatchStackAction::Merge { .. } => {
                    let n = value["merged"].as_array().map_or(0, Vec::len);
                    page.line(&format!("Merged {n} patch(es) in {}", s(value, "stack_id")));
                }
                PatchStackAction::Create { .. } => page.done("Updated stack on", "patch !", value),
            }
        }
        PatchAction::Mergeable { .. } | PatchAction::Review(_) | PatchAction::Queue(_) => {
            return None;
        }
        _ => {
            let verb = match action {
                PatchAction::Create { .. } => "Created",
                PatchAction::Revert { .. } => "Created revert",
                PatchAction::Comment { target, .. } if target.delete.is_some() => {
                    "Deleted a comment on"
                }
                PatchAction::Comment { target, .. } if target.edit.is_some() => {
                    "Edited a comment on"
                }
                PatchAction::Comment { .. } => "Commented on",
                PatchAction::Close { .. } => "Closed",
                PatchAction::Reopen { .. } => "Reopened",
                PatchAction::Merge { .. } => "Enabled auto-merge for",
                _ => "Updated",
            };
            page.done(verb, "patch !", value);
        }
    }
    Some(false)
}

fn repo(page: &mut Page, action: &RepoAction, value: &Value) -> Option<bool> {
    match action {
        RepoAction::Show { readme: true, .. } => {
            page.line(&s(value, "content"));
            return Some(true);
        }
        RepoAction::Show { .. } => {
            let title = page.paint(BOLD, &s(value, "path"));
            page.line(&title);
            let description = s(value, "description");
            if !description.is_empty() {
                page.line(&description);
            }
            let private = value["private"] == true;
            page.fact("visibility", if private { "private" } else { "public" });
            for flag in ["archived", "is_template"] {
                if value[flag] == true {
                    page.fact("flag", flag.trim_start_matches("is_"));
                }
            }
            let facts = [
                ("branch", "default_branch"),
                ("language", "primary_language"),
                ("topics", "topics"),
                ("radicle", "rid"),
            ];
            page.facts(value, &facts);
            let stars = value["stars"].as_array().map_or(0, Vec::len);
            page.fact("stars", &stars.to_string());
            for (label, key) in [("pushed", "pushed_at"), ("created", "created_at")] {
                page.fact(label, &ago(&s(value, key)));
            }
        }
        RepoAction::Create { .. } => {
            page.line(&format!("Created repository {}", s(value, "path")));
        }
        RepoAction::Git(git_cmd) => {
            use crate::cli::git::RepoGitAction;
            match &git_cmd.action {
                RepoGitAction::Evolog { .. } => {
                    let div = if value["divergent"] == true {
                        " [divergent]"
                    } else {
                        ""
                    };
                    page.line(&page.paint(BOLD, &format!("Evolog {}{div}", s(value, "change_id"))));
                    page.table(
                        &value["entries"],
                        &[
                            ("COMMIT", "short_oid"),
                            ("VISIBLE", "visible"),
                            ("OPERATION", "operation_description"),
                            ("SUBJECT", "subject"),
                        ],
                    );
                }
                RepoGitAction::Ops { .. } => page.table(
                    value,
                    &[
                        ("OP", "short_id"),
                        ("USER", "user"),
                        ("DESCRIPTION", "description"),
                    ],
                ),
                RepoGitAction::Undo { .. } => {
                    let prefix = if value["dry_run"] == true {
                        "[dry-run] "
                    } else {
                        ""
                    };
                    page.line(&format!(
                        "{prefix}Undo {} -> {}",
                        s(value, "undone_op_id"),
                        s(value, "restored_op_id")
                    ));
                    page.table(
                        &value["bookmark_changes"],
                        &[("BOOKMARK", "name"), ("FROM", "from_oid"), ("TO", "to_oid")],
                    );
                }
                RepoGitAction::Interdiff { .. } => {
                    page.line(&page.paint(
                        BOLD,
                        &format!(
                            "Interdiff (+{} -{}, {} files)",
                            value["total_additions"],
                            value["total_deletions"],
                            value["files"].as_array().map_or(0, Vec::len)
                        ),
                    ));
                    page.table(
                        &value["files"],
                        &[
                            ("STATUS", "status"),
                            ("PATH", "path"),
                            ("+", "additions"),
                            ("-", "deletions"),
                        ],
                    );
                }
                _ => return None,
            }
        }
        RepoAction::Browse { .. } => page.line(&s(value, "url")),
        RepoAction::Label {
            action: LabelAction::Ls { .. },
        } => page.table(
            value,
            &[
                ("NAME", "name"),
                ("COLOR", "color"),
                ("ISSUES", "open_issues"),
                ("PATCHES", "open_patches"),
                ("DESCRIPTION", "description"),
            ],
        ),
        RepoAction::Milestone { action } => match action {
            MilestoneAction::Ls { .. } => page.table(
                value,
                &[
                    ("TITLE", "title"),
                    ("STATE", "state"),
                    ("DUE", "due_on"),
                    ("OPEN", "open_items"),
                    ("CLOSED", "closed_items"),
                    ("DESCRIPTION", "description"),
                ],
            ),
            MilestoneAction::Show { .. } => {
                let title = page.paint(BOLD, &s(value, "title"));
                page.line(&title);
                page.facts(value, &[("state", "state"), ("due", "due_on")]);
                page.line(&s(value, "description"));
                page.section("Issues", &value["issues"], "#");
                page.section("Patches", &value["patches"], "!");
            }
            _ => return None,
        },
        RepoAction::Release(cmd) => match &cmd.action {
            ReleaseAction::Ls { .. } => page.table(
                value,
                &[
                    ("TAG", "tag"),
                    ("TITLE", "title"),
                    ("AUTHOR", "author"),
                    ("CREATED", "created_at"),
                ],
            ),
            ReleaseAction::Show { .. } => {
                let title = format!("{} {}", s(value, "tag"), s(value, "title"));
                let title = page.paint(BOLD, &title);
                page.line(&title);
                page.fact("author", &s(value, "author"));
                page.fact("created", &ago(&s(value, "created_at")));
                page.fact("commit", &s(value, "target_commit_oid"));
                page.line(&format!("\n{}\n", s(value, "body")));
                if value["links"].as_array().is_some_and(|l| !l.is_empty()) {
                    page.table(&value["links"], ASSET_COLUMNS);
                }
                return Some(true);
            }
            ReleaseAction::Asset { action } => match action {
                ReleaseAssetAction::Ls { .. } | ReleaseAssetAction::Upload { .. } => {
                    page.table(value, ASSET_COLUMNS);
                }
                ReleaseAssetAction::Download { .. } => {
                    page.table(value, &[("FILE", "path"), ("SIZE", "size")]);
                }
                _ => return None,
            },
            _ => return None,
        },
        RepoAction::Ci(cmd) => match &cmd.action {
            CiAction::Status { .. } => page.checks(value),
            CiAction::Run { action } => match action {
                CiRunAction::Ls { .. } => page.table(
                    value,
                    &[
                        ("ID", "id"),
                        ("STATUS", "status"),
                        ("BRANCH", "branch"),
                        ("COMMIT", "commit_oid"),
                        ("CREATED", "created_at"),
                    ],
                ),
                CiRunAction::Show { .. } | CiRunAction::Watch { .. } => {
                    let title = page.paint(BOLD, &format!("run {}", s(value, "id")));
                    let status = page.status(&s(value, "status"));
                    page.line(&format!("{title}  {status}"));
                    page.facts(
                        value,
                        &[
                            ("branch", "branch"),
                            ("commit", "commit_oid"),
                            ("error", "error"),
                        ],
                    );
                    page.table(
                        &value["jobs"],
                        &[
                            ("JOB", "name"),
                            ("STATUS", "status"),
                            ("ID", "id"),
                            ("ERROR", "error"),
                        ],
                    );
                }
                CiRunAction::Log { .. } => {
                    for log in value.as_array().into_iter().flatten() {
                        let title = page.paint(BOLD, &format!("==> {}", s(log, "name")));
                        page.line(&title);
                        let body = text(log, "log").map_or_else(|| s(log, "detail"), clean);
                        page.line(&body);
                    }
                    return Some(true);
                }
                _ => return None,
            },
            _ => return None,
        },
        _ => return None,
    }
    Some(false)
}

const ASSET_COLUMNS: &[(&str, &str)] = &[
    ("NAME", "name"),
    ("SIZE", "size"),
    ("PLATFORM", "platform"),
    ("SHA256", "sha256"),
];

impl Page {
    fn line(&mut self, line: &str) {
        self.out.push_str(line);
        self.out.push('\n');
    }

    fn paint(&self, code: &str, value: &str) -> String {
        if self.color {
            format!("\u{1b}[{code}m{value}\u{1b}[0m")
        } else {
            value.to_string()
        }
    }

    fn status(&self, status: &str) -> String {
        match status {
            "success" | "succeeded" | "open" | "cached" => self.paint(GREEN, status),
            "failure" | "error" | "failed" | "cancelled" | "closed" => self.paint(RED, status),
            _ => self.paint(CYAN, status),
        }
    }

    fn fact(&mut self, label: &str, value: &str) {
        let label = self.paint(DIM, &format!("{label:<10}"));
        self.line(&format!("{label} {value}"));
    }

    /// Prints the non-empty fields among `(label, key)` pairs.
    fn facts(&mut self, value: &Value, fields: &[(&str, &str)]) {
        for (label, key) in fields {
            let cell = cell(&value[*key]);
            if cell != "-" {
                self.fact(label, &cell);
            }
        }
    }

    fn header(&mut self, item: &Value, mark: &str) {
        let title = format!("{mark}{} {}", item["number"], s(item, "title"));
        let title = self.paint(BOLD, &title);
        self.line(&title);
        let mut state = self.status(&s(item, "state"));
        for flag in ["pinned", "locked"] {
            if item[flag] == true {
                state.push_str(&format!(", {flag}"));
            }
        }
        self.fact("state", &state);
        let author = format!("{}, {}", s(item, "author"), ago(&s(item, "created_at")));
        self.fact("author", &author);
        self.facts(item, &[("labels", "labels")]);
    }

    fn body(&mut self, item: &Value) {
        let description = s(item, "description");
        if !description.is_empty() {
            self.line(&format!("\n{}", description.trim_end()));
        }
        for comment in item["comments"].as_array().into_iter().flatten() {
            let id = s(comment, "id");
            let mut head = format!(
                "{}, {}",
                s(comment, "author"),
                ago(&s(comment, "created_at"))
            );
            if let Some(file) = text(&comment["location"], "file_path") {
                head.push_str(&format!(
                    " on {}:{}",
                    clean(file),
                    comment["location"]["line"]
                ));
            }
            if comment["edited_at"].is_string() {
                head.push_str(" (edited)");
            }
            let head = self.paint(CYAN, &head);
            let id = self.paint(DIM, id.get(..8).unwrap_or(&id));
            self.line(&format!(
                "\n{head}  {id}\n{}",
                s(comment, "body").trim_end()
            ));
        }
    }

    /// Prints one confirmation line for a changed issue or patch.
    fn done(&mut self, verb: &str, kind: &str, item: &Value) {
        self.line(&format!(
            "{verb} {kind}{} {}",
            item["number"],
            s(item, "title")
        ));
    }

    fn table(&mut self, value: &Value, columns: &[(&str, &str)]) {
        let headers: Vec<&str> = columns.iter().map(|(header, _)| *header).collect();
        let mut table = Table::new(&headers);
        let rows = value.as_array().map(Vec::as_slice).unwrap_or_default();
        for row in rows {
            table.row(columns.iter().map(|(_, key)| match *key {
                "created_at" | "updated_at" => ago(&s(row, key)),
                "commit_oid" | "commit" => s(row, key).chars().take(8).collect(),
                _ => cell(&row[*key]),
            }));
        }
        self.finish(&table, rows.is_empty());
    }

    fn finish(&mut self, table: &Table, empty: bool) {
        if !empty {
            let text = table.render(self.format);
            self.line(text.trim_end());
        } else if self.format == OutputFormat::Table {
            self.line("(empty)");
        }
    }

    /// Prints issues or patches as a table.
    fn items(&mut self, value: &Value, mark: &str, with_repo: bool) {
        let patches = mark == "!";
        let mut headers = vec!["ID", "TITLE", "STATE", "AUTHOR", "LABELS", "UPDATED"];
        if patches {
            headers.insert(3, "BRANCH");
        }
        let mut table = Table::new(&headers);
        let rows = value.as_array().map(Vec::as_slice).unwrap_or_default();
        for item in rows {
            let repo = if with_repo {
                s(item, "repo_path")
            } else {
                String::new()
            };
            let mut row = vec![
                format!("{repo}{mark}{}", item["number"]),
                s(item, "title"),
                s(item, "state"),
                s(item, "author"),
                cell(&item["labels"]),
                ago(&s(item, "updated_at")),
            ];
            if patches {
                row.insert(3, s(item, "head_branch"));
            }
            table.row(row);
        }
        self.finish(&table, rows.is_empty());
    }

    fn section(&mut self, title: &str, items: &Value, mark: &str) {
        let title = self.paint(BOLD, title);
        self.line(&title);
        self.items(items, mark, false);
        self.line("");
    }

    fn checks(&mut self, value: &Value) {
        self.table(
            value,
            &[
                ("CHECK", "context"),
                ("STATE", "state"),
                ("COMMIT", "commit"),
                ("DESCRIPTION", "description"),
                ("URL", "target_url"),
            ],
        );
    }

    fn diff(&mut self, patch: &str) {
        for line in patch.lines() {
            let code = match line.as_bytes().first() {
                _ if line.starts_with("+++") || line.starts_with("---") => BOLD,
                _ if line.starts_with("diff ") => BOLD,
                Some(b'+') => GREEN,
                Some(b'-') => RED,
                Some(b'@') => CYAN,
                _ => {
                    self.line(line);
                    continue;
                }
            };
            let painted = self.paint(code, line);
            self.line(&painted);
        }
    }
}

/// Reads a string field with terminal control characters removed.
fn s(value: &Value, key: &str) -> String {
    clean(text(value, key).unwrap_or_default())
}

fn clean(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect()
}

fn cell(value: &Value) -> String {
    let text = match value {
        Value::Null => String::new(),
        Value::String(text) => clean(text).replace('\n', " "),
        Value::Array(items) => items.iter().map(cell).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    };
    if text.is_empty() { "-".into() } else { text }
}

/// Formats a timestamp relative to now.
fn ago(raw: &str) -> String {
    let Ok(at) = raw.parse::<DateTime<Utc>>() else {
        return "-".into();
    };
    let seconds = (Utc::now() - at).num_seconds().max(0);
    let units = [
        (31_536_000, "year"),
        (2_592_000, "month"),
        (86_400, "day"),
        (3_600, "hour"),
        (60, "minute"),
    ];
    for (size, name) in units {
        let count = seconds / size;
        if count > 0 {
            let plural = if count == 1 { "" } else { "s" };
            return format!("{count} {name}{plural} ago");
        }
    }
    "just now".into()
}

/// Prints text through the configured pager on a terminal.
fn page_text(text: &str) -> Result<()> {
    let env = |key: &str| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
    let pager = env("VECO_PAGER")
        .or_else(|| Settings::load().ok()?.get("pager").map(Into::into))
        .or_else(|| env("PAGER"))
        .unwrap_or_else(|| "less".into());
    if std::io::stdout().is_terminal() && pager != "cat" {
        let mut cmd = Process::new("sh");
        cmd.args(["-c", &pager]).stdin(Stdio::piped());
        if env("LESS").is_none() {
            cmd.env("LESS", "FRX");
        }
        if let Ok(mut child) = cmd.spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            if child.wait()?.code() != Some(127) {
                return Ok(());
            }
        }
    }
    print!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn times_are_relative() {
        let at = |d: Duration| ago(&(Utc::now() - d).to_rfc3339());
        assert_eq!(at(Duration::seconds(5)), "just now");
        assert_eq!(at(Duration::minutes(1)), "1 minute ago");
        assert_eq!(at(Duration::days(3)), "3 days ago");
        assert_eq!(ago("nonsense"), "-");
    }

    #[test]
    fn escape_sequences_are_removed() {
        assert_eq!(clean("a\u{1b}[31mb\nc"), "a[31mb\nc");
    }
}
