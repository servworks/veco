//! Argument preprocessing: aliases, extensions, repository inference, and output filters.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::{Command as Process, Stdio};

use clap::{Arg, Command, CommandFactory};
use serde_json::Value;

use crate::cli::settings::Settings;
use crate::cli::{Cli, extension, filter, workdir};
use crate::error::{Result, VecoError};

/// Commands started by services, Git, or OpenSSH, whose arguments are never rewritten.
const PASSTHROUGH: &[&str] = &[
    "serve",
    "admin",
    "hook",
    "ssh-keys",
    "ssh-serve",
    "__ssh-transport",
];

/// Variable that keeps errors readable when only standard output is filtered.
pub const PLAIN_ERRORS: &str = "VECO_PLAIN_ERRORS";

/// Repository commands whose first positional names the repository.
const PATH_COMMANDS: &[&str] = &[
    "show",
    "summary",
    "edit",
    "archive",
    "star",
    "watch",
    "fork",
    "sync-fork",
    "browse",
];

/// Arguments ready for parsing, with optional output shaping.
#[derive(Debug, Default)]
pub struct Prepared {
    /// Rewritten argument list including the program name.
    pub args: Vec<OsString>,
    /// jq program applied to the JSON output.
    pub jq: Option<String>,
    /// Fields kept in the JSON output.
    pub fields: Vec<String>,
}

/// Command line position data collected by walking the command tree.
#[derive(Debug)]
struct Walk {
    leaf: Command,
    path: Vec<String>,
    leaf_at: usize,
    positionals: Vec<usize>,
    options: Vec<Opt>,
}

/// Long or short option occurrence covering `start..end` of the arguments.
#[derive(Debug)]
struct Opt {
    id: String,
    start: usize,
    end: usize,
    value: Option<String>,
}

/// Rewrites the process arguments, running aliases and extensions that replace a core command.
pub fn prepare(raw: Vec<OsString>) -> Result<Prepared> {
    let untouched = |args| Prepared {
        args,
        ..Prepared::default()
    };
    let Some(mut args) = raw
        .iter()
        .map(|a| a.to_str().map(ToString::to_string))
        .collect::<Option<Vec<String>>>()
    else {
        return Ok(untouched(raw));
    };
    let mut root = Cli::command();
    root.build();

    if let Some(at) = root_command_index(&root, &args) {
        let name = args[at].clone();
        if PASSTHROUGH.contains(&name.as_str()) {
            return Ok(untouched(raw));
        }
        if root.find_subcommand(&name).is_none() && name != "help" {
            if let Some(expansion) = Settings::load()?.aliases.get(&name) {
                args = expand_alias(expansion, &args, at)?;
            } else if let Some(program) = extension::find(&name) {
                run_and_exit(Process::new(program).args(&args[at + 1..]))?;
            }
        }
    }

    let Some(walk) = walk(&root, &args) else {
        return Ok(untouched(args.into_iter().map(Into::into).collect()));
    };
    rewrite(&args, &walk, |walk| {
        workdir::infer_repo(
            walk.option("global_url"),
            walk.option("global_server"),
            walk.option("global_config").map(PathBuf::from).as_deref(),
        )
    })
}

impl Walk {
    /// Returns the last value given for an option.
    fn option(&self, id: &str) -> Option<&str> {
        let mut found = self.options.iter().rev().filter(|o| o.id == id);
        found.next()?.value.as_deref()
    }
}

impl Prepared {
    /// Runs the command as a child process and prints its shaped JSON output.
    pub fn run_filtered(&self) -> Result<i32> {
        let out = Process::new(std::env::current_exe()?)
            .args(&self.args[1..])
            .env(PLAIN_ERRORS, "1")
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .output()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for value in serde_json::Deserializer::from_str(&text).into_iter::<Value>() {
            let mut value = value.map_err(|_| {
                VecoError::InvalidInput("this command has no JSON output to filter".into())
            })?;
            if !self.fields.is_empty() {
                value = filter::select_fields(value, &self.fields)?;
            }
            match &self.jq {
                Some(program) => {
                    for line in filter::jq(&value, program)? {
                        println!("{line}");
                    }
                }
                None => println!("{}", serde_json::to_string_pretty(&value)?),
            }
        }
        Ok(out.status.code().unwrap_or(1))
    }
}

fn run_and_exit(cmd: &mut Process) -> Result<()> {
    let status = cmd.status()?;
    std::process::exit(status.code().unwrap_or(1));
}

/// Finds the option matching a flag token and whether it consumes the next token.
fn match_flag(
    cmd: &Command,
    token: &str,
    has_next: bool,
) -> Option<(String, Option<String>, bool)> {
    let consumes = |arg: &Arg| {
        arg.get_action().takes_values() && arg.get_num_args().is_none_or(|n| n.min_values() > 0)
    };
    if let Some(long) = token.strip_prefix("--") {
        let (name, inline) = match long.split_once('=') {
            Some((name, value)) => (name, Some(value.to_string())),
            None => (long, None),
        };
        let arg = cmd.get_arguments().find(|a| {
            a.get_long() == Some(name) || a.get_all_aliases().is_some_and(|all| all.contains(&name))
        })?;
        let next = inline.is_none() && has_next && consumes(arg);
        return Some((arg.get_id().to_string(), inline, next));
    }
    let cluster = &token[1..];
    for (at, short) in cluster.char_indices() {
        let arg = cmd.get_arguments().find(|a| {
            a.get_short() == Some(short)
                || a.get_all_short_aliases()
                    .is_some_and(|all| all.contains(&short))
        })?;
        let rest = &cluster[at + short.len_utf8()..];
        if consumes(arg) {
            let inline = (!rest.is_empty()).then(|| rest.trim_start_matches('=').to_string());
            let next = inline.is_none() && has_next;
            return Some((arg.get_id().to_string(), inline, next));
        }
        if rest.is_empty() {
            return Some((arg.get_id().to_string(), None, false));
        }
    }
    None
}

fn root_command_index(root: &Command, args: &[String]) -> Option<usize> {
    let mut i = 1;
    while i < args.len() {
        if !args[i].starts_with('-') {
            return Some(i);
        }
        let (_, _, next) = match_flag(root, &args[i], i + 1 < args.len())?;
        i += 1 + usize::from(next);
    }
    None
}

/// Descends to the invoked subcommand, returning `None` for help, version, or unknown commands.
fn walk(root: &Command, args: &[String]) -> Option<Walk> {
    let mut leaf = root;
    let mut found = Walk {
        leaf: Command::new("veco"),
        path: Vec::new(),
        leaf_at: 0,
        positionals: Vec::new(),
        options: Vec::new(),
    };
    let mut i = 1;
    while i < args.len() {
        let token = &args[i];
        if token == "--" {
            found.positionals.extend(i + 1..args.len());
            break;
        }
        if token.starts_with('-') && token.len() > 1 {
            if matches!(token.as_str(), "-h" | "--help" | "-V" | "--version") {
                return None;
            }
            let start = i;
            if let Some((id, inline, next)) = match_flag(leaf, token, i + 1 < args.len()) {
                i += usize::from(next);
                found.options.push(Opt {
                    id,
                    start,
                    end: i + 1,
                    value: inline.or_else(|| next.then(|| args[i].clone())),
                });
            }
        } else if let Some(sub) = leaf
            .find_subcommand(token)
            .filter(|_| found.positionals.is_empty())
        {
            leaf = sub;
            found.path.push(sub.get_name().to_string());
            found.leaf_at = i;
        } else if leaf.has_subcommands() && leaf.get_positionals().next().is_none() {
            return None;
        } else {
            found.positionals.push(i);
        }
        i += 1;
    }
    found.leaf = leaf.clone();
    Some(found)
}

/// Inserts the inferred repository and patch, and extracts output filters.
fn rewrite<F>(args: &[String], walk: &Walk, infer: F) -> Result<Prepared>
where
    F: Fn(&Walk) -> Result<String>,
{
    let explicit = walk.option("repository").map(ToString::to_string);
    let path: Vec<&str> = walk.path.iter().map(String::as_str).collect();
    let expected: Vec<&Arg> = walk.leaf.get_positionals().collect();
    let required = expected.iter().filter(|a| a.is_required_set()).count();
    let given = walk.positionals.len();
    let first = expected.first().map(|a| a.get_id().as_str());
    let eligible = first == Some("repo")
        || matches!(path[..], ["repo", leaf] if PATH_COMMANDS.contains(&leaf)
            || (leaf == "rm" && explicit.is_some()));

    let mut inserted: Vec<String> = Vec::new();
    if eligible {
        let first_given = walk.positionals.first().map(|&i| args[i].as_str());
        let optional = !expected[0].is_required_set();
        let missing = !optional
            && (given < required
                || first_given.is_some_and(|v| !v.contains('/') || v.starts_with(['@', '#'])));
        if let Some(repo) = &explicit {
            inserted.push(repo.clone());
        } else if missing {
            let env = std::env::var("VECO_REPO").ok();
            inserted.push(match env.filter(|v| !v.trim().is_empty()) {
                Some(repo) => repo,
                None => infer(walk)?,
            });
        }
        let wants_patch = path[0] == "patch"
            && expected
                .get(1)
                .is_some_and(|a| a.get_id() == "id" && a.is_required_set());
        if wants_patch && given + inserted.len() < required && !inserted.is_empty() {
            inserted.push(format!("@{}", workdir::current_branch()?));
        }
    }

    let own_repo_flag = walk
        .leaf
        .get_arguments()
        .any(|a| a.get_long() == Some("repo"));
    let takes_context = matches!(path[..], ["system", "api"]);
    if let Some(repo) = &explicit {
        if own_repo_flag && !eligible {
            inserted.extend(["--repo".to_string(), repo.clone()]);
        } else if !eligible && !takes_context {
            return Err(VecoError::InvalidInput(format!(
                "-R/--repository does not apply to `veco {}`",
                path.join(" ")
            )));
        }
    }

    let jq = walk.option("jq").map(ToString::to_string);
    let fields = filter::csv(walk.option("fields"));
    let filtered = jq.is_some() || !fields.is_empty();
    let dropped = |i: usize| {
        walk.options.iter().any(|o| {
            let consumed = match o.id.as_str() {
                "jq" | "fields" => true,
                "repository" => !takes_context,
                _ => false,
            };
            consumed && (o.start..o.end).contains(&i)
        })
    };
    let mut out: Vec<OsString> = Vec::with_capacity(args.len() + inserted.len() + 1);
    for (i, arg) in args.iter().enumerate() {
        if !dropped(i) {
            out.push(arg.into());
        }
        if i == 0 && filtered {
            out.push("--json".into());
        }
        if i == walk.leaf_at && i > 0 {
            out.extend(inserted.iter().map(Into::into));
        }
    }
    Ok(Prepared {
        args: out,
        jq,
        fields,
    })
}

/// Substitutes `$1`-style placeholders and appends unused arguments; `!` aliases run in a shell.
fn expand_alias(expansion: &str, args: &[String], at: usize) -> Result<Vec<String>> {
    let given = &args[at + 1..];
    if let Some(script) = expansion.strip_prefix('!') {
        run_and_exit(Process::new("sh").args(["-c", script, "veco"]).args(given))?;
    }
    let words = shell_words::split(expansion)
        .map_err(|e| VecoError::InvalidInput(format!("invalid alias '{}': {e}", args[at])))?;
    let mut used = vec![false; given.len()];
    let mut out = args[..at].to_vec();
    for word in words {
        let mut text = word;
        for n in (1..=9).rev() {
            let mark = format!("${n}");
            if text.contains(&mark) {
                let value = given.get(n - 1).ok_or_else(|| {
                    VecoError::InvalidInput(format!(
                        "alias '{}' needs at least {n} argument(s)",
                        args[at]
                    ))
                })?;
                used[n - 1] = true;
                text = text.replace(&mark, value);
            }
        }
        out.push(text);
    }
    let rest = given.iter().zip(&used).filter(|(_, used)| !**used);
    out.extend(rest.map(|(arg, _)| arg.clone()));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(line: &str) -> Result<Prepared> {
        let mut root = Cli::command();
        root.build();
        let args: Vec<String> = shell_words::split(line).unwrap();
        let walk = walk(&root, &args).expect("command");
        rewrite(&args, &walk, |_| Ok("me/here".to_string()))
    }

    fn rewritten(line: &str) -> String {
        let args = run(line).unwrap().args;
        let words = args.iter().map(|a| a.to_str().unwrap());
        shell_words::join(words)
    }

    #[test]
    fn repository_is_inserted_only_when_missing() {
        for (line, want) in [
            ("veco issue ls", "veco issue ls me/here"),
            ("veco issue ls a/b", "veco issue ls a/b"),
            (
                "veco issue ls --state all",
                "veco issue ls me/here --state all",
            ),
            ("veco issue show 12", "veco issue show me/here 12"),
            ("veco issue show a/b 12", "veco issue show a/b 12"),
            (
                "veco issue comment 12 hi/there",
                "veco issue comment me/here 12 hi/there",
            ),
            ("veco repo show", "veco repo show me/here"),
            ("veco repo release ls", "veco repo release ls me/here"),
            (
                "veco repo git blob src/main.rs",
                "veco repo git blob me/here src/main.rs",
            ),
            ("veco repo rad status", "veco repo rad status"),
            ("veco repo ls me", "veco repo ls me"),
            ("veco --json issue ls", "veco --json issue ls me/here"),
            ("veco user ls", "veco user ls"),
        ] {
            assert_eq!(rewritten(line), want, "{line}");
        }
    }

    #[test]
    fn explicit_repository_wins_and_is_rejected_where_unused() {
        for (line, want) in [
            ("veco -R a/b issue ls", "veco issue ls a/b"),
            ("veco issue show 3 -R a/b", "veco issue show a/b 3"),
            ("veco repo rm --repository=a/b", "veco repo rm a/b"),
            ("veco repo rad status -Ra/b", "veco repo rad status a/b"),
            ("veco system api -R a/b user", "veco system api -R a/b user"),
        ] {
            assert_eq!(rewritten(line), want, "{line}");
        }
        assert!(run("veco -R a/b user ls").is_err());
    }

    #[test]
    fn deletion_never_infers_a_repository() {
        assert_eq!(rewritten("veco repo rm"), "veco repo rm");
    }

    #[test]
    fn output_filters_are_extracted() {
        let got = run("veco issue ls a/b --jq .[].title --fields number,title").unwrap();
        assert_eq!(got.jq.as_deref(), Some(".[].title"));
        assert_eq!(got.fields, ["number", "title"]);
        assert_eq!(got.args, ["veco", "--json", "issue", "ls", "a/b"]);
    }

    #[test]
    fn aliases_substitute_and_append() {
        let args = |line: &str| shell_words::split(line).unwrap();
        let bugs = "issue ls --label bug --author $1";
        assert_eq!(
            expand_alias(bugs, &args("veco --json bugs bob --limit 3"), 2).unwrap(),
            args("veco --json issue ls --label bug --author bob --limit 3")
        );
        assert!(expand_alias(bugs, &args("veco bugs"), 1).is_err());
    }
}
