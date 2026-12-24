//! End-to-end coverage of the forge CLI: checkout inference, issue and patch workflows, labels,
//! milestones, releases, CI runs, search, raw API access, aliases, and extensions.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use axum::extract::{Path as UrlPath, Query};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};

use veco::auth::AuthService;
use veco::config::VecoConfig;
use veco::events::EventBus;
use veco::http::{AppState, serve_tcp};
use veco::store::{StateStore, TokenScope};

const REPO: &str = "alice/tools/demo";

struct Forge {
    tmp: TempDir,
    url: String,
    alice: String,
    bob: String,
}

struct Ran {
    code: i32,
    out: String,
    err: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.out)
            .unwrap_or_else(|e| panic!("not JSON ({e}): {} {}", self.out, self.err))
    }
}

impl Forge {
    async fn start(cast_url: Option<String>) -> Self {
        static HOOK: OnceLock<()> = OnceLock::new();
        // SAFETY: the variable is set once, to the same value, before any server starts.
        HOOK.get_or_init(|| unsafe {
            std::env::set_var("VECO_HOOK_BIN", env!("CARGO_BIN_EXE_veco"));
        });
        let tmp = tempdir().unwrap();
        let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        cfg.ci.cast_url = cast_url;
        let store = StateStore::open(&cfg.state_dir).unwrap();
        let auth = AuthService::new(store.clone());
        let mut tokens = Vec::new();
        for user in ["alice", "bob"] {
            store.create_user(user, None, None, false, false).unwrap();
            let scopes = vec![TokenScope::Admin];
            tokens.push(auth.create_token(user, "cli", scopes, None).unwrap().0);
        }
        let state = AppState::new(cfg, store, EventBus::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(serve_tcp(state, listener));
        fs::write(
            tmp.path().join("gitconfig"),
            "[user]\n\tname = Alice\n\temail = alice@example.com\n[init]\n\tdefaultBranch = main\n",
        )
        .unwrap();
        let bob = tokens.pop().unwrap();
        let alice = tokens.pop().unwrap();
        Self {
            tmp,
            url,
            alice,
            bob,
        }
    }

    /// Adds an ACL rule for bob on the test repository through the local CLI.
    fn allow_bob(&self, action: &str) {
        let dirs = ["repos", "state"].map(|d| self.tmp.path().join(d).display().to_string());
        let mut cmd = self.command("veco", self.tmp.path());
        cmd.env_remove("VECO_URL").env_remove("VECO_TOKEN");
        cmd.args(["--local", "--repos-dir", &dirs[0], "--state-dir", &dirs[1]]);
        cmd.args([
            "user",
            "acl",
            "grant",
            "--id",
            "bob",
            "--principals",
            "user:bob",
        ]);
        cmd.args(["--paths", REPO, "--actions", action]);
        let ran = Self::finish(cmd);
        assert_eq!(ran.code, 0, "{}{}", ran.out, ran.err);
    }

    fn dir(&self, name: &str) -> PathBuf {
        let dir = self.tmp.path().join(name);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn command(&self, program: &str, dir: &Path) -> Command {
        let bin = Path::new(env!("CARGO_BIN_EXE_veco")).parent().unwrap();
        let path = std::env::var("PATH").unwrap_or_default();
        let mut cmd = Command::new(program);
        cmd.current_dir(dir)
            .env("PATH", format!("{}:{path}", bin.display()))
            .env("HOME", self.tmp.path())
            .env("XDG_CONFIG_HOME", self.tmp.path().join("config"))
            .env("XDG_DATA_HOME", self.tmp.path().join("data"))
            .env("XDG_STATE_HOME", self.tmp.path().join("xdg-state"))
            .env("GIT_CONFIG_GLOBAL", self.tmp.path().join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("VECO_URL", &self.url)
            .env("VECO_TOKEN", &self.alice)
            .env_remove("VECO_REPO")
            .env_remove("VECO_REPOS_DIR")
            .env_remove("VECO_STATE_DIR")
            .stdin(Stdio::null());
        cmd
    }

    fn finish(mut cmd: Command) -> Ran {
        let out = cmd.output().unwrap();
        Ran {
            code: out.status.code().unwrap_or(-1),
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn run(&self, dir: &Path, args: &[&str]) -> Ran {
        let mut cmd = self.command("veco", dir);
        cmd.args(args);
        Self::finish(cmd)
    }

    fn run_as_bob(&self, dir: &Path, args: &[&str]) -> Ran {
        let mut cmd = self.command("veco", dir);
        cmd.args(args).env("VECO_TOKEN", &self.bob);
        Self::finish(cmd)
    }

    fn ok(&self, dir: &Path, args: &[&str]) -> String {
        let ran = self.run(dir, args);
        assert_eq!(ran.code, 0, "veco {args:?}: {}{}", ran.out, ran.err);
        ran.out
    }

    fn json(&self, dir: &Path, args: &[&str]) -> Value {
        let ran = self.run(dir, &[args, &["--json"]].concat());
        assert_eq!(ran.code, 0, "veco {args:?}: {}{}", ran.out, ran.err);
        ran.json()
    }

    fn git(&self, dir: &Path, args: &[&str]) -> String {
        let mut cmd = self.command("git", dir);
        cmd.args(args);
        let ran = Self::finish(cmd);
        assert_eq!(ran.code, 0, "git {args:?}: {}{}", ran.out, ran.err);
        ran.out.trim().to_string()
    }

    fn commit(&self, dir: &Path, file: &str, message: &str) {
        fs::write(dir.join(file), format!("{message}\n")).unwrap();
        self.git(dir, &["add", file]);
        self.git(dir, &["commit", "--quiet", "-m", message]);
    }

    /// Creates the test repository from a local checkout and returns the checkout.
    fn checkout(&self) -> PathBuf {
        let dir = self.dir("work");
        self.git(&dir, &["init", "--quiet"]);
        self.commit(&dir, "README.md", "initial commit");
        self.ok(&dir, &["repo", "create", REPO, "--source", ".", "--push"]);
        dir
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issues_from_a_checkout() {
    let forge = Forge::start(None).await;
    let work = forge.checkout();
    let outside = forge.dir("outside");

    // Repository inference and its failure outside a checkout.
    assert_eq!(forge.json(&work, &["repo", "show"])["path"], REPO);
    let lost = forge.run(&outside, &["issue", "ls"]);
    assert_eq!(lost.code, 2, "{}", lost.err);
    assert!(lost.err.contains("-R"), "{}", lost.err);
    assert_eq!(
        forge.json(&outside, &["-R", REPO, "issue", "ls"]),
        json!([])
    );

    // Creation, filters, and output shaping.
    let untitled = forge.run(&work, &["issue", "create"]);
    assert_eq!(untitled.code, 2, "{}", untitled.err);
    let args = [
        "issue",
        "create",
        "-t",
        "Login broken",
        "-b",
        "steps",
        "-l",
        "bug",
        "-a",
        "@me",
    ];
    let issue = forge.json(&work, &args);
    assert_eq!(issue["assignees"], json!(["alice"]));
    forge.ok(&work, &["issue", "create", "-t", "Second"]);
    let titles = forge.ok(&work, &["issue", "ls", "--jq", ".[].title"]);
    assert_eq!(titles, "Login broken\nSecond\n");
    let mine = forge.run(
        &work,
        &["issue", "ls", "-a", "@me", "--fields", "number,title"],
    );
    assert_eq!(
        mine.json(),
        json!([{ "number": 1, "title": "Login broken" }])
    );
    let status = forge.json(&work, &["issue", "status"]);
    assert_eq!(status["assigned"].as_array().unwrap().len(), 1);
    assert_eq!(status["created"].as_array().unwrap().len(), 2);

    // Labels and milestones propagate to issues.
    forge.ok(&work, &["repo", "label", "create", "bug", "-c", "#FF0000"]);
    assert_eq!(
        forge.run(&work, &["repo", "label", "create", "bug"]).code,
        6
    );
    forge.ok(
        &work,
        &["repo", "label", "edit", "bug", "--new-name", "defect"],
    );
    assert_eq!(
        forge
            .run(&work, &["repo", "label", "edit", "nope", "-d", "x"])
            .code,
        5
    );
    forge.ok(
        &work,
        &["repo", "milestone", "create", "v1", "--due", "2027-01-31"],
    );
    let edit = [
        "issue",
        "edit",
        "1",
        "-m",
        "v1",
        "--add-label",
        "ui",
        "--pin",
    ];
    let edited = forge.json(&work, &edit);
    assert_eq!(edited["labels"], json!(["defect", "ui"]));
    assert_eq!(edited["milestone"], "v1");
    assert_eq!(edited["pinned"], true);
    assert_eq!(forge.run(&work, &["issue", "edit", "1"]).code, 2);
    assert_eq!(
        forge.run(&work, &["issue", "edit", "1", "-m", "v9"]).code,
        5
    );
    forge.ok(
        &work,
        &["repo", "milestone", "edit", "v1", "--new-title", "v1.0"],
    );
    let milestone = forge.json(&work, &["repo", "milestone", "show", "v1.0"]);
    assert_eq!(milestone["issues"][0]["number"], 1);
    assert_eq!(milestone["open_items"], 1);
    let labels = forge.json(&work, &["repo", "label", "ls"]);
    assert_eq!(labels[0]["name"], "defect");
    assert_eq!(labels[0]["color"], "ff0000");
    assert_eq!(labels[0]["open_issues"], 1);

    // Comment editing, ownership, and conversation locks.
    let outsider = forge.run_as_bob(&outside, &["-R", REPO, "issue", "comment", "1", "hi"]);
    assert_eq!(outsider.code, 4, "{}", outsider.err);
    forge.allow_bob("issue:write");
    let joined = forge.run_as_bob(&outside, &["-R", REPO, "issue", "comment", "2", "hi"]);
    assert_eq!(joined.code, 0, "{}", joined.err);
    forge.ok(&work, &["issue", "comment", "1", "first"]);
    let noted = forge.json(&work, &["issue", "comment", "1", "fixed", "--edit", "last"]);
    assert_eq!(noted["comments"][0]["body"], "fixed");
    let comment = noted["comments"][0]["id"].as_str().unwrap().to_string();
    let steal = [
        "-R", REPO, "issue", "comment", "1", "mine", "--edit", &comment,
    ];
    assert_eq!(forge.run_as_bob(&outside, &steal).code, 4);
    forge.ok(&work, &["issue", "edit", "1", "--lock"]);
    let locked = forge.run_as_bob(&outside, &["-R", REPO, "issue", "comment", "1", "hi"]);
    assert_eq!(locked.code, 6, "{}", locked.err);
    forge.ok(&work, &["issue", "comment", "1", "owner may"]);
    let after = forge.json(&work, &["issue", "comment", "1", "--delete", "last"]);
    assert_eq!(after["comments"].as_array().unwrap().len(), 1);

    // Lifecycle, transfer, and deletion keep the remaining numbers stable.
    let close = ["issue", "close", "1", "-r", "completed", "-c", "done"];
    let closed = forge.json(&work, &close);
    assert_eq!(closed["state"], "closed");
    assert_eq!(closed["close_reason"], "completed");
    assert_eq!(closed["comments"].as_array().unwrap().len(), 2);
    forge.ok(&work, &["repo", "create", "alice/other"]);
    let moved = forge.json(&work, &["issue", "transfer", "2", "alice/other"]);
    assert_eq!(moved["issue"]["title"], "Second");
    assert_eq!(forge.run(&work, &["issue", "rm", "1"]).code, 2);
    assert_eq!(
        forge
            .run_as_bob(&outside, &["-R", REPO, "issue", "rm", "1", "-y"])
            .code,
        4
    );
    forge.ok(&work, &["issue", "rm", "1", "--yes"]);
    let left = forge.json(&work, &["issue", "ls", "-s", "all"]);
    assert_eq!(left.as_array().unwrap().len(), 1);
    assert_eq!(left[0]["number"], 2);

    // Human output is a table with relative times.
    let table = forge.ok(&work, &["issue", "ls", "-s", "all"]);
    assert!(table.starts_with("ID"), "{table}");
    assert!(
        table.contains("#2") && table.contains("just now"),
        "{table}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn patches_from_a_checkout() {
    let forge = Forge::start(None).await;
    let work = forge.checkout();
    forge.ok(&work, &["issue", "create", "-t", "Login broken"]);

    // A patch from an issue branch with commit-derived text.
    let on_base = forge.run(&work, &["patch", "create", "--fill"]);
    assert_eq!(on_base.code, 2, "{}", on_base.err);
    forge.ok(&work, &["issue", "develop", "1", "--checkout"]);
    let branch = forge.git(&work, &["branch", "--show-current"]);
    assert_eq!(branch, "issue-1-login-broken");
    forge.commit(&work, "login.txt", "fix: login");
    let patch = forge.json(&work, &["patch", "create", "--fill", "-d", "-r", "bob"]);
    assert_eq!(patch["title"], "fix: login");
    assert_eq!(patch["state"], "draft");
    assert_eq!(patch["requested_reviewers"], json!(["bob"]));

    // Commands without a number act on the current branch.
    let status = forge.json(&work, &["patch", "status"]);
    assert_eq!(status["current_branch"]["number"], 1);
    let edit = [
        "patch",
        "edit",
        "--ready",
        "-t",
        "Fix login",
        "--add-label",
        "ui",
    ];
    let edited = forge.json(&work, &edit);
    assert_eq!(edited["state"], "open");
    assert_eq!(edited["title"], "Fix login");
    assert_eq!(edited["labels"], json!(["ui"]));
    assert_eq!(
        forge.ok(&work, &["pr", "diff", "--name-only"]),
        "login.txt\n"
    );
    let reviews = forge.run_as_bob(&work, &["patch", "ls", "-r", "@me", "--json"]);
    assert_eq!(reviews.json()[0]["number"], 1);

    // Check states map to exit codes.
    let head = forge.git(&work, &["rev-parse", "HEAD"]);
    for (state, code) in [("pending", 8), ("failure", 1), ("success", 0)] {
        let set = ["repo", "ci", "set", "--commit", &head, "--state", state];
        forge.ok(&work, &set);
        assert_eq!(forge.run(&work, &["patch", "checks"]).code, code, "{state}");
    }

    // The base branch moves on and the patch catches up.
    forge.git(&work, &["checkout", "--quiet", "main"]);
    forge.commit(&work, "other.txt", "feat: other");
    let header = format!("http.extraHeader=Authorization: Bearer {}", forge.alice);
    forge.git(&work, &["-c", &header, "push", "--quiet", "origin", "main"]);
    let synced = forge.json(&work, &["patch", "update", "1", "--sync-base"]);
    assert_ne!(synced["head_oid"], json!(head));
    let files = forge.ok(&work, &["patch", "diff", "1", "--name-only"]);
    assert_eq!(files, "login.txt\n");

    // Checkout by number fast-forwards the existing branch.
    forge.ok(&work, &["patch", "checkout", "1"]);
    assert_eq!(
        forge.git(&work, &["rev-parse", "HEAD"]),
        synced["head_oid"].as_str().unwrap()
    );
    assert!(work.join("other.txt").exists());

    // Merge, then revert through a second patch.
    let merged = forge.json(&work, &["patch", "merge", "1", "--delete-branch"]);
    assert_eq!(merged["patch"]["state"], "merged");
    let revert = forge.json(&work, &["patch", "revert", "1"]);
    assert_eq!(revert["title"], "Revert \"Fix login\"");
    let number = revert["number"].to_string();
    let files = forge.ok(&work, &["patch", "diff", &number, "--name-only"]);
    assert_eq!(files, "login.txt\n");
    let close = ["patch", "close", &number, "-c", "keeping it", "-d"];
    assert_eq!(forge.json(&work, &close)["state"], "archived");
    let branches = forge.ok(&work, &["repo", "branch", "ls", "--jq", ".[].name"]);
    assert_eq!(branches, "main\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn releases_repositories_and_search() {
    let forge = Forge::start(None).await;
    let work = forge.checkout();
    let release = ["repo", "release", "create"];

    // Assets round-trip with generated notes, also for tags with slashes.
    fs::write(work.join("tool.bin"), b"\x00binary\r\n--data").unwrap();
    forge.ok(&work, &[&release[..], &["v1", "-t", "First"]].concat());
    let made = [
        &release[..],
        &[
            "rel/2",
            "tool.bin",
            "--generate-notes",
            "--notes-from",
            "v1",
        ],
    ];
    let made = forge.json(&work, &[&["-R", REPO][..], &made.concat()].concat());
    assert_eq!(made["links"][0]["name"], "tool.bin");
    let missing = [&release[..], &["v3", "absent.bin"]].concat();
    assert_eq!(forge.run(&work, &missing).code, 2);
    let tags = forge.ok(
        &work,
        &["repo", "release", "ls", "--jq", "map(.tag) | sort | .[]"],
    );
    assert_eq!(tags, "rel/2\nv1\n");
    let get = [
        "-R", REPO, "repo", "release", "asset", "download", "rel/2", "-D", "out",
    ];
    forge.ok(&work, &get);
    let saved = fs::read(work.join("out/tool.bin")).unwrap();
    assert_eq!(saved, b"\x00binary\r\n--data");
    assert_eq!(forge.run(&work, &get).code, 6);
    forge.ok(&work, &["repo", "release", "edit", "v1", "-b", "notes"]);
    let shown = forge.json(&work, &["repo", "release", "show", "v1"]);
    assert_eq!(shown["title"], "First");
    assert_eq!(shown["body"], "notes");
    forge.ok(&work, &["repo", "release", "rm", "v1"]);
    assert_eq!(forge.run(&work, &["repo", "release", "show", "v1"]).code, 5);

    // Forks default to the caller's namespace and topics change incrementally.
    let outside = forge.dir("outside");
    let forked = forge.run_as_bob(&outside, &["repo", "fork", REPO, "--clone"]);
    assert_eq!(forked.code, 0, "{}", forked.err);
    assert!(outside.join("demo/README.md").exists());
    forge.ok(&work, &["repo", "edit", "--add-topic", "cli,git"]);
    let edited = forge.json(&work, &["repo", "edit", "--remove-topic", "git"]);
    assert_eq!(edited["topics"], json!(["cli"]));
    let topical = forge.ok(&work, &["repo", "ls", "--topic", "cli", "--jq", ".[].path"]);
    assert_eq!(topical, format!("{REPO}\n"));
    forge.ok(
        &outside,
        &["repo", "clone", REPO, "shallow", "--", "--depth", "1"],
    );
    assert!(outside.join("shallow/README.md").exists());

    // The default repository setting overrides remotes.
    forge.ok(&work, &["repo", "default", "bob/demo"]);
    assert_eq!(forge.json(&work, &["repo", "show"])["path"], "bob/demo");
    forge.ok(&work, &["repo", "default", "--unset"]);
    assert_eq!(forge.json(&work, &["repo", "show"])["path"], REPO);
    let url = forge.ok(&work, &["repo", "browse", "--file", "README.md:1", "-n"]);
    assert!(
        url.contains("/blob/") && url.trim().ends_with("README.md#L1"),
        "{url}"
    );

    // Search spans repositories but hides private ones from other users.
    forge.ok(&work, &["issue", "create", "-t", "Crash on start"]);
    forge.ok(&work, &["repo", "create", "alice/secret", "--private"]);
    forge.ok(
        &work,
        &[
            "-R",
            "alice/secret",
            "issue",
            "create",
            "-t",
            "Crash in secret",
        ],
    );
    let search = ["workspace", "search", "issues", "crash", "--json"];
    assert_eq!(
        forge.run(&work, &search).json().as_array().unwrap().len(),
        2
    );
    let visible = forge.run_as_bob(&work, &search).json();
    assert_eq!(visible.as_array().unwrap().len(), 1);
    assert_eq!(visible[0]["repo_path"], REPO);
    let code = forge.json(&work, &["workspace", "search", "initial"]);
    assert_eq!(code[0]["location"], "README.md");
    let repos = ["workspace", "search", "repos", "secret", "--jq", ".[].path"];
    assert_eq!(forge.ok(&work, &repos), "alice/secret\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_aliases_extensions_and_credentials() {
    let forge = Forge::start(None).await;
    let work = forge.checkout();

    // Raw API requests with placeholders and typed fields.
    let api = |args: &[&str]| forge.run(&work, &[&["system", "api"], args].concat());
    let made = api(&["veco/repo/{repo}/-/issues", "--raw-field", "title=42"]);
    assert_eq!(made.json()["title"], "42");
    let listed = api(&["veco/repo/{repo}/-/issues", "--jq", "length"]);
    assert_eq!(listed.out, "1\n");
    assert_eq!(api(&["veco/repo/{repo}/-/nothing"]).code, 1);
    assert_eq!(api(&["https://example.com/"]).code, 2);

    // Aliases expand with arguments and cannot shadow commands.
    let alias = ["system", "alias", "set"];
    forge.ok(
        &work,
        &[&alias[..], &["view", "issue show $1 --jq .title"]].concat(),
    );
    assert_eq!(forge.ok(&work, &["view", "1"]), "42\n");
    assert_eq!(
        forge
            .run(&work, &[&alias[..], &["repo", "issue ls"]].concat())
            .code,
        2
    );
    forge.ok(&work, &["system", "alias", "rm", "view"]);
    assert_eq!(forge.run(&work, &["view", "1"]).code, 2);

    // Extensions run as commands and forward arguments.
    forge.ok(&work, &["system", "extension", "create", "hello"]);
    let script = work.join("veco-hello/veco-hello");
    fs::write(&script, "#!/bin/sh\necho \"hi $1\"\nexit 7\n").unwrap();
    forge.ok(&work, &["system", "extension", "install", "./veco-hello"]);
    let ran = forge.run(&work, &["hello", "bob"]);
    assert_eq!((ran.code, ran.out.as_str()), (7, "hi bob\n"));
    forge.ok(&work, &["system", "extension", "rm", "hello", "--yes"]);
    assert!(script.exists());
    assert_eq!(forge.run(&work, &["hello"]).code, 2);

    // Settings are validated.
    let set = ["system", "config", "set"];
    assert_eq!(
        forge
            .run(&work, &[&set[..], &["git-protocol", "ftp"]].concat())
            .code,
        2
    );
    forge.ok(&work, &[&set[..], &["pager", "cat"]].concat());
    assert_eq!(
        forge.ok(&work, &["system", "config", "get", "pager"]),
        "cat\n"
    );

    // The credential helper answers only for the selected server.
    let host = forge.url.trim_start_matches("http://").to_string();
    for (asked, expect) in [(host.as_str(), true), ("example.com", false)] {
        let input = work.join("credential.txt");
        fs::write(&input, format!("protocol=http\nhost={asked}\n\n")).unwrap();
        let mut cmd = forge.command("veco", &work);
        cmd.args(["auth", "git", "credential", "get"]);
        cmd.stdin(fs::File::open(&input).unwrap());
        let given = Forge::finish(cmd);
        assert_eq!(
            given.out.contains(&forge.alice),
            expect,
            "{asked}: {}",
            given.err
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ci_runs_through_cast() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let run = |id: &str, status: &str| {
        json!({
            "id": id, "repo_id": "r1", "branch": "main", "status": status,
            "commit": "0123456789012345678901234567890123456789", "created_at": 1_780_000_000,
        })
    };
    let one = move |id: String| match id.as_str() {
        "good" => run("good", "succeeded"),
        "bad" => run("bad", "failed"),
        _ => json!({ "id": id, "repo_id": "r2", "status": "failed" }),
    };
    let list = one.clone();
    let cast = Router::new()
        .route(
            "/api/v1/repos",
            get(|| async {
                Json(json!([
                    { "id": "r1", "owner": "alice/tools", "name": "demo" },
                    { "id": "r2", "owner": "eve", "name": "hidden" },
                ]))
            }),
        )
        .route(
            "/api/v1/runs",
            get(move |Query(q): Query<Value>| async move {
                assert_eq!(q["repo"], REPO);
                Json(json!([list("bad".into()), list("good".into())]))
            }),
        )
        .route(
            "/api/v1/runs/{id}",
            get(move |UrlPath(id): UrlPath<String>| async move { Json(one(id)) }),
        )
        .route(
            "/api/v1/runs/{id}/jobs",
            get(|| async {
                Json(json!([
                    { "id": "j1", "name": "build", "status": "succeeded" },
                    { "id": "j2", "name": "test", "status": "failed" },
                ]))
            }),
        )
        .route(
            "/api/v1/jobs/{id}/log",
            get(|UrlPath(id): UrlPath<String>| async move { format!("log of {id}\n") }),
        )
        .route(
            "/api/v1/runs/{id}/cancel",
            post(move || async move { flag.store(true, Ordering::SeqCst) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cast_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, cast).await });

    let forge = Forge::start(Some(cast_url)).await;
    let work = forge.checkout();
    let ci = |args: &[&str]| forge.run(&work, &[&["repo", "ci", "run"], args].concat());

    assert_eq!(ci(&["ls", "--jq", ".[].id"]).out, "bad\ngood\n");
    assert_eq!(
        ci(&["show", "bad", "--jq", ".jobs[].name"]).out,
        "build\ntest\n"
    );
    assert_eq!(ci(&["watch", "good"]).code, 0);
    assert_eq!(ci(&["watch", "bad"]).code, 1);
    let failed = ci(&["log", "bad", "--failed"]);
    assert!(failed.out.contains("log of j2") && !failed.out.contains("log of j1"));
    let foreign = ci(&["cancel", "foreign"]);
    assert_eq!(foreign.code, 4, "{}", foreign.err);
    assert!(!cancelled.load(Ordering::SeqCst));
    assert_eq!(ci(&["cancel", "bad"]).code, 0);
    assert!(cancelled.load(Ordering::SeqCst));
}
