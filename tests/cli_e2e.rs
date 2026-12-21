//! End-to-end CLI binary tests exercising all subcommands with `--json` and exit codes.

use std::fs;
use std::process::Command;

use serde_json::Value;
use tempfile::tempdir;

fn run_veco(
    repos: &std::path::Path,
    state: &std::path::Path,
    args: &[&str],
) -> (bool, i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_veco"))
        .env("VECO_REPOS_DIR", repos)
        .env("VECO_STATE_DIR", state)
        .args(args)
        .output()
        .expect("spawn veco binary");
    (
        out.status.success(),
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_binary_full_workflow_json_and_exit_codes() {
    let tmp = tempdir().unwrap();
    let repos = tmp.path().join("repos");
    let state = tmp.path().join("state");

    // 1. User, Org, Team, Token.
    let (ok, _, out, err) = run_veco(
        &repos,
        &state,
        &["user", "add", "alice", "--admin", "--json"],
    );
    assert!(ok, "stderr: {err}");
    let u: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(u["username"], "alice");

    let (ok, _, _, _) = run_veco(&repos, &state, &["user", "add", "bob", "--json"]);
    assert!(ok);

    let (ok, _, _, _) = run_veco(
        &repos,
        &state,
        &["org", "create", "acme", "--owner", "alice", "--json"],
    );
    assert!(ok);
    let (ok, _, _, _) = run_veco(
        &repos,
        &state,
        &[
            "org",
            "team",
            "create",
            "acme",
            "eng",
            "--permission",
            "write",
            "--json",
        ],
    );
    assert!(ok);
    let (ok, _, _, _) = run_veco(
        &repos,
        &state,
        &["org", "team", "add", "acme", "eng", "bob", "--json"],
    );
    assert!(ok);

    let (ok, _, out, err) = run_veco(
        &repos,
        &state,
        &[
            "auth", "token", "create", "--pat", "--user", "alice", "--name", "cli", "--scopes",
            "admin", "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    let tok: Value = serde_json::from_str(&out).unwrap();
    assert!(tok["token"].as_str().unwrap().starts_with("veco_"));

    // 2. Folder + Repo create + clone + push + git browse commands.
    let (ok, _, _, _) = run_veco(
        &repos,
        &state,
        &["repo", "folder", "mkdir", "acme/sub", "--json"],
    );
    assert!(ok);

    let (ok, _, out, err) = run_veco(
        &repos,
        &state,
        &[
            "repo",
            "create",
            "acme/sub/proj",
            "--description",
            "e2e",
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    let repo_json: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(repo_json["path"], "acme/sub/proj");

    let clone_dir = tmp.path().join("cloned");
    let (ok, _, _, err) = run_veco(
        &repos,
        &state,
        &[
            "repo",
            "clone",
            "acme/sub/proj",
            clone_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");

    Command::new("git")
        .current_dir(&clone_dir)
        .args(["config", "user.name", "Alice"])
        .status()
        .unwrap();
    Command::new("git")
        .current_dir(&clone_dir)
        .args(["config", "user.email", "a@example.com"])
        .status()
        .unwrap();
    fs::write(
        clone_dir.join("hello.rs"),
        "fn main() { println!(\"hello veco\"); }\n",
    )
    .unwrap();
    Command::new("git")
        .current_dir(&clone_dir)
        .args(["add", "."])
        .status()
        .unwrap();
    Command::new("git")
        .current_dir(&clone_dir)
        .args(["commit", "-m", "initial commit"])
        .status()
        .unwrap();
    Command::new("git")
        .current_dir(&clone_dir)
        .args(["push", "origin", "HEAD:refs/heads/main"])
        .status()
        .unwrap();

    // Browse tree, blob, log, search, release, wiki.
    let (ok, _, out, _) = run_veco(
        &repos,
        &state,
        &["repo", "git", "tree", "acme/sub/proj", "--json"],
    );
    assert!(ok);
    let tree: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(tree[0]["name"], "hello.rs");

    let (ok, _, out, _) = run_veco(
        &repos,
        &state,
        &["repo", "git", "blob", "acme/sub/proj", "hello.rs", "--json"],
    );
    assert!(ok);
    let blob: Value = serde_json::from_str(&out).unwrap();
    assert!(blob["text"].as_str().unwrap().contains("hello veco"));

    let (ok, _, out, _) = run_veco(
        &repos,
        &state,
        &["workspace", "search", "hello veco", "--json"],
    );
    assert!(ok);
    let hits: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(hits.as_array().unwrap().len(), 1);

    let (ok, _, _, _) = run_veco(
        &repos,
        &state,
        &[
            "repo",
            "release",
            "create",
            "acme/sub/proj",
            "v1.0.0",
            "--title",
            "First",
            "--body",
            "Notes",
            "--json",
        ],
    );
    assert!(ok);

    let (ok, _, _, _) = run_veco(
        &repos,
        &state,
        &[
            "repo",
            "wiki",
            "save",
            "acme/sub/proj",
            "Home",
            "# Welcome\n",
            "--json",
        ],
    );
    assert!(ok);
    let (ok, _, out, _) = run_veco(
        &repos,
        &state,
        &["repo", "wiki", "get", "acme/sub/proj", "Home", "--json"],
    );
    assert!(ok);
    let wiki: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(wiki["content"], "# Welcome\n");

    // 3. ACL check & exit code 4 on forbidden.
    let (ok, _, _, _) = run_veco(
        &repos,
        &state,
        &[
            "user",
            "acl",
            "check",
            "bob",
            "ref:push",
            "acme/sub/proj",
            "--ref",
            "refs/heads/main",
            "--json",
        ],
    );
    assert!(ok);

    let (ok, code, _, _) = run_veco(
        &repos,
        &state,
        &[
            "user",
            "acl",
            "check",
            "bob",
            "ref:force-push",
            "acme/sub/proj",
            "--ref",
            "refs/heads/main",
            "--json",
        ],
    );
    assert!(!ok);
    assert_eq!(code, 4, "forbidden ACL check must exit with code 4");

    // 4. Native Radicle issue COB + publish.
    let (ok, _, out, _) = run_veco(
        &repos,
        &state,
        &[
            "issue",
            "new",
            "acme/sub/proj",
            "--title",
            "CLI issue",
            "--labels",
            "cli",
            "--json",
        ],
    );
    assert!(ok);
    let iss: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(iss["number"], 1);

    let (ok, _, out, _) = run_veco(
        &repos,
        &state,
        &["repo", "rad", "publish", "acme/sub/proj", "--json"],
    );
    assert!(ok);
    let pub_rec: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(pub_rec["radicle"]["published"], true);

    // 5. Trash, purge without --confirm fails (exit 2), restore works.
    let (ok, _, out, _) = run_veco(&repos, &state, &["repo", "rm", "acme/sub/proj", "--json"]);
    assert!(ok);
    let trashed: Value = serde_json::from_str(&out).unwrap();
    let tid = trashed["id"].as_str().unwrap();

    let (ok, code, _, _) = run_veco(&repos, &state, &["repo", "trash", "purge", tid, "--json"]);
    assert!(!ok);
    assert_eq!(code, 2, "purge without --confirm must exit with code 2");

    let (ok, _, _, _) = run_veco(&repos, &state, &["repo", "trash", "restore", tid, "--json"]);
    assert!(ok);

    // 6. Doctor, stats, gc, fsck, verified backup.
    let (ok, _, out, _) = run_veco(&repos, &state, &["admin", "doctor", "--json"]);
    assert!(ok);
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["ok"], true);

    let backup_path = tmp.path().join("cli-backup.tar.gz");
    let (ok, _, out, _) = run_veco(
        &repos,
        &state,
        &[
            "admin",
            "maint",
            "backup",
            backup_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok);
    let bkp: Value = serde_json::from_str(&out).unwrap();
    assert!(bkp["entries_verified"].as_u64().unwrap() > 0);
}
