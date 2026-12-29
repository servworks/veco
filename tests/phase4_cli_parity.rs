//! Phase 4 verification suite: 9-slot CLI contract, `/api/v1/tokens`, GPG keys, remote ACL/maint RBAC,
//! `parent_jti` SSH revocation cascade, no silent local fallback, human tables vs `--json`, and zero config secrets.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use clap::CommandFactory;
use serde_json::{Value, json};
use tempfile::tempdir;

use veco::cli::Cli;
use veco::config::{TokenAuthConfig, VecoConfig};
use veco::events::EventBus;
use veco::http::{AppState, serve_tcp};
use veco::path::RepoPath;
use veco::store::StateStore;

fn veco_bin() -> &'static str {
    env!("CARGO_BIN_EXE_veco")
}

fn run_veco_remote(
    base_url: &str,
    token: &str,
    xdg: &Path,
    args: &[&str],
) -> (bool, i32, String, String) {
    let out = Command::new(veco_bin())
        .env("XDG_CONFIG_HOME", xdg.join("cfg"))
        .env("XDG_STATE_HOME", xdg.join("state"))
        .env("XDG_RUNTIME_DIR", xdg.join("rt"))
        .env("VECO_URL", base_url)
        .env("VECO_TOKEN", token)
        .args(args)
        .output()
        .expect("spawn veco");
    (
        out.status.success(),
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_contract_slots_and_hidden_compat_aliases() {
    let cmd = Cli::command();
    cmd.clone().debug_assert();

    let visible: Vec<&str> = cmd
        .get_subcommands()
        .filter(|sc| !sc.is_hide_set())
        .map(|sc| sc.get_name())
        .collect();
    assert!(
        visible.len() <= 9,
        "must have <= 9 visible top-level slots, found {}: {:?}",
        visible.len(),
        visible
    );
    assert_eq!(
        visible,
        vec![
            "serve",
            "admin",
            "auth",
            "repo",
            "issue",
            "patch",
            "user",
            "workspace",
            "system",
        ]
    );

    let all: Vec<&str> = cmd.get_subcommands().map(|sc| sc.get_name()).collect();
    for hidden in [
        "org",
        "login",
        "logout",
        "whoami",
        "hook",
        "ssh-keys",
        "ssh-serve",
        "__ssh-transport",
    ] {
        assert!(all.contains(&hidden), "missing hidden compat: {hidden}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase4_http_rbac_cascade_no_fallback_and_cli_parity() {
    let tmp = tempdir().unwrap();
    let repos_dir = tmp.path().join("repos");
    let state_dir = tmp.path().join("state");
    let xdg_dir = tmp.path().join("xdg");
    fs::create_dir_all(&state_dir).unwrap();

    // Generate HS512 signing key.
    let hs512_key_path = tmp.path().join("hs512.key");
    let (_, b64_key) = veco::auth::jwt::keygen_hs512();
    fs::write(&hs512_key_path, format!("{b64_key}\n")).unwrap();

    let mut cfg = VecoConfig::for_dirs(&repos_dir, &state_dir);
    cfg.auth.token = Some(TokenAuthConfig {
        hs512_secret_file: Some(hs512_key_path),
        issuer: Some("https://veco.test/".to_string()),
        audience: Some("veco".to_string()),
        ..TokenAuthConfig::default()
    });
    let store = StateStore::open(&state_dir).unwrap();
    store
        .create_user("alice", Some("Alice"), Some("alice@test"), true, false)
        .unwrap();
    store
        .create_user("bob", Some("Bob"), Some("bob@test"), false, false)
        .unwrap();

    let bus = EventBus::default();
    let state = AppState::try_new(cfg.clone(), store.clone(), bus).unwrap();

    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/allowed").unwrap(),
            Some(true),
            Some("Alice allowed"),
            Some("main"),
        )
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("bob/secret").unwrap(),
            Some(true),
            Some("Bob secret"),
            Some("main"),
        )
        .unwrap();

    let (admin_jwt, _admin_entry) = state
        .jwt
        .mint_and_record("alice", "root-admin", None, 3600, true, None, None, None)
        .unwrap();
    let (bob_jwt, _bob_entry) = state
        .jwt
        .mint_and_record("bob", "bob-user", None, 3600, false, None, None, None)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. GET /api/v1/schema (OpenAPI 3.1) and GET /api/v1/auth/whoami fields.
    let schema: Value = http
        .get(format!("{base_url}/api/v1/schema"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(schema["openapi"], "3.1.0");
    assert!(schema["paths"]["/api/v1/tokens"].is_object());
    assert!(schema["paths"]["/api/v1/veco/users/{username}/gpg"].is_object());
    assert!(schema["paths"]["/api/v1/veco/maint/gc"].is_object());

    let who: Value = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(who["sub"], "alice");
    assert_eq!(who["admin"], true);
    assert_eq!(who["service"], "veco");
    assert!(who["jti"].as_str().is_some());
    assert!(who["exp"].as_i64().is_some());
    assert!(who["groups"].is_array());

    // 2. /api/v1/tokens CRUD + RBAC (ls, show, create, rotate, revoke).
    assert_eq!(
        http.post(format!("{base_url}/api/v1/tokens"))
            .bearer_auth(&bob_jwt)
            .json(&json!({ "sub": "bob", "name": "nope" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &[
            "auth",
            "token",
            "create",
            "--sub",
            "alice",
            "--name",
            "ci-jwt",
            "--validity",
            "2h",
            "--admin",
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    let created_tok: Value = serde_json::from_str(&out).unwrap();
    let created_jti = created_tok["jti"].as_str().unwrap().to_string();
    let created_jwt = created_tok["token"].as_str().unwrap().to_string();

    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["auth", "token", "show", &created_jti, "--json"],
    );
    assert!(ok, "stderr: {err}");
    let shown: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(shown["jti"], created_jti);

    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["auth", "token", "ls", "--json"],
    );
    assert!(ok, "stderr: {err}");
    let listed: Value = serde_json::from_str(&out).unwrap();
    assert!(listed["tokens"].as_array().unwrap().len() >= 3);

    // Rotate mints replacement and revokes original JTI.
    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["auth", "token", "rotate", &created_jti, "--json"],
    );
    assert!(ok, "stderr: {err}");
    let rotated: Value = serde_json::from_str(&out).unwrap();
    let rotated_jti = rotated["jti"].as_str().unwrap().to_string();
    let rotated_jwt = rotated["token"].as_str().unwrap().to_string();
    assert_ne!(rotated_jti, created_jti);

    // Old JWT is immediately 401; rotated JWT is 200.
    assert_eq!(
        http.get(format!("{base_url}/api/v1/auth/whoami"))
            .bearer_auth(&created_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/auth/whoami"))
            .bearer_auth(&rotated_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 3. parent_jti revocation cascade + scoping flags on `auth ssh-key add`.
    let ssh_key_path = tmp.path().join("cascade_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                ssh_key_path.to_str().unwrap(),
                "-q",
            ])
            .status()
            .unwrap()
            .success()
    );
    let pub_key_path = format!("{}.pub", ssh_key_path.display());
    let pub_key_text = fs::read_to_string(&pub_key_path).unwrap();

    // Register SSH key using `rotated_jwt` with `--repo alice/allowed:r`.
    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &rotated_jwt,
        &xdg_dir,
        &[
            "auth",
            "ssh-key",
            "add",
            "scoped-key",
            &pub_key_path,
            "--repo",
            "alice/allowed:r",
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    let added_ssh: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(added_ssh["parent_jti"], rotated_jti);

    // Verify SSH login succeeds and returns a repo-scoped JWT (allowed -> 200, bob/secret -> 403).
    let sign_and_verify = |challenge_url: String, verify_url: String| {
        let http = http.clone();
        let ssh_key_path = ssh_key_path.clone();
        let pub_key_text = pub_key_text.clone();
        async move {
            let chal: Value = http
                .post(challenge_url)
                .json(&json!({ "username": "alice" }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let mut child = Command::new("ssh-keygen")
                .args([
                    "-Y",
                    "sign",
                    "-f",
                    ssh_key_path.to_str().unwrap(),
                    "-n",
                    chal["namespace"].as_str().unwrap(),
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(chal["challenge"].as_str().unwrap().as_bytes())
                .unwrap();
            let sig_out = child.wait_with_output().unwrap();
            assert!(sig_out.status.success());
            http.post(verify_url)
                .json(&json!({
                    "challenge_id": chal["challenge_id"],
                    "public_key": pub_key_text.trim(),
                    "signature": String::from_utf8(sig_out.stdout).unwrap(),
                }))
                .send()
                .await
                .unwrap()
        }
    };

    let verify_ok = sign_and_verify(
        format!("{base_url}/api/v1/auth/ssh/challenge"),
        format!("{base_url}/api/v1/auth/ssh/verify"),
    )
    .await;
    assert_eq!(verify_ok.status(), 200);
    let minted_ssh: Value = verify_ok.json().await.unwrap();
    let ssh_jwt = minted_ssh["token"].as_str().unwrap();
    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/repo/alice/allowed/-/info"))
            .bearer_auth(ssh_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/repo/bob/secret/-/info"))
            .bearer_auth(ssh_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Revoke parent JTI (`rotated_jti`) -> SSH key login MUST cascade to 401!
    let (ok, _, _, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["auth", "token", "revoke", &rotated_jti, "--json"],
    );
    assert!(ok, "stderr: {err}");
    let verify_cascaded = sign_and_verify(
        format!("{base_url}/api/v1/auth/ssh/challenge"),
        format!("{base_url}/api/v1/auth/ssh/verify"),
    )
    .await;
    assert_eq!(
        verify_cascaded.status(),
        401,
        "revoking parent_jti must immediately cascade to SSH key verification"
    );

    // 4. User GPG keys (`/api/v1/veco/users/{u}/gpg`) via CLI + RBAC.
    let valid_armored_pgp = {
        use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder};
        use pgp::types::KeyVersion;
        struct TestPgpRng(rand::rngs::ThreadRng);
        impl hmac::digest::rand_core::TryRng for TestPgpRng {
            type Error = std::convert::Infallible;
            fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                Ok(rand::RngCore::next_u32(&mut self.0))
            }
            fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                Ok(rand::RngCore::next_u64(&mut self.0))
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
                rand::RngCore::fill_bytes(&mut self.0, dst);
                Ok(())
            }
        }
        impl hmac::digest::rand_core::TryCryptoRng for TestPgpRng {}
        let mut rng = TestPgpRng(rand::rng());
        SecretKeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("Alice <alice@example.com>".into())
            .build()
            .unwrap()
            .generate(&mut rng)
            .unwrap()
            .to_public_key()
            .to_armored_string(ArmorOptions::default())
            .unwrap()
    };
    assert_eq!(
        http.post(format!("{base_url}/api/v1/veco/users/alice/gpg"))
            .bearer_auth(&bob_jwt)
            .json(&json!({ "key_id": "DEADBEEF", "key": valid_armored_pgp }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &[
            "user",
            "gpg",
            "add",
            "alice",
            "--key-id",
            "ABCDEF0123456789",
            &valid_armored_pgp,
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    let gpg_added: Value = serde_json::from_str(&out).unwrap();
    let gpg_id = gpg_added["id"].as_str().unwrap().to_string();

    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["user", "gpg", "ls", "alice", "--json"],
    );
    assert!(ok, "stderr: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let (ok, _, _, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["user", "gpg", "rm", "alice", &gpg_id, "--json"],
    );
    assert!(ok, "stderr: {err}");

    // 5. Remote ACL (`effective`, `grant`, `revoke`, `policy validate/diff`) + RBAC.
    assert_eq!(
        http.post(format!("{base_url}/api/v1/veco/acl/grant"))
            .bearer_auth(&bob_jwt)
            .json(&json!({
                "id": "evil",
                "principals": ["user:bob"],
                "paths": ["**"],
                "actions": ["*"],
            }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &[
            "user",
            "acl",
            "effective",
            "alice",
            "alice/allowed",
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    let eff: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(eff["repo:read"], true);

    let (ok, _, _, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &[
            "user",
            "acl",
            "grant",
            "--id",
            "bob-read-alice",
            "--principals",
            "user:bob",
            "--paths",
            "alice/allowed",
            "--actions",
            "repo:read",
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");

    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["user", "acl", "policy", "validate", "--json"],
    );
    assert!(ok, "stderr: {err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["valid"], true);

    let cand_policy = tmp.path().join("cand_policy.toml");
    fs::write(&cand_policy, "rules = []\n").unwrap();
    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &[
            "user",
            "acl",
            "policy",
            "diff",
            cand_policy.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out).unwrap()["changed"],
        true
    );

    let (ok, _, _, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["user", "acl", "revoke", "bob-read-alice", "--json"],
    );
    assert!(ok, "stderr: {err}");

    // 6. Remote `maint/*` RBAC (`gc`, `fsck`, `commit-graph`, `stats`, `trash-prune`, `backup`).
    assert_eq!(
        http.post(format!("{base_url}/api/v1/veco/maint/gc"))
            .bearer_auth(&bob_jwt)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base_url}/api/v1/veco/maint/gc"))
            .bearer_auth(&bob_jwt)
            .json(&json!({ "repo": "bob/secret" }))
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "repo owner/admin should be permitted to gc their own repo"
    );
    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["system", "maint", "stats", "--json"],
    );
    assert!(ok, "stderr: {err}");
    assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["repos"], 2);

    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["system", "maint", "gc", "--json"],
    );
    assert!(ok, "stderr: {err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out)
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &["system", "maint", "backup", "snap.tar.gz", "--json"],
    );
    assert!(ok, "stderr: {err}");
    assert!(
        serde_json::from_str::<Value>(&out).unwrap()["entries_verified"]
            .as_u64()
            .unwrap()
            > 0
    );

    // 7. Wire newly connected endpoints: `repo file {set,rm}`, `repo git {verify,graph,treemap,pulse}`,
    //    `workspace {heatmap,review-queue}`, AND human table rendering (non-JSON)!
    let (ok, _, out, err) = run_veco_remote(
        &base_url,
        &admin_jwt,
        &xdg_dir,
        &[
            "repo",
            "file",
            "set",
            "alice/allowed",
            "README.md",
            "# Hello Phase 4\n",
            "--branch",
            "main",
            "--message",
            "add readme",
            "--json",
        ],
    );
    assert!(ok, "stderr: {err}");
    assert!(serde_json::from_str::<Value>(&out).unwrap()["commit_oid"].is_string());

    for cmd_args in [
        vec!["repo", "git", "verify", "alice/allowed", "--json"],
        vec!["repo", "git", "graph", "alice/allowed", "--json"],
        vec!["repo", "git", "treemap", "alice/allowed", "--json"],
        vec!["repo", "git", "pulse", "alice/allowed", "--json"],
        vec!["workspace", "heatmap", "--days", "30", "--json"],
        vec!["workspace", "review-queue", "--json"],
    ] {
        let (ok, _, out, err) = run_veco_remote(&base_url, &admin_jwt, &xdg_dir, &cmd_args);
        assert!(ok, "cmd {cmd_args:?} failed: {err}");
        assert!(
            serde_json::from_str::<Value>(&out).is_ok(),
            "cmd {cmd_args:?} did not emit valid JSON: {out}"
        );
    }

    // Human mode (no `--json`) renders aligned table (NOT raw JSON!) on remote `repo ls`.
    let (ok, _, human_out, err) = run_veco_remote(&base_url, &admin_jwt, &xdg_dir, &["repo", "ls"]);
    assert!(ok, "stderr: {err}");
    assert!(
        serde_json::from_str::<Value>(&human_out).is_err(),
        "human table mode must not dump raw JSON: {human_out}"
    );
    assert!(
        human_out.contains("PATH") && human_out.contains("alice/allowed"),
        "expected aligned table with headers and repo path, got:\n{human_out}"
    );

    // 8. Zero secrets written under XDG_CONFIG_HOME on `veco auth login`.
    let login_xdg = tmp.path().join("login_xdg");
    let login_out = Command::new(veco_bin())
        .env("XDG_CONFIG_HOME", login_xdg.join("cfg"))
        .env("XDG_STATE_HOME", login_xdg.join("state"))
        .env("XDG_RUNTIME_DIR", login_xdg.join("rt"))
        .args([
            "auth",
            "login",
            "prod",
            &base_url,
            &admin_jwt,
            "--set-default",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        login_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&login_out.stderr)
    );
    let cfg_file = login_xdg.join("cfg/veco/config.toml");
    let cfg_contents = fs::read_to_string(&cfg_file).unwrap();
    assert!(
        !cfg_contents.contains(&admin_jwt),
        "secret token leaked into XDG_CONFIG_HOME"
    );
    assert!(login_xdg.join("state/oath/tokens.toml").exists());

    // 9. No silent local StateStore fallback when remote server is unreachable!
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);
    let dead_url = format!("http://127.0.0.1:{dead_port}");

    for remote_cmd in [
        vec!["repo", "ls", "--json"],
        vec!["user", "gpg", "ls", "alice", "--json"],
        vec!["system", "maint", "stats", "--json"],
    ] {
        let out = Command::new(veco_bin())
            .env("XDG_CONFIG_HOME", xdg_dir.join("cfg"))
            .env("XDG_STATE_HOME", xdg_dir.join("state"))
            .env("XDG_RUNTIME_DIR", xdg_dir.join("rt"))
            .env("VECO_REPOS_DIR", &repos_dir)
            .env("VECO_STATE_DIR", &state_dir)
            .env("VECO_URL", &dead_url)
            .env("VECO_TOKEN", &admin_jwt)
            .args(&remote_cmd)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "remote command {remote_cmd:?} MUST fail on unreachable remote instead of falling back to local StateStore! stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    srv.abort();
}
