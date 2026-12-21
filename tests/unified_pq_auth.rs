//! End-to-end integration tests for unified PQ JWS, `[auth.proxy]`, `/api/v1/auth/*`, and CLI login flows.

use std::fs;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::tempdir;

use oath::golden::{GOLDEN_MLDSA65_PK_B64, GOLDEN_MLDSA65_TOKEN};
use veco::config::{ProxyAuthConfig, TokenAuthConfig, VecoConfig};
use veco::events::EventBus;
use veco::http::{AppState, serve_tcp};
use veco::path::RepoPath;
use veco::ssh::VecoSshServer;
use veco::store::StateStore;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unified_pq_auth_web_ssh_proxy_and_cli_flows() {
    let tmp = tempdir().unwrap();
    let repos_dir = tmp.path().join("repos");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let veco_bin = env!("CARGO_BIN_EXE_veco");

    // 1. Keygen HS512 via CLI.
    let hs512_key_path = tmp.path().join("hs512.key");
    let keygen_out = Command::new(veco_bin)
        .args([
            "admin",
            "token",
            "keygen",
            "--alg",
            "hs512",
            "--out",
            hs512_key_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        keygen_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );

    let mldsa_pk_path = tmp.path().join("mldsa65.pub");
    fs::write(&mldsa_pk_path, GOLDEN_MLDSA65_PK_B64).unwrap();

    let proxy_secret_path = tmp.path().join("proxy-secret");
    fs::write(&proxy_secret_path, "shared-proxy-secret\n").unwrap();

    let mut cfg = VecoConfig::for_dirs(&repos_dir, &state_dir);
    cfg.auth.token = Some(TokenAuthConfig {
        hs512_secret_file: Some(hs512_key_path.clone()),
        mldsa65_secret_file: None,
        mldsa65_pubkey_file: Some(mldsa_pk_path.clone()),
        hs256_secret_file: None,
        issuer: Some("https://auth.servworks.dev/".to_string()),
        audience: Some("veco".to_string()),
        require_registered_jti: false,
        ..TokenAuthConfig::default()
    });
    cfg.auth.proxy = Some(ProxyAuthConfig {
        trusted_proxies: vec!["127.0.0.1".to_string(), "::1".to_string()],
        trusted_unix_socket: false,
        proxy_secret_file: Some(proxy_secret_path.clone()),
        header: "X-Forwarded-Preferred-Username".to_string(),
        groups_header: "X-Forwarded-Groups".to_string(),
        admin_group: "servworks_admins".to_string(),
    });

    // Write server config TOML for `veco admin token ...` CLI calls.
    let server_cfg_path = tmp.path().join("server.toml");
    fs::write(&server_cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    let store = StateStore::open(&state_dir).unwrap();
    store
        .create_user("bob", Some("Bob"), None, false, false)
        .unwrap();
    let bus = EventBus::default();
    let state = AppState::try_new(cfg.clone(), store.clone(), bus.clone()).unwrap();

    // Seed private repos under servworks/ and bob/ to test OR-merged JWT repo grants.
    store
        .create_org(
            "servworks",
            None,
            None,
            veco::store::OrgVisibility::Private,
            Some("bob"),
        )
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("servworks/veco").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("bob/secret").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let base_url = format!("http://{http_addr}");
    let http_task = tokio::spawn(serve_tcp(state.clone(), http_listener));

    let ssh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh_listener.local_addr().unwrap().port();
    let ssh_task =
        tokio::spawn(VecoSshServer::new(cfg.clone(), store.clone(), bus).serve_on(ssh_listener));

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 2. Anonymous requests to protected endpoints return 401 (never 403).
    assert_eq!(
        http.get(format!("{base_url}/api/v1/auth/whoami"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/stats"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 3. Cross-service GOLDEN_MLDSA65_TOKEN works with verify-only pubkey, JIT-provisions alice,
    //    grants servworks/veco read+write, denies bob/secret (403), and denies admin endpoints (403).
    let whoami_pq: Value = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .header("Authorization", format!("bearer {GOLDEN_MLDSA65_TOKEN}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(whoami_pq["sub"], "alice");
    assert_eq!(whoami_pq["admin"], false);
    assert_eq!(whoami_pq["auth_method"], "jwt");
    assert_eq!(whoami_pq["service"], "veco");

    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/repo/servworks/veco/-/info"))
            .bearer_auth(GOLDEN_MLDSA65_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/repo/bob/secret/-/info"))
            .bearer_auth(GOLDEN_MLDSA65_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/stats"))
            .bearer_auth(GOLDEN_MLDSA65_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 4. Invalid Authorization header MUST return 401 and NEVER fall through to [auth.proxy].
    let strict_401 = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .header("Authorization", "Bearer invalid.jwt.token")
        .header("X-Forwarded-Preferred-Username", "kanidm_admin")
        .header("X-Forwarded-Groups", "servworks_admins")
        .header("X-Proxy-Secret", "shared-proxy-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(strict_401.status(), 401);

    // 5. [auth.proxy] with trusted peer IP + X-Proxy-Secret authenticates & exchanges via --web.
    let proxy_whoami: Value = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .header("X-Forwarded-Preferred-Username", "kanidm_admin")
        .header("X-Forwarded-Groups", "servworks_admins,devs")
        .header("X-Proxy-Secret", "shared-proxy-secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proxy_whoami["sub"], "kanidm_admin");
    assert_eq!(proxy_whoami["admin"], true);
    assert_eq!(proxy_whoami["auth_method"], "proxy");

    // Non-loopback callback is rejected (anti-open-redirect).
    let bad_cb = http
        .get(format!(
            "{base_url}/api/v1/auth/cli-login?callback=https://evil.example/cb&state=0123456789abcdef"
        ))
        .header("X-Forwarded-Preferred-Username", "kanidm_admin")
        .header("X-Forwarded-Groups", "servworks_admins")
        .header("X-Proxy-Secret", "shared-proxy-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_cb.status(), 400);

    // Valid loopback callback issues 302 with single-use code -> POST /api/v1/auth/cli-exchange -> HS512 JWS.
    let web_state = "0123456789abcdef_state";
    let login_resp = http
        .get(format!(
            "{base_url}/api/v1/auth/cli-login?callback=http://127.0.0.1:49152/cb&state={web_state}"
        ))
        .header("X-Forwarded-Preferred-Username", "kanidm_admin")
        .header("X-Forwarded-Groups", "servworks_admins")
        .header("X-Proxy-Secret", "shared-proxy-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 302);
    let loc = login_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = url::Url::parse(loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let exchanged: Value = http
        .post(format!("{base_url}/api/v1/auth/cli-exchange"))
        .json(&json!({ "code": code, "state": web_state }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exchanged["sub"], "kanidm_admin");
    assert_eq!(exchanged["alg"], "HS512");
    let web_jwt = exchanged["token"].as_str().unwrap().to_string();

    // Replay of the same code must fail with 401.
    assert_eq!(
        http.post(format!("{base_url}/api/v1/auth/cli-exchange"))
            .json(&json!({ "code": code, "state": web_state }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 6. CLI login / use / whoami / ssh-key add -> same key authenticates BOTH `--ssh` AND git SSH!
    let xdg_cfg = tmp.path().join("xdg_config");
    let xdg_state = tmp.path().join("xdg_state");
    let xdg_rt = tmp.path().join("xdg_runtime");
    let client_cfg = xdg_cfg.join("veco/config.toml");
    let login_cli = Command::new(veco_bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "-f",
            client_cfg.to_str().unwrap(),
            "login",
            "local",
            &base_url,
            &web_jwt,
            "--set-default",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        login_cli.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&login_cli.stderr)
    );
    // Verify zero secrets were written into XDG_CONFIG_HOME!
    let cfg_raw = fs::read_to_string(&client_cfg).unwrap();
    assert!(
        !cfg_raw.contains(&web_jwt),
        "token must NEVER be written under XDG_CONFIG_HOME"
    );
    assert!(
        xdg_state.join("oath/tokens.toml").exists(),
        "token must be saved in XDG_STATE_HOME/oath/tokens.toml"
    );

    let whoami_cli = Command::new(veco_bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["-f", client_cfg.to_str().unwrap(), "whoami", "--json"])
        .output()
        .unwrap();
    assert!(
        whoami_cli.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&whoami_cli.stderr)
    );
    let whoami_cli_json: Value = serde_json::from_slice(&whoami_cli.stdout).unwrap();
    assert_eq!(whoami_cli_json["sub"], "kanidm_admin");
    assert_eq!(whoami_cli_json["admin"], true);

    // Generate Ed25519 SSH keypair and register via `veco ssh-key add`.
    let ssh_key_path = tmp.path().join("id_ed25519");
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
    let add_key = Command::new(veco_bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "-f",
            client_cfg.to_str().unwrap(),
            "ssh-key",
            "add",
            "workstation",
            &format!("{}.pub", ssh_key_path.display()),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        add_key.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&add_key.stderr)
    );
    let added_key: Value = serde_json::from_slice(&add_key.stdout).unwrap();
    assert_eq!(added_key["subject"], "kanidm_admin");
    let key_id = added_key["id"].as_str().unwrap().to_string();

    // Exact same key authenticates `veco login ssh-profile <url> --ssh --identity <key>`.
    let ssh_login_cli = Command::new(veco_bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "-f",
            client_cfg.to_str().unwrap(),
            "login",
            "ssh-profile",
            &base_url,
            "--ssh",
            "--identity",
            ssh_key_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ssh_login_cli.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ssh_login_cli.stderr)
    );

    // Switch default profile via `veco use ssh-profile` and verify `veco whoami`.
    assert!(
        Command::new(veco_bin)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_RUNTIME_DIR", &xdg_rt)
            .args([
                "-f",
                client_cfg.to_str().unwrap(),
                "use",
                "ssh-profile",
                "--json",
            ])
            .status()
            .unwrap()
            .success()
    );
    let whoami_ssh = Command::new(veco_bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args(["-f", client_cfg.to_str().unwrap(), "whoami", "--json"])
        .output()
        .unwrap();
    assert!(whoami_ssh.status.success());
    let whoami_ssh_json: Value = serde_json::from_slice(&whoami_ssh.stdout).unwrap();
    assert_eq!(whoami_ssh_json["sub"], "kanidm_admin");
    assert_eq!(whoami_ssh_json["auth_method"], "jwt");

    // Exact same key authenticates `russh` SSH server as `user:kanidm_admin`!
    let ssh_whoami = Command::new("ssh")
        .args([
            "-i",
            ssh_key_path.to_str().unwrap(),
            "-p",
            &ssh_port.to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "veco@127.0.0.1",
            "whoami",
        ])
        .output()
        .unwrap();
    assert!(
        ssh_whoami.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ssh_whoami.stderr)
    );
    assert!(String::from_utf8_lossy(&ssh_whoami.stdout).contains("user:kanidm_admin"));

    // List & revoke SSH key via CLI.
    let list_keys = Command::new(veco_bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "-f",
            client_cfg.to_str().unwrap(),
            "ssh-key",
            "list",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_keys.status.success());
    let listed: Value = serde_json::from_slice(&list_keys.stdout).unwrap();
    assert_eq!(listed["ssh_keys"].as_array().unwrap().len(), 1);

    let revoke_key = Command::new(veco_bin)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_rt)
        .args([
            "-f",
            client_cfg.to_str().unwrap(),
            "ssh-key",
            "revoke",
            &key_id,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(revoke_key.status.success());

    // 7. Revoke external GOLDEN_MLDSA65_TOKEN `jti` via `veco admin token revoke` -> immediate 401!
    let revoke_jti = Command::new(veco_bin)
        .args([
            "--server-config",
            server_cfg_path.to_str().unwrap(),
            "admin",
            "token",
            "revoke",
            "0195f3a4-0000-7000-8000-000000000001",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        revoke_jti.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&revoke_jti.stderr)
    );
    assert_eq!(
        http.get(format!("{base_url}/api/v1/auth/whoami"))
            .bearer_auth(GOLDEN_MLDSA65_TOKEN)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 8. `veco admin token create` & `list` CLI check.
    let create_tok = Command::new(veco_bin)
        .args([
            "--server-config",
            server_cfg_path.to_str().unwrap(),
            "admin",
            "token",
            "create",
            "--sub",
            "bob",
            "--name",
            "ci-bot",
            "--validity",
            "24h",
            "--scope",
            "repo:read",
            "--repo",
            "bob/*:r",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        create_tok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&create_tok.stderr)
    );
    let created_json: Value = serde_json::from_slice(&create_tok.stdout).unwrap();
    let bob_jwt = created_json["token"].as_str().unwrap();
    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/repo/bob/secret/-/info"))
            .bearer_auth(bob_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let list_toks = Command::new(veco_bin)
        .args([
            "--server-config",
            server_cfg_path.to_str().unwrap(),
            "admin",
            "token",
            "list",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_toks.status.success());
    let list_json: Value = serde_json::from_slice(&list_toks.stdout).unwrap();
    assert!(list_json.as_array().unwrap().len() >= 3);

    // Untrusted proxy header falls through to anonymous on public routes (does not 401 public routes).
    let public_with_spoof = http
        .get(format!("{base_url}/api/v1/veco/repos"))
        .header("X-Forwarded-Preferred-Username", "admin")
        .header("X-Proxy-Secret", "wrong-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(public_with_spoof.status(), 200);

    // Repo-scoped JWT registering an SSH key caps the minted --ssh JWT to that exact scope.
    let scoped_out = Command::new(veco_bin)
        .args([
            "--server-config",
            server_cfg_path.to_str().unwrap(),
            "admin",
            "token",
            "create",
            "--sub",
            "bob",
            "--name",
            "scoped-bot",
            "--repo",
            "bob/allowed:r",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(scoped_out.status.success());
    let scoped_jwt = serde_json::from_slice::<Value>(&scoped_out.stdout).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let scoped_sk_path = tmp.path().join("scoped_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                scoped_sk_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let scoped_pk = fs::read_to_string(scoped_sk_path.with_extension("pub")).unwrap();
    let add_scoped = http
        .post(format!("{base_url}/api/v1/auth/ssh-keys"))
        .bearer_auth(&scoped_jwt)
        .json(&serde_json::json!({ "name": "scoped-laptop", "public_key": scoped_pk.trim() }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_scoped.status(), 201);
    let chal: Value = http
        .post(format!("{base_url}/api/v1/auth/ssh/challenge"))
        .json(&serde_json::json!({ "username": "bob" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut sig_child = Command::new("ssh-keygen")
        .args([
            "-Y",
            "sign",
            "-f",
            scoped_sk_path.to_str().unwrap(),
            "-n",
            chal["namespace"].as_str().unwrap(),
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write as _;
    sig_child
        .stdin
        .take()
        .unwrap()
        .write_all(chal["challenge"].as_str().unwrap().as_bytes())
        .unwrap();
    let sig_out = sig_child.wait_with_output().unwrap();
    assert!(sig_out.status.success());
    let verified: Value = http
        .post(format!("{base_url}/api/v1/auth/ssh/verify"))
        .json(&serde_json::json!({
            "challenge_id": chal["challenge_id"],
            "public_key": scoped_pk.trim(),
            "signature": String::from_utf8(sig_out.stdout).unwrap(),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let capped_jwt = verified["token"].as_str().unwrap();
    // Capped JWT CANNOT access bob/secret (outside `bob/allowed` grant)!
    assert_eq!(
        http.get(format!("{base_url}/api/v1/veco/repo/bob/secret/-/info"))
            .bearer_auth(capped_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    http_task.abort();
    ssh_task.abort();
}
