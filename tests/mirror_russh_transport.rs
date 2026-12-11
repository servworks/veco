//! End-to-end integration tests for `veco`'s native `russh` SSH mirror transport
//! (`veco __ssh-transport`), covering standalone `ssh_key_file`, Unix `SSH_AUTH_SOCK`
//! agent signing, and strict fail-closed `known_hosts` verification without `openssh`.

use std::fs;
use std::path::Path;
use std::process::Command;

use rand::RngCore;
use russh::keys::PrivateKey;
use russh::keys::ssh_key::LineEnding;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};

use veco::auth::AuthService;
use veco::config::VecoConfig;
use veco::events::EventBus;
use veco::git::RepoManager;
use veco::git::read::list_branches;
use veco::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
use veco::mirror::ssh::{prepare_mirror_ssh_env_with_bin, trust_host_key};
use veco::path::RepoPath;
use veco::ssh::VecoSshServer;
use veco::store::{StateStore, write_atomic};

const VEC0_BIN: &str = env!("CARGO_BIN_EXE_veco");

fn generate_ed25519_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
    PrivateKey::from(kp)
}

fn spawn_mock_ssh_agent(sock_path: &Path, client_key: PrivateKey) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(sock_path).expect("bind mock ssh-agent socket");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let key = client_key.clone();
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 4];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; len];
                    if stream.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let Some(&msg_type) = body.first() else {
                        break;
                    };
                    let mut reply = Vec::new();
                    match msg_type {
                        // SSH_AGENTC_REQUEST_IDENTITIES (11) -> SSH_AGENT_IDENTITIES_ANSWER (12)
                        11 => {
                            let pub_blob = key.public_key().to_bytes().expect("encode pubkey blob");
                            reply.push(12);
                            reply.extend_from_slice(&1u32.to_be_bytes());
                            reply.extend_from_slice(&(pub_blob.len() as u32).to_be_bytes());
                            reply.extend_from_slice(&pub_blob);
                            let comment = b"mock-tpm-agent";
                            reply.extend_from_slice(&(comment.len() as u32).to_be_bytes());
                            reply.extend_from_slice(comment);
                        }
                        // SSH_AGENTC_SIGN_REQUEST (13) -> SSH_AGENT_SIGN_RESPONSE (14)
                        13 => {
                            let mut pos = 1;
                            let read_bytes = |buf: &[u8], cursor: &mut usize| -> Option<Vec<u8>> {
                                let len = u32::from_be_bytes(
                                    buf.get(*cursor..*cursor + 4)?.try_into().ok()?,
                                ) as usize;
                                *cursor += 4;
                                let slice = buf.get(*cursor..*cursor + len)?.to_vec();
                                *cursor += len;
                                Some(slice)
                            };
                            let _key_blob = read_bytes(&body, &mut pos).expect("key blob");
                            let data = read_bytes(&body, &mut pos).expect("sign data");
                            let sig = russh::keys::signature::Signer::sign(&key, &data);
                            let alg_obj = sig.algorithm();
                            let alg = alg_obj.as_str().as_bytes();
                            let raw_sig = sig.as_bytes();
                            let mut sig_blob = Vec::new();
                            sig_blob.extend_from_slice(&(alg.len() as u32).to_be_bytes());
                            sig_blob.extend_from_slice(alg);
                            sig_blob.extend_from_slice(&(raw_sig.len() as u32).to_be_bytes());
                            sig_blob.extend_from_slice(raw_sig);

                            reply.push(14);
                            reply.extend_from_slice(&(sig_blob.len() as u32).to_be_bytes());
                            reply.extend_from_slice(&sig_blob);
                        }
                        _ => {
                            reply.push(5); // SSH_AGENT_FAILURE
                        }
                    }
                    let mut frame = (reply.len() as u32).to_be_bytes().to_vec();
                    frame.extend_from_slice(&reply);
                    if stream.write_all(&frame).await.is_err() {
                        break;
                    }
                }
            });
        }
    })
}

#[tokio::test]
async fn native_russh_mirror_transport_keyfile_agent_and_strict_hostkey() {
    let tmp = tempdir().unwrap();

    // 1. Start a real built-in veco russh server on 127.0.0.1:0.
    let srv_cfg = VecoConfig::for_dirs(tmp.path().join("srv-repos"), tmp.path().join("srv-state"));
    let srv_store = StateStore::open(&srv_cfg.state_dir).unwrap();
    srv_store
        .create_user("mirrorbot", None, None, true, false)
        .unwrap();
    let srv_auth = AuthService::new(srv_store.clone());

    let client_key = generate_ed25519_key();
    let client_pub = client_key.public_key().to_openssh().unwrap();
    srv_auth
        .add_user_ssh_key("mirrorbot", "mirror-key", &client_pub)
        .unwrap();

    let srv_mgr = RepoManager::new(srv_cfg.clone(), srv_store.clone(), EventBus::default());
    let upstream_rp = RepoPath::parse("mirrorbot/upstream").unwrap();
    srv_mgr
        .create_repo(&upstream_rp, Some(false), Some("upstream"), None)
        .unwrap();
    let upstream_bare = upstream_rp.bare_disk_path(&srv_cfg.repos_dir);
    write_file_in_bare_repo(
        &upstream_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"from upstream\n".to_vec(),
            message: "initial upstream commit".into(),
            author: CommitAuthor {
                name: "Mirror Bot".into(),
                email: "bot@example.com".into(),
            },
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let host_key = VecoSshServer::load_or_create_host_key(&srv_cfg.server.ssh_host_key).unwrap();
    let host_pub_openssh = host_key.public_key().to_openssh().unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = listener.local_addr().unwrap();
    let ssh_server = VecoSshServer::new(srv_cfg.clone(), srv_store.clone(), EventBus::default());
    let server_task = tokio::spawn(async move {
        let _ = ssh_server.serve_on(listener).await;
    });

    let remote_url = format!(
        "ssh://git@127.0.0.1:{}/mirrorbot/upstream.git",
        ssh_addr.port()
    );
    let known_host_line = format!("[127.0.0.1]:{} {}", ssh_addr.port(), host_pub_openssh);

    // 2. Test A: Standalone `mirror.ssh_key_file` (no SSH agent, no openssh binary).
    let mut cli_cfg =
        VecoConfig::for_dirs(tmp.path().join("cli-repos"), tmp.path().join("cli-state"));
    let key_path = tmp.path().join("mirror_ed25519");
    let key_pem = client_key.to_openssh(LineEnding::LF).unwrap();
    write_atomic(&key_path, key_pem.as_bytes(), true).unwrap();
    cli_cfg.mirror.ssh_key_file = Some(key_path.clone());
    trust_host_key(&cli_cfg, &known_host_line).unwrap();

    let (git_ssh_cmd, _) = prepare_mirror_ssh_env_with_bin(&cli_cfg, Path::new(VEC0_BIN)).unwrap();
    assert!(git_ssh_cmd.contains("__ssh-transport"));
    assert!(!git_ssh_cmd.starts_with("ssh "));

    let ls_out = tokio::task::spawn_blocking({
        let git_ssh_cmd = git_ssh_cmd.clone();
        let remote_url = remote_url.clone();
        move || {
            Command::new("git")
                .args(["ls-remote", "--heads", &remote_url])
                .env("GIT_SSH_COMMAND", git_ssh_cmd)
                .env("GIT_SSH_VARIANT", "ssh")
                .env_remove("SSH_AUTH_SOCK")
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        ls_out.status.success(),
        "git ls-remote via russh key_file failed: {}",
        String::from_utf8_lossy(&ls_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ls_out.stdout);
    assert!(
        stdout.contains("refs/heads/main"),
        "expected refs/heads/main in ls-remote output, got: {stdout}"
    );

    // 3. Test B: Strict fail-closed host key mismatch must be rejected.
    let mut bad_cfg =
        VecoConfig::for_dirs(tmp.path().join("bad-repos"), tmp.path().join("bad-state"));
    bad_cfg.mirror.ssh_key_file = Some(key_path);
    let wrong_host_key = generate_ed25519_key();
    let bad_line = format!(
        "[127.0.0.1]:{} {}",
        ssh_addr.port(),
        wrong_host_key.public_key().to_openssh().unwrap()
    );
    trust_host_key(&bad_cfg, &bad_line).unwrap();
    let (bad_ssh_cmd, _) = prepare_mirror_ssh_env_with_bin(&bad_cfg, Path::new(VEC0_BIN)).unwrap();

    let bad_out = tokio::task::spawn_blocking({
        let bad_ssh_cmd = bad_ssh_cmd.clone();
        let remote_url = remote_url.clone();
        move || {
            Command::new("git")
                .args(["ls-remote", "--heads", &remote_url])
                .env("GIT_SSH_COMMAND", bad_ssh_cmd)
                .env("GIT_SSH_VARIANT", "ssh")
                .env_remove("SSH_AUTH_SOCK")
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(
        !bad_out.status.success(),
        "mismatched SSH host key must be rejected!"
    );

    // 4. Test C: Unix-socket SSH agent (`SSH_AUTH_SOCK`, matching ssh-tpm-agent) + real `git push`.
    let agent_sock = tmp.path().join("mock-agent.sock");
    let agent_task = spawn_mock_ssh_agent(&agent_sock, client_key);

    let mut agent_cfg = VecoConfig::for_dirs(
        tmp.path().join("agent-repos"),
        tmp.path().join("agent-state"),
    );
    agent_cfg.mirror.ssh_auth_sock = Some(agent_sock.clone());
    agent_cfg.mirror.ssh_key_file = None;
    trust_host_key(&agent_cfg, &known_host_line).unwrap();

    let (agent_ssh_cmd, sock_opt) =
        prepare_mirror_ssh_env_with_bin(&agent_cfg, Path::new(VEC0_BIN)).unwrap();
    assert_eq!(sock_opt.as_deref(), Some(agent_sock.as_path()));

    // Clone, create a new branch, and push back over native russh + mock SSH agent!
    let work = tmp.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let push_ok = tokio::task::spawn_blocking({
        let agent_ssh_cmd = agent_ssh_cmd.clone();
        let remote_url = remote_url.clone();
        let work = work.clone();
        let agent_sock = agent_sock.clone();
        move || {
            let run_git = |cwd: &Path, args: &[&str]| {
                let out = Command::new("git")
                    .current_dir(cwd)
                    .args(args)
                    .env("GIT_SSH_COMMAND", &agent_ssh_cmd)
                    .env("GIT_SSH_VARIANT", "ssh")
                    .env("SSH_AUTH_SOCK", &agent_sock)
                    .env("GIT_AUTHOR_NAME", "Mirror Bot")
                    .env("GIT_AUTHOR_EMAIL", "bot@example.com")
                    .env("GIT_COMMITTER_NAME", "Mirror Bot")
                    .env("GIT_COMMITTER_EMAIL", "bot@example.com")
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "git {:?} failed:\nstdout={}\nstderr={}",
                    args,
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            };
            run_git(&work, &["clone", &remote_url, "repo"]);
            let repo_dir = work.join("repo");
            run_git(&repo_dir, &["checkout", "-b", "mirror-via-agent"]);
            fs::write(repo_dir.join("agent.txt"), b"pushed via russh agent\n").unwrap();
            run_git(&repo_dir, &["add", "agent.txt"]);
            run_git(&repo_dir, &["commit", "-m", "push over russh agent"]);
            run_git(&repo_dir, &["push", "origin", "mirror-via-agent"]);
            true
        }
    })
    .await
    .unwrap();
    assert!(push_ok);

    let branches = list_branches(&upstream_bare).unwrap();
    assert!(
        branches.iter().any(|b| b.name == "mirror-via-agent"),
        "expected pushed branch on upstream veco SSH server, got: {branches:?}"
    );

    agent_task.abort();
    server_task.abort();
}
