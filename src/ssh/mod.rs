//! Built-in `russh` SSH server and OpenSSH `AuthorizedKeysCommand` fallback.

pub mod commands;
pub mod transport;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use rand::RngCore;
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as SshConfig, Handler, Msg, Server, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, oneshot};

use crate::auth::external::canonicalize_ip;
use crate::auth::{AuthService, Principal};
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::hooks::validate_git_protocol;
use crate::http::metrics::MetricsRegistry;
use crate::http::ratelimit::RateLimiter;
use crate::ssh::commands::execute_ssh_command;
use crate::ssh::transport::{GitSshCommand, prepare_git_command, run_git_stdio, spawn_git_piped};
use crate::store::{StateStore, write_atomic};

const MAX_SSH_CONNECTIONS: usize = 128;
const MAX_OPEN_SSH_CHANNELS: usize = 4;
const SSH_INACTIVITY_TIMEOUT_SECS: u64 = 300;
const SSH_MAX_AUTH_ATTEMPTS: usize = 6;

/// Native `russh` SSH server handling Git pack transport and SSH quick commands.
#[derive(Clone)]
pub struct VecoSshServer {
    config: VecoConfig,
    store: StateStore,
    auth: AuthService,
    bus: EventBus,
    metrics: Arc<MetricsRegistry>,
    ratelimit: Arc<RateLimiter>,
    conn_semaphore: Arc<Semaphore>,
}

impl VecoSshServer {
    /// Creates a new SSH server instance.
    pub fn new(config: VecoConfig, store: StateStore, bus: EventBus) -> Self {
        let auth = AuthService::new(store.clone());
        let metrics = MetricsRegistry::new();
        let ratelimit = RateLimiter::new(
            config.server.rate_limit_rpm,
            config.server.auth_max_failures_per_min,
        );
        Self {
            config,
            store,
            auth,
            bus,
            metrics,
            ratelimit,
            conn_semaphore: Arc::new(Semaphore::new(MAX_SSH_CONNECTIONS)),
        }
    }

    /// Attaches shared metrics and rate-limiter instances (used by `veco serve`).
    pub fn with_observability(
        mut self,
        metrics: Arc<MetricsRegistry>,
        ratelimit: Arc<RateLimiter>,
    ) -> Self {
        self.metrics = metrics;
        self.ratelimit = ratelimit;
        self
    }

    /// Loads or generates the persistent Ed25519 SSH host key at `config.server.ssh_host_key`.
    pub fn load_or_create_host_key(path: &Path) -> Result<PrivateKey> {
        if path.exists() {
            let pem = fs::read_to_string(path)?;
            let key = PrivateKey::from_openssh(&pem)
                .map_err(|e| VecoError::Internal(format!("invalid SSH host key: {e}")))?;
            return Ok(key);
        }

        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let kp = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
        let key = PrivateKey::from(kp);
        let encoded = key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .map_err(|e| VecoError::Internal(format!("failed to encode SSH host key: {e}")))?;
        write_atomic(path, encoded.as_bytes(), true)?;
        Ok(key)
    }

    /// Binds and serves SSH connections on `listener` until shutdown.
    pub async fn serve_on(mut self, listener: tokio::net::TcpListener) -> Result<()> {
        let host_key = Self::load_or_create_host_key(&self.config.server.ssh_host_key)?;
        let mut ssh_cfg = SshConfig {
            auth_rejection_time: Duration::from_millis(100),
            inactivity_timeout: Some(Duration::from_secs(SSH_INACTIVITY_TIMEOUT_SECS)),
            max_auth_attempts: SSH_MAX_AUTH_ATTEMPTS,
            ..SshConfig::default()
        };
        ssh_cfg.keys.push(host_key);
        let ssh_cfg = Arc::new(ssh_cfg);

        loop {
            let (stream, peer_addr) = listener
                .accept()
                .await
                .map_err(|e| VecoError::Internal(format!("SSH accept error: {e}")))?;
            let Ok(permit) = self.conn_semaphore.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let handler = self.new_client(Some(peer_addr));
            let cfg_clone = Arc::clone(&ssh_cfg);
            tokio::spawn(async move {
                let _permit = permit;
                let _ = russh::server::run_stream(cfg_clone, stream, handler).await;
            });
        }
    }

    /// Binds `config.server.ssh_addr` and runs the SSH server.
    pub async fn serve(self) -> Result<()> {
        let addr = self.config.server.ssh_addr.clone();
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        tracing::info!(addr = %addr, "starting built-in russh SSH server");
        self.serve_on(listener).await
    }
}

impl Server for VecoSshServer {
    type Handler = SshSessionHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.metrics.inc_ssh_connection();
        let peer_key = peer_addr
            .map(|a| canonicalize_ip(a.ip()).to_string())
            .unwrap_or_else(|| "ssh-peer".to_string());
        SshSessionHandler {
            config: self.config.clone(),
            store: self.store.clone(),
            auth: self.auth.clone(),
            bus: self.bus.clone(),
            metrics: self.metrics.clone(),
            ratelimit: self.ratelimit.clone(),
            peer_key,
            principal: Principal::Anonymous,
            git_protocol: None,
            open_channels: HashSet::new(),
            active_git: HashMap::new(),
        }
    }
}

struct ActiveGitChannel {
    stdin_tx: Option<mpsc::Sender<Bytes>>,
    _cancel_tx: oneshot::Sender<()>,
}

/// Per-connection `russh` session state.
pub struct SshSessionHandler {
    config: VecoConfig,
    store: StateStore,
    auth: AuthService,
    bus: EventBus,
    metrics: Arc<MetricsRegistry>,
    ratelimit: Arc<RateLimiter>,
    peer_key: String,
    principal: Principal,
    git_protocol: Option<String>,
    open_channels: HashSet<ChannelId>,
    active_git: HashMap<ChannelId, ActiveGitChannel>,
}

impl Handler for SshSessionHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        if self.ratelimit.is_auth_blocked(&self.peer_key) {
            return Ok(Auth::reject());
        }
        let allowed_user = user == self.config.server.ssh_user || user == "veco" || user == "git";
        if !allowed_user {
            self.metrics.inc_ssh_auth_failure();
            self.ratelimit.record_auth_failure(&self.peer_key);
            return Ok(Auth::reject());
        }
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        match self.auth.authenticate_ssh_fingerprint(&fp) {
            Ok(principal) => {
                self.principal = principal;
                Ok(Auth::Accept)
            }
            Err(_) => {
                self.metrics.inc_ssh_auth_failure();
                self.ratelimit.record_auth_failure(&self.peer_key);
                Ok(Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.open_channels.len() >= MAX_OPEN_SSH_CHANNELS {
            let _ = reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
            return Ok(());
        }
        let id = channel.id();
        let _ = reply.accept().await;
        self.open_channels.insert(id);
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if variable_name == "GIT_PROTOCOL"
            && let Some(proto) = validate_git_protocol(variable_value)
        {
            self.git_protocol = Some(proto.to_string());
        }
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let principal = self.principal.clone();
        let cfg = self.config.clone();
        let store = self.store.clone();
        let bus = self.bus.clone();
        let msg = tokio::task::spawn_blocking(move || {
            execute_ssh_command("help", &principal, &cfg, &store, &bus)
        })
        .await
        .map_err(|e| VecoError::Internal(format!("ssh command task failed: {e}")))
        .and_then(|r| r)
        .unwrap_or_else(|e| format!("error: {e}\n"));
        let _ = session.data(channel, Bytes::from(msg));
        let _ = session.exit_status_request(channel, 0);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        self.open_channels.remove(&channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if data.len() > 16 * 1024 {
            let _ = session.extended_data(
                channel,
                1,
                Bytes::from_static(b"veco: command exceeds maximum length\n"),
            );
            let _ = session.exit_status_request(channel, 1);
            let _ = session.eof(channel);
            let _ = session.close(channel);
            return Ok(());
        }
        let cmd_str = String::from_utf8_lossy(data).trim().to_string();
        let _ = session.channel_success(channel);

        match GitSshCommand::try_parse(&cmd_str) {
            Ok(Some(git_cmd)) => {
                match prepare_git_command(
                    &git_cmd,
                    &self.principal,
                    &self.config,
                    &self.store,
                    &self.bus,
                    self.git_protocol.as_deref(),
                ) {
                    Ok((bare_dir, envs)) => match spawn_git_piped(&git_cmd, &bare_dir, &envs) {
                        Ok(mut child) => {
                            let (tx, mut rx) = mpsc::channel::<Bytes>(64);
                            let (cancel_tx, cancel_rx) = oneshot::channel::<()>();
                            let (limit_tx, limit_rx) = oneshot::channel::<()>();
                            self.active_git.insert(
                                channel,
                                ActiveGitChannel {
                                    stdin_tx: Some(tx),
                                    _cancel_tx: cancel_tx,
                                },
                            );

                            let mut child_stdin = child.stdin.take();
                            let mut child_stdout = child.stdout.take();
                            let mut child_stderr = child.stderr.take();
                            let handle = session.handle();
                            let max_upload_bytes = self.config.server.max_upload_bytes;
                            let git_timeout =
                                Duration::from_secs(self.config.server.git_http_timeout_secs);

                            // Forward SSH channel data into child stdin while enforcing max_upload_bytes.
                            let stdin_handle = handle.clone();
                            tokio::spawn(async move {
                                let mut uploaded: u64 = 0;
                                if let Some(mut stdin) = child_stdin.take() {
                                    while let Some(chunk) = rx.recv().await {
                                        uploaded = uploaded.saturating_add(chunk.len() as u64);
                                        if uploaded > max_upload_bytes {
                                            let _ = stdin_handle
                                                .extended_data(
                                                    channel,
                                                    1,
                                                    Bytes::from_static(
                                                        b"veco: upload exceeds max_upload_bytes\n",
                                                    ),
                                                )
                                                .await;
                                            let _ = limit_tx.send(());
                                            return;
                                        }
                                        if stdin.write_all(&chunk).await.is_err() {
                                            break;
                                        }
                                    }
                                    let _ = stdin.shutdown().await;
                                }
                            });

                            // Forward child stdout & stderr back to SSH channel and enforce timeout/drop kill.
                            tokio::spawn(async move {
                                let out_handle = handle.clone();
                                let out_task = tokio::spawn(async move {
                                    if let Some(mut stdout) = child_stdout.take() {
                                        let mut buf = [0u8; 32768];
                                        while let Ok(n) = stdout.read(&mut buf).await {
                                            if n == 0 {
                                                break;
                                            }
                                            if out_handle
                                                .data(channel, Bytes::copy_from_slice(&buf[..n]))
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                });

                                let err_handle = handle.clone();
                                let err_task = tokio::spawn(async move {
                                    if let Some(mut stderr) = child_stderr.take() {
                                        let mut buf = [0u8; 8192];
                                        while let Ok(n) = stderr.read(&mut buf).await {
                                            if n == 0 {
                                                break;
                                            }
                                            if err_handle
                                                .extended_data(
                                                    channel,
                                                    1,
                                                    Bytes::copy_from_slice(&buf[..n]),
                                                )
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                });

                                let wait_work = async {
                                    let mut cancel_rx = cancel_rx;
                                    let mut limit_rx = limit_rx;
                                    let mut limit_closed = false;
                                    loop {
                                        tokio::select! {
                                            status = child.wait() => break Some(status),
                                            _ = &mut cancel_rx => {
                                                let _ = child.start_kill();
                                                let _ = child.wait().await;
                                                break None;
                                            }
                                            res = &mut limit_rx, if !limit_closed => {
                                                if res.is_ok() {
                                                    let _ = child.start_kill();
                                                    let _ = child.wait().await;
                                                    break None;
                                                }
                                                limit_closed = true;
                                            }
                                        }
                                    }
                                };
                                let status =
                                    match tokio::time::timeout(git_timeout, wait_work).await {
                                        Ok(s) => s,
                                        Err(_) => {
                                            let _ = child.start_kill();
                                            let _ = child.wait().await;
                                            None
                                        }
                                    };
                                let _ = out_task.await;
                                let _ = err_task.await;
                                let code = status
                                    .and_then(|r| r.ok())
                                    .and_then(|s| s.code())
                                    .unwrap_or(1) as u32;
                                let _ = handle.exit_status_request(channel, code).await;
                                let _ = handle.eof(channel).await;
                                let _ = handle.close(channel).await;
                            });
                        }
                        Err(e) => {
                            let _ = session.extended_data(
                                channel,
                                1,
                                Bytes::from(format!("veco: {e}\n")),
                            );
                            let _ = session.exit_status_request(channel, 1);
                            let _ = session.eof(channel);
                            let _ = session.close(channel);
                        }
                    },
                    Err(e) => {
                        let _ =
                            session.extended_data(channel, 1, Bytes::from(format!("veco: {e}\n")));
                        let _ = session.exit_status_request(channel, 1);
                        let _ = session.eof(channel);
                        let _ = session.close(channel);
                    }
                }
            }
            Ok(None) => {
                let principal = self.principal.clone();
                let cfg = self.config.clone();
                let store = self.store.clone();
                let bus = self.bus.clone();
                let res = tokio::task::spawn_blocking(move || {
                    execute_ssh_command(&cmd_str, &principal, &cfg, &store, &bus)
                })
                .await
                .map_err(|e| VecoError::Internal(format!("ssh command task failed: {e}")))
                .and_then(|r| r);
                match res {
                    Ok(output) => {
                        let _ = session.data(channel, Bytes::from(output));
                        let _ = session.exit_status_request(channel, 0);
                    }
                    Err(e) => {
                        let _ =
                            session.extended_data(channel, 1, Bytes::from(format!("error: {e}\n")));
                        let _ = session.exit_status_request(channel, e.exit_code() as u32);
                    }
                }
                let _ = session.eof(channel);
                let _ = session.close(channel);
                self.open_channels.remove(&channel);
            }
            Err(e) => {
                let _ = session.extended_data(channel, 1, Bytes::from(format!("veco: {e}\n")));
                let _ = session.exit_status_request(channel, 1);
                let _ = session.eof(channel);
                let _ = session.close(channel);
            }
        }

        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(active) = self.active_git.get(&channel)
            && let Some(ref tx) = active.stdin_tx
        {
            let _ = tx.send(Bytes::copy_from_slice(data)).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(active) = self.active_git.get_mut(&channel) {
            active.stdin_tx = None;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.active_git.remove(&channel);
        self.open_channels.remove(&channel);
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// OpenSSH AuthorizedKeysCommand fallback (`veco ssh-keys` & `veco ssh-serve`)
// -----------------------------------------------------------------------------

/// Emits OpenSSH `authorized_keys` forced-command lines for `AuthorizedKeysCommand`.
pub fn format_authorized_keys(store: &StateStore, veco_bin: &str) -> Result<String> {
    if veco_bin.contains(['\n', '\r', '"', '\\']) {
        return Err(VecoError::InvalidInput(
            "veco_bin path contains unsafe characters for authorized_keys".into(),
        ));
    }
    let now = Utc::now();
    let mut out = String::new();
    for key in store.list_ssh_keys()? {
        if key.public_key.contains(['\n', '\r']) {
            continue;
        }
        if key.expires_at.is_some_and(|exp| now > exp) {
            continue;
        }
        let cmd = format!("{veco_bin} ssh-serve --key-id {}", key.id);
        out.push_str(&format!(
            "command=\"{cmd}\",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty {}\n",
            key.public_key
        ));
    }
    Ok(out)
}

/// Serves a single OpenSSH `SSH_ORIGINAL_COMMAND` session over stdio (`veco ssh-serve`).
pub async fn serve_openssh_stdio(
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    key_id: &str,
    original_cmd: &str,
) -> Result<i32> {
    let key = store
        .list_ssh_keys()?
        .into_iter()
        .find(|k| k.id.to_string() == key_id || k.fingerprint == key_id)
        .ok_or_else(|| VecoError::Unauthorized(format!("unknown SSH key id: {key_id}")))?;

    let principal =
        AuthService::new(store.clone()).authenticate_ssh_fingerprint(&key.fingerprint)?;

    let git_proto = std::env::var("GIT_PROTOCOL")
        .ok()
        .and_then(|v| validate_git_protocol(&v).map(ToString::to_string));
    if let Some(git_cmd) = GitSshCommand::try_parse(original_cmd)? {
        let (bare_dir, envs) =
            prepare_git_command(&git_cmd, &principal, cfg, store, bus, git_proto.as_deref())?;
        return run_git_stdio(&git_cmd, &bare_dir, &envs).await;
    }

    let output = execute_ssh_command(original_cmd, &principal, cfg, store, bus)?;
    print!("{output}");
    Ok(0)
}
