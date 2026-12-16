//! Command-line interface for veco (`--json` and human-readable output).

pub mod acl;
pub mod client;
pub mod config;
pub mod git;
pub mod ops;
pub mod radicle;
pub mod workspace;

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use clap::{Args, CommandFactory, Parser, Subcommand};
use serde::Serialize;

use crate::auth::{AuthService, VecoRepoPermExt};
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::git::RepoManager;
use crate::path::{NamespacePath, RepoPath};
use crate::store::{OrgRole, OrgVisibility, SshKeyKind, StateStore, TeamPermission, TokenScope};

/// Unified Git, Radicle & Forge Engine CLI.
#[derive(Debug, Parser)]
#[command(name = "veco", version, about = "Unified Git, Radicle & Forge Engine")]
pub struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    pub json: bool,

    /// Path to `config.toml` (client config for client commands, or server config for `serve`/`admin`).
    #[arg(short = 'f', long, global = true, env = "VECO_CONFIG")]
    pub config: Option<PathBuf>,

    /// Explicit path to server `config.toml` (overrides `--config` for server/admin commands).
    #[arg(long, global = true, env = "VECO_SERVER_CONFIG")]
    pub server_config: Option<PathBuf>,

    /// Named server profile from client `config.toml`.
    #[arg(long, global = true)]
    pub server: Option<String>,

    /// Override bare repositories root directory.
    #[arg(long, global = true, env = "VECO_REPOS_DIR")]
    pub repos_dir: Option<PathBuf>,

    /// Override isolated state directory.
    #[arg(long, global = true, env = "VECO_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Remote veco server base URL for HTTP API mode.
    #[arg(long, global = true, env = "VECO_URL")]
    pub url: Option<String>,

    /// Personal access token for remote HTTP API mode.
    #[arg(long, global = true, env = "VECO_TOKEN")]
    pub token: Option<String>,

    /// Force local direct-storage mode even if `VECO_URL` is set.
    #[arg(long, global = true)]
    pub local: bool,

    /// Acting username for local administrative operations.
    #[arg(long = "as", global = true)]
    pub acting_user: Option<String>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Authenticate against a remote veco server (`token|-`, `--web`, or `--ssh`).
    Login(LoginArgs),
    /// Select the active default server profile in client `config.toml`.
    Use {
        /// Server profile name.
        name: String,
    },
    /// Show the authenticated identity on the active remote server (`GET /api/v1/auth/whoami`).
    Whoami,
    /// Manage personal SSH keys on the active remote server (`/api/v1/auth/ssh-keys`).
    SshKey(SshKeyCmd),
    /// Server-side administrative commands (`veco admin token ...`).
    Admin(AdminCmd),
    /// Manage users, SSH keys, and GPG keys.
    User(UserCmd),
    /// Manage personal access tokens (PATs).
    Token(TokenCmd),
    /// Manage repository-scoped deploy keys.
    DeployKey(DeployKeyCmd),
    /// Manage organizations, members, and teams.
    Org(OrgCmd),
    /// Manage repositories and trash lifecycle.
    Repo(RepoCmd),
    /// Manage nested namespace folders.
    Folder(FolderCmd),
    /// Inspect and manage Gitolite-grade ACL policies and audit logs.
    Acl(acl::AclCmd),
    /// List directory entries in a repository tree.
    Tree(git::TreeArgs),
    /// Read a file blob from a repository.
    Blob(git::BlobArgs),
    /// Show commit history.
    Log(git::LogArgs),
    /// Show commit details and diff.
    Commit(git::CommitArgs),
    /// Show file diffs between two revisions.
    Diff(git::RevPairArgs),
    /// Compare two revisions (ahead/behind commits and diff).
    Compare(git::RevPairArgs),
    /// Show line-by-line blame for a file.
    Blame(git::BlameArgs),
    /// Manage repository branches.
    Branch(git::BranchCmd),
    /// Manage repository tags.
    Tag(git::TagCmd),
    /// Export a repository snapshot as `.tar.gz` or `.zip`.
    Archive(git::ArchiveArgs),
    /// Search code or commit messages in parallel across repositories.
    Search(git::SearchArgs),
    /// Manage releases backed by annotated Git tags.
    Release(git::ReleaseCmd),
    /// Manage repository wiki pages.
    Wiki(git::WikiCmd),
    /// Manage native Radicle issues (`xyz.radicle.issue`).
    Issue(radicle::IssueCmd),
    /// Manage native Radicle patches (`xyz.radicle.patch`).
    Patch(radicle::PatchCmd),
    /// Manage Radicle P2P publication, sync, seeds, and delegates.
    Rad(radicle::RadCmd),
    /// Run the unified veco daemon (SSH, Smart HTTP, JSON API, Unix socket, Radicle, Mirror, Webhooks, Maint).
    Serve,
    /// Emit OpenSSH `AuthorizedKeysCommand` entries for all registered user and deploy keys.
    SshKeys {
        /// Path to the `veco` binary embedded in forced commands.
        #[arg(long)]
        veco_bin: Option<String>,
    },
    /// Serve a single OpenSSH forced-command session over stdio (`SSH_ORIGINAL_COMMAND`).
    SshServe {
        /// Authenticated SSH key UUID or fingerprint.
        #[arg(long)]
        key_id: String,
    },
    /// Internal native `russh` SSH client transport invoked via `GIT_SSH_COMMAND` for mirroring.
    #[command(name = "__ssh-transport", hide = true)]
    SshTransport(SshTransportArgs),
    /// Execute a Git server-side hook (`pre-receive` or `post-receive`).
    Hook {
        /// Hook phase (`pre-receive` or `post-receive`).
        phase: String,
    },
    /// Manage built-in 3-way Git mirrors and SSH probe/hostkeys.
    Mirror(ops::MirrorCmd),
    /// Manage repository webhooks, HMAC delivery logs, and replay.
    Webhook(ops::WebhookCmd),
    /// Manage `cast` CI triggers and commit check statuses.
    Ci(ops::CiCmd),
    /// Run system health and consistency diagnostics.
    Doctor,
    /// Run maintenance tasks (`gc`, `fsck`, `commit-graph`, `stats`, `trash-prune`, `backup`, `import-legacy`).
    Maint(ops::MaintCmd),
    /// Stream real-time ACL-filtered server events (`veco events tail`).
    Events(ops::EventsCmd),
    /// Generate shell completion scripts (`bash`, `zsh`, `fish`, `elvish`, `powershell`).
    #[command(alias = "gen-completions")]
    Completions {
        /// Target shell.
        shell: clap_complete::Shell,
    },
    /// Inspect API metadata and OpenAPI 3.1 schema (`veco api schema`).
    Api(ApiCmd),
    /// Inspect language registry and dynamic Tree-sitter syntax highlighting (`veco lang`).
    Lang(git::LangCmd),
    /// Show the aggregated personal workspace dashboard (`veco dashboard`).
    Dashboard,
    /// Show the chronological activity feed across watched repositories (`veco feed`).
    Feed(workspace::FeedArgs),
    /// Manage the unified notification inbox and activity reconciliation (`veco inbox`).
    Inbox(workspace::InboxCmd),
    /// Manage personal workspace preferences, pins, notes, bookmarks, palette, and bulk ops (`veco workspace`).
    Workspace(workspace::WorkspaceCmd),
    /// Manage developer profiles, follows, curated collections, discovery, and endorsements (`veco social`).
    Social(workspace::SocialCmd),
    /// Manage standalone code snippets (`veco snippet`).
    Snippet(workspace::SnippetCmd),
    /// Advanced patch review workflows, stacks, suggestions, conflicts, and merge queue (`veco review`).
    Review(workspace::ReviewCmd),
    /// Repository intelligence, symbol search, release changelog, health, and ecosystem traceability (`veco intel`).
    Intel(workspace::IntelCmd),
}

/// Arguments for the hidden native `russh` SSH mirror transport (`veco __ssh-transport`).
#[derive(Debug, Args)]
pub struct SshTransportArgs {
    /// Path to merged `known_hosts` file.
    #[arg(long)]
    pub known_hosts: PathBuf,
    /// Optional SSH agent Unix domain socket (`SSH_AUTH_SOCK`).
    #[arg(long)]
    pub auth_sock: Option<PathBuf>,
    /// Optional OpenSSH private key file path for standalone mirror authentication.
    #[arg(long)]
    pub key_file: Option<PathBuf>,
    /// Rewrite `github.com:22` to `ssh.github.com:443`.
    #[arg(long)]
    pub github_port_443: bool,
    /// Trailing SSH arguments provided by `git`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
    pub args: Vec<String>,
}

/// Arguments for `veco login`.
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// Server profile name to store in client `config.toml`.
    pub name: String,
    /// Server base URL (`https://...` or loopback `http://...`).
    pub url: String,
    /// Optional token string, or `-` to read a single trimmed line from stdin.
    pub token: Option<String>,
    /// Authenticate via browser redirect flow (`/api/v1/auth/cli-login`).
    #[arg(long, conflicts_with = "ssh")]
    pub web: bool,
    /// Authenticate via OpenSSH `SSHSIG` challenge flow (`/api/v1/auth/ssh/*`).
    #[arg(long, conflicts_with = "web")]
    pub ssh: bool,
    /// Path to SSH private key identity for `--ssh` login.
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Optional identity issuer URL for shared `oath` CLI session caching (`$XDG_CONFIG_HOME/oath/sessions.toml`).
    #[arg(long)]
    pub issuer: Option<String>,
    /// Allow plain `http://` for non-loopback hosts.
    #[arg(long)]
    pub insecure_http: bool,
    /// Set this server profile as `default_server`.
    #[arg(long)]
    pub set_default: bool,
}

/// Remote personal SSH key management command (`veco ssh-key`).
#[derive(Debug, Args)]
pub struct SshKeyCmd {
    /// SSH key action.
    #[command(subcommand)]
    pub action: SshKeyAction,
}

/// Remote personal SSH key actions.
#[derive(Debug, Subcommand)]
pub enum SshKeyAction {
    /// Register an OpenSSH public key (`<pubkey-path|->`).
    Add {
        /// Human-readable key name.
        name: String,
        /// Path to public key file, `-` for stdin, or literal OpenSSH public key.
        pubkey: String,
    },
    /// List registered SSH keys on the remote server.
    #[command(alias = "ls")]
    List,
    /// Revoke a registered SSH key by UUID or fingerprint.
    #[command(alias = "rm")]
    Revoke {
        /// Key UUID or SHA-256 fingerprint.
        id: String,
    },
}

/// Server-side administrative commands (`veco admin`).
#[derive(Debug, Args)]
pub struct AdminCmd {
    /// Admin subcommand.
    #[command(subcommand)]
    pub action: AdminAction,
}

/// Top-level admin actions.
#[derive(Debug, Subcommand)]
pub enum AdminAction {
    /// Manage post-quantum JWS signing keys, tokens, and revocations.
    Token(AdminTokenCmd),
}

/// Post-quantum JWT/JWS administration command (`veco admin token`).
#[derive(Debug, Args)]
pub struct AdminTokenCmd {
    /// Admin token subcommand.
    #[command(subcommand)]
    pub action: AdminTokenAction,
}

/// Admin token actions.
#[derive(Debug, Subcommand)]
pub enum AdminTokenAction {
    /// Generate an `hs512` or `mldsa65` signing keypair.
    Keygen {
        /// Algorithm (`hs512` or `mldsa65`).
        #[arg(long, default_value = "hs512")]
        alg: String,
        /// Optional output path (writes `<path>` mode `0600` and `<path>.pub` for `mldsa65`).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint a post-quantum JWS token and record its `jti` in the local ledger.
    Create {
        /// Subject username (`sub`).
        #[arg(long)]
        sub: String,
        /// Human-readable token label.
        #[arg(long, default_value = "admin-cli")]
        name: String,
        /// Signing algorithm (`hs512` or `mldsa65`, defaults to configured default).
        #[arg(long)]
        alg: Option<String>,
        /// Token lifetime (e.g. `30d`, `24h`, `60m`, `3600s`).
        #[arg(long, alias = "ttl", default_value = "30d")]
        validity: String,
        /// Grant global administrator privileges (`admin: true`).
        #[arg(long)]
        admin: bool,
        /// Veco scope restriction (repeatable, e.g. `--scope repo:read`).
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Repository glob grant (repeatable, e.g. `--repo servworks/*:rw`).
        #[arg(long = "repo")]
        repos: Vec<String>,
        /// Audience claim entry (repeatable, defaults to server audience or `veco`).
        #[arg(long = "aud", alias = "audience")]
        aud: Vec<String>,
        /// Optional issuer claim override.
        #[arg(long)]
        iss: Option<String>,
    },
    /// List minted and revoked JWT ledger entries.
    #[command(alias = "ls")]
    List,
    /// Revoke a JWT by `jti` (upserts tombstone even for externally minted tokens).
    Revoke {
        /// Token `jti` identifier.
        jti: String,
    },
}

/// API inspection command (`veco api`).
#[derive(Debug, Args)]
pub struct ApiCmd {
    /// API subcommand.
    #[command(subcommand)]
    pub action: ApiAction,
}

/// API subcommands.
#[derive(Debug, Subcommand)]
pub enum ApiAction {
    /// Emit the OpenAPI 3.1 JSON schema for `/api/v1/veco/*`.
    Schema,
}

// -----------------------------------------------------------------------------
// User CLI
// -----------------------------------------------------------------------------

/// User management commands.
#[derive(Debug, Args)]
pub struct UserCmd {
    /// User subcommand.
    #[command(subcommand)]
    pub action: UserAction,
}

/// User actions.
#[derive(Debug, Subcommand)]
pub enum UserAction {
    /// List all users.
    Ls,
    /// Create a local user.
    Add {
        /// Username (validated root namespace segment).
        username: String,
        /// Optional display name.
        #[arg(long)]
        name: Option<String>,
        /// Optional email address.
        #[arg(long)]
        email: Option<String>,
        /// Grant global administrator privileges.
        #[arg(long)]
        admin: bool,
    },
    /// Delete a user and their keys/tokens.
    Rm {
        /// Username to remove.
        username: String,
    },
    /// Show detailed information for a user.
    Info {
        /// Username to inspect.
        username: String,
    },
    /// Manage user SSH public keys.
    Key {
        /// SSH key action.
        #[command(subcommand)]
        action: UserKeyAction,
    },
    /// Manage user GPG public keys.
    Gpg {
        /// GPG key action.
        #[command(subcommand)]
        action: UserGpgAction,
    },
}

/// User SSH key actions.
#[derive(Debug, Subcommand)]
pub enum UserKeyAction {
    /// List SSH keys (optionally filtered by user).
    Ls {
        /// Optional username filter.
        username: Option<String>,
    },
    /// Add an OpenSSH public key to a user.
    Add {
        /// Owning username.
        username: String,
        /// Key label.
        #[arg(long, default_value = "default")]
        title: String,
        /// Public key string or path to `.pub` file.
        key: String,
    },
    /// Remove an SSH key by UUID or SHA-256 fingerprint.
    Rm {
        /// Key UUID or fingerprint.
        id_or_fingerprint: String,
    },
}

/// User GPG key actions.
#[derive(Debug, Subcommand)]
pub enum UserGpgAction {
    /// List GPG keys for a user.
    Ls {
        /// Username.
        username: String,
    },
    /// Add a GPG public key to a user.
    Add {
        /// Username.
        username: String,
        /// GPG key ID or fingerprint.
        #[arg(long)]
        key_id: String,
        /// Armored public key string or file path.
        key: String,
    },
    /// Remove a GPG key from a user.
    Rm {
        /// Username.
        username: String,
        /// Key UUID or GPG key ID.
        id_or_key_id: String,
    },
}

// -----------------------------------------------------------------------------
// Token CLI
// -----------------------------------------------------------------------------

/// Personal access token management commands.
#[derive(Debug, Args)]
pub struct TokenCmd {
    /// Token subcommand.
    #[command(subcommand)]
    pub action: TokenAction,
}

/// Token actions.
#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// List personal access tokens (hashes/metadata only).
    Ls {
        /// Optional username filter.
        #[arg(long)]
        user: Option<String>,
    },
    /// Create a scoped personal access token (prints plaintext once).
    Create {
        /// Owning username.
        #[arg(long)]
        user: String,
        /// Token name.
        #[arg(long)]
        name: String,
        /// Comma-separated scopes (e.g. `repo:read,repo:write`).
        #[arg(long, default_value = "read")]
        scopes: String,
        /// Optional expiration in days from now.
        #[arg(long)]
        expires_days: Option<i64>,
    },
    /// Revoke a token by UUID or prefix.
    Revoke {
        /// Token UUID or prefix.
        id_or_prefix: String,
    },
}

// -----------------------------------------------------------------------------
// Deploy Key CLI
// -----------------------------------------------------------------------------

/// Deploy key management commands.
#[derive(Debug, Args)]
pub struct DeployKeyCmd {
    /// Deploy key subcommand.
    #[command(subcommand)]
    pub action: DeployKeyAction,
}

/// Deploy key actions.
#[derive(Debug, Subcommand)]
pub enum DeployKeyAction {
    /// List deploy keys for a repository.
    Ls {
        /// Repository path (`owner/[folder/]repo`).
        repo: String,
    },
    /// Add a deploy key bound to a repository.
    Add {
        /// Repository path.
        repo: String,
        /// Key title.
        #[arg(long, default_value = "deploy")]
        title: String,
        /// Allow Git push access.
        #[arg(long)]
        writable: bool,
        /// Public key string or file path.
        key: String,
    },
    /// Remove a deploy key by UUID or fingerprint.
    Rm {
        /// Key UUID or fingerprint.
        id_or_fingerprint: String,
    },
}

// -----------------------------------------------------------------------------
// Organization CLI
// -----------------------------------------------------------------------------

/// Organization and team management commands.
#[derive(Debug, Args)]
pub struct OrgCmd {
    /// Organization subcommand.
    #[command(subcommand)]
    pub action: OrgAction,
}

/// Organization actions.
#[derive(Debug, Subcommand)]
pub enum OrgAction {
    /// List organizations.
    Ls,
    /// Create a new organization.
    Create {
        /// Organization namespace name.
        name: String,
        /// Optional display name.
        #[arg(long)]
        display_name: Option<String>,
        /// Optional description.
        #[arg(long)]
        description: Option<String>,
        /// Visibility (`public`, `limited`, `private`).
        #[arg(long, default_value = "public")]
        visibility: String,
        /// Initial owner username.
        #[arg(long)]
        owner: Option<String>,
    },
    /// Show organization details, members, and teams.
    Info {
        /// Organization name.
        name: String,
    },
    /// Delete an organization.
    Rm {
        /// Organization name.
        name: String,
    },
    /// Manage organization members.
    Member {
        /// Member action.
        #[command(subcommand)]
        action: OrgMemberAction,
    },
    /// Manage organization teams.
    Team {
        /// Team action.
        #[command(subcommand)]
        action: OrgTeamAction,
    },
}

/// Organization member actions.
#[derive(Debug, Subcommand)]
pub enum OrgMemberAction {
    /// Add or update an organization member.
    Add {
        /// Organization name.
        org: String,
        /// Username.
        username: String,
        /// Role (`owner` or `member`).
        #[arg(long, default_value = "member")]
        role: String,
    },
    /// Remove an organization member (also removes from all org teams).
    Rm {
        /// Organization name.
        org: String,
        /// Username.
        username: String,
    },
}

/// Organization team actions.
#[derive(Debug, Subcommand)]
pub enum OrgTeamAction {
    /// Create a team inside an organization.
    Create {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
        /// Optional description.
        #[arg(long)]
        description: Option<String>,
        /// Default permission (`read`, `write`, `admin`).
        #[arg(long, default_value = "read")]
        permission: String,
    },
    /// Delete a team from an organization.
    Rm {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
    },
    /// Add a user to a team.
    Add {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
        /// Username.
        username: String,
    },
    /// Remove a user from a team.
    Remove {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
        /// Username.
        username: String,
    },
}

// -----------------------------------------------------------------------------
// Repository CLI
// -----------------------------------------------------------------------------

/// Repository lifecycle commands.
#[derive(Debug, Args)]
pub struct RepoCmd {
    /// Repository subcommand.
    #[command(subcommand)]
    pub action: RepoAction,
}

/// Repository actions.
#[derive(Debug, Subcommand)]
pub enum RepoAction {
    /// List repositories (optionally scoped to a namespace prefix).
    Ls {
        /// Optional namespace prefix (`owner` or `owner/folder`).
        namespace: Option<String>,
    },
    /// Create an empty bare repository (or seed from a `--template` repository).
    Create {
        /// Repository path (`owner/[folder/]repo`).
        path: String,
        /// Mark repository as private.
        #[arg(long)]
        private: bool,
        /// Mark repository as public.
        #[arg(long, conflicts_with = "private")]
        public: bool,
        /// Repository description.
        #[arg(long)]
        description: Option<String>,
        /// Default branch name.
        #[arg(long)]
        default_branch: Option<String>,
        /// Optional template repository path to copy `HEAD` tree into a fresh single commit.
        #[arg(long)]
        template: Option<String>,
    },
    /// Show repository metadata.
    Info {
        /// Repository path.
        path: String,
    },
    /// Show aggregated repository summary (branches, tags, languages, README, issues/patches, CI).
    Summary {
        /// Repository path.
        path: String,
    },
    /// Update repository settings (`description`, visibility, `default_branch`, `topics`).
    Settings {
        /// Repository path.
        path: String,
        /// New description.
        #[arg(long)]
        description: Option<String>,
        /// Mark repository as private.
        #[arg(long)]
        private: bool,
        /// Mark repository as public.
        #[arg(long, conflicts_with = "private")]
        public: bool,
        /// Set default branch.
        #[arg(long)]
        default_branch: Option<String>,
        /// Comma-separated repository topics.
        #[arg(long)]
        topics: Option<String>,
    },
    /// Move or rename a repository.
    Mv {
        /// Source repository path.
        src: String,
        /// Destination repository path.
        dst: String,
    },
    /// Soft-delete a repository into the trash can.
    Trash {
        /// Repository path.
        path: String,
    },
    /// List repositories currently in trash.
    TrashLs,
    /// Restore a repository from trash.
    Restore {
        /// Trash ID, repo UUID, or unique ID prefix.
        id: String,
        /// Optional alternate destination path.
        #[arg(long)]
        to: Option<String>,
    },
    /// Permanently purge a trashed repository (requires `--confirm`).
    Purge {
        /// Trash ID, repo UUID, or unique ID prefix.
        id: String,
        /// Confirm permanent irreversible deletion.
        #[arg(long)]
        confirm: bool,
    },
    /// Archive or unarchive a repository.
    Archive {
        /// Repository path.
        path: String,
        /// Unarchive instead of archiving.
        #[arg(long)]
        unarchive: bool,
    },
    /// Star or unstar a repository.
    Star {
        /// Repository path.
        path: String,
        /// Remove star instead of adding.
        #[arg(long)]
        unstar: bool,
    },
    /// Watch or unwatch a repository.
    Watch {
        /// Repository path.
        path: String,
        /// Stop watching instead of watching.
        #[arg(long)]
        unwatch: bool,
    },
    /// Fork a repository to a new path.
    Fork {
        /// Source repository path.
        src: String,
        /// Destination repository path.
        dst: String,
        /// Mark forked repository as private.
        #[arg(long)]
        private: bool,
    },
    /// Synchronize a forked repository's default branch with its upstream parent.
    SyncFork {
        /// Forked repository path.
        path: String,
    },
    /// Clone a repository into a local working directory.
    Clone {
        /// Repository path (`owner/[folder/]repo`).
        path: String,
        /// Optional destination directory.
        dest: Option<PathBuf>,
    },
}

// -----------------------------------------------------------------------------
// Folder CLI
// -----------------------------------------------------------------------------

/// Nested folder commands.
#[derive(Debug, Args)]
pub struct FolderCmd {
    /// Folder subcommand.
    #[command(subcommand)]
    pub action: FolderAction,
}

/// Folder actions.
#[derive(Debug, Subcommand)]
pub enum FolderAction {
    /// List immediate child folders and repositories.
    Ls {
        /// Namespace path (`owner` or `owner/folder`).
        path: Option<String>,
    },
    /// Create a nested folder.
    Mkdir {
        /// Namespace folder path (`owner/folder/...`).
        path: String,
    },
    /// Move a nested folder and all repositories beneath it.
    Mv {
        /// Source folder path.
        src: String,
        /// Destination folder path.
        dst: String,
    },
    /// Remove an empty nested folder.
    Rm {
        /// Folder path.
        path: String,
    },
}

/// Executes a parsed CLI command against local storage (or remote server when configured).
pub async fn run(cli: Cli) -> Result<()> {
    if let Command::Completions { shell } = cli.command {
        let mut cmd = Cli::command();
        let name = cmd.get_name().to_string();
        clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
        return Ok(());
    }

    // Handle client-config, keygen, and remote-first authentication subcommands before opening StateStore.
    match &cli.command {
        Command::Admin(AdminCmd {
            action:
                AdminAction::Token(AdminTokenCmd {
                    action: AdminTokenAction::Keygen { .. },
                }),
        }) => {
            let Command::Admin(cmd) = cli.command else {
                unreachable!()
            };
            return handle_admin(cmd, &VecoConfig::default(), cli.json);
        }
        Command::Login(_) => {
            let Command::Login(args) = cli.command else {
                unreachable!()
            };
            return handle_login(args, cli.config.as_deref(), cli.token.as_deref(), cli.json).await;
        }
        Command::Use { name } => {
            return handle_use(name, cli.config.as_deref(), cli.json);
        }
        Command::Whoami => {
            let (base_url, token, insecure) = resolve_remote_target(&cli, true)?;
            return handle_whoami(&base_url, token, insecure, cli.json).await;
        }
        Command::SshTransport(_) => {
            let Command::SshTransport(args) = cli.command else {
                unreachable!()
            };
            let code = crate::mirror::ssh_transport::run_ssh_transport(
                crate::mirror::ssh_transport::SshTransportOptions {
                    known_hosts: args.known_hosts,
                    auth_sock: args.auth_sock,
                    key_file: args.key_file,
                    github_port_443: args.github_port_443,
                    git_args: args.args,
                },
            )
            .await?;
            if code != 0 {
                std::process::exit(code);
            }
            return Ok(());
        }
        Command::SshKey(_) => {
            let (base_url, token, insecure) = resolve_remote_target(&cli, true)?;
            let Command::SshKey(cmd) = cli.command else {
                unreachable!()
            };
            return handle_remote_ssh_key(cmd, &base_url, token, insecure, cli.json).await;
        }
        _ => {}
    }

    // Route read/write CLI commands over HTTP(S) when remote target is selected and `--local` is unset.
    if !cli.local
        && !is_local_only_command(&cli.command)
        && let Ok((base_url, token, insecure)) = resolve_remote_target(&cli, false)
    {
        if let Command::Events(ref cmd) = cli.command {
            let validated = config::validate_server_url(&base_url, insecure)?;
            return ops::handle_events_remote(&validated, token.as_deref(), cmd, cli.json).await;
        }
        if try_run_remote(&base_url, token, insecure, &cli.command, cli.json)
            .await?
            .is_some()
        {
            return Ok(());
        }
    }

    let server_cfg_path = cli.server_config.as_deref().or(cli.config.as_deref());
    let mut cfg = VecoConfig::load(server_cfg_path)?;
    if let Some(ref dir) = cli.repos_dir {
        cfg.repos_dir = dir.clone();
    }
    if let Some(ref dir) = cli.state_dir {
        cfg.rebind_state_dir(dir.clone());
    }

    let store = StateStore::open(&cfg.state_dir)?;
    let auth = AuthService::new(store.clone());
    let bus = EventBus::default();
    let repos = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let actor = cli
        .acting_user
        .clone()
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_else(|| "root".to_string());

    match cli.command {
        Command::Login(_)
        | Command::Use { .. }
        | Command::Whoami
        | Command::SshKey(_)
        | Command::SshTransport(_) => {
            unreachable!("handled before local store init")
        }
        Command::Admin(cmd) => handle_admin(cmd, &cfg, cli.json),
        Command::User(cmd) => handle_user(cmd, &store, &auth, cli.json),
        Command::Token(cmd) => handle_token(cmd, &store, &auth, cli.json),
        Command::DeployKey(cmd) => handle_deploy_key(cmd, &store, &auth, cli.json),
        Command::Org(cmd) => handle_org(cmd, &store, cli.json),
        Command::Repo(cmd) => handle_repo(cmd, &cfg, &store, &repos, &actor, cli.json),
        Command::Folder(cmd) => handle_folder(cmd, &repos, cli.json),
        Command::Acl(cmd) => acl::handle_acl(cmd, &cfg, &store, cli.json),
        Command::Tree(args) => git::handle_tree(args, &cfg, cli.json),
        Command::Blob(args) => git::handle_blob(args, &cfg, cli.json),
        Command::Log(args) => git::handle_log(args, &cfg, cli.json),
        Command::Commit(args) => git::handle_commit(args, &cfg, &store, cli.json),
        Command::Diff(args) => git::handle_diff(args, &cfg, cli.json),
        Command::Compare(args) => git::handle_compare(args, &cfg, cli.json),
        Command::Blame(args) => git::handle_blame(args, &cfg, cli.json),
        Command::Branch(cmd) => git::handle_branch(cmd, &cfg, cli.json),
        Command::Tag(cmd) => git::handle_tag(cmd, &cfg, &actor, cli.json),
        Command::Archive(args) => git::handle_archive(args, &cfg, cli.json),
        Command::Search(args) => git::handle_search(args, &cfg, &store, cli.json),
        Command::Release(cmd) => git::handle_release(cmd, &cfg, &store, &actor, cli.json),
        Command::Wiki(cmd) => git::handle_wiki(cmd, &cfg, &repos, &actor, cli.json),
        Command::Issue(cmd) => radicle::handle_issue(cmd, &cfg, &store, &bus, &actor, cli.json),
        Command::Patch(cmd) => radicle::handle_patch(cmd, &cfg, &store, &bus, &actor, cli.json),
        Command::Rad(cmd) => radicle::handle_rad(cmd, &cfg, &store, cli.json),
        Command::Serve => run_server(cfg, store, bus).await,
        Command::SshKeys { veco_bin } => {
            let bin = veco_bin.unwrap_or_else(|| {
                std::env::current_exe()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|_| "veco".to_string())
            });
            print!("{}", crate::ssh::format_authorized_keys(&store, &bin)?);
            Ok(())
        }
        Command::SshServe { key_id } => {
            let orig = std::env::var("SSH_ORIGINAL_COMMAND").unwrap_or_default();
            let code = crate::ssh::serve_openssh_stdio(&cfg, &store, &bus, &key_id, &orig).await?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Command::Hook { phase } => match phase.as_str() {
            "pre-receive" => crate::hooks::pre_receive::run_from_stdin(&cfg, &store),
            "post-receive" => crate::hooks::post_receive::run_from_stdin(&cfg, &store).await,
            other => Err(VecoError::InvalidInput(format!(
                "unknown hook phase: {other}"
            ))),
        },
        Command::Mirror(cmd) => ops::handle_mirror(cmd, &cfg, &store, cli.json),
        Command::Webhook(cmd) => ops::handle_webhook(cmd, &cfg, &store, cli.json).await,
        Command::Ci(cmd) => ops::handle_ci(cmd, &cfg, &store, &bus, &actor, cli.json).await,
        Command::Doctor => ops::handle_doctor(&cfg, &store, cli.json),
        Command::Maint(cmd) => ops::handle_maint(cmd, &cfg, &store, cli.json).await,
        Command::Events(cmd) => ops::handle_events_local(&cmd, &cfg, cli.json),
        Command::Completions { shell } => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
            Ok(())
        }
        Command::Api(cmd) => match cmd.action {
            ApiAction::Schema => {
                let schema = crate::http::schema::build_openapi_schema(&cfg.domain);
                emit_json(&schema)
            }
        },
        Command::Lang(cmd) => git::handle_lang(cmd, &cfg, cli.json),
        Command::Dashboard => workspace::handle_dashboard(&cfg, &store, &actor, cli.json),
        Command::Feed(args) => workspace::handle_feed(args, &cfg, &store, &actor, cli.json),
        Command::Inbox(cmd) => workspace::handle_inbox(cmd, &cfg, &store, &actor, cli.json),
        Command::Workspace(cmd) => {
            workspace::handle_workspace(cmd, &cfg, &store, &bus, &actor, cli.json)
        }
        Command::Social(cmd) => workspace::handle_social(cmd, &cfg, &store, &actor, cli.json),
        Command::Snippet(cmd) => workspace::handle_snippet(cmd, &store, &actor, cli.json),
        Command::Review(cmd) => workspace::handle_review(cmd, &cfg, &store, &bus, &actor, cli.json),
        Command::Intel(cmd) => workspace::handle_intel(cmd, &cfg, &store, &actor, cli.json).await,
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

async fn run_server(cfg: VecoConfig, store: StateStore, bus: EventBus) -> Result<()> {
    let embedded_radicle = if cfg.radicle.enabled && cfg.radicle.node_enabled {
        let cfg_rad = cfg.clone();
        Some(
            tokio::task::spawn_blocking(move || {
                crate::radicle::EmbeddedRadicleNode::start(&cfg_rad)
            })
            .await
            .map_err(|e| VecoError::Radicle(format!("radicle startup join error: {e}")))??,
        )
    } else {
        None
    };

    let state = crate::http::AppState::try_new(cfg.clone(), store.clone(), bus.clone())?;
    let auth_bg_tasks = state.jwt.spawn_background_tasks();

    let cfg_ws = cfg.clone();
    let store_ws = store.clone();
    match tokio::task::spawn_blocking(move || {
        crate::workspace::ActivityIndexStore::reconcile(&cfg_ws, &store_ws)
    })
    .await
    {
        Ok(Ok(count)) => {
            tracing::info!(indexed = count, "reconciled workspace activity index");
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "workspace activity index reconciliation failed on startup");
        }
        Err(err) => {
            tracing::warn!(error = %err, "workspace activity index reconciliation task failed");
        }
    }

    let workspace_task = crate::workspace::ActivityIndexStore::spawn_event_listener(
        cfg.clone(),
        store.clone(),
        bus.clone(),
    );
    let rad_task = state.radicle.clone().spawn_event_listener(bus.clone());
    let mirror_task =
        crate::mirror::MirrorEngine::new(cfg.clone(), store.clone()).spawn_workers(bus.clone());
    let webhook_task = crate::webhooks::WebhookEngine::new(cfg.clone(), store.clone())
        .spawn_event_listener(bus.clone());
    let ci_task = crate::ci::CiEngine::new(cfg.clone(), store.clone(), bus.clone())
        .spawn_event_listener(bus.clone());
    let merge_task = crate::review::queue::spawn(cfg.clone(), store.clone(), bus.clone());
    let maint_task = crate::maint::spawn_scheduler(cfg.clone(), store.clone());

    let http_listener = tokio::net::TcpListener::bind(&cfg.server.http_addr).await?;
    let ssh_server = crate::ssh::VecoSshServer::new(cfg.clone(), store, bus)
        .with_observability(state.metrics.clone(), state.ratelimit.clone());
    let unix_sock = cfg.server.unix_socket.clone();
    let unix_state = state.clone();

    let (stop_tx, mut stop_rx_http) = tokio::sync::watch::channel(false);
    let mut stop_rx_unix = stop_tx.subscribe();
    let mut stop_rx_ssh = stop_tx.subscribe();

    let sig_tx = stop_tx.clone();
    let signal_task = tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown signal received, draining veco services");
        let _ = sig_tx.send(true);
    });

    let http_shutdown = async move {
        let _ = stop_rx_http.wait_for(|v| *v).await;
    };
    let ssh_task = async move {
        tokio::select! {
            res = ssh_server.serve() => res,
            _ = stop_rx_ssh.wait_for(|v| *v) => Ok(()),
        }
    };

    tracing::info!(
        http = %cfg.server.http_addr,
        ssh = %cfg.server.ssh_addr,
        unix = %unix_sock.display(),
        "veco server starting"
    );

    #[cfg(unix)]
    let serve_res = {
        let unix_shutdown = async move {
            let _ = stop_rx_unix.wait_for(|v| *v).await;
        };
        tokio::try_join!(
            crate::http::serve_tcp_with_shutdown(state, http_listener, http_shutdown),
            crate::http::serve_unix_with_shutdown(unix_state, &unix_sock, unix_shutdown),
            ssh_task,
        )
        .map(|_| ())
    };
    #[cfg(not(unix))]
    let serve_res = {
        let _ = (unix_sock, unix_state, stop_rx_unix);
        tokio::try_join!(
            crate::http::serve_tcp_with_shutdown(state, http_listener, http_shutdown),
            ssh_task,
        )
        .map(|_| ())
    };

    let _ = stop_tx.send(true);
    signal_task.abort();
    workspace_task.abort();
    merge_task.abort();
    rad_task.abort();
    mirror_task.abort();
    webhook_task.abort();
    ci_task.abort();
    maint_task.abort();
    for handle in auth_bg_tasks {
        handle.abort();
    }
    if let Some(node) = embedded_radicle {
        let _ = tokio::task::spawn_blocking(move || node.shutdown()).await;
    }
    #[cfg(unix)]
    let _ = fs::remove_file(&cfg.server.unix_socket);

    serve_res
}

async fn try_run_remote(
    base_url: &str,
    token: Option<String>,
    insecure_http: bool,
    command: &Command,
    json: bool,
) -> Result<Option<()>> {
    let rc = client::RemoteClient::try_new(base_url, token, insecure_http)?;
    match rc.execute_remote(command).await? {
        Some(val) => {
            emit_remote_value(&val, json)?;
            Ok(Some(()))
        }
        None => Ok(None),
    }
}

fn emit_remote_value(val: &serde_json::Value, _json: bool) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn emit_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub(crate) fn read_key_material(raw_or_path: &str) -> Result<String> {
    let p = PathBuf::from(raw_or_path);
    if p.exists() && p.is_file() {
        Ok(fs::read_to_string(p)?)
    } else {
        Ok(raw_or_path.to_string())
    }
}

fn handle_user(cmd: UserCmd, store: &StateStore, auth: &AuthService, json: bool) -> Result<()> {
    match cmd.action {
        UserAction::Ls => {
            let users = store.list_users()?;
            if json {
                return emit_json(&users);
            }
            for u in users {
                println!(
                    "{:<20} admin={:<5} ext={:<5} {}",
                    u.username, u.is_admin, u.external, u.email
                );
            }
            Ok(())
        }
        UserAction::Add {
            username,
            name,
            email,
            admin,
        } => {
            let u =
                store.create_user(&username, name.as_deref(), email.as_deref(), admin, false)?;
            if json {
                return emit_json(&u);
            }
            println!("created user {}", u.username);
            Ok(())
        }
        UserAction::Rm { username } => {
            let u = store.delete_user(&username)?;
            if json {
                return emit_json(&u);
            }
            println!("deleted user {}", u.username);
            Ok(())
        }
        UserAction::Info { username } => {
            let u = store
                .get_user(&username)?
                .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
            if json {
                return emit_json(&u);
            }
            println!("username: {}", u.username);
            println!("display:  {}", u.display_name);
            println!("email:    {}", u.email);
            println!("admin:    {}", u.is_admin);
            println!("external: {}", u.external);
            println!("gpg_keys: {}", u.gpg_keys.len());
            Ok(())
        }
        UserAction::Key { action } => match action {
            UserKeyAction::Ls { username } => {
                let keys: Vec<_> = store
                    .list_ssh_keys()?
                    .into_iter()
                    .filter(|k| match (&k.kind, &username) {
                        (SshKeyKind::User { username: u }, Some(filter)) => {
                            u.eq_ignore_ascii_case(filter)
                        }
                        (SshKeyKind::User { .. }, None) => true,
                        _ => false,
                    })
                    .collect();
                if json {
                    return emit_json(&keys);
                }
                for k in keys {
                    if let SshKeyKind::User { username: u } = k.kind {
                        println!("{}  {:<16}  {:<16}  {}", k.id, u, k.title, k.fingerprint);
                    }
                }
                Ok(())
            }
            UserKeyAction::Add {
                username,
                title,
                key,
            } => {
                let material = read_key_material(&key)?;
                let rec = auth.add_user_ssh_key(&username, &title, &material)?;
                if json {
                    return emit_json(&rec);
                }
                println!("added ssh key {} ({})", rec.id, rec.fingerprint);
                Ok(())
            }
            UserKeyAction::Rm { id_or_fingerprint } => {
                let rec = store.delete_ssh_key(&id_or_fingerprint)?;
                if json {
                    return emit_json(&rec);
                }
                println!("removed ssh key {} ({})", rec.id, rec.fingerprint);
                Ok(())
            }
        },
        UserAction::Gpg { action } => match action {
            UserGpgAction::Ls { username } => {
                let u = store
                    .get_user(&username)?
                    .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
                if json {
                    return emit_json(&u.gpg_keys);
                }
                for k in u.gpg_keys {
                    println!("{}  {}", k.id, k.key_id);
                }
                Ok(())
            }
            UserGpgAction::Add {
                username,
                key_id,
                key,
            } => {
                let material = read_key_material(&key)?;
                let rec = store.add_user_gpg_key(&username, &key_id, &material)?;
                if json {
                    return emit_json(&rec);
                }
                println!("added gpg key {} ({})", rec.id, rec.key_id);
                Ok(())
            }
            UserGpgAction::Rm {
                username,
                id_or_key_id,
            } => {
                let rec = store.remove_user_gpg_key(&username, &id_or_key_id)?;
                if json {
                    return emit_json(&rec);
                }
                println!("removed gpg key {} ({})", rec.id, rec.key_id);
                Ok(())
            }
        },
    }
}

#[derive(Serialize)]
struct CreatedTokenOutput {
    token: String,
    record: crate::store::TokenRecord,
}

fn handle_token(cmd: TokenCmd, store: &StateStore, auth: &AuthService, json: bool) -> Result<()> {
    match cmd.action {
        TokenAction::Ls { user } => {
            let tokens: Vec<_> = store
                .list_tokens()?
                .into_iter()
                .filter(|t| {
                    user.as_deref()
                        .is_none_or(|u| t.username.eq_ignore_ascii_case(u))
                })
                .collect();
            if json {
                return emit_json(&tokens);
            }
            for t in tokens {
                println!(
                    "{}  {:<14}  {:<16}  {:<14}  scopes={:?}",
                    t.id, t.prefix, t.username, t.name, t.scopes
                );
            }
            Ok(())
        }
        TokenAction::Create {
            user,
            name,
            scopes,
            expires_days,
        } => {
            let parsed_scopes: Result<Vec<TokenScope>> =
                scopes.split(',').map(TokenScope::parse).collect();
            let expires_at: Option<DateTime<Utc>> =
                expires_days.map(|d| Utc::now() + Duration::days(d));
            let (raw, record) = auth.create_token(&user, &name, parsed_scopes?, expires_at)?;
            if json {
                return emit_json(&CreatedTokenOutput { token: raw, record });
            }
            println!("token: {raw}");
            println!("id:    {}", record.id);
            Ok(())
        }
        TokenAction::Revoke { id_or_prefix } => {
            let rec = store.revoke_token(&id_or_prefix)?;
            if json {
                return emit_json(&rec);
            }
            println!("revoked token {} ({})", rec.id, rec.name);
            Ok(())
        }
    }
}

fn handle_deploy_key(
    cmd: DeployKeyCmd,
    store: &StateStore,
    auth: &AuthService,
    json: bool,
) -> Result<()> {
    match cmd.action {
        DeployKeyAction::Ls { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let keys: Vec<_> = store
                .list_ssh_keys()?
                .into_iter()
                .filter(
                    |k| matches!(k.kind, SshKeyKind::Deploy { repo_uuid, .. } if repo_uuid == rec.uuid),
                )
                .collect();
            if json {
                return emit_json(&keys);
            }
            for k in keys {
                if let SshKeyKind::Deploy { writable, .. } = k.kind {
                    println!(
                        "{}  rw={:<5}  {:<16}  {}",
                        k.id, writable, k.title, k.fingerprint
                    );
                }
            }
            Ok(())
        }
        DeployKeyAction::Add {
            repo,
            title,
            writable,
            key,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let material = read_key_material(&key)?;
            let dk = auth.add_deploy_key(rec.uuid, &title, &material, writable)?;
            if json {
                return emit_json(&dk);
            }
            println!("added deploy key {} ({})", dk.id, dk.fingerprint);
            Ok(())
        }
        DeployKeyAction::Rm { id_or_fingerprint } => {
            let rec = store.delete_ssh_key(&id_or_fingerprint)?;
            if json {
                return emit_json(&rec);
            }
            println!("removed deploy key {} ({})", rec.id, rec.fingerprint);
            Ok(())
        }
    }
}

fn handle_org(cmd: OrgCmd, store: &StateStore, json: bool) -> Result<()> {
    match cmd.action {
        OrgAction::Ls => {
            let orgs = store.list_orgs()?;
            if json {
                return emit_json(&orgs);
            }
            for o in orgs {
                println!(
                    "{:<20} members={:<3} teams={:<3} {}",
                    o.name,
                    o.members.len(),
                    o.teams.len(),
                    o.description
                );
            }
            Ok(())
        }
        OrgAction::Create {
            name,
            display_name,
            description,
            visibility,
            owner,
        } => {
            let vis = match visibility.to_ascii_lowercase().as_str() {
                "public" => OrgVisibility::Public,
                "limited" => OrgVisibility::Limited,
                "private" => OrgVisibility::Private,
                other => {
                    return Err(VecoError::InvalidInput(format!(
                        "invalid visibility: {other}"
                    )));
                }
            };
            let org = store.create_org(
                &name,
                display_name.as_deref(),
                description.as_deref(),
                vis,
                owner.as_deref(),
            )?;
            if json {
                return emit_json(&org);
            }
            println!("created organization {}", org.name);
            Ok(())
        }
        OrgAction::Info { name } => {
            let org = store
                .get_org(&name)?
                .ok_or_else(|| VecoError::NotFound(format!("organization not found: {name}")))?;
            if json {
                return emit_json(&org);
            }
            println!("org:     {}", org.name);
            println!("display: {}", org.display_name);
            println!("members: {}", org.members.len());
            println!("teams:   {}", org.teams.len());
            Ok(())
        }
        OrgAction::Rm { name } => {
            let org = store.delete_org(&name)?;
            if json {
                return emit_json(&org);
            }
            println!("deleted organization {}", org.name);
            Ok(())
        }
        OrgAction::Member { action } => match action {
            OrgMemberAction::Add {
                org,
                username,
                role,
            } => {
                let role = match role.to_ascii_lowercase().as_str() {
                    "owner" => OrgRole::Owner,
                    "member" => OrgRole::Member,
                    other => return Err(VecoError::InvalidInput(format!("invalid role: {other}"))),
                };
                let updated = store.add_org_member(&org, &username, role)?;
                if json {
                    return emit_json(&updated);
                }
                println!("added {username} to {}", updated.name);
                Ok(())
            }
            OrgMemberAction::Rm { org, username } => {
                let updated = store.remove_org_member(&org, &username)?;
                if json {
                    return emit_json(&updated);
                }
                println!("removed {username} from {}", updated.name);
                Ok(())
            }
        },
        OrgAction::Team { action } => match action {
            OrgTeamAction::Create {
                org,
                team,
                description,
                permission,
            } => {
                let perm = match permission.to_ascii_lowercase().as_str() {
                    "read" => TeamPermission::Read,
                    "write" => TeamPermission::Write,
                    "admin" => TeamPermission::Admin,
                    other => {
                        return Err(VecoError::InvalidInput(format!(
                            "invalid permission: {other}"
                        )));
                    }
                };
                let created = store.create_org_team(&org, &team, description.as_deref(), perm)?;
                if json {
                    return emit_json(&created);
                }
                println!("created team {org}/{}", created.name);
                Ok(())
            }
            OrgTeamAction::Rm { org, team } => {
                let removed = store.delete_org_team(&org, &team)?;
                if json {
                    return emit_json(&removed);
                }
                println!("deleted team {org}/{}", removed.name);
                Ok(())
            }
            OrgTeamAction::Add {
                org,
                team,
                username,
            } => {
                let updated = store.add_team_member(&org, &team, &username)?;
                if json {
                    return emit_json(&updated);
                }
                println!("added {username} to team {org}/{}", updated.name);
                Ok(())
            }
            OrgTeamAction::Remove {
                org,
                team,
                username,
            } => {
                let updated = store.remove_team_member(&org, &team, &username)?;
                if json {
                    return emit_json(&updated);
                }
                println!("removed {username} from team {org}/{}", updated.name);
                Ok(())
            }
        },
    }
}

fn handle_repo(
    cmd: RepoCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    repos: &RepoManager,
    actor: &str,
    json: bool,
) -> Result<()> {
    match cmd.action {
        RepoAction::Ls { namespace } => {
            let list = match namespace {
                Some(ns) => store.list_repos_under(&NamespacePath::parse(&ns)?)?,
                None => store.list_repos()?,
            };
            if json {
                return emit_json(&list);
            }
            for r in list {
                println!(
                    "{:<36} private={:<5} archived={:<5} {}",
                    r.path, r.private, r.archived, r.description
                );
            }
            Ok(())
        }
        RepoAction::Create {
            path,
            private,
            public,
            description,
            default_branch,
            template,
        } => {
            let rp = RepoPath::parse(&path)?;
            let priv_opt = if private {
                Some(true)
            } else if public {
                Some(false)
            } else {
                None
            };
            let rec = if let Some(ref tmpl) = template {
                let author = crate::git::write::CommitAuthor {
                    name: actor.to_string(),
                    email: format!("{actor}@localhost"),
                };
                repos.create_from_template(
                    &RepoPath::parse(tmpl)?,
                    &rp,
                    priv_opt,
                    description.as_deref(),
                    default_branch.as_deref(),
                    &author,
                )?
            } else {
                repos.create_repo(
                    &rp,
                    priv_opt,
                    description.as_deref(),
                    default_branch.as_deref(),
                )?
            };
            if json {
                return emit_json(&rec);
            }
            println!("created repo {} ({})", rec.path, rec.uuid);
            Ok(())
        }
        RepoAction::Info { path } => {
            let rp = RepoPath::parse(&path)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            if json {
                return emit_json(&rec);
            }
            println!("path:     {}", rec.path);
            println!("uuid:     {}", rec.uuid);
            println!("private:  {}", rec.private);
            println!("archived: {}", rec.archived);
            println!("branch:   {}", rec.default_branch);
            println!("stars:    {}", rec.stars.len());
            Ok(())
        }
        RepoAction::Summary { path } => {
            let rp = RepoPath::parse(&path)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let bare = rp.bare_disk_path(repos.repos_dir());
            let reg = crate::git::lang::LanguageRegistry::load(store.state_dir())?;
            let summary = crate::git::summary::build_repo_summary_with_registry(&bare, rec, &reg)?;
            if json {
                return emit_json(&summary);
            }
            println!("repo:      {}", summary.repo.path);
            println!(
                "refs:      {} branches, {} tags ({} commits on {})",
                summary.branch_count,
                summary.tag_count,
                summary.commit_count,
                summary.repo.default_branch
            );
            println!(
                "cobs:      {} open issues, {} open patches",
                summary.open_issues, summary.open_patches
            );
            if !summary.languages.is_empty() {
                let langs: Vec<String> = summary
                    .languages
                    .iter()
                    .take(5)
                    .map(|l| format!("{} ({:.1}%)", l.language, l.percentage))
                    .collect();
                println!("languages: {}", langs.join(", "));
            }
            if let Some(ref rel) = summary.latest_release {
                println!("release:   {} ({})", rel.tag, rel.title);
            }
            if let Some(ref name) = summary.readme_path {
                println!("readme:    {name}");
            }
            Ok(())
        }
        RepoAction::Settings {
            path,
            description,
            private,
            public,
            default_branch,
            topics,
        } => {
            let rp = RepoPath::parse(&path)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            if let Some(ref br) = default_branch {
                crate::git::write::validate_ref_short_name(br)?;
                let bare = rp.bare_disk_path(repos.repos_dir());
                let out = std::process::Command::new("git")
                    .arg("--git-dir")
                    .arg(&bare)
                    .args(["symbolic-ref", "HEAD", &format!("refs/heads/{br}")])
                    .output()?;
                if !out.status.success() {
                    return Err(VecoError::Git(format!(
                        "failed to set default branch '{br}': {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    )));
                }
            }
            if private && (rec.radicle.published || rec.radicle.rid.is_some() || rec.rid.is_some())
            {
                let _ =
                    crate::radicle::RadicleEngine::new(cfg.clone(), store.clone()).unpublish(&rp);
            }
            let updated = store.update_repo(rec.uuid, |r| {
                if let Some(ref d) = description {
                    r.description = d.clone();
                }
                if private {
                    r.private = true;
                } else if public {
                    r.private = false;
                }
                if let Some(ref br) = default_branch {
                    r.default_branch = br.clone();
                }
                if let Some(ref t) = topics {
                    r.topics = t
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect();
                }
                Ok(())
            })?;
            if json {
                return emit_json(&updated);
            }
            println!("updated settings for {}", updated.path);
            Ok(())
        }
        RepoAction::Mv { src, dst } => {
            let rec = repos.move_repo(&RepoPath::parse(&src)?, &RepoPath::parse(&dst)?)?;
            if json {
                return emit_json(&rec);
            }
            println!("moved repo to {}", rec.path);
            Ok(())
        }
        RepoAction::Trash { path } => {
            let entry = repos.trash_repo(&RepoPath::parse(&path)?, actor)?;
            if json {
                return emit_json(&entry);
            }
            println!("trashed {} -> {}", entry.original_path, entry.id);
            Ok(())
        }
        RepoAction::TrashLs => {
            let entries = store.list_trash()?;
            if json {
                return emit_json(&entries);
            }
            for e in entries {
                println!("{}  {:<32}  by={}", e.id, e.original_path, e.deleted_by);
            }
            Ok(())
        }
        RepoAction::Restore { id, to } => {
            let target = to.as_deref().map(RepoPath::parse).transpose()?;
            let rec = repos.restore_repo(&id, target.as_ref())?;
            if json {
                return emit_json(&rec);
            }
            println!("restored repo {}", rec.path);
            Ok(())
        }
        RepoAction::Purge { id, confirm } => {
            if !confirm {
                return Err(VecoError::InvalidInput(
                    "permanent purge requires --confirm".to_string(),
                ));
            }
            let entry = repos.purge_trash(&id)?;
            if json {
                return emit_json(&entry);
            }
            println!("purged trash entry {}", entry.id);
            Ok(())
        }
        RepoAction::Archive { path, unarchive } => {
            let rec = repos.set_archived(&RepoPath::parse(&path)?, !unarchive)?;
            if json {
                return emit_json(&rec);
            }
            println!("repo {} archived={}", rec.path, rec.archived);
            Ok(())
        }
        RepoAction::Star { path, unstar } => {
            let rec = repos.set_star(&RepoPath::parse(&path)?, actor, !unstar)?;
            if json {
                return emit_json(&rec);
            }
            println!("repo {} stars={}", rec.path, rec.stars.len());
            Ok(())
        }
        RepoAction::Watch { path, unwatch } => {
            let rec = repos.set_watch(&RepoPath::parse(&path)?, actor, !unwatch)?;
            if json {
                return emit_json(&rec);
            }
            println!("repo {} watchers={}", rec.path, rec.watchers.len());
            Ok(())
        }
        RepoAction::Fork { src, dst, private } => {
            let priv_opt = if private { Some(true) } else { None };
            let rec =
                repos.fork_repo(&RepoPath::parse(&src)?, &RepoPath::parse(&dst)?, priv_opt)?;
            if json {
                return emit_json(&rec);
            }
            println!("forked {} -> {}", src, rec.path);
            Ok(())
        }
        RepoAction::SyncFork { path } => {
            let rep = repos.sync_fork(&RepoPath::parse(&path)?)?;
            if json {
                return emit_json(&rep);
            }
            println!(
                "sync-fork {} ({} -> {}): {}",
                rep.repo_path, rep.upstream_path, rep.branch, rep.status
            );
            Ok(())
        }
        RepoAction::Clone { path, dest } => {
            let rp = RepoPath::parse(&path)?;
            let src_disk = rp.bare_disk_path(repos.repos_dir());
            if !src_disk.exists() {
                return Err(VecoError::NotFound(format!("repository not found: {rp}")));
            }
            let target_dir = dest.unwrap_or_else(|| PathBuf::from(rp.name().as_str()));
            let out = std::process::Command::new("git")
                .arg("clone")
                .arg(&src_disk)
                .arg(&target_dir)
                .output()?;
            if !out.status.success() {
                return Err(VecoError::Git(format!(
                    "git clone failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            if json {
                return emit_json(&serde_json::json!({
                    "repo": rp.canonical(),
                    "dest": target_dir,
                }));
            }
            println!("cloned {} -> {}", rp.canonical(), target_dir.display());
            Ok(())
        }
    }
}

fn handle_folder(cmd: FolderCmd, repos: &RepoManager, json: bool) -> Result<()> {
    match cmd.action {
        FolderAction::Ls { path } => {
            let ns = path.as_deref().map(NamespacePath::parse).transpose()?;
            let entries = repos.folder_ls(ns.as_ref())?;
            if json {
                return emit_json(&entries);
            }
            for e in entries {
                println!("{:<8} {}", e.kind, e.path);
            }
            Ok(())
        }
        FolderAction::Mkdir { path } => {
            let ns = NamespacePath::parse(&path)?;
            let dir = repos.folder_mkdir(&ns)?;
            if json {
                return emit_json(&serde_json::json!({
                    "path": ns.canonical(),
                    "disk_path": dir,
                }));
            }
            println!("created folder {}", ns.canonical());
            Ok(())
        }
        FolderAction::Mv { src, dst } => {
            let from = NamespacePath::parse(&src)?;
            let to = NamespacePath::parse(&dst)?;
            let moved_repos = repos.folder_mv(&from, &to)?;
            if json {
                return emit_json(&serde_json::json!({
                    "from": from.canonical(),
                    "to": to.canonical(),
                    "moved_repos": moved_repos,
                }));
            }
            println!(
                "moved folder {} -> {} ({moved_repos} repos updated)",
                from.canonical(),
                to.canonical()
            );
            Ok(())
        }
        FolderAction::Rm { path } => {
            let ns = NamespacePath::parse(&path)?;
            repos.folder_rm(&ns)?;
            if json {
                return emit_json(&serde_json::json!({ "removed": ns.canonical() }));
            }
            println!("removed folder {}", ns.canonical());
            Ok(())
        }
    }
}

fn is_local_only_command(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Serve
            | Command::Admin(_)
            | Command::SshKeys { .. }
            | Command::SshServe { .. }
            | Command::Hook { .. }
            | Command::Completions { .. }
    )
}

fn resolve_remote_target(cli: &Cli, required: bool) -> Result<(String, Option<String>, bool)> {
    if let Some(ref url) = cli.url {
        let token = cli.token.clone();
        return Ok((url.clone(), token, false));
    }

    if !required && cli.server.is_none() && (cli.repos_dir.is_some() || cli.state_dir.is_some()) {
        return Err(VecoError::InvalidInput(
            "local storage overrides active".into(),
        ));
    }

    let cfg_path = config::resolve_config_path(cli.config.as_deref())?;
    let client_cfg = config::load_client_config(&cfg_path)?;
    let (_name, entry) = config::select_server_profile(&client_cfg, cli.server.as_deref())?;
    let token = match cli.token {
        Some(ref t) if !t.trim().is_empty() => Some(t.trim().to_string()),
        _ => entry
            .resolved_token()
            .map_err(|e| VecoError::InvalidInput(e.to_string()))?,
    };
    Ok((
        entry.url.as_str().trim_end_matches('/').to_string(),
        token,
        entry.insecure_http,
    ))
}

async fn handle_login(
    args: LoginArgs,
    config_override: Option<&std::path::Path>,
    env_token: Option<&str>,
    json: bool,
) -> Result<()> {
    let name = args.name.trim();
    if name.is_empty() {
        return Err(VecoError::InvalidInput(
            "server profile name must be non-empty".into(),
        ));
    }
    let normalized_url = config::validate_server_url(&args.url, args.insecure_http)?;

    let token = if args.web {
        Some(config::run_web_login(&normalized_url, args.insecure_http).await?)
    } else if args.ssh {
        Some(
            config::run_ssh_login(
                &normalized_url,
                args.identity.as_deref(),
                args.insecure_http,
            )
            .await?,
        )
    } else {
        config::resolve_direct_login_token(args.token.as_deref(), env_token)?
    };

    let cfg_path = config::resolve_config_path(config_override)?;
    let mut client_cfg = config::load_client_config(&cfg_path)?;
    let parsed_url = url::Url::parse(&normalized_url)
        .map_err(|e| VecoError::InvalidInput(format!("invalid server URL: {e}")))?;
    let mut profile = config::ServerProfile::new(parsed_url, token.clone(), args.insecure_http)
        .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
    let issuer = args
        .issuer
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Some(ref iss) = issuer {
        profile.issuer = Some(iss.clone());
        if let Some(ref tok) = token
            && tok.split('.').count() == 3
        {
            let _ = config::OathSessionStore::save_default_jwt(iss, tok);
        }
    }
    client_cfg.servers.insert(name.to_string(), profile);
    if args.set_default || client_cfg.default_server.is_none() {
        client_cfg
            .set_default(name)
            .map_err(|e| VecoError::Internal(e.to_string()))?;
    }
    config::save_client_config(&client_cfg, &cfg_path)?;

    if json {
        return emit_json(&serde_json::json!({
            "server": name,
            "url": normalized_url,
            "default_server": client_cfg.default_server,
            "issuer": issuer,
            "authenticated": token.is_some(),
            "config_path": cfg_path,
        }));
    }
    println!(
        "logged in to '{}' ({}) [config: {}]",
        name,
        normalized_url,
        cfg_path.display()
    );
    Ok(())
}

fn handle_use(name: &str, config_override: Option<&std::path::Path>, json: bool) -> Result<()> {
    let cfg_path = config::resolve_config_path(config_override)?;
    let mut client_cfg = config::load_client_config(&cfg_path)?;
    if !client_cfg.servers.contains_key(name) {
        return Err(VecoError::NotFound(format!(
            "server profile not found in config: {name}"
        )));
    }
    client_cfg
        .set_default(name)
        .map_err(|e| VecoError::Internal(e.to_string()))?;
    config::save_client_config(&client_cfg, &cfg_path)?;
    if json {
        return emit_json(&serde_json::json!({
            "default_server": name,
            "url": client_cfg.servers[name].url.as_str().trim_end_matches('/'),
        }));
    }
    println!("active server set to '{name}'");
    Ok(())
}

async fn handle_whoami(
    base_url: &str,
    token: Option<String>,
    insecure_http: bool,
    json: bool,
) -> Result<()> {
    let rc = client::RemoteClient::try_new(base_url, token, insecure_http)?;
    let resp = rc.get_json("/api/v1/auth/whoami").await?;
    if json {
        return emit_json(&resp);
    }
    println!("sub:         {}", resp["sub"].as_str().unwrap_or("-"));
    println!("admin:       {}", resp["admin"].as_bool().unwrap_or(false));
    println!(
        "auth_method: {}",
        resp["auth_method"].as_str().unwrap_or("-")
    );
    println!(
        "service:     {}",
        resp["service"].as_str().unwrap_or("veco")
    );
    Ok(())
}

async fn handle_remote_ssh_key(
    cmd: SshKeyCmd,
    base_url: &str,
    token: Option<String>,
    insecure_http: bool,
    json: bool,
) -> Result<()> {
    let rc = client::RemoteClient::try_new(base_url, token, insecure_http)?;
    match cmd.action {
        SshKeyAction::Add { name, pubkey } => {
            let material = if pubkey == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf.trim().to_string()
            } else {
                read_key_material(&pubkey)?
            };
            let resp = rc
                .post_json(
                    "/api/v1/auth/ssh-keys",
                    &serde_json::json!({ "name": name, "public_key": material }),
                )
                .await?;
            if json {
                return emit_json(&resp);
            }
            println!(
                "added ssh key {} ({}) for {}",
                resp["id"].as_str().unwrap_or("-"),
                resp["fingerprint"].as_str().unwrap_or("-"),
                resp["subject"].as_str().unwrap_or("-"),
            );
            Ok(())
        }
        SshKeyAction::List => {
            let resp = rc.get_json("/api/v1/auth/ssh-keys").await?;
            if json {
                return emit_json(&resp);
            }
            if let Some(arr) = resp
                .get("ssh_keys")
                .and_then(serde_json::Value::as_array)
                .or_else(|| resp.as_array())
            {
                for k in arr {
                    println!(
                        "{}  {:<16}  {:<16}  {}",
                        k["id"].as_str().unwrap_or("-"),
                        k["subject"].as_str().unwrap_or("-"),
                        k["name"].as_str().unwrap_or("-"),
                        k["fingerprint"].as_str().unwrap_or("-"),
                    );
                }
            }
            Ok(())
        }
        SshKeyAction::Revoke { id } => {
            let _ = rc
                .delete_json(&format!(
                    "/api/v1/auth/ssh-keys/{}",
                    client::url_encode(&id)
                ))
                .await?;
            if json {
                return emit_json(&serde_json::json!({ "revoked": id }));
            }
            println!("revoked ssh key {id}");
            Ok(())
        }
    }
}

fn handle_admin(cmd: AdminCmd, cfg: &VecoConfig, json: bool) -> Result<()> {
    match cmd.action {
        AdminAction::Token(token_cmd) => handle_admin_token(token_cmd, cfg, json),
    }
}

fn handle_admin_token(cmd: AdminTokenCmd, cfg: &VecoConfig, json: bool) -> Result<()> {
    match cmd.action {
        AdminTokenAction::Keygen { alg, out } => {
            let parsed = crate::auth::jwt::parse_jwt_alg(&alg)?;
            match parsed {
                crate::auth::JwtAlg::Hs512 => {
                    let (_raw, encoded) = crate::auth::jwt::keygen_hs512();
                    if let Some(path) = out {
                        crate::store::write_atomic(&path, format!("{encoded}\n").as_bytes(), true)?;
                        if json {
                            return emit_json(&serde_json::json!({
                                "alg": "HS512",
                                "secret_file": path,
                            }));
                        }
                        println!("wrote HS512 secret key to {}", path.display());
                    } else if json {
                        return emit_json(&serde_json::json!({
                            "alg": "HS512",
                            "secret": encoded,
                        }));
                    } else {
                        println!("{encoded}");
                    }
                    Ok(())
                }
                crate::auth::JwtAlg::MlDsa65 => {
                    let (seed_b64, pk_b64) = crate::auth::jwt::keygen_mldsa65();
                    if let Some(path) = out {
                        let pub_path = PathBuf::from(format!("{}.pub", path.display()));
                        crate::store::write_atomic(
                            &path,
                            format!("{seed_b64}\n").as_bytes(),
                            true,
                        )?;
                        crate::store::write_atomic(
                            &pub_path,
                            format!("{pk_b64}\n").as_bytes(),
                            false,
                        )?;
                        if json {
                            return emit_json(&serde_json::json!({
                                "alg": "ML-DSA-65",
                                "secret_file": path,
                                "pubkey_file": pub_path,
                                "pubkey": pk_b64,
                            }));
                        }
                        println!("wrote ML-DSA-65 secret key to {}", path.display());
                        println!("wrote ML-DSA-65 public key to {}", pub_path.display());
                    } else if json {
                        return emit_json(&serde_json::json!({
                            "alg": "ML-DSA-65",
                            "secret": seed_b64,
                            "pubkey": pk_b64,
                        }));
                    } else {
                        println!("secret: {seed_b64}");
                        println!("pubkey: {pk_b64}");
                    }
                    Ok(())
                }
                crate::auth::JwtAlg::Hs256 => Err(VecoError::InvalidInput(
                    "HS256 is legacy verify-only; choose hs512 or mldsa65".into(),
                )),
            }
        }
        AdminTokenAction::Create {
            sub,
            name,
            alg,
            validity,
            admin,
            scopes,
            repos,
            aud,
            iss,
        } => {
            let engine =
                crate::auth::JwtEngine::from_config(cfg.auth.token.as_ref(), &cfg.state_dir)?;
            let chosen_alg = alg
                .as_deref()
                .map(crate::auth::jwt::parse_jwt_alg)
                .transpose()?;
            let ttl_secs = parse_duration_secs(&validity)?;

            // Validate scopes eagerly.
            let mut normalized_scopes = Vec::new();
            for s in scopes {
                for item in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    let _ = TokenScope::parse(item)?;
                    normalized_scopes.push(item.to_string());
                }
            }

            let mut repo_map = BTreeMap::new();
            for spec in repos {
                let (pattern, perm) = parse_repo_grant_spec(&spec)?;
                repo_map
                    .entry(pattern)
                    .and_modify(|existing: &mut crate::auth::VecoRepoPerm| existing.merge_or(&perm))
                    .or_insert(perm);
            }

            let veco_claims = if normalized_scopes.is_empty() && repo_map.is_empty() {
                None
            } else {
                Some(crate::auth::jwt::VecoJwtClaims {
                    scopes: normalized_scopes,
                    repos: repo_map,
                })
            };

            let aud_override = if aud.is_empty() {
                None
            } else if aud.len() == 1 {
                Some(crate::auth::jwt::Audience::One(aud[0].clone()))
            } else {
                Some(crate::auth::jwt::Audience::Many(aud))
            };

            let (token, entry) = engine.mint_and_record(
                &sub,
                &name,
                chosen_alg,
                ttl_secs,
                admin,
                veco_claims,
                aud_override,
                iss,
            )?;

            if json {
                return emit_json(&serde_json::json!({
                    "token": token,
                    "jti": entry.jti,
                    "sub": entry.subject,
                    "name": entry.name,
                    "alg": entry.alg,
                    "expires_at": entry.expires_at,
                }));
            }
            println!("{token}");
            Ok(())
        }
        AdminTokenAction::List => {
            let ledger = crate::auth::JwtTokenLedger::new(&cfg.state_dir);
            let entries = ledger.list()?;
            if json {
                return emit_json(&entries);
            }
            for e in entries {
                println!(
                    "{}  {:<12}  {:<16}  {:<16}  revoked={:<5}  exp={}",
                    e.jti, e.alg, e.subject, e.name, e.revoked, e.expires_at
                );
            }
            Ok(())
        }
        AdminTokenAction::Revoke { jti } => {
            let ledger = crate::auth::JwtTokenLedger::new(&cfg.state_dir);
            let entry = ledger.revoke(&jti)?;
            if json {
                return emit_json(&entry);
            }
            println!("revoked jti {} (revoked={})", entry.jti, entry.revoked);
            Ok(())
        }
    }
}

fn parse_duration_secs(raw: &str) -> Result<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(VecoError::InvalidInput("validity must be non-empty".into()));
    }
    if let Ok(secs) = s.parse::<i64>() {
        if secs <= 0 {
            return Err(VecoError::InvalidInput("validity must be positive".into()));
        }
        return Ok(secs);
    }
    let (num_part, mult) = if let Some(n) = s.strip_suffix('s') {
        (n, 1i64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86_400)
    } else if let Some(n) = s.strip_suffix('y') {
        (n, 365 * 86_400)
    } else {
        return Err(VecoError::InvalidInput(format!(
            "invalid duration suffix in '{raw}' (expected s, m, h, d, y)"
        )));
    };
    let n: i64 = num_part
        .parse()
        .map_err(|_| VecoError::InvalidInput(format!("invalid validity duration: {raw}")))?;
    if n <= 0 {
        return Err(VecoError::InvalidInput("validity must be positive".into()));
    }
    Ok(n.saturating_mul(mult))
}

fn parse_repo_grant_spec(spec: &str) -> Result<(String, crate::auth::VecoRepoPerm)> {
    let (pattern, perms_raw) = spec.rsplit_once(':').ok_or_else(|| {
        VecoError::InvalidInput(format!(
            "invalid --repo spec '{spec}' (expected <glob>:<r|w|a|read,write,admin>)"
        ))
    })?;
    let mut perm = crate::auth::VecoRepoPerm::default();
    for tok in perms_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match tok.to_ascii_lowercase().as_str() {
            "r" | "read" => perm.read = true,
            "w" | "write" => {
                perm.read = true;
                perm.write = true;
            }
            "rw" => {
                perm.read = true;
                perm.write = true;
            }
            "a" | "admin" | "rwa" => {
                perm.read = true;
                perm.write = true;
                perm.admin = true;
            }
            other => {
                return Err(VecoError::InvalidInput(format!(
                    "unknown repo permission '{other}' in '{spec}'"
                )));
            }
        }
    }
    if !perm.any() {
        return Err(VecoError::InvalidInput(format!(
            "empty repo permission in '{spec}'"
        )));
    }
    Ok((pattern.to_string(), perm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_secs_handles_multibyte_utf8_without_panic() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("2h").unwrap(), 7200);
        assert_eq!(parse_duration_secs("7d").unwrap(), 7 * 86_400);
        assert!(parse_duration_secs("5é").is_err());
        assert!(parse_duration_secs("10µ").is_err());
        assert!(parse_duration_secs("€").is_err());
        assert!(parse_duration_secs("0s").is_err());
    }
}
