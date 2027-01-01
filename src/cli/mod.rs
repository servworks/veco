//! Command-line interface for veco (`oath::cli` unified 9-slot hierarchy).

pub mod acl;
pub mod client;
pub mod config;
pub mod context;
pub mod extension;
pub mod filter;
pub mod forge;
pub mod git;
pub mod input;
pub mod ops;
pub mod radicle;
pub mod settings;
pub mod system;
pub mod tracker;
pub mod view;
pub mod workdir;
pub mod workspace;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use chrono::{Duration, Utc};
use clap::{Args, Parser, Subcommand};
use oath::cli::{
    AuthLoginArgs, AuthLogoutArgs, AuthProfileCommand, GlobalArgs, OutputFormat, Table,
    print_completions, print_kv, print_whoami_human, run_standard_login, run_standard_logout,
    run_standard_migrate_secrets, run_standard_profile, run_standard_status,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::auth::{AuthService, VecoRepoPermExt};
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::git::RepoManager;
use crate::path::{NamespacePath, RepoPath};
use crate::store::{OrgRole, OrgVisibility, SshKeyKind, StateStore, TeamPermission, TokenScope};

/// Unified Git, Radicle & Forge Engine CLI.
#[derive(Debug, Parser)]
#[command(
    name = "veco",
    version,
    propagate_version = true,
    about = "Unified Git, Radicle & Forge Engine"
)]
pub struct Cli {
    /// Unified Servworks global CLI flags (`--json`, `--format`, `-f`, `--server`, `--url`, `--token`, `-q`, `--no-color`).
    #[command(flatten)]
    pub global: GlobalArgs,

    /// Explicit path to server `config.toml` (overrides `--config` for `serve` and `admin`).
    #[arg(long, global = true, env = "VECO_SERVER_CONFIG")]
    pub server_config: Option<PathBuf>,

    /// Override bare repositories root directory (local mode).
    #[arg(long, global = true, env = "VECO_REPOS_DIR")]
    pub repos_dir: Option<PathBuf>,

    /// Override isolated state directory (local mode).
    #[arg(long, global = true, env = "VECO_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Force local direct-storage mode instead of remote HTTP API mode.
    #[arg(long, global = true)]
    pub local: bool,

    /// Acting username for local administrative operations.
    #[arg(long = "as", global = true)]
    pub acting_user: Option<String>,

    /// Repository to work on (defaults to `$VECO_REPO` or the current checkout).
    #[arg(short = 'R', long, global = true, value_name = "REPO")]
    pub repository: Option<String>,

    /// Filter the JSON output with a jq program.
    #[arg(long, global = true, value_name = "EXPR")]
    pub jq: Option<String>,

    /// Print JSON with only these comma-separated fields.
    #[arg(long, global = true, value_name = "FIELDS")]
    pub fields: Option<String>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level CLI subcommands (9 visible slots + hidden compatibility shortcuts).
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the unified veco daemon (SSH, Smart HTTP, JSON API, Unix socket, Radicle, Mirror, Webhooks, Maint).
    Serve,
    /// Server-side local administrative operations (`token`, `maint`, `doctor`).
    Admin(AdminCmd),
    /// Authentication, server profiles, SSH keys, JWTs, and credential migration.
    Auth(AuthCmd),
    /// Manage repositories, Git objects, files, branches, tags, releases, wiki, folders, trash, mirrors, webhooks, CI, and Radicle.
    Repo(RepoCmd),
    /// Manage native Radicle issues (`xyz.radicle.issue`).
    Issue(radicle::IssueCmd),
    /// Manage native Radicle patches, code reviews, stacks, and merge queue.
    #[command(alias = "pr")]
    Patch(radicle::PatchCmd),
    /// Manage users, SSH/GPG keys, and Gitolite-grade ACL policies.
    User(UserCmd),
    /// Personal workspace, organizations, feed, inbox, search, snippets, social coding, and repository intelligence.
    Workspace(workspace::WorkspaceCmd),
    /// API requests, aliases, extensions, settings, health, maintenance, events, and completions.
    System(SystemCmd),

    // Hidden compatibility aliases for scripts, NixOS modules, and Git/SSH hooks.
    /// Hidden root compatibility alias for `veco workspace org`.
    #[command(hide = true)]
    Org(OrgCmd),
    /// Hidden root compatibility shortcut for `veco auth login`.
    #[command(hide = true)]
    Login(AuthLoginArgs),
    /// Hidden root compatibility shortcut for `veco auth logout`.
    #[command(hide = true)]
    Logout(AuthLogoutArgs),
    /// Hidden root compatibility shortcut for `veco auth whoami`.
    #[command(hide = true)]
    Whoami,
    /// Hidden root compatibility shortcut for `veco auth profile use`.
    #[command(hide = true)]
    Use {
        /// Server profile name.
        name: String,
    },
    /// Hidden root compatibility shortcut for `veco auth ssh-key`.
    #[command(hide = true)]
    SshKey(AuthSshKeyCmd),
    /// Hidden OpenSSH `AuthorizedKeysCommand` entrypoint.
    #[command(hide = true)]
    SshKeys {
        /// Path to the `veco` binary embedded in forced commands.
        #[arg(long)]
        veco_bin: Option<String>,
    },
    /// Hidden OpenSSH forced-command session handler (`SSH_ORIGINAL_COMMAND`).
    #[command(hide = true)]
    SshServe {
        /// Authenticated SSH key UUID or fingerprint.
        #[arg(long)]
        key_id: String,
    },
    /// Hidden internal native `russh` SSH client transport invoked via `GIT_SSH_COMMAND`.
    #[command(name = "__ssh-transport", hide = true)]
    SshTransport(SshTransportArgs),
    /// Hidden Git server-side hook entrypoint (`pre-receive` or `post-receive`).
    #[command(hide = true)]
    Hook {
        /// Hook phase (`pre-receive` or `post-receive`).
        phase: String,
    },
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

// -----------------------------------------------------------------------------
// Auth CLI (`veco auth`)
// -----------------------------------------------------------------------------

/// Authentication and credential management command (`veco auth`).
#[derive(Debug, Args)]
pub struct AuthCmd {
    /// Auth subcommand.
    #[command(subcommand)]
    pub action: AuthAction,
}

/// Auth subcommands.
#[derive(Debug, Subcommand)]
pub enum AuthAction {
    /// Authenticate against a remote veco server (`--web`, `--ssh`, `--device`, or token).
    Login(AuthLoginArgs),
    /// Remove stored credentials for a profile (and optionally revoke on server / clear SSO).
    Logout(AuthLogoutArgs),
    /// Show the authenticated identity on the active remote server (`GET /api/v1/auth/whoami`).
    Whoami,
    /// Show local credential, profile, and server connectivity status.
    Status,
    /// Manage configured server profiles (`ls`, `show`, `use`, `rm`).
    Profile {
        /// Profile subcommand.
        #[command(subcommand)]
        action: AuthProfileCommand,
    },
    /// Manage personal SSH keys on the remote server (`/api/v1/auth/ssh-keys`).
    SshKey(AuthSshKeyCmd),
    /// Manage JWT tokens (`/api/v1/tokens`) or personal access tokens (`--pat`).
    Token(AuthTokenCmd),
    /// Use veco credentials for Git over HTTPS (`setup`, `credential`).
    Git {
        /// Git credential action.
        #[command(subcommand)]
        action: system::AuthGitAction,
    },
    /// Migrate legacy plaintext tokens out of `~/.config/` into `$XDG_STATE_HOME/oath/tokens.toml`.
    MigrateSecrets,
}

/// Remote personal SSH key management command (`veco auth ssh-key`).
#[derive(Debug, Args)]
pub struct AuthSshKeyCmd {
    /// SSH key action.
    #[command(subcommand)]
    pub action: AuthSshKeyAction,
}

/// Remote personal SSH key actions.
#[derive(Debug, Subcommand)]
pub enum AuthSshKeyAction {
    /// List registered SSH keys on the remote server.
    #[command(alias = "list")]
    Ls {
        /// Optional subject filter (admin only).
        #[arg(long)]
        subject: Option<String>,
    },
    /// Register an OpenSSH public key (`<pubkey-path|->`) with optional scope caps.
    #[command(alias = "create")]
    Add {
        /// Human-readable key name.
        name: String,
        /// Path to public key file, `-` for stdin, or literal OpenSSH public key.
        pubkey: String,
        /// Optional JSON `ServworksClaims` cap restricting tokens minted via this key.
        #[arg(long)]
        claims_json: Option<String>,
        /// Optional veco scope cap (repeatable, e.g. `--scope repo:read`, `--scope desk:write`).
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Optional repository glob grant cap (repeatable, e.g. `--repo servworks/*:rw`).
        #[arg(long = "repo")]
        repos: Vec<String>,
        /// Optional SSH key expiration in days from now.
        #[arg(long)]
        expires_days: Option<i64>,
    },
    /// Revoke a registered SSH key by UUID or fingerprint.
    #[command(alias = "revoke", alias = "delete")]
    Rm {
        /// Key UUID or SHA-256 fingerprint.
        id: String,
    },
}

/// Remote token CRUD command (`veco auth token`).
#[derive(Debug, Args)]
pub struct AuthTokenCmd {
    /// Token subcommand.
    #[command(subcommand)]
    pub action: AuthTokenAction,
}

/// Remote token actions (`/api/v1/tokens*` by default, or `/api/v1/veco/tokens*` with `--pat`).
#[derive(Debug, Subcommand)]
pub enum AuthTokenAction {
    /// Print the token used for the selected server.
    Print,
    /// List tokens (JWT ledger entries by default, or PATs with `--pat`).
    #[command(alias = "list")]
    Ls {
        /// Operate on stateful `veco_*` PATs instead of JWT ledger entries.
        #[arg(long)]
        pat: bool,
        /// Optional username filter (local PAT mode).
        #[arg(long)]
        user: Option<String>,
    },
    /// Show metadata for a single JWT ledger entry by `jti`.
    #[command(alias = "get", alias = "info")]
    Show {
        /// Token `jti`.
        jti: String,
    },
    /// Mint a new JWT (admin) or create a stateful PAT (`--pat`).
    #[command(alias = "add", alias = "new")]
    Create {
        /// Subject username (`sub`; defaults to authenticated caller or `--user`).
        #[arg(long, alias = "user")]
        sub: Option<String>,
        /// Human-readable token name.
        #[arg(long, default_value = "api-token")]
        name: String,
        /// Signing algorithm (`hs512` or `mldsa65`, JWT only).
        #[arg(long)]
        alg: Option<String>,
        /// Token lifetime (e.g. `30d`, `24h`, `3600s`).
        #[arg(long, alias = "ttl", default_value = "30d")]
        validity: String,
        /// Grant global administrator privileges (JWT only).
        #[arg(long)]
        admin: bool,
        /// Token scope restriction (repeatable or comma-separated).
        #[arg(long = "scope", alias = "scopes")]
        scopes: Vec<String>,
        /// Repository glob grant (repeatable, e.g. `--repo servworks/*:rw`).
        #[arg(long = "repo")]
        repos: Vec<String>,
        /// Audience claim entry (repeatable, JWT only).
        #[arg(long = "aud", alias = "audience")]
        aud: Vec<String>,
        /// Optional issuer override (JWT only).
        #[arg(long)]
        iss: Option<String>,
        /// Create a stateful `veco_*` personal access token instead of a JWT.
        #[arg(long)]
        pat: bool,
        /// Optional expiration in days from now.
        #[arg(long)]
        expires_days: Option<i64>,
    },
    /// Rotate a JWT by `jti`, minting a replacement and revoking the old token.
    Rotate {
        /// Token `jti` to rotate.
        jti: String,
        /// Optional replacement lifetime (e.g. `30d`, `24h`).
        #[arg(long, alias = "ttl")]
        validity: Option<String>,
    },
    /// Revoke a JWT by `jti` (or a PAT by UUID/prefix with `--pat`).
    #[command(alias = "rm", alias = "delete")]
    Revoke {
        /// Token `jti` (or PAT UUID/prefix with `--pat`).
        id: String,
        /// Revoke a stateful `veco_*` PAT instead of a JWT.
        #[arg(long)]
        pat: bool,
    },
}

// -----------------------------------------------------------------------------
// Admin CLI (`veco admin`)
// -----------------------------------------------------------------------------

/// Server-side local administrative commands (`veco admin`).
#[derive(Debug, Args)]
pub struct AdminCmd {
    /// Admin subcommand.
    #[command(subcommand)]
    pub action: AdminAction,
}

/// Top-level local admin actions.
#[derive(Debug, Subcommand)]
pub enum AdminAction {
    /// Manage post-quantum JWS signing keys, tokens, and revocations directly on disk.
    Token(AdminTokenCmd),
    /// Run local maintenance tasks (`gc`, `fsck`, `commit-graph`, `stats`, `trash-prune`, `backup`).
    Maint(ops::MaintCmd),
    /// Run local system health and consistency diagnostics.
    Doctor,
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
        /// Veco scope restriction (repeatable, e.g. `--scope repo:read`, `--scope desk:write`).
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
    #[command(alias = "list")]
    Ls,
    /// Revoke a JWT by `jti` (upserts tombstone even for externally minted tokens).
    Revoke {
        /// Token `jti` identifier.
        jti: String,
    },
}

// -----------------------------------------------------------------------------
// System CLI (`veco system`)
// -----------------------------------------------------------------------------

/// System diagnostics, maintenance, events, languages, schema, and completions (`veco system`).
#[derive(Debug, Args)]
pub struct SystemCmd {
    /// System subcommand.
    #[command(subcommand)]
    pub action: SystemAction,
}

/// System subcommands.
#[derive(Debug, Subcommand)]
pub enum SystemAction {
    /// Send an authenticated request to the server API.
    Api(system::ApiArgs),
    /// Manage command aliases.
    Alias {
        /// Alias action.
        #[command(subcommand)]
        action: system::AliasAction,
    },
    /// Manage extensions that add `veco <name>` commands.
    Extension {
        /// Extension action.
        #[command(subcommand)]
        action: extension::ExtensionAction,
    },
    /// Manage CLI settings such as the editor, pager, and browser.
    Config {
        /// Settings action.
        #[command(subcommand)]
        action: system::ConfigAction,
    },
    /// Check server health and Radicle node reachability.
    Health,
    /// Run server diagnostics (`GET /api/v1/veco/doctor`).
    Doctor,
    /// Run remote maintenance tasks (`/api/v1/veco/maint/*`).
    Maint(ops::MaintCmd),
    /// Stream real-time ACL-filtered server events (`veco system events tail`).
    Events(ops::EventsCmd),
    /// Inspect language registry and dynamic Tree-sitter syntax highlighting.
    Lang(git::LangCmd),
    /// Emit the OpenAPI 3.1 JSON schema (`GET /api/v1/schema`).
    Schema,
    /// Generate shell completion scripts (`bash`, `zsh`, `fish`, `elvish`, `powershell`).
    #[command(alias = "gen-completions")]
    Completions {
        /// Target shell.
        shell: clap_complete::Shell,
    },
}

// -----------------------------------------------------------------------------
// User CLI (`veco user`)
// -----------------------------------------------------------------------------

/// User, key, and ACL policy management commands (`veco user`).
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
    #[command(alias = "list")]
    Ls,
    /// Show detailed information for a user.
    #[command(alias = "info", alias = "get")]
    Show {
        /// Username to inspect.
        username: String,
    },
    /// Create a local user.
    #[command(alias = "add", alias = "new")]
    Create {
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
    #[command(alias = "delete")]
    Rm {
        /// Username to remove.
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
    /// Inspect and manage Gitolite-grade ACL policies and audit logs.
    Acl(acl::AclCmd),
}

/// User SSH key actions.
#[derive(Debug, Subcommand)]
pub enum UserKeyAction {
    /// List SSH keys (optionally filtered by user).
    #[command(alias = "list")]
    Ls {
        /// Optional username filter.
        username: Option<String>,
    },
    /// Add an OpenSSH public key to a user.
    #[command(alias = "create")]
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
    #[command(alias = "delete")]
    Rm {
        /// Key UUID or fingerprint.
        id_or_fingerprint: String,
    },
}

/// User GPG key actions.
#[derive(Debug, Subcommand)]
pub enum UserGpgAction {
    /// List GPG keys for a user.
    #[command(alias = "list")]
    Ls {
        /// Username.
        username: String,
    },
    /// Add a GPG public key to a user.
    #[command(alias = "create")]
    Add {
        /// Username.
        username: String,
        /// GPG key ID or fingerprint.
        #[arg(long)]
        key_id: String,
        /// Armored public key string or file path.
        #[arg(allow_hyphen_values = true)]
        key: String,
    },
    /// Remove a GPG key from a user.
    #[command(alias = "delete")]
    Rm {
        /// Username.
        username: String,
        /// Key UUID or GPG key ID.
        id_or_key_id: String,
    },
}

// -----------------------------------------------------------------------------
// Deploy Key CLI (`veco repo deploy-key`)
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
    #[command(alias = "list")]
    Ls {
        /// Repository path (`owner/[folder/]repo`).
        repo: String,
    },
    /// Add a deploy key bound to a repository.
    #[command(alias = "create")]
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
    #[command(alias = "delete")]
    Rm {
        /// Key UUID or fingerprint.
        id_or_fingerprint: String,
    },
}

// -----------------------------------------------------------------------------
// Organization CLI (`veco workspace org` & hidden `veco org`)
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
    #[command(alias = "list")]
    Ls,
    /// Show organization details, members, and teams.
    #[command(alias = "info", alias = "get")]
    Show {
        /// Organization name.
        name: String,
    },
    /// Create a new organization.
    #[command(alias = "new")]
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
    /// Update organization metadata (`display_name`, `description`, `visibility`).
    #[command(alias = "set")]
    Edit {
        /// Organization name.
        name: String,
        /// Updated display name.
        #[arg(long)]
        display_name: Option<String>,
        /// Updated description.
        #[arg(long)]
        description: Option<String>,
        /// Updated visibility (`public`, `limited`, `private`).
        #[arg(long)]
        visibility: Option<String>,
    },
    /// Delete an organization.
    #[command(alias = "delete")]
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
    #[command(alias = "delete", alias = "remove")]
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
    #[command(alias = "delete")]
    Rm {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
    },
    /// Manage team members.
    Member {
        /// Team member action.
        #[command(subcommand)]
        action: OrgTeamMemberAction,
    },
    /// Hidden compatibility alias for `team member add`.
    #[command(hide = true)]
    Add {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
        /// Username.
        username: String,
    },
    /// Hidden compatibility alias for `team member rm`.
    #[command(hide = true)]
    Remove {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
        /// Username.
        username: String,
    },
}

/// Organization team member actions (`org team member`).
#[derive(Debug, Subcommand)]
pub enum OrgTeamMemberAction {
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
    #[command(alias = "remove", alias = "delete")]
    Rm {
        /// Organization name.
        org: String,
        /// Team name.
        team: String,
        /// Username.
        username: String,
    },
}

// -----------------------------------------------------------------------------
// Repository CLI (`veco repo`)
// -----------------------------------------------------------------------------

/// Repository lifecycle and subsystem commands (`veco repo`).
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
    #[command(alias = "list")]
    Ls {
        /// Optional namespace prefix (`owner` or `owner/folder`).
        namespace: Option<String>,
        /// List filters.
        #[command(flatten)]
        filter: forge::RepoFilterArgs,
    },
    /// Show repository metadata.
    #[command(alias = "info", alias = "get", alias = "view")]
    Show {
        /// Repository path.
        path: String,
        /// Print the README.
        #[arg(long)]
        readme: bool,
    },
    /// Show aggregated repository summary (branches, tags, languages, README, issues/patches, CI).
    Summary {
        /// Repository path.
        path: String,
    },
    /// Create an empty bare repository (or seed from a `--template` repository).
    #[command(alias = "new")]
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
        /// Local checkout steps.
        #[command(flatten)]
        local: forge::RepoCreateArgs,
    },
    /// Update repository settings (`description`, visibility, `default_branch`, `topics`).
    #[command(alias = "settings", alias = "set")]
    Edit {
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
        /// Incremental changes.
        #[command(flatten)]
        extra: forge::RepoEditArgs,
    },
    /// Move or rename a repository.
    Mv {
        /// Source repository path.
        src: String,
        /// Destination repository path.
        dst: String,
    },
    /// Soft-delete a repository into the trash can.
    #[command(alias = "delete")]
    Rm {
        /// Repository path.
        path: String,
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
    /// Watch or unwatch a repository (or set watch notification preset).
    Watch {
        /// Repository path.
        path: String,
        /// Stop watching instead of watching.
        #[arg(long)]
        unwatch: bool,
        /// Optional watch preset (`all`, `releases`, `discussions`, `ignore`).
        #[arg(long)]
        preset: Option<String>,
    },
    /// Fork a repository to a new path.
    Fork {
        /// Source repository path.
        src: String,
        /// Destination repository path (defaults to your namespace).
        dst: Option<String>,
        /// Mark forked repository as private.
        #[arg(long)]
        private: bool,
        /// Local checkout steps.
        #[command(flatten)]
        local: forge::RepoForkArgs,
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
        /// Transport and extra Git arguments.
        #[command(flatten)]
        extra: forge::RepoCloneArgs,
    },
    /// Open a repository or file in the browser.
    Browse {
        /// Repository path.
        path: String,
        /// Repository-relative file, optionally with `:LINE` or `:START-END`.
        #[arg(long)]
        file: Option<String>,
        /// Branch, tag, or commit (defaults to the default branch).
        #[arg(long)]
        rev: Option<String>,
        /// Print the URL instead of opening it.
        #[arg(short, long)]
        no_browser: bool,
    },
    /// Show, set, or clear the default repository of the current checkout.
    Default {
        /// Repository path to set.
        #[arg(value_name = "REPO")]
        target: Option<String>,
        /// Clear the default.
        #[arg(long, conflicts_with = "target")]
        unset: bool,
    },
    /// Compare metadata, refs, COBs, and CI across multiple repositories.
    Compare {
        /// Repository paths to compare.
        #[arg(required = true)]
        repos: Vec<String>,
    },
    /// Preview (dry-run by default) or apply a bulk action across multiple repositories.
    Bulk {
        /// Bulk action (`archive`, `unarchive`, `add-topic`, `remove-topic`, `set-watch`, `set-template`).
        #[arg(long)]
        action: String,
        /// Optional action value.
        #[arg(long)]
        value: Option<String>,
        /// Apply changes instead of running a dry-run preview.
        #[arg(long)]
        apply: bool,
        /// Target repository paths.
        #[arg(required = true)]
        repos: Vec<String>,
    },
    /// Print copy-ready Git and Jujutsu commands for a repository.
    Commands {
        /// Repository path.
        repo: String,
        /// Optional branch or ref name.
        #[arg(long)]
        rev: Option<String>,
        /// Optional patch number.
        #[arg(long)]
        patch: Option<u64>,
    },
    /// Git tree, blob, log, commit, diff, compare, blame, archive, verify, graph, treemap, and pulse.
    Git(git::RepoGitCmd),
    /// Bare-repository file write and delete operations.
    File(git::RepoFileCmd),
    /// Manage repository branches.
    Branch(git::BranchCmd),
    /// Manage repository tags.
    Tag(git::TagCmd),
    /// Manage issue and patch labels.
    Label {
        /// Label action.
        #[command(subcommand)]
        action: forge::LabelAction,
    },
    /// Manage issue and patch milestones.
    Milestone {
        /// Milestone action.
        #[command(subcommand)]
        action: forge::MilestoneAction,
    },
    /// Manage releases backed by annotated Git tags.
    Release(git::ReleaseCmd),
    /// Manage repository wiki pages.
    Wiki(git::WikiCmd),
    /// Manage nested namespace folders.
    Folder(FolderCmd),
    /// Manage trashed repositories (`ls`, `restore`, `purge`).
    Trash(RepoTrashCmd),
    /// Manage repository-scoped deploy keys.
    DeployKey(DeployKeyCmd),
    /// Manage built-in 3-way Git mirrors and SSH probe/hostkeys.
    Mirror(ops::MirrorCmd),
    /// Manage repository webhooks, HMAC delivery logs, and replay.
    Webhook(ops::WebhookCmd),
    /// Manage `cast` CI runs, logs, triggers, and statuses.
    Ci(ops::CiCmd),
    /// Manage Radicle P2P publication, sync, seeds, and delegates.
    Rad(radicle::RadCmd),
}

/// Repository trash management command (`veco repo trash`).
#[derive(Debug, Args)]
pub struct RepoTrashCmd {
    /// Trash subcommand.
    #[command(subcommand)]
    pub action: RepoTrashAction,
}

/// Repository trash actions.
#[derive(Debug, Subcommand)]
pub enum RepoTrashAction {
    /// List repositories currently in trash.
    #[command(alias = "list")]
    Ls,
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
}

/// Nested folder commands (`veco repo folder`).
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
    #[command(alias = "list")]
    Ls {
        /// Namespace path (`owner` or `owner/folder`).
        path: Option<String>,
    },
    /// Create a nested folder.
    #[command(alias = "create")]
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
    #[command(alias = "delete")]
    Rm {
        /// Folder path.
        path: String,
    },
}

// -----------------------------------------------------------------------------
// Top-level Dispatch
// -----------------------------------------------------------------------------

/// Executes a parsed CLI command in remote HTTP mode or explicit local/admin mode.
pub async fn run(cli: Cli) -> Result<()> {
    let global = cli.global.clone();

    // 1. Commands that never require StateStore or remote HTTP calls.
    match &cli.command {
        Command::System(SystemCmd {
            action: SystemAction::Completions { shell },
        }) => {
            print_completions::<Cli>("veco", *shell);
            return Ok(());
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
        Command::Admin(AdminCmd {
            action:
                AdminAction::Token(AdminTokenCmd {
                    action: AdminTokenAction::Keygen { .. },
                }),
        }) => {
            let Command::Admin(cmd) = cli.command else {
                unreachable!()
            };
            return handle_admin_keygen(cmd, &global);
        }
        Command::Login(_)
        | Command::Auth(AuthCmd {
            action: AuthAction::Login(_),
        }) => {
            let args = match cli.command {
                Command::Login(a)
                | Command::Auth(AuthCmd {
                    action: AuthAction::Login(a),
                }) => a,
                _ => unreachable!(),
            };
            return run_standard_login(
                config::VECO_APP,
                &global,
                &args,
                crate::auth::ssh_login::SSH_LOGIN_NAMESPACE,
                false,
            )
            .await
            .map_err(config::from_oath_error);
        }
        Command::Logout(_)
        | Command::Auth(AuthCmd {
            action: AuthAction::Logout(_),
        }) => {
            let args = match cli.command {
                Command::Logout(a)
                | Command::Auth(AuthCmd {
                    action: AuthAction::Logout(a),
                }) => a,
                _ => unreachable!(),
            };
            return run_standard_logout(config::VECO_APP, &global, &args)
                .await
                .map_err(config::from_oath_error);
        }
        Command::Use { name } => {
            return run_standard_profile(
                config::VECO_APP,
                &global,
                &AuthProfileCommand::Use { name: name.clone() },
            )
            .map_err(config::from_oath_error);
        }
        Command::Auth(AuthCmd {
            action: AuthAction::Profile { action },
        }) => {
            return run_standard_profile(config::VECO_APP, &global, action)
                .map_err(config::from_oath_error);
        }
        Command::Auth(AuthCmd {
            action: AuthAction::Status,
        }) => {
            return run_standard_status(config::VECO_APP, &global, "veco")
                .await
                .map_err(config::from_oath_error);
        }
        Command::System(SystemCmd {
            action: SystemAction::Alias { action },
        }) => return emit_view(&cli.command, &system::alias(action)?, &global),
        Command::System(SystemCmd {
            action: SystemAction::Config { action },
        }) => return emit_view(&cli.command, &system::config(action)?, &global),
        Command::System(SystemCmd {
            action: SystemAction::Extension { action },
        }) => {
            let val = extension::handle(action, &global).await?;
            return emit_remote_value(&val, &global);
        }
        Command::Repo(RepoCmd {
            action: RepoAction::Default { target, unset },
        }) => {
            let val = forge::default_repo(target.as_deref(), *unset)?;
            return emit_remote_value(&val, &global);
        }
        Command::Auth(AuthCmd {
            action: AuthAction::Git { action },
        }) => return system::auth_git(action, &global).await,
        Command::Auth(AuthCmd {
            action:
                AuthAction::Token(AuthTokenCmd {
                    action: AuthTokenAction::Print,
                }),
        }) => {
            let rc = connect(&global).await?;
            let token = rc
                .token()
                .ok_or_else(|| VecoError::Unauthorized("no token stored for this server".into()))?;
            println!("{token}");
            return Ok(());
        }
        Command::Auth(AuthCmd {
            action: AuthAction::MigrateSecrets,
        }) => {
            return run_standard_migrate_secrets(config::VECO_APP, &global)
                .map_err(config::from_oath_error);
        }
        _ => {}
    }

    // 2. Determine whether this command runs against local DB/filesystem or remote HTTP server.
    let explicit_remote = global.url.is_some()
        || global.server.is_some()
        || std::env::var("VECO_URL")
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
        || std::env::var("VECO_SERVER")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
    let local_storage_override =
        cli.local || (!explicit_remote && (cli.repos_dir.is_some() || cli.state_dir.is_some()));

    if !is_local_only_command(&cli.command) && !local_storage_override {
        let rc = connect(&global).await?;

        if let Command::System(SystemCmd {
            action: SystemAction::Events(ref cmd),
        }) = cli.command
        {
            return ops::handle_events_remote(rc.base_url(), rc.token(), cmd, global.is_json())
                .await;
        }

        if let Command::System(SystemCmd {
            action: SystemAction::Api(ref args),
        }) = cli.command
        {
            return system::api(&rc, args, cli.repository.as_deref(), &global).await;
        }

        let val = rc.execute_remote(&cli.command).await?;
        if matches!(
            &cli.command,
            Command::Whoami
                | Command::Auth(AuthCmd {
                    action: AuthAction::Whoami
                })
        ) {
            return oath::cli::emit_output(&global, &val, |fmt| print_whoami_human(&val, fmt))
                .map_err(config::from_oath_error);
        }
        emit_view(&cli.command, &val, &global)?;
        match view::exit_code(&cli.command, &val) {
            0 => return Ok(()),
            code => std::process::exit(code),
        }
    }

    // 3. Explicit local / server / admin mode.
    let server_cfg_path = cli.server_config.as_deref().or(global.config.as_deref());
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
    let json = global.is_json();

    match cli.command {
        Command::Serve => run_server(cfg, store, bus).await,
        Command::Admin(cmd) => handle_admin(cmd, &cfg, &store, &global).await,
        Command::Auth(cmd) => match cmd.action {
            AuthAction::Token(tok_cmd) => handle_local_auth_token(tok_cmd, &store, &auth, &global),
            _ => Err(VecoError::InvalidInput(
                "auth command requires a remote server; remove `--local`".into(),
            )),
        },
        Command::Repo(cmd) => handle_repo(cmd, &cfg, &store, &repos, &bus, &actor, json).await,
        Command::Issue(cmd) => radicle::handle_issue(cmd, &cfg, &store, &bus, &actor, json),
        Command::Patch(cmd) => radicle::handle_patch(cmd, &cfg, &store, &bus, &actor, json),
        Command::User(cmd) => handle_user(cmd, &cfg, &store, &auth, json),
        Command::Workspace(cmd) => {
            workspace::handle_workspace(cmd, &cfg, &store, &bus, &actor, json).await
        }
        Command::Org(cmd) => handle_org(cmd, &store, json),
        Command::System(cmd) => match cmd.action {
            SystemAction::Health => {
                let rad = crate::radicle::RadicleEngine::new(cfg.clone(), store.clone());
                let val = json!({
                    "ok": true,
                    "name": "veco",
                    "domain": cfg.domain,
                    "radicle_online": rad.node_online(),
                });
                emit_remote_value(&val, &global)
            }
            SystemAction::Doctor => ops::handle_doctor(&cfg, &store, json),
            SystemAction::Maint(mcmd) => ops::handle_maint(mcmd, &cfg, &store, json).await,
            SystemAction::Events(ecmd) => ops::handle_events_local(&ecmd, &cfg, json),
            SystemAction::Lang(lcmd) => git::handle_lang(lcmd, &cfg, json),
            SystemAction::Schema => {
                let schema = crate::http::schema::build_openapi_schema(&cfg.domain);
                emit_json(&schema)
            }
            SystemAction::Completions { shell } => {
                print_completions::<Cli>("veco", shell);
                Ok(())
            }
            SystemAction::Api(_)
            | SystemAction::Alias { .. }
            | SystemAction::Extension { .. }
            | SystemAction::Config { .. } => Err(radicle::needs_server()),
        },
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
        Command::Login(_)
        | Command::Logout(_)
        | Command::Whoami
        | Command::Use { .. }
        | Command::SshKey(_)
        | Command::SshTransport(_) => Err(VecoError::InvalidInput(
            "command requires remote server configuration".into(),
        )),
    }
}

/// Connects to the selected server.
pub(crate) async fn connect(global: &GlobalArgs) -> Result<client::RemoteClient> {
    let api = global
        .api_client(config::VECO_APP, "veco")
        .await
        .map_err(config::from_oath_error)?;
    Ok(client::RemoteClient::new(api.base_url.as_str(), api.token))
}

fn is_local_only_command(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Serve
            | Command::Admin(_)
            | Command::SshKeys { .. }
            | Command::SshServe { .. }
            | Command::Hook { .. }
            | Command::SshTransport(_)
            | Command::System(SystemCmd {
                action: SystemAction::Lang(git::LangCmd {
                    action: git::LangAction::Detect { .. } | git::LangAction::Highlight { .. }
                })
            })
    )
}

// -----------------------------------------------------------------------------
// Output Formatting (`oath::cli::Table` / `print_kv` / deterministic JSON)
// -----------------------------------------------------------------------------

/// Prints a command result through its dedicated view, or generically without one.
fn emit_view(command: &Command, val: &Value, global: &GlobalArgs) -> Result<()> {
    if global.is_json() || global.quiet || !view::render(command, val, global)? {
        emit_remote_value(val, global)?;
    }
    Ok(())
}

/// Renders a JSON response as deterministic pretty JSON when `--json` is set, or aligned human tables / KV otherwise.
pub fn emit_remote_value(val: &Value, global: &GlobalArgs) -> Result<()> {
    if global.is_json() {
        println!("{}", serde_json::to_string_pretty(val)?);
        return Ok(());
    }
    if global.quiet {
        return Ok(());
    }
    let fmt = global.effective_format();
    render_value_human(val, fmt);
    Ok(())
}

fn render_value_human(val: &Value, fmt: OutputFormat) {
    match val {
        Value::Null => {}
        Value::Bool(b) => println!("{b}"),
        Value::Number(n) => println!("{n}"),
        Value::String(s) => println!("{s}"),
        Value::Array(items) => render_array_human(items, fmt),
        Value::Object(map) => {
            if map.len() == 1
                && let Some((_, Value::Array(items))) = map.iter().next()
            {
                render_array_human(items, fmt);
                return;
            }
            if let Some(log) = map.get("log").and_then(Value::as_str)
                && map.len() <= 2
            {
                print!("{log}");
                return;
            }
            let pairs: Vec<(&str, String)> = map
                .iter()
                .map(|(k, v)| (k.as_str(), summarize_cell(v)))
                .collect();
            print_kv(&pairs, fmt);
        }
    }
}

fn render_array_human(items: &[Value], fmt: OutputFormat) {
    if items.is_empty() {
        if fmt == OutputFormat::Table {
            println!("(empty)");
        }
        return;
    }
    if !items.iter().all(Value::is_object) {
        for item in items {
            println!("{}", summarize_cell(item));
        }
        return;
    }

    const PREFERRED_COLS: &[&str] = &[
        "number",
        "id",
        "jti",
        "path",
        "repo_path",
        "name",
        "username",
        "subject",
        "title",
        "slug",
        "tag",
        "kind",
        "state",
        "status",
        "alg",
        "admin",
        "is_admin",
        "private",
        "archived",
        "revoked",
        "ok",
        "fingerprint",
        "url",
        "expires_at",
        "description",
    ];

    let mut cols: Vec<String> = Vec::new();
    for key in PREFERRED_COLS {
        if items.iter().any(|v| v.get(*key).is_some()) {
            cols.push((*key).to_string());
        }
        if cols.len() >= 6 {
            break;
        }
    }
    if cols.is_empty()
        && let Some(first) = items.first().and_then(Value::as_object)
    {
        for k in first.keys().take(6) {
            cols.push(k.clone());
        }
    }

    let headers_upper: Vec<String> = cols.iter().map(|c| c.to_ascii_uppercase()).collect();
    let header_refs: Vec<&str> = headers_upper.iter().map(String::as_str).collect();
    let mut table = Table::new(&header_refs);
    for item in items {
        let row: Vec<String> = cols
            .iter()
            .map(|c| {
                item.get(c)
                    .map(summarize_cell)
                    .unwrap_or_else(|| "-".into())
            })
            .collect();
        table.row(row);
    }
    table.print(fmt);
}

fn summarize_cell(v: &Value) -> String {
    match v {
        Value::Null => "-".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            if arr.is_empty() {
                "-".to_string()
            } else if arr.iter().all(|x| x.is_string() || x.is_number()) {
                arr.iter()
                    .map(|x| match x {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            } else {
                format!("{} item(s)", arr.len())
            }
        }
        Value::Object(map) => format!("{{{} fields}}", map.len()),
    }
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

// -----------------------------------------------------------------------------
// Server Runtime
// -----------------------------------------------------------------------------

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
    let rad_p2p_task = state.radicle.clone().spawn_p2p_event_listener(bus.clone());
    let rad_reconcile_task = state.radicle.clone().spawn_startup_reconcile(bus.clone());
    let mirror_task =
        crate::mirror::MirrorEngine::new(cfg.clone(), store.clone()).spawn_workers(bus.clone());
    let webhook_task = crate::webhooks::WebhookEngine::new(cfg.clone(), store.clone())
        .spawn_event_listener(bus.clone());
    let ci_task = crate::ci::CiEngine::new(cfg.clone(), store.clone(), bus.clone())
        .spawn_event_listener(bus.clone());
    let merge_task = crate::review::queue::spawn(cfg.clone(), store.clone(), bus.clone());
    let notify_task =
        crate::workspace::notify::spawn_notification_dispatcher(cfg.clone(), bus.clone());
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
    rad_p2p_task.abort();
    rad_reconcile_task.abort();
    mirror_task.abort();
    webhook_task.abort();
    ci_task.abort();
    if let Some(t) = notify_task {
        t.abort();
    }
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

// -----------------------------------------------------------------------------
// Local Handlers (explicit `--local` or `veco admin`)
// -----------------------------------------------------------------------------

fn handle_user(
    cmd: UserCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    auth: &AuthService,
    json: bool,
) -> Result<()> {
    match cmd.action {
        UserAction::Ls => {
            let users = store.list_users()?;
            if json {
                return emit_json(&users);
            }
            let mut t = Table::new(&["USERNAME", "ADMIN", "EXTERNAL", "EMAIL"]);
            for u in users {
                t.row([
                    u.username,
                    u.is_admin.to_string(),
                    u.external.to_string(),
                    u.email,
                ]);
            }
            t.print(OutputFormat::Table);
            Ok(())
        }
        UserAction::Create {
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
        UserAction::Show { username } => {
            let u = store
                .get_user(&username)?
                .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
            if json {
                return emit_json(&u);
            }
            print_kv(
                &[
                    ("Username", u.username),
                    ("Display", u.display_name),
                    ("Email", u.email),
                    ("Admin", u.is_admin.to_string()),
                    ("External", u.external.to_string()),
                    ("GPG keys", u.gpg_keys.len().to_string()),
                ],
                OutputFormat::Table,
            );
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
                let mut t = Table::new(&["ID", "USER", "TITLE", "FINGERPRINT"]);
                for k in keys {
                    if let SshKeyKind::User { username: u } = k.kind {
                        t.row([k.id.to_string(), u, k.title, k.fingerprint]);
                    }
                }
                t.print(OutputFormat::Table);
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
                let mut t = Table::new(&["ID", "KEY_ID"]);
                for k in u.gpg_keys {
                    t.row([k.id.to_string(), k.key_id]);
                }
                t.print(OutputFormat::Table);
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
        UserAction::Acl(cmd) => acl::handle_acl(cmd, cfg, store, json),
    }
}

#[derive(Serialize)]
struct CreatedTokenOutput {
    token: String,
    record: crate::store::TokenRecord,
}

fn handle_local_auth_token(
    cmd: AuthTokenCmd,
    store: &StateStore,
    auth: &AuthService,
    global: &GlobalArgs,
) -> Result<()> {
    let json = global.is_json();
    match cmd.action {
        AuthTokenAction::Print => Err(radicle::needs_server()),
        AuthTokenAction::Ls { user, .. } => {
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
            let mut t = Table::new(&["ID", "PREFIX", "USER", "NAME"]);
            for tok in tokens {
                t.row([tok.id.to_string(), tok.prefix, tok.username, tok.name]);
            }
            t.print(global.effective_format());
            Ok(())
        }
        AuthTokenAction::Create {
            sub,
            name,
            scopes,
            repos,
            expires_days,
            ..
        } => {
            let user = sub.ok_or_else(|| {
                VecoError::InvalidInput(
                    "local token create requires --sub/--user <username>".into(),
                )
            })?;
            let mut parsed_scopes = Vec::new();
            for s in scopes {
                for item in s.split(',').map(str::trim).filter(|x| !x.is_empty()) {
                    parsed_scopes.push(TokenScope::parse(item)?);
                }
            }
            if parsed_scopes.is_empty() {
                parsed_scopes.push(TokenScope::Read);
            }
            let mut repo_map = std::collections::BTreeMap::new();
            for spec in repos {
                let (pattern, perm) = parse_repo_grant_spec(&spec)?;
                repo_map
                    .entry(pattern)
                    .and_modify(|existing: &mut crate::auth::VecoRepoPerm| {
                        existing.merge_or(&perm);
                    })
                    .or_insert(perm);
            }
            let grants = if repo_map.is_empty() {
                None
            } else {
                Some(repo_map)
            };
            let expires_at = expires_days.map(|d| Utc::now() + Duration::days(d));
            let (raw, record) = auth.create_token_with_grants(
                &user,
                &name,
                parsed_scopes,
                expires_at,
                None,
                grants,
            )?;
            if json {
                return emit_json(&CreatedTokenOutput { token: raw, record });
            }
            print_kv(
                &[("Token", raw), ("ID", record.id.to_string())],
                global.effective_format(),
            );
            Ok(())
        }
        AuthTokenAction::Revoke { id, .. } => {
            let rec = store.revoke_token(&id)?;
            if json {
                return emit_json(&rec);
            }
            println!("revoked token {} ({})", rec.id, rec.name);
            Ok(())
        }
        AuthTokenAction::Show { .. } | AuthTokenAction::Rotate { .. } => {
            Err(VecoError::InvalidInput(
                "JWT show/rotate requires remote server or `veco admin token`".into(),
            ))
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
            let mut t = Table::new(&["ID", "WRITABLE", "TITLE", "FINGERPRINT"]);
            for k in keys {
                if let SshKeyKind::Deploy { writable, .. } = k.kind {
                    t.row([
                        k.id.to_string(),
                        writable.to_string(),
                        k.title,
                        k.fingerprint,
                    ]);
                }
            }
            t.print(OutputFormat::Table);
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

pub(crate) fn handle_org(cmd: OrgCmd, store: &StateStore, json: bool) -> Result<()> {
    match cmd.action {
        OrgAction::Ls => {
            let orgs = store.list_orgs()?;
            if json {
                return emit_json(&orgs);
            }
            let mut t = Table::new(&["NAME", "MEMBERS", "TEAMS", "DESCRIPTION"]);
            for o in orgs {
                t.row([
                    o.name,
                    o.members.len().to_string(),
                    o.teams.len().to_string(),
                    o.description,
                ]);
            }
            t.print(OutputFormat::Table);
            Ok(())
        }
        OrgAction::Create {
            name,
            display_name,
            description,
            visibility,
            owner,
        } => {
            let vis = parse_org_visibility(&visibility)?;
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
        OrgAction::Edit {
            name,
            display_name,
            description,
            visibility,
        } => {
            let vis = visibility
                .as_deref()
                .map(parse_org_visibility)
                .transpose()?;
            let updated =
                store.update_org(&name, display_name.as_deref(), description.as_deref(), vis)?;
            if json {
                return emit_json(&updated);
            }
            println!("updated organization {}", updated.name);
            Ok(())
        }
        OrgAction::Show { name } => {
            let org = store
                .get_org(&name)?
                .ok_or_else(|| VecoError::NotFound(format!("organization not found: {name}")))?;
            if json {
                return emit_json(&org);
            }
            print_kv(
                &[
                    ("Org", org.name),
                    ("Display", org.display_name),
                    ("Members", org.members.len().to_string()),
                    ("Teams", org.teams.len().to_string()),
                ],
                OutputFormat::Table,
            );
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
            OrgTeamAction::Member {
                action:
                    OrgTeamMemberAction::Add {
                        org,
                        team,
                        username,
                    },
            }
            | OrgTeamAction::Add {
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
            OrgTeamAction::Member {
                action:
                    OrgTeamMemberAction::Rm {
                        org,
                        team,
                        username,
                    },
            }
            | OrgTeamAction::Remove {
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

fn parse_org_visibility(raw: &str) -> Result<OrgVisibility> {
    match raw.to_ascii_lowercase().as_str() {
        "public" => Ok(OrgVisibility::Public),
        "limited" => Ok(OrgVisibility::Limited),
        "private" => Ok(OrgVisibility::Private),
        other => Err(VecoError::InvalidInput(format!(
            "invalid visibility: {other}"
        ))),
    }
}

async fn handle_repo(
    cmd: RepoCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    repos: &RepoManager,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let auth = AuthService::new(store.clone());
    match cmd.action {
        RepoAction::Ls { namespace, filter } => {
            let list = match namespace {
                Some(ns) => store.list_repos_in_subtree(&NamespacePath::parse(&ns)?)?,
                None => store.list_repos()?,
            };
            let kept = filter.apply(serde_json::to_value(list)?);
            let list: Vec<crate::store::RepoRecord> = serde_json::from_value(kept)?;
            if json {
                return emit_json(&list);
            }
            let mut t = Table::new(&["PATH", "PRIVATE", "ARCHIVED", "DESCRIPTION"]);
            for r in list {
                t.row([
                    r.path,
                    r.private.to_string(),
                    r.archived.to_string(),
                    r.description,
                ]);
            }
            t.print(OutputFormat::Table);
            Ok(())
        }
        RepoAction::Create {
            path,
            private,
            public,
            description,
            default_branch,
            template,
            local,
        } => {
            radicle::server_only(&local)?;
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
        RepoAction::Show { path, readme } => {
            radicle::server_only(&readme)?;
            let rp = RepoPath::parse(&path)?;
            let rec = store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            if json {
                return emit_json(&rec);
            }
            print_kv(
                &[
                    ("Path", rec.path),
                    ("UUID", rec.uuid.to_string()),
                    ("Private", rec.private.to_string()),
                    ("Archived", rec.archived.to_string()),
                    ("Branch", rec.default_branch),
                    ("Stars", rec.stars.len().to_string()),
                ],
                OutputFormat::Table,
            );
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
            print_kv(
                &[
                    ("Repo", summary.repo.path),
                    (
                        "Refs",
                        format!(
                            "{} branches, {} tags ({} commits on {})",
                            summary.branch_count,
                            summary.tag_count,
                            summary.commit_count,
                            summary.repo.default_branch
                        ),
                    ),
                    (
                        "COBs",
                        format!(
                            "{} open issues, {} open patches",
                            summary.open_issues, summary.open_patches
                        ),
                    ),
                ],
                OutputFormat::Table,
            );
            Ok(())
        }
        RepoAction::Edit {
            path,
            description,
            private,
            public,
            default_branch,
            topics,
            extra,
        } => {
            radicle::server_only(&extra)?;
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
            let visibility_changed = (private && !rec.private) || (public && rec.private);
            if visibility_changed
                && (rec.radicle.published || rec.radicle.rid.is_some() || rec.rid.is_some())
            {
                crate::radicle::RadicleEngine::new(cfg.clone(), store.clone()).unpublish(&rp)?;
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
        RepoAction::Rm { path } => {
            let entry = repos.trash_repo(&RepoPath::parse(&path)?, actor)?;
            if json {
                return emit_json(&entry);
            }
            println!("trashed {} -> {}", entry.original_path, entry.id);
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
        RepoAction::Watch {
            path,
            unwatch,
            preset,
        } => {
            if let Some(p) = preset {
                return workspace::handle_workspace(
                    workspace::WorkspaceCmd {
                        action: workspace::WorkspaceAction::Watch {
                            repo: path,
                            preset: p,
                        },
                    },
                    cfg,
                    store,
                    bus,
                    actor,
                    json,
                )
                .await;
            }
            let rec = repos.set_watch(&RepoPath::parse(&path)?, actor, !unwatch)?;
            if json {
                return emit_json(&rec);
            }
            println!("repo {} watchers={}", rec.path, rec.watchers.len());
            Ok(())
        }
        RepoAction::Fork {
            src,
            dst,
            private,
            local,
        } => {
            radicle::server_only(&local)?;
            let dst = dst.ok_or_else(|| {
                VecoError::InvalidInput("destination repository path is required".into())
            })?;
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
        RepoAction::Clone { path, dest, extra } => {
            radicle::server_only(&extra)?;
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
                return emit_json(&json!({
                    "repo": rp.canonical(),
                    "dest": target_dir,
                }));
            }
            println!("cloned {} -> {}", rp.canonical(), target_dir.display());
            Ok(())
        }
        RepoAction::Compare { repos: repo_list } => {
            workspace::handle_workspace(
                workspace::WorkspaceCmd {
                    action: workspace::WorkspaceAction::Compare { repos: repo_list },
                },
                cfg,
                store,
                bus,
                actor,
                json,
            )
            .await
        }
        RepoAction::Bulk {
            action,
            value,
            apply,
            repos: repo_list,
        } => {
            workspace::handle_workspace(
                workspace::WorkspaceCmd {
                    action: workspace::WorkspaceAction::Bulk {
                        action,
                        value,
                        apply,
                        repos: repo_list,
                    },
                },
                cfg,
                store,
                bus,
                actor,
                json,
            )
            .await
        }
        RepoAction::Commands { repo, rev, patch } => {
            workspace::handle_workspace(
                workspace::WorkspaceCmd {
                    action: workspace::WorkspaceAction::Commands { repo, rev, patch },
                },
                cfg,
                store,
                bus,
                actor,
                json,
            )
            .await
        }
        RepoAction::Git(gcmd) => git::handle_repo_git(gcmd, cfg, store, json),
        RepoAction::File(fcmd) => git::handle_repo_file(fcmd, cfg, actor, json),
        RepoAction::Branch(bcmd) => git::handle_branch(bcmd, cfg, json),
        RepoAction::Tag(tcmd) => git::handle_tag(tcmd, cfg, actor, json),
        RepoAction::Release(rcmd) => git::handle_release(rcmd, cfg, store, actor, json),
        RepoAction::Wiki(wcmd) => git::handle_wiki(wcmd, cfg, repos, actor, json),
        RepoAction::Folder(fcmd) => handle_folder(fcmd, repos, json),
        RepoAction::Trash(tcmd) => match tcmd.action {
            RepoTrashAction::Ls => {
                let entries = store.list_trash()?;
                if json {
                    return emit_json(&entries);
                }
                let mut t = Table::new(&["ID", "ORIGINAL_PATH", "DELETED_BY"]);
                for e in entries {
                    t.row([e.id, e.original_path, e.deleted_by]);
                }
                t.print(OutputFormat::Table);
                Ok(())
            }
            RepoTrashAction::Restore { id, to } => {
                let target = to.as_deref().map(RepoPath::parse).transpose()?;
                let rec = repos.restore_repo(&id, target.as_ref())?;
                if json {
                    return emit_json(&rec);
                }
                println!("restored repo {}", rec.path);
                Ok(())
            }
            RepoTrashAction::Purge { id, confirm } => {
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
        },
        RepoAction::Browse { .. }
        | RepoAction::Default { .. }
        | RepoAction::Label { .. }
        | RepoAction::Milestone { .. } => Err(radicle::needs_server()),
        RepoAction::DeployKey(dcmd) => handle_deploy_key(dcmd, store, &auth, json),
        RepoAction::Mirror(mcmd) => ops::handle_mirror(mcmd, cfg, store, json).await,
        RepoAction::Webhook(wcmd) => ops::handle_webhook(wcmd, cfg, store, json).await,
        RepoAction::Ci(ccmd) => ops::handle_ci(ccmd, cfg, store, bus, actor, json).await,
        RepoAction::Rad(rcmd) => radicle::handle_rad(rcmd, cfg, store, json),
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
            let mut t = Table::new(&["KIND", "PATH"]);
            for e in entries {
                t.row([e.kind, e.path]);
            }
            t.print(OutputFormat::Table);
            Ok(())
        }
        FolderAction::Mkdir { path } => {
            let ns = NamespacePath::parse(&path)?;
            let dir = repos.folder_mkdir(&ns)?;
            if json {
                return emit_json(&json!({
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
                return emit_json(&json!({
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
                return emit_json(&json!({ "removed": ns.canonical() }));
            }
            println!("removed folder {}", ns.canonical());
            Ok(())
        }
    }
}

// -----------------------------------------------------------------------------
// Admin Handlers
// -----------------------------------------------------------------------------

fn handle_admin_keygen(cmd: AdminCmd, global: &GlobalArgs) -> Result<()> {
    let AdminAction::Token(token_cmd) = cmd.action else {
        unreachable!()
    };
    handle_admin_token(token_cmd, &VecoConfig::default(), global)
}

async fn handle_admin(
    cmd: AdminCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    global: &GlobalArgs,
) -> Result<()> {
    match cmd.action {
        AdminAction::Token(token_cmd) => handle_admin_token(token_cmd, cfg, global),
        AdminAction::Maint(mcmd) => ops::handle_maint(mcmd, cfg, store, global.is_json()).await,
        AdminAction::Doctor => ops::handle_doctor(cfg, store, global.is_json()),
    }
}

fn handle_admin_token(cmd: AdminTokenCmd, cfg: &VecoConfig, global: &GlobalArgs) -> Result<()> {
    let json = global.is_json();
    let fmt = global.effective_format();
    match cmd.action {
        AdminTokenAction::Keygen { alg, out } => {
            let parsed = crate::auth::jwt::parse_jwt_alg(&alg)?;
            match parsed {
                crate::auth::JwtAlg::Hs512 => {
                    let (_raw, encoded) = crate::auth::jwt::keygen_hs512();
                    if let Some(path) = out {
                        crate::store::write_atomic(&path, format!("{encoded}\n").as_bytes(), true)?;
                        let val = json!({
                            "alg": "HS512",
                            "secret_file": path,
                        });
                        if json {
                            return emit_json(&val);
                        }
                        print_kv(
                            &[
                                ("Algorithm", "HS512".into()),
                                ("Secret file", path.display().to_string()),
                            ],
                            fmt,
                        );
                    } else if json {
                        return emit_json(&json!({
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
                            return emit_json(&json!({
                                "alg": "ML-DSA-65",
                                "secret_file": path,
                                "pubkey_file": pub_path,
                                "pubkey": pk_b64,
                            }));
                        }
                        print_kv(
                            &[
                                ("Algorithm", "ML-DSA-65".into()),
                                ("Secret file", path.display().to_string()),
                                ("Pubkey file", pub_path.display().to_string()),
                            ],
                            fmt,
                        );
                    } else if json {
                        return emit_json(&json!({
                            "alg": "ML-DSA-65",
                            "secret": seed_b64,
                            "pubkey": pk_b64,
                        }));
                    } else {
                        print_kv(&[("Secret", seed_b64), ("Pubkey", pk_b64)], fmt);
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
                return emit_json(&json!({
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
        AdminTokenAction::Ls => {
            let ledger = crate::auth::JwtTokenLedger::new(&cfg.state_dir);
            let entries = ledger.list()?;
            if json {
                return emit_json(&entries);
            }
            let mut t = Table::new(&["JTI", "ALG", "SUBJECT", "NAME", "REVOKED", "EXPIRES_AT"]);
            for e in entries {
                t.row([
                    e.jti,
                    e.alg,
                    e.subject,
                    e.name,
                    e.revoked.to_string(),
                    e.expires_at.to_string(),
                ]);
            }
            t.print(fmt);
            Ok(())
        }
        AdminTokenAction::Revoke { jti } => {
            let ledger = crate::auth::JwtTokenLedger::new(&cfg.state_dir);
            let entry = ledger.revoke(&jti)?;
            if json {
                return emit_json(&entry);
            }
            print_kv(
                &[("JTI", entry.jti), ("Revoked", entry.revoked.to_string())],
                fmt,
            );
            Ok(())
        }
    }
}

pub(crate) fn parse_duration_secs(raw: &str) -> Result<i64> {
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

pub(crate) fn parse_repo_grant_spec(spec: &str) -> Result<(String, crate::auth::VecoRepoPerm)> {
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
            "w" | "write" | "rw" => {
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
    use clap::CommandFactory;

    #[test]
    fn cli_debug_assert_and_nine_visible_top_level_slots() {
        let cmd = Cli::command();
        cmd.clone().debug_assert();

        let visible: Vec<&str> = cmd
            .get_subcommands()
            .filter(|sc| !sc.is_hide_set())
            .map(|sc| sc.get_name())
            .collect();
        assert!(
            visible.len() <= 9,
            "expected <= 9 visible top-level slots, got {}: {:?}",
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

        let all_names: Vec<&str> = cmd.get_subcommands().map(|sc| sc.get_name()).collect();
        for compat in [
            "org",
            "login",
            "logout",
            "whoami",
            "hook",
            "ssh-keys",
            "ssh-serve",
            "__ssh-transport",
        ] {
            assert!(
                all_names.contains(&compat),
                "missing hidden compat command: {compat}"
            );
        }
    }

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

    #[test]
    fn cli_url_and_format_flags_do_not_collide_with_global_args() {
        let cases: &[&[&str]] = &[
            &[
                "veco",
                "repo",
                "mirror",
                "probe",
                "https://github.com/org/repo.git",
            ],
            &[
                "veco",
                "repo",
                "mirror",
                "add",
                "alice/app",
                "https://github.com/org/repo.git",
            ],
            &[
                "veco",
                "repo",
                "webhook",
                "add",
                "alice/app",
                "https://hooks.example.com/veco",
            ],
            &[
                "veco",
                "repo",
                "ci",
                "set",
                "alice/app",
                "--commit",
                "deadbeef",
                "--state",
                "success",
                "--target-url",
                "https://ci.example.com/run/1",
            ],
            &[
                "veco",
                "repo",
                "release",
                "link",
                "add",
                "alice/app",
                "v1.0.0",
                "--name",
                "app.tar.gz",
                "--asset-url",
                "https://bank.example.com/app.tar.gz",
            ],
            &[
                "veco",
                "workspace",
                "intel",
                "deployment",
                "record",
                "alice/app",
                "prod",
                "deadbeef",
                "--deploy-url",
                "https://prod.example.com",
            ],
        ];
        for argv in cases {
            let cli = Cli::try_parse_from(*argv)
                .unwrap_or_else(|e| panic!("failed to parse {:?}: {e}", argv));
            assert!(
                cli.global.url.is_none(),
                "global.url must remain None for {:?}",
                argv
            );
        }

        let archive_cli = Cli::try_parse_from([
            "veco",
            "repo",
            "git",
            "archive",
            "--archive-format",
            "tar.gz",
            "-o",
            "/tmp/out.tar.gz",
            "alice/myrepo",
        ])
        .unwrap();
        assert!(archive_cli.global.url.is_none());
        assert_eq!(archive_cli.global.format, OutputFormat::Table);
        match archive_cli.command {
            Command::Repo(RepoCmd {
                action:
                    RepoAction::Git(git::RepoGitCmd {
                        action: git::RepoGitAction::Archive(args),
                    }),
            }) => {
                assert_eq!(args.repo, "alice/myrepo");
                assert_eq!(args.archive_format, "tar.gz");
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }
    }
}
