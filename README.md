# veco

Standalone, headless Rust Git, Radicle & Forge engine and CLI (Edition 2024).

## Features

- **Bare Git + Nested Folders (`gix`)**: Standard bare Git repos at `<repos_dir>/<owner>/[<folder>/...]/<repo>.git`, fast in-process reads/trees/blobs/diffs/blame, bare-tree writes preserving `+x` modes and rejecting symlinks, merge/squash/commit-replay rebase, `.tar.gz`/`.zip` archives, and parallel code & commit search.
- **Native Radicle COBs (`xyz.radicle.issue` & `xyz.radicle.patch`)**: Git-backed CRDT COB DAGs stored in `refs/cobs/*` for both private local repos and Radicle P2P published repos.
- **Gitolite-Grade Hierarchical ACLs (`policy.toml`)**: Nested folder globs, `$OWNER`, org teams, `@groups`, branch/tag protections, `require_approvals`/`require_ci`, archived lock, PAT scope intersection, deploy key isolation, wiki inheritance, explain traces, and `authz.jsonl`.
- **Built-in SSH (`russh`) & Streaming Smart HTTP**: Native SSH server (plus OpenSSH `AuthorizedKeysCommand` fallback), SSH quick commands (`whoami`, `ls`, `create`, `perm`, `trash`, `restore`, `mirror`, `rad`), fail-closed `pre-receive`/`post-receive` hooks, gzip-streaming Smart HTTP Git, `/api/v1/veco/*` JSON API, Unix socket listener, and `/api/v1/*` Gitea-compat shim.
- **Integral Mirroring, Webhooks, CI & Maintenance**: 3-way merge-base mirroring with TPM SSH agent + GitHub `:443`, SSRF-guarded HMAC-SHA256 webhooks with retries & replay, `muros` CI integration, `veco doctor`, `gc`, `fsck`, `commit-graph`, verified `.tar.gz` backups, and idempotent legacy import.
- **Standalone by Default + Optional Kanidm/OIDC Login**: Local users, orgs, teams, SSH keys, deploy keys, and PATs with optional reverse-proxy OIDC/Kanidm login federation (users & login only).

## Quickstart

```sh
# Local standalone setup
export VECO_REPOS_DIR=/tmp/veco-repos
export VECO_STATE_DIR=/tmp/veco-state

veco user add alice --admin
veco repo create alice/tools/demo --description "Demo repo"
veco acl explain alice ref:force-push alice/tools/demo --ref refs/heads/main
veco issue new alice/tools/demo --title "First issue" --json
veco doctor --json

# Run the unified server (SSH + Smart HTTP + JSON API + Unix socket + workers)
veco serve

# SSH quick commands & Git clone/push use `veco@` by default (configurable via `server.ssh_user`)
ssh veco@git.bresilla.com whoami
git clone veco@git.bresilla.com:alice/tools/demo.git
```

## NixOS Module

```nix
{
  inputs.veco.url = "github:bresilla/veco";

  outputs = { nixpkgs, veco, ... }: {
    nixosConfigurations.hive = nixpkgs.lib.nixosSystem {
      modules = [
        veco.nixosModules.veco
        {
          services.veco = {
            enable = true;
            domain = "git.bresilla.com";
            reposDir = "/srv/gitea/repositories";
            stateDir = "/var/lib/veco";
            auth.externalLogin = true;
          };
        }
      ];
    };
  };
}
```
