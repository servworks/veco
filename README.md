# veco

Standalone, headless Rust Git, Radicle & Forge engine and CLI (Edition 2024).

## Features

- **Bare Git + Nested Folders (`gix`)**: Standard bare Git repos at `<repos_dir>/<owner>/[<folder>/...]/<repo>.git`, fast in-process reads/trees/blobs/diffs/blame, bare-tree writes preserving `+x` modes and rejecting symlinks, merge/squash/commit-replay rebase, `.tar.gz`/`.zip` archives, and parallel code & commit search.
- **Native Radicle COBs (`xyz.radicle.issue` & `xyz.radicle.patch`)**: Git-backed CRDT COB DAGs stored in `refs/cobs/*` for both private local repos and Radicle P2P published repos.
- **Gitolite-Grade Hierarchical ACLs (`policy.toml`)**: Nested folder globs, `$OWNER`, org teams, `@groups`, branch/tag protections, `require_approvals`/`require_ci`, archived lock, PAT scope intersection, deploy key isolation, wiki inheritance, explain traces, and `authz.jsonl`.
- **Built-in SSH (`russh`) & Streaming Smart HTTP**: Native SSH server (plus OpenSSH `AuthorizedKeysCommand` fallback), SSH quick commands (`whoami`, `ls`, `create`, `perm`, `trash`, `restore`, `mirror`, `rad`), fail-closed `pre-receive`/`post-receive` hooks, gzip-streaming Smart HTTP Git, `/api/v1/veco/*` JSON API, Unix socket listener, and `/api/v1/*` Gitea-compat shim.
- **Integral Mirroring, Webhooks, CI & Maintenance**: 3-way merge-base mirroring with TPM SSH agent + GitHub `:443`, SSRF-guarded HMAC-SHA256 webhooks with retries & replay, `muros` CI integration, `veco doctor`, `gc`, `fsck`, `commit-graph`, and verified `.tar.gz` backups.
- **Standalone by Default + Optional Kanidm/OIDC Login**: Local users, orgs, teams, SSH keys, deploy keys, and PATs with optional reverse-proxy OIDC/Kanidm login federation (users & login only).

## Quickstart

```sh
# Local standalone setup
export VECO_REPOS_DIR=/tmp/veco-repos
export VECO_STATE_DIR=/tmp/veco-state

veco user create alice --admin
veco repo create alice/tools/demo --description "Demo repo"
veco user acl explain alice ref:force-push alice/tools/demo --ref refs/heads/main
veco issue create alice/tools/demo --title "First issue" --json
veco admin doctor --json

# Run the unified server (SSH + Smart HTTP + JSON API + Unix socket + workers)
veco serve

# SSH quick commands & Git clone/push advertise `veco@` and accept both `veco@` and `git@`
ssh veco@git.bresilla.com whoami
git clone veco@git.bresilla.com:alice/tools/demo.git
```

## Command Line

Commands work on the repository of the current checkout. Use `-R OWNER/REPO`, `$VECO_REPO`, or `veco repo default` to pick another one.

```sh
veco auth login main https://git.example.com --web
veco auth git setup                              # let Git use veco credentials

veco repo create alice/demo --source . --push    # publish the current checkout
veco repo clone alice/demo
veco repo fork alice/demo --clone

veco issue create -t "Login broken" -l bug -a @me
veco issue develop 1 --checkout                  # branch for an issue
veco patch create --fill -r bob                  # push and propose the branch
veco patch checks --watch
veco patch merge --delete-branch

veco repo label create bug -c ff0000
veco repo milestone create v1 --due 2027-01-31
veco repo release create v1.0 dist/* --generate-notes
veco repo ci run ls
veco repo ci run log RUN_ID --failed
```

| Area | Commands |
| --- | --- |
| `issue` | `ls`, `status`, `create`, `show`, `edit`, `comment`, `close`, `reopen`, `rm`, `transfer`, `develop` |
| `patch` (`pr`) | `ls`, `status`, `create`, `checkout`, `checks`, `show`, `diff`, `edit`, `comment`, `review`, `update`, `merge`, `revert`, `stack`, `queue` |
| `repo` | `label`, `milestone`, `release asset`, `ci run`, `branch`, `tag`, `webhook`, `mirror`, `deploy-key`, `browse`, `default` |
| `workspace` | `dashboard`, `inbox`, `snippet`, `search repos`, `search issues`, `search patches` |
| `system` | `api`, `alias`, `extension`, `config`, `completions` |

Every command accepts `--json`, `--fields number,title`, and `--jq '.[].title'`. `veco patch checks` exits with 1 for failed checks and 8 for pending ones.

```sh
veco system api 'veco/repo/{repo}/-/issues' --jq length
veco system alias set bugs 'issue ls -l bug'
veco system extension install alice/veco-stats   # adds `veco stats`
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
