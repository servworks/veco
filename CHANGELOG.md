# Changelog

## [0.3.0] - 2026-12-16

### Features

- Add a developer workspace with a dashboard, inbox, saved searches, watch presets, collections and snippets.
- Add patch stacks, persistent review progress, batch reviews, suggestions, conflict resolution and queued merges.
- Add repository insights, cross-repository symbol search, release comparisons and bulk action previews.
- Trace a commit to Cast builds, Bank artifacts, deployments and Radicle availability.

### Fixes

- Recheck permissions, approvals and CI before publishing the exact tested merge candidate.
- Reject stale suggestions and conflict resolutions, and scope build logs and rebuilds to the requested repository.

## [0.2.0] - 2026-12-11

### <!-- 0 -->⛰️  Features

- Embed radicle-node and russh mirror
- Migrate to oath v0.2.0

### <!-- 7 -->⚙️ Miscellaneous Tasks

- Add flake.lock

## [0.1.2] - 2026-12-10

### <!-- 7 -->⚙️ Miscellaneous Tasks

- Add package check and .cast.lua

## [0.1.1] - 2026-12-09

### <!-- 0 -->⛰️  Features

- Add raw, badges, Atom, templates
- Add registry and Tree-sitter engine
- Add pull refs, reviews, autoclose
- Add bank links and cast config
- Add metrics, rate limit, schema
- Add ACL-filtered SSE event stream
- Verify SSH commit signatures
- Add push-to-create and push options
- Add full remote HTTP CLI parity
- Add api parity, summary, shutdown
- Accept both veco and git ssh users
- Default ssh login user to veco
- Add package, nixos module, repo clone
- Add mirror, webhooks, ci, and maint
- Add russh, hooks, http, and api
- Add native cob issues and patches
- Add gix read, write, merge, search
- Add hierarchical policy engine and cli
- Add store, auth, repos, folders, cli
- Init

### <!-- 1 -->🐛 Bug Fixes

- Harden api auth, ssrf, git, ssh

### <!-- 6 -->🧪 Testing

- Add E2E tests for FOL, cast, raw, feeds
- Add E2E tests for advanced features
- Add hardening and cli e2e tests

### <!-- 7 -->⚙️ Miscellaneous Tasks

- Read package version from Cargo.toml
- Remove darwin from flake
- Update module, flake, schema
- Tighten comments and pipe checks

