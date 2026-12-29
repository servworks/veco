//! OpenAPI 3.1 JSON schema generator for `/api/v1/veco/*` (`GET /api/v1/veco/schema` & `veco api schema`).

use serde_json::{Map, Value, json};

/// Builds the OpenAPI 3.1.0 JSON schema describing veco's native HTTP API.
pub fn build_openapi_schema(domain: &str) -> Value {
    let mut paths = Map::new();
    let entries: &[(&str, Value)] = &[
        (
            "/metrics",
            json!({ "get": { "summary": "Prometheus text exposition metrics" } }),
        ),
        (
            "/api/v1/schema",
            json!({ "get": { "summary": "OpenAPI 3.1 schema document" } }),
        ),
        (
            "/api/v1/tokens",
            json!({
                "get": { "summary": "List JWT ledger entries (admin or own)" },
                "post": { "summary": "Mint a post-quantum JWT token (admin)" }
            }),
        ),
        (
            "/api/v1/tokens/{jti}",
            json!({
                "get": { "summary": "Show JWT ledger entry by JTI" },
                "delete": { "summary": "Revoke JWT by JTI" }
            }),
        ),
        (
            "/api/v1/tokens/{jti}/rotate",
            json!({ "post": { "summary": "Rotate JWT by JTI and revoke previous token" } }),
        ),
        (
            "/api/v1/veco/health",
            json!({ "get": { "summary": "Server health and Radicle node status" } }),
        ),
        (
            "/api/v1/veco/schema",
            json!({ "get": { "summary": "OpenAPI 3.1 schema document" } }),
        ),
        (
            "/api/v1/veco/languages",
            json!({ "get": { "summary": "List registered languages and loaded Tree-sitter grammars" } }),
        ),
        (
            "/{repo_path}/raw/{rev}/{path}",
            json!({ "get": { "summary": "Raw file download with ETag/304 support" } }),
        ),
        (
            "/api/v1/veco/events",
            json!({
                "get": {
                    "summary": "Real-time ACL-filtered Server-Sent Events stream",
                    "parameters": [
                        { "name": "repo", "in": "query", "schema": { "type": "string" } },
                        { "name": "type", "in": "query", "schema": { "type": "string" } }
                    ]
                }
            }),
        ),
        (
            "/api/v1/veco/whoami",
            json!({ "get": { "summary": "Return authenticated caller principal" } }),
        ),
        (
            "/api/v1/veco/users",
            json!({
                "get": { "summary": "List users" },
                "post": { "summary": "Create user (admin)" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}",
            json!({
                "get": { "summary": "Get user details" },
                "delete": { "summary": "Delete user (admin)" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}/keys",
            json!({
                "get": { "summary": "List user SSH public keys" },
                "post": { "summary": "Add SSH public key for user" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}/keys/{id}",
            json!({ "delete": { "summary": "Delete user SSH key" } }),
        ),
        (
            "/api/v1/veco/users/{username}/gpg",
            json!({
                "get": { "summary": "List user GPG public keys" },
                "post": { "summary": "Add GPG public key for user" },
                "delete": { "summary": "Delete user GPG public key by query id" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}/gpg/{id}",
            json!({ "delete": { "summary": "Delete user GPG public key" } }),
        ),
        (
            "/api/v1/veco/ssh-keys/{id}",
            json!({ "delete": { "summary": "Delete SSH key by UUID or fingerprint" } }),
        ),
        (
            "/api/v1/veco/deploy-keys/{id}",
            json!({ "delete": { "summary": "Delete deploy key by UUID or fingerprint" } }),
        ),
        (
            "/api/v1/veco/tokens",
            json!({
                "get": { "summary": "List personal access tokens" },
                "post": { "summary": "Create scoped personal access token" }
            }),
        ),
        (
            "/api/v1/veco/tokens/{id}",
            json!({ "delete": { "summary": "Revoke personal access token" } }),
        ),
        (
            "/api/v1/veco/orgs",
            json!({
                "get": { "summary": "List visible organizations" },
                "post": { "summary": "Create organization" }
            }),
        ),
        (
            "/api/v1/veco/orgs/{name}",
            json!({
                "get": { "summary": "Get organization details" },
                "patch": { "summary": "Update organization metadata (owner or admin)" },
                "delete": { "summary": "Delete organization (admin)" }
            }),
        ),
        (
            "/api/v1/veco/orgs/{name}/members",
            json!({ "post": { "summary": "Add organization member" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/members/{username}",
            json!({ "delete": { "summary": "Remove organization member" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams",
            json!({ "post": { "summary": "Create organization team" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams/{team}",
            json!({ "delete": { "summary": "Delete organization team" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams/{team}/members",
            json!({ "post": { "summary": "Add user to organization team" } }),
        ),
        (
            "/api/v1/veco/orgs/{name}/teams/{team}/members/{username}",
            json!({ "delete": { "summary": "Remove user from organization team" } }),
        ),
        (
            "/api/v1/veco/repos",
            json!({
                "get": { "summary": "List ACL-visible repositories" },
                "post": { "summary": "Create repository" }
            }),
        ),
        (
            "/api/v1/veco/trash",
            json!({ "get": { "summary": "List trashed repositories" } }),
        ),
        (
            "/api/v1/veco/trash/{id}/restore",
            json!({ "post": { "summary": "Restore repository from trash" } }),
        ),
        (
            "/api/v1/veco/trash/{id}/purge",
            json!({ "delete": { "summary": "Permanently purge trashed repository" } }),
        ),
        (
            "/api/v1/veco/folders",
            json!({
                "get": { "summary": "List folder entries" },
                "post": { "summary": "Create nested namespace folder" },
                "delete": { "summary": "Remove empty nested folder" }
            }),
        ),
        (
            "/api/v1/veco/folders/mv",
            json!({ "post": { "summary": "Move nested namespace folder and update child repos" } }),
        ),
        (
            "/api/v1/veco/acl/check",
            json!({ "post": { "summary": "Evaluate ACL authorization decision" } }),
        ),
        (
            "/api/v1/veco/acl/effective",
            json!({ "post": { "summary": "List effective permissions across standard actions" } }),
        ),
        (
            "/api/v1/veco/acl/grant",
            json!({ "post": { "summary": "Add or update an ACL rule (admin)" } }),
        ),
        (
            "/api/v1/veco/acl/revoke",
            json!({ "post": { "summary": "Remove an ACL rule by ID (admin)" } }),
        ),
        (
            "/api/v1/veco/acl/policy",
            json!({
                "get": { "summary": "Get active policy.toml (admin)" },
                "put": { "summary": "Validate and install policy.toml (admin)" }
            }),
        ),
        (
            "/api/v1/veco/acl/policy/validate",
            json!({ "post": { "summary": "Validate candidate or active policy.toml (admin)" } }),
        ),
        (
            "/api/v1/veco/acl/policy/diff",
            json!({ "post": { "summary": "Diff candidate policy.toml against active policy (admin)" } }),
        ),
        (
            "/api/v1/veco/acl/audit",
            json!({ "get": { "summary": "Query authorization audit log (admin)" } }),
        ),
        (
            "/api/v1/veco/maint/gc",
            json!({ "post": { "summary": "Run git gc across one repo (repo:admin) or all repos (admin)" } }),
        ),
        (
            "/api/v1/veco/maint/fsck",
            json!({ "post": { "summary": "Run git fsck across one repo (repo:admin) or all repos (admin)" } }),
        ),
        (
            "/api/v1/veco/maint/commit-graph",
            json!({ "post": { "summary": "Rebuild commit-graph across one repo (repo:admin) or all repos (admin)" } }),
        ),
        (
            "/api/v1/veco/maint/stats",
            json!({ "get": { "summary": "Compute storage and usage statistics (admin)" } }),
        ),
        (
            "/api/v1/veco/maint/trash-prune",
            json!({ "post": { "summary": "Prune expired trash entries (admin)" } }),
        ),
        (
            "/api/v1/veco/maint/backup",
            json!({ "post": { "summary": "Create and verify server backup archive (admin)" } }),
        ),
        (
            "/api/v1/veco/search",
            json!({ "get": { "summary": "Parallel code and commit search across visible repos" } }),
        ),
        (
            "/api/v1/veco/search/issues",
            json!({ "get": { "summary": "Search issues across visible repos (?q, repo, state, author, assignee, label, milestone, limit)" } }),
        ),
        (
            "/api/v1/veco/search/patches",
            json!({ "get": { "summary": "Search patches across visible repos (?q, repo, state, author, reviewer, label, milestone, limit)" } }),
        ),
        (
            "/api/v1/veco/activity/heatmap",
            json!({ "get": { "summary": "Aggregated daily contribution heatmap across readable repos" } }),
        ),
        (
            "/api/v1/veco/rad/status",
            json!({ "get": { "summary": "Get Radicle node status" } }),
        ),
        (
            "/api/v1/veco/rad/seeds",
            json!({ "get": { "summary": "List configured Radicle seed nodes (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/nid",
            json!({ "get": { "summary": "Get local Radicle node ID" } }),
        ),
        (
            "/api/v1/veco/rad/sessions",
            json!({ "get": { "summary": "List live Radicle peer sessions (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/connect",
            json!({ "post": { "summary": "Connect the embedded Radicle node to a peer (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/disconnect",
            json!({ "post": { "summary": "Disconnect a Radicle peer by NID (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/repos",
            json!({ "get": { "summary": "List local and externally seeded Radicle repositories" } }),
        ),
        (
            "/api/v1/veco/rad/repos/{rid}/seeds",
            json!({ "get": { "summary": "List per-seed sync status for a Radicle RID" } }),
        ),
        (
            "/api/v1/veco/rad/repos/{rid}/import",
            json!({ "post": { "summary": "Import an externally seeded Radicle repository into a local Veco repo (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/routing",
            json!({ "get": { "summary": "Query the Radicle node routing table" } }),
        ),
        (
            "/api/v1/veco/rad/debug",
            json!({ "get": { "summary": "Inspect embedded Radicle node runtime diagnostics (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/seed",
            json!({ "post": { "summary": "Seed an external Radicle RID (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/seed/{rid}",
            json!({ "delete": { "summary": "Unseed an external Radicle RID (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/fetch",
            json!({ "post": { "summary": "Fetch a seeded Radicle RID from connected peers (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/following",
            json!({ "get": { "summary": "List followed/blocked Radicle peers (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/follow",
            json!({ "post": { "summary": "Follow a Radicle peer NID (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/follow/{nid}",
            json!({ "delete": { "summary": "Unfollow a Radicle peer NID (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/block",
            json!({ "post": { "summary": "Block a Radicle peer NID (admin)" } }),
        ),
        (
            "/api/v1/veco/rad/inventory",
            json!({ "post": { "summary": "Announce full Radicle node inventory to connected peers (admin)" } }),
        ),
        (
            "/api/v1/radicle",
            json!({ "get": { "summary": "radicle-httpd compatible root endpoint" } }),
        ),
        (
            "/api/v1/node",
            json!({ "get": { "summary": "radicle-httpd compatible node metadata" } }),
        ),
        (
            "/api/v1/stats",
            json!({ "get": { "summary": "radicle-httpd compatible seed repository stats" } }),
        ),
        (
            "/api/v1/nodes/{nid}",
            json!({ "get": { "summary": "radicle-httpd compatible peer node metadata" } }),
        ),
        (
            "/api/v1/nodes/{nid}/inventory",
            json!({ "get": { "summary": "radicle-httpd compatible peer inventory RIDs" } }),
        ),
        (
            "/api/v1/delegates/{did}/repos",
            json!({ "get": { "summary": "radicle-httpd compatible repositories by delegate DID" } }),
        ),
        (
            "/api/v1/projects",
            json!({ "get": { "summary": "radicle-httpd compatible projects list alias" } }),
        ),
        (
            "/api/v1/projects/{rid}",
            json!({ "get": { "summary": "radicle-httpd compatible project metadata alias" } }),
        ),
        (
            "/api/v1/radicle/repos",
            json!({ "get": { "summary": "radicle-httpd compatible seeded repository list" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}",
            json!({ "get": { "summary": "radicle-httpd compatible repository metadata" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/readme",
            json!({ "get": { "summary": "radicle-httpd compatible repository HEAD README" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/readme/{sha}",
            json!({ "get": { "summary": "radicle-httpd compatible repository README at commit" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/tree/{sha}",
            json!({ "get": { "summary": "radicle-httpd compatible root tree listing" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/tree/{sha}/{path}",
            json!({ "get": { "summary": "radicle-httpd compatible subdirectory tree listing" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/blob/{sha}/{path}",
            json!({ "get": { "summary": "radicle-httpd compatible file blob payload" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/commits",
            json!({ "get": { "summary": "radicle-httpd compatible commit history" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/commits/{sha}",
            json!({ "get": { "summary": "radicle-httpd compatible commit detail" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/diff/{base}/{head}",
            json!({ "get": { "summary": "radicle-httpd compatible revision diff" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/remotes",
            json!({ "get": { "summary": "radicle-httpd compatible peer remotes list" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/remotes/{did}",
            json!({ "get": { "summary": "radicle-httpd compatible single peer remote" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/issues",
            json!({ "get": { "summary": "radicle-httpd compatible native Heartwood issues" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/issues/{id}",
            json!({ "get": { "summary": "radicle-httpd compatible single Heartwood issue" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/patches",
            json!({ "get": { "summary": "radicle-httpd compatible native Heartwood patches" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/patches/{id}",
            json!({ "get": { "summary": "radicle-httpd compatible single Heartwood patch" } }),
        ),
        (
            "/api/v1/radicle/repos/{rid}/activity",
            json!({ "get": { "summary": "radicle-httpd compatible commit activity timestamps" } }),
        ),
        (
            "/raw/{rid}/head/{path}",
            json!({ "get": { "summary": "Sandboxed raw file bytes from Radicle repository HEAD" } }),
        ),
        (
            "/raw/{rid}/{sha}/{path}",
            json!({ "get": { "summary": "Sandboxed raw file bytes from Radicle repository commit" } }),
        ),
        (
            "/rad/{rid}/archive/{ref_spec}",
            json!({ "get": { "summary": "Download tar.gz or zip archive for a Radicle repository ref" } }),
        ),
        (
            "/api/v1/veco/acl/rules/{id}",
            json!({ "delete": { "summary": "Delete an ACL rule by ID (admin)" } }),
        ),
        (
            "/api/v1/veco/mirrors",
            json!({ "get": { "summary": "List mirrors across authorized repositories" } }),
        ),
        (
            "/api/v1/veco/mirrors/probe",
            json!({ "post": { "summary": "Probe reachability of a remote Git mirror URL (admin)" } }),
        ),
        (
            "/api/v1/veco/webhooks/replay",
            json!({ "post": { "summary": "Replay a previously logged webhook delivery by UUID" } }),
        ),
        (
            "/api/v1/veco/doctor",
            json!({ "get": { "summary": "Run system diagnostics (admin)" } }),
        ),
        (
            "/api/v1/veco/stats",
            json!({ "get": { "summary": "Compute storage and usage statistics (admin)" } }),
        ),
        (
            "/api/v1/veco/dashboard",
            json!({ "get": { "summary": "Get personal workspace dashboard (feed, inbox, review queue, recent, pins, saved searches)" } }),
        ),
        (
            "/api/v1/veco/feed",
            json!({ "get": { "summary": "Get live ACL-filtered chronological feed across watched repositories" } }),
        ),
        (
            "/api/v1/veco/inbox",
            json!({ "get": { "summary": "Get live ACL-filtered unified notification inbox" } }),
        ),
        (
            "/api/v1/veco/inbox/read",
            json!({ "post": { "summary": "Mark specific inbox notifications or all notifications as read" } }),
        ),
        (
            "/api/v1/veco/review-queue",
            json!({ "get": { "summary": "List open patches awaiting review and authored by the caller" } }),
        ),
        (
            "/api/v1/veco/workspace/reconcile",
            json!({ "post": { "summary": "Reconcile rebuildable activity index from push logs, tags, CI, and COBs" } }),
        ),
        (
            "/api/v1/veco/workspace/pins",
            json!({
                "get": { "summary": "List pinned repositories and folders resolved against live ACLs" },
                "post": { "summary": "Pin a repository or nested folder" }
            }),
        ),
        (
            "/api/v1/veco/workspace/pins/{target}",
            json!({ "delete": { "summary": "Remove a pinned repository or folder" } }),
        ),
        (
            "/api/v1/veco/workspace/saved-searches",
            json!({
                "get": { "summary": "List saved search queries" },
                "post": { "summary": "Create a saved search query" }
            }),
        ),
        (
            "/api/v1/veco/workspace/saved-searches/{id}",
            json!({ "delete": { "summary": "Delete a saved search query" } }),
        ),
        (
            "/api/v1/veco/workspace/recent",
            json!({ "post": { "summary": "Record or bump a recently visited workspace item" } }),
        ),
        (
            "/api/v1/veco/workspace/notes",
            json!({
                "get": { "summary": "List private personal notes" },
                "post": { "summary": "Create or update a private personal note" }
            }),
        ),
        (
            "/api/v1/veco/workspace/notes/{id}",
            json!({ "delete": { "summary": "Delete a private personal note" } }),
        ),
        (
            "/api/v1/veco/workspace/bookmarks",
            json!({
                "get": { "summary": "List personal commit-pinned bookmarks" },
                "post": { "summary": "Create a commit-pinned personal bookmark" }
            }),
        ),
        (
            "/api/v1/veco/workspace/bookmarks/{id}",
            json!({ "delete": { "summary": "Delete a personal bookmark" } }),
        ),
        (
            "/api/v1/veco/users/{username}/profile",
            json!({
                "get": { "summary": "Get ACL-filtered developer profile, contribution timeline, collections, endorsements, and badges" },
                "patch": { "summary": "Update user profile metadata (self or admin)" }
            }),
        ),
        (
            "/api/v1/veco/users/{username}/gate-link",
            json!({ "post": { "summary": "Link Gate/OIDC subject and sync profile metadata (self or admin)" } }),
        ),
        (
            "/api/v1/veco/users/{username}/follows",
            json!({ "get": { "summary": "List followers and followed users/organizations" } }),
        ),
        (
            "/api/v1/veco/follow/{kind}/{target}",
            json!({
                "post": { "summary": "Follow a user or organization" },
                "delete": { "summary": "Unfollow a user or organization" }
            }),
        ),
        (
            "/api/v1/veco/collections",
            json!({
                "get": { "summary": "List visible curated repository collections" },
                "post": { "summary": "Create a curated repository collection" }
            }),
        ),
        (
            "/api/v1/veco/collections/{id}",
            json!({
                "get": { "summary": "Get a curated repository collection" },
                "patch": { "summary": "Update a curated repository collection (owner or admin)" },
                "delete": { "summary": "Delete a curated repository collection (owner or admin)" }
            }),
        ),
        (
            "/api/v1/veco/collections/{id}/repos",
            json!({
                "post": { "summary": "Add a repository to a curated collection" },
                "delete": { "summary": "Remove a repository from a curated collection" }
            }),
        ),
        (
            "/api/v1/veco/discover/trending",
            json!({ "get": { "summary": "Discover trending public repositories and topics" } }),
        ),
        (
            "/api/v1/veco/endorsements",
            json!({
                "get": { "summary": "List visible non-privilege contributor endorsements" },
                "post": { "summary": "Create a revocable contributor endorsement" }
            }),
        ),
        (
            "/api/v1/veco/endorsements/{id}",
            json!({ "delete": { "summary": "Revoke an endorsement (endorser or admin)" } }),
        ),
        (
            "/api/v1/veco/intel/deps",
            json!({ "get": { "summary": "Build ACL-filtered cross-repository dependency graph" } }),
        ),
        (
            "/api/v1/veco/intel/symbols",
            json!({ "get": { "summary": "Search source symbols across ACL-visible repositories" } }),
        ),
        (
            "/api/v1/veco/cast/jobs/{id}/log",
            json!({ "get": { "summary": "Proxy plain-text build log for a Cast job" } }),
        ),
        (
            "/api/v1/veco/cast/runs/{id}/rebuild",
            json!({ "post": { "summary": "Trigger a Cast run rebuild (repo:write or admin)" } }),
        ),
        (
            "/api/v1/veco/snippets",
            json!({
                "get": { "summary": "List visible standalone code snippets" },
                "post": { "summary": "Create a standalone code snippet" }
            }),
        ),
        (
            "/api/v1/veco/snippets/{id}",
            json!({
                "get": { "summary": "Get a visible standalone code snippet" },
                "patch": { "summary": "Update a standalone code snippet (owner or admin)" },
                "delete": { "summary": "Delete a standalone code snippet (owner or admin)" }
            }),
        ),
        (
            "/api/v1/veco/palette",
            json!({ "get": { "summary": "Query ranked live ACL-filtered command palette index" } }),
        ),
        (
            "/api/v1/veco/templates",
            json!({ "get": { "summary": "List ACL-visible template repositories" } }),
        ),
        (
            "/api/v1/veco/permalink/{repo_uuid}/{commit_oid}/{file_path}",
            json!({ "get": { "summary": "Open an immutable commit-pinned file permalink by repository UUID" } }),
        ),
        (
            "/api/v1/veco/repos/compare",
            json!({ "post": { "summary": "Compare metadata, refs, COBs, and CI across multiple ACL-visible repositories" } }),
        ),
        (
            "/api/v1/veco/repos/bulk",
            json!({ "post": { "summary": "Preview or apply a bulk action across multiple repositories with per-repo ACL checks" } }),
        ),
        (
            "/api/v1/user/keys",
            json!({
                "get": { "summary": "List authenticated user SSH keys (Gitea-compat)" },
                "post": { "summary": "Add SSH key to authenticated user (Gitea-compat)" }
            }),
        ),
        (
            "/api/v1/user/keys/{id}",
            json!({ "delete": { "summary": "Delete authenticated user SSH key (Gitea-compat)" } }),
        ),
        (
            "/api/v1/user/orgs",
            json!({ "get": { "summary": "List organizations for authenticated user (Gitea-compat)" } }),
        ),
        (
            "/api/v1/orgs/{org}",
            json!({ "get": { "summary": "Get organization metadata (Gitea-compat)" } }),
        ),
        (
            "/api/v1/orgs/{org}/repos",
            json!({
                "get": { "summary": "List readable organization repositories (Gitea-compat)" },
                "post": { "summary": "Create organization repository (Gitea-compat)" }
            }),
        ),
        (
            "/api/v1/repos/{*path}",
            json!({
                "get": { "summary": "Gitea-compat repository GET (repo, branches, tags, contents, pulls, reviews, issues, hooks, keys, labels, milestones, releases, statuses)" },
                "post": { "summary": "Gitea-compat repository POST (pulls, merge, reviews, issues, comments, hooks, keys, labels, milestones, releases, assets, statuses, contents)" },
                "patch": { "summary": "Gitea-compat repository PATCH (issues, pulls)" },
                "put": { "summary": "Gitea-compat repository PUT (contents)" },
                "delete": { "summary": "Gitea-compat repository DELETE (contents, hooks, keys, labels, milestones)" }
            }),
        ),
        (
            "/api/v1/veco/mirrors/namespace/{owner}",
            json!({ "post": { "summary": "Set default mirror namespace for a user or organization" } }),
        ),
        (
            "/api/v1/veco/repo/{repo_path}/-/{op}",
            json!({
                "get": {
                    "summary": "Repository GET operations",
                    "description": "info, summary, deploy-keys, collaborators, branch-protections, templates, forks, lfs/locks, branches, tags, commits, graph (?rev=...&limit=...&revset=...), commit, verify, tree, blob (?highlight=tokens|html), symbols (?rev=...&path=...), treemap (?rev=...), pulse (?rev=...&days=...), raw, blame, diff, compare, interdiff, archive, releases, releases/links, releases/compare, wiki, wiki/history, attachments/{id}/{filename}, issues, patches, patches/diff, patches/interdiff, patches/mergeable, patches/stack, patches/changes, patches/pending, patches/reviewers/suggest, patches/timeline, patches/readiness, patches/conflicts, jj/evolog, jj/ops, jj/conflicts, related, reputation, evolution, ownership, deps, references, health, trace, deployments, artifacts, rad, rad/availability, rad/seeds, rad/proposals, watch/preset, mirrors, webhooks, webhooks/deliveries, ci, ci/runs, labels, milestones, commands, permalink, badge/ci.svg, badge/release.svg, badge/issues.svg, feed/commits.atom, feed/releases.atom, feed/issues.atom"
                },
                "post": {
                    "summary": "Repository POST operations",
                    "description": "file, commit-files, commit/cherry-pick, commit/revert, attachments, branch, tag, release, release/edit, releases/links, wiki, deploy-keys, collaborators, branch-protections, settings, template, mv, fork, sync-fork, star, watch, watch/preset, archive-toggle, trash, issues, issues/comment, issues/edit, issues/label, issues/assign, issues/state, issues/react, patches, patches/comment, patches/update, patches/review, patches/merge, patches/revert, patches/state, patches/react, patches/stack, patches/stack/sync, patches/stack/restack, patches/stack/merge, patches/reviewers, patches/resolve-thread, patches/review-file, patches/pending, patches/pending/submit, patches/pending/discard, patches/apply-suggestion, patches/resolve-conflicts, patches/auto-merge, patches/queue, patches/queue/process, patches/queue/dequeue, jj/undo, rad/publish, rad/unpublish, rad/sync, rad/delegates, rad/threshold, rad/proposals, rad/allow, webhooks, webhooks/test, webhooks/replay, mirrors, mirrors/probe, mirrors/sync, ci/trigger, ci/status, ci/runs/cancel, deployments, labels, milestones, issues/milestone, issues/pin, issues/lock, issues/comment/edit, issues/delete, issues/transfer, patches/edit, patches/label, patches/milestone, patches/lock, patches/comment/edit, patches/update-branch"
                },
                "delete": {
                    "summary": "Repository DELETE operations",
                    "description": "file, branch, tag, release, releases/links, wiki, deploy-keys, collaborators/{username}, branch-protections/{id}, webhooks, mirrors, labels, milestones"
                }
            }),
        ),
    ];
    for (k, v) in entries {
        paths.insert((*k).to_string(), v.clone());
    }

    let components = json!({
        "securitySchemes": {
            "BearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "description": "Personal Access Token (PAT) issued by veco"
            }
        },
        "schemas": {
            "RepoSummary": {
                "type": "object",
                "properties": {
                    "repo": { "type": "object" },
                    "branch_count": { "type": "integer" },
                    "tag_count": { "type": "integer" },
                    "commit_count": { "type": "integer" },
                    "latest_commit": { "type": ["object", "null"] },
                    "readme_path": { "type": ["string", "null"] },
                    "readme_content": { "type": ["string", "null"] },
                    "languages": { "type": "array", "items": { "type": "object" } },
                    "open_issues": { "type": "integer" },
                    "open_patches": { "type": "integer" },
                    "latest_release": { "type": ["object", "null"] },
                    "ci_statuses": { "type": "array", "items": { "type": "object" } }
                }
            },
            "CommitSignature": {
                "type": "object",
                "properties": {
                    "verified": { "type": "boolean" },
                    "format": { "type": "string", "enum": ["ssh", "pgp", "unsigned", "unknown"] },
                    "signer": { "type": ["string", "null"] },
                    "fingerprint": { "type": ["string", "null"] },
                    "reason": { "type": "string" }
                }
            }
        }
    });

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "veco API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Unified Git, Radicle COB & Forge Engine REST + SSE API"
        },
        "servers": [
            { "url": format!("https://{domain}") }
        ],
        "components": components,
        "security": [{ "BearerAuth": [] }],
        "paths": Value::Object(paths)
    })
}
